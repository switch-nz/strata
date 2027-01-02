#!/usr/bin/env python3
"""What an examiner sees and saves, against what is on the disk.

Two disks are made by Linux's own mkfs.ext4 from folders whose content is
known here, with the same names and different content, and a file is deleted
from each. They are opened together in the real interface in a browser
(crosscheck_screens.js), which works through the screens, exports and the
report and gives back the text on the page and the paths of what was saved.
Every expectation below is checked against the source folder, not against
anything Strata read.

    crosscheck_screens.py make DIR      make the disks and what they hold
    crosscheck_screens.py check DIR     run the browser and compare
        [--source FOLDER]               the copy of Strata to run (this one)
        [--results FILE]                write a summary in Markdown

Needs mkfs.ext4 and debugfs (e2fsprogs), Node.js and Playwright.
"""

import argparse
import csv
import datetime
import hashlib
import io
import json
import os
import plistlib
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import time
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import imagebuild_evtx                                           # noqa: E402
import imagebuild_ewf                                            # noqa: E402
import test_prefetch                                             # noqa: E402
import test_applemessages                                        # noqa: E402
import test_appusage                                             # noqa: E402
import test_autostart                                            # noqa: E402
import test_safari                                               # noqa: E402

START = 1 << 20                        # where the partition begins on each
SIZE = 48 << 20
BIG = 13300000000123457                # needs more than 53 bits
SERIAL = "Smith <a@b.c> & Sons"
AWKWARD = ['<img src=x onerror="window.PWNED=1">.txt', 'a & b &amp; c.txt',
           "it's \"quoted\".txt", "\u6771\u4eac \u00e9t\u00e9.txt"]
TIMES = {"letter.txt": "2023-07-04T01:02:03", "long.txt": "2024-01-15T22:30:00"}


def stamp(iso):
    return datetime.datetime.fromisoformat(iso).replace(
        tzinfo=datetime.timezone.utc).timestamp()


def jpeg(serial, filler):
    """A picture whose camera serial number is not plain text."""
    value = serial.encode() + b"\0"
    model = b"Camera " + filler + b"\0"
    ifd = 8
    data_at = ifd + 2 + 2 * 12 + 4
    exif_ifd = data_at + len(model) + len(model) % 2
    value_at = exif_ifd + 2 + 12 + 4
    tiff = b"II*\0" + struct.pack("<I", ifd)
    tiff += struct.pack("<H", 2)
    tiff += struct.pack("<HHII", 0x0110, 2, len(model), data_at)
    tiff += struct.pack("<HHII", 0x8769, 4, 1, exif_ifd)
    tiff += struct.pack("<I", 0)
    tiff += model + b"\0" * (len(model) % 2)
    tiff += struct.pack("<H", 1)
    tiff += struct.pack("<HHII", 0xA431, 2, len(value), value_at)
    tiff += struct.pack("<I", 0) + value
    app1 = b"Exif\0\0" + tiff
    return (b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
            + b"\xff\xfe" + struct.pack(">H", 2 + 64) + filler.ljust(64, b".")
            + b"\xff\xd9")


def fill(folder, side):
    """The content of one disk. `side` is A or B."""
    def put(name, data):
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return path

    more = 0 if side == "A" else 700
    put("letter.txt", "This letter is on disk %s.\n" % side * (3 + more // 100))
    put("long.txt", "".join("line %06d of disk %s\n" % (i, side)
                            for i in range(2000)) + "THE END")
    put("utf16.ini", ("\ufeff[disk]\r\nname=été %s\r\n" % side)
        .encode("utf-16-le"))
    put("utf16.log", ("a log of disk %s\r\n" % side * 9).encode("utf-16-le"))
    put("mixed.bin", bytes(range(1, 9)) * 40
        + ("Windows text %s" % side).encode("utf-16-le") + b"\0\1plain text")
    # BIP-39's own test vector, after words that are on its list too.
    put("seed.txt", "kept safe\nwallet seed phrase:\n"
        + "\n".join("legal winner thank year wave sausage worth useful legal "
                    "winner thank yellow".split()))
    put("gone.txt", "deleted from disk %s\n" % side * 40)
    put("photo.jpg", jpeg(SERIAL, b"disk " + side.encode()))
    put("notes/renamed.txt", jpeg("77", b"hidden on disk " + side.encode()))
    put("noise.bin", b"".join(b"\0\1\2word%04d\0" % i for i in range(900)))
    for n, name in enumerate(AWKWARD):
        put(name, "awkward name %d on disk %s" % (n, side))

    db = os.path.join(folder, "data.sqlite")
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE facts (id INTEGER PRIMARY KEY, big INTEGER, "
                "share REAL, words TEXT)")
    con.executemany("INSERT INTO facts VALUES (?,?,?,?)", [
        (1, BIG, 1.0, None), (2, 7, 0.5, "")] + [
            (i, i, i / 4, "row %d %s" % (i, side)) for i in range(3, 6001)])
    con.commit()
    con.close()

    with zipfile.ZipFile(os.path.join(folder, "twice.zip"), "w") as z:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            z.writestr("note.txt", "first note on disk %s" % side)
            z.writestr("note.txt", "second note on disk %s" % side)

    ft = test_prefetch.ft
    log = bytearray(imagebuild_evtx.build_log([
        imagebuild_evtx.event(4624, "Test-Provider", "2024-01-15T10:20:30Z",
                              data={"User": side})]))
    # Each record says when it was written, too.
    struct.pack_into("<Q", log, log.index(b"\x2a\x2a\0\0") + 16,
                     ft(2024, 1, 15, 10) + (20 * 60 + 30) * 10 ** 7)
    put("log.evtx", bytes(log))
    put("old/SysEvent.Evt", b"\x30\0\0\0LfLe" + bytes(65528))
    put("Windows/Prefetch/TOOL.EXE-11111111.pf", test_prefetch.build(
        30, 2, [ft(2024, 3, 2, 5), ft(2024, 2, 1, 4)], ["TOOL.EXE"], []))
    put("Windows/Prefetch/BAD.EXE-22222222.pf", b"nothing like prefetch" * 9)
    put("mail/inbox", "".join(
        "From a@example.org Mon Jan 15 10:00:00 2024\nFrom: a@example.org\n"
        "To: b@example.org\nSubject: hello %s %d\n"
        "Date: Mon, 15 Jan 2024 10:00:00 +1300\n\n%s\n\n" % (
            side, n, "body of %s " % side * (2500 if n else 2))
        for n in range(2)))
    profile = "home/u/.config/google-chrome/Default/"
    os.makedirs(os.path.join(folder, profile))
    con = sqlite3.connect(os.path.join(folder, profile, "Cookies"))
    con.execute("CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, "
                "name TEXT, value TEXT, path TEXT, expires_utc INTEGER, "
                "is_secure INTEGER, is_httponly INTEGER, last_access_utc "
                "INTEGER, encrypted_value BLOB)")
    con.execute("INSERT INTO cookies VALUES (13350000000000000, 'site%s.test',"
                "'sid','v','/',0,1,1,13350000000000000,x'')" % side.lower())
    con.commit()
    con.close()
    put(profile + "Web Data", b"SQLite format 3\0" + b"\xff" * 4000)
    put("Users/u/Library/Safari/History.db", test_safari.fuzz_seed())
    put("Users/u/Library/Safari/Downloads.plist", plistlib.dumps({
        "DownloadHistory": [{
            "DownloadEntryURL": "https://example.com/%s.dmg" % side,
            "DownloadEntryPath": "~/Downloads/%s.dmg" % side,
            "DownloadEntryDateAddedKey": datetime.datetime(2024, 5, 6, 7, 8),
            "DownloadEntryProgressBytesSoFar": 5,
            "DownloadEntryProgressTotalToLoad": 9}]}))
    put("Users/u/Library/Safari/Bookmarks.plist", b"bplist00")
    put("Users/u/Library/Messages/chat.db", test_applemessages.fuzz_seed())
    put("Users/u/Library/Biome/streams/restricted/App.InFocus/local/7",
        test_appusage.second(test_appusage.STAY, (2,)))
    put("Users/u/Library/Biome/streams/restricted/Device.Lock/local/7", b"x")
    put("Library/LaunchDaemons/a.plist", plistlib.dumps({
        "Label": "nz.test.daemon", "ProgramArguments": ["/opt/tool", "-x"],
        "RunAtLoad": True, "StartInterval": 60}))
    put("private/var/db/com.apple.xpc.launchd/disabled.plist",
        plistlib.dumps({"nz.test.daemon": True}))
    put("private/var/db/com.apple.backgroundtaskmanagement/"
        "BackgroundItems-v16.btm", test_autostart.fuzz_seed())
    put("private/var/at/tabs/root", b"@daily /opt/tool\n")
    know = "Users/u/Library/Application Support/Knowledge/knowledgeC.db"
    put(know, b"")
    test_appusage.knowledge(os.path.join(folder, know))

    truth = {}
    for base, _dirs, names in os.walk(folder):
        for name in names:
            path = os.path.join(base, name)
            rel = "/" + os.path.relpath(path, folder).replace(os.sep, "/")
            when = stamp(TIMES.get(name, "2022-03-0%dT04:05:06"
                                   % (1 if side == "A" else 2)))
            os.utime(path, (when, when))
            with open(path, "rb") as f:
                data = f.read()
            truth[rel] = {
                "size": len(data), "md5": hashlib.md5(data).hexdigest(),
                "sha256": hashlib.sha256(data).hexdigest(),
                "modified": datetime.datetime.fromtimestamp(
                    when, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                "start": data[:16].hex()}
    return truth


def disk(folder, out, side):
    volume = out + ".volume"
    if os.path.exists(volume):
        os.unlink(volume)
    subprocess.run(["mkfs.ext4", "-q", "-L", "DISK" + side, "-d", folder,
                    volume, "%dK" % (SIZE >> 10)], check=True)
    # Data past the partition's end is never looked for.
    subprocess.run(["debugfs", "-w", "-R", "rm /gone.txt", volume], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mbr = bytearray(START)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0\2\0", 0x83, b"\xff\xff\xff",
                               START // 512, SIZE // 512)
    mbr[510:512] = b"\x55\xaa"
    with open(out, "wb") as f, open(volume, "rb") as v:
        f.write(mbr)
        shutil.copyfileobj(v, f)
    os.unlink(volume)


def make(out):
    os.makedirs(out, exist_ok=True)
    truth = {"disks": {}}
    for side in "AB":
        folder = os.path.join(out, "folder" + side)
        shutil.rmtree(folder, True)
        os.makedirs(folder)
        truth[side] = fill(folder, side)
        path = os.path.join(out, "disk%s.img" % side)
        disk(folder, path, side)
        truth["disks"][side] = path
    media = imagebuild_ewf.media()
    path = os.path.join(out, "wrong.E01")
    # Its MD5 is right and its SHA-1 is another image's.
    with open(path, "wb") as f:
        f.write(imagebuild_ewf.build_e01(media, digest=(
            hashlib.md5(media).digest(),
            hashlib.sha1(b"another image").digest()))[0])
    truth["disks"]["wrong"] = path
    truth["wrong_md5"] = hashlib.md5(media).hexdigest()
    with open(os.path.join(out, "truth.json"), "w", encoding="utf-8") as f:
        json.dump(truth, f, indent=1, sort_keys=True)
    print("made %d files on each of 2 disks in %s" % (len(truth["A"]), out))


def serve(source, work):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, STRATA_CONFIG_DIR=os.path.join(work, "config"))
    log = open(os.path.join(work, "server.log"), "wb")
    proc = subprocess.Popen(
        [sys.executable, "run.py", "--port", str(port), "--no-browser"],
        cwd=source, env=env, stdout=log, stderr=log)
    for _ in range(100):
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=2)
            return proc, port
        except OSError:
            time.sleep(0.1)
    proc.kill()
    sys.exit("Strata did not start: " + os.path.join(work, "server.log"))


class Checks:
    def __init__(self, seen, truth):
        self.seen, self.truth, self.rows = seen, truth, []

    def __call__(self, screen, what, test):
        """`test` gets what the browser saw; one that cannot be made is a
        difference too."""
        try:
            ok, saw = test()
        except Exception as exc:
            ok, saw = False, "not seen (%s: %s)" % (type(exc).__name__, exc)
        self.rows.append((screen, what, bool(ok), str(saw)[:300]))


def has(text, *wanted):
    # What the page writes in capitals is in small letters underneath.
    low = (text or "").casefold()
    missing = [w for w in wanted if w.casefold() not in low]
    return not missing, ("missing %r in: %s" % (missing, (text or '')[:200])
                         if missing else "")


def lacks(text, *unwanted):
    there = [w for w in unwanted if w in (text or "")]
    return not there, "has %r" % there if there else ""


def every(*said):
    """All of several answers of the two above."""
    return all(ok for ok, _why in said), "; ".join(w for _ok, w in said if w)


def digest(path):
    with open(path, "rb") as f:
        data = f.read()
    return hashlib.sha256(data).hexdigest()


def compare(seen, truth):
    c = Checks(seen, truth)
    a, b = truth["A"], truth["B"]

    for side, want in (("A", a), ("B", b)):
        rows = lambda side=side: {r["name"]: r for r in seen["list" + side]}
        top = [p for p in want if p.count("/") == 1 and p != "/gone.txt"]
        c("Folder list", "names on disk %s are shown as they are" % side,
          lambda: (all(p[1:] in rows() for p in top),
                   [p for p in top if p[1:] not in rows()]))
        c("Folder list", "dates on disk %s, in UTC" % side,
          lambda: (all(want[p]["modified"] + " UTC" == rows()[p[1:]]["modified"]
                       for p in top),
                   [(p, rows()[p[1:]]["modified"]) for p in top
                    if want[p]["modified"] + " UTC"
                    != rows()[p[1:]]["modified"]]))
        c("Preview", "a text on disk %s" % side,
          lambda: has(seen["letter" + side], "This letter is on disk " + side))
        c("Bytes", "the first bytes of files on disk %s" % side,
          lambda: (seen["start" + side] == {
              p: want[p]["start"] for p in seen["start" + side]}
              and len(seen["start" + side]) > 5, seen["start" + side]))
        c("Export", "every file of disk %s has its own content" % side,
          lambda: (all(digest(path) == want[p]["sha256"] for p, path in
                       seen["exported" + side].items())
                   and len(seen["exported" + side]) > 5,
                   [p for p, path in seen["exported" + side].items()
                    if digest(path) != want[p]["sha256"]]))
        c("Hashes", "every file on disk %s is hashed, whatever the Search "
          "screen's filters say" % side,
          lambda: (all(seen["hashes" + side].get(p) == want[p]["md5"]
                       for p in want if p != "/gone.txt"),
                   "%d of %d" % (len(seen["hashes" + side]), len(want) - 1)))
    for how, when in (("opened", "another exhibit is opened in the tree"),
                      ("late", "a choice of another exhibit is answered late")):
        got = lambda how=how: seen["mixed"][how]
        c("Two exhibits", "the bytes on show are of the exhibit named when " + when,
          lambda got=got: (got()["named"] == got().get("bytes", ""), got()))
        c("Two exhibits", "a file is exported, hashed and tagged as its own "
          "when " + when,
          lambda got=got: (
              got()["sent"] and set(got()["sent"].values()) == {"A"}
              and {"export/file", "hash", "tag"} <= set(got()["sent"])
              and digest(got()["exported"]) == a["/letter.txt"]["sha256"],
              got()))
    apart = lambda: seen["apart"]
    c("Two exhibits", "a list of one is gone once the other is chosen",
      lambda: (apart()["own"] and "seed.txt" not in apart()["list"]
               and "Crypto" not in apart()["list"], apart()))
    c("Two exhibits", "the export of a list names its exhibit",
      lambda: ("&exhibit=" in apart()["link"], apart()["link"]))
    c("Two exhibits", "tags and attributions are of the one chosen, and it is "
      "said that the other has some",
      lambda: (all("on other exhibits" in apart()[k] for k in
                   ("tags", "attack"))
               and "letter.txt" not in apart()["tags"]
               and "of disk A" not in apart()["attack"], apart()))
    c("Two exhibits", "a file does not show the tag of the other's file",
      lambda: ("mixed" in apart()["ownChips"].lower()
               and not apart()["chips"].strip(), apart()))
    c("Two exhibits", "a list that comes late is kept as its own exhibit's",
      lambda: ("recyclebin" in apart()["lateFiled"][0]
               and not apart()["lateFiled"][1]
               and "Recycle" not in apart()["late"], apart()))
    c("Two exhibits", "a run of many lists stays with its exhibit",
      lambda: (apart()["ran"][0] > 5 and len(apart()["ran"][1]) > 5
               and not apart()["ran"][2], apart()["ran"]))
    c("Carve and search", "the box says what will be read after another "
      "exhibit is chosen",
      lambda: (seen["scanBoxes"]["other"][:2] == ["Whole image"] * 2
               and "(blank)" not in seen["scanBoxes"]["other"],
               seen["scanBoxes"]["other"]))
    c("Carve and search", "the volume on show is the one offered",
      lambda: (len(set(seen["scanBoxes"]["same"])) == 1
               and seen["scanBoxes"]["same"][0] not in ("(blank)",
                                                        "Whole image"),
               seen["scanBoxes"]["same"]))
    c("Every screen", "no name or value on the disk runs as code",
      lambda: (seen["pwned"] is False and not seen["images_x"], seen["pwned"]))
    c("Every screen", "no error on the page", lambda: (not seen["errors"],
                                                       seen["errors"]))

    # Preview and viewers
    c("Preview", "a long text says that it is cut",
      lambda: has(seen["long"], "Only the first 20,000 of"))
    c("Preview", "text in UTF-16 is read as text",
      lambda: has(seen["wide"], "name=été A", "a log of disk A"))
    c("Preview", "UTF-16 is found among the strings of a file",
      lambda: has(seen["wide"], "Windows text A", "plain text"))
    c("Crypto", "a seed phrase is found, at its place in the file",
      lambda: has(seen["wallets"], "legal … yellow (12 words)", "0x0000001E",
                  "/seed.txt"))
    c("Crypto", "the page says how much was read",
      lambda: has(seen["wallets"], "files were read.", "Not looked in:"))
    c("Preview", "the strings of a file say that there are more",
      lambda: has(seen["noise"], "Only the first 200 runs"))
    c("Database", "a whole number past 2^53 keeps its digits",
      lambda: has(seen["sqlite"], str(BIG)))
    c("Database", "1.0 in a REAL column stays 1.0",
      lambda: (seen["sqliteRow1"][2] == "1.0", seen["sqliteRow1"]))
    c("Database", "no value is not shown like an empty text",
      lambda: (seen["sqliteRow1"][3] != seen["sqliteRow2"][3],
               [seen["sqliteRow1"][3], seen["sqliteRow2"][3]]))
    c("Database", "a table with more rows than shown says so",
      lambda: has(seen["sqliteNote"], "Only the first 5,000 rows"))
    c("ZIP", "a file in a ZIP on a partition can be opened",
      lambda: has(seen["zip"][0], "first note on disk A"))
    c("ZIP", "the second of two files with one name opens as itself",
      lambda: has(seen["zip"][1], "second note on disk A"))
    c("Event log", "the time names its zone",
      lambda: has(seen["evtx"], "2024-01-15 10:20:30 UTC"))

    # Inspector
    c("Inspector", "the camera's serial number is shown exactly",
      lambda: has(seen["photo"], SERIAL))
    c("Inspector", "the time the record last changed is shown",
      lambda: has(seen["photo"], "Record changed"))
    c("Inspector", "a deleted ext4 file is not said to be in an MFT record",
      lambda: lacks(seen["gone"], "MFT record"))
    c("Inspector", "the time of deletion is shown",
      lambda: has(seen["gone"], "Deleted"))
    c("Inspector", "a click on a data run shows the bytes there",
      lambda: (seen["runBytes"] == a["/long.txt"]["start"], seen["runBytes"]))
    c("Inspector", "copied bytes are the file's",
      lambda: (seen["copied"] == a["/letter.txt"]["start"], seen["copied"]))

    # Artefacts
    c("Mail", "the date says its zone, and the message time is right",
      lambda: has(seen["mail"], "2024-01-14 21:00:00 UTC"))
    c("Mail", "a long message says that it is cut",
      lambda: has(seen["mailLong"], "Only the first 20,000 of"))
    c("Browsers", "cookies are not hidden behind \"no history\"",
      lambda: has(seen["browser"], "1 cookies"))
    c("Browsers", "a database that could not be read is named",
      lambda: has(seen["browser"], "Web Data"))
    c("Browsers", "Safari's visits, with one that was deleted",
      lambda: has(seen["browser"], "2021-02-12 00:39:21.5",
                  "https://example.com/1", "Page 8", "Safari · deleted"))
    c("Browsers", "what Safari says of deleted history",
      lambda: has(seen["browser"], "the history of all addresses was deleted"))
    c("Browsers", "files of Safari's that are not read are named",
      lambda: has(seen["browser"], "Safari/Bookmarks.plist"))
    c("Browsers", "Safari's downloads",
      lambda: has(seen["safariDownloads"], "~/Downloads/A.dmg",
                  "2024-05-06 07:08:00 UTC", "not finished: 5 of 9 bytes"))
    c("Messages", "a message, its time and who sent it",
      lambda: has(seen["messages"], "message 8 of many",
                  "2024-01-15 08:34:40", test_applemessages.A))
    c("Messages", "what an edited message said before",
      lambda: has(seen["messages"], "one", "two", "Trip"))
    c("Messages", "a deleted message, and that its number is not there",
      lambda: has(seen["messages"], "message 3 of many", "can be incomplete or wrong", "1 to 11, 1 are not there (3)"))
    c("App usage", "one stay in front, from when to when",
      lambda: has(seen["appusage"], "2024-01-15 08:26:40",
                  "2024-01-15 08:26:45", "Biome App.InFocus"))
    c("App usage", "a web page, and an app that was removed",
      lambda: has(seen["appusage"], "https://x.nz/", "app removed"))
    c("App usage", "records the system wiped are counted",
      lambda: has(seen["appusage"], "1 record(s) were deleted by the system"))
    c("App usage", "the kinds that are not shown are counted",
      lambda: has(seen["appusage"], "2 other kinds of record"))
    c("Startup programs", "a launch daemon, its command and when it starts",
      lambda: has(seen["autostart"], "nz.test.daemon", "/opt/tool -x",
                  "when the Mac starts", "every 60 s"))
    c("Startup programs", "whether it is on, as each of the lists has it",
      lambda: has(seen["autostart"], "Turned off in launchd",
                  "enabled, allowed, user was not notified", "Example Inc"))
    c("Startup programs", "what is not read is named",
      lambda: has(seen["autostart"], "/private/var/at/tabs/root"))
    c("Prefetch", "each recorded run is shown",
      lambda: has(seen["prefetch"], "2024-03-02 05:00:00 UTC",
                  "2024-02-01 04:00:00 UTC"))
    c("Prefetch", "a file that could not be read is counted",
      lambda: has(seen["prefetch"], "1 prefetch file(s) could not be read"))

    # Those lists in the report, the timeline and a file
    lists, line = seen["lists"], seen["listTimeline"]
    c("Lists", "the exported mail has the times and the text of the mail",
      lambda: rows_of(lists["mail"]["saved"], ["date", "date_raw", "subject"],
                      [["2024-01-14T21:00:00Z",
                        "Mon, 15 Jan 2024 10:00:00 +1300", "hello A %d" % n]
                       for n in range(2)]))
    c("Lists", "the exported prefetch file has every run and its file",
      lambda: rows_of(
          lists["prefetch"]["saved"],
          ["run_times", "run_count", "source_file"],
          [["2024-03-02T05:00:00Z; 2024-02-01T04:00:00Z", "2",
            "/Windows/Prefetch/TOOL.EXE-11111111.pf"]]))
    c("Lists", "the exported event has its time, number and log",
      lambda: rows_of(lists["evtx"]["saved"],
                      ["time", "event_id", "provider", "source_file"],
                      [["2024-01-15T10:20:30Z", "4624", "Test-Provider",
                        "/log.evtx"]]))
    c("Lists", "the exported message has its time and sender, and one that "
      "was recovered says so",
      lambda: every(has_row(lists["messages"]["saved"], {
          "at": "2024-01-15T08:34:40.123456Z", "body": "message 8 of many",
          "from": "'+6421000001"}),
                    has_row(lists["messages"]["saved"], {
                        "body": "message 3 of many"}, "can be wrong")))
    c("Lists", "the exported app usage has the time in front and the record",
      lambda: has_row(lists["appusage"]["saved"], {
          "started": "2024-01-15T08:26:40Z", "end": "2024-01-15T08:26:45Z"},
                      "Biome App.InFocus"))
    c("Lists", "the exported startup program has its command and settings",
      lambda: has_row(lists["autostart"]["saved"], {
          "command": "/opt/tool -x"}, "when the Mac starts", "every 60 s",
                      "Turned off in launchd"))
    c("Lists", "the row chosen for the report is the one that was ticked",
      lambda: has(lists["prefetch"]["chosen"], "TOOL.EXE",
                  "2024-02-01 04:00:00 UTC", "Tester"))
    c("Report", "the rows chosen are in it, with file and exhibit",
      lambda: has(open(seen["report"], encoding="utf-8").read().split(
          "Audit log</h2>")[0], "hello A", "TOOL.EXE-11111111.pf",
          "2024-02-01 04:00:00 UTC", "/log.evtx", "diskA.img"))
    c("Timeline", "it has each run, mail and event, and says how many",
      lambda: every(has(line["prefetch"], "2024-03-02 05:00:00 UTC",
                        "2024-02-01 04:00:00 UTC", "TOOL.EXE"),
                    has(line["mail"], "2024-01-14 21:00:00 UTC", "hello A 0"),
                    has(line["evtx"], "2024-01-15 10:20:30 UTC", "4624"),
                    has(line["summary"], "2 events from 1 rows")))
    c("Timeline", "file times alone leave those out",
      lambda: lacks(line["files"], "hello A"))
    c("Timeline", "an event from a list is not called a file's own time",
      lambda: every(has(line["inspect"], "Prefetch",
                        "/Windows/Prefetch/TOOL.EXE-11111111.pf"),
                    lacks(line["inspect"], "standard metadata")))

    # Two exhibits at once
    for what, key in (("Timeline", "lateTimeline"), ("Carving", "lateCarve"),
                      ("Search", "lateSearch"), ("Mail", "lateMail")):
        c(what, "one asked for on disk A is not shown as disk B's",
          lambda: (seen[key] is False, seen[key]))
    c("Carving", "what was carved from disk A goes with it",
      lambda: (not seen["carveLeft"], seen["carveLeft"]))
    c("Files by type", "a file on disk B opens from there",
      lambda: has(seen["triageB"], "hidden on disk B"))
    c("Saved searches", "a hit on disk A opens from there",
      lambda: has(seen["savedHit"], "This letter is on disk A"))
    c("Search", "a hit's menu exports the hit's own file",
      lambda: (digest(seen["hitExport"]) == a["/letter.txt"]["sha256"],
               seen["hitExport"]))

    # Marks
    c("Marks", "the time a mark was made names its zone",
      lambda: has(seen["marks"], "UTC"))
    c("Marks", "a place inside a file is not offered as one on the disk",
      lambda: lacks(seen["markMenu"], "Export"))

    # Exports
    c("Export", "a second export from the same place keeps the first",
      lambda: ([os.path.getsize(p) for p in seen["ranges"]] == [100, 200],
               seen["ranges"]))
    c("Export", "one cut short by the end of the disk says so",
      lambda: has(seen["shortToast"], "Only"))
    c("Export", "the manifest has every file with its true hash and exhibit",
      lambda: manifest(seen, truth))

    # Time zone
    c("Time zone", "the folder list follows the zone chosen",
      lambda: has(seen["zoneList"], "2023-07-04 13:02:03 +12:00"))
    c("Time zone", "in summer time too",
      lambda: has(seen["zoneList"], "2024-01-16 11:30:00 +13:00"))
    c("Time zone", "the timeline follows it",
      lambda: has(seen["zoneTimeline"], "+13:00"))
    c("Time zone", "the event log follows it",
      lambda: has(seen["zoneEvtx"], "2024-01-15 23:20:30 +13:00"))

    c("Inspector", "a file opened before the last one was ready stays",
      lambda: (seen["quickInspect"].startswith("letter.txt")
               and seen["quickBytes"].startswith("letter.txt"),
               (seen["quickInspect"][:40], seen["quickBytes"])))

    c("Event log", "logs of Windows XP, which are not read, are named",
      lambda: has(seen["oldLogs"], "/old/SysEvent.Evt"))

    # Compare volumes
    # The dates files were created on are those of making the disks, and may
    # differ too.
    c("Compare", "every changed file of the two disks",
      lambda: ({p for p in a if p != "/gone.txt" and p in b
                and (a[p]["size"], a[p]["modified"])
                != (b[p]["size"], b[p]["modified"])}
               <= set(seen["diffChanged"]), len(seen["diffChanged"])))
    c("Compare", "dates name their zone", lambda: has(seen["diff"], "UTC"))
    c("Compare", "an exhibit added later can be chosen",
      lambda: (seen["diffChoices"] >= 2, seen["diffChoices"]))

    # Verification and the report
    c("Verify", "a mismatch is not shown as verified in the case",
      lambda: has(seen["wrongRow"], "Hash mismatch"))
    c("Verify", "the hash of an image with none stored can be read",
      lambda: has(seen["rawVerify"], hashlib.md5(
          open(truth["disks"]["A"], "rb").read()).hexdigest()))
    c("Image", "the number of sectors of a raw image",
      lambda: lacks(seen["rawPanel"], "Sectors\n0\n"))
    report = lambda: open(seen["report"], encoding="utf-8").read()
    c("Report", "a mismatch says so", lambda: has(report(), "MISMATCH"))
    c("Report", "the hashes computed for each exhibit",
      lambda: has(report(), truth["wrong_md5"], hashlib.md5(
          open(truth["disks"]["A"], "rb").read()).hexdigest()))
    c("Report", "exact sizes", lambda: has(
        report(), format(os.path.getsize(truth["disks"]["A"]), ",")))
    c("Report", "a technique names the file and the exhibit",
      lambda: has(report(), "diskB.img · file /letter.txt"))
    c("Report", "the tagged file's true date, in both zones", lambda: has(
        report(), "2023-07-04 13:02:03 +12:00 &middot; "
                  "2023-07-04 01:02:03 UTC"))
    c("Audit", "says how many entries are not shown",
      lambda: has(seen["audit"], "Only 500 of"))
    c("Audit", "an export names its exhibit",
      lambda: (all("evidence_id" in d or "exhibit" in d
                   for d in seen["auditExports"]) and seen["auditExports"],
               seen["auditExports"][:3]))
    return c.rows


def has_row(saved, values, *said):
    """Whether a row of an exported list has these values, and these words
    anywhere in it."""
    got = exported(saved)
    ok = any(all(r[k] == v for k, v in values.items())
             and all(w in " ".join(map(str, r.values())) for w in said)
             for r in got)
    return ok, "" if ok else "no such row in: %s" % str(got)[:1500]


def exported(saved):
    """The rows of the only CSV file in an exported list."""
    with zipfile.ZipFile(saved) as z:
        name, = [n for n in z.namelist() if n.endswith(".csv")]
        text = z.read(name).decode("utf-8-sig")
    return list(csv.DictReader(io.StringIO(text, newline="")))


def rows_of(saved, columns, want):
    got = [[r[c] for c in columns] for r in exported(saved)]
    return sorted(got) == sorted(want), got


def manifest(seen, truth):
    with open(seen["manifest"], newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    wrong = []
    for side in "AB":
        for path, saved in seen["exported" + side].items():
            if not any(r.get("sha256") == truth[side][path]["sha256"]
                       and "disk%s" % side in " ".join(map(str, r.values()))
                       for r in rows):
                wrong.append((side, path))
    return not wrong and bool(rows), wrong or "%d rows" % len(rows)


def check(out, source, results):
    with open(os.path.join(out, "truth.json"), encoding="utf-8") as f:
        truth = json.load(f)
    work = os.path.join(out, "run")
    shutil.rmtree(work, True)
    os.makedirs(work)
    proc, port = serve(source, work)
    try:
        got = subprocess.run(
            ["node", os.path.join(HERE, "crosscheck_screens.js"), str(port),
             os.path.join(out, "truth.json"), work],
            stdout=subprocess.PIPE, timeout=1500)
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(20)
    if got.returncode:
        sys.exit("the browser run failed")
    seen = json.loads(got.stdout.decode())
    with open(os.path.join(work, "seen.json"), "w", encoding="utf-8") as f:
        json.dump(seen, f, indent=1)
    rows = compare(seen, truth)
    bad = [r for r in rows if not r[2]]
    lines = ["# What is on screen, against the disk", "",
             "%d checks, %d differences." % (len(rows), len(bad)), "",
             "| Screen | What | |", "|---|---|---|"]
    lines += ["| %s | %s | %s |" % (s, w, "agrees" if ok else "**differs**")
              for s, w, ok, _saw in rows]
    for s, w, ok, saw in rows:
        print("%s  %s: %s%s" % ("ok  " if ok else "DIFF", s, w,
                                "" if ok else "\n        " + saw))
    # Why a step gave nothing: its checks above fail without saying so.
    for step, why in seen.get("problems", {}).items():
        print("      step %s: %s" % (step, why))
    print(lines[2])
    if results:
        with open(results, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("do", choices=("make", "check"))
    ap.add_argument("folder")
    ap.add_argument("--source", default=os.path.dirname(HERE))
    ap.add_argument("--results")
    args = ap.parse_args()
    folder = os.path.abspath(args.folder)
    if args.do == "make":
        return make(folder)
    return check(folder, args.source, args.results)


if __name__ == "__main__":
    sys.exit(main())
