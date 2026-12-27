"""What a Windows computer keeps on its use: the last run of each program,
the use of the camera and microphone, PowerShell's history and Defender's
detections."""

import os
import sqlite3
import struct
import sys
import tempfile
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import bam, capability, defender, pshistory, sqlitedb  # noqa: E402
import test_windows_folders                                      # noqa: E402
from test_windows_folders import NEW, OLD, Asked                 # noqa: E402

SID = "S-1-5-21-1-2-3-1001"
TIME = 132891778069120000               # 2022-02-12T22:16:46.912Z
SAID = "2022-02-12T22:16:46.912000Z"
EXE = "\\Device\\HarddiskVolume3\\a.exe"


def last_run(when, app=0):
    return struct.pack("<QQII", when, 0, app, 2)


def system(place="bam\\State\\UserSettings", current=1, **programs):
    return Asked({
        "Select": {"Current": (current, struct.pack("<I", current))},
        "ControlSet%03d\\Services\\%s\\%s" % (current, place, SID): dict(
            {"Version": (1, b"\1\0\0\0"),
             "SequenceNumber": (9, b"\x09\0\0\0")},
            **(programs or {EXE: last_run(TIME)}))})


def names(sid=SID, folder="C:\\Users\\Ann"):
    return Asked({"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + sid:
                  {"ProfileImagePath": folder}})


class LastRuns(unittest.TestCase):

    def test_each_place_and_moderator(self):
        for place, moderator in (("bam\\State\\UserSettings", "BAM"),
                                 ("bam\\UserSettings", "BAM"),
                                 ("dam\\UserSettings", "DAM")):
            self.assertEqual(bam.from_system(system(place)), [{
                "user_id": SID, "program": EXE, "package": False,
                "last_run": SAID, "moderator": moderator}])

    def test_the_latest_first_and_apps(self):
        got = bam.from_system(system(
            old=last_run(TIME - 10 ** 7), App_x=last_run(TIME, 1)))
        self.assertEqual([(r["program"], r["package"]) for r in got],
                         [("App_x", True), ("old", False)])

    def test_the_control_set_in_use(self):
        self.assertEqual(len(bam.from_system(system(current=2))), 1)


def store(**uses):
    base = "Software\\" + capability.STORE + "\\"
    return Asked({base + k.replace("__", "\\"): {
        n: (v, struct.pack("<Q", v) if isinstance(v, int) else v)
        for n, v in vals.items()} for k, vals in uses.items()})


class Capabilities(unittest.TestCase):

    def test_registry(self):
        got = capability.from_hive(store(**{
            "webcam": {"Value": "Allow"},
            "webcam__App_x": {"Value": "Deny"},
            "microphone__NonPackaged": {"Value": "Allow"},
            "microphone__NonPackaged__C:#a#b.exe": {
                "LastUsedTimeStart": TIME, "LastUsedTimeStop": 0}}))
        self.assertEqual([(r["what"], r["program"], r["package"],
                           r["started"], r["stopped"], r["in_use"],
                           r["permission"]) for r in got], [
            ("camera", "App_x", True, None, None, False, "Deny"),
            ("microphone", "C:\\a\\b.exe", False, SAID, None, True, None)])

    def database(self):
        path = os.path.join(tempfile.mkdtemp(), "c.db")
        con = sqlite3.connect(path)
        for table in ("Capabilities", "PackageFamilyNames",
                      "BinaryFullPaths", "Users"):
            con.execute("CREATE TABLE %s (ID INTEGER PRIMARY KEY NOT NULL, "
                        "StringValue TEXT NOT NULL)" % table)
        con.execute("INSERT INTO Capabilities VALUES (4, 'webcam')")
        con.execute("INSERT INTO PackageFamilyNames VALUES (2, 'App_x')")
        con.execute("INSERT INTO BinaryFullPaths VALUES (3, 'C:\\a.exe')")
        con.execute("INSERT INTO Users VALUES (1, ?)", (SID,))
        for table, column in (("PackagedUsageHistory", "PackageFamilyName"),
                              ("NonPackagedUsageHistory", "BinaryFullPath")):
            con.execute(
                "CREATE TABLE %s (ID INTEGER PRIMARY KEY, LastUsedTimeStart "
                "INTEGER, LastUsedTimeStop INTEGER, AccessBlocked INTEGER, "
                "Capability INTEGER, %s INTEGER, UserSid INTEGER)"
                % (table, column))
        con.execute("INSERT INTO PackagedUsageHistory VALUES "
                    "(1, ?, ?, 0, 4, 2, 1)", (TIME, TIME + 10 ** 7))
        con.execute("INSERT INTO NonPackagedUsageHistory VALUES "
                    "(1, ?, ?, 1, 4, 3, 1)", (TIME, TIME))
        con.commit()
        con.close()
        with open(path, "rb") as f:
            return f.read()

    def test_database(self):
        got = capability.from_database(sqlitedb.open_db(self.database()))
        self.assertEqual([(r["what"], r["program"], r["package"],
                           r["started"], r["stopped"], r["blocked"],
                           r["user_id"]) for r in got], [
            ("camera", "App_x", True, SAID, "2022-02-12T22:16:47.912000Z",
             False, SID),
            ("camera", "C:\\a.exe", False, SAID, SAID, True, SID)])


class History(unittest.TestCase):

    def test_commands(self):
        self.assertEqual(pshistory.commands(
            "a\r\nif (1) {`\r\n  b`\r\n}\r\n\r\né\n".encode()),
            ["a", "if (1) {\n  b\n}", "é"])
        self.assertEqual(pshistory.commands(b"\xef\xbb\xbfa\n"), ["a"])
        self.assertEqual(pshistory.commands(b"cut`"), ["cut"])
        self.assertEqual(pshistory.commands(b""), [])

    def test_wanted(self):
        at = "/Users/A/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/"
        self.assertTrue(pshistory.wanted(at + "ConsoleHost_history.txt"))
        self.assertTrue(pshistory.wanted(
            at + "Visual Studio Code Host_history.txt"))
        self.assertFalse(pshistory.wanted("/Users/A/my_history.txt"))


def item(kind, value):
    if kind == defender.TEXT:
        raw = (value + "\0").encode("utf-16-le")
    elif kind == defender.GUID:
        raw = uuid.UUID(value).bytes_le
    elif kind == defender.BAG:
        raw = value
    else:
        raw = struct.pack("<Q" if kind in (defender.ID, defender.TIME)
                          else "<I", value)
    return struct.pack("<II", len(raw), kind) + raw \
        + bytes(-len(raw) % 8)


def kept(**values):
    out = b""
    for name, v in values.items():
        key = ("ThreatTracking" + name + "\0").encode("utf-16-le")
        out += struct.pack("<I", len(key)) + key
        if isinstance(v, str):
            raw = (v + "\0").encode("utf-16-le")
            out += struct.pack("<II", 6, len(raw)) + raw
        elif isinstance(v, bool):
            out += struct.pack("<IB", 5, v)
        else:
            out += struct.pack("<IQ", 4, v)
    return struct.pack("<IIIIII", 1, 0x14, len(out), 0, 0, len(out)) + out


def detection(status=3, resources=2, held="8003ABB1-0000-0000-8AB5-6BCB38208EB3"):
    """A detection as Defender lays it out, with values of its own."""
    n, t, g, w = (defender.NUMBER, defender.TEXT, defender.GUID,
                  defender.TIME)
    rows = [(defender.ID, 2147724209),
            (g, "b54fea6b-2a04-4416-8154-d17d6eb11b8f"),
            (t, "Magic.Version:1.2"), (t, "Trojan:X/Y.A"), (n, 0), (n, 5),
            (n, 37), (n, 93), (n, 4), (n, status), (n, 2), (n, 2), (n, 6),
            (n, resources)]
    for i in range(resources):
        rows += [(t, "Magic.Version:1.2"), (t, "file"),
                 (t, "C:\\%d.vbs" % i), (n, 1), (n, 1),
                 (defender.BAG, b"" if i else kept(
                     MD5="aa", IsEsuSig=False, Size=99712,
                     Sha256="cc", StartTime=TIME))]
    rows += [(w, TIME + 30), (defender.STATUS, 0), (n, 0), (g, held), (n, 1),
             (n, 2), (t, "PC\\Ann"), (n, 3), (t, "C:\\p.exe"), (n, 3), (n, 1),
             (n, 0), (w, TIME), (n, 0), (w, TIME + 30), (n, 0),
             (defender.INT, 0), (n, 0), (t, "NT AUTHORITY\\SYSTEM"), (n, 0),
             (n, 0), (defender.INT, 0), (n, 0), (n, 0), (n, 0), (n, 1)]
    return rows


def written(rows):
    return b"".join(item(*r) for r in rows)


class Detections(unittest.TestCase):

    def test_a_detection(self):
        got = defender.parse(written(detection()))
        self.assertEqual(got, {
            "threat_id": 2147724209, "threat": "Trojan:X/Y.A",
            "detection_id": "B54FEA6B-2A04-4416-8154-D17D6EB11B8F",
            "severity": "severe", "category": "trojan dropper",
            "status": "quarantined", "resources": [
                {"type": "file", "path": "C:\\0.vbs", "md5": "aa",
                 "sha256": "cc", "size": 99712, "started": SAID},
                {"type": "file", "path": "C:\\1.vbs"}],
            "changed": "2022-02-12T22:16:46.912003Z", "error": None,
            "found_by": "a signature", "execution": "blocked from running",
            "quarantine": "8003ABB1-0000-0000-8AB5-6BCB38208EB3",
            "state": "finished", "user": "PC\\Ann",
            "source": "real-time protection", "process": "C:\\p.exe",
            "origin": "local machine", "detected": SAID,
            "dealt_with": "2022-02-12T22:16:46.912003Z",
            "dealt_with_by": "NT AUTHORITY\\SYSTEM"})

    def test_what_is_not_known_is_shown_as_its_number(self):
        got = defender.parse(written(detection(status=77, resources=0,
                                               held=str(uuid.UUID(int=0)))))
        self.assertEqual((got["status"], got["quarantine"]), ("77", None))

    def test_another_layout_is_read_in_part(self):
        rows = detection()
        rows.insert(30, (defender.NUMBER, 7))
        got = defender.parse(written(rows))
        self.assertIn("partial", got)
        self.assertEqual(got["status"], "quarantined")
        self.assertNotIn("detected", got)

    def test_cut_short(self):
        got = defender.parse(written(detection())[:-300])
        self.assertIn("partial", got)
        self.assertEqual(got["threat"], "Trojan:X/Y.A")

    def test_not_a_detection(self):
        for data in (b"", b"MZ" + bytes(500), bytes(4096)):
            with self.assertRaises(defender.Unreadable):
                defender.parse(data)

    def test_any_damage_is_told_or_read(self):
        data = written(detection())
        for at in range(0, len(data), 3):
            hurt = bytearray(data)
            hurt[at] ^= 0xFF
            try:
                defender.parse(bytes(hurt))
            except defender.Unreadable:
                pass


class Screens(unittest.TestCase):

    ask = test_windows_folders.TwoWindows.ask

    HISTORY = "/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/" \
        "ConsoleHost_history.txt"
    DETECTED = "/ProgramData/Microsoft/Windows Defender/Scans/History/" \
        "Service/DetectionHistory/02/B54FEA6B-2A04-4416-8154-D17D6EB11B8F"

    def test_last_runs_of_both(self):
        got = self.ask("bam", {}, {
            NEW + "/System32/config/SYSTEM": system(),
            NEW + "/System32/config/SOFTWARE": names(),
            OLD + "/System32/config/SYSTEM": system(old=last_run(5)),
            OLD + "/System32/config/SOFTWARE": names(folder="C:\\Users\\Bo")})
        self.assertEqual([(r["program"], r["user"], r["windows"])
                          for r in got["items"]],
                         [(EXE, "Ann", NEW), ("old", "Bo", OLD)])
        self.assertTrue(got["items"][0]["entry"]["path"].endswith("SYSTEM"))

    def test_use_by_each_user(self):
        use = {"webcam__App_x": {"LastUsedTimeStart": TIME,
                                 "LastUsedTimeStop": TIME}}
        got = self.ask("access", {}, {
            NEW + "/System32/config/SOFTWARE": names(),
            OLD + "/System32/config/SOFTWARE": names(),
            "/Users/Ann/NTUSER.DAT": store(**use),
            "/Windows.old/Users/Bo/NTUSER.DAT": store(**use),
            "/Users/Cy/NTUSER.DAT": None})
        self.assertEqual(sorted((r["user"], r["windows"])
                                for r in got["items"]),
                         [("Ann", NEW), ("Bo", OLD)])
        self.assertTrue(any("/Users/Cy/NTUSER.DAT" in f
                            for f in got["findings"]))

    def test_powershell(self):
        got = self.ask("powershell", {
            "/Users/Ann" + self.HISTORY: b"a\r\nb\r\n",
            "/Users/Bo" + self.HISTORY: b""}, {})
        self.assertEqual(sorted((f["user"], f["host"], f["count"])
                                for f in got["files"]),
                         [("Ann", "ConsoleHost", 2), ("Bo", "ConsoleHost", 0)])
        self.assertEqual([(i["command"], i["number"],
                           got["files"][i["file"]]["user"])
                          for i in got["items"]],
                         [("a", 1, "Ann"), ("b", 2, "Ann")])

    def test_detections(self):
        got = self.ask("defender", {
            self.DETECTED: written(detection()),
            self.DETECTED[:-1] + "0": b"\1" * 64}, {})
        self.assertEqual([r["threat"] for r in got["items"]],
                         ["Trojan:X/Y.A"])
        self.assertEqual(len(got["findings"]), 1)
        self.assertIn("could not be read as a detection", got["findings"][0])


if __name__ == "__main__":
    unittest.main()
