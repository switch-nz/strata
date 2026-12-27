"""The timeline an examiner sees, against The Sleuth Kit's.

    python tests/crosscheck_timeline.py                 the published images
                                                        of crosscheck_public.json
    python tests/crosscheck_timeline.py --public 'nps*' some of them
    python tests/crosscheck_timeline.py IMAGE...        other images

Strata is started as an examiner starts it, the image opened, the timeline of
each NTFS volume built and read page by page through the server, so what is
compared is what the screen gets and not what a reader inside Strata returns.
The Sleuth Kit's `fls -r -p -m` gives the same volume's names and times.

Every time of every name both list is compared to the second, from both of
NTFS's places for them. The Sleuth Kit gives a file with several names (hard
links) the $FILE_NAME times of one of them under all, so for those Dissect
(pip install dissect.ntfs) reads each name's own from the file table, and
`istat` those kept outside it. The rows of the pages must also be in order of time,
add up to the count the server gives, and agree with its bars.

Names are printed only for published images, or with --names. Exits 1 on any
difference."""

import argparse
import collections
import datetime
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [ROOT, HERE]

import crosscheck_public as public                            # noqa: E402

SHOWN = 10

ACTIONS = ("accessed", "modified", "MFT record changed", "created")
FN = " ($FILE_NAME)"
GONE = re.compile(r" \(deleted(-realloc)?\)$")
# What The Sleuth Kit makes of a time that was never set, besides 0.
UNSET = (0, 3373865674)
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


class Server:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="strata-crosscheck-")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.base = "http://127.0.0.1:%d" % port
        self.log = open(os.path.join(self.tmp, "log"), "w")
        self.proc = subprocess.Popen(
            [sys.executable, "run.py", "--port", str(port), "--examiner",
             "check"], cwd=ROOT, stdout=self.log, stderr=self.log,
            env=dict(os.environ,
                     STRATA_CONFIG_DIR=os.path.join(self.tmp, "cfg")))
        for _ in range(100):
            try:
                self.call("/api/version")
                return
            except OSError:
                time.sleep(0.2)
        raise SystemExit("Strata did not start")

    def call(self, path, body=None):
        req = urllib.request.Request(
            self.base + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.loads(r.read())

    def task(self, path, body):
        t = self.call(path, body)
        while True:
            got = self.call("/api/task?id=" + t["id"])
            if got["state"] != "running":
                break
            time.sleep(0.5)
        if got["state"] != "done":
            raise SystemExit("%s: %s" % (path, got.get("error") or got))
        return got["result"]

    def close(self):
        self.proc.terminate()
        self.proc.wait()
        self.log.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


def strata(server, offset, faults):
    """{(path, place): {action: {second}}} and the paths marked deleted."""
    built = server.task("/api/timeline", {"part": offset})
    key = built["key"]
    out = collections.defaultdict(lambda: collections.defaultdict(set))
    gone, rows, last, cursor = set(), 0, None, None
    while True:
        url = "/api/timeline/page?key=%s&limit=2000" % key
        if cursor is not None:
            url += "&cursor=" + urllib.request.quote(json.dumps(cursor))
        got = server.call(url)
        for r in got["rows"]:
            t = datetime.datetime.fromisoformat(
                r["time"].replace("Z", "+00:00"))
            if t.tzinfo is None:
                t = t.replace(tzinfo=datetime.timezone.utc)
            if last is not None and t < last:
                faults["order"].append(r["path"])
            last = t
            second = (t - EPOCH) // datetime.timedelta(seconds=1)
            place = "fn" if r["source"] == "$FILE_NAME" else "si"
            out[r["path"], place][r["action"]].add(second)
            if r["deleted"]:
                gone.add(r["path"])
        rows += len(got["rows"])
        cursor = got["cursor"]
        if got["done"]:
            break
    bars = server.call("/api/timeline/histogram?key=%s" % key)
    counted = sum(b["count"] if isinstance(b, dict) else b
                  for b in bars["bins"]) + bars["before"] + bars["after"]
    if not rows == built["count"] == counted:
        faults["count"].append("%d rows, %d built, %d in the bars"
                               % (rows, built["count"], counted))
    return out, gone, built


def own_times(image, offset, names, folders):
    """What Dissect reads from the file table: {path: {action: {second}}} for
    each of `names`, {path: record number}, by the name's own $FILE_NAME."""
    from dissect.ntfs import NTFS
    table = subprocess.run(["icat", "-f", "ntfs", "-o", str(offset // 512), image, "0"],
                           stdout=subprocess.PIPE, check=True).stdout
    mft = NTFS(mft=io.BytesIO(table)).mft
    out = {}
    for path, number in names.items():
        folder, name = path.rsplit("/", 1)
        for a in mft.get(number).attributes.FILE_NAME:
            ref = a.attr.ParentDirectory
            parent = ref.SegmentNumberLowPart | ref.SegmentNumberHighPart << 32
            if a.file_name == name and parent == folders.get(folder):
                times = (a.last_access_time_ns, a.last_modification_time_ns,
                         a.last_change_time_ns, a.creation_time_ns)
                out[path] = {k: {t // 10 ** 9}
                             for k, t in zip(ACTIONS, times)}
                break
        else:
            times = istat_times(image, offset, number)
            out[path] = times[folders[folder], name]
    return out


def istat_times(image, offset, number):
    """{(folder's record number, name): {action: {second}}} from istat."""
    text = subprocess.run(["istat", "-f", "ntfs", "-z", "UTC", "-o", str(offset // 512),
                           image, str(number)], stdout=subprocess.PIPE,
                          check=True).stdout.decode("utf-8", "replace")
    out = {}
    for m in re.finditer(r"^Name: (.*)\nParent MFT Entry: (\d+).*\n.*\n"
                         r"Created:\t(.*)\nFile Modified:\t(.*)\n"
                         r"MFT Modified:\t(.*)\nAccessed:\t(.*)$", text, re.M):
        born, modified, changed, accessed = (
            {int(datetime.datetime.strptime(t[:19] + " +0000",
                                            "%Y-%m-%d %H:%M:%S %z")
                 .timestamp())} for t in m.groups()[2:])
        out[int(m[2]), m[1]] = dict(zip(ACTIONS, (accessed, modified, changed,
                                                  born)))
    return out


def sleuthkit(image, offset):
    body = subprocess.run(
        ["fls", "-f", "ntfs", "-r", "-p", "-m", "", "-o", str(offset // 512), image],
        stdout=subprocess.PIPE, check=True).stdout
    out = collections.defaultdict(lambda: collections.defaultdict(set))
    gone, names, folders, streams = set(), {}, {"": 5}, []
    for line in body.decode("utf-8", "replace").splitlines():
        f = line.split("|")
        path, times = "|".join(f[1:-9]), f[-4:]
        m = GONE.search(path)
        if m:
            path = path[:m.start()]
        place = "fn" if path.endswith(FN) else "si"
        if place == "fn":
            path = path[:-len(FN)]
        if m:
            gone.add(path)
        elif place == "si" and ":" not in path:
            names.setdefault(path, int(f[-9].split("-")[0]))
            if f[-8].startswith("d/d"):
                folders[path] = names[path]
        elif place == "si" and ":" in path:
            # Listed by its streams alone, as $UsnJrnl is.
            streams.append((path.rsplit(":", 1)[0], times))
        for action, t in zip(ACTIONS, times):
            if int(t) not in UNSET:
                out[path, place][action].add(int(t))
    for path, times in streams:
        if (path, "si") not in out:
            out[path, "si"].update((a, {int(t)}) for a, t in
                                   zip(ACTIONS, times) if int(t))
    count = collections.Counter(names.values())
    linked = {p: n for p, n in names.items() if count[n] > 1}
    for path, times in own_times(image, offset, linked, folders).items():
        out[path, "fn"] = times
    return out, gone, len(linked)


def compare(server, image, offset, names):
    """The differences in the timeline of the volume at `offset`."""
    faults = collections.defaultdict(list)
    ref, ref_gone, linked = sleuthkit(image, offset)
    ours, our_gone, built = strata(server, offset, faults)
    same = 0
    for key in ref:
        if key[0] in ref_gone or key[0] in our_gone:
            continue
        if key not in ours:
            # A name with a colon is a second stream of a file already listed,
            # and one that is a dot the folder itself.
            if ":" not in key[0] and not key[0].endswith("/.") \
                    and not key[0].startswith("/$OrphanFiles"):
                faults["only The Sleuth Kit"].append(key)
            continue
        for action in ACTIONS:
            a, b = ours[key].get(action, set()), ref[key].get(action, set())
            # The Sleuth Kit's times wrap around before 1970.
            if a == b or min(a, default=0) < 0:
                same += len(a)
            else:
                faults["different"].append((key, action, sorted(a), sorted(b)))
    for key in ours:
        if key not in ref and key[0] not in our_gone \
                and not (key[1] == "fn" and (key[0], "si") in ref) \
                and not re.match(r"/<\d+>$", key[0]):
            # Neither a name it gives without its $FILE_NAME times, nor a
            # record that NTFS keeps for itself and has no name.
            faults["only Strata"].append(key)
    print("  volume at %d: %d files, %d events; %d times the same, for %d "
          "names that are hard links too; %s" % (
              offset, built["files"], built["count"], same, linked,
              ", ".join("%s: %d" % (k, len(v)) for k, v in faults.items())
              or "no differences"), flush=True)
    if names:
        for kind, found in faults.items():
            for f in found[:SHOWN]:
                print("    %s: %s" % (kind, ascii(f)))
    return sum(map(len, faults.values()))


def check(server, image, label, names):
    print(label, flush=True)
    case = tempfile.mkdtemp(dir=server.tmp)
    try:
        server.call("/api/open", {"path": os.path.abspath(image),
                                  "case": os.path.join(case, "c.strata")})
    except urllib.error.HTTPError as exc:       # what crosscheck.py reports
        print("  not opened: %s" % ascii(json.load(exc).get("error"))[:200])
        return 0
    parts = server.call("/api/state")["volumes"]["partitions"]
    bad = 0
    for p in parts:
        if p.get("detected") != "NTFS":
            continue
        try:
            bad += compare(server, image, p["offset"], names)
        except subprocess.CalledProcessError:
            print("  volume at %d: The Sleuth Kit does not read it"
                  % p["offset"])
    server.call("/api/case/close", {})
    return bad


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("images", nargs="*")
    ap.add_argument("--public", nargs="*", metavar="PATTERN")
    ap.add_argument("--names", action="store_true")
    ap.add_argument("--cache", default=os.path.join(ROOT, "crosscheck-cache"))
    a = ap.parse_args()
    bad = 0
    server = Server()
    try:
        for path in a.images:
            bad += check(server, path, os.path.basename(path), a.names)
        if a.public is not None or not a.images:
            for image in public.images(a.public):
                if not image.entry.get("unlock"):
                    bad += check(server, public.fetch(image, a.cache),
                                 image.id, True)
    finally:
        server.close()
    print("%d differences" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
