"""Check what Strata reads from the shadow copies of a volume against what
Windows itself read from them: the sample made by
tests/knownstate/shadowcopies.ps1 on a throwaway Windows 11 machine (see
tests/knownstate/README.md).

For each shadow copy: it is listed, with its ids, time, machine and kind; the
whole volume as it was, block by block, is what Windows read; and every file
is there with its times and content. One that was deleted is not
listed. The volume as it is now is checked too.

    python tests/crosscheck_knownshadow.py --sample DIR

Two kinds of block are counted apart:

- Those that Windows itself read differently later (its own storage of the
  shadow copies). The sample names them.
- In the newest shadow copy, blocks that were unused when it was made. Strata
  gives zeros. Windows gives what is there now, or leaves whatever its reader's
  memory held before. They must belong to no file but Windows' own storage.
"""

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, filesearch, volume, vss  # noqa: E402
from engine.fs import ntfs  # noqa: E402
from crosscheck_knownstate import Check  # noqa: E402

STORAGE = "/System Volume Information/"
FLAGS = {"Persistent": "persistent", "ClientAccessible": "client accessible",
         "NoAutoRelease": "no auto release", "NoWriters": "no writers",
         "Transportable": "transportable", "Differential": "differential",
         "HardwareAssisted": "hardware assisted", "Plex": "plex",
         "NotSurfaced": "not surfaced", "Imported": "imported",
         "ExposedLocally": "exposed locally",
         "ExposedRemotely": "exposed remotely"}


def bare(guid):
    return guid.strip("{}").lower()


def check_files(c, area, fs, want, times):
    """Every file Windows listed, and no other outside its own storage.
    Returns the entries, by path."""
    have = {}
    for e in filesearch.collect(fs, fs.root_node, path="/"):
        if not e.get("deleted"):
            have[e["path"]] = e
    for w in want:
        e = have.get(w["path"])
        if not c(area, w["path"], e is not None, "not found"):
            continue
        c(area, w["path"] + ": folder or file",
          bool(e.get("is_dir")) == w["dir"], "%r" % e.get("is_dir"))
        for key in times:
            c(area, "%s: %s" % (w["path"], key),
              e[key] == vss.filetime(w[key]),
              "Strata %r, Windows %r" % (e[key], vss.filetime(w[key])))
        if not w["dir"]:
            data = fs.read_file(e) if e.get("size") else b""
            c(area, w["path"] + ": content", len(data) == w["size"] and
              hashlib.sha256(data).hexdigest() == w["sha256"],
              "%d bytes, Windows %d" % (len(data), w["size"]))
    known = {w["path"] for w in want}
    extra = [p for p, e in have.items() if p not in known and not
             e.get("system") and not p.startswith("/$") and not
             (p + "/").startswith(STORAGE)]
    c(area, "nothing more is listed", not extra, "%r" % extra)
    return have


def owners(fs, entries, size):
    """{block: a file with bytes in it}, but for Windows' own storage."""
    out = {}
    for path, e in entries.items():
        if path.startswith(STORAGE) or e.get("is_dir"):
            continue
        for r in fs.stat(e).get("runs") or []:
            if r.get("offset") is not None and r.get("length"):
                for b in range(r["offset"] // size,
                               (r["offset"] + r["length"] - 1) // size + 1):
                    out[b] = path
    return out


def check_copy(c, sample, t, w, src, report, newest):
    area = "shadow copy %d" % w["number"]
    index = next((i for i, s in enumerate(report["snapshots"])
                  if s.get("copy_id") == bare(w["id"])), None)
    if not c(area, "listed", index is not None, "not found"):
        return
    s = report["snapshots"][index]
    c(area, "set", s["copy_set_id"] == bare(w["set_id"]), s["copy_set_id"])
    c(area, "made", s["created_at"] == vss.filetime(w["created_filetime"]),
      "Strata %r, Windows %r" % (s["created_at"], w["created"]))
    for key in ("originating_machine", "service_machine"):
        c(area, key, s[key] == w[key], "%r" % s[key])
    names = set(s["attribute_flag_names"])
    want = {FLAGS[k] for k in FLAGS if w[k]}
    c(area, "attributes", names == want, "Strata %r, Windows %r" % (
        sorted(names), sorted(want)))
    reader = vss.open_snapshot(src, index)
    fs = ntfs.open_fs(reader)
    entries = check_files(c, area, fs, w["files"],
                          ("created", "modified", "accessed"))

    size = t["block"]
    with open(os.path.join(sample, "raw-%d.sha256" % w["number"]),
              "rb") as f:
        raw = f.read()
    c(area, "blocks", len(raw) // 32 == -(-w["raw_size"] // size),
      "%d" % (len(raw) // 32))
    again = set()
    for r in (t.get("again_raw") or {}).get(str(w["number"])) or []:
        lo, _, hi = r.partition("-")
        again.update(range(int(lo), int(hi or lo) + 1))
    changed, unused, bad = [], [], []
    zeros = bytes(size)
    for b in range(len(raw) // 32):
        data = reader.read_at(b * size, size)
        if hashlib.sha256(data).digest() == raw[b * 32:b * 32 + 32]:
            continue
        (changed if b in again else
         unused if newest and data == zeros else bad).append(b)
    c(area, "every other block of the volume", not bad,
      "%d differ: %r" % (len(bad), bad[:20]))
    used = owners(fs, entries, size)
    theirs = [(b, used[b]) for b in changed + unused if b in used]
    c(area, "blocks counted apart are in no file", not theirs,
      "%r" % theirs[:20])
    c.note(area, "blocks", "%d agree, %d that Windows itself read "
           "differently later, %d unused ones given as zeros" % (
               len(raw) // 32 - len(changed) - len(unused) - len(bad),
               len(changed), len(unused)))


def check_sample(sample):
    with open(os.path.join(sample, "shadow.json"),
              encoding="utf-8-sig") as f:
        t = json.load(f)
    c = Check()
    img = ewf.open_image(os.path.join(sample, "shadow.vhd"))
    part = next(p for p in volume.scan(img)["partitions"]
                if p["offset"] == t["partition"])
    c("volume", "size", part["size"] == t["size"], "%r" % part["size"])
    src = ewf.OffsetReader(img, part["offset"], part["size"])
    report = vss.snapshots(src)
    kept = [s for s in t["snapshots"] if not s["deleted"]]
    c("volume", "nothing is wrong", not report["findings"],
      "%r" % report["findings"])
    c("volume", "shadow copies, newest first",
      [s.get("copy_id") for s in report["snapshots"]] ==
      [bare(s["id"]) for s in reversed(kept)],
      "%r" % [s.get("copy_id") for s in report["snapshots"]])
    check_files(c, "volume now", ntfs.open_fs(src), t["live"],
                ("created", "modified"))     # reading them set the third
    for w in kept:
        check_copy(c, sample, t, w, src, report, w is kept[-1])
    return c


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--sample", required=True)
    args = ap.parse_args(argv)
    c = check_sample(args.sample)
    for area, item, ok, detail in c.rows:
        if ok is None:
            print("%s: %s: %s" % (area, item, detail))
    for area, item, _, detail in c.failed:
        print("DIFFERS %s: %s: %s" % (area, item, detail))
    print("%d checks agree, %d differ" % (
        sum(1 for r in c.rows if r[2]), len(c.failed)))
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
