"""Check what Strata reads from UDF volumes against what Windows read from
them: the sample made by tests/knownstate/udf.ps1 on a throwaway Windows 11
machine (see tests/knownstate/README.md). Revision 2.50 keeps its file entries
in a metadata partition, as Blu-ray discs do, which nothing but Windows writes.

For each volume: every file and folder is there, no other is, and its times,
size, content, named streams and places on the disk are what Windows gave. Two
files were deleted: their names are listed in their folders, and what they
held, which Windows left on the disk, without a name in a folder of its own.

    python tests/crosscheck_knownudf.py --sample DIR
"""

import argparse
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, filesearch, volume, vss  # noqa: E402
from engine.fs import ntfs  # noqa: E402
from crosscheck_knownstate import Check  # noqa: E402

TIMES = ("created", "modified", "accessed")


def extents(f, first, size):
    """[(offset in the volume, bytes)] as fsutil wrote them."""
    out = []
    for line in f["extents"]:
        _vcn, count, lcn = (int(x, 16) for x in
                            re.findall("0x[0-9a-fA-F]+", line))
        at, n = first + lcn * size, count * size
        if out and sum(out[-1]) == at:
            out[-1] = (out[-1][0], out[-1][1] + n)
        else:
            out.append((at, n))
    return out


def check_entry(c, area, fs, e, w, first):
    what = w["path"]
    for key in TIMES:
        c(area, "%s: %s" % (what, key), e[key] == vss.filetime(w[key]),
          "Strata %r, Windows %r" % (e[key], vss.filetime(w[key])))
    c(area, what + ": folder or file", e["is_dir"] == w["dir"])
    if w["dir"]:
        return
    data = fs.read_file(e)
    c(area, what + ": content", (len(data), e["size"], hashlib.sha256(
        data).hexdigest()) == (w["size"], w["size"], w["sha256"]),
        "%d bytes, Windows %d" % (len(data), w["size"]))
    if w["extents"]:
        runs = []
        for r in fs.runs(e):
            if runs and sum(runs[-1]) == r["offset"]:
                runs[-1] = (runs[-1][0], runs[-1][1] + r["length"])
            else:
                runs.append((r["offset"], r["length"]))
        want = extents(w, first, fs.block_size)
        c(area, what + ": places on the disk", runs == want,
          "Strata %r, Windows %r" % (runs[:5], want[:5]))
    named = {s["name"]: hashlib.sha256(
        fs.read_file(e, None, s["name"])).hexdigest()
        for s in e.get("streams") or []}
    c(area, what + ": named streams", named == {
        s["name"]: s["sha256"] for s in w["streams"]}, "%r" % list(named))


def check_volume(c, sample, v):
    area = v["name"]
    img = ewf.open_image(os.path.join(sample, area + ".vhd"))
    part = next(p for p in volume.scan(img)["partitions"]
                if p["offset"] == v["partition"])
    c(area, "recognised", part.get("detected") == "UDF",
      "%r" % part.get("detected"))
    c(area, "label", part["label"] == v["label"], "%r" % part["label"])
    fs = ntfs.open_fs(ewf.OffsetReader(img, part["offset"], part["size"]))
    c(area, "revision", fs.info()["revision"] == v["revision"],
      "%r" % fs.info()["revision"])
    c(area, "nothing is wrong", not fs.findings, "%r" % fs.findings)
    first = fs.info()["partitions"][0]["offset"]
    live, names, nameless = {}, [], []
    for e in filesearch.collect(fs, fs.root_node, path="/"):
        if e.get("virtual"):
            continue
        if not e["deleted"]:
            live[e["path"]] = e
        elif e["path"].startswith("/$Deleted"):
            nameless.append(e)
        else:
            names.append(e["path"])
    known = [w["path"] for w in v["files"]]
    c(area, "every name, and no other", sorted(known) == sorted(
        p for p in live if not p.startswith("/System Volume Information")),
        "%r" % sorted(live))
    for w in v["files"]:
        if w["path"] in live:
            check_entry(c, area, fs, live[w["path"]], w, first)
    c(area, "deleted names", sorted(names) == sorted(
        w["path"] for w in v["deleted"]), "%r" % names)
    c(area, "deleted files without a name", len(nameless) == len(
        v["deleted"]), "%r" % [e["path"] for e in nameless])
    held = {hashlib.sha256(fs.read_file(e)).hexdigest(): e for e in nameless}
    for w in v["deleted"]:
        e = held.get(w["sha256"])
        if c(area, w["path"] + ": what it held is found", e is not None):
            check_entry(c, area, fs, e, w, first)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--sample", required=True)
    args = ap.parse_args(argv)
    with open(os.path.join(args.sample, "udf.json"),
              encoding="utf-8-sig") as f:
        t = json.load(f)
    c = Check()
    for v in t["volumes"]:
        check_volume(c, args.sample, v)
    for area, item, _, detail in c.failed:
        print("DIFFERS %s: %s: %s" % (area, item, detail))
    print("%d checks agree, %d differ" % (
        sum(1 for r in c.rows if r[2]), len(c.failed)))
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
