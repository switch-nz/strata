"""Check what Strata reads from Hyper-V disks (VHDX) against what Windows
itself read from them: the sample made by tests/knownstate/vhdx.ps1 on a
throwaway Windows 11 machine (see tests/knownstate/README.md).

A disk with two differencing disks on it, and five copies of a disk taken
while it was being written to. Of each: its size, the whole of it MiB by MiB,
what Strata says about it, and that reading changed no file. Of the first
three, every file on the volume as well.

    python tests/crosscheck_knownvhdx.py --sample DIR
"""

import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import ewf, volume                                # noqa: E402
from engine.fs.ntfs import open_fs                            # noqa: E402

MIB = 1 << 20


class Checks(object):
    def __init__(self):
        self.agree, self.differ = 0, 0

    def __call__(self, name, item, ok, detail=""):
        if ok:
            self.agree += 1
        else:
            self.differ += 1
            print("DIFFERS %s: %s: %s" % (name, item, detail))


def file_hash(path):
    got = hashlib.sha256()
    with open(path, "rb") as fh:
        for data in iter(lambda: fh.read(MIB), b""):
            got.update(data)
    return got.hexdigest()


def files_of(fs, node=None, path="/"):
    for e in fs.listdir(fs.root_node if node is None else node, path):
        # NTFS keeps its first 24 records for itself; four have no name.
        if e.get("deleted") or e["mft"] != 5 and e["mft"] < 24 \
                or e["name"] == "System Volume Information":
            continue
        full = path.rstrip("/") + "/" + e["name"]
        if e["is_dir"]:
            for x in files_of(fs, e["mft"], full):
                yield x
        else:
            yield full, fs.read_file(e)


def check_disk(c, name, img, want):
    c(name, "size", img.size == want["size"], img.size)
    whole = hashlib.sha256()
    for i, block in enumerate(want["blocks"]):
        data = img.read_at(i * MIB, min(MIB, want["size"] - i * MIB))
        whole.update(data)
        c(name, "MiB %d" % i, hashlib.sha256(data).hexdigest() == block)
    c(name, "the whole disk", whole.hexdigest() == want["sha256"])


def check_sample(sample):
    c = Checks()
    with open(os.path.join(sample, "vhdx.json"), encoding="utf-8-sig") as fh:
        t = json.load(fh)
    for kind in ("chain", "in_use"):
        for w in t[kind]:
            name = w["name"]
            path = os.path.join(sample, name + ".vhdx")
            c(name, "the file is the one described",
              file_hash(path) == w["file_sha256"])
            img = ewf.open_image(path)
            check_disk(c, name, img, w["read_only"])
            if kind == "in_use":
                c(name, "the log is said to have been applied",
                  any("not closed cleanly" in f for f in img.findings),
                  img.findings)
            else:
                # The newest says nothing; the others, that there is a later
                # state than theirs.
                newest = w is t["chain"][-1]
                c(name, "a later state is named",
                  bool(img.findings) != newest, img.findings)
                part = next(p for p in volume.scan(img)["partitions"]
                            if p.get("detected"))
                got = {p: (len(d), hashlib.sha256(d).hexdigest()) for p, d in
                       files_of(open_fs(ewf.OffsetReader(
                           img, part["offset"], part["size"])))}
                files = {f["path"]: (f["size"], f["sha256"])
                         for f in w["files"]}
                c(name, "the files on it", got.keys() == files.keys(),
                  sorted(got.keys() ^ files.keys()))
                for p in sorted(files):
                    c(name, p, got.get(p) == files[p], got.get(p))
            img.close()
    for w in t["chain"] + t["in_use"]:
        c(w["name"], "unchanged by reading", file_hash(os.path.join(
            sample, w["name"] + ".vhdx")) == w["file_sha256"])
    return c


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--sample", required=True)
    args = ap.parse_args(argv)
    c = check_sample(args.sample)
    print("%d checks agree, %d differ" % (c.agree, c.differ))
    return 1 if c.differ else 0


if __name__ == "__main__":
    sys.exit(main())
