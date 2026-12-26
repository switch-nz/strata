#!/usr/bin/env python3
"""Check the logical partitions of Android "super" partitions against 7-Zip,
which reads them as well:

    python3 tests/crosscheck_super.py IMAGE [IMAGE ...] [--results FILE]

Each image is a disk with a super partition on it, as those of the Android
emulator are, or the partition alone. Compared: the names of the partitions,
their sizes and the SHA-256 of all of their bytes. Whether a file system that
Strata reads starts in each, and how many files it lists, is said as well."""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf, filesearch, volume  # noqa: E402
from engine.fs.ntfs import open_fs  # noqa: E402

PIECE = 4 << 20


def copy(source, size, fh=None):
    h = hashlib.sha256()
    for at in range(0, size, PIECE):
        raw = source.read_at(at, min(PIECE, size - at))
        h.update(raw)
        if fh is not None:
            fh.write(raw)
    return h.hexdigest()


def theirs(path, tmp):
    """{name: (size, SHA-256)} by 7-Zip."""
    tool = shutil.which("7zz") or shutil.which("7z")
    out = os.path.join(tmp, "out")
    got = subprocess.run([tool, "x", "-tLP", "-o" + out, path],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = got.stdout.decode("utf-8", "replace")
    if got.returncode:
        sys.exit("7-Zip did not read it:\n" + text)
    print(re.search(r"7-Zip[^\n]*", text).group(0))
    rows = {}
    for name in os.listdir(out):
        h = hashlib.sha256()
        with open(os.path.join(out, name), "rb") as fh:
            for raw in iter(lambda: fh.read(PIECE), b""):
                h.update(raw)
        rows[re.sub(r"\.(img|ext4?|erofs)$", "", name)] = (
            os.path.getsize(os.path.join(out, name)), h.hexdigest())
    shutil.rmtree(out)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("images", nargs="+")
    ap.add_argument("--results")
    args = ap.parse_args()
    lines = ["| Image | Partition | Bytes | Holds | Files listed | "
             "Same as 7-Zip |", "|---|---|---:|---|---:|---|"]
    bad = 0
    for path in args.images:
        img = ewf.open_image(path)
        layout = volume.scan(img)
        homes = [p for p in layout["partitions"]
                 if p.get("detected") == "Android super"]
        if not homes:
            sys.exit("%s: no super partition found: %s" % (path, layout))
        title = os.path.basename(os.path.dirname(os.path.abspath(path)))
        tmp = tempfile.mkdtemp(prefix="strata-super-")
        try:
            raw = os.path.join(tmp, "super.img")
            with open(raw, "wb") as fh:
                copy(volume.region(img, layout, homes[0]), homes[0]["size"],
                     fh)
            other = theirs(raw, tmp)
        finally:
            shutil.rmtree(tmp, True)
        print("%s: 7-Zip has %s" % (title, sorted(other)))
        print(homes[0]["note"])
        for p in layout["partitions"]:
            if not p.get("android") or not p["allocated"]:
                continue
            source = volume.region(img, layout, p)
            mine = p["size"], copy(source, p["size"])
            same = other.pop(p["name"], None) == mine
            files = "-"
            if p.get("detected"):
                fs = open_fs(source)
                files = sum(not e.get("is_dir") for e in filesearch.collect(
                    fs, fs.root_node))
                print("%s: %s" % (p["name"], fs.info().get("damage")))
            bad += not same
            print("%s: %s" % (p["name"], p["note"]))
            lines.append("| %s | %s | %d | %s | %s | %s |" % (
                title, p["name"], p["size"], p.get("detected") or (
                    "EROFS, not read" if "EROFS" in (p["note"] or "")
                    else "unknown"), files, "yes" if same else "NO"))
        for name, (size, _sum) in other.items():
            if size:
                bad += 1
                lines.append("| %s | %s | %d | | | not listed by Strata |" % (
                    title, name, size))
        img.close()
    text = "\n".join(lines) + "\n"
    print(text)
    if args.results:
        with open(args.results, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
