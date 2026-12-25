#!/usr/bin/env python3
"""Volumes outside the partition table, against TestDisk.

  python3 tests/crosscheck_lost.py IMAGE...

Each image is copied to a temporary folder with its partition tables (MBR,
extended boot records, both copies of a GPT) replaced by zeros. What Strata
lists there is compared with what the untouched image has, and with what
TestDisk's search finds. Needs `testdisk`. Images over 3 GB are left out.
Ends with 1 if Strata misses a volume that TestDisk finds."""

import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf, volume                            # noqa: E402

ROW = re.compile(
    r"^\s*(?:[*PLD>]\s+)?(FAT\d\d(?: \S+)?|HPFS - NTFS|Linux(?: LUKS| LVM\S*)?"
    r"|HFS\S*|exFAT|XFS\S*|btrfs\S*)"
    r"\s+(\d+)\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+\d+\s+(\d+)", re.M)


def wipe(img, path):
    parts = volume.scan(img)["partitions"]
    with open(path, "wb") as f:
        done = 0
        while done < img.size:
            data = img.read_at(done, 1 << 20)
            if not data:
                break
            f.write(data)
            done += len(data)
        spots = [(0, 512)] + [(p["offset"], 512) for p in parts
                              if p.get("container")]
        first = min([p["offset"] for p in parts
                     if p.get("allocated") is not False] + [1 << 20])
        if first >= 34 * 512:
            spots += [(0, 34 * 512),
                      (img.size // 512 * 512 - 33 * 512, 33 * 512)]
        for at, length in spots:
            f.seek(at)
            f.write(bytes(length))
    return listed(parts)


def listed(parts):
    return {p["offset"] // 512: (p["detected"], p["size"] // 512)
            for p in parts if p.get("detected")}


def testdisk(path, folder):
    subprocess.run(["testdisk", "/log", "/cmd", path,
                    "partition_i386,analyze,search"], cwd=folder,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=900,
                   env=dict(os.environ, TERM="xterm"))
    with open(os.path.join(folder, "testdisk.log"), errors="replace") as f:
        log = f.read()
    shape = re.search(r"CHS \d+ (\d+) (\d+)", log)
    if not shape:
        return {}
    heads, sectors = map(int, shape.groups())
    out = {}
    for m in ROW.finditer(log):
        c, h, s, length = (int(m.group(n)) for n in (2, 3, 4, 5))
        out[(c * heads + h) * sectors + s - 1] = (m.group(1), length)
    return out


def main(paths):
    missed = 0
    for path in paths:
        img = ewf.open_image(path)
        if img.size > 3 << 30:
            print("%s: left out, %d bytes" % (path, img.size))
            continue
        with tempfile.TemporaryDirectory() as folder:
            copy = os.path.join(folder, "wiped.raw")
            before = wipe(img, copy)
            wiped = ewf.open_image(copy)
            ours = listed(volume.scan(wiped)["partitions"])
            getattr(wiped, "close", lambda: None)()
            theirs = testdisk(copy, folder)
        # A size of its own at the same place, or the copy of NTFS's boot
        # sector, which TestDisk lists as one more volume.
        ends = {at + size for at, (_kind, size) in ours.items()}
        only = {at: v for at, v in theirs.items()
                if (at not in ours or ours[at][1] != v[1])
                and at + 1 not in ends}
        missed += len(only)
        print("%s: %d volumes, Strata finds %d of them, TestDisk %d; only "
              "TestDisk: %s; only Strata: %s" % (
                  os.path.basename(path), len(before),
                  len(set(before) & set(ours)), len(set(before) & set(theirs)),
                  only or "none", {at: v for at, v in ours.items()
                                   if at not in theirs} or "none"))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
