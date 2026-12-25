#!/usr/bin/env python3
"""Folders on FAT that nothing names any more, on volumes made for this.

  python3 tests/crosscheck_lostfolders.py [--keep DIR]

Makes FAT12, FAT16 and FAT32 volumes with mkfs.vfat and mtools, fills each with
folders and files, and then either deletes everything and writes new files over
the top folder's entries, or formats the volume again. Two things are compared:

  - with The Sleuth Kit: every name in its $OrphanFiles must be listed by
    Strata with the same size;
  - on the volumes that were formatted again, with the files that were written:
    every file must be there with the same contents, and with its name
    unless that was cut in two by a cluster's end (mtools writes files in one
    piece here, so nothing is left to guess). A folder that was not in one piece
    is listed as several, as its chain is gone.

Exits with 1 when anything differs. Needs mkfs.vfat, mtools and The Sleuth
Kit's fls (apt install dosfstools mtools sleuthkit)."""

import argparse
import os
import random
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]

from crosscheck_deleted import compare                        # noqa: E402
from engine import ewf, filesearch                            # noqa: E402
from engine.fs import fatlost, ntfs                           # noqa: E402

VOLUMES = ((12, 8, 4, 12), (16, 64, 4, 25), (32, 128, 1, 25))


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL,
                   env=dict(os.environ, MTOOLS_SKIP_CHECK="1"))


def fill(root, folders, rng):
    """Write the files and folders to copy; {path: contents}."""
    os.makedirs(root)
    places, wrote = [""], {}
    for i in range(folders):
        at = os.path.join(rng.choice(places),
                          "Folder number %d" % i if i % 2 else "DIR%d" % i)
        os.makedirs(os.path.join(root, at))
        places.append(at)
        for j in range(rng.choice((0, 1, 3, 40, 120))):
            name = "file %d-%d with a name.dat" if j % 3 else "F%d_%d.TXT"
            data = bytes(rng.getrandbits(8) for _ in range(
                rng.choice((0, 10, 700, 5000))))
            path = os.path.join(at, name % (i, j))
            with open(os.path.join(root, path), "wb") as f:
                f.write(data)
            wrote[path.replace(os.sep, "/")] = data
    return wrote


def make(folder, bits, megabytes, sectors, folders, how, rng):
    path = os.path.join(folder, "fat%d_%s.dd" % (bits, how))
    form = ("mkfs.vfat", "-F", str(bits), "-s", str(sectors))
    run(*(form + ("-C", path, str(megabytes * 1024))))
    tree = path + "-files"
    wrote = fill(tree, folders, rng)
    for n in sorted(os.listdir(tree)):
        run("mcopy", "-s", "-m", "-i", path, os.path.join(tree, n), "::/")
    if how == "formatted":
        run(*(form + (path,)))
        return path, wrote
    for n in sorted(os.listdir(tree)):
        run("mdeltree", "-i", path, "::/" + n)
    new = path + "-new"
    os.makedirs(new)
    for k in range(8):
        name = os.path.join(new, "NEW%d.TXT" % k)
        with open(name, "w") as f:
            f.write("new")
        run("mcopy", "-i", path, name, "::/")
    return path, None


def contents(path, wrote):
    """How many of the files written are not there as they were."""
    fs = ntfs.open_fs(ewf.open_image(path))
    top = "/" + fatlost.NAME + "/"
    left = {}
    for e in filesearch.collect(fs, fs.root_node):
        if e["path"].startswith(top) and not e["is_dir"]:
            # Without the name of the folder found, which is not known.
            inside = e["path"][len(top):].partition("/")[2]
            left.setdefault((e["size"], fs.read_file(e)), []).append(
                (inside, e["name"], e["short_name"],
                 e.get("name_cut")))
    placed = named = short = 0
    bad = sorted(wrote)

    def same(name, h):
        return h[1] == name

    def cut(name, h):
        # The end of a long name can be before a cluster's end, and lost.
        return h[3] and h[1] != h[2] and name.startswith(h[1])

    def only_short(name, h):
        return h[1] == h[2] and \
            h[1][:4] == name.upper().replace(" ", "")[:4]

    # The surest first: empty files are told apart by their names alone.
    for fits in same, cut, only_short:
        for p in list(bad):
            there = left.get((len(wrote[p]), wrote[p]), [])
            hits = [h for h in there if fits(p.split("/")[-1], h)]
            if hits:
                there.remove(hits[0])
                bad.remove(p)
                named += fits is same
                short += fits is not same
                placed += hits[0][0] == p.partition("/")[2]
    more = sum(map(len, left.values()))
    print("    %d files were written before: %d are there with their name and "
          "contents, %d with a part of their name or the short one, %d not, and %d "
          "more; %d are in the folder they were in, the others in a part of "
          "it that is listed on its own" % (
              len(wrote), named, short, len(bad), more, placed))
    for p in bad[:10]:
        print("    not there: " + p)
    return len(bad) + more


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep", metavar="DIR",
                    help="make the volumes in this new folder and leave them")
    ap.add_argument("--seed", type=int, default=20)
    a = ap.parse_args()
    folder = a.keep or tempfile.mkdtemp(prefix="strata-lost-")
    if a.keep:
        os.makedirs(folder)
    bad, rng = 0, random.Random(a.seed)
    try:
        for bits, megabytes, sectors, folders in VOLUMES:
            for how in ("deleted", "formatted"):
                path, wrote = make(folder, bits, megabytes, sectors, folders,
                                   how, rng)
                bad += compare(path, os.path.basename(path), True, True)
                if wrote:
                    bad += contents(path, wrote)
    finally:
        if not a.keep:
            shutil.rmtree(folder, ignore_errors=True)
    print("%d differences" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
