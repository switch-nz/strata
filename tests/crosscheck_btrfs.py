"""Check what Strata reads from Btrfs volumes over several disks against Linux.

A distribution's kernel is booted in QEMU with 25 empty disks. Linux makes
Btrfs volumes over them, with every way of spreading data that it has, writes
files, and writes the digest of each file it reads back to its console
(tests/btrfsboot/init). Strata reads the same disks, then again without the
ones the volume can do without, and without ones it cannot: there each file
has to be right or be refused.

    python tests/crosscheck_btrfs.py make --kernel linux-image-X.deb \\
        --modules linux-modules-X.deb --out DIR
    python tests/crosscheck_btrfs.py check DIR [--results FILE]

`make` needs what tests/crosscheck_lvm.py does, and btrfs-progs. Nothing here
touches evidence.
"""

import argparse
import hashlib
import itertools
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import crosscheck_lvm as lvmcheck                              # noqa: E402
from engine import mdraid, raid, volume                        # noqa: E402
from engine.fs import btrfs, ntfs                              # noqa: E402

MODULES = ("libcrc32c", "raid6_pq", "xor", "blake2b_generic", "btrfs")
DISK = 400 << 20
# name: (disks, how data is spread, how many disks it can do without).
VOLUMES = {
    "stripes": ("abc", "data RAID0, metadata RAID1", 0),
    "packed": ("de", "RAID0, compressed (zstd)", 0),
    "ten": ("fghi", "RAID10", 1),
    "five": ("jklm", "data RAID5, metadata RAID1, a disk added later", 1),
    "six": ("nopqr", "RAID6, compressed (lzo)", 2),
    "one": ("st", "data single, metadata DUP", 0),
    "three": ("uvw", "RAID1C3", 2),
    "mirror": ("xy", "RAID1, one disk out of date", 0),
}
DISKS = "".join(v[0] for v in VOLUMES.values())


def make(kernel, modules, out):
    lvmcheck.boot(kernel, modules, out, "btrfsboot", DISKS,
                  lambda d, fh: fh.truncate(DISK), MODULES,
                  ["mkfs.btrfs", "btrfs"], timeout=1800)
    truth(out)


def truth(folder):
    """{volume: {path: (size, digest)}}"""
    with open(folder + "/console.txt", errors="replace") as fh:
        lines = fh.read().replace("\r", "").split("\n")
    wrong = [x for x in lines if x.startswith(("FAILED", "NOT LOADED"))]
    if wrong or "TRUTH-END" not in lines:
        raise SystemExit("The machine did not finish cleanly:\n" +
                         "\n".join(wrong or lines[-40:]))
    out = {}
    for x in lines:
        if x.startswith("FILE "):
            _, name, size, sha, path = x.split(" ", 4)
            out.setdefault(name, {})[path] = int(size), sha
    return out


def read(folder, name, disks):
    """What Strata makes of these disks, as one image."""
    paths = ["%s/%s.raw" % (folder, d) for d in disks]
    img = raid.RaidImage({"name": name, "level": "btrfs", "members": [
        {"path": p} for p in paths]})
    layout = volume.scan(img)
    part = next(p for p in layout["partitions"]
                if p["detected"] == "Btrfs" and not p.get("container"))
    return img, layout, part


def compare(c, area, name, img, layout, part, want, refused=False):
    """With `refused`, a file may also not be read or listed, if that is
    said: a part of the folders can be on the disks that are missing."""
    try:
        fs = ntfs.open_fs(volume.region(img, layout, part))
    except ValueError as exc:
        c.add(area, name, "opens, or says why not", refused, str(exc))
        return 1
    got, wrong, moved, no = {}, [], [], 0
    for path, e in lvmcheck.files(fs, fs.root_node):
        if e["type"] != "file":
            continue
        try:
            data = fs.read_file(e)
        except ValueError:
            no += 1
            got[path] = None
            continue
        got[path] = len(data), hashlib.sha256(data).hexdigest()
        if got[path] != want.get(path):
            wrong.append(path)
        info = fs.stat(e)
        runs = info.get("runs") or []
        if info.get("runs_compressed") or "worked out" in \
                (info.get("note") or ""):
            continue
        at = 0
        for r in volume.place_runs(layout, part["offset"], runs):
            if r.get("sparse"):
                piece = bytes(r["length"])
            else:
                piece = img.read_at(r["absolute"], r["length"])
            n = len(data[at:at + len(piece)])
            if piece[:n] != data[at:at + n]:
                moved.append(path)
                break
            at += n
        if runs and at != len(data):
            moved.append(path + " (%d of %d bytes)" % (at, len(data)))
    if refused and set(got) < set(want):
        c.add(area, name, "says that blocks of its trees cannot be read",
              any(btrfs.BAD_BLOCK in x for x in fs.damage_texts()),
              "%d of %d files listed" % (len(got), len(want)))
        no += len(want) - len(got)
    else:
        c.eq(area, name, "files listed", sorted(got), sorted(want))
    c.eq(area, name, "files with other content", wrong, [])
    c.eq(area, name, "files whose places hold something else", moved, [])
    if not refused:
        c.eq(area, name, "files refused", no, 0)
    return no


def check(folder):
    t = truth(folder)
    c = lvmcheck.Check()
    for name, (disks, _how, spare) in VOLUMES.items():
        paths = ["%s/%s.raw" % (folder, d) for d in disks]
        look = mdraid.look(paths[::-1])
        c.eq("the disks", name, "volumes found",
             [s["title"] for s in look["sets"]],
             ["Btrfs volume %s, over %d devices" % (name, len(disks))])
        c.eq("the disks", name, "disks it names", sorted(
            m["path"] for m in look["sets"][0]["definition"]["members"]),
             paths)
        img, layout, part = read(folder, name, disks)
        if name == "five":
            fs = ntfs.open_fs(volume.region(img, layout, part))
            c.eq("the disks", name, "disks that chunks with RAID5 are over",
                 {len(x[2]) for x in fs._chunks.values() if x[1] & 0x80},
                 {3, 4})
        compare(c, "every disk", name, img, layout, part, t[name])
        c.eq("the disks", name, "said to be out of date",
             "out of date" in part["note"], name == "mirror")
        img.close()
        if name == "mirror":
            continue
        refused = 0
        for n in range(1, len(disks) - 1):
            for some in itertools.combinations(disks, len(disks) - n):
                if n > spare + 1:
                    continue
                gone = "".join(sorted(set(disks) - set(some)))
                img, layout, part = read(folder, name, some)
                no = compare(c, "disks missing" if n <= spare else
                        "more missing than it can do without",
                        "%s without %s" % (name, gone), img, layout, part,
                        t[name], n > spare)
                refused += no if n > spare else 0
                img.close()
        if len(disks) > spare + 2:
            c.add("more missing than it can do without", name,
                  "files are refused", refused, "none was")
    return c, t


def write_results(path, c, t):
    lines = ["# Btrfs over several disks: results", "",
             "Generated by `tests/crosscheck_btrfs.py`: volumes that Linux "
             "made in a virtual machine, read by Strata and by Linux.", "",
             "| Area | Agree | Differ |", "|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d |" % (a, rs.count(True),
                                           rs.count(False)))
    lines += ["", "| Volume | Disks | Spread as | Files compared |",
              "|---|---|---|---|"]
    for name, (disks, how, _) in VOLUMES.items():
        lines.append("| %s | %d | %s | %d |" % (name, len(disks), how,
                                                len(t[name])))
    lines += [""] + ["- DIFFERS %s: %s: %s" % (r[0], r[1], r[3])
                     for r in c.rows if not r[2]]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines).rstrip("\n") + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="what", required=True)
    m = sub.add_parser("make")
    m.add_argument("--kernel", required=True)
    m.add_argument("--modules", action="append", required=True)
    m.add_argument("--out", required=True)
    k = sub.add_parser("check")
    k.add_argument("folder")
    k.add_argument("--results")
    args = ap.parse_args(argv)
    if args.what == "make":
        make(args.kernel, args.modules, args.out)
        return 0
    c, t = check(os.path.abspath(args.folder))
    print("%d checks agree, %d differ" % (sum(1 for r in c.rows if r[2]),
                                          len(c.failed)))
    for area, item, _good, detail in c.failed[:40]:
        print("  DIFF %s %s: %s" % (area, item, str(detail)[:300]))
    if args.results:
        write_results(args.results, c, t)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
