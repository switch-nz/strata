#!/usr/bin/env python3
"""LVM2's own RAID and cached volumes, made by Linux, read by Strata.

`make` boots an Ubuntu kernel in QEMU with empty disks (tests/lvmraidboot/init).
There Linux's own LVM makes volumes of each level and layout of RAID it has,
changes the layout of some, loses a disk while others are written to, puts
caches in front of volumes on a slower disk, and makes thin volumes over an
outside volume and in a pool on RAID. It writes down the digests of each volume
and file as it reads them, and the machine is then switched off with nearly all
of them open.

`check` opens the disks of each volume group with Strata and compares. The
groups are read with all of their disks, and again without one and without two
of them: a volume that the other disks still say everything about must read the
same, and one of which they do not must be named with the reason, not shown.

    python3 tests/crosscheck_lvmraid.py make --kernel IMAGE.deb \\
        --modules MODULES.deb --modules EXTRA.deb --out DIR
    python3 tests/crosscheck_lvmraid.py check DIR [--results FILE]"""

import argparse
import hashlib
import itertools
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import raid, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402
import crosscheck_lvm as base  # noqa: E402

GROUPS = {"levels": "abcdef", "changed": "ghij", "failed": "klmn",
          "cached": "op", "thin": "qrs"}
DISKS = "".join(GROUPS.values())
MODULES = base.MODULES + ("dm-cache", "dm-cache-smq", "dm-writecache")
MB = 400
# How many of its parts a volume can be read without. Of RAID 10 it depends on
# which; of a cache, on whether all of it was also written to the volume.
SPARE = {"raid0": 0, "raid0_meta": 0, "raid4": 1, "raid5": 1, "raid6": 2}
THROUGH = ("cached/through",)


def make(kernel, modules, out):
    base.boot(kernel, modules, out, "lvmraidboot", DISKS,
              lambda d, fh: fh.truncate(MB << 20), MODULES, ("dmsetup",), 1200)
    base.truth(out)


def parts(t, name):
    """[the disks each part of a volume is on], by what LVM said."""
    kind, _, _, where = t["segments"][name][0]
    if not kind.startswith("raid"):
        return None
    out = []
    for leg in where.split():
        out.append(on_disks(t, name.split("/")[0], leg.rpartition(":")[0]))
    return out


def on_disks(t, group, name):
    """The letters of the disks that a volume and all it is made of are on.
    "k" is the one that was gone by the time LVM was asked."""
    out = set()
    for _, _, _, where in t["segments"].get("%s/%s" % (group, name), ()):
        for leg in where.split():
            leg = leg.rpartition(":")[0]
            if leg == "[unknown]":
                out.add("k")
            elif leg.startswith("/dev/vd"):
                out.add(leg[-1])
            else:
                out |= on_disks(t, group, leg)
    return out


def readable(t, name, gone):
    """Whether a volume can be read without the disks `gone`: True, False, or
    None where this script does not work it out."""
    kind = t["segments"][name][0][0]
    legs = parts(t, name)
    if name.startswith("failed/"):
        gone = set(gone) | {"k"}        # what is on it is old
    if legs is None:
        if name in THROUGH:
            return "o" not in gone
        return None if gone else True
    lost = [bool(leg & set(gone)) for leg in legs]
    if name == "changed/mirrored":      # the second copy had only begun
        return not lost[0]
    if kind == "raid1":
        return not all(lost)
    if kind == "raid10":
        return not any(lost[i] and lost[i + 1]
                       for i in range(0, len(lost), 2))
    return sum(lost) <= next(
        n for k, n in SPARE.items() if kind == k or
        kind.startswith(k + "_") and k + "_meta" != kind)


def check_volume(c, area, name, image, layout, p, t, positions):
    r = volume.region(image, layout, p)
    size, sha = t["volumes"][name]
    c.eq(area, name, "size", r.size, size)
    c.eq(area, name, "SHA-256", base.digest(r), sha)
    fs = ntfs.open_fs(r)
    got = {}
    for path, e in base.files(fs, fs.root_node):
        data = fs.read_file(e)
        got[path] = hashlib.sha256(data).hexdigest()
        runs = volume.place_runs(layout, p["offset"],
                                 fs.stat(e).get("runs") or [])
        if any(x.get("absolute") is None for x in runs):
            c.add(area, name, path + ": only what is rebuilt has no place",
                  not positions)
            continue
        raw = b"".join(image.read_at(x["absolute"], x["length"])
                       for x in runs)
        c.eq(area, name, path + ": bytes at the place given",
             hashlib.sha256(raw[:len(data)]).hexdigest(), got[path])
    for path, sha in sorted(t["files"][name].items()):
        c.eq(area, name, path, got.get(path), sha)


def check_caches(c, folder):
    """That the caches do hold data that the volumes behind them do not, so
    that reading them is put to the test."""
    from engine import lvm
    image = raid.RaidImage({"name": "x", "level": "lvm", "members": [
        {"path": "%s/%s.raw" % (folder, d)} for d in GROUPS["cached"]]})
    (g,), _ = lvm.groups(image, [(at, m.size) for at, m, _ in image.joined])
    for name, behind in (("through", "through_corig"), ("back", "back_corig"),
                         ("first-format", "first-format_corig"),
                         ("written", "written_wcorig"),
                         ("beside", "beside_corig")):
        a, b = (lvm.PieceReader(image, g.pieces(n)) for n in (name, behind))
        differ = sum(a.read_at(i, 4096) != b.read_at(i, 4096)
                     for i in range(0, a.size, 4096))
        c.eq("newer data in the cache", "cached/" + name, "is there",
             differ > 0, name != "through")
    image.close()


def check_group(c, folder, group, gone, t):
    here = [d for d in GROUPS[group] if d not in gone]
    image = raid.RaidImage({"name": group, "level": "lvm", "members": [
        {"path": "%s/%s.raw" % (folder, d)} for d in here]})
    layout = volume.scan(image)
    shown = {p["slot"]: p for p in layout["partitions"]
             if p["type"] == "Logical volume"}
    notes = " ".join(p.get("note") or "" for p in layout["partitions"])
    area = "all disks" if not gone else "%d disk%s missing" % (
        len(gone), "s" if len(gone) > 1 else "")
    tag = "" if not gone else " without " + " and ".join(gone)
    for name in sorted(n for n in t["volumes"] if n.startswith(group + "/")):
        if name == "failed/one" and "l" in gone and "k" not in gone:
            # All that is left is the old copy, which cannot know it is.
            c.add(area, name + tag, "is said to be a copy that may be old",
                  "had been given up on" in notes, notes)
            continue
        want = readable(t, name, gone)
        if want is not None:
            c.eq(area, name + tag, "is listed", name in shown, want)
        if name not in shown:
            c.add(area, name + tag, "is named with the reason",
                  name + " (" in notes, notes)
            continue
        check_volume(c, area, name, image, layout, shown[name], t,
                     not gone and group != "failed")
    spans = []
    for p in layout["partitions"]:
        if p.get("container") or p.get("shared") and \
                p["type"] == "Logical volume" and group in ("thin",):
            continue
        r = layout.regions.get(p["offset"])
        spans += volume.spans(r) if r else [
            (p["offset"], p["offset"] + p["size"])]
    spans.sort()
    c.eq(area, group + tag, "nothing listed twice",
         [a for a, b in zip(spans, spans[1:]) if a[1] > b[0]][:3], [])
    image.close()


def write_results(path, c, t):
    lines = ["# LVM's own RAID and cached volumes: results", "",
             "Generated by `tests/crosscheck_lvmraid.py`: volumes made by "
             "Linux's own LVM in a virtual machine, and what Strata reads "
             "from the disks against the digests Linux gave of each volume "
             "and file.",
             "", "| Volume group read with | Agree | Differ |", "|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d |" % (a, rs.count(True),
                                           rs.count(False)))
    lines += ["", "| Volume | Bytes | Made of |", "|---|---|---|"]
    for name, (size, _) in sorted(t["volumes"].items()):
        lines.append("| %s | %d | %s |" % (name, size, "; ".join(
            "%s, %d extents%s" % (typ, count, " on " + where if where else "")
            for typ, _, count, where in t["segments"][name])))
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
    t = base.truth(args.folder)
    c = base.Check()
    for group, disks in GROUPS.items():
        for n in (0, 1, 2):
            if n >= len(disks):
                continue
            for gone in itertools.combinations(disks, n):
                check_group(c, args.folder, group, gone, t)
    check_caches(c, args.folder)
    print("%d checks agree, %d differ" % (sum(1 for r in c.rows if r[2]),
                                          len(c.failed)))
    for area, item, good, detail in c.failed[:40]:
        print("  DIFF %s %s: %s" % (area, item, str(detail)[:300]))
    if args.results:
        write_results(args.results, c, t)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
