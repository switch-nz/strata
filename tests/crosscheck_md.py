"""Check what Strata reads from Linux RAID sets against what Linux read.

A distribution's kernel is booted in QEMU with four empty disks, each with a
partition for every set, as the disks of a NAS have, and four that are used
whole. Linux's own md and mdadm
make the sets (tests/mdboot/init), files are put on them, and the machine
writes to its console the digest of every set and file as it reads them, and
what mdadm says is written on each member.

    python tests/crosscheck_md.py make --kernel linux-image-X.deb \\
        --modules linux-modules-X.deb [--modules linux-modules-extra-X.deb] \\
        --out DIR
    python tests/crosscheck_md.py check DIR [--results FILE]

`make` needs what tests/crosscheck_lvm.py does, and mdadm. Nothing here
touches evidence.
"""

import argparse
import hashlib
import mmap
import os
import re
import struct
import sys
import uuid
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import crosscheck_lvm as lvmcheck                              # noqa: E402
from engine import mdraid, raid, volume                       # noqa: E402
from engine.fs import ntfs                                     # noqa: E402

DISKS = "abcd"
WHOLE = "efgh"
WHOLE_MB = 48
SETS = 40
PART_MB = 40
LARGER = {("a", 12): 24, ("a", 37): 24}     # MB more, for a set of two zones
SIZE_MB = 2 + SETS * PART_MB + 48 + 2
MODULES = ("virtio_blk", "libcrc32c", "raid6_pq", "xor", "async_tx", "async_memcpy",
           "async_xor", "async_pq", "async_raid6_recov", "raid0", "raid1",
           "raid10", "raid456", "linear")
LINUX_RAID = uuid.UUID("a19d880f-05fc-4d3b-a006-743f0f84911e")


def partitions(disk):
    """[(first sector, sectors)] of the partitions of one of the disks."""
    out, at = [], 2048
    for n in range(1, SETS + 1):
        size = (PART_MB + LARGER.get((disk, n), 0)) << 11
        out.append((at, size))
        at += size
    return out


def gpt(disk, fh):
    """A partition table, with its second copy at the end."""
    sectors = SIZE_MB << 11
    entries = b""
    for i, (at, size) in enumerate(partitions(disk)):
        name = ("md%d" % (i + 1)).encode("utf-16-le")
        entries += struct.pack(
            "<16s16s3Q72s", LINUX_RAID.bytes_le,
            uuid.uuid5(LINUX_RAID, "%s%d" % (disk, i)).bytes_le,
            at, at + size - 1, 0, name)
    entries = entries.ljust(128 * 128, b"\0")

    def header(here, other, table):
        h = struct.pack("<8s4I4Q16sQ3I", b"EFI PART", 0x10000, 92, 0, 0,
                        here, other, 34, sectors - 34,
                        uuid.uuid5(LINUX_RAID, disk).bytes_le, table, 128, 128,
                        zlib.crc32(entries))
        return h[:16] + struct.pack("<I", zlib.crc32(h)) + h[20:]

    mbr = bytearray(512)
    struct.pack_into("<8B2I", mbr, 446, 0, 0, 2, 0, 0xEE, 255, 255, 255, 1,
                     sectors - 1)
    mbr[510:] = b"\x55\xAA"
    fh.write(bytes(mbr) + header(1, sectors - 1, 2).ljust(512, b"\0")
             + entries)
    fh.seek((sectors - 33) * 512)
    fh.write(entries + header(sectors - 1, 1, sectors - 33).ljust(512, b"\0"))


def place(dev):
    """(disk, partition) of a member's device; ("md", n) for one that is a
    set itself."""
    if dev.startswith("/dev/md"):
        return "md", int(dev[7:])
    return dev[7], int(dev[8:] or 0)


def truth(folder):
    t = lvmcheck.truth(folder)
    t["members"], t["examine"] = {}, {}
    with open(folder + "/console.txt", errors="replace") as fh:
        for x in fh.read().replace("\r", "").split("\n"):
            if x.startswith("MEMBERS "):
                words = x.split()
                t["members"][words[1]] = [
                    None if w == "missing" else place(w)
                    for w in words[2:]]
            elif x.startswith("EXAMINE "):
                _, dev, rest = x.split(" ", 2)
                e = dict(re.findall(r"\s*([^;:]+?) : ([^;]*)", rest))
                # Version 0.90 has a table of the disks, and which this is.
                this = re.search(r"this\s+(?:\d+\s+){3}(\d+)", rest)
                if this:
                    e["Device Role"] = "Active device " + this.group(1)
                if "Raid Level" in e:
                    t["examine"][place("/dev/" + dev)] = e
    return t


def make(kernel, modules, out):
    def prepare(d, fh):
        if d in WHOLE:
            fh.truncate(WHOLE_MB << 20)
            return
        fh.truncate(SIZE_MB << 20)
        gpt(d, fh)

    lvmcheck.boot(kernel, modules, out, "mdboot", DISKS + WHOLE, prepare, MODULES,
                  ["mdadm"])
    truth(out)


class Image(object):
    """One of the disks, held once however often it is opened."""

    bytes_per_sector = 512

    def __init__(self, path):
        self.path = path
        self.fh = open(path, "rb")
        self.map = mmap.mmap(self.fh.fileno(), 0, access=mmap.ACCESS_READ)
        self.size = len(self.map)

    def read_at(self, at, n):
        return self.map[at:at + n]

    def close(self):
        pass


def said(e):
    """What mdadm says of a member, as Strata would say it."""
    m = re.search(r"Active device (\d+)", e.get("Device Role", ""))
    return {
        "uuid": (e.get("Array UUID") or e.get("UUID")).replace(":", ""),
        "level": -1 if e["Raid Level"].strip() == "linear"
        else int(e["Raid Level"].strip()[4:]),
        "devices": int(e["Raid Devices"]),
        # Of a set that has none it is what mdadm calls the rounding.
        "chunk": int(re.match(r"(\d*)", e["Chunk Size"]).group(1)) * 1024
        if "Chunk Size" in e else None,
        "offset": int(e.get("Data Offset", "0").split()[0]) * 512,
        "events": int(e["Events"]),
        "role": int(m.group(1)) if m else None}


class NoTable(object):
    """A disk whose partition table was wiped."""

    bytes_per_sector = 512

    def __init__(self, image):
        self.image, self.path, self.size = image, image.path, image.size

    def read_at(self, at, n):
        d = bytearray(self.image.read_at(at, n))
        for a, b in ((0, 34 * 512), (self.size - 33 * 512, self.size)):
            a, b = max(a - at, 0), min(b - at, len(d))
            if a < b:
                d[a:b] = bytes(b - a)
        return bytes(d)

    def close(self):
        pass


def check_files(c, name, source, t):
    fs = ntfs.open_fs(source)
    got = {path: hashlib.sha256(fs.read_file(e)).hexdigest()
           for path, e in lvmcheck.files(fs, fs.root_node)}
    for path, sha in sorted(t["files"][name].items()):
        c.eq("files", name, path, got.get(path), sha)


def check(folder):
    t = truth(folder)
    c = lvmcheck.Check()
    images = {d: Image("%s/%s.raw" % (folder, d)) for d in DISKS + WHOLE}
    where = {im.path: d for d, im in images.items()}

    def opener(path):
        return images[where[path]]

    # What each member says, against mdadm.
    for (d, n), e in sorted(t["examine"].items()):
        if d == "md":
            continue
        at, size = (0, images[d].size) if d in WHOLE else (x * 512 for x in partitions(d)[n - 1])
        m = mdraid.superblock(images[d], at, size)
        name = "disk %s, partition %d" % (d, n) if n else "disk " + d
        c.add("superblocks", name, "is found", m is not None)
        for k, v in said(e).items():
            if m is not None and v is not None:
                c.eq("superblocks", name, k, getattr(m, k), v)

    # Each set, put together from the disks in an order of no meaning.
    got = mdraid.look([images[d].path for d in "hdbegcaf"], opener)
    c.eq("sets", "the disks", "say nothing is missing", got["notes"], [])
    groups = [s for s in got["sets"] if s["title"].startswith("LVM")]
    made = [s for s in got["sets"] if s not in groups]
    c.eq("sets", "the disks", "sets found", len(made),
         len(t["members"]))
    by_place = {}
    for s in made:
        for m in s["members"]:
            if m["path"]:
                by_place[where[m["path"]], m["offset"]] = s
    numbered = {}
    for name, members in t["members"].items():
        first = next(m for m in members if m)
        if first[0] == "md":
            s = next(s for s in made if ":%s of" % name in s["title"])
        else:
            s = by_place[first[0], partitions(first[0])[first[1] - 1][0] * 512
                         if first[1] else 0]
        numbered[len(numbered)] = s["definition"]
        notes = " ".join(s["notes"])
        c.add("sets", name, "is put together", s["definition"], notes)
        if not s["definition"]:
            continue
        # By what mdadm says of each: it moved one to the slot of a missing
        # one, and rebuilt it there.
        want = [None] * len(members)
        for m in filter(None, members):
            want[said(t["examine"][m])["role"]] = \
                numbered[m[1]]["name"] if m[0] == "md" else images[m[0]].path
        if name == "stale":
            want[1] = None
            c.add("sets", name, "says which disk is out of date",
                  "b.raw (at" in notes and "out of date" in notes, notes)
        c.eq("sets", name, "members in order",
             [m.get("path") or m.get("set", {}).get("name")
              for m in s["definition"]["members"]], want)
        r = raid.RaidImage(s["definition"], opener)
        size, sha = t["volumes"][name]
        c.eq("contents", name, "size", r.size, size)
        c.eq("contents", name, "SHA-256", lvmcheck.digest(r), sha)
        if name in t["files"]:
            layout = volume.scan(r)
            inner = [p for p in layout["partitions"]
                     if p.get("detected") == "ext4"]
            check_files(c, name, volume.region(r, layout, inner[0])
                        if len(inner) == 1 and inner[0]["offset"] else r, t)
        r.check_consistency()
        if r.consistency["kind"] == "parity":
            c.eq("contents", name, "rows whose parity does not match",
                 r.consistency["rows_inconsistent"], 0)
        elif r.consistency["kind"] and None not in members:
            c.eq("contents", name, "copies that differ",
                 r.consistency["differing_ranges"], 0)

    # The same from disks whose partition table was wiped: a superblock near
    # the start of a member still says where it is.
    bare = {im.path: NoTable(im) if d in DISKS else im
            for d, im in images.items()}
    after = mdraid.look(sorted(bare), bare.get)["sets"]
    for name, members in t["members"].items():
        first = next(m for m in members if m)
        if t["examine"][first]["Version"].strip() not in ("1.1", "1.2") \
                or first[0] in "md" + WHOLE and first[0] != "d":
            continue
        if name == "stale":
            continue        # behind a filesystem of the set before it, whose
            # first disk alone says it is as long as the set
        s = by_place[first[0], partitions(first[0])[first[1] - 1][0] * 512]
        c.add("without a partition table", name, "is found the same",
              s["definition"] in [x["definition"] for x in after])

    # A volume over two sets, from the same disks.
    c.eq("a volume over two sets", "the disks", "volume groups found",
         [s["title"] for s in groups], ["LVM volume group shr, over 2 disks"])
    for s in groups:
        c.eq("a volume over two sets", "shr", "notes", s["notes"], [])
        r = raid.RaidImage(s["definition"], opener)
        layout = volume.scan(r)
        for p in layout["partitions"]:
            if p["type"] != "Logical volume":
                continue
            name = p["slot"]
            v = volume.region(r, layout, p)
            size, sha = t["volumes"][name]
            c.eq("a volume over two sets", name, "size", v.size, size)
            c.eq("a volume over two sets", name, "SHA-256",
                 lvmcheck.digest(v), sha)
            check_files(c, name, v, t)

    # One disk of a mirror, read by itself.
    layouts = {d: volume.scan(im) for d, im in images.items()}
    for name in ("mirror", "oldmirror", "endmirror", "stale",
                 "nas/volume_1"):
        for d, n in t["members"][name.split("/")[0]]:
            at = partitions(d)[n - 1][0] * 512
            end = at + partitions(d)[n - 1][1] * 512
            inside = [p for p in layouts[d]["partitions"]
                      if at <= p["offset"] < end and p.get("detected") == "ext4"]
            c.eq("one disk of a mirror", name, "filesystems on " + d,
                 len(inside), 1)
            for p in inside:
                check_files(c, name, volume.region(images[d], layouts[d], p),
                            t)
    # And nothing of the disks is under no entry.
    for d in DISKS:
        spans = sorted((p["offset"], p["offset"] + p["size"])
                       for p in layouts[d]["partitions"]
                       if not p.get("container"))
        c.eq("coverage", "disk " + d, "nothing listed twice",
             [a for a, b in zip(spans, spans[1:]) if a[1] > b[0]], [])
    return c, t


def write_results(path, c, t):
    lines = ["# Linux RAID sets made by Linux: results", "",
             "Generated by `tests/crosscheck_md.py`: sets made by Linux's own "
             "md and mdadm in a virtual machine, put together by Strata from "
             "what is written on the disks, against the digests Linux gave.",
             "", "| Area | Agree | Differ |", "|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d |" % (a, rs.count(True),
                                           rs.count(False)))
    lines += ["", "| Set | Bytes | Made of |", "|---|---|---|"]
    for name, members in t["members"].items():
        e = next(t["examine"][m] for m in members if m)
        lines.append("| %s | %d | %s |" % (name, t["volumes"][name][0], ", ".join(
            x for x in (
                e["Raid Level"].strip().replace("raid", "RAID "),
                "%d %s" % (len(members), "sets" if any(
                    m and m[0] == "md" for m in members) else "disks")
                + (", %d missing" % members.count(None)
                   if None in members else ""),
                e.get("Layout", "").strip(),
                e.get("Chunk Size", "").strip() and
                e["Chunk Size"].strip() + " chunks",
                "superblock " + e["Version"].strip()) if x)))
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
    for area, item, good, detail in c.failed[:40]:
        print("  DIFF %s %s: %s" % (area, item, str(detail)[:300]))
    if args.results:
        write_results(args.results, c, t)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
