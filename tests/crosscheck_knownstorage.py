#!/usr/bin/env python3
"""Check what Strata reads from two samples of Windows 11 against what Windows
itself said of them.

  python3 tests/crosscheck_knownstorage.py --sample DIR

DIR holds the samples that tests/knownstate/storage.ps1 made, unpacked:

- dynamic-mbr.json and dynamic-gpt.json with mbr-1.img to gpt-4.img, two sets
  of four dynamic disks. Every volume must have the bytes Windows read from it,
  and its files, with the disks given in any order, and as far as it can be
  read with one of them missing.
- ntfslog.json with ntfslog.img, a volume whose power was cut while files were
  being changed, and ntfslog-after.img, the same after Windows had recovered it.
  The log must have the name of every file that was made, renamed, moved or
  deleted up to the change that Windows recovered it to, and only the first of
  the two may be said not to have been closed cleanly. With the log replayed,
  the first must have the files that Windows has after it recovered it, and
  every file record and index block the replay changed must be as Windows left
  it, unless Windows has changed it since.

Exits with 1 when anything differs."""

import argparse
import collections
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]

import crosscheck_ldm as ldmcheck                             # noqa: E402
import crosscheck_lvm as lvmcheck                             # noqa: E402
from engine import ewf, logfile, mdraid, raid, volume         # noqa: E402
from engine.fs import ntfs                                    # noqa: E402

# What Windows calls them. One extended on its own disk stays a simple one.
KINDS = {"simple": "Simple volume", "extended": "Simple volume",
         "spanned": "Spanned volume", "striped": "Striped volume",
         "mirrored": "Mirrored volume"}
WINDOWS_OWN = "/System Volume Information"


def load(folder, name):
    with open(os.path.join(folder, name), encoding="utf-8-sig") as fh:
        return json.load(fh)


class Check(lvmcheck.Check):

    def eq(self, area, name, item, got, want):
        self.add(area, name, item, got == want,
                 "Strata %r, Windows %r" % (got, want))


def listed(fs):
    """{path: SHA-256} of the files that are there, None for the hash of one
    whose content Strata refuses."""
    out = {}
    for path, e in lvmcheck.files(fs, fs.root_node):
        try:
            out["/" + path] = hashlib.sha256(fs.read_file(e)).hexdigest()
        except ValueError:
            out["/" + path] = None
    return out


def same_as_windows(c, area, name, reader, want):
    c.eq(area, name, "size", reader.size, want["size"])
    c.eq(area, name, "SHA-256", lvmcheck.digest(reader), want["sha256"])
    got = listed(ntfs.open_fs(reader))
    for f in want["files"]:
        if not f["dir"]:
            c.eq(area, name, f["path"], got.get(f["path"]), f["sha256"])


def by_place(img, want):
    """{Windows's name: (entry, reader)}: Strata's names are the ones in the
    database, in the order the volumes were made."""
    got, _ = ldmcheck.volumes(img)
    return {want["Volume%d" % n]["name"]: got["Volume%d" % n]
            for n in range(1, len(want) + 1) if "Volume%d" % n in got}


def dynamic(c, folder, style):
    said = load(folder, "dynamic-%s.json" % style)
    paths = [os.path.join(folder, "%s-%d.img" % (style, d["number"]))
             for d in said["disks"]]
    want = {"Volume%d" % (i + 1): v for i, v in enumerate(said["volumes"])}
    c.eq("the disks", style, "volumes Windows refused", said["refused"], [])
    turns = [paths[i:] + paths[:i] for i in range(len(paths))] + [paths[::-1]]
    for n, order in enumerate(turns):
        look = mdraid.look(order)
        c.eq("the disks", style, "order %d: groups found" % n,
             len(look["sets"]), 1)
        img = raid.RaidImage(look["sets"][0]["definition"])
        got = by_place(img, want)
        c.eq("the disks", style, "order %d: volumes" % n, sorted(got),
             sorted(v["name"] for v in want.values()))
        for v in want.values():
            p, reader = got[v["name"]]
            name = "%s %s" % (style, v["name"])
            if n:
                c.eq("the volumes, disks in another order", name,
                     "SHA-256, order %d" % n, lvmcheck.digest(reader),
                     v["sha256"])
                continue
            c.eq("the volumes", name, "kind", p["type"], KINDS[v["name"]])
            same_as_windows(c, "the volumes", name, reader, v)
        img.close()
    for d, out in zip(said["disks"], paths):
        look = mdraid.look([p for p in paths if p != out])
        img = raid.RaidImage(look["sets"][0]["definition"])
        got = by_place(img, want)
        there = sorted(v["name"] for v in want.values()
                       if v["name"] == "mirrored" or d["number"] not in
                       [x["disk"] for x in v["extents"]])
        name = "%s without disk %d" % (style, d["number"])
        c.eq("a disk missing", name, "volumes that can be read", sorted(got),
             there)
        for v in want.values():
            if v["name"] in got:
                same_as_windows(c, "a disk missing", "%s, %s" % (
                    name, v["name"]), got[v["name"]][1], v)
        img.close()


def blocks(fs, lcn):
    """{(cluster, place in it): (LSN, content in use, the times and sizes in
    its folder entries)} of the file records or index blocks in a cluster."""
    out, size = {}, fs.cluster_size
    raw = fs.source.read_at(lcn * size, size)
    step = {b"FILE": fs.record_size, b"INDX": fs.index_size}.get(raw[:4])
    for at in range(0, size, step or size):
        buf = logfile.apply_fixups(raw[at:at + step]) if step else None
        if buf is None:
            continue
        buf, times = bytearray(buf), []
        usa, count = struct.unpack_from("<HH", buf, 4)
        buf[usa:usa + 2 * count] = bytes(2 * count)
        if raw[:4] == b"FILE":
            end, = struct.unpack_from("<I", buf, 24)
        else:
            end = 24 + struct.unpack_from("<I", buf, 28)[0]
            e = 24 + struct.unpack_from("<I", buf, 24)[0]
            while e < end and not buf[e + 12] & 2:
                times.append(bytes(buf[e + 24:e + 80]))
                buf[e + 24:e + 80] = bytes(56)
                e += struct.unpack_from("<H", buf, e + 8)[0] or end
        out[lcn, at] = (struct.unpack_from("<Q", buf, 8)[0],
                        bytes(buf[16:end]), times)
    return out


def as_recovered(c, folder):
    """The file records and index blocks after the replay, and as Windows left
    them. The recovered volume was opened by Windows, which changes some: a
    block it changed has another LSN, but not one in which it only brought the
    times and sizes of a file up to date."""
    opened = []
    for image in ("ntfslog.img", "ntfslog-after.img"):
        img = ewf.open_image(os.path.join(folder, image))
        layout = volume.scan(img)
        opened.append(ntfs.open_fs(volume.region(img, layout, next(
            p for p in layout["partitions"]
            if p.get("detected") == "NTFS"))))
    ours, windows = opened
    did = ours.replayed or {}
    c.eq("the replay", "ntfslog.img", "changes that did not fit, records "
         "newer than the log, reason not to use the log",
         (did.get("refused"), did.get("newer"), did.get("unusable")),
         (0, 0, None))
    c.eq("the replay", "ntfslog.img", "changes made",
         did.get("changes", 0) > 0, True)
    since = entries = newer = 0
    for lcn in sorted(getattr(ours.source, "clusters", ())):
        there = blocks(windows, lcn)
        for place, (lsn, data, times) in blocks(ours, lcn).items():
            if there.get(place, (None,))[0] != lsn:
                since += 1
                continue
            entries += len(times)
            newer += sum(a != b for a, b in zip(times, there[place][2]))
            c.eq("the replay", "ntfslog.img", "block %x + %d" % place,
                 hashlib.sha256(data).hexdigest(),
                 hashlib.sha256(there[place][1]).hexdigest())
    print("the replay: %d changes made, %d undone; %d file records and index "
          "blocks were changed again by Windows since and are not compared; "
          "%d of %d folder entries in the others have other times or sizes"
          % (did.get("changes", 0), did.get("undone", 0), since, newer,
             entries))
    c.eq("the replay", "ntfslog.img", "at most one in fifty of the entries "
         "has other times", newer * 50 <= entries, True)


def in_log(c, folder):
    said = load(folder, "ntfslog.json")
    changes = [s for s in said["steps"] if s.get("state") == "begin"]
    # The change that Windows recovered it to: the last after which the paths
    # are those that Windows lists.
    first = next(s for s in said["steps"] if "files" in s)
    paths = {f["path"] for f in first["files"]}
    after = {f["path"]: f for f in said["files"]
             if not f["path"].startswith(WINDOWS_OWN)}
    last = 0
    for s in changes:
        do, path = s["do"], s["path"]
        if do in ("create", "folder", "append"):
            paths.add(path)
        elif do == "delete":
            paths.discard(path)
        elif do in ("rename", "move"):
            for p in [p for p in paths
                      if p == path or p.startswith(path + "/")]:
                paths.discard(p)
                paths.add(s["to"] + p[len(path):])
        if {p for p in paths if not p.startswith(WINDOWS_OWN)} == set(after):
            last = s["step"]
    c.eq("the log", "the sample", "a change that Windows recovered it to",
         last > 0, True)

    for image, closed in (("ntfslog.img", False), ("ntfslog-after.img", True)):
        img = ewf.open_image(os.path.join(folder, image))
        layout = volume.scan(img)
        p = next(p for p in layout["partitions"]
                 if p.get("detected") == "NTFS")
        c.eq("the log", image, "said not to have been closed cleanly",
             "was not closed cleanly" in (p.get("note") or ""), not closed)
        fs = ntfs.open_fs(volume.region(img, layout, p))
        report, records = logfile.read_volume(fs, logfile.find(fs))
        stats = report["stats"]
        c.eq("the log", image, "records cut off, or in torn pages",
             (stats["incomplete"], stats["torn_pages"]), (0, 0))
        # Each side of a change is a name put in a folder or taken out of it.
        names = collections.defaultdict(set)
        for r in records:
            for n in r.get("names", ()):
                names[n["name"]].add(r["redo_name"][:3])
        base = os.path.basename
        need = []
        for s in changes:
            if s["step"] > last:
                continue
            if s["do"] in ("delete", "rename", "move"):
                need.append((s, base(s["path"]), "Del"))
            if s["do"] != "delete" and s["do"] != "append":
                need.append((s, base(s.get("to") or s["path"]), "Add"))
        found = [kind in names.get(name, ()) for _s, name, kind in need]
        for (s, name, kind), ok in zip(need, found):
            c.eq("the log", image, "change %d, %s %s" % (
                s["step"], {"Add": "added", "Del": "taken out"}[kind], name),
                ok, True)
        got = listed(fs)
        files = {k: v for k, v in after.items() if not v["dir"]}
        lost = [k for k in files if k not in got]
        differ = [k for k in files if k in got and
                  got[k] != files[k]["sha256"]]
        print("%s: Windows has the files as after change %d, %d names of the "
              "changes are in the log; %d of %d files are as Windows has them"
              % (image, last, sum(found),
                 len(files) - len(lost) - len(differ), len(files)))
        c.eq("the log", image, "files as Windows lists them",
             (lost, differ), ([], []))
        c.eq("the log", image, "files that Windows does not list",
             [k for k in got if k not in files and not k.startswith(
                 (WINDOWS_OWN, "/$", "/<"))], [])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.
                                 RawDescriptionHelpFormatter)
    ap.add_argument("--sample", required=True)
    a = ap.parse_args()
    c = Check()
    for style in ("mbr", "gpt"):
        dynamic(c, a.sample, style)
    in_log(c, a.sample)
    as_recovered(c, a.sample)
    bad = [r for r in c.rows if not r[2]]
    for area in dict.fromkeys(r[0] for r in c.rows):
        rows = [r[2] for r in c.rows if r[0] == area]
        print("%s: %d agree, %d differ" % (area, sum(rows),
                                           len(rows) - sum(rows)))
    for r in bad[:40]:
        print("DIFFERS", r)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
