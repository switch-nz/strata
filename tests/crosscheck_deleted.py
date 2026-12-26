#!/usr/bin/env python3
"""Compare the deleted files Strata lists with The Sleuth Kit's, on NTFS, FAT,
exFAT and ext.

  python3 tests/crosscheck_deleted.py                 the published images of
                                                      tests/crosscheck_public.json
  python3 tests/crosscheck_deleted.py --public 'nps*' some of them
  python3 tests/crosscheck_deleted.py IMAGE...        other images

tests/crosscheck.py compares the files that are there, and this the ones that
are not any more: for each file record that is not in use, both must list the
same names under the same folders, and in the same place (its folder, or
$OrphanFiles when the folder is gone) with the same size. Names that The Sleuth
Kit takes from the unused parts of a folder's index and whose record is a
different file now must be listed in that folder too; Strata finds more of
those, and how many is printed. So is how many files The Sleuth Kit lists
twice, in their folder and in $OrphanFiles.

On FAT, exFAT and ext every name that The Sleuth Kit finds in a folder must be
listed there. How many are older copies of the name of a file that is still
there, on ext, is printed. Sizes are compared on FAT and exFAT; on ext the inode
a deleted name points to is often another file's by now, which Strata says and
The Sleuth Kit marks. For what it puts in $OrphanFiles on FAT and exFAT, found by
going through the whole volume, how much of it Strata lists with the same name
and size is printed, with what it does not list: single entries that are not in
a folder's cluster. On ext every inode in it must be listed by Strata as deleted,
in its folder or in $OrphanFiles.
tests/crosscheck_lostfolders.py makes volumes for this and is strict about it.

Names are printed only for published images, or with --names. Exits with 1
when anything differs. Needs The Sleuth Kit's fls (apt install sleuthkit)."""

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]

import crosscheck_public as public                            # noqa: E402
from engine import ewf, filesearch, volume                    # noqa: E402
from engine.fs import ntfs                                    # noqa: E402

SHOWN = 10


def ours(fs):
    """{(record, path): size} of what is listed as deleted, the paths of
    which only a name is left, and every path."""
    files, left, every = {}, set(), set()
    for e in filesearch.collect(fs, fs.root_node):
        path = e["path"].strip("/")
        every.add(path)
        if e.get("name_only"):
            left.add(path)
        elif e.get("deleted") and not e["name"].startswith("<"):
            files[e["mft"], path] = 0 if e["is_dir"] else e["size"]
    return files, left, every


LINE = re.compile(r"(\S)/(\S) \* (\d+)(?:-\d+-\d+)?(\(realloc\))?:\t(.*)")


def theirs(path, offset):
    """The same from The Sleuth Kit's fls, and how many names it has of
    records that are something else now."""
    got = subprocess.run(
        ["fls", "-f", "ntfs", "-o", str(offset // 512), "-r", "-p", "-d",
         "-l", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if got.returncode:
        raise ValueError(got.stderr.decode("utf-8", "replace").strip())
    out, reused = {}, set()
    for line in got.stdout.decode("utf-8", "replace").splitlines():
        m = LINE.match(line)
        if not m:
            continue
        kind, now, record, again, rest = m.groups()
        cells = rest.split("\t")
        where = cells[0]
        if again or now == "-":
            reused.add((record, where.split(":")[0]))
        elif ":" not in where:          # a stream is part of its file
            out[int(record), where] = 0 if now == "d" else int(cells[5])
    return out, reused


KINDS = (("NTFS", "ntfs"), ("FAT", "fat"), ("exFAT", "exfat"), ("ext", "ext"))
OTHER = re.compile(r"\S/(\S) \* \d+(\(realloc\))?:\t(.*)")


def compare_names(path, name, show, fs, kind, offset, strict):
    """How many differences there are in the names in folders, and when
    `strict` in $OrphanFiles too."""
    mine, there, numbers = {}, set(), set()
    for e in filesearch.collect(fs, getattr(fs, "root_node", None)):
        if e.get("deleted"):
            numbers.add(e.get("number"))
            size = 0 if e["is_dir"] else e["size"]
            base = e["path"].strip("/").rpartition("/")[0]
            for n in {e["name"], e.get("short_name") or e["name"]}:
                mine.setdefault((base + "/" + n).strip("/"), []).append(size)
        else:
            there.add(e["path"].strip("/"))
    got = subprocess.run(
        ["fls", "-f", kind, "-o", str(offset // 512), "-r", "-p", "-d", "-l",
         path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if got.returncode:
        print("%s: The Sleuth Kit does not read it (%s)" % (
            name, got.stderr.decode("utf-8", "replace").strip()[:80]))
        return 0
    agree, orphans, twice, still, bad = 0, 0, 0, 0, []
    where, missed = {}, []
    sizes = {}                  # by name alone: it lists orphans in one place
    for k, v in mine.items():
        sizes.setdefault(k.split("/")[-1], []).extend(v)
    for line in got.stdout.decode("utf-8", "replace").splitlines():
        m = OTHER.match(line)
        if not m:
            continue
        cells = m.group(3).split("\t")
        size = 0 if m.group(1) == "d" else int(cells[5])
        if cells[0].startswith("$OrphanFiles/"):
            orphans += 1
            last = cells[0].split("/")[-1]
            if kind == "ext":
                if int(last.rsplit("-", 1)[1]) not in numbers:
                    bad.append((cells[0], None, size))
            elif size not in sizes.get(last, ()):
                missed.append((cells[0], size))
        elif cells[0].endswith("/^"):
            continue            # its sign for a control character: no name
        elif kind == "ext" and cells[0] in there:
            still += 1          # an older copy of a name in use
        elif cells[0] not in mine:
            where.setdefault(cells[0].split("/")[-1], []).append(cells[0])
        elif kind != "ext" and size and size not in mine[cells[0]] \
                and any(mine[cells[0]]):
            bad.append((cells[0], mine[cells[0]], size))
        else:
            agree += 1
    for last, paths in sorted(where.items()):
        # Two deleted folders can name one place. The place says whose it is,
        # and Strata lists what is in it there only.
        if kind == "fat" and any(k.split("/")[-1] == last for k in mine):
            twice += len(paths)
        else:
            bad += [(k, None, None) for k in paths]
    print("%s at %d (%s): %d deleted names agree, %d differ; %d that The "
          "Sleuth Kit lists in a second folder too, %d that are older copies of "
          "names in use, %d in its $OrphanFiles" % (
              name, offset, fs.name, agree, len(bad), twice, still, orphans))
    for k, a, b in bad[:SHOWN]:
        print("    %s here %s, there %s" % (ascii(k) if show else "", a, b))
    if kind != "ext" and orphans:
        print("    %d of the names in $OrphanFiles are listed here with the "
              "same size" % (orphans - len(missed)))
    for k, size in missed[:SHOWN]:
        print("    in $OrphanFiles, not here: %s, %d bytes" % (
            ascii(k) if show else "", size))
    return len(bad) + (len(missed) if strict else 0)


def compare(path, name, show, strict=False):
    """How many differences there are in the volumes of an image."""
    try:
        img = ewf.open_image(path)
    except Exception as exc:
        print("%s: not opened (%s)" % (name, str(exc)[:80]))
        return 0
    bad = 0
    layout = volume.scan(img)
    for p in layout["partitions"]:
        kind = next((k for start, k in KINDS
                     if (p.get("detected") or "").startswith(start)), None)
        if not kind or p.get("pieces"):
            continue
        source = volume.region(img, layout, p)
        try:
            fs = ntfs.open_fs(source)
        except ValueError as exc:
            print("%s: not opened (%s)" % (name, str(exc)[:80]))
            continue
        if kind != "ntfs":
            bad += compare_names(path, name, show, fs, kind, p["offset"],
                                 strict)
            continue
        mine, left, every = ours(fs)
        names = {}
        for n, where in mine:
            names.setdefault(n, []).append(where)
        try:
            them, reused = theirs(path, p["offset"])
        except ValueError as exc:
            print("%s: The Sleuth Kit does not read it (%s)" % (
                name, str(exc)[:80]))
            continue
        # It lists some files in their folder and in $OrphanFiles as well.
        again = {(int(n), where) for n, where in reused}
        twice = {(n, where) for n, where in set(them) - set(mine)
                 if where == "$OrphanFiles/" + where.split("/")[-1]
                 and any((n, k) in them or (n, k) in again
                         for k in names.get(n, ())
                         if k.split("/")[-1] == where.split("/")[-1])}
        for n, where in twice:
            them.pop((n, where))
            for k in names[n]:
                them.setdefault((n, k), mine[n, k])
        lost = set(them) - set(mine)
        more = set(mine) - set(them)
        size = {k for k in set(mine) & set(them) if mine[k] != them[k]}
        there = {where for _n, where in reused}
        unnamed = there - every
        bad += len(lost) + len(more) + len(size) + len(unnamed)
        print("%s at %d: %d deleted files agree, %d of them in $OrphanFiles; "
              "%d only The Sleuth Kit lists, %d only Strata, %d sizes differ "
              "(%d files The Sleuth Kit lists in their folder and in "
              "$OrphanFiles too). Names left in indexes: %d that The Sleuth "
              "Kit lists, %d of them missing here, %d more here" % (
                  name, p["offset"], len(set(mine) & set(them)) - len(size),
                  sum(k[1].startswith("$OrphanFiles/")
                      for k in set(mine) & set(them)),
                  len(lost), len(more), len(size), len(twice),
                  len(there), len(unnamed), len(left - there)))
        for what, keys in (("only The Sleuth Kit", lost),
                           ("only Strata", more), ("size", size),
                           ("name missing", {(-1, w) for w in unnamed})):
            for k in sorted(keys)[:SHOWN]:
                print("    %s: record %d %s %s %s" % (
                    what, k[0], ascii(k[1]) if show else "",
                    mine.get(k), them.get(k)))
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.
                                 RawDescriptionHelpFormatter)
    ap.add_argument("images", nargs="*")
    ap.add_argument("--public", nargs="*", metavar="PATTERN")
    ap.add_argument("--names", action="store_true")
    ap.add_argument("--cache", default=os.path.join(
        os.path.dirname(HERE), "crosscheck-cache"))
    a = ap.parse_args()
    bad = 0
    for path in a.images:
        bad += compare(path, os.path.basename(path), a.names)
    if a.public is not None or not a.images:
        for image in public.images(a.public):
            if image.entry.get("unlock"):
                continue
            bad += compare(public.fetch(image, a.cache), image.id, True)
    print("%d differences" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
