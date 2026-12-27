#!/usr/bin/env python3
"""Does an NTFS volume, as Strata reads it, hold together? No other reader is
needed: NTFS keeps the same facts in more than one place.

  python3 tests/crosscheck_consistency.py            the published images of
                                                     tests/crosscheck_public.json
  python3 tests/crosscheck_consistency.py --public 'nps*'   some of them
  python3 tests/crosscheck_consistency.py IMAGE...          other images
  python3 tests/crosscheck_consistency.py --leave-log ...   without the changes
                                                     that are only in the log

- Each cluster that a file has must be marked as used in $Bitmap, no two files
  may have the same one, and each cluster marked as used must be a file's.
- Each name in a folder's index must be in the file's own record, with the same
  sequence number, and each name in a record must be in its folder's index.

On a volume that was in use when it was imaged this holds only once the changes
in $LogFile are in place, each of them and none twice, so it is a test of that
part which does not depend on what another program makes of the log. A volume
that is damaged, or was written by something else than Windows, can fail it by
itself: the counts are printed, and the reason has to be looked for.

The volume's shadow copies are checked in the same way.

Names are printed only for published images, or with --names. Exits with 1 when
something does not add up."""

import argparse
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
import crosscheck_public as public                              # noqa: E402
from engine import ewf, logfile, volume, vss                         # noqa: E402
from engine.fs import ntfs                                      # noqa: E402

FILE_NAME, DATA, INDEX_ROOT, INDEX_ALLOCATION, BITMAP = \
    0x30, 0x80, 0x90, 0xA0, 0xB0
NUMBER = (1 << 48) - 1
SHOWN = 6


def _name(value):
    return value[66:66 + 2 * value[64]].decode("utf-16-le", "replace")


def _entries(node, at):
    """(file, sequence, name) of each entry of an index node whose header is
    at `at`."""
    first, used = struct.unpack_from("<II", node, at)
    pos, end = at + first, min(at + used, len(node))
    while pos + 16 <= end:
        ref, length, size, flags = struct.unpack_from("<QHHH", node, pos)
        if flags & 2 or length < 16:
            return
        if size >= 66:
            yield ref & NUMBER, ref >> 48, _name(node[pos + 16:pos + 16 + size])
        pos += length


def _bit(bits, n):
    return n >> 3 < len(bits) and bits[n >> 3] >> (n & 7) & 1


def _index(fs, number):
    """What the index of the folder `number` holds, and how many blocks of it
    cannot be read."""
    attrs = [a for a in fs.record(number, cache=False).attrs
             if a.name == "$I30"]
    found, bad = [], 0
    for a in attrs:
        if a.type_id == INDEX_ROOT and a.resident:
            found += _entries(a.body, 16)
    bits = [a for a in attrs if a.type_id == BITMAP]
    parts = sorted((a for a in attrs if a.type_id == INDEX_ALLOCATION),
                   key=lambda a: a.start_vcn)
    if bits and parts:
        bits = bits[0].body if bits[0].resident else fs.read_attr(bits[0])
        size = fs.cluster_size
        data = b"".join(
            bytes(n * size) if lcn is None else
            fs.source.read_at(lcn * size, n * size)
            for a in parts for lcn, n in a.runs)
        for i in range(len(data) // fs.index_size):
            if not _bit(bits, i):
                continue
            node = data[i * fs.index_size:(i + 1) * fs.index_size]
            node = logfile.apply_fixups(node) if node[:4] == b"INDX" else None
            if node is None:
                bad += 1
            else:
                found += _entries(node, 24)
    return found, bad


def check(fs, label, show):
    """Compare what the volume says twice. The number of things that differ."""
    owner = bytearray(fs.cluster_count)
    twice, sequence, folders, names = 0, {}, [], set()
    for n in range(fs.record_count):
        r = fs.record(n, cache=False, follow_list=False)
        if r is None or not r.valid or not r.in_use:
            continue
        sequence[n] = r.sequence
        if r.is_dir and not r.base_reference:
            folders.append(n)
        for a in r.attrs:
            if a.type_id == FILE_NAME and a.resident and len(a.body) >= 66:
                parent, = struct.unpack_from("<Q", a.body)
                names.add((parent & NUMBER, parent >> 48,
                           r.base_reference or n, _name(a.body)))
            for lcn, count in a.runs:
                if lcn is None:
                    continue
                twice += sum(owner[lcn:lcn + count])
                owner[lcn:lcn + count] = b"\1" * count
    bitmap = next(a for a in fs.record(6).attrs
                  if a.type_id == DATA and not a.name)
    bits = fs.read_attr(bitmap)
    free = lost = 0
    for n, used in enumerate(owner):
        marked = _bit(bits, n)
        free += bool(used and not marked)
        lost += bool(marked and not used)
    listed, unreadable = set(), 0
    for n in folders:
        found, bad = _index(fs, n)
        unreadable += bad
        listed.update((n,) + f for f in found)
    in_folder = {(folder, file, name) for folder, file, _, name in listed}
    in_record = {(folder, file, name) for folder, _, file, name in names}
    old = sum(sequence.get(file) != s for _, file, s, _ in listed) + \
        sum(sequence.get(folder) != s for folder, s, _, _ in names)
    only_folder, only_record = in_folder - in_record, in_record - in_folder
    problems = (
        ("clusters that two files have", twice),
        ("clusters of files that $Bitmap has as free", free),
        ("used clusters that are no file's", lost),
        ("index blocks that cannot be read", unreadable),
        ("names only in a folder", len(only_folder)),
        ("names only in a file's record", len(only_record)),
        ("references to another file's sequence number", old))
    done = fs.info().get("log_replayed")
    print("%s: %d used clusters, %d names%s; %s" % (
        label, sum(owner), len(in_folder | in_record),
        ", %d changes from the log" % done["changes"] if done else "",
        ", ".join("%d %s" % (n, what) for what, n in problems if n)
        or "all of it adds up"))
    if show:
        for what, some in (("folder", only_folder), ("record", only_record)):
            for folder, file, name in sorted(some)[:SHOWN]:
                print("    only in the %s: file %d in folder %d, %s" % (
                    what, file, folder, ascii(name)))
    return sum(n for _, n in problems)


def volumes(path):
    img = ewf.open_image(path)
    layout = volume.scan(img)
    for part in layout["partitions"]:
        if "NTFS" in (part.get("detected") or ""):
            source = volume.region(img, layout, part)
            yield str(part["offset"]), source
            # Its shadow copies are volumes too.
            for i, copy in enumerate(vss.snapshots(source)["snapshots"]):
                yield "%d, shadow copy of %s" % (
                    part["offset"], copy["created_at"]), \
                    vss.open_snapshot(source, i, {})


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.
                                 RawDescriptionHelpFormatter)
    ap.add_argument("images", nargs="*")
    ap.add_argument("--public", nargs="*", metavar="PATTERN")
    ap.add_argument("--names", action="store_true")
    ap.add_argument("--leave-log", action="store_true")
    ap.add_argument("--cache", default=os.path.join(
        os.path.dirname(HERE), "crosscheck-cache"))
    a = ap.parse_args()
    if a.leave_log:
        ntfs.NtfsFS._replay = lambda self: None
    todo = [(p, os.path.basename(p), a.names) for p in a.images]
    if a.public is not None or not a.images:
        todo += [(public.fetch(image, a.cache), image.id, True)
                 for image in public.images(a.public)
                 if not image.entry.get("unlock")]
    bad = 0
    for path, name, show in todo:
        try:
            for where, source in volumes(path):
                bad += check(ntfs.open_fs(source), "%s at %s" % (name, where),
                             show)
        except ewf.UnsupportedContainer as exc:
            print("%s: not opened (%s)" % (name, str(exc)[:100]))
    print("%d things do not add up" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
