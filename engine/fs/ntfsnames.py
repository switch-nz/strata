"""Names of deleted files that are left in a folder's index on NTFS.

A folder keeps a sorted index of what is in it, in blocks. When a name is
taken out, the ones after it move down over it, and what was at the end stays
where it was, behind the part of the block that is in use. Blocks that are
given up keep all they had. Each entry holds a whole copy of the file's
$FILE_NAME: its name, its size and four times, and says which file record it
had. So the names of deleted files are found here after their file records
were used again for other files, and so are the names that files had before
they were renamed or moved. The index of a small folder is in the folder's own
file record, and the end of that keeps names in the same way."""

import struct

FILE_NAME = 66          # length of a $FILE_NAME before the name itself
INDEX_ROOT, INDEX_ALLOCATION, BITMAP = 0x90, 0xA0, 0xB0
MAX_BLOCK = 1 << 16
MAX_READ = 64 << 20     # of one folder's index


class Name(object):
    """One entry: `ref` is the file record's number and sequence number, or
    None when the start of the entry has been written over."""
    __slots__ = ("name", "space", "ref", "times", "size", "flags", "offset")

    def __init__(self, raw, at, ref, offset):
        # One that was written over is not known.
        self.times = tuple(t if _time_ok(t) else 0 for t in
                           struct.unpack_from("<4Q", raw, at + 8))
        self.size, = struct.unpack_from("<Q", raw, at + 48)
        self.flags, = struct.unpack_from("<I", raw, at + 56)
        count, self.space = raw[at + 64], raw[at + 65]
        self.name = raw[at + 66:at + 66 + count * 2].decode(
            "utf-16-le", "replace")
        self.ref, self.offset = ref, offset


def _time_ok(t):
    """Times from 1970 to 2200: a FILETIME counts from 1601. Some tools and
    drivers leave one at zero."""
    return t == 0 or 0x019DB1DED53E8000 <= t < 0x02A00000_00000000


def _plausible(raw, at, end, folder, whole=False):
    """Whether a $FILE_NAME in `folder` (a reference) is at `at`. `whole` says
    that the entry's own start is there and fits: then up to two of the times
    can have been written over by the 16 bytes that end what is in use."""
    if at + FILE_NAME > end or \
            struct.unpack_from("<Q", raw, at)[0] != folder:
        return False
    count, space = raw[at + 64], raw[at + 65]
    if not count or space > 3 or at + FILE_NAME + count * 2 > end:
        return False
    good = [_time_ok(t) and t
            for t in struct.unpack_from("<4Q", raw, at + 8)]
    return any(good) and good.count(False) <= (2 if whole else 0) \
        and b"\0\0" not in (
            raw[k:k + 2] for k in range(at + 66, at + 66 + count * 2, 2))


def _scan(raw, start, end, folder, base):
    at = (start + 7) & ~7
    while at + FILE_NAME <= end:
        ref, need = None, FILE_NAME + raw[at + 64] * 2
        if at >= 16:
            number, length, key = struct.unpack_from("<QHH", raw, at - 16)
            # What is in use ends with 16 bytes that can cover the start of
            # the entry, and then these say something else.
            if key == need and need + 16 <= length <= need + 32 \
                    and number >> 48:
                ref = number
        if not _plausible(raw, at, end, folder, ref is not None):
            at += 8
            continue
        yield Name(raw, at, ref, None if base is None else base + at)
        at += (need + 7) & ~7


def _blocks(fs, attr, size):
    """(number, media offset or None, bytes) of each block of the index."""
    total = min(attr.real_size, MAX_READ)
    where = fs.attribute_extents(attr)
    for k in range(total // size):
        raw = fs.read_attr_range(attr, k * size, size)
        if len(raw) < size:
            return
        want, media = k * size, None
        for ext in where:
            if want < ext["length"]:
                if ext["offset"] is not None and \
                        want + size <= ext["length"]:
                    media = ext["offset"] + want
                break
            want -= ext["length"]
        yield k, media, raw


def _entries(raw, start, end, folder, base):
    """The Names that are in use, from the entry at `start`."""
    at = start
    while at + 16 <= end:
        ref, length, key, flags = struct.unpack_from("<QHHI", raw, at)
        if length < 16 or flags & 2:
            return
        if key >= FILE_NAME and at + length <= end and \
                FILE_NAME + raw[at + 16 + 64] * 2 <= length - 16:
            yield Name(raw, at + 16, ref,
                       None if base is None else base + at + 16)
        at += length


def _record_end(fs, rec, folder):
    """The Names in the part of a folder's file record that is not in use."""
    from .ntfs import apply_fixups
    at = getattr(rec, "record_offset", None)
    raw = b"" if at is None else fs.source.read_at(at, fs.record_size)
    if len(raw) < fs.record_size or raw[:4] != b"FILE":
        return
    raw, _ok = apply_fixups(raw, fs.bytes_per_sector)
    used, = struct.unpack_from("<I", raw, 24)
    if 48 <= used < len(raw):
        for found in _scan(raw, used, len(raw), folder, at):
            yield found


def names(fs, rec):
    """(in use, Name) for each name in folder `rec`'s index: those in use, and
    those in the parts that are not, there and in its file record. The index of a deleted folder has none
    in use: its record's number has gone up by one since."""
    from .ntfs import apply_fixups
    live = rec.in_use
    folder = rec.number | (rec.sequence if live
                           else (rec.sequence - 1) or 0xFFFF) << 48
    parts = {a.type_id: a for a in rec.attrs if a.name == "$I30"}
    root, blocks = parts.get(INDEX_ROOT), parts.get(INDEX_ALLOCATION)
    if root is None or not root.resident or len(root.body or b"") < 32:
        return
    if live:
        first, = struct.unpack_from("<I", root.body, 16)
        for found in _entries(root.body, 16 + first, len(root.body), folder,
                              None):
            yield True, found
    for found in _record_end(fs, rec, folder):
        yield False, found
    if blocks is None or blocks.resident:
        return
    size, = struct.unpack_from("<I", root.body, 8)
    if not 512 <= size <= MAX_BLOCK or size & size - 1:
        return
    used = fs.read_attr(parts[BITMAP]) if BITMAP in parts else None
    for k, media, raw in _blocks(fs, blocks, size):
        if raw[:4] != b"INDX":
            # Never written, or not an index block at all.
            continue
        raw, _ok = apply_fixups(raw, fs.bytes_per_sector)
        first, length = struct.unpack_from("<II", raw, 24)
        start = 24 + first
        if live and 24 + length <= size and (
                used is None
                or k >> 3 < len(used) and used[k >> 3] >> (k & 7) & 1):
            for found in _entries(raw, start, 24 + length, folder, media):
                yield True, found
            start = max(start, 24 + length)
        for found in _scan(raw, min(start, size), size, folder, media):
            yield False, found
