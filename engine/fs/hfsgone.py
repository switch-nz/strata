"""Deleted files on HFS+ volumes.

When a file is deleted its record is taken out of the catalog. macOS moves the
records after it down over it, so little is left in the catalog itself. But each
change is first written to the volume's journal as whole blocks of the catalog,
and the journal keeps those until it comes round to the same place again. A
catalog block in it still has the records that were there then: a file's name,
its folder, its times, its size and where its first eight pieces were.

The journal, the parts of the catalog's nodes that are not in use, and the
nodes that are not in use at all are gone through for such records. One counts
as a deleted file's when the catalog has nothing with its catalog ID, which a
volume does not use again until all four billion are used up."""

import re
import struct

from . import fatlost

NAME = fatlost.NAME
NODE = fatlost.NODE
NOTE = ("This folder is not on the volume. It lists deleted files and folders "
        "that were in a folder whose own record was not found.")
FOUND = ("This was deleted. Its record was found in %s, and says what the %s was "
         "like when that was written. HFS+ does not record when it was deleted.")
REPLACED = "a catalog block that the volume's journal has a newer copy of"
JOURNAL = "an older copy of a catalog block in the volume's journal"
CATALOG = "a part of the catalog that is not in use any more"
REUSED = (" %d of its %d blocks have been given to something else since, so what "
          "is read there is not this file's.")
FREE = (" None of its %d blocks is in use now. They may have been used and freed "
        "again in between, so verify the content before relying on it.")
CUT = ("Only the first %d of this deleted file's %d bytes can be placed: the record "
       "of its further pieces is gone. They can be read on their own.")
NO_CONTENT = ("Nothing says any more where the content of this deleted file was: %s.")
LINK = "it was one of several names of a file"
PACKED = "macOS had compressed it, and the record of how is gone"

# A key: its length (under 3 * 256), the folder, and the length of the name.
KEY = re.compile(rb"(?s)(?=[\0-\2][^\0].{4}\0[^\0])")
FOLDER, FILE = 1, 2
SIZES = {FOLDER: 88, FILE: 248}
LARGEST = 2 + 516 + 248
READ = 4 << 20
MOST_JOURNAL = 2 << 30
FIRST_CNID = 16


def _records(raw, start, end, next_cnid):
    """(position of the name, of the data, kind, folder) of each file or
    folder record there is between two places."""
    after = start
    for m in KEY.finditer(raw, start, end):
        at = m.start()
        if at < after:
            continue
        if at + 8 > end:
            return
        length, parent, count = struct.unpack_from(">HIH", raw, at)
        if length != 6 + 2 * count or count > 255:
            continue
        data = at + 2 + length
        if data + 88 > end:
            continue
        kind, = struct.unpack_from(">H", raw, data)
        size = SIZES.get(kind)
        if size is None or data + size > end:
            continue
        cnid, = struct.unpack_from(">I", raw, data + 8)
        if not FIRST_CNID <= cnid < next_cnid or not (
                parent == 2 or FIRST_CNID <= parent < next_cnid) \
                or parent == cnid:
            continue
        # A file says that it has a thread record; both have dates.
        made, changed = struct.unpack_from(">II", raw, data + 12)
        if not made and not changed:
            continue
        yield at + 6, data, kind, parent
        after = data + size


def _regions(fs):
    """(where, bytes, start, end) of what can hold old records."""
    tree = fs.catalog
    size = tree.node_size
    held = sum(c for _s, c in tree.fork.extents) * fs.block_size
    for i in range(min(tree.total_nodes, held // size)):
        raw = tree.node(i)
        if len(raw) < size:
            break
        start = 0
        if i in fs.leaves:
            num, = struct.unpack_from(">H", raw, 10)
            if 14 <= size - 2 * (num + 1):
                start, = struct.unpack_from(">H", raw, size - 2 * (num + 1))
        if raw.count(0, start) < size - start:
            yield CATALOG, raw, start, size
        if fs.source is not fs.disk:
            # What the journal has put another block in the place of.
            old = tree.read(i * size, size, fs.disk)
            if old != raw:
                yield REPLACED, old, 0, size
    at, length = fs.journal_place()
    length = min(length, MOST_JOURNAL)
    for off in range(0, length, READ):
        # A block of it goes on in the next piece read.
        raw = fs.disk.read_at(at + off, min(READ + LARGEST, length - off))
        yield JOURNAL, raw, 0, len(raw)


def find(fs):
    """{folder's catalog ID: [entries]} of what was deleted."""
    from .hfsplus import _uni_name
    live = fs._by_cnid
    best = {}
    for where, raw, start, end in _regions(fs):
        for name_at, data, kind, parent in _records(raw, start, end,
                                                    fs.next_cnid):
            cnid, = struct.unpack_from(">I", raw, data + 8)
            if cnid in live:
                continue
            changed = struct.unpack_from(">II", raw, data + 16)[::-1]
            old = best.get(cnid)
            if old is not None and old[0] >= changed:
                continue
            name = _uni_name(raw, name_at)[0]
            piece = raw[data:data + SIZES[kind]]
            rec = (fs._folder if kind == FOLDER else fs._file)(
                piece, 0, name, parent)
            rec["deleted"], rec["_found"] = True, where
            best[cnid] = changed, rec
    out = {}
    for cnid, (_changed, rec) in best.items():
        if rec["is_dir"]:
            pass
        elif (rec["_ftype"], rec["_creator"]) in (
                (b"hlnk", b"hfs+"), (b"fdrp", b"MACS")):
            rec["_no_content"] = LINK
        elif rec["_owner_flags"] & 0x20 and not rec["size"]:
            rec["_no_content"] = PACKED
        # Up to a folder that is there; a ring of folders has none.
        above, seen = rec["parent"], {cnid}
        while above not in live and above in best and above not in seen:
            seen.add(above)
            above = best[above][1]["parent"]
        top = above == 2 or above in live and live[above]["is_dir"]
        folder = best.get(rec["parent"])
        if top or folder is not None and folder[1]["is_dir"] \
                and above not in seen:
            out.setdefault(rec["parent"], []).append(rec)
        else:
            out.setdefault(NODE, []).append(rec)
    return out


def top(path):
    """The folder made for those whose folder is not known."""
    return {"name": NAME, "path": path.rstrip("/") + "/" + NAME,
            "is_dir": True, "cnid": NODE, "parent": 2, "size": 0,
            "valence": 0, "created": None, "modified": None,
            "accessed": None, "attr_modified": None, "deleted": False,
            "made": True}


def in_use(fs, extents):
    """(blocks of these that are in use now, blocks in all)."""
    used = total = 0
    for start, count in extents:
        total += count
        first, end = start // 8, start + count
        for at in range(first, (end + 7) // 8, 1 << 16):
            raw = fs.allocation(at, min(1 << 16, (end + 7) // 8 - at))
            if not raw:
                break
            bits = int.from_bytes(raw, "big")
            if at == first:
                bits &= (1 << 8 * len(raw) - start % 8) - 1
            over = (at + len(raw)) * 8 - end
            used += bin(bits >> over if over > 0 else bits).count("1")
    return used, total


def text(fs, entry, extents):
    """What is known of a deleted file, for its details."""
    out = FOUND % (entry["_found"], "folder" if entry["is_dir"] else "file")
    if entry["is_dir"]:
        return out
    if entry.get("_no_content"):
        return out + " " + NO_CONTENT % entry["_no_content"]
    used, total = in_use(fs, extents)
    if used:
        out += REUSED % (used, total)
    elif total:
        out += FREE % total
    return out
