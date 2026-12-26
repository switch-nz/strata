"""An NTFS volume (imagebuild_ntfs) that was cut off, with changes that are
only in its log.

`Log` puts together what NTFS writes for a transaction, and a checkpoint with
its tables, whose layout is that of logs written by Windows XP (`wide` False)
and by 64-bit systems. This module does not import the engine."""

import struct

import imagebuild_logfile as lf
import imagebuild_ntfs as ntfs

FREE = 101                  # clusters from here on are not used
MFT_ATTR, INDEX_ATTR, BITMAP_ATTR = range(3)    # places in the open files
OPEN = ((0x80, 0), (0xA0, 5), (0x80, 6))
FORGET = dict(redo_op=0x1B, undo_op=1)


def table(entries, size):
    """A table of the checkpoint: a header, then entries of `size` bytes."""
    head = struct.pack("<HHH6xIII", size, len(entries), len(entries), 0, 0, 0)
    return head + b"".join(e.ljust(size, b"\0") for e in entries)


def opened(kind, ref, wide=True):
    if wide:
        return struct.pack("<IIIIQQQ", 0xFFFFFFFF, 0, kind, 0, ref, 0, 0)
    return struct.pack("<IIQQIIIII", 0xFFFFFFFF, 0, ref, 0, 0, kind, 0, 0, 0)


def place(n, wide=True):
    """Where in the table the entry `n` is, by which the log names it."""
    return 24 + n * (40 if wide else 44)


def dirty(attribute, vcn, lcn, lsn, wide=True):
    head = struct.pack("<IIII", 0xFFFFFFFF, attribute, 4096, 1)
    return head + (b"" if wide else bytes(4)) + struct.pack(
        "<QQQ", vcn, lsn, lcn)


def on_record(n, redo_op, undo_op, at, offset=0, wide=True, **kw):
    """A change to file record `n`, `at` bytes into it."""
    return dict(redo_op=redo_op, undo_op=undo_op, rec_off=at,
                attr_off=offset, vcn=n, lcns=(ntfs.MFT_LCN + n,),
                attr=place(MFT_ATTR, wide), **kw)


def on_root(redo_op, undo_op, offset, wide=True, **kw):
    """A change to the block with the root folder's index."""
    return dict(redo_op=redo_op, undo_op=undo_op, rec_off=0, attr_off=offset,
                vcn=0, lcns=(ntfs.ROOT_INDX_LCN,),
                attr=place(INDEX_ATTR, wide), **kw)


def plain(raw):
    """A record or index block with its update sequence array taken out."""
    out, at = bytearray(raw), struct.unpack_from("<H", raw, 4)[0]
    for i in range(1, len(raw) // 512 + 1):
        out[i * 512 - 2:i * 512] = raw[at + 2 * i:at + 2 * i + 2]
    return out


def record_of(img, n):
    at = ntfs.MFT_LCN * ntfs.CLUSTER + n * ntfs.RECORD
    return plain(img[at:at + ntfs.RECORD])


def attribute(rec, kind):
    """(where it begins, its bytes) of the first attribute of a kind."""
    at, = struct.unpack_from("<H", rec, 20)
    while True:
        this, size = struct.unpack_from("<II", rec, at)
        if this == kind:
            return at, bytes(rec[at:at + size])
        assert this != 0xFFFFFFFF
        at += size


def entry(block, name):
    """(where it begins, its bytes) of a file's entry in an index block."""
    at = 24 + struct.unpack_from("<I", block, 24)[0]
    while True:
        size, _key, flags = struct.unpack_from("<HHH", block, at + 8)
        if flags & 2:
            return at, None
        n = block[at + 80]
        if block[at + 82:at + 82 + 2 * n].decode("utf-16-le") == name:
            return at, bytes(block[at:at + size])
        at += size


def renamed(img, wide=True):
    """The changes that give hello.txt another name."""
    n = ntfs.REC["hello"]
    at, old = attribute(record_of(img, n), 0x30)
    body = ntfs.file_name_body("another.txt", 5, size=len(ntfs.HELLO_TEXT))
    new = ntfs.resident_attr(0x30, body, attr_id=9, indexed=True)
    root = plain(img[ntfs.ROOT_INDX_LCN * ntfs.CLUSTER:][:ntfs.INDEX_BLOCK])
    where, gone = entry(root, "hello.txt")
    first, _ = entry(root, "ads.txt")
    added = ntfs._index_entries([(n, body)])[:-16]
    return [
        on_root(0x0F, 0x0E, where, wide, undo=gone),
        on_record(n, 0x06, 0x05, at, wide=wide, undo=old),
        on_record(n, 0x05, 0x06, at, wide=wide, redo=new),
        # It comes before the others by its name's first letter but one.
        on_root(0x0E, 0x0F, entry(root, "ads.txt")[0]
                + len(entry(root, "ads.txt")[1]), wide, redo=added),
    ]


def removed(img, name, wide=True):
    """The change that takes a name out of the root folder."""
    root = plain(img[ntfs.ROOT_INDX_LCN * ntfs.CLUSTER:][:ntfs.INDEX_BLOCK])
    where, gone = entry(root, name)
    return [on_root(0x0F, 0x0E, where, wide, undo=gone)]


def chained(changes, tx=24, end=True):
    """Changes as one transaction: which the one before each is, is filled in
    by `log`."""
    out = [dict(c, tx=tx, chain=True) for c in changes]
    return out + ([dict(FORGET, tx=tx)] if end else [])


def log(specs, wide=True, pages=6, version=(1, 1), drop=(), after=(),
        dirty_pages=None):
    """The log: `specs`, then a checkpoint for which nothing of them is on
    the disk, then `after`. `drop` leaves tables out: "open", "dirty"."""
    def build(lsns):
        out, last = [], {}
        # What stands before the checkpoint and its tables, and after.
        order = list(specs) + ["open", "dirty", "checkpoint"] + list(after)
        for i, s in enumerate(order):
            if s == "open":
                s = dict(redo_op=0x1D, undo_op=0, redo=table(
                    [opened(k, r, wide) for k, r in OPEN], 40 if wide else 44))
            elif s == "dirty":
                places = dirty_pages
                if places is None:
                    places = {}
                    for j, c in enumerate(specs):
                        for lcn in c.get("lcns", ()):
                            places.setdefault((c["attr"], c["vcn"]),
                                              (lcn, lsns[j]))
                s = dict(redo_op=0x1F, undo_op=0, redo=table(
                    [dirty(a, v, lcn, lsn, wide)
                     for (a, v), (lcn, lsn) in places.items()],
                    40 if wide else 44))
            elif s == "checkpoint":
                size = [len(out[i - 2]["redo"]), len(out[i - 1]["redo"])]
                s = dict(type="checkpoint", raw=struct.pack(
                    "<IIQQQQQIIII", 1 if wide else 0, 0, lsns[i - 2],
                    0 if "open" in drop else lsns[i - 2], 0,
                    0 if "dirty" in drop else lsns[i - 1], 0, size[0], 0,
                    size[1], 0).ljust(112, b"\0"))
            elif s.get("chain"):
                s = dict(s, prev=last.get(s["tx"], 0),
                         undo_next=last.get(s["tx"], 0))
                last[s["tx"]] = lsns[i]
            elif s.get("tx"):
                last.pop(s["tx"], None)
            out.append(s)
        return out, len(specs) + 2

    lsns = [0] * (len(specs) + len(after) + 3)
    for _ in range(2):
        full, at = build(lsns)
        data, starts = lf.logfile(
            full, log_pages=pages, clean=False, version=version,
            first=34 if version[0] == 2 else 4,
            restarts_lsn=lsns[at] or 1)
        lsns = [lf.lsn_for(7, s) for s in starts]
    data = bytearray(data)
    for page in (0, 4096):
        # The oldest record that is still needed.
        fixed = plain(data[page:page + 4096])
        struct.pack_into("<Q", fixed, 0x30 + 0x30, min(lsns))
        data[page:page + 4096] = lf.with_usa(fixed, usa_off=0x1E)
    return bytes(data), starts


def volume(specs, **kw):
    """The volume whose log holds these changes, none of them in place."""
    return lf.ntfs_with_logfile(log(specs, **kw)[0])


def with_unfinished(wide=True, version=(1, 1), **kw):
    """hello.txt was renamed, and big.bin was being deleted: the first is to
    be done, and the second to be undone."""
    img = ntfs.build_ntfs()
    return volume(chained(renamed(img, wide)),
                  after=chained(removed_later(img, wide), end=False),
                  wide=wide, version=version, **kw)


def removed_later(img, wide=True):
    """big.bin's name going, as the block is once hello.txt is renamed."""
    change = removed(img, "big.bin", wide)[0]
    size = len(ntfs._index_entries([(16, ntfs.file_name_body(
        "another.txt", 5))])) - 16
    return [dict(change, attr_off=change["attr_off"] + size)]
