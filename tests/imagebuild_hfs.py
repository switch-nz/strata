"""Build synthetic classic HFS ("Mac OS Standard") volumes in memory.

Layout follows Inside Macintosh: Files (1992), chapter 2: boot blocks, the
master directory block (MDB) at byte 1024, the volume bitmap from sector 3,
then allocation blocks holding the extents overflow file, the catalog file
and the files' forks; a copy of the MDB in the second-last sector. Both
B-trees are real ones (header node, leaf nodes, an index node above them
when one leaf is not enough) of 512-byte nodes.

Entries are described with File and Dir. A File given `fragments` has its
data fork cut into that many pieces with a free block between each, so that
a fork of more than three pieces continues in the extents overflow file.
`wrap(hfsplus_image)` puts an HFS+ volume inside an HFS wrapper, as Mac OS
8.1 to 10.4 formatted disks.

Images built here are cross-checked against hfsutils and machfs
(tests/crosscheck.py --case 'hfs*'), two readers that share no code with
Strata or with each other."""

import struct

NODE = 512
KIND_INDEX, KIND_HEADER, KIND_LEAF = 0x00, 0x01, 0xFF
MAC_TIME = 3000000000                     # 1999-01-24, local time


class File(object):
    def __init__(self, name, data=b"", rsrc=b"", ftype=b"TEXT",
                 creator=b"ttxt", fragments=1, locked=False, times=None):
        self.name, self.data, self.rsrc = name, data, rsrc
        self.ftype, self.creator = ftype, creator
        self.fragments, self.locked = fragments, locked
        self.times = times or (MAC_TIME, MAC_TIME + 60, 0)
        self.cnid = None


class Dir(object):
    def __init__(self, name, children=(), times=None):
        self.name, self.children = name, list(children)
        self.times = times or (MAC_TIME, MAC_TIME + 120, 0)
        self.cnid = None


def mac(name):
    """A name as HFS stores it: Mac Roman, at most 31 bytes."""
    raw = name.encode("mac_roman")
    if len(raw) > 31:
        raise ValueError("HFS names are at most 31 bytes: %r" % name)
    return raw


def _sort_name(raw):
    # Mac OS orders names case-insensitively (RelString). For the ASCII
    # names the tests sort, upper-casing them gives the same order.
    return bytes(c - 32 if 0x61 <= c <= 0x7A else c for c in raw)


def cat_key(parent, raw):
    body = b"\x00" + struct.pack(">I", parent) + bytes([len(raw)]) + raw
    return bytes([len(body)]) + body


def _pad(b):
    return b + b"\x00" * (len(b) & 1)


def _node(kind, height, records, flink=0, blink=0):
    node = bytearray(NODE)
    struct.pack_into(">IIBBH", node, 0, flink, blink, kind, height,
                     len(records))
    at, offs = 14, []
    for r in records:
        offs.append(at)
        node[at:at + len(r)] = r
        at += len(r)
    offs.append(at)
    if at + 2 * len(offs) > NODE:
        raise ValueError("records do not fit in a node")
    for i, o in enumerate(offs):
        struct.pack_into(">H", node, NODE - 2 * (i + 1), o)
    return bytes(node)


def btree(records, max_key_len):
    """A B-tree file from [(sort key, key bytes, data bytes)]."""
    records = sorted(records, key=lambda r: r[0])
    leaves, cur, used = [], [], 0
    for _sort, key, data in records:
        rec = _pad(key) + data
        need = len(rec) + 2
        if cur and 14 + used + need + 2 > NODE:
            leaves.append(cur)
            cur, used = [], 0
        cur.append((key, rec))
        used += need
    if cur:
        leaves.append(cur)
    nodes = {}
    n = len(leaves)
    for i, group in enumerate(leaves):
        nodes[1 + i] = _node(KIND_LEAF, 1, [r for _k, r in group],
                             flink=2 + i if i + 1 < n else 0,
                             blink=i if i else 0)
    depth, root = (1, 1) if n else (0, 0)
    # Index levels until one node holds them all: each child's first key,
    # padded to the maximum key length as HFS index records are, and the
    # child's node number.
    level = [(group[0][0], 1 + i) for i, group in enumerate(leaves)]
    per_node = (NODE - 14 - 2) // (len(_pad(bytes(max_key_len + 1))) + 4 + 2)
    next_num = n + 1
    while len(level) > 1:
        depth += 1
        upper = []
        for at in range(0, len(level), per_node):
            chunk = level[at:at + per_node]
            index = []
            for key, child in chunk:
                key = bytes([max_key_len]) + key[1:].ljust(max_key_len, b"\x00")
                index.append(_pad(key) + struct.pack(">I", child))
            nodes[next_num] = _node(KIND_INDEX, depth, index)
            upper.append((chunk[0][0], next_num))
            next_num += 1
        level = upper
    if level and depth > 1:
        root = level[0][1]
    total = max(nodes) + 1 if nodes else 1
    head = struct.pack(">HIIIIHHII", depth, root, len(records),
                       1 if n else 0, n, NODE, max_key_len, total, 0)
    bitmap = bytearray(256)
    for i in range(total):
        bitmap[i // 8] |= 0x80 >> (i % 8)
    hdr = _node(KIND_HEADER, 0, [head + bytes(106 - len(head)), bytes(128),
                                 bytes(bitmap)])
    out = bytearray(hdr)
    for i in range(1, total):
        out += nodes.get(i, bytes(NODE))
    return bytes(out)


def build(entries, name="Strata HFS", block_size=1024, spare_blocks=64,
          dirty=False, min_size=800 * 1024):
    """An HFS volume holding `entries` (File and Dir objects), at least
    `min_size` bytes (an 800K floppy, the smallest volume hfsutils mounts)."""
    # Catalog IDs: 2 is the root, 16 the first user entry.
    folders, files = [], []
    next_cnid = [16]

    def number(items, parent):
        for e in items:
            e.cnid = next_cnid[0]
            next_cnid[0] += 1
            e.parent = parent
            if isinstance(e, Dir):
                folders.append(e)
                number(e.children, e.cnid)
            else:
                files.append(e)
    number(entries, 2)

    def blocks(n):
        return -(-n // block_size)

    # Allocation: extents file, catalog file, then every fork. The B-trees'
    # sizes depend on the extents, so lay the forks out first from a fixed
    # base, then size the trees and shift everything after them.
    placed = []                         # (file, fork type, [(start, count)])
    pos = 0
    for f in files:
        for ftype, data in ((0x00, f.data), (0xFF, f.rsrc)):
            if not data:
                continue
            total = blocks(len(data))
            pieces = min(f.fragments if ftype == 0 else 1, total)
            base, rem, extents = total // pieces, total % pieces, []
            for k in range(pieces):
                count = base + (1 if k < rem else 0)
                extents.append((pos, count))
                pos += count + (1 if pieces > 1 else 0)   # a gap between
            placed.append((f, ftype, extents))
    forks_blocks = pos

    overflow = []
    for f, ftype, extents in placed:
        rest = extents[3:]
        file_block = sum(c for _s, c in extents[:3])
        while rest:
            group, rest = rest[:3], rest[3:]
            key = struct.pack(">BBIH", 7, ftype, f.cnid, file_block)
            overflow.append(((f.cnid, ftype, file_block), key, group))
            file_block += sum(c for _s, c in group)

    def ext_record(extents):
        out = b""
        for s, c in extents[:3]:
            out += struct.pack(">HH", s, c)
        return out.ljust(12, b"\x00")

    def shift(extents, by):
        return [(s + by, c) for s, c in extents]

    def catalog(base):
        recs = []
        vn = mac(name)
        root_times = (MAC_TIME, MAC_TIME + 300, 0)
        top = [e for e in entries]
        recs.append(((1, _sort_name(vn)), cat_key(1, vn),
                     _dir_record(2, len(top), root_times)))
        recs.append(((2, b""), cat_key(2, b""), _thread(3, 1, vn)))
        for d in folders:
            raw = mac(d.name)
            recs.append(((d.parent, _sort_name(raw)), cat_key(d.parent, raw),
                         _dir_record(d.cnid, len(d.children), d.times)))
            recs.append(((d.cnid, b""), cat_key(d.cnid, b""),
                         _thread(3, d.parent, raw)))
        forks = {(f.cnid, t): shift(x, base) for f, t, x in placed}
        for f in files:
            raw = mac(f.name)
            data_ext = forks.get((f.cnid, 0x00), [])
            rsrc_ext = forks.get((f.cnid, 0xFF), [])
            recs.append(((f.parent, _sort_name(raw)), cat_key(f.parent, raw),
                         _file_record(f, data_ext, rsrc_ext, block_size,
                                      ext_record)))
        return recs

    # Trees are sized with a provisional base, then built for real.
    ext_tree = btree([(k, key, ext_record(shift(g, 0))) for k, key, g in overflow], 7)
    cat_tree = btree(catalog(0), 37)
    xt_blocks = blocks(len(ext_tree))
    ct_blocks = blocks(len(cat_tree)) + 1
    base = xt_blocks + ct_blocks
    ext_tree = btree([(k, key, ext_record(shift(g, base)))
                      for k, key, g in overflow], 7)
    cat_tree = btree(catalog(base), 37)
    assert blocks(len(ext_tree)) == xt_blocks
    assert blocks(len(cat_tree)) <= ct_blocks
    cat_tree = cat_tree.ljust(ct_blocks * block_size, b"\x00")

    total_blocks = base + forks_blocks + spare_blocks
    total_blocks = max(total_blocks, -(-min_size // block_size))
    bitmap_sectors = -(-total_blocks // (512 * 8))
    alloc_start = 3 + bitmap_sectors
    image_size = alloc_start * 512 + total_blocks * block_size + 1024
    img = bytearray(image_size)

    def put(block, data):
        at = alloc_start * 512 + block * block_size
        img[at:at + len(data)] = data

    put(0, ext_tree)
    put(xt_blocks, cat_tree)
    used = set(range(base))
    for f, ftype, extents in placed:
        data = f.data if ftype == 0 else f.rsrc
        at = 0
        for s, c in shift(extents, base):
            put(s, data[at:at + c * block_size])
            at += c * block_size
            used.update(range(s, s + c))
    bitmap = bytearray(bitmap_sectors * 512)
    for b in used:
        bitmap[b // 8] |= 0x80 >> (b % 8)
    img[3 * 512:3 * 512 + len(bitmap)] = bitmap

    mdb = bytearray(512)
    vn = mac(name)
    struct.pack_into(">2sIIHH", mdb, 0, b"BD", MAC_TIME, MAC_TIME + 300,
                     0 if dirty else 0x0100,
                     sum(1 for e in entries if isinstance(e, File)))
    struct.pack_into(">HHHIIHIH", mdb, 14, 3, 0, total_blocks, block_size,
                     block_size * 4, alloc_start, next_cnid[0],
                     total_blocks - len(used))
    mdb[36] = len(vn)
    mdb[37:37 + len(vn)] = vn
    struct.pack_into(">IHI", mdb, 64, 0, 0, 1)
    struct.pack_into(">IIHII", mdb, 74, block_size * 4, block_size * 4,
                     sum(1 for e in entries if isinstance(e, Dir)),
                     len(files), len(folders))
    struct.pack_into(">I", mdb, 130, xt_blocks * block_size)
    mdb[134:146] = ext_record([(0, xt_blocks)])
    struct.pack_into(">I", mdb, 146, ct_blocks * block_size)
    mdb[150:162] = ext_record([(xt_blocks, ct_blocks)])
    img[1024:1536] = mdb
    img[image_size - 1024:image_size - 512] = mdb
    return bytes(img)


def _dir_record(cnid, valence, times):
    created, modified, backed_up = times
    rec = struct.pack(">BBHHIIII", 1, 0, 0, valence, cnid, created, modified,
                      backed_up)
    return rec + bytes(70 - len(rec))


def _thread(kind, parent, raw):
    return (struct.pack(">BB8sI", kind, 0, bytes(8), parent)
            + bytes([len(raw)]) + raw.ljust(31, b"\x00"))


def _file_record(f, data_ext, rsrc_ext, block_size, ext_record):
    created, modified, backed_up = f.times
    dphys = sum(c for _s, c in data_ext) * block_size
    rphys = sum(c for _s, c in rsrc_ext) * block_size
    finfo = f.ftype + f.creator + bytes(8)
    rec = struct.pack(">BBBB16sIHIIHIIIII", 2, 0, 0x81 if f.locked else 0x80,
                      0, finfo, f.cnid, 0, len(f.data), dphys, 0, len(f.rsrc),
                      rphys, created, modified, backed_up)
    rec += bytes(16) + struct.pack(">H", 0) + ext_record(data_ext) \
        + ext_record(rsrc_ext) + bytes(4)
    assert len(rec) == 102, len(rec)
    return rec


def wrap(hfsplus, name="Wrapper", block_size=512):
    """`hfsplus` (an HFS+ volume image) inside an HFS wrapper volume."""
    count = -(-len(hfsplus) // block_size)
    img = bytearray(build([], name=name, block_size=block_size,
                          spare_blocks=count + 2, min_size=0))
    mdb = bytearray(img[1024:1536])
    alloc_start = struct.unpack_from(">H", mdb, 28)[0]
    start = struct.unpack_from(">H", mdb, 18)[0] - count - 1
    struct.pack_into(">2sHH", mdb, 124, b"H+", start, count)
    at = alloc_start * 512 + start * block_size
    img[at:at + len(hfsplus)] = hfsplus
    for b in range(start, start + count):        # in use, in the bitmap
        img[3 * 512 + b // 8] |= 0x80 >> (b % 8)
    free = struct.unpack_from(">H", mdb, 34)[0] - count
    struct.pack_into(">H", mdb, 34, free)
    img[1024:1536] = mdb
    img[len(img) - 1024:len(img) - 512] = mdb
    return bytes(img)
