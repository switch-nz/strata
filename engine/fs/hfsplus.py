from .streams import UnsupportedStream
from .ranges import read_runs
from .damage import Damage, short_read
from . import hfsgone, hfsjournal, reused
from .. import decmpfs
from .. import xattr as xattr_mod
from ..text import t as _t
import datetime
import struct

SIG_HFSPLUS = b"H+"
SIG_HFSX = b"HX"
VOLUME_HEADER_OFFSET = 1024
CNID_ROOT_FOLDER = 2
CNID_CATALOG_FILE = 4
CNID_ATTRIBUTES_FILE = 8

REC_FOLDER = 0x0001
REC_FILE = 0x0002
REC_FOLDER_THREAD = 0x0003
REC_FILE_THREAD = 0x0004

ATTR_INLINE_DATA = 0x10
ATTR_FORK_DATA = 0x20
ATTR_EXTENTS = 0x30

KIND_LEAF, KIND_INDEX, KIND_HEADER = 0xFF, 0, 1

# Hard links: a file whose type/creator are hlnk/hfs+ (or a folder's fdrp/MACS)
# stands for an "indirect node" kept in a private folder at the volume root,
# named for the link's inode number. Compressed files carry UF_COMPRESSED.
PRIVATE_FILES = "\x00\x00\x00\x00HFS+ Private Data"
PRIVATE_DIRS = ".HFS+ Private Directory Data\r"
UF_COMPRESSED = 0x20
DECMPFS_XATTR = "com.apple.decmpfs"
_COMPRESSED_CACHE = 8

MAC_EPOCH = datetime.datetime(1904, 1, 1)

def mactime(v):
    if not v:
        return None
    try:
        return (MAC_EPOCH + datetime.timedelta(seconds=int(v))).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

BAD_TREE = {
    "catalog": ("The catalog, which lists every file and folder, is damaged: "
                "files and folders are missing from the listing."),
    "extents overflow": ("The list of where the further pieces of files are "
                         "is damaged: files in many pieces may be cut "
                         "short."),
    "attributes": ("The list of extended attributes is damaged: attributes "
                   "are missing here, and files macOS compressed may not be "
                   "readable."),
}
FEWER = ("%d records are missing from the volume's %s, by its own count of "
         "them.")

class Fork:

    __slots__ = ("logical_size", "total_blocks", "extents")

    def __init__(self, data, off):
        self.logical_size = struct.unpack_from(">Q", data, off)[0]
        self.total_blocks = struct.unpack_from(">I", data, off + 12)[0]
        self.extents = []
        for i in range(8):
            start, count = struct.unpack_from(">II", data, off + 16 + i * 8)
            if count:
                self.extents.append((start, count))

class BTree:

    def __init__(self, fs, fork, name=""):
        self.fs = fs
        self.fork = fork
        self.name = name
        self.leaves = set()             # the numbers of those walked
        head = self.read(0, 512)
        if len(head) < 120:
            raise ValueError("%s b-tree header is truncated" % name)
        (self.depth, self.root, self.leaf_records, self.first_leaf,
         self.last_leaf, self.node_size, self.max_key_len,
         self.total_nodes, self.free_nodes) = struct.unpack_from(
            ">HIIIIHHII", head, 14)
        self.key_compare = head[14 + 30]
        self.attributes = struct.unpack_from(">I", head, 14 + 32)[0]
        if self.node_size < 512 or self.node_size & self.node_size - 1:
            raise ValueError("%s b-tree declares a node size of %d"
                             % (name, self.node_size))
        if head[8] != KIND_HEADER:
            raise ValueError("%s b-tree does not begin with its header"
                             % name)

    def read(self, offset, length, source=None):
        out = bytearray()
        source = source or self.fs.source
        bs = self.fs.block_size
        remaining = length
        pos = offset
        for start, count in self.fork.extents:
            span = count * bs
            if pos >= span:
                pos -= span
                continue
            take = min(remaining, span - pos)
            out += source.read_at(start * bs + pos, take)
            remaining -= take
            pos = 0
            if remaining <= 0:
                break
        return bytes(out)

    def node(self, index):
        return self.read(index * self.node_size, self.node_size)

    def records(self, node):
        if len(node) < 14:
            return []
        num = struct.unpack_from(">H", node, 10)[0]
        out = []
        for i in range(num):
            at = len(node) - 2 * (i + 1)
            if at < 14:
                break
            out.append(struct.unpack_from(">H", node, at)[0])
        return out

    def _bad(self, index):
        self.fs.damage.add(BAD_TREE[self.name], "%s node %d"
                           % (self.name, index))

    def _sound(self, node, kind):
        """Whether a node is of this kind and its records lead from its head
        to the list of them at its end, each with a key that fits."""
        if len(node) < self.node_size or node[8] != kind:
            return False
        num = struct.unpack_from(">H", node, 10)[0]
        end = len(node) - 2 * (num + 1)
        if not num or end < 14:
            return False
        at = struct.unpack_from(">%dH" % (num + 1), node, end)[::-1]
        if at[0] != 14 or at[-1] > end:
            return False
        for off, after in zip(at, at[1:]):
            if after < off + 8 or \
                    off + 2 + struct.unpack_from(">H", node, off)[0] > after:
                return False
        return True

    def _indexed(self):
        """Every leaf in order, as the nodes above them have it. A leaf that
        is damaged no longer says which comes next."""
        out, seen, todo = [], set(), [(self.root, self.depth)]
        while todo:
            index, height = todo.pop()
            if index in seen or not 0 < height <= 16:
                continue
            seen.add(index)
            if height == 1:
                out.append(index)
                continue
            node = self.node(index)
            if not self._sound(node, KIND_INDEX):
                self._bad(index)
                continue
            below = []
            for off in self.records(node):
                after = off + 2 + struct.unpack_from(">H", node, off)[0]
                after += after & 1
                if after + 4 <= len(node):
                    below.append(struct.unpack_from(">I", node, after)[0])
            todo += [(n, height - 1) for n in reversed(below)]
        return out

    def walk_leaves(self, limit=2_000_000):
        index = self.first_leaf
        seen, order = set(), None
        found = 0
        while index and index not in seen and len(seen) < limit:
            seen.add(index)
            node = self.node(index)
            if self._sound(node, KIND_LEAF):
                self.leaves.add(index)
                found += struct.unpack_from(">H", node, 10)[0]
                yield node
                index = struct.unpack_from(">I", node, 0)[0]
                continue
            self._bad(index)
            if order is None:
                order = self._indexed()
            index = next((n for n in order[order.index(index) + 1:]
                          if n not in seen), 0) if index in order else 0
        if found < self.leaf_records and len(seen) < limit:
            self.fs.damage.add(FEWER % (self.leaf_records - found, self.name))

def _uni_name(data, off):
    """(name, offset after it). A "/" is allowed in a name, and is shown as
    ":", as macOS does in paths: it does not begin another folder."""
    if off + 2 > len(data):
        return "", off
    n = struct.unpack_from(">H", data, off)[0]
    raw = data[off + 2: off + 2 + n * 2]
    return raw.decode("utf-16-be", "replace").replace("/", ":"), off + 2 + n * 2

class HfsPlus:
    name = "HFS+"
    root_node = CNID_ROOT_FOLDER

    def __init__(self, source):
        # `disk` is the volume as it is; `source` is what is read, with the
        # changes that still wait in the journal in their places.
        self.source = self.disk = source
        self.replayed = None
        self._read_header()
        self._replay()

        self.findings = []
        self.damage = Damage()
        if not self.attributes & (1 << 8) and not (
                self.replayed and self.replayed["blocks"]):
            self.findings.append(
                "Volume was not unmounted cleanly; the journal may hold "
                "changes not reflected in the catalog.")
        if self.signature == SIG_HFSX:
            self.findings.append(
                "HFSX volume — filename comparison may be case-sensitive.")

        try:
            self.extents = BTree(self, self.extents_fork, "extents overflow")
        except ValueError:
            self.extents = None
            if self.extents_fork.total_blocks:
                self.damage.add(BAD_TREE["extents overflow"])
        # The volume header holds only a system file's first eight extents; a
        # catalog or attributes file in more pieces than that continues in the
        # extents overflow tree. Without the rest, nodes beyond the first
        # pieces read as nothing and a listing comes up empty.
        self._complete_fork(self.catalog_fork, CNID_CATALOG_FILE)
        self._complete_fork(self.attributes_fork, CNID_ATTRIBUTES_FILE)
        self.catalog = BTree(self, self.catalog_fork, "catalog")
        try:
            self.attrs = BTree(self, self.attributes_fork, "attributes")
        except ValueError:
            self.attrs = None
            if self.attributes_fork.total_blocks:
                self.damage.add(BAD_TREE["attributes"])
        self._by_parent = None
        self._gone = None
        self._threads = None
        self._xattrs = None

    def _replay(self):
        """Put the changes that wait in the journal in place, in memory.
        `replayed` is then what was done, and stays None if none waits."""
        at, length = self.journal_place()
        if not length:
            return
        size = self.total_blocks * self.block_size
        journal = hfsjournal.Journal(self.disk, at, length, size)
        if not journal.waiting and (
                journal.valid or self.attributes & 1 << 8):
            return
        self.replayed = {"transactions": 0, "blocks": 0,
                         "damaged": not journal.valid, "other": False}
        if not journal.valid:
            return
        if self.mounted_by != hfsjournal.IN_USE:
            # Another system has changed the volume since: macOS throws the
            # journal away then.
            self.replayed["other"] = True
            return
        sectors = journal.replay()
        self.replayed.update(transactions=journal.transactions,
                             blocks=len(sectors), damaged=journal.damaged)
        if sectors:
            self.source = hfsjournal.Overlay(self.disk, journal, sectors)
            try:
                self._read_header()
            except ValueError:
                self.source = self.disk
                self._read_header()
                self.replayed.update(transactions=0, blocks=0, damaged=True)

    def _read_header(self):
        d = self.source.read_at(VOLUME_HEADER_OFFSET, 512)
        if len(d) < 512 or d[:2] not in (SIG_HFSPLUS, SIG_HFSX):
            raise ValueError("not an HFS+ volume")
        self.signature = d[:2]
        self.name = "HFSX" if self.signature == SIG_HFSX else "HFS+"
        self.version = struct.unpack_from(">H", d, 2)[0]
        self.attributes = struct.unpack_from(">I", d, 4)[0]
        self.mounted_by = d[8:12]
        self.created = mactime(struct.unpack_from(">I", d, 16)[0])
        self.modified = mactime(struct.unpack_from(">I", d, 20)[0])
        self.checked = mactime(struct.unpack_from(">I", d, 28)[0])
        (self.file_count, self.folder_count, self.block_size,
         self.total_blocks, self.free_blocks) = struct.unpack_from(">IIIII", d, 32)
        self.next_cnid = struct.unpack_from(">I", d, 64)[0]
        self.cluster_size = self.block_size          # as carving asks for it
        self.data_offset = 0
        self.journal_block = struct.unpack_from(">I", d, 12)[0]

        self.allocation_fork = Fork(d, 112)
        self.extents_fork = Fork(d, 192)
        self.catalog_fork = Fork(d, 272)
        self.attributes_fork = Fork(d, 352)

    def _complete_fork(self, fork, cnid):
        """Add to `fork` the extents the volume header could not hold."""
        if fork.total_blocks > sum(c for _s, c in fork.extents):
            fork.extents = self._all_extents({
                "cnid": cnid, "_data_extents": fork.extents,
                "_data_blocks": fork.total_blocks})

    def _index(self):
        if self._by_parent is not None:
            return self._by_parent, self._threads
        by_parent = {}
        threads = {}
        for node in self.catalog.walk_leaves():
            for off in self.catalog.records(node):
                if off + 8 > len(node):
                    continue
                key_len = struct.unpack_from(">H", node, off)[0]
                parent = struct.unpack_from(">I", node, off + 2)[0]
                name, after = _uni_name(node, off + 6)
                data_off = off + 2 + key_len
                data_off += data_off & 1
                if data_off + 2 > len(node):
                    continue
                rtype = struct.unpack_from(">H", node, data_off)[0]

                if rtype in (REC_FOLDER_THREAD, REC_FILE_THREAD):
                    tparent = struct.unpack_from(">I", node, data_off + 4)[0]
                    tname, _ = _uni_name(node, data_off + 8)
                    threads[parent] = (tparent, tname)
                    continue
                if rtype == REC_FOLDER:
                    rec = self._folder(node, data_off, name, parent)
                elif rtype == REC_FILE:
                    rec = self._file(node, data_off, name, parent)
                else:
                    continue
                by_parent.setdefault(parent, []).append(rec)
        self._by_parent, self._threads = by_parent, threads
        self._resolve_links(by_parent)
        self._resolve_compression(by_parent)
        self._by_cnid = {rec["cnid"]: rec for recs in by_parent.values()
                         for rec in recs}
        return by_parent, threads

    @property
    def leaves(self):
        return self.catalog.leaves

    def journal_place(self):
        """(offset, length) of the journal, or (0, 0)."""
        if not self.attributes & 1 << 13 or not self.journal_block:
            return 0, 0
        raw = self.source.read_at(self.journal_block * self.block_size, 52)
        if len(raw) < 52 or struct.unpack_from(">I", raw)[0] & 5 != 1:
            return 0, 0         # kept on another device, or never written
        at, length = struct.unpack_from(">QQ", raw, 36)
        if at + length > self.total_blocks * self.block_size:
            return 0, 0
        return at, length

    def allocation(self, first, count):
        """`count` bytes from `first` of the map of blocks in use."""
        return read_runs(self.source, [
            {"offset": s * self.block_size, "length": c * self.block_size}
            for s, c in self.allocation_fork.extents], first, count)

    def gone(self):
        """{folder: [entries]} of deleted files (hfsgone.py)."""
        if self._gone is None:
            self._index()
            found = hfsgone.find(self)
            self._gone_by_cnid = {rec["cnid"]: rec for recs in found.values()
                                  for rec in recs}
            self._gone = found
        return self._gone

    def _path_of(self, cnid):
        """The path of the file or folder with this catalog ID, built from
        the parent links of its thread records; None if the chain is broken
        or loops."""
        _by_parent, threads = self._index()
        parts, seen = [], set()
        while cnid != CNID_ROOT_FOLDER:
            rec = self._by_cnid.get(cnid)
            if rec is None and self._gone:
                rec = self._gone_by_cnid.get(cnid)
                if any(rec is x for x in self._gone.get(hfsgone.NODE, ())):
                    parts.append(rec["name"])
                    parts.append(hfsgone.NAME)
                    break
            if cnid in seen or rec is None:
                return None
            seen.add(cnid)
            parts.append(rec["name"])
            cnid = rec["parent"]
        return "/" + "/".join(reversed(parts))

    def entry_by_node(self, cnid):
        """The entry listdir() would give for the file or folder with this
        catalog ID, or None. For a caller that kept only the handle."""
        self._index()
        if int(cnid) == hfsgone.NODE:
            return hfsgone.top("/")
        rec = self._by_cnid.get(int(cnid))
        if rec is None:
            self.gone()
            rec = self._gone_by_cnid.get(int(cnid))
        if rec is None:
            return None
        out = dict(rec)
        out["path"] = self._path_of(rec["cnid"]) or "/" + rec["name"]
        return out

    def _private_children(self, by_parent, name, prefix):
        """{number: record} of the entries in the private folder `name`
        (at the volume root) whose names are `prefix` and a number."""
        out = {}
        for folder in by_parent.get(CNID_ROOT_FOLDER, []):
            if not folder["is_dir"] or folder["name"] != name:
                continue
            for rec in by_parent.get(folder["cnid"], []):
                tail = rec["name"][len(prefix):]
                if rec["name"].startswith(prefix) and tail.isdigit():
                    out[int(tail)] = rec
        return out

    def _resolve_links(self, by_parent):
        """Give each hard link the content of the file it stands for. The
        link keeps its own name, place and catalog ID; size, forks and
        extended attributes come from the indirect node, and so do the
        modified and accessed times (the node is what is written to)."""
        inodes = links = dir_links = None
        lost = 0
        for recs in by_parent.values():
            for rec in recs:
                if rec["is_dir"] or "_ftype" not in rec:
                    continue
                kind = (rec["_ftype"], rec["_creator"])
                if kind == (b"hlnk", b"hfs+"):
                    if inodes is None:
                        inodes = self._private_children(
                            by_parent, PRIVATE_FILES, "iNode")
                    node = inodes.get(rec["_special"])
                    rec["hard_link"] = True
                    rec["link_inode"] = rec["_special"]
                    if node is None:
                        rec["hard_link_unresolved"] = True
                        lost += 1
                        continue
                    rec["link_count"] = node["_special"]
                    rec["hard_link_target"] = "%s/%s" % (
                        PRIVATE_FILES.replace("\x00", "\u2400"), node["name"])
                    rec["_content_cnid"] = node["cnid"]
                    for key in ("size", "resource_size", "_data_extents",
                                "_data_blocks", "_rsrc_extents",
                                "_rsrc_blocks", "_owner_flags", "modified",
                                "accessed", "attr_modified", "created"):
                        rec[key] = node[key]
                    # The link record's own mode and owner are placeholders
                    # macOS writes, and its creation time is the volume's;
                    # the file's are the node's.
                    for key in ("mode", "uid", "gid", "type"):
                        rec.pop(key, None)
                        if key in node:
                            rec[key] = node[key]
                elif kind == (b"fdrp", b"MACS"):
                    if dir_links is None:
                        dir_links = self._private_children(
                            by_parent, PRIVATE_DIRS, "dir_")
                    node = dir_links.get(rec["_special"])
                    rec["hard_link"] = True
                    rec["hard_link_dir"] = True
                    rec["link_inode"] = rec["_special"]
                    if node is None or not node["is_dir"]:
                        rec["hard_link_unresolved"] = True
                        lost += 1
                        continue
                    rec["hard_link_target"] = "%s/%s" % (PRIVATE_DIRS.strip(), node["name"])
                    rec["link_target_cnid"] = node["cnid"]
        if lost:
            self.findings.append(_t("hfsplus.links_unresolved") % lost)

    def _resolve_compression(self, by_parent):
        """Note the files that carry UF_COMPRESSED, and take their size,
        as macOS shows it, from the decmpfs header."""
        unsupported = damaged = 0
        for recs in by_parent.values():
            for rec in recs:
                if rec["is_dir"] or not rec.get("_owner_flags", 0) & UF_COMPRESSED:
                    continue
                cnid = rec.get("_content_cnid", rec["cnid"])
                header = self._compression_header(cnid)
                if header is None:
                    damaged += 1
                    rec["compression_damaged"] = True
                    continue
                rec["compression"] = decmpfs.describe(header)
                rec["uncompressed_size"] = header["size"]
                if header["supported"]:
                    # Without the bytes: an entry goes to the screen and
                    # comes back as text.
                    rec["_decmpfs"] = decmpfs.without_payload(header)
                else:
                    unsupported += 1
                    rec["compression_unsupported"] = True
                rec["size"] = header["size"]
        if unsupported:
            self.findings.append(_t("hfsplus.compression_unsupported") % unsupported)
        if damaged:
            self.findings.append(_t("hfsplus.compression_damaged") % damaged)

    def _compression_header(self, cnid):
        """The decmpfs header of a file, with the bytes that follow it."""
        for x in self._xattrs_index().get(cnid, ()):
            if x["name"] == DECMPFS_XATTR:
                return decmpfs.parse_header(self._decmpfs_value(x))
        return None

    def _decmpfs_value(self, x):
        """The value of a com.apple.decmpfs attribute, wherever it is."""
        size = x["size"] or 0
        if not x.get("_extents") or size > decmpfs.MAX_ATTRIBUTE:
            return x.get("value")
        bs = self.block_size
        value = read_runs(self.source, [
            {"offset": s * bs, "length": c * bs} for s, c in x["_extents"]],
            0, size)
        return value if len(value) == size else None

    @staticmethod
    def _attr_record(node, key_off, data_off):
        """(file_id, {"name", "size", "value"?}) for one attributes B-tree
        leaf record, or None if the key or record header does not fit in
        the node. Only kHFSPlusAttrInlineData (0x10) carries its value
        here -- the value lives inside the record. An attribute too large
        for that has blocks of its own (0x20): its name, its size and those
        blocks, "_extents", are reported. Where it has more than eight
        pieces the rest are in further records (0x30), "_more"."""
        if key_off + 14 > len(node):
            return None
        file_id = struct.unpack_from(">I", node, key_off + 4)[0]
        name_len = struct.unpack_from(">H", node, key_off + 12)[0]
        raw_name = node[key_off + 14:key_off + 14 + name_len * 2]
        name = raw_name.decode("utf-16-be", "replace")
        if data_off + 4 > len(node):
            return file_id, {"name": name, "size": None}
        rtype = struct.unpack_from(">I", node, data_off)[0]
        # HFSPlusAttrData: type, two reserved words, size, then the value.
        if rtype == ATTR_INLINE_DATA and data_off + 16 <= len(node):
            size = struct.unpack_from(">I", node, data_off + 12)[0]
            value = node[data_off + 16:data_off + 16 + size]
            if len(value) == size:
                return file_id, {"name": name, "size": size, "value": value}
            return file_id, {"name": name, "size": size}
        if rtype == ATTR_FORK_DATA and data_off + 88 <= len(node):
            fork = Fork(node, data_off + 8)
            return file_id, {"name": name, "size": fork.logical_size,
                             "_extents": list(fork.extents)}
        if rtype == ATTR_EXTENTS and data_off + 72 <= len(node):
            found = struct.unpack_from(">16I", node, data_off + 8)
            return file_id, {"name": name, "size": None, "_more": [
                (s, c) for s, c in zip(found[::2], found[1::2]) if c]}
        return file_id, {"name": name, "size": None}

    def _xattrs_index(self):
        if self._xattrs is not None:
            return self._xattrs
        by_cnid = {}
        if self.attrs:
            for node in self.attrs.walk_leaves():
                for off in self.attrs.records(node):
                    if off + 2 > len(node):
                        continue
                    key_len = struct.unpack_from(">H", node, off)[0]
                    data_off = off + 2 + key_len
                    data_off += data_off & 1
                    if data_off > len(node):
                        continue
                    got = self._attr_record(node, off, data_off)
                    if got is None:
                        continue
                    file_id, rec = got
                    known = by_cnid.setdefault(file_id, [])
                    # The records of one attribute follow each other.
                    if "_more" in rec and known and "_extents" in known[-1] \
                            and known[-1]["name"] == rec["name"]:
                        known[-1]["_extents"] += rec["_more"]
                    else:
                        known.append(rec)
        self._xattrs = by_cnid
        return by_cnid

    def _folder(self, node, off, name, parent):
        (valence, cnid, created, modified, attr_mod, accessed,
         backup) = struct.unpack_from(">IIIIIII", node, off + 4)
        rec = {
            "name": name, "is_dir": True, "cnid": cnid, "parent": parent,
            "size": 0, "valence": valence,
            "created": mactime(created), "modified": mactime(modified),
            "accessed": mactime(accessed), "attr_modified": mactime(attr_mod),
            "deleted": False,
        }
        if off + 44 <= len(node):
            uid, gid = struct.unpack_from(">II", node, off + 32)
            mode = struct.unpack_from(">H", node, off + 42)[0]
            if mode:
                rec.update({"mode": mode, "uid": uid, "gid": gid})
        return rec

    def _file(self, node, off, name, parent):
        flags = struct.unpack_from(">H", node, off + 2)[0]
        cnid = struct.unpack_from(">I", node, off + 8)[0]
        (created, modified, attr_mod, accessed,
         backup) = struct.unpack_from(">IIIII", node, off + 12)
        # HFSPlusBSDInfo: owner, group, admin flags, owner flags, mode.
        uid, gid = struct.unpack_from(">II", node, off + 32)
        owner_flags = node[off + 41]
        mode = struct.unpack_from(">H", node, off + 42)[0]
        special = struct.unpack_from(">I", node, off + 44)[0]
        ftype, creator = bytes(node[off + 48:off + 52]), bytes(node[off + 52:off + 56])
        data_fork = Fork(node, off + 88)
        rsrc_fork = Fork(node, off + 168)
        rec = {
            "_owner_flags": owner_flags, "_special": special,
            "_ftype": ftype, "_creator": creator,
            "_rsrc_blocks": rsrc_fork.total_blocks,
            "name": name, "is_dir": False, "cnid": cnid, "parent": parent,
            "size": data_fork.logical_size,
            "resource_size": rsrc_fork.logical_size,
            "created": mactime(created), "modified": mactime(modified),
            "accessed": mactime(accessed), "attr_modified": mactime(attr_mod),
            "locked": bool(flags & 0x01),
            "deleted": False,
            "_data_extents": data_fork.extents,
            "_data_blocks": data_fork.total_blocks,
            "_rsrc_extents": rsrc_fork.extents,
        }
        if mode:
            rec.update({"mode": mode, "uid": uid, "gid": gid})
        if mode & 0xF000 == 0xA000:
            # A symbolic link: its data fork holds the target path.
            rec["type"] = "symlink"
        return rec

    def listdir(self, cnid=CNID_ROOT_FOLDER, path="/"):
        by_parent, _threads = self._index()
        out = []
        gone = self.gone()
        if int(cnid) == CNID_ROOT_FOLDER and hfsgone.NODE in gone:
            out.append(hfsgone.top(path or "/"))
        for rec in by_parent.get(int(cnid), []) + gone.get(int(cnid), []):
            e = dict(rec)
            e["path"] = (path.rstrip("/") + "/" + e["name"]) if path else e["name"]
            out.append(e)
        # What is there comes before what was: a path is looked up by name.
        out.sort(key=lambda e: (not e["is_dir"], (e["name"] or "").lower(),
                                e["deleted"]))
        return out

    def _all_extents(self, entry, fork="data"):
        rsrc = fork != "data"
        extents = list(entry.get("_rsrc_extents" if rsrc else "_data_extents")
                       or [])
        total = sum(c for _s, c in extents)
        want = entry.get("_rsrc_blocks" if rsrc else "_data_blocks") or 0
        if total >= want or not self.extents:
            return extents
        cnid = entry.get("_content_cnid", entry.get("cnid"))
        wanted_type = 0xFF if rsrc else 0x00
        more = []
        for node in self.extents.walk_leaves():
            for off in self.extents.records(node):
                if off + 12 > len(node):
                    continue
                key_len = struct.unpack_from(">H", node, off)[0]
                fork_type = node[off + 2]
                rec_cnid, start = struct.unpack_from(">II", node, off + 4)
                if rec_cnid != cnid or fork_type != wanted_type:
                    continue
                data_off = off + 2 + key_len
                data_off += data_off & 1
                got = [struct.unpack_from(">II", node, data_off + i * 8)
                       for i in range(8)
                       if data_off + 8 * (i + 1) <= len(node)]
                more.append((start, [x for x in got if x[1]]))
        # Each record says which block of the file it goes on from. After a
        # record that is lost, the rest would be put in the wrong place.
        for start, got in sorted(more):
            if start != total:
                break
            extents += got
            total += sum(c for _s, c in got)
        return extents

    @staticmethod
    def _content_known(entry, stream):
        """Refuse a file that is listed without what says where its content
        is. It is not an empty file."""
        if not stream and entry.get("compression_unsupported"):
            raise ValueError(_t("hfsplus.compressed_unread")
                             % entry["compression"])
        if stream or entry.get("size") or entry.get("is_dir"):
            return
        if entry.get("_no_content"):
            raise ValueError(hfsgone.NO_CONTENT % entry["_no_content"])
        if entry.get("hard_link_unresolved"):
            raise ValueError(_t("hfsplus.link_lost") % entry["link_inode"])
        if entry.get("compression_damaged"):
            raise ValueError(_t("hfsplus.compressed_lost"))

    def _short(self, entry, got, want):
        if entry.get("deleted"):
            if got < want:
                raise ValueError(hfsgone.CUT % (got, want))
            return
        short_read(self.damage, entry, got, want)

    def _decompressed(self, entry):
        """The decmpfs reader for a compressed file, or None if it is not
        one Strata can decompress. Raises DecmpfsError for a file whose
        compressed data cannot be laid out."""
        header = entry.get("_decmpfs")
        if header is None:
            return None
        key = entry.get("cnid")
        cache = self.__dict__.setdefault("_compressed", {})
        got = cache.get(key)
        if got is None:
            rsize = entry.get("resource_size") or 0
            if not header["in_resource_fork"]:
                header = self._compression_header(
                    entry.get("_content_cnid", key))
            got = decmpfs.Compressed(
                header, lambda off, n: self.read_range(entry, off, n, "rsrc"),
                rsize)
            if len(cache) >= _COMPRESSED_CACHE:
                cache.clear()
            cache[key] = got
        return got

    def taken_by(self, entry, stream=""):
        if not entry.get("deleted") or entry.get("_no_content"):
            return None
        fork = "rsrc" if stream or "_decmpfs" in entry else "data"
        extents = self._all_extents(entry, fork)
        used, total = hfsgone.in_use(self, extents)
        if not total or used < total:
            return None
        size = self.block_size
        return reused.by_place(
            self, [{"offset": s * size, "length": n * size}
                   for s, n in extents],
            lambda: [(a, b, "") for a, b in self.allocated_extents()])

    def read_file(self, entry, max_bytes=None, stream=""):
        self._content_known(entry, stream)
        reused.refuse(self, entry, stream)
        if not stream and "_decmpfs" in entry:
            comp = self._decompressed(entry)
            want = comp.size if max_bytes is None else min(comp.size, max_bytes)
            return comp.read_at(0, want)
        want = entry.get("size") or 0
        if stream in ("rsrc", "resource"):
            want = entry.get("resource_size") or 0
            extents = self._all_extents(entry, "rsrc")
        elif stream:
            raise UnsupportedStream("HFS+", stream)
        else:
            extents = self._all_extents(entry, "data")
        if max_bytes is not None:
            want = min(want, max_bytes)
        out = bytearray()
        bs = self.block_size
        for start, count in extents:
            if len(out) >= want:
                break
            take = min(want - len(out), count * bs)
            out += self.source.read_at(start * bs, take)
        self._short(entry, len(out), want)
        return bytes(out[:want])

    def read_range(self, entry, off, length, stream=""):
        self._content_known(entry, stream)
        reused.refuse(self, entry, stream)
        if not stream and "_decmpfs" in entry:
            return self._decompressed(entry).read_at(off, length)
        if stream in ("rsrc", "resource"):
            want = entry.get("resource_size") or 0
            extents = self._all_extents(entry, "rsrc")
        elif stream:
            raise UnsupportedStream("HFS+", stream)
        else:
            want = entry.get("size") or 0
            extents = self._all_extents(entry, "data")
        bs = self.block_size
        runs = [{"offset": s * bs, "length": c * bs} for s, c in extents]
        length = min(length, max(0, want - off))
        got = read_runs(self.source, runs, off, length)
        if not entry.get("deleted"):
            short_read(self.damage, entry, len(got), length)
        return got

    def stat(self, entry):
        info = {"filesystem": self.name, "cluster_size": self.block_size,
                "cnid": entry.get("cnid"), "parent": entry.get("parent")}
        if entry.get("cnid") == hfsgone.NODE:
            return {"filesystem": self.name, "note": hfsgone.NOTE}
        extents = self._all_extents(entry, "data")
        if entry.get("deleted"):
            info["recovery"] = hfsgone.text(self, entry, extents)
            reused.tell(self, entry, info, info["recovery"])
        if extents and not entry.get("is_dir"):
            runs = []
            remaining = entry.get("size") or 0
            for start, count in extents:
                length = min(remaining, count * self.block_size)
                runs.append({"offset": start * self.block_size,
                             "length": count * self.block_size,
                             "used": length, "sparse": False})
                remaining -= length
                if remaining <= 0:
                    break
            info["runs"] = runs
            tail = (entry.get("size") or 0) % self.block_size
            if tail and runs:
                # Slack follows the file's last byte: the end of what it
                # uses of its last run, which may be several blocks long.
                last = runs[-1]
                info["slack"] = {
                    "offset": last["offset"] + last["used"],
                    "length": self.block_size - tail,
                }
        if entry.get("resource_size"):
            info["note"] = ("This file has a resource fork of %d bytes, which "
                            "is separate from its data and is not shown in the "
                            "size column."
                            % entry["resource_size"])
        if entry.get("is_dir"):
            info["record_offset"] = None
        notes = [info["note"]] if info.get("note") else []
        if entry.get("hard_link"):
            info["hard_link"] = {
                k: entry[k] for k in ("link_inode", "link_count",
                                      "hard_link_target", "link_target_cnid",
                                      "hard_link_unresolved") if k in entry}
            notes.append(self._link_note(entry))
        if entry.get("compression"):
            info["compression"] = {"codec": entry["compression"],
                                   "uncompressed_size": entry["uncompressed_size"]}
            notes.append(self._compression_note(entry, info))
        elif entry.get("compression_damaged"):
            notes.append(_t("hfsplus.compressed_no_header"
                            if entry.get("size") else
                            "hfsplus.compressed_lost"))
        if notes:
            info["note"] = " ".join(notes)
        xattrs = self._xattrs_index().get(
            entry.get("_content_cnid", entry.get("cnid")))
        if xattrs:
            info["xattrs"] = xattr_mod.for_client(xattrs)
        return info

    @staticmethod
    def _link_note(entry):
        if entry.get("hard_link_unresolved"):
            return _t("hfsplus.link_lost") % entry["link_inode"]
        if entry.get("hard_link_dir"):
            return _t("hfsplus.dir_link") % entry["hard_link_target"]
        return _t("hfsplus.file_link") % (
            entry["hard_link_target"], entry.get("link_count", 0))

    def _compression_note(self, entry, info):
        if entry.get("compression_unsupported"):
            return _t("hfsplus.compressed_unread") % entry["compression"]
        try:
            comp = self._decompressed(entry)
            comp.read_at(0, 1)
        except decmpfs.DecmpfsError as exc:
            return _t("hfsplus.compressed_failed") % (entry["compression"], exc)
        text = _t("hfsplus.compressed") % entry["compression"]
        if comp.findings:
            info["compression"]["findings"] = list(comp.findings)
            text += " " + " ".join(comp.findings)
        return text

    def allocated_extents(self):
        """(start, end) byte ranges in use: the volume header and its copy,
        the system files, the journal, and every file's data and resource
        fork, for a caller (carving) that wants to leave them out."""
        bs = self.block_size
        out = [(0, 1536)]
        size = getattr(self.source, "size", 0) or 0
        if size >= 1024:
            out.append((size - 1024, size))
        for fork in (self.allocation_fork, self.extents_fork,
                     self.catalog_fork, self.attributes_fork):
            for s, c in fork.extents:
                out.append((s * bs, (s + c) * bs))
        by_parent, _threads = self._index()
        seen = set()
        for recs in by_parent.values():
            for rec in recs:
                if rec["is_dir"]:
                    continue
                key = rec.get("_content_cnid", rec["cnid"])
                if key in seen:
                    continue
                seen.add(key)
                for fork in ("data", "rsrc"):
                    for s, c in self._all_extents(rec, fork):
                        out.append((s * bs, (s + c) * bs))
        for attrs in self._xattrs_index().values():
            for x in attrs:
                for s, c in x.get("_extents") or x.get("_more") or ():
                    out.append((s * bs, (s + c) * bs))
        return out

    def volume_name(self):
        """The volume's name: the key of the root folder's record, whose
        parent ID is 1 and so sorts first in the catalog. It is read from the
        start of the first leaf node, without walking the tree."""
        try:
            node = self.catalog.node(self.catalog.first_leaf)
            if len(node) < 14 or node[8] != KIND_LEAF:
                return None
            for off in self.catalog.records(node):
                if off + 8 > len(node):
                    break
                parent = struct.unpack_from(">I", node, off + 2)[0]
                if parent != 1:
                    break
                key_len = struct.unpack_from(">H", node, off)[0]
                data_off = off + 2 + key_len
                data_off += data_off & 1
                if data_off + 2 <= len(node) and struct.unpack_from(
                        ">H", node, data_off)[0] == REC_FOLDER:
                    # A volume's name is not part of a path here.
                    return _uni_name(node, off + 6)[0].replace(
                        ":", "/") or None
        except (struct.error, ValueError):
            return None
        return None

    def label(self):
        name = self.volume_name()
        if name:
            return name
        try:
            _by_parent, threads = self._index()
        except Exception:
            return None
        got = threads.get(CNID_ROOT_FOLDER)
        return got[1] if got else None

    def damage_texts(self):
        return self.damage.texts()

    def info(self):
        return {
            "type": self.name, "label": self.label(),
            "version": self.version,
            "cluster_size": self.block_size,
            "total_blocks": self.total_blocks,
            "free_blocks": self.free_blocks,
            "files": self.file_count,
            "folders": self.folder_count,
            "created": self.created,
            "modified": self.modified,
            "journaled": bool(self.attributes & (1 << 13)),
            "journal_replayed": self.replayed,
            "next_cnid": self.next_cnid,
            "findings": self.findings,
            "damage": self.damage_texts(),
        }

def detect(source):
    try:
        d = source.read_at(VOLUME_HEADER_OFFSET, 2)
    except Exception:
        return None
    if d == SIG_HFSPLUS:
        return "HFS+"
    if d == SIG_HFSX:
        return "HFSX"
    return None

def open_volume(source):
    return HfsPlus(source)
