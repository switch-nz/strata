"""The original Hierarchical File System (HFS, "Mac OS Standard"), read only.

HFS was the Macintosh filesystem from 1985 until HFS+ replaced it in 1998;
it is still found on floppy disks, CDs, old hard disks and the images of
classic Mac OS machines. Its structures are those of Inside Macintosh:
Files (1992), chapter 2, "File Manager":

* The master directory block (MDB) is 512 bytes at offset 1024, signature
  "BD". It gives the allocation block size, where allocation block 0 starts
  (drAlBlSt, in 512-byte sectors), and the first three extents of the
  extents overflow file and of the catalog file.
* Both are B-trees of 512-byte nodes laid out as in HFS+, but with keys
  whose length is one byte, catalog IDs and names of 31 Mac Roman bytes.
* A file has a data fork and a resource fork, each with its first three
  extents (start block, block count: 16 bits each) in its catalog record and
  the rest, if any, in the extents overflow file.
* Times are seconds since 1904 in the local time of the Mac that wrote them,
  not UTC, so they are given without a zone (as FAT's are).

An HFS volume whose MDB carries the signature "H+" in drEmbedSigWord is a
wrapper around an HFS+ volume (as Mac OS 8.1 to 10.4 formatted disks for
older Macs to start from); `open_volume` opens the HFS+ volume inside it.

Names are Mac Roman, the encoding of western Mac systems; a volume written
by a system in another script (Japanese, say) shows those names as Mac
Roman would. A "/" in a name (allowed in HFS) is shown as ":", as macOS
shows it, so that paths stay unambiguous."""

import datetime
import struct

from .damage import Damage, short_read
from .hfsplus import BAD_TREE, FEWER
from .streams import UnsupportedStream
from .ranges import read_runs
from ..text import t as _t

SIG_HFS = b"BD"
SIG_EMBEDDED_HFSPLUS = b"H+"
MDB_OFFSET = 1024
CNID_ROOT_PARENT = 1
CNID_ROOT_FOLDER = 2
CNID_EXTENTS_FILE = 3
CNID_CATALOG_FILE = 4

REC_FOLDER, REC_FILE, REC_FOLDER_THREAD, REC_FILE_THREAD = 1, 2, 3, 4
KIND_LEAF = 0xFF
FORK_DATA, FORK_RSRC = 0x00, 0xFF

MAX_NODES = 1 << 20
MAC_EPOCH = datetime.datetime(1904, 1, 1)


def localtime(v):
    """An HFS time: local time with no zone, so no "Z"."""
    if not v:
        return None
    try:
        return (MAC_EPOCH + datetime.timedelta(seconds=int(v))).isoformat()
    except (OverflowError, ValueError):
        return None


def mac_name(raw):
    return bytes(raw).decode("mac_roman").replace("/", ":")


def _extents(data, off):
    """The three (start block, block count) pairs of an HFS extent record,
    leaving out the empty ones."""
    out = []
    for i in range(3):
        start, count = struct.unpack_from(">HH", data, off + 4 * i)
        if count:
            out.append((start, count))
    return out


class _Fork(object):
    """A system file (catalog or extents overflow) read through its extents."""

    def __init__(self, fs, extents, size):
        self.fs, self.extents, self.size = fs, extents, size

    def read(self, offset, length):
        runs = [{"offset": self.fs.block_offset(s), "length": c * self.fs.block_size}
                for s, c in self.extents]
        length = max(0, min(length, self.size - offset))
        return read_runs(self.fs.source, runs, offset, length)


class _BTree(object):

    def __init__(self, fork, name):
        self.fork, self.name = fork, name
        head = fork.read(0, 512)
        if len(head) < 14 + 32 or head[8] != 1:
            raise ValueError(_t("hfs.btree_header") % name)
        (self.depth, self.root, self.leaf_records, self.first_leaf,
         self.last_leaf, self.node_size, self.max_key_len,
         self.total_nodes, self.free_nodes) = struct.unpack_from(
            ">HIIIIHHII", head, 14)
        if self.node_size < 512 or self.node_size & 1:
            raise ValueError(_t("hfs.btree_header") % name)

    def node(self, index):
        return self.fork.read(index * self.node_size, self.node_size)

    @staticmethod
    def records(node):
        num = struct.unpack_from(">H", node, 10)[0]
        out = []
        for i in range(num):
            at = len(node) - 2 * (i + 1)
            if at < 14:
                break
            off = struct.unpack_from(">H", node, at)[0]
            if 14 <= off < len(node):
                out.append(off)
        return out

    def leaves(self):
        """Every leaf node, following the leaf chain from the first; a
        chain that loops or leaves the leaves stops there."""
        index, seen, found = self.first_leaf, set(), 0
        damage = self.fork.fs.damage
        while index and index not in seen and len(seen) < MAX_NODES:
            seen.add(index)
            node = self.node(index)
            if len(node) < self.node_size or node[8] != KIND_LEAF:
                damage.add(BAD_TREE[self.name],
                           "%s node %d" % (self.name, index))
                break
            found += struct.unpack_from(">H", node, 10)[0]
            yield node
            index = struct.unpack_from(">I", node, 0)[0]
        if found < self.leaf_records and len(seen) < MAX_NODES:
            damage.add(FEWER % (self.leaf_records - found, self.name))


class Hfs(object):
    name = "HFS"
    root_node = CNID_ROOT_FOLDER

    def __init__(self, source):
        self.source = source
        d = source.read_at(MDB_OFFSET, 512)
        if len(d) < 162 or d[:2] != SIG_HFS:
            raise ValueError(_t("hfs.not_hfs"))
        (self.created_raw, self.modified_raw, self.attributes,
         self.root_files) = struct.unpack_from(">IIHH", d, 2)
        (self.bitmap_start, _alloc_ptr, self.total_blocks, self.block_size,
         _clump, self.alloc_start, self.next_cnid,
         self.free_blocks) = struct.unpack_from(">HHHIIHIH", d, 14)
        n = min(d[36], 27)
        self.volume_name = mac_name(d[37:37 + n])
        self.backed_up = localtime(struct.unpack_from(">I", d, 64)[0])
        self.write_count = struct.unpack_from(">I", d, 70)[0]
        self.file_count, self.folder_count = struct.unpack_from(">II", d, 84)
        self.embedded_signature = bytes(d[124:126])
        self.embedded_extent = struct.unpack_from(">HH", d, 126)
        xt_size = struct.unpack_from(">I", d, 130)[0]
        xt_extents = _extents(d, 134)
        ct_size = struct.unpack_from(">I", d, 146)[0]
        ct_extents = _extents(d, 150)
        if not self.block_size or self.block_size % 512:
            raise ValueError(_t("hfs.block_size") % self.block_size)
        self.cluster_size = self.block_size          # as carving asks for it
        self.data_offset = self.alloc_start * 512   # where block 0 starts
        self.created = localtime(self.created_raw)
        self.modified = localtime(self.modified_raw)

        self.findings, self.damage = [_t("hfs.local_time")], Damage()
        if not self.attributes & 0x0100:
            self.findings.append(_t("hfs.not_unmounted"))
        if self.attributes & 0x0200:
            self.findings.append(_t("hfs.spared_blocks"))

        self.extents = _BTree(_Fork(self, xt_extents, xt_size),
                              "extents overflow")
        self._overflow = None
        if sum(c for _s, c in ct_extents) * self.block_size < ct_size:
            ct_extents = ct_extents + self._overflow_extents(
                CNID_CATALOG_FILE, FORK_DATA, sum(c for _s, c in ct_extents))
        self.catalog = _BTree(_Fork(self, ct_extents, ct_size), "catalog")
        self._by_parent = None
        self._by_cnid = None

    # -- layout ------------------------------------------------------------------

    def block_offset(self, block):
        return self.alloc_start * 512 + block * self.block_size

    def _overflow_index(self):
        """{(file ID, fork type): [(first file block, extents)]} from the
        extents overflow file."""
        if self._overflow is not None:
            return self._overflow
        out = {}
        for node in self.extents.leaves():
            for off in self.extents.records(node):
                if off + 8 > len(node) or node[off] < 7:
                    continue
                fork_type = node[off + 1]
                file_id, start = struct.unpack_from(">IH", node, off + 2)
                data = off + 1 + node[off]
                data += data & 1
                if data + 12 > len(node):
                    continue
                out.setdefault((file_id, fork_type), []).append(
                    (start, _extents(node, data)))
        self._overflow = out
        return out

    def _overflow_extents(self, cnid, fork_type, have):
        """The extents that follow the first `have` blocks of a fork. Each
        overflow record says which block of the fork it starts at; one that
        does not start where the extents so far end (a gap, an overlap, a
        duplicate) is not joined on, nor is anything after it, and the
        volume's findings say so."""
        out = []
        for start, extents in sorted(self._overflow_index().get(
                (cnid, fork_type), ())):
            if start != have:
                note = _t("hfs.overflow_gap") % (cnid, have, start)
                if note not in self.findings:
                    self.findings.append(note)
                break
            out += extents
            have += sum(c for _s, c in extents)
        return out

    def _all_extents(self, entry, fork="data"):
        rsrc = fork != "data"
        extents = list(entry.get("_rsrc_extents" if rsrc else "_data_extents")
                       or [])
        want = entry.get("_rsrc_physical" if rsrc else "_data_physical") or 0
        have = sum(c for _s, c in extents)
        if have * self.block_size < want:
            extents += self._overflow_extents(
                entry["cnid"], FORK_RSRC if rsrc else FORK_DATA, have)
        return extents

    # -- the catalog ---------------------------------------------------------------

    def _index(self):
        if self._by_parent is not None:
            return self._by_parent
        by_parent, by_cnid = {}, {}
        for node in self.catalog.leaves():
            for off in self.catalog.records(node):
                key_len = node[off]
                if key_len < 6 or off + 1 + key_len > len(node):
                    continue
                parent = struct.unpack_from(">I", node, off + 2)[0]
                n = min(node[off + 6], 31, key_len - 6)
                name = mac_name(node[off + 7:off + 7 + n])
                data = off + 1 + key_len
                data += data & 1
                if data + 2 > len(node):
                    continue
                kind = node[data]
                if kind == REC_FOLDER and data + 70 <= len(node):
                    rec = self._folder(node, data, name, parent)
                elif kind == REC_FILE and data + 102 <= len(node):
                    rec = self._file(node, data, name, parent)
                else:
                    continue                    # threads, or a cut record
                by_parent.setdefault(parent, []).append(rec)
                by_cnid[rec["cnid"]] = rec
        self._by_parent, self._by_cnid = by_parent, by_cnid
        return by_parent

    @staticmethod
    def _folder(node, off, name, parent):
        flags, valence, cnid, created, modified, backed_up = struct.unpack_from(
            ">HHIIII", node, off + 2)
        return {
            "name": name, "is_dir": True, "cnid": cnid, "parent": parent,
            "size": 0, "valence": valence,
            "created": localtime(created), "modified": localtime(modified),
            "backed_up": localtime(backed_up),
            "deleted": False,
        }

    @staticmethod
    def _file(node, off, name, parent):
        flags = node[off + 2]
        ftype, creator = bytes(node[off + 4:off + 8]), bytes(node[off + 8:off + 12])
        finder_flags = struct.unpack_from(">H", node, off + 12)[0]
        (cnid, _st, size, physical, _rst, rsize,
         rphysical) = struct.unpack_from(">IHIIHII", node, off + 20)
        created, modified, backed_up = struct.unpack_from(">III", node, off + 44)
        return {
            "name": name, "is_dir": False, "cnid": cnid, "parent": parent,
            "size": size, "resource_size": rsize,
            "created": localtime(created), "modified": localtime(modified),
            "backed_up": localtime(backed_up),
            "locked": bool(flags & 0x01),
            "deleted": False,
            "file_type": ftype.decode("mac_roman"),
            "creator": creator.decode("mac_roman"),
            "finder_flags": finder_flags,
            "_data_extents": _extents(node, off + 74),
            "_data_physical": physical,
            "_rsrc_extents": _extents(node, off + 86),
            "_rsrc_physical": rphysical,
        }

    def _path_of(self, cnid):
        parts, seen = [], set()
        while cnid != CNID_ROOT_FOLDER:
            rec = self._by_cnid.get(cnid)
            if rec is None or cnid in seen:
                return None
            seen.add(cnid)
            parts.append(rec["name"])
            cnid = rec["parent"]
        return "/" + "/".join(reversed(parts))

    def listdir(self, cnid=CNID_ROOT_FOLDER, path="/"):
        out = []
        for rec in self._index().get(int(cnid), []):
            e = dict(rec)
            e["path"] = (path.rstrip("/") + "/" + e["name"]) if path else e["name"]
            out.append(e)
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        return out

    def entry_by_node(self, cnid):
        self._index()
        rec = self._by_cnid.get(int(cnid))
        if rec is None or rec["cnid"] == CNID_ROOT_FOLDER:
            return None
        out = dict(rec)
        out["path"] = self._path_of(rec["cnid"]) or "/" + rec["name"]
        return out

    # -- contents ------------------------------------------------------------------

    def _runs(self, entry, stream):
        if stream in ("rsrc", "resource"):
            return (entry.get("resource_size") or 0,
                    self._all_extents(entry, "rsrc"))
        if stream:
            raise UnsupportedStream("HFS", stream)
        return entry.get("size") or 0, self._all_extents(entry, "data")

    def read_range(self, entry, off, length, stream=""):
        size, extents = self._runs(entry, stream)
        runs = [{"offset": self.block_offset(s), "length": c * self.block_size}
                for s, c in extents]
        length = max(0, min(length, size - off))
        got = read_runs(self.source, runs, off, length)
        short_read(self.damage, entry, len(got), length)
        return got

    def read_file(self, entry, max_bytes=None, stream=""):
        size, _extents = self._runs(entry, stream)
        if max_bytes is not None:
            size = min(size, max_bytes)
        return self.read_range(entry, 0, size, stream)

    def stat(self, entry):
        info = {"filesystem": self.name, "cluster_size": self.block_size,
                "cnid": entry.get("cnid"), "parent": entry.get("parent")}
        notes = []
        if not entry.get("is_dir"):
            remaining = entry.get("size") or 0
            runs = []
            for start, count in self._all_extents(entry, "data"):
                if remaining <= 0:
                    break
                length = min(remaining, count * self.block_size)
                runs.append({"offset": self.block_offset(start),
                             "length": count * self.block_size,
                             "used": length, "sparse": False})
                remaining -= length
            if runs:
                info["runs"] = runs
                tail = (entry.get("size") or 0) % self.block_size
                if tail:
                    # Slack follows the last byte of the file, at the end of
                    # its last run (which may be several blocks long).
                    info["slack"] = {"offset": runs[-1]["offset"] + runs[-1]["used"],
                                     "length": self.block_size - tail}
            if remaining > 0:
                notes.append(_t("hfs.extents_short") % remaining)
            info["finder"] = {"type": entry.get("file_type"),
                              "creator": entry.get("creator"),
                              "flags": entry.get("finder_flags")}
            if entry.get("resource_size"):
                notes.append(_t("hfs.resource_fork") % entry["resource_size"])
        if entry.get("backed_up"):
            info["backed_up"] = entry["backed_up"]
        if notes:
            info["note"] = " ".join(notes)
        return info

    def label(self):
        return self.volume_name or None

    def damage_texts(self):
        return self.damage.texts()

    def info(self):
        return {
            "type": self.name, "label": self.label(),
            "cluster_size": self.block_size,
            "total_blocks": self.total_blocks,
            "free_blocks": self.free_blocks,
            "files": self.file_count,
            "folders": self.folder_count,
            "created": self.created,
            "modified": self.modified,
            "backed_up": self.backed_up,
            "write_count": self.write_count,
            "next_cnid": self.next_cnid,
            "first_block_offset": self.alloc_start * 512,
            "findings": list(self.findings),
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        """(start, end) byte ranges in use: the volume's own structures and
        every file's data and resource fork, for a caller (carving) that
        wants to leave them out."""
        out = [(0, self.alloc_start * 512)]        # boot blocks, MDB, bitmap
        for tree in (self.extents, self.catalog):
            for s, c in tree.fork.extents:
                at = self.block_offset(s)
                out.append((at, at + c * self.block_size))
        size = getattr(self.source, "size", 0) or 0
        if size >= 1024:
            out.append((size - 1024, size))         # the alternate MDB
        for recs in self._index().values():
            for rec in recs:
                if rec["is_dir"]:
                    continue
                for fork in ("data", "rsrc"):
                    for s, c in self._all_extents(rec, fork):
                        at = self.block_offset(s)
                        out.append((at, at + c * self.block_size))
        return out


def embedded_hfsplus(source):
    """(offset, length) of the HFS+ volume inside an HFS wrapper, or None
    if the volume at `source` is not a wrapper."""
    d = source.read_at(MDB_OFFSET, 162)
    if len(d) < 130 or d[:2] != SIG_HFS or d[124:126] != SIG_EMBEDDED_HFSPLUS:
        return None
    block_size = struct.unpack_from(">I", d, 20)[0]
    alloc_start = struct.unpack_from(">H", d, 28)[0]
    start, count = struct.unpack_from(">HH", d, 126)
    if not block_size or not count:
        return None
    return alloc_start * 512 + start * block_size, count * block_size


def detect(source):
    try:
        d = source.read_at(MDB_OFFSET, 162)
    except Exception:
        return None
    if d[:2] != SIG_HFS:
        return None
    if embedded_hfsplus(source):
        inner = source.read_at(embedded_hfsplus(source)[0] + 1024, 2)
        return "HFSX" if inner == b"HX" else "HFS+"
    return "HFS"


def open_volume(source):
    """The HFS volume at `source`, or the HFS+ volume inside it if it is a
    wrapper (with a finding saying so)."""
    inner = embedded_hfsplus(source)
    if inner is None:
        return Hfs(source)
    from ..ewf import OffsetReader
    from . import hfsplus

    class WrappedHfsPlus(hfsplus.HfsPlus):
        """HFS+ read from inside its wrapper. Byte offsets it reports (a
        file's runs and slack) are made relative to the wrapper, the volume
        the examiner opened, like every other reader's."""

        def stat(self, entry):
            info = super().stat(entry)
            for r in info.get("runs") or ():
                r["offset"] += offset
            if info.get("slack"):
                info["slack"]["offset"] += offset
            return info

    offset, length = inner
    fs = WrappedHfsPlus(OffsetReader(source, offset, length))
    fs.findings.append(_t("hfs.wrapper") % offset)
    fs.wrapper_offset = offset
    return fs
