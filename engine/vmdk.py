import bisect
import io
import os
import re
import struct
import threading

from .inflate import DAMAGED, STOPPED, inflate_ended
from . import chain as chain_mod
from . import verdict as verdict_mod
from .text import t as _t

SECTOR = 512
MAGIC = b"KDMV"
COW_MAGIC = b"COWD"
SE_MAGIC = struct.pack("<Q", 0xCAFEBABE)
SE_VOLATILE = struct.pack("<Q", 0xCAFECAFE)

_HDR = struct.Struct("<4sII")
_HDR_Q = struct.Struct("<QQQQ")
FLAG_COMPRESSED = 0x20000

COMPRESSION_NONE = 0
COMPRESSION_DEFLATE = 1

GTE_UNALLOCATED = 0
GTE_ZEROED = 1

NO_GD = 0xFFFFFFFFFFFFFFFF

GRAIN_CACHE = 64
TABLE_CACHE = 4096
MAX_DESCRIPTOR = 1 << 20

# Bounds for header and grain-table fields that come straight from the
# evidence, unvalidated: a genuine VMDK never comes close to these, but a
# damaged or hostile one otherwise trades a byte count for one that seeks
# to nowhere, allocates gigabytes, or divides by zero.
MAX_GRAIN_BYTES = 64 << 20        # real grains run 64 KiB-2 MiB
MAX_NUM_GTES = 1 << 16            # the default is 512
MAX_GRAIN_TABLES = 1 << 20        # bounds the grain directory read

class VmdkError(Exception):

    def __init__(self, message, advice=""):
        Exception.__init__(self, message)
        self.message = message
        self.advice = advice

def looks_like_vmdk(head):
    if head[:4] == MAGIC:
        return True
    return b"# Disk DescriptorFile" in head[:512]

# One line of the extent description. The kind is taken as any word: a kind
# this reader does not know must be refused, not passed over, since leaving
# an extent out would move everything after it.
_EXTENT = re.compile(
    r'^[ \t]*(RW|RDONLY|NOACCESS)[ \t]+(\d+)[ \t]+([A-Za-z0-9]+)'
    r'(?:[ \t]+"([^"\r\n]*)")?(?:[ \t]+(\d+))?', re.M)

FLAT_KINDS = ("FLAT", "VMFS")
SPARSE_KINDS = ("SPARSE", "VMFSSPARSE", "SESPARSE")

def descriptor_text(raw):
    """A descriptor's text. Names in it may be in UTF-8 or in the code page
    of the machine that wrote it."""
    raw = raw.split(b"\x00", 1)[0]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    m = re.search(rb'^\s*encoding\s*=\s*"?([\w-]+)"?', raw, re.M | re.I)
    name = m.group(1).decode("ascii", "replace").lower() if m else ""
    # Only code pages: a codec of another kind would not give text.
    if not re.match(r"(windows-\d+|cp\d+|gbk|big5|shift_jis|euc-kr|iso-8859)",
                    name):
        name = "windows-1252"
    try:
        return raw.decode(name, "replace")
    except LookupError:
        return raw.decode("latin-1")

def parse_descriptor(text):
    out = {"create_type": None, "parent_cid": None, "cid": None,
           "parent_name": None, "extents": [], "ddb": {}}
    m = re.search(r'createType\s*=\s*"([^"]*)"', text)
    if m:
        out["create_type"] = m.group(1)
    m = re.search(r'^\s*CID\s*=\s*(\w+)', text, re.M)
    if m:
        out["cid"] = m.group(1)
    m = re.search(r'^\s*parentCID\s*=\s*(\w+)', text, re.M)
    if m:
        out["parent_cid"] = m.group(1)
    m = re.search(r'^\s*parentFileNameHint\s*=\s*"([^"\r\n]*)"', text, re.M)
    if m:
        out["parent_name"] = m.group(1)
    for access, sectors, kind, name, offset in _EXTENT.findall(text):
        out["extents"].append({
            "access": access, "sectors": int(sectors), "kind": kind.upper(),
            "file": name or None, "offset": int(offset or 0),
        })
    for k, v in re.findall(r'^\s*(ddb\.[\w.]+)\s*=\s*"([^"]*)"', text, re.M):
        out["ddb"][k] = v
    return out

def _cid(text):
    try:
        return int(text, 16)
    except (TypeError, ValueError):
        return None

def _no_uuid(text):
    return not text or not text.replace("-", "").strip("0")

def has_parent(desc):
    """Whether a descriptor is that of a disk that holds only what changed
    from another one."""
    parent = _cid(desc.get("parent_cid"))
    create = (desc.get("create_type") or "").lower()
    return parent not in (None, 0xFFFFFFFF) \
        or not _no_uuid(desc["ddb"].get("ddb.uuid.parent")) \
        or "delta" in create or "differencing" in create

def made_from(child, parent):
    """None if the disk with the descriptor `parent` is the one `child` was
    made from, else (the identifier it has, the one it should have)."""
    want, has = _cid(child.get("parent_cid")), _cid(parent.get("cid"))
    # VirtualBox names disks by UUID, and leaves the CIDs VMware uses alone
    # when a disk is written to. Where both files hold one, it decides.
    uuid = child["ddb"].get("ddb.uuid.parent")
    own = parent["ddb"].get("ddb.uuid.image")
    if not _no_uuid(uuid) and not _no_uuid(own):
        if uuid.lower() == own.lower():
            return None
        return own, uuid
    if want in (None, 0xFFFFFFFF) or has is None or want != has:
        return (parent.get("cid") or "none", child.get("parent_cid")
                or "none")
    return None

def _extent_beside(descriptor_path, name):
    # The name comes from the evidence. It is judged as text before anything
    # touches the filesystem, because even os.path.exists() on a UNC name
    # reaches the network. An extent must sit directly beside its descriptor
    # and not be a symlink (checked with lstat, which never follows one).
    # None when the name would lead anywhere else.
    if not name or "\x00" in name:
        return None
    if (os.path.isabs(name) or os.path.splitdrive(name)[0]
            or name.startswith(("/", "\\"))):
        return None
    base = os.path.dirname(os.path.abspath(descriptor_path))
    target = os.path.normpath(os.path.join(base, name))
    if not target.startswith(base):
        return None
    if os.path.normcase(os.path.dirname(target)) != os.path.normcase(base):
        return None
    if os.path.islink(target):
        return None
    return target

def _read_header(read, at):
    """`read(offset, size)` gives (data, whether it was cut short)."""
    raw, _ = read(at, SECTOR)
    if len(raw) < 84 or raw[:4] != MAGIC:
        return None
    magic, version, flags = _HDR.unpack_from(raw, 0)
    capacity, grain_size, desc_off, desc_size = _HDR_Q.unpack_from(raw, 12)
    num_gtes, = struct.unpack_from("<I", raw, 44)
    rgd, gd, overhead = struct.unpack_from("<QQQ", raw, 48)
    unclean, = struct.unpack_from("<B", raw, 72)
    compression, = struct.unpack_from("<H", raw, 77)
    return {"version": version, "flags": flags, "capacity": capacity,
            "grain_size": grain_size, "descriptor_offset": desc_off,
            "descriptor_size": desc_size, "num_gtes": num_gtes,
            "rgd_offset": rgd, "gd_offset": gd, "overhead": overhead,
            "unclean": bool(unclean), "compression": compression}

def _find_footer(read, size):
    for back in range(2, 64):
        at = size - back * SECTOR
        if at < SECTOR:
            break
        head = _read_header(read, at)
        if head and head["gd_offset"] not in (0, NO_GD):
            return head, at
    return None, None

class _Files:
    """The files of one disk. A disk split into 2 GB pieces can have more of
    them than a process may hold open, so only some are open at a time."""

    OPEN = 64

    def __init__(self):
        self._lock = threading.Lock()
        self._open = {}
        self._held = {}
        self._paths = {}
        self.sizes = {}

    def hold(self, path, fh):
        """The file the disk was opened by, open from then on."""
        self._held[path] = fh
        self.sizes[path] = fh.seek(0, os.SEEK_END)
        return self.sizes[path]

    def add(self, path):
        """One that it names."""
        with open(path, "rb") as fh:
            self.sizes[path] = fh.seek(0, os.SEEK_END)
        self._paths[path] = path
        return self.sizes[path]

    def read(self, path, offset, size):
        """Read `size` bytes at `offset`, never past the end of the file, so
        a table entry or header field that names a huge or absurd position
        seeks nowhere rather than raising OSError or allocating what it
        claims. Returns (data, clipped)."""
        end = self.sizes[path]
        if offset < 0 or offset >= end or size <= 0:
            return b"", size > 0
        want = min(size, end - offset)
        with self._lock:
            fh = self._held.get(path) or self._open.pop(path, None)
            if fh is None:
                while len(self._open) >= self.OPEN:
                    self._open.pop(next(iter(self._open))).close()
                fh = open(self._paths[path], "rb")
            if path not in self._held:
                self._open[path] = fh
            fh.seek(offset)
            return fh.read(want), want < size

    def close(self):
        with self._lock:
            while self._open:
                self._open.popitem()[1].close()
            for fh in self._held.values():
                fh.close()

# What a grain table says of a grain that holds no data here.
ABSENT = "absent"        # not in this file: the parent's, or zeros
ZEROS = "zeros"          # reads as zeros whatever the parent holds

class _Flat:
    """Raw disk data in a file, from `offset`."""

    kind = "flat"

    def __init__(self, image, path, offset, size):
        self.image, self.path, self.offset = image, path, offset
        self.size = size
        self.grain_bytes = 0

    def read(self, offset, length, out, at):
        got, _ = self.image.files.read(self.path, self.offset + offset, length)
        out += got + bytes(length - len(got))

class _Zero:
    """A range the descriptor says is all zeros."""

    kind = "zero"
    path = None
    grain_bytes = 0

    def __init__(self, size):
        self.size = size

    def read(self, offset, length, out, at):
        out += bytes(length)

class _Sparse:
    """What the sparse kinds share: a directory of tables that say where
    each grain is. A subclass sets size, grain_bytes, _gd and _per_table and
    gives _table_at and _entry."""

    ENTRY = "I"

    def __init__(self, image, path):
        self.image, self.path = image, path
        self._tables = {}

    def _file(self, offset, size):
        return self.image.files.read(self.path, offset, size)

    def _directory(self, at, entries):
        if not (0 < entries <= MAX_GRAIN_TABLES):
            raise VmdkError(_t("vmdk.implausible_vmdk_grain_table_count")
                            % entries)
        width = struct.calcsize("<" + self.ENTRY)
        raw, clipped = self._file(at, width * entries)
        if clipped or len(raw) < width * entries:
            raise VmdkError(_t("vmdk.grain_directory_runs_past"))
        self._gd = struct.unpack("<%d%s" % (entries, self.ENTRY), raw)
        self.tables_present = sum(1 for g in self._gd if g)
        self.tables_total = entries

    def _table_at(self, entry):
        """The byte offset of the table a directory entry names."""
        return entry * SECTOR

    def _table(self, n):
        got = self._tables.get(n)
        if got is not None:
            return got
        entry = self._gd[n] if n < len(self._gd) else 0
        got = ()
        if entry:
            width = struct.calcsize("<" + self.ENTRY)
            at = self._table_at(entry)
            raw = b"" if at is None else \
                self._file(at, width * self._per_table)[0]
            if len(raw) >= width * self._per_table:
                got = struct.unpack("<%d%s" % (self._per_table, self.ENTRY),
                                    raw)
            else:
                got = None
                self.image.note_once(
                    "A grain table is recorded where the file does not hold "
                    "one; the range it covers reads as zeros.")
        if len(self._tables) >= TABLE_CACHE:
            self._tables.clear()
        self._tables[n] = got if got is not None else (ZEROS,)
        return self._tables[n]

    def _entry(self, value):
        """The byte offset of a grain, or ABSENT or ZEROS."""
        if value == GTE_UNALLOCATED:
            return ABSENT
        if value == GTE_ZEROED:
            return ZEROS
        return value * SECTOR

    def _data(self, at):
        """A whole grain at `at`, or ZEROS."""
        data, clipped = self._file(at, self.grain_bytes)
        if clipped:
            self.image.note_once(
                "A grain table entry points past the end of the file; that "
                "grain reads as zeros past where the file ends.")
        return data

    def _grain(self, index):
        hit = self.image.cached(self, index)
        if hit is not None:
            return hit
        table = self._table(index // self._per_table)
        if not table:
            return ABSENT
        if table == (ZEROS,):
            return ZEROS
        at = self._entry(table[index % self._per_table])
        if at in (ABSENT, ZEROS):
            return at
        data = self._data(at)
        if data is ZEROS:
            return data
        if len(data) < self.grain_bytes:
            data = data + bytes(self.grain_bytes - len(data))
        self.image.keep(self, index, data)
        return data

    def read(self, offset, length, out, at):
        end = offset + length
        while offset < end:
            index, within = divmod(offset, self.grain_bytes)
            take = min(self.grain_bytes - within, end - offset)
            grain = self._grain(index)
            if grain is ABSENT:
                out += self.image._below(at, take)
            elif grain is ZEROS:
                out += bytes(take)
            else:
                out += grain[within:within + take]
            offset += take
            at += take

class _Hosted(_Sparse):
    """The sparse extent of VMware Workstation, Fusion and Player, which
    QEMU and VirtualBox write as well ("KDMV"), and its compressed form."""

    def __init__(self, image, path):
        _Sparse.__init__(self, image, path)
        self.file_size = image.files.sizes[path]
        hdr = _read_header(self._file, 0)
        if hdr is None:
            raise VmdkError(_t("vmdk.file_starts_kdmv_but"))
        self.descriptor = None
        if hdr["descriptor_offset"] and hdr["descriptor_size"]:
            want = hdr["descriptor_size"] * SECTOR
            raw, clipped = self._file(hdr["descriptor_offset"] * SECTOR,
                                      min(want, MAX_DESCRIPTOR))
            if clipped:
                image.findings.append(
                    "The descriptor declares %d bytes at sector %d, past "
                    "the end of the file; only %d bytes were read."
                    % (want, hdr["descriptor_offset"], len(raw)))
            self.descriptor = parse_descriptor(descriptor_text(raw))

        self.compressed = bool(hdr["flags"] & FLAG_COMPRESSED)
        self.kind = "stream-optimized" if self.compressed else "sparse"
        if hdr["compression"] not in (COMPRESSION_NONE, COMPRESSION_DEFLATE):
            raise VmdkError(
                _t("vmdk.vmdk_uses_compression_method")
                % hdr["compression"],
                "Only deflate is defined by the format. Convert the image "
                "with qemu-img or VMware's own tools first.")

        if hdr["gd_offset"] in (0, NO_GD):
            footer, at = _find_footer(self._file, self.file_size)
            if footer is None:
                raise VmdkError(
                    _t("vmdk.stream_optimized_vmdk_whose"),
                    "The file is truncated. A stream-optimized extent is "
                    "written front to back and is not usable without its "
                    "tail.")
            image.findings.append(
                "Grain directory read from the footer at offset %d; the "
                "header at the start of a stream-optimized extent does not "
                "carry one." % at)
            hdr = footer

        if hdr["unclean"]:
            image.findings.append(
                "The extent is marked as not cleanly closed. What was in "
                "flight at the time is not in the file.")

        self.header = hdr
        self.size = hdr["capacity"] * SECTOR
        self.grain_bytes = hdr["grain_size"] * SECTOR
        if (not self.grain_bytes or hdr["grain_size"] % 8
                or self.grain_bytes > MAX_GRAIN_BYTES):
            raise VmdkError(_t("vmdk.implausible_vmdk_grain_size")
                            % hdr["grain_size"])
        self._per_table = hdr["num_gtes"]
        if not (0 < self._per_table <= MAX_NUM_GTES):
            raise VmdkError(_t("vmdk.implausible_vmdk_grain_table_entries")
                            % self._per_table)
        self._directory(
            hdr["gd_offset"] * SECTOR,
            -(-hdr["capacity"] // (hdr["grain_size"] * self._per_table)))

    def _data(self, offset):
        if not self.compressed:
            return _Sparse._data(self, offset)
        note = self.image.note_once
        head, clipped = self._file(offset, 12)
        if clipped or len(head) < 12:
            note("A grain table entry points past the end of the file; that "
                 "grain reads as zeros past where the file ends.")
            return ZEROS
        _lba, csize = struct.unpack("<QI", head)
        if not csize:
            note("A grain table points at a metadata marker rather than a "
                 "grain; that grain reads as zeros.")
            return ZEROS
        # A compressed grain can exceed its raw size only by zlib's small
        # worst-case expansion; a far larger declared size is itself
        # implausible, and reading it as given could mean reading gigabytes
        # from a file that holds nothing like it.
        cap = self.grain_bytes + self.grain_bytes // 64 + 1024
        comp, _ = self._file(offset + 12, min(csize, cap))
        if csize > cap:
            note("A grain declares %d bytes of compressed data, more than is "
                 "plausible for a %d-byte grain; only %d bytes were read."
                 % (csize, self.grain_bytes, len(comp)))
        data, over, status = inflate_ended(comp, self.grain_bytes)
        if over:
            note("A compressed grain inflates past the %d-byte grain size "
                 "this descriptor declares; it was cut off there."
                 % self.grain_bytes)
        elif not data or status == DAMAGED:
            note("A compressed grain would not inflate; it reads as zeros.")
            return ZEROS
        elif len(data) < self.grain_bytes:
            note("A grain is incomplete: its compressed data %s and gave %d "
                 "of %d bytes; the rest reads as zeros."
                 % ("ends early" if status == STOPPED
                    else "decompressed short", len(data), self.grain_bytes))
        elif status == STOPPED:
            note("A grain's compressed data ends before its checksum, so it "
                 "could not be verified.")
        return data

class _Cow(_Sparse):
    """The sparse extent of ESX and old Workstation versions ("COWD"),
    which holds most snapshots of ESX up to version 6.0."""

    kind = "ESX sparse"
    PER_TABLE = 4096

    def __init__(self, image, path):
        _Sparse.__init__(self, image, path)
        raw, _ = self._file(0, SECTOR)
        if len(raw) < 32 or raw[:4] != COW_MAGIC:
            raise VmdkError(_t("vmdk.extent_not_sparse")
                            % os.path.basename(path))
        _version, _flags, sectors, grain, at, entries = struct.unpack_from(
            "<6I", raw, 4)
        self.size = sectors * SECTOR
        self.grain_bytes = grain * SECTOR
        if not self.grain_bytes or self.grain_bytes > MAX_GRAIN_BYTES:
            raise VmdkError(_t("vmdk.implausible_vmdk_grain_size") % grain)
        self._per_table = self.PER_TABLE
        # The directory is written in whole sectors, longer than the disk
        # needs; what is past the disk is never addressed.
        need = -(-sectors // (grain * self.PER_TABLE))
        if need > entries:
            raise VmdkError(_t("vmdk.grain_directory_runs_past"))
        self._directory(at * SECTOR, need)

class _SeSparse(_Sparse):
    """The space-efficient sparse extent of ESXi, which holds the snapshots
    of disks on VMFS 6 and of disks over 2 TB. VMware has not published the
    format; this follows what QEMU reads of it, with the same limits."""

    kind = "ESXi space-efficient sparse"
    ENTRY = "Q"

    def __init__(self, image, path):
        _Sparse.__init__(self, image, path)
        raw, _ = self._file(0, SECTOR)
        if len(raw) < SECTOR or raw[:8] != SE_MAGIC:
            raise VmdkError(_t("vmdk.extent_not_sparse")
                            % os.path.basename(path))
        f = struct.unpack_from("<26Q", raw)
        version, capacity, grain, table, flags = f[1:6]
        if version != 0x0000000200000001 or grain != 8 or table != 64 \
                or flags or any(f[6:10]):
            raise VmdkError(_t("vmdk.sesparse_unknown"))
        volatile, _ = self._file(f[10] * SECTOR, 32)
        if len(volatile) < 32 or volatile[:8] != SE_VOLATILE:
            raise VmdkError(_t("vmdk.sesparse_unknown"))
        if struct.unpack_from("<Q", volatile, 24)[0]:
            raise VmdkError(
                _t("vmdk.sesparse_journal"),
                "The last changes are in its journal, which Strata does not "
                "read. Make a copy of the disk with vmkfstools or by "
                "cloning the virtual machine, and open the copy.")
        self.size = capacity * SECTOR
        self.grain_bytes = grain * SECTOR
        self._per_table = table * SECTOR // 8
        self._gts, self._grains = f[18] * SECTOR, f[24] * SECTOR
        self._directory(f[16] * SECTOR,
                        -(-self.size // (self.grain_bytes * self._per_table)))

    def _table_at(self, entry):
        if entry >> 32 != 0x10000000:
            return None
        return self._gts + (entry & 0xFFFFFFFF) * self._per_table * 8

    def _entry(self, value):
        kind = value >> 60
        if value == 0:
            return ABSENT
        if kind in (1, 2):                  # discarded, or written as zeros
            return ZEROS
        if kind != 3:
            self.image.note_once(
                "A grain table entry has a form that is not known; that "
                "grain reads as zeros.")
            return ZEROS
        n = ((value & 0x0FFF000000000000) >> 48) \
            | ((value & 0x0000FFFFFFFFFFFF) << 12)
        return self._grains + n * self.grain_bytes

class VmdkImage(chain_mod.Child):
    """A VMware virtual disk: one file, or a descriptor that names the files
    the disk is made of, one after another. A disk that holds a snapshot has
    only what changed since; the rest is read from its parent, which must be
    the disk it was made from."""

    def __init__(self, path, fh, _chain=None):
        """Takes over `fh`, the file at `path`, and closes it."""
        self.path = path
        self.segment_paths = [path]
        self.findings = []
        self.header = {}
        self.stored_md5 = None
        self.stored_sha1 = None
        self.bytes_per_sector = SECTOR
        self._pos = 0
        self._cache_lock = threading.Lock()
        self._cache = {}
        self.files = _Files()
        self.file_size = self.files.hold(path, fh)
        self.extents = []
        self._start_chain(path, _chain)
        try:
            self._load()
        except Exception:
            self.close()
            raise

    def _load(self):
        head, _ = self.files.read(self.path, 0, 2048)
        if head[:4] == MAGIC:
            ext = _Hosted(self, self.path)
            self.extents = [ext]
            self.header = ext.header
            self.descriptor = ext.descriptor
            if ext.descriptor is None or not (ext.descriptor["cid"]
                                              or ext.descriptor["extents"]):
                self.descriptor = parse_descriptor("")
                self.findings.append(
                    "This file has no description of the disk in it, so it is "
                    "one part of a disk kept in several files. What is shown "
                    "is that part alone. Open the .vmdk file that names the "
                    "parts to read the whole disk.")
        else:
            self._load_descriptor(head)
        self._starts = []
        self.size = 0
        for ext in self.extents:
            self._starts.append(self.size)
            self.size += ext.size
        self.grain_bytes = max(e.grain_bytes for e in self.extents)
        self.own_paths = list(self.segment_paths)
        if has_parent(self.descriptor):
            self._open_parent()

    def _load_descriptor(self, head):
        if b"# Disk DescriptorFile" not in head:
            raise VmdkError(_t("vmdk.vmdk"))
        raw, _ = self.files.read(self.path, 0, MAX_DESCRIPTOR)
        desc = self.descriptor = parse_descriptor(descriptor_text(raw))
        kinds = sorted({e["kind"] for e in desc["extents"]}) or ["none"]
        if not desc["extents"] or \
                set(kinds) - set(FLAT_KINDS + SPARSE_KINDS + ("ZERO",)):
            raise VmdkError(
                _t("vmdk.vmdk_descriptor_names_only") % "/".join(kinds),
                "The kinds read are FLAT, VMFS, SPARSE, VMFSSPARSE, SESPARSE "
                "and ZERO. An extent on a raw device is not in a file: image "
                "the device itself.")
        for e in desc["extents"]:
            self.extents.append(self._open_extent(e))

    def _open_extent(self, e):
        size = e["sectors"] * SECTOR
        if e["kind"] == "ZERO":
            return _Zero(size)
        if e["access"] == "NOACCESS":
            self.note_once(
                "The descriptor marks %s as not to be read; its range is "
                "shown as zeros." % (e["file"] or "an extent"))
            return _Zero(size)
        target = _extent_beside(self.path, e["file"])
        if e["file"] and target is None:
            raise VmdkError(
                _t("vmdk.extent_outside_folder") % e["file"],
                "The files of a disk are read only from the descriptor's own "
                "folder. Put them beside the descriptor and open it again; a "
                "descriptor that points elsewhere may have been altered.")
        if not e["file"] or not os.path.isfile(target):
            raise VmdkError(
                _t("vmdk.vmdk_descriptor_names_r")
                % (e["file"] or "no file"),
                "This VMDK is a small file that names the files with the "
                "disk's content. Acquire those as well; the descriptor on "
                "its own carries no disk content at all.")
        self.file_size = self.files.add(target)
        if target not in self.segment_paths:
            self.segment_paths.append(target)
        name = os.path.basename(target)
        if e["kind"] in FLAT_KINDS:
            offset = e["offset"] * SECTOR
            short = size - max(0, self.file_size - offset)
            if short > 0:
                self.findings.append(
                    "The flat extent%s is %d bytes shorter than the "
                    "descriptor declares; the tail reads as zeros."
                    % (" " + name if len(self.descriptor["extents"]) > 1
                       else "", short))
            return _Flat(self, target, offset, size)
        magic, _ = self.files.read(target, 0, 8)
        if magic[:4] == MAGIC:
            ext = _Hosted(self, target)
        elif magic[:4] == COW_MAGIC:
            ext = _Cow(self, target)
        elif magic == SE_MAGIC:
            ext = _SeSparse(self, target)
        else:
            raise VmdkError(_t("vmdk.extent_not_sparse") % name)
        if ext.size < size:
            self.findings.append(
                "The extent %s holds %d bytes, less than the %d the "
                "descriptor declares; the rest is not in it."
                % (name, ext.size, size))
        # Where the next extent starts is the descriptor's to say.
        ext.held, ext.size = ext.size, size
        return ext

    def _open_parent(self):
        desc = self.descriptor
        uuid = desc["ddb"].get("ddb.uuid.parent")

        def candidates():
            for got in chain_mod.by_name(self.path, [
                    ("parent name in the disk's descriptor",
                     desc["parent_name"])]):
                yield got
            if not _no_uuid(uuid):
                for got in chain_mod.by_identifier(
                        self.path, (".vmdk",),
                        lambda p: made_from(desc, read_descriptor(p)) is None):
                    yield got
        try:
            parent, how = chain_mod.open_parent(
                "differencing VMDK", "VMDK", self._chain, candidates(),
                lambda p, chain: VmdkImage(p, open(p, "rb"), chain),
                lambda p: made_from(desc, p.descriptor),
                desc["parent_name"] or uuid)
        except chain_mod.ChainError as exc:
            raise VmdkError(exc.message, exc.advice)
        self._attach(parent, how)
        self._compare_sizes()

    # -- what the extents use ----------------------------------------------

    def note_once(self, message):
        if message not in self.findings:
            self.findings.append(message)

    def cached(self, extent, index):
        return self._cache.get((id(extent), index))

    def keep(self, extent, index, data):
        with self._cache_lock:
            while len(self._cache) >= GRAIN_CACHE:
                self._cache.pop(next(iter(self._cache)), None)
            self._cache[(id(extent), index)] = data

    # -- reading -------------------------------------------------------------

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        out = bytearray()
        n = bisect.bisect_right(self._starts, offset) - 1
        while len(out) < length:
            ext, start = self.extents[n], self._starts[n]
            within = offset + len(out) - start
            take = min(ext.size - within, length - len(out))
            held = getattr(ext, "held", ext.size)
            if within < held:
                take = min(take, held - within)
                ext.read(within, take, out, start + within)
            else:
                out += self._below(start + within, take)
            if within + take >= ext.size:
                n += 1
        return bytes(out)
    def read(self, n=-1):
        d = self.read_at(self._pos, self.size - self._pos if n < 0 else n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = off
        elif whence == io.SEEK_CUR:
            self._pos += off
        else:
            self._pos = self.size + off
        return self._pos

    def close(self):
        self.files.close()
        self._close_parent()

    def verify(self, progress=None):
        import hashlib
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        pos = 0
        while pos < self.size:
            d = self.read_at(pos, 1 << 22)
            if not d:
                break
            md5.update(d)
            sha1.update(d)
            pos += len(d)
            if progress:
                progress(pos / self.size)
        return verdict_mod.attach({"computed_md5": md5.hexdigest(),
                "computed_sha1": sha1.hexdigest(),
                "stored_md5": None, "stored_sha1": None,
                "md5_match": None, "sha1_match": None,
                "note": _t("vmdk.vmdk_virtual_disk_format")}, getattr(self, "findings", None))

    def info(self):
        desc = self.descriptor
        kinds = []
        for e in self.extents:
            if e.kind != "zero" and e.kind not in kinds:
                kinds.append(e.kind)
        kind = " and ".join(kinds) or "zero"
        acq = {
            "create type": desc.get("create_type"),
            "adapter": desc.get("ddb", {}).get("ddb.adapterType"),
            "virtual hardware": desc.get("ddb", {}).get("ddb.virtualHWVersion"),
            "image uuid": desc.get("ddb", {}).get("ddb.uuid.image"),
            "container size on disk": sum(self.files.sizes.values()),
        }
        sparse = [e for e in self.extents if isinstance(e, _Sparse)]
        if sparse:
            acq["grain size"] = self.grain_bytes
            acq["grain tables present"] = "%d of %d" % (
                sum(e.tables_present for e in sparse),
                sum(e.tables_total for e in sparse))
        if self.path not in [e.path for e in self.extents]:
            names = [os.path.basename(p) for p in self.own_paths[1:]]
            if len(names) == 1:
                acq["extent"] = names[0]
            elif names:
                acq["extents"] = "%d files, %s to %s" % (
                    len(names), names[0], names[-1])
        extra = self._parent_info(acq)
        return {
            "format": "VMware VMDK (%s%s)" % (
                kind, ", differencing" if self.parent is not None else ""),
            "segments": [os.path.basename(p) for p in self.segment_paths],
            "size": self.size,
            "bytes_per_sector": SECTOR,
            "chunk_size": self.grain_bytes or (1 << 20),
            "acquisition": {k: v for k, v in acq.items() if v is not None},
            "findings": list(self.findings) + extra,
        }

def read_descriptor(path):
    """The descriptor of a VMDK, without opening the disk; an empty one when
    the file has none."""
    with open(path, "rb") as fh:
        def at(offset, size):
            fh.seek(offset)
            return fh.read(size), False
        head = fh.read(2048)
        raw = b""
        if head[:4] == MAGIC:
            hdr = _read_header(at, 0)
            if hdr and 0 < hdr["descriptor_offset"] < 1 << 40:
                raw, _ = at(hdr["descriptor_offset"] * SECTOR,
                            min(hdr["descriptor_size"] * SECTOR,
                                MAX_DESCRIPTOR))
        elif b"# Disk DescriptorFile" in head:
            raw, _ = at(0, MAX_DESCRIPTOR)
    return parse_descriptor(descriptor_text(raw))
