import io
import os
import struct
import threading
import uuid

from . import chain as chain_mod
from . import native
from . import verdict as verdict_mod
from .text import t as _t

SIGNATURE = b"vhdxfile"

HEADER_OFFSETS = (0x10000, 0x20000)
REGION_OFFSETS = (0x30000, 0x40000)

BAT_REGION = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
METADATA_REGION = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")

META_FILE_PARAMETERS = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
META_VIRTUAL_DISK_SIZE = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
META_LOGICAL_SECTOR_SIZE = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
META_PHYSICAL_SECTOR_SIZE = uuid.UUID("CDA348C7-445D-4471-9CC9-E9885251C556")
META_PAGE83 = uuid.UUID("BECA12AB-B2E6-4523-93EF-C309E000C746")

META_PARENT_LOCATOR = uuid.UUID("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C")
VHDX_PARENT = uuid.UUID("B04AEFB7-D19E-4A81-B789-25B8E9445913")

NOT_PRESENT = 0
ZERO = 2
UNMAPPED = 3
FULLY_PRESENT = 6
PARTIALLY_PRESENT = 7

# MS-VHDX limits: blocks of 1 MiB to 256 MiB, disks up to 64 TiB.
MAX_BLOCK_SIZE = 256 << 20
MAX_DISK_SIZE = 64 << 40

class VhdxError(Exception):

    def __init__(self, message, advice=""):
        Exception.__init__(self, message)
        self.message = message
        self.advice = advice

_CRC32C_TABLE = []

def _build_table():
    poly = 0x82F63B78
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (poly if c & 1 else 0)
        _CRC32C_TABLE.append(c)

_build_table()

def crc32c(data, crc=0):
    """CRC-32C (Castagnoli) of `data`, continuing from `crc`. Native when the
    sidecar is loaded; `_crc32c_py` is the reference."""
    if native.available():
        try:
            return native.crc32c(data, crc)
        except native.NativeError:
            pass
    return _crc32c_py(data, crc)

def _crc32c_py(data, crc=0):
    crc ^= 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF

def _checked(block, csum_at):
    stored, = struct.unpack_from("<I", block, csum_at)
    body = bytearray(block)
    struct.pack_into("<I", body, csum_at, 0)
    return crc32c(bytes(body)) == stored, stored

# The log is a ring of entries, each with the 4 KiB pages it changes in the
# tables of the file. Hyper-V writes an entry before it changes the tables
# themselves, so a file copied while it was in use may have changes that are
# only in the log.
PAGE = 4096
MAX_LOG = 64 << 20

def _log_entry(ring, at, guid):
    """The entry at `at` of the ring, as (sequence, tail, length, bytes,
    checksum, flushed size, last offset, descriptor count), or None. The
    checksum is not looked at."""
    size = len(ring)
    head = ring[at:at + 64]
    if head[:4] != b"loge" or len(head) < 64:
        return None
    checksum, length, tail, seq, count, _ = struct.unpack_from(
        "<IIIQII", head, 4)
    flushed, last = struct.unpack_from("<QQ", head, 48)
    if not length or length % PAGE or length > size or tail % PAGE \
            or tail >= size or not seq or head[32:48] != guid \
            or 64 + 32 * count > length:
        return None
    raw = ring[at:at + length]
    if len(raw) < length:
        raw += ring[:length - len(raw)]
    return seq, tail, length, raw, checksum, flushed, last, count

def _log_changes(entry):
    """[(offset, bytes, or how many zeros)] an entry makes to the file, or
    None when its parts do not belong together."""
    seq, _tail, length, raw, _sum, _flushed, _last, count = entry
    at = -(-(64 + 32 * count) // PAGE) * PAGE
    out = []
    for i in range(count):
        kind, short, long_, where, mine = struct.unpack_from(
            "<4sIQQQ", raw, 64 + 32 * i)
        if mine != seq or where % PAGE:
            return None
        if kind == b"zero":
            if long_ % PAGE:
                return None
            out.append((where, long_))
        elif kind == b"desc":
            page = raw[at:at + PAGE]
            at += PAGE
            if len(page) < PAGE or page[:4] != b"data" or \
                    page[4:8] + page[4092:] != struct.pack(
                        "<II", seq >> 32, seq & 0xFFFFFFFF):
                return None
            out.append((where, struct.pack("<Q", long_) + page[8:4092]
                        + struct.pack("<I", short)))
        else:
            return None
    return out

def active_log(ring, guid):
    """The entries that must be applied, oldest first; empty when the ring
    holds no whole sequence. The newest entry names the oldest one that may
    not have reached the tables yet, and every one between must be good."""
    entries = {}
    for at in range(0, len(ring), PAGE):
        entry = _log_entry(ring, at, guid)
        if entry is not None:
            entries[at] = entry
    good = {}
    # Entries of a crafted file can overlap; checking each would take a time
    # that grows with the square of the log.
    budget = [8 * len(ring)]

    def check(at):
        if at not in good:
            entry = entries.get(at)
            ok = entry is not None and budget[0] > 0
            if ok:
                budget[0] -= entry[2]
                raw = bytearray(entry[3])
                raw[4:8] = bytes(4)
                ok = crc32c(bytes(raw)) == entry[4] \
                    and _log_changes(entry) is not None
            good[at] = ok
        return good[at]
    for head in sorted(entries, key=lambda a: -entries[a][0]):
        if not check(head):
            continue
        at, run = entries[head][1], []
        while len(run) < len(ring) // PAGE and check(at):
            if run and entries[at][0] != run[-1][0] + 1:
                break
            run.append(entries[at])
            if at == head:
                return run
            at = (at + entries[at][2]) % len(ring)
    return []

class _Replayed:
    """The file as it is once its log has been applied. Nothing is written:
    the changes are laid over what is read."""

    def __init__(self, fh, changes, size):
        self._fh, self.size = fh, size
        self._pos = 0
        latest = {}
        for where, what in changes:
            key = (where, what if isinstance(what, int) else len(what))
            latest.pop(key, None)
            latest[key] = what
        self._changes = [(w, n, what) for (w, n), what in latest.items()]

    def seek(self, pos):
        self._pos = pos

    def read(self, n):
        at = self._pos
        n = max(0, min(n, self.size - at))
        self._fh.seek(at)
        out = bytearray(self._fh.read(n))
        out += bytes(n - len(out))
        for where, length, what in self._changes:
            lo, hi = max(at, where), min(at + n, where + length)
            if lo < hi:
                out[lo - at:hi - at] = bytes(hi - lo) \
                    if isinstance(what, int) else \
                    what[lo - where:hi - where]
        self._pos = at + n
        return bytes(out)

    def close(self):
        self._fh.close()

def _headers(fh):
    out = []
    for off in HEADER_OFFSETS:
        fh.seek(off)
        raw = fh.read(4096)
        if len(raw) < 80 or raw[:4] != b"head":
            continue
        ok, stored = _checked(raw, 4)
        seq, = struct.unpack_from("<Q", raw, 8)
        log_guid = uuid.UUID(bytes_le=raw[48:64])
        data_guid = uuid.UUID(bytes_le=raw[32:48])
        log_version, version = struct.unpack_from("<HH", raw, 64)
        log_length, log_offset = struct.unpack_from("<IQ", raw, 68)
        out.append({
            "offset": off, "sequence": seq, "checksum_ok": ok,
            "version": version, "log_version": log_version,
            "data_guid": data_guid,
            "log_guid": log_guid, "log_length": log_length,
            "log_offset": log_offset,
        })
    out.sort(key=lambda h: (h["checksum_ok"], h["sequence"]), reverse=True)
    return out

def _regions(fh):
    findings = []
    for off in REGION_OFFSETS:
        fh.seek(off)
        raw = fh.read(65536)
        if len(raw) < 16 or raw[:4] != b"regi":
            continue
        ok, _stored = _checked(raw, 4)
        if not ok:
            findings.append("A region table copy at 0x%X failed its checksum "
                            "and was not used." % off)
            continue
        count, = struct.unpack_from("<I", raw, 8)
        out = {}
        for i in range(count):
            base = 16 + i * 32
            if base + 32 > len(raw):
                break
            guid = uuid.UUID(bytes_le=raw[base:base + 16])
            f_off, length, required = struct.unpack_from("<QII", raw, base + 16)
            out[guid] = {"offset": f_off, "length": length,
                         "required": bool(required & 1)}
        return out, findings
    return {}, findings

def _read(fh, offset, length, file_size):
    """At most what the file holds: offsets and lengths come from the
    region table and BAT, and read(n) sizes its buffer from n."""
    if offset < 0 or offset >= file_size or length <= 0:
        return b""
    fh.seek(offset)
    return fh.read(min(length, file_size - offset))

def _metadata(fh, region, file_size):
    raw = _read(fh, region["offset"], min(region["length"], 1 << 20),
                file_size)
    if raw[:8] != b"metadata":
        raise VhdxError(_t("vhdx.metadata_region_does_start"))
    if len(raw) < 32:
        raise VhdxError(_t("vhdx.metadata_region_does_start"))
    count, = struct.unpack_from("<H", raw, 10)
    items = {}
    for i in range(count):
        base = 32 + i * 32
        if base + 32 > len(raw):
            break
        guid = uuid.UUID(bytes_le=raw[base:base + 16])
        off, length, _flags = struct.unpack_from("<III", raw, base + 16)
        items[guid] = raw[off:off + length]
    return items

def parse_parent_locator(raw):
    """{key: value} of a parent locator metadata item, or VhdxError."""
    if len(raw) < 20:
        raise VhdxError(_t("vhdx.parent_locator_bad"))
    if uuid.UUID(bytes_le=raw[:16]) != VHDX_PARENT:
        raise VhdxError(_t("vhdx.parent_locator_bad"))
    count, = struct.unpack_from("<H", raw, 18)
    out = {}
    for i in range(count):
        at = 20 + 12 * i
        if at + 12 > len(raw):
            break
        k, v, kn, vn = struct.unpack_from("<IIHH", raw, at)
        out[raw[k:k + kn].decode("utf-16-le", "replace").lower()] = \
            raw[v:v + vn].decode("utf-16-le", "replace")
    return out

def linkages(locator):
    """The states of the parent that this disk may be read over: the one it
    was made from and, while Hyper-V merges disks, one more."""
    out = []
    for key in ("parent_linkage", "parent_linkage2"):
        try:
            got = uuid.UUID(locator.get(key, ""))
        except ValueError:
            continue
        if got.int:
            out.append(got)
    return out

def parent_ids_of(path):
    """linkages() of the VHDX at `path`, without opening the disk; empty for
    one that has no parent."""
    with open(path, "rb") as fh:
        if fh.read(8) != SIGNATURE:
            return []
        size = os.fstat(fh.fileno()).st_size
        regions, _ = _regions(fh)
        if METADATA_REGION not in regions:
            return []
        meta = _metadata(fh, regions[METADATA_REGION], size)
    if META_PARENT_LOCATOR not in meta:
        return []
    return linkages(parse_parent_locator(meta[META_PARENT_LOCATOR]))

class VhdxImage(chain_mod.Child):

    def __init__(self, path, _chain=None):
        self.path = path
        self.segment_paths = [path]
        self.findings = []
        self.header = {}
        self.stored_md5 = None
        self.stored_sha1 = None
        self._pos = 0
        self._io_lock = threading.Lock()
        self._start_chain(path, _chain)
        self._fh = open(path, "rb")
        self._file_size = os.fstat(self._fh.fileno()).st_size

        try:
            self._load()
        except Exception:
            self.close()
            raise

    def _load(self):
        fh = self._fh
        fh.seek(0)
        ident = fh.read(520)
        if ident[:8] != SIGNATURE:
            raise VhdxError(_t("vhdx.vhdx_file_type_identifier"))
        self.creator = ident[8:8 + 512].decode("utf-16-le", "replace")\
            .rstrip("\x00").strip()

        heads = _headers(fh)
        if not heads:
            raise VhdxError(_t("vhdx.neither_vhdx_header_could"))
        live = heads[0]
        if not live["checksum_ok"]:
            raise VhdxError(
                _t("vhdx.both_vhdx_headers_fail"),
                "The file is damaged or truncated. Nothing here can be "
                "trusted to address the right blocks.")
        if len(heads) > 1 and not heads[1]["checksum_ok"]:
            self.findings.append(
                "One of the two VHDX headers fails its checksum; the other "
                "was used. That is a torn write, not necessarily data loss.")
        self._header = live

        if live["log_guid"].int != 0:
            self._replay(live)
            fh = self._fh

        regions, findings = _regions(fh)
        self.findings.extend(findings)
        if BAT_REGION not in regions or METADATA_REGION not in regions:
            missing = [n for n, g in (("BAT", BAT_REGION),
                                      ("metadata", METADATA_REGION))
                       if g not in regions]
            raise VhdxError(_t("vhdx.vhdx_region_table_names")
                            % " or ".join(missing))
        for guid, r in regions.items():
            if r["required"] and guid not in (BAT_REGION, METADATA_REGION):
                raise VhdxError(
                    _t("vhdx.vhdx_declares_region_strata") % guid,
                    "A required region is one the writer says must be "
                    "understood to read the file correctly.")

        meta = _metadata(fh, regions[METADATA_REGION], self._file_size)
        if META_FILE_PARAMETERS not in meta or META_VIRTUAL_DISK_SIZE not in meta:
            raise VhdxError(_t("vhdx.vhdx_metadata_missing_file"))

        def item(guid, fmt):
            need = struct.calcsize(fmt)
            if len(meta[guid]) < need:
                raise VhdxError(_t("vhdx.metadata_item_short")
                                % (guid, len(meta[guid]), need))
            return struct.unpack_from(fmt, meta[guid])

        self.block_size, flags = item(META_FILE_PARAMETERS, "<II")
        self.leave_allocated = bool(flags & 1)
        self.has_parent = bool(flags & 2)
        self.size, = item(META_VIRTUAL_DISK_SIZE, "<Q")
        self.bytes_per_sector = 512
        if META_LOGICAL_SECTOR_SIZE in meta:
            self.bytes_per_sector, = item(META_LOGICAL_SECTOR_SIZE, "<I")
        self.physical_sector_size = None
        if META_PHYSICAL_SECTOR_SIZE in meta:
            self.physical_sector_size, = item(META_PHYSICAL_SECTOR_SIZE, "<I")
        self.disk_id = None
        if META_PAGE83 in meta and len(meta[META_PAGE83]) >= 16:
            self.disk_id = str(uuid.UUID(bytes_le=meta[META_PAGE83][:16]))

        if not self.block_size or self.block_size % (1 << 20) or \
                self.block_size > MAX_BLOCK_SIZE:
            raise VhdxError(_t("vhdx.implausible_vhdx_block_size")
                            % (self.block_size,))
        if self.bytes_per_sector not in (512, 4096):
            raise VhdxError(_t("vhdx.implausible_sector_size")
                            % self.bytes_per_sector)
        if self.size > MAX_DISK_SIZE:
            raise VhdxError(_t("vhdx.implausible_disk_size") % self.size)

        self.chunk_ratio = ((1 << 23) * self.bytes_per_sector) // self.block_size
        self.block_count = -(-self.size // self.block_size)

        self._read_bat(regions[BAT_REGION])
        # Changes with every start of writing to the disk's content, so a
        # disk made from this one can tell whether it is still the same.
        self.data_guid = live["data_guid"]
        if self.has_parent:
            self._open_parent(meta)

    def _replay(self, live):
        """The file was in use when it was copied, or the machine went down:
        apply what is in its log, in memory."""
        length, at = live["log_length"], live["log_offset"]
        if live["log_version"] or not length or length % (1 << 20) \
                or length > MAX_LOG or at % (1 << 20):
            raise VhdxError(
                _t("vhdx.log_unknown"),
                "The disk was not closed cleanly, and reading it without the "
                "log could return blocks that are out of date.")
        ring = _read(self._fh, at, length, self._file_size)
        if len(ring) < length:
            raise VhdxError(_t("vhdx.log_cut"),
                            "The copy is not complete. Obtain a whole one.")
        run = active_log(ring, live["log_guid"].bytes_le)
        if not run:
            self.findings.append(
                "The disk was not closed cleanly, and its log holds no "
                "complete set of changes to apply. The tables were read as "
                "they are in the file. If an entry of the log was damaged, "
                "they may not be the latest.")
            return
        if max(e[5] for e in run) > self._file_size:
            raise VhdxError(_t("vhdx.log_cut"),
                            "The copy is not complete. Obtain a whole one.")
        changes = [c for e in run for c in _log_changes(e)]
        size = min(max([self._file_size] + [e[6] for e in run]),
                   MAX_DISK_SIZE)
        self._fh = _Replayed(self._fh, changes, size)
        self._file_size = size
        self.findings.append(
            "The disk was not closed cleanly: the machine was running when "
            "this file was copied, or went down. Its log holds %d change(s) "
            "to the tables, which were applied in memory, as Windows does "
            "when it opens the disk. The file itself was not changed."
            % len(changes))

    def _open_parent(self, meta):
        if META_PARENT_LOCATOR not in meta:
            raise VhdxError(_t("vhdx.parent_locator_bad"))
        locator = parse_parent_locator(meta[META_PARENT_LOCATOR])
        want = linkages(locator)

        def check(parent):
            if parent.data_guid in want:
                return None
            return (str(parent.data_guid),
                    " or ".join(map(str, want)) or "none")
        names = [("%s in the disk's parent locator" % key.replace("_", " "),
                  locator[key])
                 for key in ("relative_path", "absolute_win32_path",
                             "volume_path") if key in locator]
        try:
            parent, how = chain_mod.open_parent(
                "differencing VHDX", "VHDX", self._chain,
                chain_mod.by_name(self.path, names), VhdxImage, check,
                next((chain_mod.last_name(n) for _, n in names), None))
        except chain_mod.ChainError as exc:
            raise VhdxError(exc.message, exc.advice)
        if parent.bytes_per_sector != self.bytes_per_sector:
            parent.close()
            raise VhdxError(_t("vhdx.parent_sector_size") % (
                self.bytes_per_sector, parent.bytes_per_sector))
        self._attach(parent, how)
        self._compare_sizes()

    def _read_bat(self, region):
        need = self.block_count + (self.block_count - 1) // self.chunk_ratio + 1
        if self.has_parent:
            # Every chunk ends with the entry of its sector bitmap.
            need = -(-self.block_count // self.chunk_ratio) \
                * (self.chunk_ratio + 1)
        want = need * 8
        if want > region["length"]:
            self.findings.append(
                "The BAT region is smaller than the disk size implies "
                "(%d bytes for %d entries); blocks past the end read as "
                "zeros." % (region["length"], need))
            want = region["length"]
        raw = _read(self._fh, region["offset"], want, self._file_size)
        # Kept as bytes and decoded per block: a list of tuples for a
        # 64 TiB disk would cost gigabytes before a single read.
        self._bat_raw = raw

        counts = {}
        held = 0
        for n in range(self.block_count):
            idx = n + n // self.chunk_ratio
            if (idx + 1) * 8 > len(raw):
                break
            state = raw[idx * 8] & 0x7
            counts[state] = counts.get(state, 0) + 1
            held += 1
        if held < self.block_count:
            counts[NOT_PRESENT] = counts.get(NOT_PRESENT, 0) + \
                self.block_count - held
        self.block_states = counts

        if counts.get(PARTIALLY_PRESENT) and not self.has_parent:
            self.findings.append(
                "%d block(s) are marked partially present, which only has a "
                "meaning on a differencing disk. The sectors they do not hold "
                "read as zeros." % counts[PARTIALLY_PRESENT])

    def _entry(self, n):
        """(state, file offset) of block n."""
        idx = n + n // self.chunk_ratio
        if (idx + 1) * 8 > len(self._bat_raw):
            return NOT_PRESENT, 0
        entry, = struct.unpack_from("<Q", self._bat_raw, idx * 8)
        return entry & 0x7, (entry >> 20) << 20

    def _held(self, at, take):
        """`take` bytes of a block this file holds."""
        with self._io_lock:
            got = _read(self._fh, at, take, self._file_size)
        if len(got) < take:
            got = got + bytes(take - len(got))
            if "truncated" not in "".join(self.findings):
                self.findings.append(
                    "The BAT points past the end of the file: this VHDX is "
                    "truncated and the missing blocks read as zeros.")
        return got

    def _partial(self, n, at, within, take, out):
        """Part of a block of which this file holds only some sectors. A
        bitmap for the whole chunk says which (least significant bit first);
        the others are the parent's."""
        chunk, in_chunk = divmod(n, self.chunk_ratio)
        idx = (chunk + 1) * (self.chunk_ratio + 1) - 1
        state = 0
        if (idx + 1) * 8 <= len(self._bat_raw):
            entry, = struct.unpack_from("<Q", self._bat_raw, idx * 8)
            state, where = entry & 0x7, (entry >> 20) << 20
        size = self.bytes_per_sector
        first = within // size
        last = (within + take - 1) // size
        base = in_chunk * (self.block_size // size)
        bits = b""
        if state == FULLY_PRESENT:
            lo = (base + first) // 8
            with self._io_lock:
                bits = _read(self._fh, where + lo, (base + last) // 8 - lo + 1,
                             self._file_size)
        if len(bits) < (base + last) // 8 - (base + first) // 8 + 1:
            note = ("The table that says which sectors of a block this file "
                    "holds is missing; such blocks are read from the parent.")
            if note not in self.findings:
                self.findings.append(note)
            out += self._below(n * self.block_size + within, take)
            return
        skip = (base + first) // 8 * 8

        def mine(sector):
            bit = base + sector - skip
            return bits[bit >> 3] >> (bit & 7) & 1
        end = within + take
        while within < end:
            sector = within // size
            own = mine(sector)
            while sector <= last and mine(sector) == own:
                sector += 1
            stop = min(end, sector * size)
            if own:
                out += self._held(at + within, stop - within)
            else:
                out += self._below(n * self.block_size + within,
                                   stop - within)
            within = stop

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        out = bytearray()
        pos = offset
        while len(out) < length:
            n = pos // self.block_size
            within = pos - n * self.block_size
            take = min(self.block_size - within, length - len(out))
            state, at = self._entry(n)
            if state == PARTIALLY_PRESENT and self.parent is not None:
                self._partial(n, at, within, take, out)
            elif state in (FULLY_PRESENT, PARTIALLY_PRESENT):
                out += self._held(at + within, take)
            elif state == NOT_PRESENT:
                out += self._below(pos, take)
            else:
                out += bytes(take)
            pos += take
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
        self._fh.close()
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
                "note": _t("vhdx.vhdx_stores_acquisition_hash")}, getattr(self, "findings", None))

    def info(self):
        present = self.block_states.get(FULLY_PRESENT, 0)
        acquisition = {
            "created_by": self.creator,
            "disk id": self.disk_id,
            "block size": self.block_size,
            "physical sector size": self.physical_sector_size,
            "blocks present": "%d of %d" % (present, self.block_count),
            "container size on disk": self._file_size,
        }
        if self.has_parent:
            acquisition["blocks present in part"] = \
                self.block_states.get(PARTIALLY_PRESENT, 0)
        extra = self._parent_info(acquisition)
        return {
            "format": "Hyper-V VHDX (%s)" % (
                "differencing" if self.has_parent else
                "fixed" if self.leave_allocated else "dynamic"),
            "segments": [os.path.basename(p) for p in self.segment_paths],
            "size": self.size,
            "bytes_per_sector": self.bytes_per_sector,
            "chunk_size": self.block_size,
            "acquisition": acquisition,
            "findings": list(self.findings) + extra,
        }
