import array
import io
import json
import os
import struct
import sys
import threading
import time
import zlib

from .crypto import aes
from .inflate import inflate_ended
from .snappy import CorruptStream
from .zstd import zstd_decompress
from . import chain as chain_mod
from . import luks as luks_mod
from . import verdict as verdict_mod
from .text import t as _t

# QEMU's copy-on-write format, version 2 and 3. Everything is big-endian.
# A two-level table maps the virtual disk to clusters: the L1 table points
# at L2 tables, each of which points at data clusters.
MAGIC = b"QFI\xfb"

_OFFSET_MASK = 0x00FFFFFFFFFFFE00      # bits 9-55 of an L1 or L2 entry
_COPIED = 1 << 63
_COMPRESSED = 1 << 62
_ZERO_FLAG = 1

# Incompatible feature bits (version 3).
_F_DIRTY = 1 << 0
_F_CORRUPT = 1 << 1
_F_EXTERNAL_DATA = 1 << 2
_F_COMPRESSION_TYPE = 1 << 3
_F_EXTENDED_L2 = 1 << 4

# A header extension: the format of the backing file.
BACKING_FORMAT = 0xE2792ACA
# The name of the file that holds the clusters.
DATA_FILE = 0x44415441
# Where in the file the LUKS header is, and how long it is.
LUKS_HEADER = 0x0537BE77

ENCRYPTED = "Encrypted QEMU disk (QCOW2)"
# How the clusters are encrypted.
CRYPT_AES, CRYPT_LUKS = 1, 2

# A cluster, or a range, that reads as zeros whatever the backing file holds.
_ZEROS = object()

# With extended L2 entries a cluster has this many parts, each of which is
# stored, zero or left to the backing file by itself.
_PARTS = 32

_L2_CACHE = 64
_CLUSTER_CACHE = 16
_MIN_BITS, _MAX_BITS = 9, 21


MAX_SNAPSHOTS = 1024
MAX_L1 = 1 << 22                       # entries, as QEMU allows


class QcowError(Exception):

    def __init__(self, message, advice=""):
        Exception.__init__(self, message)
        self.message = message
        self.advice = advice


class WrongPassword(QcowError):
    """An encrypted disk, opened without its password or with a wrong one."""

    def __init__(self, wrong):
        QcowError.__init__(self, _t("ewf.password_wrong") if wrong
                           else _t("ewf.password_needed"))
        self.wrong = wrong


def looks_like_qcow(head):
    return head[:4] == MAGIC


def parse_header(raw):
    """The fields Strata uses from a QCOW2 header, or QcowError."""
    if len(raw) < 72 or raw[:4] != MAGIC:
        raise QcowError(_t("qcow2.not_a_qcow"))
    version, = struct.unpack_from(">I", raw, 4)
    if version not in (2, 3):
        raise QcowError(
            _t("qcow2.version_unsupported") % version,
            "Only QCOW2 (version 2) and its version 3 revision are read. "
            "Convert the disk with qemu-img convert -O raw.")
    backing_off, backing_len, cluster_bits, size = struct.unpack_from(
        ">QIIQ", raw, 8)
    crypt, l1_size, l1_off, refcount_off, refcount_clusters, nb_snaps, \
        snaps_off = struct.unpack_from(">IIQQIIQ", raw, 32)
    out = {
        "version": version, "backing_off": backing_off,
        "backing_len": backing_len, "cluster_bits": cluster_bits,
        "size": size, "crypt": crypt, "l1_size": l1_size, "l1_off": l1_off,
        "snapshots": nb_snaps, "snapshots_off": snaps_off,
        "incompatible": 0, "compression": 0,
        "header_len": 72,
    }
    if version == 3:
        if len(raw) < 104:
            raise QcowError(_t("qcow2.header_short"))
        out["incompatible"], = struct.unpack_from(">Q", raw, 72)
        header_len, = struct.unpack_from(">I", raw, 100)
        out["header_len"] = max(104, header_len)
        if header_len >= 105 and len(raw) >= 105:
            out["compression"] = raw[104]
    return out


def backing_file_name(name):
    """The file name in what QEMU records as the backing file: a path, a
    path with "file:" in front, or a "json:" description."""
    if name.startswith("json:"):
        try:
            node = json.loads(name[5:])
        except (ValueError, RecursionError):
            return ""
        for _ in range(8):
            if not isinstance(node, dict):
                return node if isinstance(node, str) else ""
            node = node.get("filename") or node.get("file.filename") \
                or node.get("file") or ""
        return ""
    if name.startswith("file:"):
        name = name[5:]
    return name


def read_backing_name(path):
    """The file name a QCOW2 records for its backing file, or None."""
    with open(path, "rb") as fh:
        try:
            info = parse_header(fh.read(112))
        except QcowError:
            return None
        if not 0 < info["backing_off"] < 1 << 40 or not info["backing_len"]:
            return None
        fh.seek(info["backing_off"])
        name = fh.read(min(info["backing_len"], 1023))
    return chain_mod.last_name(
        backing_file_name(name.decode("utf-8", "replace")))


def open_backing(path, fmt, chain, password=None):
    """A backing file, read as the format the disk above it says it has.
    QEMU does the same: a raw disk may hold bytes that look like another
    format, put there by whoever could write to it."""
    from . import ewf
    if fmt == "raw":
        return ewf.RawImage(path, split=False)
    if fmt is not None and fmt not in ("qcow2", "vmdk", "vdi", "vpc", "vhdx"):
        raise QcowError(_t("qcow2.backing_format") % fmt)
    img = ewf.open_disk(path, chain, password)
    got = {"Qcow2Image": "qcow2", "VmdkImage": "vmdk", "VdiImage": "vdi",
           "VhdImage": "vpc", "VhdxImage": "vhdx"}.get(type(img).__name__)
    if fmt is not None and got != fmt:
        img.close()
        raise QcowError(_t("qcow2.backing_not_format") % fmt)
    return img


class Qcow2Image(chain_mod.Child):
    """A QCOW2 disk. Clusters never allocated, or marked as zero, read as
    zeros; compressed clusters are inflated as they are read. A disk with a
    backing file holds only what changed from that file; the rest is read
    from it. The clusters can be in a second file, and they can be encrypted,
    which takes `password`. Only the disk is exposed: header,
    tables and reference counts are container metadata."""

    def __init__(self, path, fh, _chain=None, password=None):
        # The caller opens the file once, and this reader takes over the
        # handle (closing it in close()); `path` is only its name.
        self.path = path
        self.segment_paths = [path]
        self.findings = []
        self._pos = 0
        self._io_lock = threading.Lock()
        self._fh = fh
        self._data_fh = None
        self._start_chain(path, _chain)
        try:
            self._open(password)
        except BaseException:
            self.close()
            raise

    def _open(self, password):
        file_size = os.fstat(self._fh.fileno()).st_size
        self._file_size = file_size
        info = parse_header(self._file_read(0, 112))
        self.header = info
        if info["crypt"] not in (0, CRYPT_AES, CRYPT_LUKS):
            raise QcowError(
                _t("qcow2.encrypted") % info["crypt"],
                "The clusters are encrypted in a way Strata does not know. "
                "Decrypt the disk with qemu-img convert first.")
        inc = info["incompatible"]
        if info["compression"] not in (0, 1):
            raise QcowError(
                _t("qcow2.compression_unsupported") % info["compression"],
                "Only clusters compressed with zlib or Zstandard are read. "
                "Convert the disk with qemu-img convert -O raw.")
        unknown = inc & ~(_F_DIRTY | _F_CORRUPT | _F_EXTERNAL_DATA
                          | _F_COMPRESSION_TYPE | _F_EXTENDED_L2)
        if unknown:
            raise QcowError(_t("qcow2.features_unknown") % unknown)
        if inc & _F_DIRTY:
            self.findings.append(
                "The image was not closed cleanly (its dirty flag is set), "
                "so its reference counts may be out of date. The data "
                "clusters are read as they are recorded.")
        if inc & _F_CORRUPT:
            self.findings.append(
                "QEMU marked this image corrupt. What is read is what the "
                "tables record, which may not be what the guest last wrote.")
        bits = info["cluster_bits"]
        if not _MIN_BITS <= bits <= _MAX_BITS:
            raise QcowError(_t("qcow2.cluster_bits_invalid") % bits)
        self._bits = bits
        self._cluster = 1 << bits
        # With extended entries, each has a map of the parts of its cluster.
        self._part = self._cluster // _PARTS if inc & _F_EXTENDED_L2 else 0
        if self._part and self._part < 512:
            raise QcowError(_t("qcow2.cluster_bits_invalid") % bits)
        self._l2_entries = self._cluster // (16 if self._part else 8)
        self.size = info["size"]
        span = self._cluster * self._l2_entries
        needed = -(-self.size // span)
        if info["l1_size"] < needed:
            self.findings.append(
                "The L1 table holds %d entries, covering %d bytes of the "
                "%d-byte disk the header declares; the rest reads as zeros."
                % (info["l1_size"], info["l1_size"] * span, self.size))
        self._l1 = self._l1_table(info["l1_off"],
                                  min(info["l1_size"], needed))
        self._l2 = {}
        self._clusters = {}
        self._noted = set()
        self.snapshot = None
        self.snapshots = self._snapshot_table(info)
        if info["snapshots"]:
            self.findings.append(
                "The image holds %d internal snapshot(s): earlier states of "
                "the disk. What is read here is the current state. %s"
                % (info["snapshots"], "Strata does not open the snapshots of "
                   "an encrypted disk." if info["crypt"] else "Each "
                   "snapshot can be opened as an exhibit of its own.")
                if self.snapshots else
                "The image says it holds %d internal snapshot(s), but the "
                "list of them cannot be read." % info["snapshots"])
            if 0 < len(self.snapshots) < info["snapshots"]:
                self.findings.append(
                    "Only the first %d of the list of snapshots can be read."
                    % len(self.snapshots))
        self.bytes_per_sector = 512
        self.data_file = None
        if inc & _F_EXTERNAL_DATA:
            self._open_data_file()
        self._decrypt = self.encryption = None
        if info["crypt"]:
            self._unlock(password)
        self.backing_format = None
        if info["backing_off"] and info["backing_len"]:
            self._open_backing(info, password)
        asks = getattr(self.parent, "require_password", None)
        if info["crypt"] or asks:
            def require_password(given):
                """Ask again when the image is shared (sessions.Registry)."""
                from .ewf import PasswordNeeded
                if given is None or given != password:
                    raise PasswordNeeded(given is not None, ENCRYPTED)
            self.require_password = require_password

    def _open_data_file(self):
        """The file that holds the clusters, by the name the disk has for
        it. As with a backing file, only one in the same folder is taken."""
        named = (self._extension(DATA_FILE, 1023) or b"").decode(
            "utf-8", "replace")
        name = chain_mod.last_name(backing_file_name(named))
        path = name and chain_mod.beside(
            os.path.dirname(os.path.realpath(self.path)), name)
        if not path or not os.path.isfile(path) or \
                path == os.path.realpath(self.path):
            raise QcowError(
                _t("qcow2.external_data") % (named or "?"),
                "Put that file in the same folder as this one, under the name "
                "it was created with, and open this file again.")
        self._data_fh = open(path, "rb")
        self.data_file = path
        self._data_size = os.fstat(self._data_fh.fileno()).st_size
        self.segment_paths = self.segment_paths + [path]
        self.own_paths = [self.path, path]
        self.findings.append(
            "The content of this disk is in another file, %s, which was found "
            "by its name. This format holds nothing that shows whether it is "
            "the same file, or in the same state, as when this one was last "
            "written." % os.path.basename(path))

    def _unlock(self, password):
        """Find the key of the clusters."""
        if not password:
            raise WrongPassword(False)
        if self.header["crypt"] == CRYPT_AES:
            # The password itself is the key, and nothing says if it is right.
            key = password.encode("utf-8") if isinstance(password, str) \
                else bytes(password)
            key = aes.AES(key[:16].ljust(16, b"\0"))
            self.encryption = "AES-128-CBC, QEMU's own"

            def decrypt(data, host, guest):
                return b"".join(aes.cbc_decrypt(
                    key, struct.pack("<QQ", (guest + i) // 512, 0),
                    data[i:i + 512]) for i in range(0, len(data), 512))
            self._decrypt = decrypt
            self.findings.append(
                "This disk uses QEMU's older encryption, which holds nothing "
                "that shows whether a password is right. With a wrong one no "
                "volume is found and the content looks random.")
            return
        from .ewf import OffsetReader
        where = self._extension(LUKS_HEADER, 16) or b""
        at, length = struct.unpack(">QQ", where) if len(where) == 16 \
            else (0, 0)
        if not at or at >= self._file_size:
            raise QcowError(_t("qcow2.luks_header"))
        source = OffsetReader(self._raw(), at,
                              min(length, self._file_size - at))
        vault = luks_mod.Luks(source, source.size)
        if not vault.valid or vault.version != 1:
            raise QcowError(_t("qcow2.luks_header"))
        got = vault.unlock(password)
        if not got["unlocked"]:
            if any(s.active for s in vault.slots) and \
                    luks_mod.readable(vault):
                raise WrongPassword(True)
            raise QcowError(_t("qcow2.luks_refused") % got["reason"])
        self.encryption = "LUKS, " + got["encryption"]

        def decrypt(data, host, guest):
            # Numbered by where they are in the file, not on the disk.
            return luks_mod._decrypt_region(
                vault.cipher_name, vault.cipher_mode, vault.master_key, data,
                host // 512)
        self._decrypt = decrypt

    def _raw(self):
        """The file itself, for a reader of something kept in it."""
        disk = self

        class Raw(object):
            size, bytes_per_sector = self._file_size, 512

            def read_at(self, offset, length):
                return disk._file_read(offset, length)
        return Raw()

    def _l1_table(self, offset, entries):
        if offset % self._cluster or offset + 8 * entries > self._file_size:
            raise QcowError(_t("qcow2.l1_unreadable"))
        table = array.array("Q")
        table.frombytes(self._file_read(offset, 8 * entries))
        if len(table) < entries:
            raise QcowError(_t("qcow2.l1_unreadable"))
        if sys.byteorder == "little":
            table.byteswap()
        return table

    def _snapshot_table(self, info):
        """What the image lists of its internal snapshots."""
        out, at = [], info["snapshots_off"]
        if at < self._cluster or at % self._cluster:
            return out
        for _ in range(min(info["snapshots"], MAX_SNAPSHOTS)):
            head = self._file_read(at, 40)
            if len(head) < 40:
                break
            l1_off, l1_size, id_len, name_len, taken, _nanos, _ran, \
                state, extra_len = struct.unpack(">QIHHIIQII", head)
            if extra_len > 1024:
                break
            rest = self._file_read(at + 40, extra_len + id_len + name_len)
            if len(rest) < extra_len + id_len + name_len:
                break
            size = self.size
            if extra_len >= 8:          # the size of the memory, in full
                state, = struct.unpack_from(">Q", rest)
            if extra_len >= 16:
                size, = struct.unpack_from(">Q", rest, 8)
            names = rest[extra_len:]
            out.append({
                "id": names[:id_len].decode("utf-8", "replace"),
                "name": names[id_len:].decode("utf-8", "replace"),
                "taken": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(taken)),
                "size": size,
                "memory": state,
                "l1_off": l1_off, "l1_size": l1_size})
            at += (40 + len(rest) + 7) // 8 * 8
        return out

    def open_snapshot(self, wanted):
        """Read the disk as it was at the snapshot with the id `wanted`."""
        found = [s for s in self.snapshots if s["id"] == wanted]
        if len(found) != 1:
            raise QcowError(_t("qcow2.snapshot_unknown") % wanted)
        s = found[0]
        span = self._cluster * self._l2_entries
        needed = -(-s["size"] // span)
        if min(needed, s["l1_size"]) > MAX_L1:
            raise QcowError(_t("qcow2.l1_unreadable"))
        table = self._l1_table(s["l1_off"], min(needed, s["l1_size"]))
        self._l1, self._l2, self._clusters = table, {}, {}
        self.size, self.snapshot = s["size"], s
        self.findings = [f for f in self.findings
                         if "internal snapshot(s)" not in f]
        if s["l1_size"] < needed:
            self.findings.append(
                "The snapshot's L1 table covers %d bytes of its %d; the rest "
                "reads as zeros." % (s["l1_size"] * span, s["size"]))
        if s["memory"]:
            self.findings.append(
                "The snapshot also holds the state of the running machine, "
                "its memory included (%d bytes). That is not read."
                % s["memory"])

    def _open_backing(self, info, password):
        name = self._file_read(info["backing_off"],
                               min(info["backing_len"], 1023))
        self.backing_name = name = name.decode("utf-8", "replace")
        self.backing_format = (self._extension(BACKING_FORMAT) or b"").decode(
            "ascii", "replace").strip("\x00").lower() or None
        asked = []
        named = backing_file_name(name)

        def opener(path, chain):
            try:
                return open_backing(path, self.backing_format, chain, password)
            except Exception as exc:
                if hasattr(exc, "wrong"):
                    asked.append(exc)
                raise
        try:
            parent, how = chain_mod.open_parent(
                "QCOW2 with a backing file", self.backing_format or "disk",
                self._chain, chain_mod.by_name(
                    self.path, [("backing file name in the disk's header",
                                 named)]),
                opener, lambda parent: None, named)
        except chain_mod.ChainError as exc:
            if asked:
                raise WrongPassword(asked[0].wrong)
            raise QcowError(exc.message, exc.advice)
        self._attach(parent, how)
        self._compare_sizes()
        self.findings.append(
            "The backing file %s was found by its name. This format holds "
            "nothing that shows whether it is the same file, or in the same "
            "state, as when this disk was made from it."
            % os.path.basename(parent.path))
        if self.backing_format is None:
            self.findings.append(
                "The disk does not say what format its backing file has; it "
                "was recognised from its content as %s."
                % parent.info()["format"])

    def _extension(self, wanted, most=255):
        """What one of the header's extensions holds, or None."""
        at = self.header["header_len"]
        for _ in range(64):
            head = self._file_read(at, 8)
            if len(head) < 8 or at >= self._cluster:
                return None
            kind, length = struct.unpack(">II", head)
            if kind == 0:
                return None
            if kind == wanted:
                return self._file_read(at + 8, min(length, most)) or None
            at += 8 + (length + 7) // 8 * 8
        return None

    def _note_once(self, key, text):
        if key not in self._noted:
            self._noted.add(key)
            self.findings.append(text)

    def _file_read(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self._file_size:
            return b""
        length = min(length, self._file_size - offset)
        with self._io_lock:
            self._fh.seek(offset)
            return self._fh.read(length)

    def _stored(self, offset, length, guest):
        """`length` bytes of a data cluster, from `offset` in the file that
        holds them. They are `guest` on the disk."""
        if self._data_fh is None:
            data, end = self._file_read(offset, length), self._file_size
        else:
            end = self._data_size
            data = b""
            if offset < end:
                with self._io_lock:
                    self._data_fh.seek(offset)
                    data = self._data_fh.read(length)
        if offset + length > end:
            self._note_once(
                ("cluster", guest // self._cluster),
                "Cluster %d is recorded at file offset %d and runs past the "
                "end of the file; what is missing reads as zeros."
                % (guest // self._cluster, offset))
        if self._decrypt is not None and data:
            whole = len(data) - len(data) % 512
            data = self._decrypt(data[:whole], offset, guest)
        return data + bytes(length - len(data))

    def _l2_table(self, index):
        got = self._l2.get(index)
        if got is not None:
            return got
        entry = self._l1[index] if index < len(self._l1) else 0
        off = entry & _OFFSET_MASK
        if not off:
            table = None
        elif off % self._cluster or off + self._cluster > self._file_size:
            self._note_once(
                ("l2", index),
                "The L1 entry %d points at an L2 table at file offset %d, "
                "which is not a whole cluster inside the file; the range "
                "it covers reads as zeros." % (index, off))
            table = _ZEROS
        else:
            raw = self._file_read(off, self._cluster)
            table = array.array("Q")
            table.frombytes(raw)
            if sys.byteorder == "little":
                table.byteswap()
        if len(self._l2) >= _L2_CACHE:
            self._l2.clear()
        self._l2[index] = table
        return table

    def _cluster_bytes(self, vindex, within=0, n=None):
        """`n` bytes of virtual cluster `vindex`; None when this
        file does not hold them, _ZEROS when they read as zeros."""
        n = self._cluster if n is None else n
        l1, l2 = divmod(vindex, self._l2_entries)
        table = self._l2_table(l1)
        if table is _ZEROS:
            return _ZEROS
        if table is None:
            return None
        entry = table[2 * l2] if self._part else table[l2]
        if entry & _COMPRESSED and self._data_fh is None:
            return self._compressed(vindex, entry)[within:within + n]
        off = entry & _OFFSET_MASK
        # In a file of its own a cluster can be at the very start.
        held = off or self._data_fh is not None and entry & _COPIED
        if self._part:
            return self._parts(vindex, off if held else None,
                               table[2 * l2 + 1], within, n)
        if entry & _ZERO_FLAG:
            if self.header["version"] < 3:
                self._note_once(
                    "zero flag",
                    "A cluster is marked as zeros, which this version of the "
                    "format does not have; the image may be damaged. Such "
                    "clusters read as zeros.")
            return _ZEROS
        if not held:
            return None
        return self._read_stored(vindex, off, within, n)

    def _read_stored(self, vindex, off, within, n):
        """Bytes of a cluster that is stored at `off`."""
        if self._decrypt is None:
            return self._stored(off + within, n,
                                vindex * self._cluster + within)
        # Whole pieces are decrypted, and kept: the next read is often
        # beside this one.
        out = bytearray()
        step = min(self._part or self._cluster, 1 << 16)
        at = within
        while at < within + n:
            first = at - at % step
            key = vindex, first
            data = self._clusters.get(key)
            if data is None:
                data = self._stored(off + first, step,
                                    vindex * self._cluster + first)
                if len(self._clusters) >= _CLUSTER_CACHE:
                    self._clusters.clear()
                self._clusters[key] = data
            take = data[at - first:within + n - first]
            out += take
            at += len(take)
        return bytes(out)

    def _parts(self, vindex, off, states, within, n):
        """Bytes of a cluster whose parts are each stored, zero, or not in
        this file."""
        out = bytearray()
        at, end = within, within + n
        while at < end:
            k = at // self._part
            state = states >> k & 1, states >> (k + _PARTS) & 1
            last = k + 1
            while last < _PARTS and last * self._part < end and state == (
                    states >> last & 1, states >> (last + _PARTS) & 1):
                last += 1
            size = min(end, last * self._part) - at
            if state == (0, 0):
                out += self._below(vindex * self._cluster + at, size)
            elif state == (1, 0) and off is not None:
                out += self._read_stored(vindex, off, at, size)
            else:
                if state != (0, 1):
                    self._note_once(
                        ("parts", vindex),
                        "The record of cluster %d contradicts itself: a part "
                        "of it is marked as stored and %s. That part reads as "
                        "zeros." % (vindex, "as zeros" if state[1] else
                                    "the place is missing"))
                out += bytes(size)
            at += size
        return bytes(out)

    def _compressed(self, vindex, entry):
        got = self._clusters.get(vindex)
        if got is not None:
            return got
        shift = 62 - (self._bits - 8)
        host = entry & ((1 << shift) - 1)
        sectors = ((entry >> shift) & ((1 << (self._bits - 8)) - 1)) + 1
        length = sectors * 512 - (host & 511)
        blob = self._file_read(host, length)
        if self.header["compression"]:
            try:
                data = zstd_decompress(blob, self._cluster)
            except CorruptStream:
                data = b""
        else:
            data, _over, _status = inflate_ended(blob, self._cluster,
                                                 wbits=-zlib.MAX_WBITS)
        # The stream may stop before its end marker once a cluster's worth
        # is out; too little output is the damaged case.
        if len(data) < self._cluster:
            self._note_once(
                ("comp", vindex),
                "Compressed cluster %d would not inflate to a whole "
                "cluster; the part that did is used and the rest reads as "
                "zeros." % vindex)
            data += bytes(self._cluster - len(data))
        if len(self._clusters) >= _CLUSTER_CACHE:
            self._clusters.clear()
        self._clusters[vindex] = data
        return data

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        out = bytearray()
        while length > 0:
            vindex, within = divmod(offset, self._cluster)
            n = min(length, self._cluster - within)
            data = self._cluster_bytes(vindex, within, n)
            if data is None:
                out += self._below(offset, n)
            else:
                out += bytes(n) if data is _ZEROS else data
            offset += n
            length -= n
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
        fh = getattr(self, "_fh", None)
        if fh is not None:
            fh.close()
        if getattr(self, "_data_fh", None) is not None:
            self._data_fh.close()
        self._close_parent()

    def verify(self, progress=None):
        import hashlib
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        pos = 0
        while pos < self.size:
            d = self.read_at(pos, 1 << 20)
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
                "note": _t("qcow2.qcow2_stores_acquisition_hash")}, getattr(self, "findings", None))

    def info(self):
        h = self.header
        acquisition = {
            "container size on disk": self._file_size,
            "version": h["version"],
            "cluster size": self._cluster,
            "internal snapshots": h["snapshots"],
        }
        if self._part:
            acquisition["subcluster size"] = self._part
        if h["compression"]:
            acquisition["compression"] = "Zstandard"
        if self.data_file:
            acquisition["data file"] = os.path.basename(self.data_file)
        if self.encryption:
            acquisition["encryption"] = self.encryption
        if self.parent is not None:
            acquisition["backing file name"] = self.backing_name
            acquisition["backing file format"] = self.backing_format \
                or "not recorded"
        extra = self._parent_info(acquisition)
        return {
            "format": "QEMU disk (QCOW2, version %d)%s" % (
                h["version"], ", encrypted (%s)" % self.encryption
                if self.encryption else ""),
            "segments": [os.path.basename(p) for p in self.segment_paths],
            "size": self.size,
            "bytes_per_sector": self.bytes_per_sector,
            "chunk_size": self._cluster,
            "acquisition": acquisition,
            "snapshots": [
                {k: s[k] for k in ("id", "name", "taken", "size", "memory")}
                for s in self.snapshots] if self.snapshot is None else [],
            "findings": list(self.findings) + extra,
        }
