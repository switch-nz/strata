import bisect
import bz2
import hashlib
import io
import lzma
import os
import plistlib
import struct
import threading
import zlib

from . import appleenc
from . import chain as chain_mod
from . import lzfse
from . import verdict as verdict_mod
from .text import t as _t

# Apple's UDIF disk image. A 512-byte "koly" trailer at the end of the file
# points at an XML property list; its "blkx" entries are tables of chunks, each
# a run of 512-byte sectors that is stored raw, as zeros, or compressed.
# Everything in the trailer and tables is big-endian.
SIGNATURE = b"koly"
TRAILER = 512
SECTOR = 512

# Chunk types in a block table.
ZERO, RAW, IGNORE = 0x00000000, 0x00000001, 0x00000002
ADC, ZLIB, BZIP2, LZFSE, LZMA = (0x80000004, 0x80000005, 0x80000006,
                                 0x80000007, 0x80000008)
COMMENT, TERMINATOR = 0x7FFFFFFE, 0xFFFFFFFF
_NAMES = {ZERO: "zero fill", RAW: "raw", IGNORE: "unused", ADC: "ADC",
          ZLIB: "zlib", BZIP2: "bzip2", LZFSE: "LZFSE", LZMA: "LZMA"}
_COMPRESSED = (ADC, ZLIB, BZIP2, LZFSE, LZMA)

MAX_XML = 1 << 26
MAX_CHUNKS = 1 << 22
MAX_SEGMENTS = 4096
MAX_CHUNK_BYTES = 1 << 26        # what one compressed chunk may decompress to
_CACHE_BYTES = 1 << 26
ENCRYPTED_HEADERS = (b"encrcdsa", b"cdsaencr")


class DmgError(Exception):

    def __init__(self, message, advice=""):
        Exception.__init__(self, message)
        self.message = message
        self.advice = advice


def looks_like_dmg(tail):
    """Whether the last 512 bytes of a file are a UDIF trailer: the signature,
    version 4 and a header size of 512. Checked together because the
    signature is only four bytes and sits at the end of the file."""
    if len(tail) < TRAILER or tail[:4] != SIGNATURE:
        return False
    version, size = struct.unpack_from(">II", tail, 4)
    return version == 4 and size == TRAILER


def parse_trailer(raw):
    """The fields Strata uses from a UDIF trailer, or DmgError."""
    if not looks_like_dmg(raw):
        raise DmgError(_t("dmg.not_a_dmg"))
    (flags, running, data_off, data_len, rsrc_off, rsrc_len, seg_no,
     seg_count) = struct.unpack_from(">IQQQQQII", raw, 12)
    xml_off, xml_len = struct.unpack_from(">QQ", raw, 216)
    variant, sectors = struct.unpack_from(">IQ", raw, 488)
    return {"flags": flags, "data_off": data_off, "data_len": data_len,
            "rsrc_off": rsrc_off, "rsrc_len": rsrc_len, "segment": seg_no,
            "segments": seg_count, "running": running,
            "segment_id": bytes(raw[64:80]), "xml_off": xml_off, "xml_len": xml_len,
            "variant": variant, "sectors": sectors}


def parse_block_table(blob):
    """(first sector, sector count, data offset, [chunk]) from one "mish"
    table; a chunk is (type, sector, sectors, offset, length), with the
    sector counted from the table's first sector."""
    if len(blob) < 204 or blob[:4] != b"mish":
        raise DmgError(_t("dmg.table_damaged"))
    first, count, base = struct.unpack_from(">QQQ", blob, 8)
    n = struct.unpack_from(">I", blob, 200)[0]
    if n > MAX_CHUNKS or 204 + 40 * n > len(blob):
        raise DmgError(_t("dmg.table_damaged"))
    chunks = []
    for i in range(n):
        kind, _comment, sector, sectors, off, length = struct.unpack_from(
            ">IIQQQQ", blob, 204 + 40 * i)
        if kind == TERMINATOR:
            break
        if kind == COMMENT:
            continue
        chunks.append((kind, sector, sectors, off, length))
    return first, count, base, chunks


def stored_crc(blob, at):
    """The CRC-32 a trailer or block table keeps at `at`; None when it
    keeps none, or a checksum of another kind."""
    kind, bits, value = struct.unpack_from(">III", blob, at)
    return value if kind == 2 and bits == 32 else None


def adc_decode(blob, want):
    """Apple Data Compression: runs of plain bytes, and copies of bytes that
    came before."""
    out = bytearray()
    at, end = 0, len(blob)
    while at < end and len(out) < want:
        lead = blob[at]
        if lead & 0x80:
            n = (lead & 0x7F) + 1
            out += blob[at + 1:at + 1 + n]
            at += 1 + n
            continue
        if lead & 0x40:
            n, size = (lead & 0x3F) + 4, 3
            back = int.from_bytes(blob[at + 1:at + 3], "big") + 1
        else:
            n, size = (lead >> 2) + 3, 2
            back = ((lead & 3) << 8 | (blob[at + 1] if at + 1 < end
                                       else 0)) + 1
        if at + size > end or back > len(out):
            raise ValueError("damaged ADC data")
        at += size
        if back >= n:
            start = len(out) - back
            out += out[start:start + n]
        else:
            piece = bytes(out[-back:])
            out += (piece * (n // back + 1))[:n]
    return bytes(out[:want])


class DmgImage:
    """An Apple disk image (UDIF). Chunks are decompressed as they are read;
    ranges the tables do not cover read as zeros and are reported. An image
    in several files is read from all of them. Images that are encrypted, or
    that use a compression Strata does not read, are refused whole, so a partly zero disk is never
    shown as the disk. The koly trailer, plist and tables are container
    metadata and are not exposed."""

    def __init__(self, path, fh):
        # The caller opens the file once, and this reader takes over the
        # handle (closing it in close()); `path` is only its name.
        self.path = path
        self.segment_paths = [path]
        self.findings = []
        self._pos = 0
        self._io_lock = threading.Lock()
        self._fh = fh
        self._more = []
        self._cache = {}
        self._cache_bytes = 0
        self._noted = set()
        try:
            self._open()
        except BaseException:
            self.close()
            raise

    def _file_read(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self._file_size:
            return b""
        length = min(length, self._file_size - offset)
        with self._io_lock:
            self._fh.seek(offset)
            return self._fh.read(length)

    def _note_once(self, key, text):
        if key not in self._noted:
            self._noted.add(key)
            self.findings.append(text)

    def _open(self):
        self._file_size = size = appleenc.size_of(self._fh)
        if size < TRAILER:
            raise DmgError(_t("dmg.not_a_dmg"))
        info = parse_trailer(self._file_read(size - TRAILER, TRAILER))
        self.trailer = info
        if self._file_read(0, 8) in ENCRYPTED_HEADERS:
            # One that was split into files: the parts cannot be told apart
            # until they are put together.
            raise DmgError(
                _t("dmg.encrypted"),
                "Decrypt it with hdiutil, or convert it to an image that is "
                "not encrypted, first.")
        if info["segments"] > 1:
            info, xml = self._gather(info)
        else:
            self._parts = [(0, size - TRAILER - info["data_off"],
                            info["data_off"], self._fh)]
            xml = self._xml(self._fh, size, info)
        try:
            plist = plistlib.loads(xml)
            tables = plist["resource-fork"]["blkx"]
        except Exception:
            raise DmgError(_t("dmg.plist_unreadable"))
        self.size = info["sectors"] * SECTOR
        fork_end = sum(part[1] for part in self._parts)
        runs = []
        self._table_names = []
        self._table_crcs = []
        for entry in tables:
            try:
                blob = bytes(entry["Data"])
                first, _count, base, chunks = parse_block_table(blob)
            except DmgError:
                raise
            except Exception:
                raise DmgError(_t("dmg.table_damaged"))
            for kind, sector, sectors, off, length in chunks:
                runs.append((first + sector, sectors, kind, base + off, length,
                             len(self._table_names)))
            self._table_names.append(str(entry.get("Name", "")))
            self._table_crcs.append(stored_crc(blob, 64))
        if len(runs) > MAX_CHUNKS:
            raise DmgError(_t("dmg.table_damaged"))
        runs.sort()
        bad = sorted({kind for _s, _n, kind, _o, _l, _t2 in runs
                      if kind not in (ZERO, RAW, IGNORE) + _COMPRESSED})
        if bad:
            raise DmgError(
                _t("dmg.chunk_type_unsupported") % ", ".join(
                    _NAMES.get(k, "0x%08X" % k) for k in bad),
                "Convert the image with hdiutil convert -format UDRW "
                "first.")
        end = 0
        for start, sectors, kind, off, length, _table in runs:
            if start < end:
                raise DmgError(_t("dmg.chunks_overlap"))
            end = start + sectors
            if kind in (RAW, *_COMPRESSED):
                if sectors * SECTOR > MAX_CHUNK_BYTES and kind != RAW:
                    raise DmgError(_t("dmg.chunk_too_large") % (
                        sectors * SECTOR))
                if off + length > fork_end:
                    raise DmgError(_t("dmg.chunk_outside_file"))
                if kind == RAW and length < sectors * SECTOR:
                    raise DmgError(_t("dmg.chunk_outside_file"))
        if end * SECTOR > self.size:
            self.findings.append(_t("dmg.tables_longer") % (
                end * SECTOR, self.size))
        self._runs = runs
        self._starts = [r[0] for r in runs]
        covered = sum(r[1] for r in runs)
        if covered < info["sectors"]:
            self.findings.append(_t("dmg.tables_shorter") % (
                covered * SECTOR, self.size))
        self.bytes_per_sector = SECTOR
        unused = sum(r[1] for r in runs if r[2] == IGNORE) * SECTOR
        if unused:
            self.findings.append(
                "The image marks %d of the disk's %d bytes as unused space "
                "that was not copied. They are shown as zeros, which is not "
                "evidence that the original disk held zeros there."
                % (unused, self.size))

    def _xml(self, fh, size, info):
        if not 0 < info["xml_len"] <= MAX_XML \
                or info["xml_off"] + info["xml_len"] > size - TRAILER:
            raise DmgError(_t("dmg.plist_unreadable"))
        with self._io_lock:
            fh.seek(info["xml_off"])
            return fh.read(info["xml_len"])

    def _gather(self, mine):
        """An image split over several files: find the others beside this one
        by the identifier they share, whatever they are called."""
        count = mine["segments"]
        if count > MAX_SEGMENTS:
            raise DmgError(_t("dmg.segmented") % count)
        found = {mine["segment"]: (mine, self._fh, self.path,
                                   self._file_size)}
        folder = os.path.dirname(os.path.abspath(self.path))
        own = os.path.basename(self.path)
        for name in chain_mod.names_in(folder):
            # A link could lead out of the folder, and a pipe never ends.
            path = chain_mod.beside(folder, name)
            if name == own or path is None or not os.path.isfile(path):
                continue
            try:
                fh = open(path, "rb")
            except OSError:
                continue
            keep = False
            try:
                size = os.fstat(fh.fileno()).st_size
                fh.seek(max(0, size - TRAILER))
                info = parse_trailer(fh.read(TRAILER))
                if info["segment_id"] == mine["segment_id"] \
                        and info["segments"] == count:
                    if info["segment"] in found:
                        raise DmgError(
                            "Two files here are part %d of the image: %s and "
                            "%s" % (info["segment"], os.path.basename(
                                found[info["segment"]][2]), name),
                            "Keep each part once in the folder.")
                    found[info["segment"]] = (info, fh, path, size)
                    self._more.append(fh)
                    keep = True
            except (OSError, DmgError) as exc:
                if isinstance(exc, DmgError) and exc.advice:
                    raise
            finally:
                if not keep:
                    fh.close()
        missing = [n for n in range(1, count + 1) if n not in found]
        if missing or len(found) != count:
            raise DmgError(
                _t("dmg.segmented") % count + "; missing here: "
                + ", ".join("%d" % n for n in missing[:20]),
                "Put all parts of the image in one folder.")
        parts, at, whole = [], 0, None
        for number in range(1, count + 1):
            info, fh, path, size = found[number]
            if info["running"] != at \
                    or info["data_off"] + info["data_len"] > size - TRAILER:
                raise DmgError("Part %d of the image does not follow on from "
                               "the one before it, or is cut short" % number)
            parts.append((at, info["data_len"], info["data_off"], fh))
            at += info["data_len"]
            if whole is None and info["xml_len"]:
                whole = (info, fh, size)
        if whole is None:
            raise DmgError(_t("dmg.plist_unreadable"))
        self._parts = parts
        self.segment_paths = [found[n][2] for n in range(1, count + 1)]
        self._file_size = sum(found[n][3] for n in found)
        return whole[0], self._xml(whole[1], whole[2], whole[0])

    def _fork_read(self, offset, length):
        """From the data fork, which may go on from file to file."""
        out = b""
        for start, size, at, fh in self._parts:
            if start <= offset < start + size and length > 0:
                n = min(length, start + size - offset)
                with self._io_lock:
                    fh.seek(at + offset - start)
                    out += fh.read(n)
                offset += n
                length -= n
        return out

    # -- reading -------------------------------------------------------------

    def _chunk(self, index):
        """The decompressed content of run `index`, or None for a zero run."""
        start, sectors, kind, off, length, _table = self._runs[index]
        if kind in (ZERO, IGNORE):
            return None
        want = sectors * SECTOR
        if kind == RAW:
            return self._fork_read(off, want)
        got = self._cache.get(index)
        if got is not None:
            return got
        blob = self._fork_read(off, length)
        try:
            data = self._decompress(kind, blob, want)
        except (zlib.error, OSError, EOFError, ValueError,
                lzma.LZMAError) as exc:
            self._note_once(("bad", index), _t("dmg.chunk_failed") % (
                start * SECTOR, exc))
            data = b""
        if len(data) != want:
            if data:
                self._note_once(("short", index), _t("dmg.chunk_short") % (
                    start * SECTOR, len(data), want))
            data = data[:want] + bytes(max(0, want - len(data)))
        if self._cache_bytes + want > _CACHE_BYTES:
            self._cache.clear()
            self._cache_bytes = 0
        self._cache[index] = data
        self._cache_bytes += want
        return data

    @staticmethod
    def _decompress(kind, blob, want):
        if kind == ADC:
            return adc_decode(blob, want)
        if kind == ZLIB:
            return zlib.decompressobj().decompress(blob, want)
        if kind == BZIP2:
            return bz2.BZ2Decompressor().decompress(blob, want)
        if kind == LZMA:
            return lzma.LZMADecompressor().decompress(blob, want)
        try:
            return lzfse.decode(blob, max_size=want)
        except lzfse.LzfseError as exc:
            raise ValueError(str(exc))

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        out = bytearray()
        while length > 0:
            sector, within = divmod(offset, SECTOR)
            i = bisect.bisect_right(self._starts, sector) - 1
            if i >= 0 and sector < self._runs[i][0] + self._runs[i][1]:
                start, sectors, kind = self._runs[i][:3]
                span = (start + sectors) * SECTOR - offset
                n = min(length, span)
                data = self._chunk(i)
                if data is None:
                    out += bytes(n)
                else:
                    at = offset - start * SECTOR
                    piece = data[at:at + n]
                    out += piece + bytes(n - len(piece))
            else:
                # a gap between runs: zeros, up to the next run
                nxt = self._starts[i + 1] * SECTOR if i + 1 < len(
                    self._starts) else self.size
                n = min(length, max(1, nxt - offset))
                out += bytes(n)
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
        for fh in [self._fh] + self._more:
            fh.close()

    def verify(self, progress=None):
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        crcs = [0] * len(self._table_crcs)
        pos = 0
        while pos < self.size:
            d = self.read_at(pos, 1 << 20)
            if not d:
                break
            md5.update(d)
            sha1.update(d)
            self._add_crcs(crcs, pos, d)
            pos += len(d)
            if progress:
                progress(pos / self.size)
        return verdict_mod.attach({"computed_md5": md5.hexdigest(),
                "computed_sha1": sha1.hexdigest(),
                "stored_md5": None, "stored_sha1": None,
                "md5_match": None, "sha1_match": None,
                "note": self._compare_crcs(crcs)}, self.findings)

    def _add_crcs(self, crcs, pos, data):
        """Carry on each table's checksum over `data`, read at `pos`. Space
        marked as unused is not part of it."""
        end = pos + len(data)
        i = max(0, bisect.bisect_right(self._starts, pos // SECTOR) - 1)
        view = memoryview(data)
        while i < len(self._runs) and self._runs[i][0] * SECTOR < end:
            start, sectors, kind, _o, _l, table = self._runs[i]
            a = max(pos, start * SECTOR)
            b = min(end, (start + sectors) * SECTOR)
            if kind != IGNORE and a < b:
                crcs[table] = zlib.crc32(view[a - pos:b - pos], crcs[table])
            i += 1

    def _compare_crcs(self, crcs):
        """What the checksums stored in the image say about what was read:
        one CRC-32 for each partition, and one of the stored data."""
        stored = [(name, want, got & 0xFFFFFFFF) for name, want, got in
                  zip(self._table_names, self._table_crcs, crcs)
                  if want is not None]
        bad = [row for row in stored if row[1] != row[2]]
        for name, want, got in bad[:8]:
            self._note_once(("crc", name), (
                "The checksum the image stores for \"%s\" (CRC-32 %08x) does "
                "not match what was read (%08x): the file is damaged or was "
                "changed." % (name, want, got)))
        if len(bad) > 8:
            self._note_once("crcs", "%d more checksums do not match."
                            % (len(bad) - 8))
        if not stored:
            return _t("dmg.dmg_stores_acquisition_hash")
        if bad:
            return ("%d of the %d checksums stored in the image do not match."
                    % (len(bad), len(stored)))
        return ("All %d checksums stored in the image (CRC-32, one for each "
                "partition) match. They show damage, not deliberate change."
                % len(stored))

    def info(self):
        kinds = {}
        for _s, _n, kind, _o, _l, _table in self._runs:
            name = _NAMES.get(kind, "0x%08X" % kind)
            kinds[name] = kinds.get(name, 0) + 1
        acquisition = {
            "container size on disk": self._file_size,
            "block tables": len(self._table_names),
            "chunks": len(self._runs),
            "chunk types": ", ".join("%s: %d" % kv
                                     for kv in sorted(kinds.items())),
        }
        return {
            "format": "Apple disk image (DMG)",
            "segments": [os.path.basename(p) for p in self.segment_paths],
            "size": self.size,
            "bytes_per_sector": self.bytes_per_sector,
            "chunk_size": 1 << 20,
            "acquisition": acquisition,
            "findings": list(self.findings),
        }
