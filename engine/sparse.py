"""Disk images that leave out what was never written.

  .sparseimage   Apple's growing image: one file, in bands of (usually) 1 MiB
                 listed in the order they were first written.
  .sparsebundle  the same as a folder with one file per band, which is what
                 Time Machine keeps on a network disk.
  .asif          their successor since macOS 26: one file, with tables that
                 say where each part of the disk lies, and for a part written
                 only here and there, which of its sectors were.
  Android sparse the form in which Android partitions are shipped and flashed:
                 a list of chunks that are stored, filled or left out. A large
                 one may come in parts, each with a stretch of the whole.

None of them stores a hash of the disk. All are read as they lie; a band
or chunk that the image does not hold reads as zeros."""

import bisect
import collections
import hashlib
import io
import os
import plistlib
import re
import stat
import struct
import threading
import zlib

from . import appleenc
from .chain import beside, names_in
from . import verdict as verdict_mod

SECTOR = 512
NODE = 4096
SPARSEIMAGE_MAGIC = b"sprs"
ASIF_MAGIC = b"shdw"
ANDROID_MAGIC = b"\x3a\xff\x26\xed"

_NO_HASH = ("This format stores no acquisition hash; the hashes are of the "
            "disk as read.")
MAX_BANDS = 1 << 24
MAX_NODES = 1 << 15
MAX_CHUNKS = 1 << 22
MAX_TABLES = 1 << 10
MAX_PLIST = 1 << 20
MAX_HANDLES = 64
MAX_NAMED = 8
MAX_PARTS = 256


class SparseError(Exception):

    def __init__(self, message, advice=""):
        Exception.__init__(self, message)
        self.message = message
        self.advice = advice


class _Image:
    """What the readers share: a disk made of pieces."""

    bytes_per_sector = SECTOR

    def _start(self, path):
        self.path = path
        self.segment_paths = [path]
        self.findings = []
        self.size = 0
        self._pos = 0
        self._io_lock = threading.Lock()
        self._noted = set()

    def _note_once(self, key, text):
        if key not in self._noted:
            self._noted.add(key)
            self.findings.append(text)

    def _piece(self, offset, length):
        """(bytes, how many bytes they stand for) from `offset`: at least
        one, at most `length`. The bytes may be fewer; the rest is zeros."""
        raise NotImplementedError

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        out = bytearray()
        while length > 0:
            data, n = self._piece(offset, length)
            out += data
            out += bytes(n - len(data))
            offset += n
            length -= n
        return bytes(out)

    def read(self, n=-1):
        d = self.read_at(self._pos, self.size - self._pos if n < 0 else n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos}.get(whence, self.size)
        self._pos = base + off
        return self._pos

    def _verified(self, _crc):
        """What to say after the whole disk was read, given its CRC-32."""
        return _NO_HASH

    def verify(self, progress=None):
        md5, sha1, crc = hashlib.md5(), hashlib.sha1(), 0
        pos = 0
        while pos < self.size:
            d = self.read_at(pos, 1 << 20)
            if not d:
                break
            md5.update(d)
            sha1.update(d)
            crc = zlib.crc32(d, crc)
            pos += len(d)
            if progress:
                progress(pos / self.size)
        note = self._verified(crc & 0xFFFFFFFF)
        return verdict_mod.attach({
            "computed_md5": md5.hexdigest(),
            "computed_sha1": sha1.hexdigest(),
            "stored_md5": None, "stored_sha1": None,
            "md5_match": None, "sha1_match": None,
            "note": note}, self.findings)

    def _info(self, name, acquisition):
        return {"format": name,
                "segments": [os.path.basename(p) for p in self.segment_paths],
                "size": self.size,
                "bytes_per_sector": self.bytes_per_sector,
                "chunk_size": 1 << 20,
                "acquisition": acquisition,
                "findings": list(self.findings)}


class _OneFile(_Image):

    def __init__(self, path, fh):
        # The caller opens the file once and hands it over; close() closes it.
        self._start(path)
        self._fh = fh
        try:
            self._file_size = appleenc.size_of(fh)
            self._open()
        except BaseException:
            self.close()
            raise

    def _open(self):
        raise NotImplementedError

    def _file_read(self, offset, length):
        if length <= 0 or offset >= self._file_size:
            return b""
        with self._io_lock:
            self._fh.seek(offset)
            return self._fh.read(min(length, self._file_size - offset))

    def close(self):
        self._fh.close()


class PlainImage(_OneFile):
    """A disk as it is, in a file that is not one: what an encrypted image
    holds when it holds no other format."""

    def _open(self):
        self.size = self._file_size

    def _piece(self, offset, length):
        return self._file_read(offset, length), length

    def info(self):
        return self._info("Apple disk image, uncompressed", {
            "file size": self._file_size})


# -- Apple's growing image, one file ----------------------------------------

def looks_like_sparseimage(head):
    return head[:4] == SPARSEIMAGE_MAGIC


class SparseImage(_OneFile):
    """A 4 KiB list of band numbers, then the bands it lists. When a list is
    full the next one follows further on in the file: the first holds 1,008
    numbers, later ones 1,010."""

    def _open(self):
        head = self._file_read(0, NODE)
        if len(head) < NODE or not looks_like_sparseimage(head):
            raise SparseError("The file ends within its header")
        (version, per_band, _one, low, following,
         total) = struct.unpack_from(">IIIIQQ", head, 4)
        if version != 3:
            raise SparseError(
                "Version %d of the format is not read" % version,
                "Convert it with hdiutil convert -format UDRW first.")
        # The 64-bit size came later than the 32-bit one before it.
        if total == 0:
            total = low
        elif total & 0xFFFFFFFF != low:
            raise SparseError("The header gives two different disk sizes")
        if not per_band or not total:
            raise SparseError("The header gives no disk size or band size")
        self.band = per_band * SECTOR
        self.size = total * SECTOR
        count = (self.size + self.band - 1) // self.band
        if count > MAX_BANDS:
            raise SparseError("The header describes %d bands, more than "
                              "Strata reads" % count)
        self._at = {}
        self._list(struct.unpack_from(">1008I", head, 64), NODE, count)
        self.nodes = 1
        seen = {0}
        while following:
            node = self._file_read(following, NODE)
            if following in seen or len(node) < NODE \
                    or node[:4] != SPARSEIMAGE_MAGIC:
                raise SparseError(
                    "Part %d of the list of bands, at byte %d, is missing or "
                    "damaged, so which parts of the disk the file holds is "
                    "not known" % (self.nodes + 1, following))
            if self.nodes >= MAX_NODES:
                raise SparseError("The list of bands does not end")
            seen.add(following)
            self._list(struct.unpack_from(">1010I", node, 56),
                       following + NODE, count)
            self.nodes += 1
            following = struct.unpack_from(">Q", node, 12)[0]
        lost = sum(1 for number, at in self._at.items()
                   if at + self._length(number) > self._file_size)
        if lost:
            self.findings.append(
                "The file is cut short: %d of its %d bands lie wholly or "
                "partly past its end. What is missing reads as zeros."
                % (lost, len(self._at)))

    def _length(self, number):
        return min(self.band, self.size - number * self.band)

    def _list(self, numbers, base, count):
        for i, number in enumerate(numbers):
            if not number:
                continue
            at = base + i * self.band
            if number > count:
                self._note_once("beyond", (
                    "The list of bands names band %d, but the disk has %d. "
                    "The file may be damaged." % (number, count)))
            elif number - 1 in self._at:
                self._note_once(("twice", number), (
                    "Band %d is listed twice, at bytes %d and %d of the file. "
                    "The first is shown; the file may be damaged."
                    % (number, self._at[number - 1], at)))
            else:
                self._at[number - 1] = at

    def _piece(self, offset, length):
        number, within = divmod(offset, self.band)
        n = min(length, self.band - within)
        at = self._at.get(number)
        return (b"" if at is None else self._file_read(at + within, n)), n

    def info(self):
        return self._info("Apple sparse image", {
            "file size": self._file_size,
            "band size": self.band,
            "bands in the image": len(self._at),
            "bands never written (read as zeros)":
                (self.size + self.band - 1) // self.band - len(self._at),
        })


# -- Apple's growing image, a folder ----------------------------------------

def bundle_of(path):
    """The sparse bundle that `path` is, or whose Info.plist it is; else
    None. Decided by content, since a copy may have lost its extension."""
    bands = beside(path, "bands")
    if (bands is None or not os.path.isdir(bands)) and os.path.basename(
            path).lower() in ("info.plist", "info.bckup"):
        path = os.path.dirname(os.path.abspath(path))
        bands = beside(path, "bands")
    if bands is None or not os.path.isdir(bands):
        return None
    for name in ("Info.plist", "Info.bckup"):
        try:
            if _bundle_plist(beside(path, name)):
                return path
        except SparseError:
            continue
    # Damaged, but the name leaves no doubt what it was.
    return path if path.lower().endswith((".sparsebundle",
                                          ".backupbundle")) else None


def _regular(path):
    """The size of the file at what `beside` gave; None if it gave nothing, a
    link, or if there is no plain file."""
    if path is None:
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st.st_size if stat.S_ISREG(st.st_mode) else None


def _bundle_plist(path):
    size = _regular(path)
    if size is None:
        return None
    if size > MAX_PLIST:
        raise SparseError("Its property list is too large")
    try:
        with open(path, "rb") as fh:
            got = plistlib.loads(fh.read(MAX_PLIST))
        kind = got.get("diskimage-bundle-type")
    except Exception:
        raise SparseError("Its property list cannot be read")
    if kind is None:
        return None
    if kind != "com.apple.diskimage.sparsebundle":
        raise SparseError("It is a kind of disk image Strata does not read "
                          "(%s)" % str(kind)[:80])
    return got


class SparseBundle(_Image):

    def __init__(self, path, unlock=None):
        """`unlock(header)` gives the keys of an encrypted one, or raises."""
        self._start(path)
        self._handles = collections.OrderedDict()
        self._unlock, self._keys, self._header = unlock, None, None
        try:
            self._open()
        except BaseException:
            self.close()
            raise

    def _open(self):
        info, problem = None, "It holds no property list"
        for name in ("Info.plist", "Info.bckup"):
            try:
                info = _bundle_plist(beside(self.path, name))
            except SparseError as exc:
                problem = exc.message
            if info:
                break
        if not info:
            raise SparseError(problem)
        if name != "Info.plist":
            self.findings.append(
                "Info.plist is missing or damaged; the sizes were taken from "
                "its copy, Info.bckup.")
        try:
            self.band, self.size = (int(info["band-size"]), int(info["size"]))
        except (KeyError, TypeError, ValueError):
            raise SparseError("Its property list gives no disk size or band "
                              "size")
        if self.band <= 0 or self.size <= 0 \
                or self.size > MAX_BANDS * self.band:
            raise SparseError("Its property list gives sizes that cannot be "
                              "right")
        token = beside(self.path, "token")
        if _regular(token):
            with open(token, "rb") as fh:
                if appleenc.looks_encrypted(fh.read(8)):
                    self._header = appleenc.open_header(fh)
                    if self._unlock is None:
                        raise SparseError("The image is encrypted")
                    self._keys = self._unlock(self._header)
        self._folder = beside(self.path, "bands")
        if self._folder is None:
            raise SparseError("Its folder of bands is a link")
        count = (self.size + self.band - 1) // self.band
        self._bands, odd = {}, []
        for entry in names_in(self._folder):
            try:
                number = int(entry, 16)
            except ValueError:
                number = -1
            if number < 0 or "%x" % number != entry.lower():
                # Not a band: .DS_Store and the like.
                continue
            size = _regular(beside(self._folder, entry))
            if size is None or number >= count or number in self._bands:
                odd.append(entry)
                continue
            if size > self.band:
                self._note_once("long", (
                    "Band %s is longer than a band can be; what is past %d "
                    "bytes is not shown." % (entry, self.band)))
            self._bands[number] = (entry, min(size, self.band))
        if odd:
            self.findings.append(
                "Not used from the folder of bands: %s%s. A band must be an "
                "ordinary file with a number the disk has."
                % (", ".join(odd[:MAX_NAMED]),
                   " and %d more" % (len(odd) - MAX_NAMED)
                   if len(odd) > MAX_NAMED else ""))
        if not self._bands:
            self.findings.append(
                "The folder holds no bands, so the whole disk reads as "
                "zeros. Check that the copy is complete.")

    def _handle(self, number, name):
        got = self._handles.pop(number, None)
        if got is None:
            got = open(os.path.join(self._folder, name), "rb")
            if self._keys:
                got = appleenc.Decrypted(got, self._keys, self._header.block)
            while len(self._handles) >= MAX_HANDLES:
                self._handles.popitem(last=False)[1].close()
        self._handles[number] = got
        return got

    def _piece(self, offset, length):
        number, within = divmod(offset, self.band)
        n = min(length, self.band - within)
        name, size = self._bands.get(number, ("", 0))
        want = min(n, size - within)
        if want <= 0:
            return b"", n
        with self._io_lock:
            try:
                fh = self._handle(number, name)
                fh.seek(within)
                data = fh.read(want)
            except OSError as exc:
                data = b""
                self._note_once(("error", number), (
                    "Band %s could not be read (%s); it reads as zeros."
                    % (name, exc.strerror or type(exc).__name__)))
        if len(data) < want:
            self._note_once(("error", number), (
                "Band %s became shorter while it was open; the rest reads as "
                "zeros." % name))
        return data, n

    def close(self):
        while self._handles:
            self._handles.popitem()[1].close()

    def info(self):
        return self._info("Apple sparse bundle", {
            "band size": self.band,
            "bands in the image": len(self._bands),
            "bands never written (read as zeros)":
                (self.size + self.band - 1) // self.band - len(self._bands),
            "size of the bands on disk":
                sum(size for _name, size in self._bands.values()),
        })


# -- Apple's sparse image since macOS 26 ------------------------------------

NEVER, WHOLE, DISCARDED, PARTLY = range(4)
_WHERE = (1 << 55) - 1


def looks_like_asif(head):
    return head[:4] == ASIF_MAGIC and head[4:8] == b"\0\0\0\1"


class AsifImage(_OneFile):
    """A directory names tables, a table names chunks. The entries come in
    groups, each followed by the place of a map that gives two bits to every
    sector of the group. What was discarded (TRIM) reads as zeros on a Mac,
    even where the file still holds its old content; so it does here."""

    def _open(self):
        head = self._file_read(0, 80)
        if len(head) < 80 or not looks_like_asif(head):
            raise SparseError("The file ends within its header")
        directories = struct.unpack_from(">QQ", head, 16)
        sectors, _most, chunk, block, more = struct.unpack_from(
            ">QQIHH", head, 48)
        if not sectors or not block or block % SECTOR or not chunk \
                or chunk % block or chunk > 1 << 28 or more:
            raise SparseError("The header is damaged, or of a kind Strata "
                              "does not know")
        self.block, self.chunk = block, chunk
        self.size = sectors * block
        self._group = 4 * block
        span = 8 * (self._group + 1)
        groups = chunk // span
        if not groups:
            raise SparseError("The header gives sizes that cannot be right")
        per_table = groups * self._group
        found = []
        for at in directories:
            raw = self._file_read(at, 8)
            if at and len(raw) == 8:
                found.append((struct.unpack(">Q", raw)[0], at))
        if not found:
            raise SparseError("The list of tables is missing")
        # Both are kept so that one survives a crash; the newer one counts.
        at = max(found)[1] + 8
        count = -(-self.size // (per_table * chunk))
        self._where, self._maps, self._lines = {}, {}, {}
        self._discarded = False
        used, tables, strange, lost = 0, 0, 0, 0
        while used < count:
            raw = self._file_read(at + 8 * used, 8 * min(count - used, 65536))
            if len(raw) < 8:
                raise SparseError("The list of tables is cut short")
            names = struct.unpack(">%dQ" % (len(raw) // 8),
                                  raw[:len(raw) // 8 * 8])
            for i, name in enumerate(names):
                if not name & _WHERE:
                    continue
                tables += 1
                if tables > MAX_TABLES:
                    raise SparseError("The image has more tables than Strata "
                                      "reads")
                table = self._file_read((name & _WHERE) * chunk,
                                        groups * span)
                if len(table) < groups * span:
                    raise SparseError("A table lies past the end of the file, "
                                      "which is damaged or cut short")
                base = (used + i) * per_table
                a, b = self._table(table, base, groups, span)
                strange += a
                lost += b
            used += len(names)
        if strange:
            self.findings.append(
                "%d chunks of the disk are marked in a way Strata does not "
                "know; they read as zeros." % strange)
        if lost:
            self.findings.append(
                "The file is cut short: %d of its %d chunks lie past its end. "
                "What is missing reads as zeros."
                % (lost, len(self._where)))
        if self._discarded:
            self.findings.append(
                "Parts of the disk were discarded after they had been "
                "written. They read as zeros, as on a Mac, but the file may "
                "still hold what was there: search the file itself as well.")

    def _table(self, table, base, groups, span):
        strange = lost = 0
        end = -(-self.size // self.chunk)
        for g in range(groups):
            raw = table[g * span:(g + 1) * span]
            first = base + g * self._group
            if first >= end or not any(raw):
                continue
            entries = struct.unpack(">%dQ" % (self._group + 1), raw)
            self._maps[first // self._group] = entries[-1] & _WHERE
            for i, entry in enumerate(entries[:-1]):
                if not entry or first + i >= end:
                    continue
                state, where = entry >> 62, entry & _WHERE
                if state == DISCARDED and not where:
                    self._discarded = True
                elif state in (WHOLE, PARTLY) and where and (
                        state == WHOLE or entries[-1] & _WHERE):
                    self._where[first + i] = (state, where)
                    lost += where * self.chunk >= self._file_size
                else:
                    strange += 1
        return strange, lost

    def _line(self, number):
        """The states of a chunk's sectors, one byte for each."""
        got = self._lines.get(number)
        if got is None:
            size = -(-self.chunk // self.block // 4)
            group, within = divmod(number, self._group)
            sectors = self.chunk // self.block
            first = within * sectors
            raw = self._file_read(self._maps[group] * self.chunk + first // 4,
                                  size + 1)
            raw += bytes(size + 1 - len(raw))
            got = b"".join(_PAIRS[v] for v in raw)[first % 4:][:sectors]
            if 3 in got:
                self._note_once("state", (
                    "The map of written sectors holds marks that Strata does "
                    "not know, from byte %d of the disk; those sectors read "
                    "as zeros." % (number * self.chunk)))
            if 2 in got:
                self._note_once("discarded", (
                    "Sectors were discarded after they had been written, for "
                    "one in the %d bytes from byte %d of the disk. They read "
                    "as zeros, as on a Mac, but the file may still hold what "
                    "was there: search the file itself as well."
                    % (self.chunk, number * self.chunk)))
            if len(self._lines) >= 1024:
                self._lines.clear()
            self._lines[number] = got
        return got

    def _piece(self, offset, length):
        number, within = divmod(offset, self.chunk)
        n = min(length, self.chunk - within)
        state, where = self._where.get(number, (NEVER, 0))
        if state == NEVER:
            return b"", n
        if state == PARTLY:
            line = self._line(number)
            sector = within // self.block
            written = line[sector] == 1
            stop = sector + 1
            last = (within + n - 1) // self.block
            while stop <= last and (line[stop] == 1) == written:
                stop += 1
            n = min(n, stop * self.block - within)
            if not written:
                return b"", n
        data = self._file_read(where * self.chunk + within, n)
        if len(data) < n:
            self._note_once("short", (
                "The file ends before what it lists: the disk from byte %d "
                "reads as zeros where content is missing."
                % (offset + len(data))))
        return data, n

    def info(self):
        partly = sum(1 for s, _w in self._where.values() if s == PARTLY)
        return self._info("Apple sparse image (ASIF)", {
            "file size": self._file_size,
            "chunk size": self.chunk,
            "chunks in the image": len(self._where),
            "of these written only in part": partly,
        })


_PAIRS = [bytes(v >> s & 3 for s in (0, 2, 4, 6)) for v in range(256)]


# -- Android ----------------------------------------------------------------

RAW, FILL, DONT_CARE, CRC = 0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4


def looks_like_android(head):
    return head[:4] == ANDROID_MAGIC and head[4:6] == b"\x01\x00"


class AndroidSparse(_OneFile):

    def _open(self):
        head = self._file_read(0, 28)
        if len(head) < 28:
            raise SparseError("The file ends within its header")
        (header, chunk_header, block, blocks, chunks,
         self._checksum) = struct.unpack_from("<HHIIII", head, 8)
        if header < 28 or chunk_header < 12 or not block or block % 4 \
                or not blocks or chunks > MAX_CHUNKS:
            raise SparseError("The header is damaged")
        self.block = block
        self.size = block * blocks
        self._starts, self._chunks, self._crcs = [], [], []
        self._kinds = collections.Counter()
        at, done, left_out = header, 0, 0
        for i in range(chunks):
            raw = self._file_read(at, 12)
            if len(raw) < 12:
                self.findings.append(
                    "The file is cut short: %d of its %d chunks are missing, "
                    "and the disk from byte %d on reads as zeros."
                    % (chunks - i, chunks, done * block))
                break
            kind, _reserved, count, total = struct.unpack("<HHII", raw)
            body, length = at + chunk_header, total - chunk_header
            want = {RAW: count * block, FILL: 4, DONT_CARE: 0,
                    CRC: 4}.get(kind)
            if want is None or length != want or count > blocks - done \
                    or (kind == CRC and count):
                raise SparseError("Chunk %d, at byte %d, is damaged" % (i, at))
            if kind == CRC:
                stored = self._file_read(body, 4)
                if len(stored) == 4:
                    self._crcs.append((done * block,
                                       struct.unpack("<I", stored)[0]))
            elif count:
                fill = self._file_read(body, 4) if kind == FILL else b""
                self._starts.append(done * block)
                self._chunks.append((kind, count * block, body, fill))
                self._kinds[kind] += 1
                if kind == DONT_CARE:
                    left_out += count * block
                elif body + length > self._file_size:
                    held = max(0, self._file_size - body) \
                        if kind == RAW else 0
                    self.findings.append(
                        "The file is cut short within chunk %d; the disk from "
                        "byte %d on reads as zeros." % (
                            i, done * block + held))
            done += count
            at += total
        else:
            if done != blocks:
                self.findings.append(
                    "The chunks describe %d of the disk's %d bytes; the rest "
                    "reads as zeros." % (done * block, self.size))
        self._left_out, self.left_out = left_out, ""
        if left_out:
            self.left_out = (
                "The image leaves %d of its %d bytes unspecified: whoever "
                "made it marked them as not needed. They are shown as zeros, "
                "which is not evidence that the device held zeros there. If "
                "the image came in several parts, each part leaves out what "
                "the others hold." % (left_out, self.size))
            self.findings.append(self.left_out)

    def held(self):
        """[(from, to)] of what the image does specify, in order."""
        out = []
        for start, (kind, size, _body, _fill) in zip(self._starts,
                                                     self._chunks):
            if kind == DONT_CARE:
                continue
            if out and out[-1][1] == start:
                out[-1] = (out[-1][0], start + size)
            else:
                out.append((start, start + size))
        return out

    @property
    def checked(self):
        return bool(self._checksum or self._crcs)

    def _piece(self, offset, length):
        i = bisect.bisect_right(self._starts, offset) - 1
        if i < 0:
            return b"", length
        kind, size, body, fill = self._chunks[i]
        within = offset - self._starts[i]
        if within >= size:
            return b"", length
        n = min(length, size - within)
        if kind == RAW:
            return self._file_read(body + within, n), n
        if kind == FILL and len(fill) == 4:
            turn = within % 4
            return (fill * ((n + turn) // 4 + 1))[turn:turn + n], n
        return b"", n

    def _verified(self, crc):
        stored = [c for at, c in self._crcs if at == self.size]
        if self._checksum:
            stored.append(self._checksum)
        if not stored:
            return _NO_HASH
        if any(c != crc for c in stored):
            self._note_once("crc", (
                "The image stores a checksum of the disk (CRC-32 %08x) that "
                "does not match what was read (%08x): the file is damaged or "
                "was changed." % (next(c for c in stored if c != crc), crc)))
            return "The checksum stored in the image does not match."
        return ("The checksum stored in the image (CRC-32 %08x) matches. It "
                "shows damage, not deliberate change." % crc)

    def info(self):
        return self._info("Android sparse image", {
            "file size": self._file_size,
            "block size": self.block,
            "chunks": ", ".join(
                "%s: %d" % (name, self._kinds[kind]) for kind, name in (
                    (RAW, "stored"), (FILL, "filled"),
                    (DONT_CARE, "left out")) if self._kinds[kind]),
            "bytes left out": self._left_out,
        })


def _numbered(path):
    """[(number, path)] of the files that are named as `path` is but for the
    last number in the name, itself included, in order."""
    folder, name = os.path.split(os.path.abspath(path))
    got = re.match(r"(.*?)(\d{1,6})(\D*)$", name, re.S)
    if not got:
        return []
    before, _, after = (g.lower() for g in got.groups())
    out = {}
    try:
        names = names_in(folder)
    except OSError:
        return []
    for other in names:
        m = re.match(r"(.*?)(\d{1,6})(\D*)$", other, re.S)
        if not m or m.group(1).lower() != before \
                or m.group(3).lower() != after:
            continue
        full = path if other == name else beside(folder, other)
        if full is None or _regular(full) is None and other != name:
            continue
        if out.setdefault(int(m.group(2)), full) != full:
            return []                   # part 1 and part 01
    return sorted(out.items()) if path in out.values() else []


def android(path, fh):
    """The Android sparse image at `path`, together with the other parts of
    it where it is one part of an image that was split for flashing."""
    one = AndroidSparse(path, fh)
    parts, damaged = [], []
    named = _numbered(path)
    if not 1 < len(named) <= MAX_PARTS:
        return one
    for number, other in named:
        if other == path:
            parts.append((number, one))
            continue
        try:
            with open(other, "rb") as f:
                if not looks_like_android(f.read(8)):
                    continue
            parts.append((number, AndroidSparse(other, open(other, "rb"))))
        except (SparseError, OSError) as exc:
            damaged.append("%s (%s)" % (
                os.path.basename(other), getattr(exc, "message", None)
                or getattr(exc, "strerror", None) or type(exc).__name__))
    # Parts follow one another: each holds what comes after the one before.
    # Files that only have similar names overlap, as each begins at the start.
    at, follow = 0, len(parts) > 1
    for _number, part in parts:
        held = part.held()
        if part.block != one.block or not held or held[0][0] < at:
            follow = False
            break
        at = held[-1][1]
    if follow:
        return AndroidParts(path, parts, damaged)
    for _number, part in parts:
        if part is not one:
            part.close()
    if damaged:
        one.findings.append(
            "Next to it are files that may be other parts of the same image "
            "but cannot be read: %s." % "; ".join(damaged[:MAX_NAMED]))
    return one


class AndroidParts(_Image):
    """An image that was split for flashing. Each part is a sparse image of
    the whole that leaves out what the others hold."""

    def __init__(self, path, parts, damaged):
        self._start(path)
        self.parts = [part for _number, part in parts]
        self.segment_paths = [p.path for p in self.parts]
        self.size = max(p.size for p in self.parts)
        self._runs = [(a, b, p) for p in self.parts for a, b in p.held()]
        self._ends = [b for _a, b, _p in self._runs]
        self._left_out = self.size - sum(b - a for a, b, _p in self._runs)
        numbers = [number for number, _part in parts]
        gone = [n for n in range(min(numbers[0], 1), numbers[-1])
                if n not in numbers]
        if damaged:
            self.findings.append(
                "Parts of the image cannot be read: %s. What they hold reads "
                "as zeros." % "; ".join(damaged[:MAX_NAMED]))
        elif gone:
            self.findings.append(
                "By their numbers, parts of the image are missing: %s%s. What "
                "they hold reads as zeros." % (
                    ", ".join(str(n) for n in gone[:MAX_NAMED]),
                    " and %d more" % (len(gone) - MAX_NAMED)
                    if len(gone) > MAX_NAMED else ""))
        if self._left_out:
            self.findings.append(
                "The %d parts together leave %d of the %d bytes unspecified, "
                "the first at byte %d. They are shown as zeros, which is not "
                "evidence that the device held zeros there. A last part that "
                "is missing would also show only as this." % (
                    len(self.parts), self._left_out, self.size,
                    self._first_gap()))
        for part in self.parts:
            self.findings += ["%s: %s" % (os.path.basename(part.path), f)
                              for f in part.findings if f != part.left_out]

    def _first_gap(self):
        at = 0
        for a, b, _part in self._runs:
            if a > at:
                break
            at = b
        return at

    def _piece(self, offset, length):
        i = bisect.bisect_right(self._ends, offset)
        if i == len(self._runs):
            return b"", length
        a, b, part = self._runs[i]
        if offset < a:
            return b"", min(length, a - offset)
        return part._piece(offset, min(length, b - offset))

    def _verified(self, _crc):
        wrong = []
        checked = [p for p in self.parts if p.checked]
        for part in checked:
            crc = at = 0
            while at < part.size:
                data = part.read_at(at, 1 << 20)
                crc = zlib.crc32(data, crc)
                at += len(data)
            before = len(part.findings)
            part._verified(crc & 0xFFFFFFFF)
            wrong += part.findings[before:]
        if not checked:
            return _NO_HASH
        if wrong:
            self._note_once("crc", (
                "The checksum stored in a part does not match what was read "
                "from it, so the file is damaged or was changed. "
                + " ".join(wrong)))
            return "A checksum stored in the image does not match."
        return ("The checksums stored in %d of the %d parts match. They show "
                "damage, not deliberate change."
                % (len(checked), len(self.parts)))

    def close(self):
        for part in self.parts:
            part.close()

    def info(self):
        return self._info("Android sparse image, in parts", {
            "parts": len(self.parts),
            "block size": self.parts[0].block,
            "bytes left out": self._left_out,
        })
