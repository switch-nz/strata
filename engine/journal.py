"""systemd's journal: the log of a Linux computer, in files of its own form.

Every entry in the file is read by going through its objects from first to
last, and not by the lists that journalctl follows, so entries that a crash or
damage cut off from those lists are found too. The form is the one that
systemd documents in JOURNAL_FILE_FORMAT, with 32-bit (compact) and 64-bit
offsets and with data compressed by XZ, LZ4 or Zstandard.
"""

import lzma
import struct

from .snappy import lz4_block_decompress
from .zstd import zstd_decompress

SIGNATURE = b"LPKSHHRH"
MAX_FILE = 512 << 20
MAX_DATA = 16 << 20                     # of one field, once decompressed
HEAD = 208                              # the least a header has held

XZ, LZ4, KEYED, ZSTD, COMPACT = 1, 2, 4, 8, 16
KNOWN = XZ | LZ4 | KEYED | ZSTD | COMPACT
# A field says so in other bits than the header.
FIELD_XZ, FIELD_LZ4, FIELD_ZSTD = 1, 2, 4
DATA, FIELD, ENTRY, LAST_TYPE = 1, 2, 3, 7
STATES = {0: "offline", 1: "online", 2: "archived"}

# The fields worth showing; an entry has some twenty more.
FIELDS = frozenset((
    "MESSAGE", "PRIORITY", "SYSLOG_IDENTIFIER", "SYSLOG_PID", "_COMM", "_EXE",
    "_CMDLINE", "_PID", "_UID", "_SYSTEMD_UNIT", "_SYSTEMD_USER_UNIT",
    "_HOSTNAME", "_TRANSPORT"))


class JournalError(ValueError):
    pass


class Journal:
    """One journal file, held as its bytes."""

    def __init__(self, data):
        self.data = data
        if data[:8] != SIGNATURE or len(data) < HEAD:
            raise JournalError("not a systemd journal")
        self.incompatible, = struct.unpack_from("<L", data, 12)
        self.state = STATES.get(data[16], "unknown")
        self.machine = data[40:56].hex()
        self.header_size, self.arena_size = struct.unpack_from("<2Q", data, 88)
        self.tail, = struct.unpack_from("<Q", data, 136)
        # What the header says it holds, to check the count against.
        self.declared, = struct.unpack_from("<Q", data, 152)
        if self.incompatible & ~KNOWN:
            raise JournalError(
                "it uses a feature this version does not know (flags %#x)"
                % self.incompatible)
        if self.header_size < HEAD or self.header_size % 8 \
                or self.header_size > len(data):
            raise JournalError("its header is damaged")
        self.compact = bool(self.incompatible & COMPACT)
        self.skipped = 0                # bytes that no object could be read in
        self.unreadable = 0             # fields that could not be read
        self._fields = {}

    def _object(self, at):
        """(type, size) of the object at an offset, or None."""
        if at + 16 > len(self.data):
            return None
        kind, _flags, reserved, size = struct.unpack_from("<BB6sQ",
                                                          self.data, at)
        if not 0 < kind <= LAST_TYPE or any(reserved) \
                or size < 24 or at + size > len(self.data):
            return None
        if kind == ENTRY and (size < 64 or (size - 64) % (
                4 if self.compact else 16)):
            return None
        return kind, size

    def objects(self):
        """(type, offset, size) of each object, in the order of the file."""
        at = self.header_size
        end = len(self.data)
        while at + 16 <= end:
            got = self._object(at)
            if got is None:
                if not any(self.data[at:at + 8]) \
                        and not any(self.data[at:at + 4096]):
                    # Files are grown some megabytes at a time: the rest is
                    # empty, unless something stands after it.
                    at = self._after_zeros(at)
                    continue
                self.skipped += 8
                at += 8
                continue
            kind, size = got
            yield kind, at, size
            at += (size + 7) & ~7

    def _after_zeros(self, at):
        while at < len(self.data) and not any(self.data[at:at + 65536]):
            at += 65536
        while at < len(self.data) and not any(self.data[at:at + 8]):
            at += 8
        return at

    def field(self, at):
        """(name, value) of a data object: a value of text as text, one that
        is not as bytes. (None, None) if it is damaged, or not wanted."""
        if at in self._fields:
            return self._fields[at]
        got = self._read_field(at)
        self._fields[at] = got
        return got

    def _read_field(self, at):
        found = self._object(at) if at % 8 == 0 and at else None
        start = 72 if self.compact else 64
        if found is None or found[0] != DATA or found[1] < start:
            self.unreadable += 1
            return None, None
        flags = self.data[at + 1]
        raw = self.data[at + start:at + found[1]]
        try:
            if flags & FIELD_XZ:
                raw = lzma.LZMADecompressor(memlimit=128 << 20).decompress(
                    raw, MAX_DATA)
            elif flags & FIELD_LZ4:
                size, = struct.unpack_from("<Q", raw)
                if size > MAX_DATA:
                    raise JournalError("a field is too large")
                raw = lz4_block_decompress(raw[8:], size)
            elif flags & FIELD_ZSTD:
                raw = zstd_decompress(raw, MAX_DATA)
        except Exception:
            raw = None
        name, eq, value = (raw or b"").partition(b"=")
        if not eq:
            self.unreadable += 1
            return None, None
        name = name.decode("ascii", "replace")
        if name not in FIELDS:
            return None, None
        try:
            return name, bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return name, bytes(value).decode("utf-8", "backslashreplace")

    def entries(self):
        """Each entry: {"seqnum", "realtime" (microseconds since 1970),
        "monotonic", "boot", and the wanted fields by name}."""
        step, form = (4, "<L") if self.compact else (16, "<Q")
        for kind, at, size in self.objects():
            if kind != ENTRY:
                continue
            seq, real, mono = struct.unpack_from("<3Q", self.data, at + 16)
            if not seq:
                continue
            out = {"seqnum": seq, "realtime": real, "monotonic": mono,
                   "boot": self.data[at + 40:at + 56].hex(), "offset": at}
            for i in range(at + 64, at + size, step):
                where, = struct.unpack_from(form, self.data, i)
                name, value = self.field(where)
                if name and name not in out:
                    out[name] = value
            yield out
