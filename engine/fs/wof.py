"""Files Windows compressed with Compact OS ("compact /exe", and Windows'
own system files on many machines): the unnamed $DATA is a hole of the
file's size, the content is in the stream WofCompressedData, in chunks, and
a reparse point says how it was compressed. Windows' file system filter
(WOF) puts the two together, so neither shows up in Windows itself."""

import struct

from .. import lzx, lzxpress

STREAM = "WofCompressedData"
TAG = 0x80000017
PROVIDER_FILE = 2

# Algorithm number -> (name, chunk size, decoder).
ALGORITHMS = {
    0: ("XPRESS4K", 4096, lzxpress.decompress),
    1: ("LZX", 32768, lzx.decompress),
    2: ("XPRESS8K", 8192, lzxpress.decompress),
    3: ("XPRESS16K", 16384, lzxpress.decompress),
}


def algorithm(reparse):
    """The ALGORITHMS number in a $REPARSE_POINT's body, or None when it is
    not a WOF file's."""
    if not reparse or len(reparse) < 24:
        return None
    tag, _length, _reserved, _version, provider, _v, alg = \
        struct.unpack_from("<IHHIIII", reparse, 0)
    return alg if tag == TAG and provider == PROVIDER_FILE else None


class WofFile:
    """The content of one file. `read(offset, length)` reads its compressed
    stream, which is `stored` bytes long; the file is `size` bytes."""

    def __init__(self, alg, size, stored, read, note=None):
        if alg not in ALGORITHMS:
            raise ValueError("Compressed by Windows (Compact OS) with a "
                             "method not known here: %d." % alg)
        self.name, self.chunk, self._decode = ALGORITHMS[alg]
        self.size, self.stored, self._read, self._note = \
            size, stored, read, note
        self.count = -(-size // self.chunk)
        self._width = 8 if size > 0xFFFFFFFF else 4
        # The first chunk starts right after the table, and has no entry.
        self._base = max(0, self.count - 1) * self._width
        self._last = (None, b"")

    def _bounds(self, n):
        first = max(0, n - 1) * self._width
        raw = self._read(first, self._width * (2 if n else 1))
        fmt = "<Q" if self._width == 8 else "<I"
        ends = [struct.unpack_from(fmt, raw, k)[0]
                for k in range(0, len(raw) - self._width + 1, self._width)]
        if n == 0:
            start, rest = 0, ends
        else:
            start, rest = (ends[0] if ends else 0), ends[1:]
        end = rest[0] if n < self.count - 1 and rest else \
            self.stored - self._base
        return self._base + start, self._base + end

    def _chunk(self, n):
        if self._last[0] == n:
            return self._last[1]
        want = min(self.chunk, self.size - n * self.chunk)
        try:
            start, end = self._bounds(n)
            if not start < end <= self.stored or end - start > want:
                raise lzxpress.CorruptStream("the chunk table is damaged")
            raw = self._read(start, end - start)
            data = raw if len(raw) == want else self._decode(raw, want)
            if len(data) != want:
                raise lzxpress.CorruptStream("the chunk is short")
        except (lzxpress.CorruptStream, struct.error, IndexError):
            if self._note:
                self._note("A chunk of a file compressed by Windows "
                           "(Compact OS) failed to decode; zero-filled.")
            data = bytes(want)
        self._last = (n, data)
        return data

    def read(self, offset, length):
        end = min(offset + length, self.size)
        if offset < 0 or offset >= end:
            return b""
        out = bytearray()
        for n in range(offset // self.chunk, (end - 1) // self.chunk + 1):
            at = n * self.chunk
            out += self._chunk(n)[max(0, offset - at):end - at]
        return bytes(out)
