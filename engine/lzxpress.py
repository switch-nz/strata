from . import native

CHUNK = 65536
MAX_CODE_BITS = 15
TABLE_BITS = MAX_CODE_BITS
SYMBOLS = 512

LEN_ESCAPE = 15
BYTE_ESCAPE = 255
MIN_MATCH = 3

class CorruptStream(ValueError):
    pass

def _u16(data, i):
    if i + 2 > len(data):
        raise CorruptStream("stream ends inside a 16-bit read at %d" % i)
    return data[i] | (data[i + 1] << 8)

class _Bits:

    __slots__ = ("d", "i", "buf", "n")

    def __init__(self, data, pos):
        self.d = data
        self.i = pos
        self.buf = ((_u16(data, pos) << 16) | _u16(data, pos + 2)) & 0xFFFFFFFF
        self.i = pos + 4
        self.n = 32

    def peek15(self):
        return (self.buf >> 17) & 0x7FFF

    def skip(self, k):
        self.buf = (self.buf << k) & 0xFFFFFFFF
        self.n -= k
        if self.n < 16:
            self.buf |= _u16(self.d, self.i) << (16 - self.n)
            self.i += 2
            self.n += 16

    def take(self, k):
        if not k:
            return 0
        v = (self.buf >> (32 - k)) & ((1 << k) - 1)
        self.skip(k)
        return v

    def byte(self):
        if self.i >= len(self.d):
            raise CorruptStream("stream ends where a length byte was expected")
        b = self.d[self.i]
        self.i += 1
        return b

    def word(self):
        v = _u16(self.d, self.i)
        self.i += 2
        return v

    def dword(self):
        lo = self.word()
        return lo | (self.word() << 16)

def _build_table(data, pos):
    if pos + 256 > len(data):
        raise CorruptStream("stream ends inside a Huffman table")
    lengths = [0] * SYMBOLS
    for i in range(256):
        b = data[pos + i]
        lengths[2 * i] = b & 15
        lengths[2 * i + 1] = b >> 4

    table = [0] * (1 << TABLE_BITS)
    code = 0
    for bitlen in range(1, MAX_CODE_BITS + 1):
        span = 1 << (TABLE_BITS - bitlen)
        for sym in range(SYMBOLS):
            if lengths[sym] != bitlen:
                continue
            base = code << (TABLE_BITS - bitlen)
            if base + span > len(table):
                raise CorruptStream("Huffman table is over-subscribed")
            table[base:base + span] = [sym | (bitlen << 9)] * span
            code += 1
        code <<= 1
    return table

def decompress(data, expected):
    """`expected` bytes decoded from an LZXpress Huffman stream; raises
    CorruptStream. Uses the native sidecar when it is loaded (a stream it
    refuses is decoded again here, so the error is this module's own);
    `_decompress_py` is the reference it is tested against."""
    if native.available() and expected > 0:
        try:
            return native.lzxpress_decompress(data, expected)
        except native.NativeError:
            pass
    return _decompress_py(data, expected)

def _decompress_py(data, expected):
    if expected <= 0:
        return b""
    out = bytearray()
    pos = 0
    while len(out) < expected:
        table = _build_table(data, pos)
        bits = _Bits(data, pos + 256)
        stop = min(expected, len(out) + CHUNK)
        while len(out) < stop:
            packed = table[bits.peek15()]
            code_len = packed >> 9
            if not code_len:
                raise CorruptStream(
                    "no Huffman code matches at output byte %d" % len(out))
            bits.skip(code_len)
            sym = packed & 0x1FF
            if sym < 256:
                out.append(sym)
                continue

            sym -= 256
            length = sym & 15
            offbits = sym >> 4
            if length == LEN_ESCAPE:
                extra = bits.byte()
                if extra == BYTE_ESCAPE:
                    length = bits.word()
                    if length == 0:
                        length = bits.dword()
                else:
                    length = extra + LEN_ESCAPE
            length += MIN_MATCH

            offset = (1 << offbits) + bits.take(offbits)
            if offset > len(out):
                raise CorruptStream(
                    "match at output byte %d points %d bytes back, before the "
                    "start of the output" % (len(out), offset))
            src = len(out) - offset
            # Bytes past `expected` are cut off below and nothing after a
            # copy that reaches it is read, so they are never made: a
            # damaged length field can ask for up to 4 GiB.
            for _ in range(min(length, expected - len(out))):
                out.append(out[src])
                src += 1
        pos = bits.i
    return bytes(out[:expected])

def available():
    return "python"


def decompress_plain(data, expected):
    """Plain LZ77 Xpress ([MS-XCA] 2.4), the compression of Windows XP to
    7 hibernation files: up to `expected` bytes. CorruptStream if a match
    reaches before the start of the output."""
    out = bytearray()
    i, n = 0, len(data)
    flags = 0
    count = 0
    half = None
    while len(out) < expected:
        if count == 0:
            if i + 4 > n:
                break
            flags = data[i] | data[i + 1] << 8 | data[i + 2] << 16 | \
                data[i + 3] << 24
            i += 4
            count = 32
        count -= 1
        if not flags & (1 << count):
            if i >= n:
                break
            out.append(data[i])
            i += 1
            continue
        if i + 2 > n:
            break
        word = data[i] | data[i + 1] << 8
        i += 2
        length = word & 7
        offset = (word >> 3) + 1
        if length == 7:
            if half is None:
                if i >= n:
                    raise CorruptStream("stream ends inside a length")
                length = data[i] & 0xF
                half = i
                i += 1
            else:
                length = data[half] >> 4
                half = None
            if length == 15:
                if i >= n:
                    raise CorruptStream("stream ends inside a length")
                length = data[i]
                i += 1
                if length == 255:
                    if i + 2 > n:
                        raise CorruptStream("stream ends inside a length")
                    length = data[i] | data[i + 1] << 8
                    i += 2
                    if length == 0:
                        if i + 4 > n:
                            raise CorruptStream("stream ends inside a "
                                                "length")
                        length = int.from_bytes(data[i:i + 4], "little")
                        i += 4
                    if length < 22:
                        raise CorruptStream("length too short at %d" % i)
                    length -= 22
                length += 15
            length += 7
        length += 3
        if offset > len(out):
            raise CorruptStream("match reaches before the output at %d" % i)
        # Nothing past `expected` is kept or read again, so it is never
        # made: a damaged length field can ask for up to 4 GiB.
        length = min(length, expected - len(out))
        start = len(out) - offset
        if offset >= length:
            out += out[start:start + length]
        else:
            for k in range(length):
                out.append(out[start + k])
    return bytes(out[:expected])
