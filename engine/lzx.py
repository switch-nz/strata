"""LZX as Windows' own file compression uses it (WIM images, and files made
with "compact /exe:lzx"): chunks of at most 32 KiB, each decoded on its own
([MS-PATCH] LZX DELTA describes the bit stream; WIM's differences are the
16-bit block size with a one-bit default, and an x86 call translation with a
fixed file size of 12,000,000 that is always on)."""

import struct

from .lzxpress import CorruptStream

WINDOW = 32768
MIN_MATCH = 2
LENGTHS = 249
SLOTS = 30
MAIN = 256 + 8 * SLOTS
E8_SIZE = 12000000

VERBATIM, ALIGNED, STORED = 1, 2, 3

_EXTRA = [0, 0] + [i // 2 - 1 for i in range(2, SLOTS)]
_BASE = [0]
for _x in _EXTRA[:-1]:
    _BASE.append(_BASE[-1] + (1 << _x))


class _Bits:
    """Bits from the top of 16-bit little-endian words. Reading past the end
    gives zeros, as the last code of a stream may be looked up with more bits
    than it has; using more than that is an error."""

    __slots__ = ("d", "i", "buf", "n")

    def __init__(self, data):
        self.d, self.i, self.buf, self.n = data, 0, 0, 0

    def fill(self, k):
        while self.n < k:
            w = self.d[self.i:self.i + 2]
            if len(w) < 2 and self.i > len(self.d) + 4:
                raise CorruptStream("LZX stream ends early")
            self.buf = self.buf << 16 | (w[0] | w[1] << 8
                                         if len(w) == 2 else 0)
            self.i += 2
            self.n += 16

    def take(self, k):
        if not k:
            return 0
        self.fill(k)
        self.n -= k
        v = self.buf >> self.n
        self.buf &= (1 << self.n) - 1
        return v

    def symbol(self, code):
        table, width = code
        self.fill(width)
        hit = table[self.buf >> (self.n - width)]
        if not hit:
            raise CorruptStream("no LZX code matches")
        self.n -= hit & 31
        self.buf &= (1 << self.n) - 1
        return hit >> 5

    def align(self):
        """To the next 16-bit boundary; a whole word when already on one."""
        self.fill(1)
        self.i -= 2 * (self.n // 16)
        self.buf = self.n = 0


def _code(lengths):
    """(lookup table, its width in bits) of a canonical Huffman code; each
    table entry is symbol << 5 | code length, 0 where no code matches."""
    width = max(lengths)
    if not width:
        return [0, 0], 1
    table = []
    for bits in range(1, width + 1):
        span = 1 << (width - bits)
        for sym, n in enumerate(lengths):
            if n == bits:
                table += [sym << 5 | bits] * span
    if len(table) > 1 << width:
        raise CorruptStream("LZX Huffman code is over-subscribed")
    return table + [0] * ((1 << width) - len(table)), width


def _read_lengths(bits, lengths, first, last):
    """Code lengths `first` to `last`, each as the difference from the
    block before, under a small code of their own."""
    pre = _code([bits.take(4) for _ in range(20)])
    i = first
    while i < last:
        sym = bits.symbol(pre)
        if sym < 17:
            lengths[i] = (lengths[i] - sym) % 17
            i += 1
            continue
        if sym == 17:
            run, value = 4 + bits.take(4), 0
        elif sym == 18:
            run, value = 20 + bits.take(5), 0
        else:
            run = 4 + bits.take(1)
            sym = bits.symbol(pre)
            if sym > 16:
                raise CorruptStream("bad LZX code length run")
            value = (lengths[i] - sym) % 17
        run = min(run, last - i)
        lengths[i:i + run] = [value] * run
        i += run


def _untranslate(out):
    """Undoes the x86 call translation: the target after each E8 byte was
    made absolute before compression."""
    i, end = 0, len(out) - 10
    while i < end:
        i = out.find(b"\xE8", i, end)
        if i < 0:
            break
        target, = struct.unpack_from("<i", out, i + 1)
        if 0 <= target < E8_SIZE:
            struct.pack_into("<i", out, i + 1, target - i)
        elif -i <= target < 0:
            struct.pack_into("<i", out, i + 1, target + E8_SIZE)
        i += 5


def decompress(data, expected):
    """One chunk: `expected` bytes (at most 32 KiB). CorruptStream when the
    data is not that."""
    if not 0 <= expected <= WINDOW:
        raise CorruptStream("an LZX chunk is at most 32 KiB")
    bits = _Bits(data)
    out = bytearray()
    main, length = [0] * MAIN, [0] * LENGTHS
    r0 = r1 = r2 = 1
    while len(out) < expected:
        kind = bits.take(3)
        size = WINDOW if bits.take(1) else bits.take(16)
        stop = len(out) + size
        if not size or stop > expected:
            raise CorruptStream("an LZX block runs past its chunk")
        if kind == STORED:
            bits.align()
            at = bits.i
            if at + 12 + size > len(data):
                raise CorruptStream("LZX stream ends early")
            r0, r1, r2 = struct.unpack_from("<3I", data, at)
            out += data[at + 12:at + 12 + size]
            bits.i = at + 12 + size + (size & 1)
            continue
        if kind not in (VERBATIM, ALIGNED):
            raise CorruptStream("unknown LZX block type %d" % kind)
        low = _code([bits.take(3) for _ in range(8)]) \
            if kind == ALIGNED else None
        _read_lengths(bits, main, 0, 256)
        _read_lengths(bits, main, 256, MAIN)
        _read_lengths(bits, length, 0, LENGTHS)
        main_code, length_code = _code(main), _code(length)
        symbol, take = bits.symbol, bits.take
        while len(out) < stop:
            sym = symbol(main_code)
            if sym < 256:
                out.append(sym)
                continue
            n, slot = sym & 7, (sym - 256) >> 3
            if n == 7:
                n += symbol(length_code)
            n += MIN_MATCH
            if slot == 0:
                offset = r0
            elif slot == 1:
                offset, r1 = r1, r0
            elif slot == 2:
                offset, r2 = r2, r0
            else:
                extra = _EXTRA[slot]
                if low is not None and extra >= 3:
                    offset = _BASE[slot] + (take(extra - 3) << 3) + symbol(low)
                else:
                    offset = _BASE[slot] + take(extra)
                offset -= 2
                r1, r2 = r0, r1
            r0 = offset
            at = len(out) - offset
            if at < 0 or not offset or len(out) + n > stop:
                raise CorruptStream("bad LZX match at output byte %d"
                                    % len(out))
            if offset >= n:
                out += out[at:at + n]
            else:
                piece = bytes(out[at:])
                out += (piece * (n // offset + 1))[:n]
    _untranslate(out)
    return bytes(out)
