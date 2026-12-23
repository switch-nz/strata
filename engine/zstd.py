"""Zstandard decompression (RFC 8878), standard library only.

Python has a decoder of its own from 3.14, which is used when it is there.
The one here is for the versions before that, and the two are compared in
the tests. Dictionaries are not supported, and a frame's own checksum is not
checked. Anything malformed, or output beyond `limit`, is refused."""

from .snappy import CorruptStream, _copy_match

try:
    from compression import zstd as _native
except ImportError:
    _native = None

MAGIC = 0xFD2FB528
BLOCK_MAX = 1 << 17


def zstd_decompress(data, limit):
    """The content of the first frame in `data`. What follows it is
    ignored: a file system pads it to a whole sector."""
    if _native is not None:
        d = _native.ZstdDecompressor()
        try:
            out = d.decompress(bytes(data), limit + 1)
        except (_native.ZstdError, ValueError) as exc:
            raise CorruptStream("Zstandard: %s" % exc)
        if len(out) > limit:
            raise CorruptStream("Zstandard output is too long")
        if not d.eof:
            raise CorruptStream("the Zstandard data is cut short")
        return out
    return _decompress_py(data, limit)


class _Back(object):
    """Bits read from the end of a stream towards its start. Eight zero bytes
    before the start stand for the bits a last read may take past it."""

    def __init__(self, data):
        if not data or not data[-1]:
            raise CorruptStream("a Zstandard bit stream has no end mark")
        self.data = bytes(8) + bytes(data)
        self.pos = len(data) * 8 - 9 + data[-1].bit_length()

    def read(self, n):
        self.pos = pos = self.pos - n
        if pos < -56:
            raise CorruptStream("a Zstandard bit stream is cut short")
        at = pos + 64
        return (int.from_bytes(self.data[at >> 3:(at >> 3) + 8], "little")
                >> (at & 7)) & (1 << n) - 1


def _fse_table(counts, log):
    """[(symbol, bits to read, base of the next state)]"""
    size = 1 << log
    symbols = [0] * size
    high = size
    nxt = []
    for s, n in enumerate(counts):
        nxt.append(1 if n < 0 else n)
        if n < 0:
            high -= 1
            symbols[high] = s
    step, at = (size >> 1) + (size >> 3) + 3, 0
    for s, n in enumerate(counts):
        for _ in range(max(0, n)):
            symbols[at] = s
            at = (at + step) & size - 1
            while at >= high:
                at = (at + step) & size - 1
    out = []
    for s in symbols:
        n = nxt[s]
        nxt[s] += 1
        bits = log + 1 - n.bit_length()
        out.append((s, bits, (n << bits) - size))
    return out


def _fse_counts(data, at, max_log, max_symbol):
    """The counts a table is made from: (counts, log, where they end)."""
    bits = int.from_bytes(data[at:at + 260], "little")
    log = (bits & 15) + 5
    if log > max_log:
        raise CorruptStream("a Zstandard table is too large")
    pos, left, counts = 4, 1 << log, []
    while left > 0:
        n = (left + 1).bit_length()
        v = bits >> pos & (1 << n) - 1
        low = (1 << n - 1) - 1
        short = (1 << n) - 1 - (left + 1)
        if v & low < short:
            v &= low
            pos += n - 1
        else:
            if v > low:
                v -= short
            pos += n
        counts.append(v - 1)
        left -= abs(v - 1)
        if v == 1:
            while True:
                again = bits >> pos & 3
                pos += 2
                counts += [0] * again
                if again != 3:
                    break
        if len(counts) > max_symbol + 1:
            raise CorruptStream("a Zstandard table has too many symbols")
    end = at + (pos + 7) // 8
    if left or end > len(data):
        raise CorruptStream("a Zstandard table does not add up")
    return counts, log, end


def _huffman(data, at):
    """(table, its log, where its description ends)"""
    head = data[at]
    at += 1
    weights = []
    if head >= 128:
        n = head - 127
        end = at + (n + 1) // 2
        for b in data[at:end]:
            weights += [b >> 4, b & 15]
        weights = weights[:n]
    else:
        end = at + head
        counts, log, start = _fse_counts(data[:end], at, 6, 255)
        table = _fse_table(counts, log)
        bits = _Back(data[start:end])
        a, b = bits.read(log), bits.read(log)
        while len(weights) < 255:
            s, n, base = table[a]
            weights.append(s)
            a, b = b, base + bits.read(n)
            if bits.pos < 0:
                weights.append(table[a][0])
                break
    total = sum(1 << w - 1 for w in weights if w)
    if end > len(data) or not total or max(weights) > 12:
        raise CorruptStream("a Zstandard code table is damaged")
    log = total.bit_length()
    left = (1 << log) - total
    if left & left - 1 or log > 11:
        raise CorruptStream("a Zstandard code table does not add up")
    weights.append(left.bit_length())
    table = []
    for w in range(1, log + 1):
        for s, have in enumerate(weights):
            if have == w:
                table += [(s, log + 1 - w)] * (1 << w - 1)
    return table, log, end


def _huffman_stream(table, log, data, size):
    bits = _Back(data)
    data, pos = bits.data, bits.pos + 64
    out = bytearray()
    mask = (1 << log) - 1
    for _ in range(size):
        at = pos - log
        if at < 0:
            raise CorruptStream("a Zstandard code stream is cut short")
        s, n = table[(int.from_bytes(data[at >> 3:(at >> 3) + 4], "little")
                      >> (at & 7)) & mask]
        out.append(s)
        pos -= n
    if pos != 64:
        raise CorruptStream("a Zstandard code stream is damaged")
    return out


LL = [(n, 0) for n in range(16)] + list(zip(
    (16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096,
     8192, 16384, 32768, 65536),
    (1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)))
ML = [(n + 3, 0) for n in range(32)] + list(zip(
    (35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
     4099, 8195, 16387, 32771, 65539),
    (1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)))
# (largest log, largest symbol, the table used when none is given)
TABLES = (
    (9, 35, [4, 3] + [2] * 11 + [1] * 3 + [2] * 9 + [3, 2] + [1] * 5
     + [-1] * 4, 6),
    (8, 31, [1] * 6 + [2] * 3 + [1] * 15 + [-1] * 5, 5),
    (9, 52, [1, 4, 3] + [2] * 6 + [1] * 37 + [-1] * 7, 6))


class _Frame(object):
    def __init__(self, limit):
        self.limit = limit
        self.out = bytearray()
        self.huffman = None
        self.tables = [None] * 3
        self.offsets = [1, 4, 8]

    def literals(self, b):
        kind, form = b[0] & 3, b[0] >> 2 & 3
        if kind < 2:
            head = (1, 2, 1, 3)[form]
            size = int.from_bytes(b[:head], "little") >> (
                3 if head == 1 else 4)
            if size > BLOCK_MAX:
                raise CorruptStream("a Zstandard block is too long")
            if kind:
                return b[head:head + 1] * size, head + 1
            return b[head:head + size], head + size
        head, width = ((3, 10), (3, 10), (4, 14), (5, 18))[form]
        v = int.from_bytes(b[:head], "little") >> 4
        size = v & (1 << width) - 1
        end = head + (v >> width)
        if size > BLOCK_MAX or end > len(b):
            raise CorruptStream("a Zstandard block is too long")
        at = head
        if kind == 2:
            table, log, at = _huffman(b[:end], at)
            self.huffman = table, log
        if self.huffman is None:
            raise CorruptStream("a Zstandard block has no code table")
        if not form:
            return _huffman_stream(*self.huffman, b[at:end], size), end
        ends = [at + 6]
        for i in range(3):
            ends.append(ends[-1] + (b[at + i * 2] | b[at + i * 2 + 1] << 8))
        ends.append(end)
        part = (size + 3) // 4
        out = bytearray()
        for i in range(4):
            out += _huffman_stream(*self.huffman, b[ends[i]:ends[i + 1]],
                                   part if i < 3 else size - 3 * part)
        return out, end

    def block(self, b):
        lit, at = self.literals(b)
        out = self.out
        count = b[at]
        at += 1
        if count > 254:
            count = (b[at] | b[at + 1] << 8) + 0x7F00
            at += 2
        elif count > 127:
            count = (count - 128 << 8) + b[at]
            at += 1
        if not count:
            self.add(lit)
            return
        modes = b[at]
        at += 1
        for i, (max_log, most, usual, log) in enumerate(TABLES):
            mode = modes >> 6 - i * 2 & 3
            if mode == 0:
                table = _fse_table(usual, log), log
            elif mode == 1:
                if b[at] > most:
                    raise CorruptStream("a Zstandard code is out of range")
                table = [(b[at], 0, 0)], 0
                at += 1
            elif mode == 2:
                counts, log, at = _fse_counts(b, at, max_log, most)
                table = _fse_table(counts, log), log
            else:
                table = self.tables[i]
                if table is None:
                    raise CorruptStream("a Zstandard block has no table")
            self.tables[i] = table
        bits = _Back(b[at:])
        read = bits.read
        (ll, ll_log), (of, of_log), (ml, ml_log) = self.tables
        l, o, m = read(ll_log), read(of_log), read(ml_log)
        used = 0
        rep = self.offsets
        while True:
            lc, ln, lb = ll[l]
            oc, on, ob = of[o]
            mc, mn, mb = ml[m]
            far = (1 << oc) + read(oc)
            base, n = ML[mc]
            size = base + read(n)
            base, n = LL[lc]
            run = base + read(n)
            if far > 3:
                far -= 3
                rep[:] = far, rep[0], rep[1]
            else:
                which = far - 1 + (not run)
                if which:
                    far = rep[which] if which < 3 else rep[0] - 1
                    rep[:] = (far, rep[0], rep[1] if which > 1 else rep[2])
                else:
                    far = rep[0]
            if used + run > len(lit):
                raise CorruptStream("Zstandard literals run past the end")
            self.add(lit[used:used + run])
            used += run
            if len(out) + size > self.limit:
                raise CorruptStream("Zstandard output is too long")
            _copy_match(out, far, size)
            count -= 1
            if not count:
                break
            l = lb + read(ln)
            m = mb + read(mn)
            o = ob + read(on)
        if bits.pos:
            raise CorruptStream("a Zstandard sequence stream is damaged")
        self.add(lit[used:])

    def add(self, data):
        if len(self.out) + len(data) > self.limit:
            raise CorruptStream("Zstandard output is too long")
        self.out += data


def _decompress_py(data, limit):
    data = bytes(data)
    try:
        if int.from_bytes(data[:4], "little") != MAGIC:
            raise CorruptStream("not a Zstandard frame")
        head = data[4]
        single = head >> 5 & 1
        named = (0, 1, 2, 4)[head & 3]
        at = 5 + (not single)
        if int.from_bytes(data[at:at + named], "little"):
            raise CorruptStream("the Zstandard frame needs a dictionary")
        at += named + (single, 2, 4, 8)[head >> 6]
        frame = _Frame(limit)
        while True:
            if at + 3 > len(data):
                raise CorruptStream("the Zstandard data is cut short")
            b = int.from_bytes(data[at:at + 3], "little")
            at += 3
            kind, size = b >> 1 & 3, b >> 3
            if kind == 3 or size > BLOCK_MAX:
                raise CorruptStream("a Zstandard block is damaged")
            took = 1 if kind == 1 else size
            if at + took > len(data):
                raise CorruptStream("the Zstandard data is cut short")
            if kind == 2:
                frame.block(data[at:at + took])
            else:
                frame.add(data[at:at + took] * (size if kind else 1))
            at += took
            if b & 1:
                return bytes(frame.out)
    except IndexError:
        raise CorruptStream("the Zstandard data is damaged")
