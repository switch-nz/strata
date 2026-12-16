"""Small real JPEGs and GIFs for the rejoining tests, built with the standard
library only.

The JPEG is a genuine baseline JPEG: its blocks are random coefficients,
Huffman-coded with the tables written in its own headers, so any decoder
reads it (as noise). The GIF is a genuine GIF whose pixels are LZW-coded the
way GIF encoders do it."""

import random
import struct


class _Bits:

    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value, length):
        for i in range(length - 1, -1, -1):
            self.acc = (self.acc << 1) | ((value >> i) & 1)
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                if self.acc == 0xFF:
                    self.out.append(0)
                self.acc = self.n = 0

    def flush(self):
        if self.n:
            self.put((1 << (8 - self.n)) - 1, 8 - self.n)


def _seg(marker, body):
    return bytes([0xFF, marker]) + struct.pack(">H", len(body) + 2) + body


# Code lengths chosen so every symbol a baseline file can use has a code:
# the 12 DC sizes at 4 bits, the 162 AC symbols at 8 bits.
_DC_SYMS = list(range(12))
_AC_SYMS = [0x00, 0xF0] + [(r << 4) | s for r in range(16)
                            for s in range(1, 11)]


def _codes(length, symbols):
    return dict((s, (i, length)) for i, s in enumerate(symbols))


_DC_CODES = _codes(4, _DC_SYMS)
_AC_CODES = _codes(8, _AC_SYMS)


def _dht(cls, ident, length, symbols):
    counts = [0] * 16
    counts[length - 1] = len(symbols)
    return bytes([(cls << 4) | ident]) + bytes(counts) + bytes(symbols)


def _magnitude(v):
    s = abs(v).bit_length()
    return s, (v if v >= 0 else v + (1 << s) - 1)


def jpeg(width=256, height=192, seed=1, restart=0, density=0.3, gray=False,
         app_bytes=0):
    """A baseline JPEG (4:2:0 colour, or greyscale) of random blocks. With
    restart, a restart marker every that many MCUs. density is the share of
    non-zero AC coefficients, which sets how many bytes a block takes."""
    rng = random.Random(seed)
    if gray:
        comps = [(1, 1, 1)]
        mcus = -(-width // 8) * -(-height // 8)
        blocks = [0]
    else:
        comps = [(1, 2, 2), (2, 1, 1), (3, 1, 1)]
        mcus = -(-width // 16) * -(-height // 16)
        blocks = [0, 0, 0, 0, 1, 2]
    out = b"\xff\xd8"
    out += _seg(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
    if app_bytes:
        out += _seg(0xE1, b"Exif\x00\x00" + bytes(app_bytes))
    out += _seg(0xDB, b"\x00" + bytes(range(1, 65)))
    sof = struct.pack(">BHHB", 8, height, width, len(comps))
    for cid, h, v in comps:
        sof += bytes([cid, (h << 4) | v, 0])
    out += _seg(0xC0, sof)
    out += _seg(0xC4, _dht(0, 0, 4, _DC_SYMS) + _dht(1, 0, 8, _AC_SYMS))
    if restart:
        out += _seg(0xDD, struct.pack(">H", restart))
    sos = bytes([len(comps)])
    for cid, _, _ in comps:
        sos += bytes([cid, 0x00])
    out += _seg(0xDA, sos + b"\x00\x3f\x00")
    bits = _Bits()
    data = bytearray()
    rst = 0
    for m in range(mcus):
        if restart and m and m % restart == 0:
            bits.flush()
            data += bits.out + bytes([0xFF, 0xD0 + rst])
            bits.out = bytearray()
            rst = (rst + 1) & 7
        for _ in blocks:
            s, val = _magnitude(rng.randint(-200, 200))
            code, length = _DC_CODES[s]
            bits.put(code, length)
            bits.put(val, s)
            run = 0
            last = 63
            while last and rng.random() > density:
                last -= 1
            for k in range(1, last + 1):
                if rng.random() > density and k != last:
                    run += 1
                    continue
                while run > 15:
                    bits.put(*_AC_CODES[0xF0])
                    run -= 16
                v = rng.choice([-1, 1]) * rng.randint(1, 300)
                s, val = _magnitude(v)
                code, length = _AC_CODES[(run << 4) | s]
                bits.put(code, length)
                bits.put(val, s)
                run = 0
            if last < 63:
                bits.put(*_AC_CODES[0x00])
    bits.flush()
    data += bits.out
    return out + bytes(data) + b"\xff\xd9"


def _lzw(pixels, min_size):
    clear, eoi = 1 << min_size, (1 << min_size) + 1
    size, nxt = min_size + 1, eoi + 1
    table = dict((bytes([i]), i) for i in range(clear))
    codes = [(clear, size)]
    w = b""
    for p in pixels:
        wc = w + bytes([p])
        if wc in table:
            w = wc
            continue
        codes.append((table[w], size))
        if nxt < 4096:
            table[wc] = nxt
            nxt += 1
            if nxt > (1 << size) and size < 12:
                size += 1
        else:
            codes.append((clear, size))
            table = dict((bytes([i]), i) for i in range(clear))
            size, nxt = min_size + 1, eoi + 1
        w = bytes([p])
    codes.append((table[w], size))
    codes.append((eoi, size))
    acc = n = 0
    out = bytearray()
    for code, length in codes:
        acc |= code << n
        n += length
        while n >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            n -= 8
    if n:
        out.append(acc & 0xFF)
    return bytes(out)


def gif(width=200, height=150, seed=1, frames=1, colours=64):
    """A GIF of frames pictures of random-walk pixels (so LZW finds some
    runs to code), with a global colour table."""
    rng = random.Random(seed)
    bits = max(1, (colours - 1).bit_length())
    out = b"GIF89a" + struct.pack("<HHBBB", width, height,
                                  0x80 | 0x70 | (bits - 1), 0, 0)
    out += bytes(rng.getrandbits(8) for _ in range(3 * (1 << bits)))
    min_size = max(2, bits)
    for _ in range(frames):
        out += b"\x21\xf9\x04\x00\x0a\x00\x00\x00"
        out += b"\x2c" + struct.pack("<HHHHB", 0, 0, width, height, 0)
        px, v = bytearray(), 0
        for _ in range(width * height):
            if rng.random() < 0.3:
                v = rng.randrange(colours)
            px.append(v)
        data = _lzw(bytes(px), min_size)
        out += bytes([min_size])
        for i in range(0, len(data), 255):
            piece = data[i:i + 255]
            out += bytes([len(piece)]) + piece
        out += b"\x00"
    return out + b"\x3b"
