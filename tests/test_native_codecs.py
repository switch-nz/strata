"""Native sidecar decompression codecs and checksums vs their pure-Python
references (engine.native; source in native/src/codecs.rs).

Each codec is checked three ways on seeded inputs:

* valid streams built here, one instruction at a time, so every opcode and
  length form is reached (and the pure decoder is checked to give back what
  was encoded);
* the same streams damaged (bytes flipped, cut short, spliced), where the
  two must agree on refusing or on the bytes decoded;
* the public function (native with pure-Python fallback) gives exactly what
  the pure-Python function gives, including the exception class and text
  when the stream is refused.

When the sidecar is absent (CI's pure-Python job, STRATA_FORCE_PURE=1) only
the generator and self-test vector checks run. Standard library only.
"""

import os
import random
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lzfse_vectors as lzfse_vec                         # noqa: E402
from engine import decmpfs, lzfse, lzxpress, native, snappy, vhdx  # noqa: E402
from engine.fs import apfs, lznt1                          # noqa: E402

NATIVE = native.available()


# -- stream generators -----------------------------------------------------------

def _back(rng, have, most=None):
    """A distance 1..have (biased to short ones, which overlap)."""
    most = min(have, most or have)
    if rng.random() < 0.4:
        return rng.randint(1, min(most, 8))
    return rng.randint(1, most)


def _copy(out, dist, length):
    for _ in range(length):
        out.append(out[-dist])


def gen_lz4(rng, n_seq):
    out, s = bytearray(), bytearray()

    def ext(v):
        while v >= 255:
            s.append(255)
            v -= 255
        s.append(v)
    for k in range(n_seq):
        lit = bytes(rng.getrandbits(8) for _ in range(rng.choice(
            (0, 1, 3, 14, 15, 16, 40, 300))))
        last = k == n_seq - 1
        if not out and not lit:
            lit = b"x"
        ml = 0 if last else rng.choice((4, 5, 18, 19, 20, 100, 600))
        tok = (min(len(lit), 15) << 4) | (0 if last else min(ml - 4, 15))
        s.append(tok)
        if len(lit) >= 15:
            ext(len(lit) - 15)
        s += lit
        out += lit
        if last:
            break
        dist = _back(rng, len(out), 65535)
        s += struct.pack("<H", dist)
        if ml - 4 >= 15:
            ext(ml - 4 - 15)
        _copy(out, dist, ml)
    return bytes(s), bytes(out)


def _varint(v):
    b = bytearray()
    while True:
        if v < 0x80:
            b.append(v)
            return bytes(b)
        b.append((v & 0x7F) | 0x80)
        v >>= 7


def gen_snappy(rng, n_ops):
    out, s = bytearray(), bytearray()
    for _ in range(n_ops):
        if not out or rng.random() < 0.4:
            n = rng.choice((1, 2, 60, 61, 64, 300, 70000))
            lit = bytes(rng.getrandbits(8) for _ in range(min(n, 2000)))
            n = len(lit)
            if n <= 60:
                s.append((n - 1) << 2)
            else:
                extra = (n - 1).bit_length() + 7 >> 3
                s.append((59 + extra) << 2)
                s += (n - 1).to_bytes(extra, "little")
            s += lit
            out += lit
            continue
        kind = rng.choice((1, 2, 3))
        if kind == 1:
            length = rng.randint(4, 11)
            dist = _back(rng, len(out), 2047)
            s.append(1 | ((length - 4) << 2) | ((dist >> 8) << 5))
            s.append(dist & 0xFF)
        else:
            length = rng.randint(1, 64)
            dist = _back(rng, len(out), 65535 if kind == 2 else None)
            s.append(kind | ((length - 1) << 2))
            s += dist.to_bytes(2 if kind == 2 else 4, "little")
        _copy(out, dist, length)
    return _varint(len(out)) + bytes(s), bytes(out)


def gen_lzvn(rng, n_ops):
    """Every LZVN opcode class; ends with the end-of-stream marker."""
    out, s = bytearray(), bytearray()
    dist = 0
    for _ in range(n_ops):
        lits = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 3)))
        c = rng.choice(("sml_d", "med_d", "lrg_d", "pre_d", "sml_m", "lrg_m",
                        "sml_l", "lrg_l", "nop"))
        if c in ("pre_d", "sml_m", "lrg_m") and not dist:
            c = "sml_l"
        if c in ("sml_d", "med_d", "lrg_d") and not out and not lits:
            c = "lrg_l"
        if c == "nop":
            s.append(rng.choice((0x0E, 0x16)))
            continue
        if c in ("sml_l", "lrg_l"):
            n = rng.randint(1, 15) if c == "sml_l" else rng.randint(16, 271)
            lit = bytes(rng.getrandbits(8) for _ in range(n))
            s += bytes((0xE0 | n,)) if c == "sml_l" else bytes((0xE0, n - 16))
            s += lit
            out += lit
            continue
        if c == "sml_m":
            m = rng.randint(1, 15)
            s.append(0xF0 | m)
            _copy(out, dist, m)
            continue
        if c == "lrg_m":
            m = rng.randint(16, 271)
            s += bytes((0xF0, m - 16))
            _copy(out, dist, m)
            continue
        have = len(out) + len(lits)
        if c == "sml_d":
            m = rng.randint(3, 10)
            d = _back(rng, have, 2047)
            # op & 7 must not be 6 or 7 (those are pre_d / lrg_d)
            while (d >> 8) & 7 in (6, 7):
                d = _back(rng, have, 1535)
            op = (len(lits) << 6) | ((m - 3) << 3) | (d >> 8)
            if decmpfs._OPCODES[op] != c:
                continue                # that byte means something else
            s += bytes((op, d & 0xFF)) + lits
        elif c == "med_d":
            lits = lits[:3]
            m = rng.randint(3, 34)
            d = _back(rng, have, 16383)
            mm = m - 3
            low = (d << 2) | (mm & 3)
            s += bytes((0xA0 | (len(lits) << 3) | (mm >> 2), low & 0xFF,
                        low >> 8)) + lits
        elif c == "lrg_d":
            m = rng.randint(3, 10)
            d = _back(rng, have, 65535)
            op = (len(lits) << 6) | ((m - 3) << 3) | 7
            if decmpfs._OPCODES[op] != c:
                continue
            s += bytes((op, d & 0xFF, d >> 8)) + lits
        else:                                   # pre_d
            m = rng.randint(3, 10)
            op = (len(lits) << 6) | ((m - 3) << 3) | 6
            if decmpfs._OPCODES[op] != c:
                continue
            s.append(op)
            s += lits
            d = dist
        out += lits
        dist = d
        _copy(out, dist, m)
    s.append(0x06)
    return bytes(s), bytes(out)


def gen_lznt1(rng, n_chunks):
    s, out = bytearray(), bytearray()
    for _ in range(n_chunks):
        if rng.random() < 0.2:
            body = bytes(rng.getrandbits(8)
                         for _ in range(rng.randint(1, 4096)))
            s += struct.pack("<H", 0x3000 | (len(body) - 1)) + body
            out += body
            continue
        body, chunk = bytearray(), bytearray()
        target = rng.randint(1, 4096)
        while len(chunk) < target:
            flags, group = 0, bytearray()
            for bit in range(8):
                if len(chunk) >= target:
                    break
                pos = len(chunk)
                if not chunk or rng.random() < 0.5:
                    b = rng.getrandbits(8)
                    group.append(b)
                    chunk.append(b)
                    continue
                mask, shift = lznt1._split(pos - 1)
                d = _back(rng, pos, (0xFFFF >> shift) + 1)
                length = rng.randint(3, min(mask + 3, 3 + max(
                    0, target - pos), 300))
                group += struct.pack("<H", ((d - 1) << shift) | (length - 3))
                flags |= 1 << bit
                _copy(chunk, d, length)
            body.append(flags)
            body += group
        s += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
        out += chunk
    return bytes(s), bytes(out)


def gen_lzxpress(rng, total):
    """A LZXpress Huffman stream decoding to `total` bytes. Every symbol has
    a 9-bit code (the table is 256 bytes of 0x99; code == symbol), so the
    encoder only has to lay bits out as the decoder reads them: 16-bit
    little-endian words, most significant bit first, with the length escape
    bytes placed where the decoder's byte cursor is when it reads them."""
    s, out = bytearray(), bytearray()
    while len(out) < total:
        stop = min(total, len(out) + lzxpress.CHUNK)
        s += b"\x99" * 256
        bits = []                   # (value, width)
        raw = {}                    # words loaded -> bytes read there
        st = {"c": 0, "w": 2}

        def skip(k):
            st["c"] += k
            if 16 * st["w"] - st["c"] < 16:
                st["w"] += 1

        def put(v, k):
            if k:
                bits.append((v, k))
                skip(k)

        def rawb(b):
            raw.setdefault(st["w"], bytearray()).extend(b)
        while len(out) < stop:
            if not out or rng.random() < 0.5:
                b = rng.getrandbits(8)
                put(b, 9)
                out.append(b)
                continue
            dist = _back(rng, len(out), 65535)
            length = rng.choice((3, 4, 17, 18, 100, 300, 270, 3 + 15 + 255,
                                 70000, 3))
            offbits = dist.bit_length() - 1
            lf = length - 3
            put(256 + (offbits << 4) + min(lf, 15), 9)
            if lf >= 15:
                if lf - 15 < 255:
                    rawb(bytes((lf - 15,)))
                elif lf < 65536:
                    rawb(b"\xff" + struct.pack("<H", lf))
                else:
                    rawb(b"\xff\x00\x00" + struct.pack("<HH", lf & 0xFFFF,
                                                         lf >> 16))
            put(dist - (1 << offbits), offbits)
            _copy(out, dist, length)
        acc = n = 0
        for v, k in bits:
            acc = (acc << k) | v
            n += k
        acc <<= 16 * st["w"] - n
        words = [(acc >> (16 * (st["w"] - 1 - j))) & 0xFFFF
                 for j in range(st["w"])]
        for j, wv in enumerate(words):
            s += struct.pack("<H", wv)
            s += raw.get(j + 1, b"")
    return bytes(s), bytes(out[:total])


def damaged(rng, stream, count):
    """`count` damaged copies of a stream."""
    out = []
    for _ in range(count):
        d = bytearray(stream)
        how = rng.random()
        if how < 0.3 and d:
            d = d[:rng.randrange(len(d))]
        elif how < 0.8 and d:
            for _ in range(rng.randint(1, 4)):
                d[rng.randrange(len(d))] = rng.getrandbits(8)
        elif d:
            at = rng.randrange(len(d))
            d[at:at] = bytes(rng.getrandbits(8)
                             for _ in range(rng.randint(1, 8)))
        out.append(bytes(d))
    return out


# -- helpers ---------------------------------------------------------------------

def _outcome(fn, *args):
    try:
        return ("ok", fn(*args))
    except Exception as exc:                # noqa: BLE001 -- compared below
        return ("err", type(exc).__name__, str(exc))


class _Diff(unittest.TestCase):

    def agree(self, pure, nat, public, *args):
        """pure-Python vs native vs the public (dispatching) function."""
        want = _outcome(pure, *args)
        try:
            got = ("ok", nat(*args))
        except native.NativeError:
            got = ("err",)
        if want[0] != got[0]:
            self.fail("pure %r, native %s, args %r" % (
                want[1:] if want[0] == "err" else "ok", got[0],
                [len(a) if isinstance(a, bytes) else a for a in args]))
        if want[0] == "ok":
            self.assertEqual(want[1], got[1])
        self.assertEqual(_outcome(public, *args), want)


# -- the generators themselves (run with or without the sidecar) ----------------

class Generators(unittest.TestCase):
    """The pure decoders read back what the generators above encode, so the
    differential tests below are fed real, valid streams."""

    def test_round_trips(self):
        rng = random.Random(1)
        for _ in range(8):
            s, want = gen_lz4(rng, 20)
            self.assertEqual(snappy._lz4_block_decompress_py(s, len(want)),
                             want)
            s, want = gen_snappy(rng, 30)
            self.assertEqual(snappy._snappy_decompress_py(s, len(want)), want)
            s, want = gen_lzvn(rng, 60)
            self.assertEqual(decmpfs._lzvn_decode_py(s, len(want)), want)
            s, want = gen_lznt1(rng, 2)
            self.assertEqual(lznt1._decompress_py(s), want)
        for total in (1, 5000, 70000):
            s, want = gen_lzxpress(rng, total)
            self.assertEqual(lzxpress._decompress_py(s, total), want)


class LzxpressHugeLength(unittest.TestCase):
    """A damaged length field can ask for a 4 GiB copy; only the bytes up to
    the expected size are made (pure and native alike)."""

    def test_four_gib_match_is_not_materialised(self):
        acc = (97 << 9) | (256 + 15)            # literal "a", then a match
        acc <<= 48 - 18                         # of distance 1, escaped length
        words = b"".join(struct.pack("<H", (acc >> (16 * (2 - j))) & 0xFFFF)
                         for j in range(3))
        stream = b"\x99" * 256 + words + b"\xff\x00\x00\xff\xff\xff\xff"
        self.assertEqual(lzxpress._decompress_py(stream, 10), b"a" * 10)
        self.assertEqual(lzxpress.decompress(stream, 10), b"a" * 10)


class SelftestVectors(unittest.TestCase):
    """The answers native/src/codecs.rs selftest() expects, from the pure
    side; a mismatch would disable the whole sidecar."""

    def test_vectors(self):
        self.assertEqual(vhdx._crc32c_py(b"123456789"), 0xE3069283)
        self.assertEqual(apfs._fletcher64_py(bytes(4096)), (1 << 64) - 1)
        self.assertEqual(apfs._fletcher64_py(
            bytes(8) + b"\x01\0\0\0\x02\0\0\0"), 0x00000004FFFFFFF8)
        self.assertEqual(snappy._snappy_decompress_py(
            b"\x09\x0cabcd\x05\x04", 64), b"abcdabcda")
        self.assertEqual(snappy._lz4_block_decompress_py(
            b"\x41abcd\x04\x00", 64), b"abcdabcda")
        self.assertEqual(decmpfs._lzvn_decode_py(b"\xe2ab\x00\x02\x06", 64),
                         b"ababa")
        self.assertEqual(lznt1._decompress_py(b"\x05\xb0\x08abc\x06\x20"),
                         b"abcabcabcabc")


# -- differential -----------------------------------------------------------------

@unittest.skipUnless(NATIVE, "native sidecar not available")
class Lz4AndSnappy(_Diff):

    def test_lz4(self):
        rng = random.Random(0x1A4)
        for _ in range(40):
            s, want = gen_lz4(rng, rng.randint(1, 30))
            for limit in (len(want), len(want) - 1, len(want) + 100, 0):
                self.agree(snappy._lz4_block_decompress_py,
                           native.lz4_block_decompress,
                           snappy.lz4_block_decompress, s, limit)
            for d in damaged(rng, s, 15):
                self.agree(snappy._lz4_block_decompress_py,
                           native.lz4_block_decompress,
                           snappy.lz4_block_decompress, d, 1 << 20)
        for limit in (0, 1, 1 << 20):
            self.agree(snappy._lz4_block_decompress_py,
                       native.lz4_block_decompress,
                       snappy.lz4_block_decompress, b"", limit)

    def test_snappy(self):
        rng = random.Random(0x5A)
        for _ in range(40):
            s, want = gen_snappy(rng, rng.randint(1, 40))
            for limit in (len(want), len(want) - 1, 1 << 20):
                self.agree(snappy._snappy_decompress_py,
                           native.snappy_decompress,
                           snappy.snappy_decompress, s, limit)
            for d in damaged(rng, s, 15):
                self.agree(snappy._snappy_decompress_py,
                           native.snappy_decompress,
                           snappy.snappy_decompress, d, 1 << 20)
        for s in (b"", b"\x00", b"\x80" * 6, b"\x05", b"\x01\x00a"):
            self.agree(snappy._snappy_decompress_py, native.snappy_decompress,
                       snappy.snappy_decompress, s, 100)


@unittest.skipUnless(NATIVE, "native sidecar not available")
class Lzvn(_Diff):

    def test_lzvn(self):
        rng = random.Random(0x1F)
        for _ in range(40):
            s, want = gen_lzvn(rng, rng.randint(1, 80))
            for size in (len(want), len(want) + 10, len(want) // 2, 0):
                self.agree(decmpfs._lzvn_decode_py, native.lzvn_decode,
                           decmpfs.lzvn_decode, s, size)
            for d in damaged(rng, s, 20):
                self.agree(decmpfs._lzvn_decode_py, native.lzvn_decode,
                           decmpfs.lzvn_decode, d, len(want))

    def test_every_single_opcode(self):
        for op in range(256):
            for tail in (b"", b"\x01", b"\x01\x00", b"abcdefgh" * 40):
                s = b"\xe4abcd" + bytes((op,)) + tail
                self.agree(decmpfs._lzvn_decode_py, native.lzvn_decode,
                           decmpfs.lzvn_decode, s, 64)


@unittest.skipUnless(NATIVE, "native sidecar not available")
class Lznt1(_Diff):

    def test_lznt1(self):
        rng = random.Random(0x17)
        for _ in range(20):
            s, want = gen_lznt1(rng, rng.randint(1, 4))
            for exp in (None, len(want), len(want) + 4096, len(want) // 3, 0):
                self.agree(lznt1._decompress_py, native.lznt1_decompress,
                           lznt1.decompress, s, exp)
            for d in damaged(rng, s, 15):
                for exp in (None, len(want)):
                    self.agree(lznt1._decompress_py, native.lznt1_decompress,
                               lznt1.decompress, d, exp)

    def test_noise(self):
        rng = random.Random(0x18)
        for _ in range(200):
            d = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 600)))
            self.agree(lznt1._decompress_py, native.lznt1_decompress,
                       lznt1.decompress, d, None)


@unittest.skipUnless(NATIVE, "native sidecar not available")
class Lzxpress(_Diff):

    def test_lzxpress(self):
        rng = random.Random(0x58)
        for total in (1, 2, 300, 4000, 65536, 65537, 140000):
            s, want = gen_lzxpress(rng, total)
            self.agree(lzxpress._decompress_py, native.lzxpress_decompress,
                       lzxpress.decompress, s, total)
            for d in damaged(rng, s, 6 if total > 60000 else 25):
                self.agree(lzxpress._decompress_py,
                           native.lzxpress_decompress, lzxpress.decompress,
                           d, total)
        # A cut-short output, and nothing asked for at all.
        s, want = gen_lzxpress(rng, 5000)
        for exp in (4000, 1, 0):
            self.agree(lzxpress._decompress_py, native.lzxpress_decompress,
                       lzxpress.decompress, s, exp)

    def test_bad_tables(self):
        rng = random.Random(0x59)
        for _ in range(40):
            table = bytes(rng.getrandbits(8) for _ in range(256))
            body = bytes(rng.getrandbits(8) for _ in range(64))
            self.agree(lzxpress._decompress_py, native.lzxpress_decompress,
                       lzxpress.decompress, table + body, 50)


@unittest.skipUnless(NATIVE, "native sidecar not available")
class Lzfse(_Diff):

    def streams(self):
        return [lzfse_vec.V2, lzfse_vec.LZVN, lzfse_vec.RAW, lzfse_vec.CHAIN,
                lzfse_vec.SECTORS]

    def test_reference_streams(self):
        rng = random.Random(0xF5E)
        for vec in self.streams():
            stream = lzfse_vec.unpack(vec)[0]
            for max_size in (1 << 30, 100, 0):
                self.agree(lzfse._decode_py, native.lzfse_decode,
                           lzfse.decode, stream, max_size)
            for d in damaged(rng, stream, 60):
                self.agree(lzfse._decode_py, native.lzfse_decode,
                           lzfse.decode, d, 1 << 30)

    def test_v1_block(self):
        # The bvx2 vector's block with its tables written out in full (bvx1),
        # as tests/test_lzfse.py builds it.
        stream, _plain = lzfse_vec.unpack(lzfse_vec.V2)
        h, size = lzfse._unpack_v2(stream, 0)
        payload = stream[size:size + h["n_literal_payload"]
                         + h["n_lmd_payload"]]
        head = b"bvx1" + struct.pack(
            "<IIIIIIi4HiHHH", h["n_raw"],
            len(payload), h["n_literals"], h["n_matches"],
            h["n_literal_payload"], h["n_lmd_payload"], h["literal_bits"],
            *(h["literal_state"] + [h["lmd_bits"], h["l_state"],
                                    h["m_state"], h["d_state"]]))
        head += struct.pack("<%dH" % (20 + 20 + 64 + 256),
                            *(h["l_freq"] + h["m_freq"] + h["d_freq"]
                              + h["literal_freq"]))
        stream = head + payload + b"bvx$"
        rng = random.Random(0xF51)
        self.agree(lzfse._decode_py, native.lzfse_decode, lzfse.decode,
                   stream, 1 << 30)
        for d in damaged(rng, stream, 40):
            self.agree(lzfse._decode_py, native.lzfse_decode, lzfse.decode,
                       d, 1 << 30)

    def test_lzvn_and_raw_blocks_built_here(self):
        rng = random.Random(0xF52)
        for _ in range(20):
            s, want = gen_lzvn(rng, 40)
            stream = (b"bvxn" + struct.pack("<II", len(want), len(s)) + s
                      + b"bvx-" + struct.pack("<I", 5) + b"hello" + b"bvx$")
            self.agree(lzfse._decode_py, native.lzfse_decode, lzfse.decode,
                       stream, 1 << 30)
            for d in damaged(rng, stream, 10):
                self.agree(lzfse._decode_py, native.lzfse_decode,
                           lzfse.decode, d, 1 << 30)


@unittest.skipUnless(NATIVE, "native sidecar not available")
class Checksums(unittest.TestCase):

    def test_crc32c(self):
        rng = random.Random(0xC3C)
        for n in list(range(0, 40)) + [4095, 4096, 65536, 100003]:
            data = bytes(rng.getrandbits(8) for _ in range(n))
            seed = rng.choice((0, 0xFFFFFFFF, rng.getrandbits(32)))
            self.assertEqual(native.crc32c(data, seed),
                             vhdx._crc32c_py(data, seed))
            self.assertEqual(vhdx.crc32c(bytearray(data)),
                             vhdx._crc32c_py(data))

    def test_fletcher64(self):
        rng = random.Random(0xF64)
        for n in list(range(0, 24)) + [4095, 4096, 16384, 65536]:
            for fill in ("random", "ones"):
                data = (b"\xff" * n if fill == "ones" else
                        bytes(rng.getrandbits(8) for _ in range(n)))
                self.assertEqual(native.fletcher64(data),
                                 apfs._fletcher64_py(data))
                self.assertEqual(apfs.fletcher64(data),
                                 apfs._fletcher64_py(data))


if __name__ == "__main__":
    unittest.main()
