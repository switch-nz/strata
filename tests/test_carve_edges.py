"""Fragmented files the plain gap search cannot place: two breaks inside one
PNG chunk or ZIP member, a break inside a ZIP's central directory, and a gap
that holds another file of the same type. Each is rejoined only when the
file's own checks bear it out; none may be rejoined wrongly."""

import io
import os
import random
import struct
import sys
import unittest
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import carve, carvegap                               # noqa: E402
import test_carve_pdf as pdfbuild                                # noqa: E402

S = 512


class FakeSource:

    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read_at(self, pos, n):
        return self.data[pos:pos + n]


def _noise(n, seed):
    return bytes(random.Random(seed).getrandbits(8) for _ in range(n))


def _words(n, seed):
    rng = random.Random(seed)
    words = [b"sector", b"volume", b"carve", b"the", b"file", b"record"]
    return b"".join(rng.choice(words) + b" %d " % rng.randrange(1000)
                    for _ in range(n // 6))[:n]


def _chunk(kind, body):
    return (struct.pack(">I", len(body)) + kind + body +
            struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))


def _png(seed=1, width=80, height=80, chunk=8192, same_rows=0, note=None):
    """A real RGB PNG of noise, so its image data inflates to its size.
    PNGs that share same_rows and seed // 100 start with the same rows."""
    shared = random.Random(seed // 100)
    rng = random.Random(seed)
    rows = [b"\x00" + bytes((shared if y < same_rows else rng).getrandbits(8)
                            for _ in range(width * 3)) for y in range(height)]
    z = zlib.compressobj()
    z = z.compress(b"".join(rows[:same_rows])) + z.flush(zlib.Z_SYNC_FLUSH) \
        + z.compress(b"".join(rows[same_rows:])) + z.flush()
    out = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(
        ">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    if note:
        out += _chunk(b"tEXt", b"Comment\x00" + note)
    for i in range(0, len(z), chunk):
        out += _chunk(b"IDAT", z[i:i + chunk])
    return out + _chunk(b"IEND", b"")


def _zip(members, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, body in members:
            z.writestr(zipfile.ZipInfo(name), body, method)
    return buf.getvalue()


def _document(seed, count=4, size=30000, method=zipfile.ZIP_DEFLATED):
    return _zip([("part%d-%d.xml" % (seed, i), _words(size, seed * 50 + i))
                 for i in range(count)], method)


def _pad(blob):
    return blob + bytes(-len(blob) % S)


def _image(blob, breaks):
    """blob with each (sector, bytes) of breaks put in before that sector of
    it, two sectors of noise in front: (data, where blob starts)."""
    data, prev = _noise(2 * S, 9), 0
    for sector, gap in breaks:
        data += blob[prev:sector * S] + gap
        prev = sector * S
    return data + _pad(blob[prev:]) + bytes(4 * S), 2 * S


def _carve(data, ext):
    return [h for h in carve.carve(FakeSource(data), extensions=[ext])
            if h["ext"] == ext]


def _bytes(data, h):
    return b"".join(data[o:o + n] for o, n in
                    h.get("fragments") or [[h["offset"], h["length"]]])


class Edges(unittest.TestCase):

    def _rejoined(self, blob, breaks, ext, check):
        data, at = _image(blob, breaks)
        hits = _carve(data, ext)
        [h] = [h for h in hits if h["offset"] == at]
        self.assertEqual(h.get("verified_by"), check, h)
        self.assertEqual(_bytes(data, h), blob)
        return data, at, hits


class TwoBreaksInOnePart(Edges):

    def test_png_chunk(self):
        self._rejoined(_png(chunk=1 << 20), [(4, _noise(3 * S, 1)),
                                            (20, _noise(5 * S, 2))],
                       "png", "png_crc")

    def test_png_chunk_with_text_gaps(self):
        # Every four letters of text look like a chunk type.
        self._rejoined(_png(chunk=1 << 20), [(4, _words(30 * S, 1)),
                                            (9, _words(40 * S, 2))],
                       "png", "png_crc")

    def test_png_with_a_break_in_the_chunk_header_and_one_after(self):
        # A comment sized so that the IDAT's length ends sector 1.
        png = _png(chunk=1 << 20, note=b"n" * (2 * S - 4 - 33 - 12 - 8))
        self.assertEqual(png[2 * S:2 * S + 4], b"IDAT")
        self._rejoined(png, [(2, _noise(3 * S, 1)), (12, _noise(S, 2))],
                       "png", "png_crc")

    def test_png_whose_image_data_does_not_inflate_is_left_alone(self):
        # The chunk CRCs of a rejoin agree, but the second check does not.
        body = _noise(9000, 4)
        png = _png()[:33] + _chunk(b"IDAT", body) + _chunk(b"IEND", b"")
        data, at = _image(png, [(4, _noise(S, 1)), (8, _noise(S, 2))])
        self.assertFalse(any("fragments" in h for h in _carve(data, "png")))

    def test_deflated_zip_member(self):
        z = _document(1, size=60000)
        self._rejoined(z, [(4, _noise(2 * S, 1)), (15, _noise(8 * S, 2))],
                       "zip", "zip_crc")

    def test_stored_zip_member(self):
        z = _document(2, size=8000, method=zipfile.ZIP_STORED)
        self._rejoined(z, [(3, _noise(2 * S, 1)), (9, _noise(4 * S, 2))],
                       "zip", "zip_crc")

    def test_two_breaks_and_then_another_elsewhere(self):
        z = _document(3, size=60000)
        self._rejoined(z, [(4, _noise(2 * S, 1)), (15, _noise(3 * S, 2)),
                           (45, _noise(S, 3))], "zip", "zip_crc")


class CrcPairs(unittest.TestCase):

    def test_both_ways_of_working_find_the_two_breaks(self):
        rng = random.Random(5)
        for short in (0, carvegap.PAIR_SHORT):
            old, carvegap.PAIR_SHORT = carvegap.PAIR_SHORT, short
            try:
                for trial in range(6):
                    lo = rng.randrange(1200)
                    hi = lo + rng.randrange(3 * S, 60 * S)
                    whole = _noise(hi + 700, trial)
                    points = [x for x in range(0, hi + 1, S) if x >= lo]
                    e1, e2 = sorted(rng.sample(points, 2))
                    g1, g2 = rng.randint(1, 60) * S, rng.randint(1, 9) * S
                    data = whole[:e1] + _noise(g1, 50) + whole[e1:e2] + \
                        _noise(g2, 51) + whole[e2:]
                    self.assertEqual(list(carvegap.crc_two_breaks(
                        data, lo, points, g1 + g2, hi,
                        zlib.crc32(whole[lo:hi]), S, [10 ** 8])),
                        [(e1, g1, e2)])
            finally:
                carvegap.PAIR_SHORT = old


class ZipDirectory(Edges):

    def _many(self):
        z = _document(4, count=40, size=900)
        cd = z.find(b"PK\x01\x02")
        return z, cd // S + 1, (len(z) - 22) // S

    def test_every_place_the_directory_can_break(self):
        z, first, last = self._many()
        self.assertGreater(last - first, 3)
        for sector in range(first, last + 1):
            self._rejoined(z, [(sector, _noise(3 * S, sector))], "zip",
                           "zip_crc")

    def test_a_break_in_a_member_as_well(self):
        z, first, _ = self._many()
        self._rejoined(z, [(5, _noise(2 * S, 1)),
                           (first + 1, _noise(4 * S, 2))], "zip", "zip_crc")

    def test_a_directory_that_disagrees_with_a_member_is_not_mended(self):
        z, first, _ = self._many()
        bad = bytearray(z)
        at = z.find(b"part4-7.xml", z.find(b"PK\x01\x02"))
        bad[at] ^= 1                    # a name no CRC covers
        data, at = _image(bytes(bad), [(first + 1, _noise(S, 1))])
        self.assertFalse(any("fragments" in h for h in _carve(data, "zip")))


class SameTypeInTheGap(Edges):

    def _around(self, ext, check, blob, other, sector):
        data, at, hits = self._rejoined(blob, [(sector, _pad(other))], ext,
                                        check)
        # The file in the gap is listed too, whole.
        [inner] = [h for h in hits if h["offset"] == at + sector * S]
        self.assertEqual(_bytes(data, inner), other)

    def test_png(self):
        self._around("png", "png_crc", _png(1), _png(2), 7)

    def test_zip(self):
        self._around("zip", "zip_crc", _document(5), _document(6), 7)

    def test_pdf(self):
        self._around("pdf", "pdf_xref", pdfbuild._sample(seed=3)[0],
                     pdfbuild._sample(seed=4, streams=(1900, 4000))[0], 5)

    def test_two_files_of_one_type_in_turns(self):
        a, b = _png(3), _png(4)
        data = a[:6 * S] + b[:9 * S] + _pad(a[6 * S:]) + _pad(b[9 * S:])
        self.assertEqual([_bytes(data, h) for h in _carve(data, "png")],
                         [a, b])

    def test_a_png_that_begins_like_the_next_does_not_take_its_end(self):
        a = _png(101, same_rows=60)
        b = _png(102, same_rows=60)
        self.assertEqual(a[:20 * S], b[:20 * S])
        for cut in (3, 12, 20):
            data = a[:cut * S] + _pad(b) + bytes(S)
            hits = _carve(data, "png")
            self.assertEqual([_bytes(data, h) for h in hits
                              if h["bounded"]], [b])

    def test_a_zip_with_no_directory_left_does_not_hide_the_next(self):
        a, b = _document(7), _document(8)
        data = a[:9 * S] + _pad(b)
        self.assertEqual([_bytes(data, h) for h in _carve(data, "zip")], [b])

    def test_a_zip_stored_in_a_zip_does_not_end_it(self):
        z = _zip([("a.txt", _words(3000, 1)), ("inner.zip", _document(9)),
                  ("b.txt", _words(3000, 2))], zipfile.ZIP_STORED)
        self.assertEqual([_bytes(z, h) for h in _carve(z, "zip")], [z])

    def test_an_older_version_of_a_document_is_kept_apart(self):
        # Same first members, and a last one that differs from the middle on.
        same = [("a.xml", _words(1300, 1)), ("b.xml", _noise(3000, 2))]
        body = _words(30000, 3)
        a = _zip(same + [("c.xml", body)])
        b = _zip(same + [("c.xml", body[:15000] + _words(15300, 4))])
        for cut in range(2, len(a) // S, 3):
            data = a[:cut * S] + _pad(b) + _pad(a[cut * S:])
            for h in _carve(data, "zip"):
                if h.get("verified_by"):
                    self.assertIn(_bytes(data, h), (a, b), cut)

    def test_pdfs_that_cannot_be_told_apart_are_not_confirmed(self):
        # Two PDFs laid out alike to the byte, the first part of each and
        # one ending: which start it belongs to cannot be known.
        a = pdfbuild._pdf([pdfbuild._flate(_noise(2000, 1)),
                           pdfbuild._flate(_noise(4000, 3))])[0]
        b = pdfbuild._pdf([pdfbuild._flate(_noise(2000, 2)),
                           pdfbuild._flate(_noise(4000, 3))])[0]
        data = a[:6 * S] + b[:6 * S] + _pad(a[6 * S:])
        self.assertFalse(any(h.get("verified_by")
                             for h in _carve(data, "pdf")))


class NeverWrong(unittest.TestCase):

    def test_random_arrangements(self):
        rng = random.Random(77)
        make = {"png": lambda i: _png(i, 50, 50,
                                      rng.choice([2000, 8192, 1 << 20])),
                "zip": lambda i: _document(i, rng.randint(2, 6), 9000),
                "pdf": lambda i: pdfbuild._sample(seed=i)[0]}
        whole = 0
        for trial in range(60):
            ext = ("png", "zip", "pdf")[trial % 3]
            a, b = make[ext](trial), make[ext](trial + 1000)
            ca = sorted(rng.sample(range(1, len(a) // S), 2))
            cb = rng.randrange(1, len(b) // S)
            data = a[:ca[0] * S] + b[:cb * S] + a[ca[0] * S:ca[1] * S] + \
                _noise(rng.randint(1, 5) * S, trial) + _pad(a[ca[1] * S:]) + \
                _pad(b[cb * S:])
            for h in _carve(data, ext):
                if h.get("split_by"):
                    self.assertIn(_bytes(data, h), (a, b), (trial, ca, cb))
                    whole += 1
        self.assertGreater(whole, 60)


if __name__ == "__main__":
    unittest.main()
