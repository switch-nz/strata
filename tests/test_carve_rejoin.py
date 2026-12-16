"""Rejoining JPEGs, GIFs and PDFs split across gaps in unallocated space.

None of the three carries a checksum over its data, so a split is accepted
only on what the format itself pins down: a JPEG's compressed data must
decode to its end marker exactly when its last block ends, a GIF's blocks
and LZW codes must come to exactly its pixel count, and a PDF's objects
must be where its cross-reference table says. For JPEGs and GIFs, whose
data could run on through a gap of other pictures, the gap must also be
plainly not image data at both ends. PDF and GIF rejoins are reported as
confirmed; JPEG rejoins only as checked by decoding, since another photo's
data from the same camera can decode in place of a lost block. The tests
here check what is rejoined, what is refused, and that nothing is
rejoined wrongly in these layouts."""

import os
import random
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import carve, gifscan, jpegscan                       # noqa: E402
import imagebuild_rejoin as build                                 # noqa: E402
import test_carve_pdf as pdfbuild                                 # noqa: E402

S = 512


class FakeSource:

    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read_at(self, pos, n):
        if pos < 0 or pos >= self.size:
            return b""
        return self.data[pos:pos + n]


def _noise(n, seed):
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(n))


def _pointers(n, first=5000):
    """What ext2 puts in an indirect block: little-endian block numbers,
    then zeros."""
    count = n // 8
    return b"".join(struct.pack("<I", first + i) for i in range(count)) + \
        bytes(n - 4 * count)


def _text(n):
    line = b"The quick brown fox jumps over the lazy dog. 0123456789\n"
    return (line * (n // len(line) + 1))[:n]


def _split(blob, cuts, gaps, lead=2, tail=None):
    """blob laid out from sector lead with gaps[i] inserted before sector
    cuts[i] of it; returns (image, offset of blob)."""
    data, prev = _noise(lead * S, 99), 0
    for c, g in zip(cuts, gaps):
        data += blob[prev:c * S] + g
        prev = c * S
    data += blob[prev:]
    data += tail if tail is not None else bytes(8 * S)
    return data, lead * S


def _only(hits, ext):
    hits = [h for h in hits if h["ext"] == ext]
    return hits


def _rebuild(data, h):
    if "fragments" not in h:
        return data[h["offset"]:h["offset"] + h["length"]]
    return b"".join(data[o:o + n] for o, n in h["fragments"])


def _carve(data, ext, **kw):
    return [h for h in carve.carve(FakeSource(data), extensions=[ext],
                                   alignment=S, **kw) if h["ext"] == ext]


class JpegScan(unittest.TestCase):

    def test_a_whole_jpeg_decodes_to_its_end_marker(self):
        for kw in ({}, {"restart": 4}, {"gray": True}, {"app_bytes": 3000}):
            j = build.jpeg(**kw)
            scan = jpegscan.parse(j)
            self.assertIsNotNone(scan, kw)
            self.assertEqual(jpegscan.run(j, scan, scan.initial())[:2],
                             (jpegscan.END, len(j)), kw)

    def test_a_cut_short_jpeg_runs_out(self):
        j = build.jpeg()
        scan = jpegscan.parse(j)
        self.assertEqual(jpegscan.run(j[:20000], scan, scan.initial())[0],
                         jpegscan.SHORT)

    def test_unrelated_data_in_the_middle_does_not_decode(self):
        j = build.jpeg(seed=2)
        bad = j[:10 * S] + _noise(S, 3) + j[10 * S:]
        scan = jpegscan.parse(bad)
        self.assertEqual(jpegscan.run(bad, scan, scan.initial())[0],
                         jpegscan.ERROR)

    def test_a_missing_sector_does_not_decode(self):
        # The decoder finds its place again after a skip, but the picture
        # then has too few blocks for its end marker.
        j = build.jpeg(seed=3)
        bad = j[:10 * S] + j[11 * S:]
        scan = jpegscan.parse(bad)
        self.assertNotEqual(jpegscan.run(bad, scan, scan.initial())[0],
                            jpegscan.END)

    def test_restart_markers_out_of_sequence_do_not_decode(self):
        j = bytearray(build.jpeg(restart=4))
        at = j.index(b"\xff\xd1", jpegscan.parse(bytes(j)).start)
        j[at + 1] = 0xD3
        scan = jpegscan.parse(bytes(j))
        self.assertEqual(jpegscan.run(bytes(j), scan, scan.initial())[0],
                         jpegscan.ERROR)

    def test_progressive_files_are_not_followed(self):
        j = bytearray(build.jpeg())
        j[j.index(b"\xff\xc0") + 1] = 0xC2
        self.assertIsNone(jpegscan.parse(bytes(j)))

    def test_a_scan_of_some_components_is_not_followed(self):
        j = build.jpeg()
        at = j.index(b"\xff\xda")
        one = j[:at] + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" + \
            j[at + 14:]
        self.assertIsNone(jpegscan.parse(one))


class GifScan(unittest.TestCase):

    def test_a_whole_gif_checks_out(self):
        for kw in ({}, {"frames": 3}, {"colours": 4}):
            g = build.gif(**kw)
            self.assertEqual(gifscan.check(g), (gifscan.END, len(g)), kw)

    def test_a_cut_short_gif_runs_out(self):
        g = build.gif()
        self.assertEqual(gifscan.check(g[:5000])[0], gifscan.SHORT)

    def test_unrelated_data_in_the_middle_does_not_check_out(self):
        g = build.gif(seed=4)
        for at in (2, 5, 9):
            bad = g[:at * S] + _noise(S, at) + g[at * S:]
            self.assertNotEqual(gifscan.check(bad)[0], gifscan.END, at)

    def test_a_missing_sector_does_not_check_out(self):
        g = build.gif(seed=5)
        for at in (2, 5, 9):
            bad = g[:at * S] + g[(at + 1) * S:]
            self.assertNotEqual(gifscan.check(bad)[0], gifscan.END, at)


class JpegRejoin(unittest.TestCase):

    def test_an_indirect_block_is_taken_out(self):
        # DFTT test 2's layout: ext2 put a block of block numbers after the
        # file's first 12 KiB.
        j = build.jpeg(seed=10)
        data, at = _split(j, [24], [_pointers(1024)])
        [h] = _carve(data, "jpg")
        self.assertEqual(h["offset"], at)
        self.assertEqual(h["split_by"], "jpeg_decode")
        # Checked by decoding, but a JPEG has no checksum to confirm it:
        # never reported as confirmed (see carve._OPEN_RESOLVERS).
        self.assertNotIn("verified_by", h)
        self.assertEqual(h["gaps"], [{"offset": at + 24 * S,
                                      "length": 1024}])
        self.assertEqual(_rebuild(data, h), j)

    def test_two_gaps_of_zeros_and_text(self):
        j = build.jpeg(seed=11, restart=8)
        data, at = _split(j, [20, 60], [bytes(3 * S), _text(5 * S)])
        [h] = _carve(data, "jpg")
        self.assertEqual(len(h["fragments"]), 3)
        self.assertEqual(_rebuild(data, h), j)
        self.assertEqual(h["length"], len(j) + 8 * S)

    def test_a_gap_of_another_photo_is_not_rejoined(self):
        # Other compressed image data cannot be told from this photo's by
        # looking at it, so where it starts and ends is a guess: refused,
        # and the hit is left as the carver sized it before.
        j = build.jpeg(seed=12)
        other = build.jpeg(seed=13)[2048:2048 + 6 * S]
        data, at = _split(j, [30], [other])
        hits = _carve(data, "jpg")
        self.assertTrue(hits)
        self.assertFalse([h for h in hits if "fragments" in h])

    def test_a_gap_of_random_data_is_not_rejoined(self):
        j = build.jpeg(seed=14)
        data, at = _split(j, [30], [_noise(4 * S, 15)])
        self.assertFalse([h for h in _carve(data, "jpg")
                          if "fragments" in h])

    def test_a_contiguous_jpeg_is_not_split(self):
        j = build.jpeg(seed=16)
        data, at = _split(j, [], [])
        [h] = _carve(data, "jpg")
        self.assertNotIn("fragments", h)
        self.assertEqual(h["length"], len(j))

    def test_an_allocated_gap_is_confirmed_by_decoding(self):
        j = build.jpeg(seed=17)
        data, at = _split(j, [40], [_noise(3 * S, 18)])
        gap = [at + 40 * S, at + 43 * S]
        [h] = _carve(data, "jpg", exclude=[gap])
        self.assertEqual(h["split_by"], "allocated_extent")
        self.assertNotIn("verified_by", h)
        self.assertEqual(_rebuild(data, h), j)

    def test_a_photo_whose_end_is_gone_stays_partial(self):
        j = build.jpeg(seed=19)
        data = _noise(2 * S, 1) + j[:30 * S] + bytes(40 * S)
        [h] = _carve(data, "jpg")
        self.assertEqual(h["method"], "partial")
        self.assertNotIn("fragments", h)


class GifRejoin(unittest.TestCase):

    def test_an_indirect_block_is_taken_out(self):
        g = build.gif(seed=20)
        data, at = _split(g, [12], [_pointers(1024)])
        [h] = _carve(data, "gif")
        self.assertEqual(h["verified_by"], "gif_lzw")
        self.assertEqual(_rebuild(data, h), g)

    def test_gaps_in_an_animation(self):
        g = build.gif(seed=21, frames=3)
        data, at = _split(g, [10, 50], [bytes(2 * S), _text(S)])
        [h] = _carve(data, "gif")
        self.assertEqual(len(h["fragments"]), 3)
        self.assertEqual(_rebuild(data, h), g)

    def test_a_gap_of_random_data_is_not_rejoined(self):
        g = build.gif(seed=22)
        data, at = _split(g, [12], [_noise(2 * S, 23)])
        self.assertFalse([h for h in _carve(data, "gif")
                          if "fragments" in h])


class PdfRejoin(unittest.TestCase):

    def test_a_gap_found_by_the_cross_reference_table(self):
        pdf, offs = pdfbuild._sample(seed=3)
        data, at = _split(pdf, [5], [_noise(2 * S, 4)])
        [h] = _carve(data, "pdf")
        self.assertEqual(h["verified_by"], "pdf_xref")
        self.assertEqual(_rebuild(data, h), pdf)

    def test_an_unconfirmed_pdf_is_left_as_carved(self):
        pdf, offs = pdfbuild._sample(seed=5)
        bad = pdf.replace(b"%010d" % offs[2], b"%010d" % (offs[2] + 1))
        data, at = _split(bad, [], [])
        [h] = _carve(data, "pdf")
        self.assertNotIn("fragments", h)
        self.assertNotIn("verified_by", h)


class RejoinNeverWrong(unittest.TestCase):
    """Photos cut at random sectors with gaps of every kind between the
    pieces -- zeros, text, block numbers, random data, another photo. Many
    cannot be rejoined; none may be rejoined wrongly."""

    def _trials(self, ext, make, count, seed):
        rng = random.Random(seed)
        rejoined = 0
        for trial in range(count):
            blob = make(trial)
            sectors = len(blob) // S
            cuts = sorted(rng.sample(range(2, sectors - 1),
                                     rng.randint(1, 3)))
            gaps = []
            for _ in cuts:
                n = rng.randint(1, 8) * S
                kind = rng.choice(["zeros", "text", "pointers", "noise",
                                   "same"])
                if kind == "zeros":
                    gaps.append(bytes(n))
                elif kind == "text":
                    gaps.append(_text(n))
                elif kind == "pointers":
                    gaps.append(_pointers(n))
                elif kind == "noise":
                    gaps.append(_noise(n, trial))
                else:
                    other = make(trial + 1000)
                    o = rng.randrange(0, max(1, len(other) - n)) // S * S
                    gaps.append(other[o:o + n])
            data, at = _split(blob, cuts, gaps)
            for h in _carve(data, ext):
                if "fragments" in h and h["offset"] == at:
                    self.assertEqual(_rebuild(data, h), blob,
                                     (trial, cuts))
                    rejoined += 1
        return rejoined

    def test_random_jpeg_splits(self):
        got = self._trials(
            "jpg", lambda i: build.jpeg(seed=i, restart=(i % 3) * 4,
                                        gray=i % 4 == 0), 40, 66)
        self.assertGreater(got, 8)

    def test_random_gif_splits(self):
        got = self._trials("gif", lambda i: build.gif(seed=i,
                                                      frames=1 + i % 2),
                           40, 67)
        self.assertGreater(got, 8)


if __name__ == "__main__":
    unittest.main()
