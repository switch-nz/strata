import io
import os
import random
import struct
import sys
import unittest
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import carve                                          # noqa: E402


class FakeSource:

    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read_at(self, pos, n):
        if pos < 0 or pos >= self.size:
            return b""
        return self.data[pos:pos + n]


TEST_SIG = carve.Signature("tst", "Test", b"HEAD", b"FOOT", strict=True,
                           max_size=1 << 20)


class ContiguousCarving(unittest.TestCase):

    def test_a_plain_header_to_footer_span_is_one_unfragmented_hit(self):
        data = b"X" * 100 + b"HEAD" + b"middle content" + b"FOOT" + b"Y" * 50
        src = FakeSource(data)
        hits = carve.carve(src, signatures=[TEST_SIG], alignment=1)
        self.assertEqual(len(hits), 1)
        h = hits[0]
        self.assertEqual(h["offset"], 100)
        self.assertEqual(h["method"], "footer")
        self.assertNotIn("fragments", h)
        self.assertNotIn("gap", h)
        self.assertEqual(data[h["offset"]:h["offset"] + h["length"]],
                         b"HEAD" + b"middle content" + b"FOOT")


class BifragmentGapCarving(unittest.TestCase):

    def _build(self, frag1, gap, frag2, prefix=b"", suffix=b""):
        header_and_frag1 = b"HEAD" + frag1
        gap_start = len(prefix) + len(header_and_frag1)
        gap_end = gap_start + len(gap)
        frag2_and_footer = frag2 + b"FOOT"
        data = prefix + header_and_frag1 + gap + frag2_and_footer + suffix
        return data, gap_start, gap_end

    def test_a_single_allocated_gap_splits_the_hit_into_two_fragments(self):
        data, gap_start, gap_end = self._build(
            b"first fragment content", b"UNRELATED-ALLOCATED-DATA-HERE",
            b"second fragment content")
        src = FakeSource(data)
        hits = carve.carve(src, signatures=[TEST_SIG], alignment=1,
                           exclude=[[gap_start, gap_end]])
        self.assertEqual(len(hits), 1)
        h = hits[0]
        # The outer span is unchanged -- jumpTo/bookmark/tag keep working.
        self.assertEqual(h["offset"], 0)
        self.assertEqual(h["offset"] + h["length"], len(data))
        self.assertIn("fragments", h)
        frag1, frag2 = h["fragments"]
        self.assertEqual(frag1, [0, gap_start])
        self.assertEqual(frag2, [gap_end, len(data) - gap_end])
        self.assertEqual(h["gap"], {"offset": gap_start,
                                    "length": gap_end - gap_start})
        # Concatenating the two fragments reconstructs the real file,
        # with the unrelated gap bytes excluded.
        reconstructed = (data[frag1[0]:frag1[0] + frag1[1]] +
                         data[frag2[0]:frag2[0] + frag2[1]])
        self.assertEqual(reconstructed,
                         b"HEAD" + b"first fragment content" +
                         b"second fragment content" + b"FOOT")

    def test_two_separate_gaps_split_the_hit_into_three_fragments(self):
        data = (b"HEAD" + b"a" * 20 +
                b"GAP-ONE-------------" +
                b"b" * 20 +
                b"GAP-TWO-------------" +
                b"c" * 20 + b"FOOT")
        gap1 = (4 + 20, 4 + 20 + 20)
        gap2 = (gap1[1] + 20, gap1[1] + 20 + 20)
        src = FakeSource(data)
        hits = carve.carve(src, signatures=[TEST_SIG], alignment=1,
                           exclude=[list(gap1), list(gap2)])
        self.assertEqual(len(hits), 1)
        h = hits[0]
        self.assertEqual(h["fragments"], [[0, 24], [44, 20], [84, 24]])
        self.assertEqual(h["split_by"], "allocated_extent")
        self.assertEqual(h["gaps"], [{"offset": 24, "length": 20},
                                     {"offset": 64, "length": 20}])
        self.assertNotIn("gap", h)
        self.assertNotIn("verified_by", h)
        self.assertEqual(b"".join(data[o:o + n] for o, n in h["fragments"]),
                         b"HEAD" + b"a" * 20 + b"b" * 20 + b"c" * 20 + b"FOOT")

    def test_more_extents_than_the_fragment_limit_are_left_unsplit(self):
        n = carve.GAP_MAX_FRAGMENTS
        body, gaps, at = b"HEAD", [], 4
        for i in range(n):
            body += b"d" * 10 + b"G" * 10
            gaps.append([at + 10, at + 20])
            at += 20
        data = body + b"e" * 10 + b"FOOT"
        hits = carve.carve(FakeSource(data), signatures=[TEST_SIG],
                           alignment=1, exclude=gaps)
        self.assertEqual(len(hits), 1)
        self.assertNotIn("fragments", hits[0])

    def test_a_hit_in_a_gap_is_not_folded_into_the_rejoined_file(self):
        # Another file can sit in the gap between two fragments; it lies
        # inside the outer span but not inside any byte of the rejoined
        # file, so it stays a hit of its own.
        outer = {"offset": 0, "length": 100, "bounded": True,
                 "fragments": [[0, 24], [64, 36]]}
        in_gap = {"offset": 30, "length": 20, "bounded": True}
        in_fragment = {"offset": 70, "length": 20, "bounded": True}
        self.assertEqual(carve._dedupe([outer, in_gap, in_fragment]),
                         [outer, in_gap])
        whole = dict(outer)
        del whole["fragments"]
        self.assertEqual(carve._dedupe([whole, in_gap]), [whole])

    def test_a_gap_overlapping_the_header_is_rejected(self):
        # frag1 would be shorter than the header itself -- refuse to split.
        data = b"HEAD" + b"a" * 20 + b"middle" + b"FOOT"
        gap = [2, 12]  # starts 2 bytes into "HEAD"
        src = FakeSource(data)
        hits = carve.carve(src, signatures=[TEST_SIG], alignment=1,
                           exclude=[gap])
        self.assertEqual(len(hits), 1)
        self.assertNotIn("fragments", hits[0])

    def test_a_gap_overlapping_the_footer_is_rejected(self):
        # frag2 would be shorter than the footer itself -- refuse to split.
        data = b"HEAD" + b"a" * 20 + b"FOOT"
        gap = [19, 26]  # ends 2 bytes into "FOOT" (which starts at 24)
        src = FakeSource(data)
        hits = carve.carve(src, signatures=[TEST_SIG], alignment=1,
                           exclude=[gap])
        self.assertEqual(len(hits), 1)
        self.assertNotIn("fragments", hits[0])

    def test_a_second_gap_outside_the_span_does_not_block_the_split(self):
        data, gap_start, gap_end = self._build(
            b"first fragment content", b"UNRELATED-ALLOCATED-DATA-HERE",
            b"second fragment content", suffix=b"Z" * 40)
        far_gap = [len(data) - 10, len(data) - 5]
        src = FakeSource(data)
        hits = carve.carve(src, signatures=[TEST_SIG], alignment=1,
                           exclude=[[gap_start, gap_end], far_gap])
        self.assertEqual(len(hits), 1)
        h = hits[0]
        self.assertIn("fragments", h)
        self.assertEqual(h["gap"]["offset"], gap_start)

    def test_a_sizer_based_signature_is_never_split(self):
        # Only footer-confirmed lengths are trusted enough to split -- a
        # structural sizer crossing a gap is a correctness risk this pass
        # does not take on.
        sizer_sig = carve.Signature(
            "tst2", "Sized test", b"HEAD",
            sizer=lambda buf: 40 if len(buf) >= 40 else None, strict=True)
        data = b"HEAD" + b"a" * 20 + b"GAP-DATA-HERE-XXXXXX" + b"b" * 100
        gap = [4 + 20, 4 + 20 + 21]
        src = FakeSource(data)
        hits = carve.carve(src, signatures=[sizer_sig], alignment=1,
                           exclude=[gap])
        self.assertEqual(len(hits), 1)
        self.assertNotIn("fragments", hits[0])


def _png(idat_chunks=6, chunk_len=1500, seed=1, first_len=None):
    """A real PNG with several IDAT chunks, so a break can land in any of
    them. Pixel content comes from a fixed-seed generator."""
    import random
    import struct
    import zlib
    rng = random.Random(seed)

    def chunk(kind, body):
        return (struct.pack(">I", len(body)) + kind + body +
                struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))
    raw = bytes(rng.getrandbits(8) for _ in range(idat_chunks * chunk_len))
    out = b"\x89PNG\r\n\x1a\n"
    out += chunk(b"IHDR", struct.pack(">IIBBBBB", 30, 30, 8, 2, 0, 0, 0))
    if first_len:
        out += chunk(b"IDAT", raw[:first_len])
        raw = raw[first_len:]
    for i in range(idat_chunks):
        out += chunk(b"IDAT", raw[i * chunk_len:(i + 1) * chunk_len])
    return out + chunk(b"IEND", b"")


def _zip(members=4, size=3000, seed=2, method=None):
    import io
    import random
    import zipfile
    rng = random.Random(seed)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method or zipfile.ZIP_DEFLATED) as z:
        for i in range(members):
            body = bytes(rng.getrandbits(8) for _ in range(size // 2)) + \
                b"text " * (size // 10)
            z.writestr("member%d.bin" % i, body)
    return buf.getvalue()


def _noise(n, seed=3):
    import random
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(n))


class UnallocatedGapCarving(unittest.TestCase):
    """Two fragments in unallocated space with unrelated deleted data
    between them -- no allocated extent marks the gap, so it is found by
    which split makes the file's own checksums agree."""

    S = 512

    def _image(self, blob, split, gap_sectors, lead=2):
        lead_bytes = _noise(lead * self.S, seed=9)
        gap = _noise(gap_sectors * self.S, seed=10)
        data = lead_bytes + blob[:split] + gap + blob[split:] + \
            b"\x00" * (4 * self.S)
        return data, len(lead_bytes)

    def _rebuild(self, data, h):
        return b"".join(data[o:o + n] for o, n in h["fragments"])

    def _only(self, hits, ext):
        hits = [h for h in hits if h["ext"] == ext]
        self.assertEqual(len(hits), 1, hits)
        return hits[0]

    def test_png_split_inside_a_chunk_is_rejoined(self):
        png = _png()
        data, at = self._image(png, 7 * self.S, 3)
        hits = carve.carve(FakeSource(data), extensions=["png"],
                           alignment=self.S)
        h = self._only(hits, "png")
        self.assertEqual(h["offset"], at)
        self.assertEqual(h["split_by"], "png_crc")
        self.assertEqual(h["gap"], {"offset": at + 7 * self.S,
                                    "length": 3 * self.S})
        self.assertEqual(self._rebuild(data, h), png)

    def test_png_split_on_a_chunk_boundary_is_rejoined(self):
        # Signature + IHDR is 33 bytes; a first IDAT of 979 bytes of data
        # (991 with its length, type and CRC) ends at exactly 1024, so the
        # break falls between two whole chunks.
        png = _png(first_len=979)
        self.assertEqual(png[1024 + 4:1024 + 8], b"IDAT")
        data, at = self._image(png, 2 * self.S, 1)
        h = self._only(carve.carve(FakeSource(data), extensions=["png"],
                                   alignment=self.S), "png")
        self.assertEqual(h["gap"]["offset"], at + 2 * self.S)
        self.assertEqual(self._rebuild(data, h), png)

    def test_contiguous_png_is_not_split(self):
        png = _png()
        data, at = self._image(png, len(png), 0)
        h = self._only(carve.carve(FakeSource(data), extensions=["png"],
                                   alignment=self.S), "png")
        self.assertNotIn("fragments", h)
        self.assertEqual(h["length"], len(png))

    def test_corrupt_png_without_a_gap_is_left_unsplit(self):
        png = bytearray(_png())
        png[3000] ^= 0xFF
        data, at = self._image(bytes(png), len(png), 0)
        h = self._only(carve.carve(FakeSource(data), extensions=["png"],
                                   alignment=self.S), "png")
        self.assertNotIn("fragments", h)

    def test_allocated_gap_is_still_split_by_the_extent(self):
        png = _png()
        data, at = self._image(png, 7 * self.S, 3)
        gap = [at + 7 * self.S, at + 10 * self.S]
        h = self._only(carve.carve(FakeSource(data), extensions=["png"],
                                   alignment=self.S, exclude=[gap]), "png")
        self.assertEqual(h["split_by"], "allocated_extent")
        self.assertEqual(self._rebuild(data, h), png)

    def test_zip_split_is_rejoined_and_opens(self):
        import io
        import zipfile
        z = _zip()
        data, at = self._image(z, 9 * self.S, 4)
        h = self._only(carve.carve(FakeSource(data), extensions=["zip"],
                                   alignment=self.S), "zip")
        self.assertEqual(h["offset"], at)
        self.assertEqual(h["split_by"], "zip_crc")
        self.assertEqual(h["gap"]["length"], 4 * self.S)
        out = self._rebuild(data, h)
        self.assertEqual(out, z)
        self.assertIsNone(zipfile.ZipFile(io.BytesIO(out)).testzip())

    def test_zip_split_late_in_a_large_incompressible_member(self):
        # Random bytes deflate to stored blocks, which read the gap's bytes
        # without complaint until the block ends; the break is still found.
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("photo.jpg", _noise(600 * 1024, seed=11))
            zf.writestr("notes.txt", b"examiner notes " * 50)
        z = buf.getvalue()
        data, at = self._image(z, 1000 * self.S, 37)
        h = self._only(carve.carve(FakeSource(data), extensions=["zip"],
                                   alignment=self.S), "zip")
        self.assertEqual(h["gap"], {"offset": at + 1000 * self.S,
                                    "length": 37 * self.S})
        self.assertEqual(self._rebuild(data, h), z)

    def test_contiguous_zip_is_not_split(self):
        z = _zip()
        data, at = self._image(z, len(z), 0)
        h = self._only(carve.carve(FakeSource(data), extensions=["zip"],
                                   alignment=self.S), "zip")
        self.assertNotIn("fragments", h)
        self.assertEqual(h["length"], len(z))

    def test_stored_zip_split_is_rejoined(self):
        import zipfile
        z = _zip(method=zipfile.ZIP_STORED)
        data, at = self._image(z, 5 * self.S, 2)
        h = self._only(carve.carve(FakeSource(data), extensions=["zip"],
                                   alignment=self.S), "zip")
        self.assertEqual(self._rebuild(data, h), z)


class ManyFragmentCarving(unittest.TestCase):
    """Three or more fragments: every gap must be confirmed by the file's
    own CRCs, or the hit is left as it was."""

    S = 512

    def _image(self, blob, cuts, lead=2):
        """blob split at each of cuts (byte offsets into blob) with
        (offset, sectors) of noise inserted; returns data, where blob
        starts, and the expected gaps."""
        data = _noise(lead * self.S, seed=9)
        at = len(data)
        prev, gaps = 0, []
        for i, (cut, sectors) in enumerate(cuts):
            data += blob[prev:cut]
            gaps.append({"offset": len(data), "length": sectors * self.S})
            data += _noise(sectors * self.S, seed=20 + i)
            prev = cut
        data += blob[prev:] + b"\x00" * (4 * self.S)
        return data, at, gaps

    def _hit(self, data, ext, **kw):
        hits = [h for h in carve.carve(FakeSource(data), extensions=[ext],
                                       alignment=self.S, **kw)
                if h["ext"] == ext]
        self.assertEqual(len(hits), 1, hits)
        return hits[0]

    def _rebuild(self, data, h):
        return b"".join(data[o:o + n] for o, n in h["fragments"])

    def test_png_in_three_fragments_is_rejoined(self):
        png = _png()
        data, at, gaps = self._image(png, [(3 * self.S, 2),
                                           (11 * self.S, 5)])
        h = self._hit(data, "png")
        self.assertEqual(h["offset"], at)
        self.assertEqual(h["split_by"], "png_crc")
        self.assertEqual(h["verified_by"], "png_crc")
        self.assertEqual(h["gaps"], gaps)
        self.assertEqual(len(h["fragments"]), 3)
        self.assertNotIn("gap", h)
        self.assertEqual(self._rebuild(data, h), png)

    def test_png_in_five_fragments_is_rejoined(self):
        png = _png(idat_chunks=10)
        data, at, gaps = self._image(png, [(2 * self.S, 1), (6 * self.S, 3),
                                           (13 * self.S, 1),
                                           (25 * self.S, 7)])
        h = self._hit(data, "png")
        self.assertEqual(h["gaps"], gaps)
        self.assertEqual(self._rebuild(data, h), png)

    def test_png_with_two_breaks_in_one_chunk_is_left_unsplit(self):
        # One 8000-byte chunk broken twice. A pair of gaps makes its CRC
        # agree, but this PNG's image data does not inflate, so the second
        # check fails and nothing is claimed.
        png = _png(idat_chunks=2, chunk_len=8000)
        data, at, gaps = self._image(png, [(4 * self.S, 1), (8 * self.S, 1)])
        h = self._hit(data, "png")
        self.assertNotIn("fragments", h)

    def test_png_damaged_past_its_gaps_is_left_unsplit(self):
        png = bytearray(_png())
        png[len(png) - 200] ^= 0xFF
        data, at, gaps = self._image(bytes(png), [(3 * self.S, 2),
                                                  (11 * self.S, 5)])
        h = self._hit(data, "png")
        self.assertNotIn("fragments", h)

    def test_allocated_and_unallocated_gaps_together(self):
        png = _png()
        data, at, gaps = self._image(png, [(3 * self.S, 2),
                                           (11 * self.S, 5)])
        g = gaps[0]
        h = self._hit(data, "png",
                      exclude=[[g["offset"], g["offset"] + g["length"]]])
        self.assertEqual(h["gaps"], gaps)
        self.assertEqual(h["verified_by"], "png_crc")
        self.assertEqual(self._rebuild(data, h), png)

    def test_allocated_split_is_confirmed_by_the_crcs(self):
        png = _png()
        data, at, gaps = self._image(png, [(3 * self.S, 2),
                                           (11 * self.S, 5)])
        h = self._hit(data, "png", exclude=[
            [g["offset"], g["offset"] + g["length"]] for g in gaps])
        self.assertEqual(h["split_by"], "allocated_extent")
        self.assertEqual(h["verified_by"], "png_crc")
        self.assertEqual(self._rebuild(data, h), png)

    def test_an_extent_short_of_the_gap_is_completed_by_the_crcs(self):
        png = _png()
        data, at, gaps = self._image(png, [(3 * self.S, 2)])
        g = gaps[0]
        h = self._hit(data, "png", exclude=[
            [g["offset"], g["offset"] + g["length"] - self.S]])
        self.assertEqual(h["gaps"], gaps)
        self.assertEqual(h["verified_by"], "png_crc")
        self.assertEqual(self._rebuild(data, h), png)

    def test_allocated_split_the_crcs_refute_is_not_marked_confirmed(self):
        # Allocated data cannot be part of this file, so the split is still
        # made, but no CRC vouches for what is left.
        png = bytearray(_png())
        png[len(png) - 200] ^= 0xFF
        data, at, gaps = self._image(bytes(png), [(3 * self.S, 2),
                                                  (11 * self.S, 5)])
        h = self._hit(data, "png", exclude=[
            [g["offset"], g["offset"] + g["length"]] for g in gaps])
        self.assertEqual(h["split_by"], "allocated_extent")
        self.assertEqual(h["gaps"], gaps)
        self.assertNotIn("verified_by", h)

    def test_zip_in_three_fragments_is_rejoined_and_opens(self):
        import io
        import zipfile
        z = _zip(members=6)
        data, at, gaps = self._image(z, [(4 * self.S, 3),
                                         (13 * self.S, 2)])
        h = self._hit(data, "zip")
        self.assertEqual(h["split_by"], "zip_crc")
        self.assertEqual(h["gaps"], gaps)
        out = self._rebuild(data, h)
        self.assertEqual(out, z)
        self.assertIsNone(zipfile.ZipFile(io.BytesIO(out)).testzip())

    def test_zip_in_four_fragments_with_a_break_before_the_directory(self):
        z = _zip(members=6)
        cd = z.find(b"PK\x01\x02")
        last = -(-cd // self.S) * self.S - self.S
        data, at, gaps = self._image(z, [(2 * self.S, 1), (9 * self.S, 4),
                                         (last, 2)])
        h = self._hit(data, "zip")
        self.assertEqual(h["gaps"], gaps)
        self.assertEqual(self._rebuild(data, h), z)

    def test_stored_zip_in_three_fragments_is_rejoined(self):
        import zipfile
        z = _zip(members=6, method=zipfile.ZIP_STORED)
        data, at, gaps = self._image(z, [(3 * self.S, 1), (12 * self.S, 6)])
        h = self._hit(data, "zip")
        self.assertEqual(self._rebuild(data, h), z)


class RejoinNeverWrong(unittest.TestCase):
    """PNGs and ZIPs cut at random sectors with random data between the
    pieces. Some cannot be rejoined (these PNGs' image data is not genuine,
    so two breaks in one chunk stay); none may be rejoined wrongly."""

    def test_random_splits(self):
        import random
        import zipfile
        S = 512
        rng = random.Random(66)
        rejoined = 0
        for trial in range(40):
            if trial % 2:
                blob = _png(idat_chunks=rng.randint(2, 10),
                            chunk_len=rng.choice([700, 1500, 4000]),
                            seed=trial)
                ext = "png"
            else:
                blob = _zip(members=rng.randint(2, 7),
                            size=rng.choice([1000, 3000, 20000]), seed=trial,
                            method=rng.choice([zipfile.ZIP_DEFLATED,
                                               zipfile.ZIP_STORED]))
                ext = "zip"
            sectors = (len(blob) - 30) // S
            cuts = sorted(rng.sample(range(1, sectors + 1),
                                     min(sectors, rng.randint(1, 4))))
            data, prev = _noise(2 * S, seed=trial), 0
            for c in cuts:
                data += blob[prev:c * S] + _noise(rng.randint(1, 6) * S,
                                                  seed=rng.getrandbits(30))
                prev = c * S
            data += blob[prev:] + b"\x00" * (4 * S)
            hits = [h for h in carve.carve(FakeSource(data), extensions=[ext],
                                           alignment=S) if h["ext"] == ext]
            for h in hits:
                if "fragments" in h:
                    out = b"".join(data[o:o + n] for o, n in h["fragments"])
                    self.assertEqual(out, blob, (trial, cuts))
                    rejoined += 1
        self.assertGreater(rejoined, 15)


class ZipLength(unittest.TestCase):

    def test_a_multi_member_zip_is_carved_whole(self):
        # Each member's local header repeats the ZIP signature; that must
        # not be taken as the start of the next file.
        z = _zip()
        data = b"\x00" * 512 + z + b"\x00" * 600
        hits = carve.carve(FakeSource(data), extensions=["zip"])
        self.assertEqual([(h["offset"], h["length"]) for h in hits],
                         [(512, len(z))])
        self.assertNotIn("fragments", hits[0])

    def test_two_zips_back_to_back_are_two_hits(self):
        a, b = _zip(seed=4), _zip(seed=5)
        pad = b"\x00" * (-len(a) % 512)
        data = a + pad + b
        hits = carve.carve(FakeSource(data), extensions=["zip"])
        self.assertEqual([(h["offset"], h["length"]) for h in hits],
                         [(0, len(a)), (len(a) + len(pad), len(b))])



def _jpeg(scan=b"\x12\x34" * 400, thumbnail=True):
    # SOI, APP1 (Exif, holding a whole thumbnail JPEG when asked), DQT, SOS
    # with entropy-coded data, EOI: the layout cameras write.
    inner = b""
    if thumbnail:
        inner = (b"\xff\xd8\xff\xdb\x00\x04\x00\x00\xff\xda\x00\x02"
                 + b"\x55" * 300 + b"\xff\xd9")
    app1 = b"Exif\x00\x00MM\x00*" + b"\x00" * 20 + inner
    out = b"\xff\xd8\xff\xe1" + (len(app1) + 2).to_bytes(2, "big") + app1
    out += b"\xff\xdb\x00\x04\x00\x00"
    out += b"\xff\xda\x00\x02" + scan + b"\xff\xd9"
    return out


def _asf(total, padding=600):
    fp_body = b"\x00" * 16 + total.to_bytes(8, "little") + b"\x00" * 56
    fp = carve.ASF_FILE_PROPERTIES + (24 + len(fp_body)).to_bytes(8, "little") + fp_body
    header_size = 30 + len(fp)
    head = (carve.ASF_HEADER + header_size.to_bytes(8, "little")
            + (1).to_bytes(4, "little") + b"\x01\x02" + fp)
    return head + b"\x00" * (total - len(head))


class StructureSizes(unittest.TestCase):
    """Cases from cross-checking against PhotoRec, Foremost and Scalpel on
    the DFTT carving images (docs/CROSSCHECK-CARVING-RESULTS.md)."""

    def _carve(self, data, ext):
        sigs = [s for s in carve.SIGNATURES if s.ext == ext]
        return carve.carve(FakeSource(data), signatures=sigs, alignment=512)

    def test_jpeg_with_an_exif_thumbnail_is_carved_whole(self):
        photo = _jpeg()
        data = b"\x00" * 512 + photo + b"\x00" * 2048
        hits = self._carve(data, "jpg")
        self.assertEqual([(h["offset"], h["length"]) for h in hits],
                         [(512, len(photo))])
        self.assertEqual(hits[0]["method"], "structure")

    def test_a_jpeg_cut_short_by_another_is_not_run_on_into_it(self):
        cut = _jpeg(thumbnail=False)[:-200]
        cut += b"\x00" * (-len(cut) % 512)
        second = _jpeg(thumbnail=False)
        data = cut + second + b"\x00" * 1024
        self.assertIsNone(carve._size_jpeg(data))
        hits = self._carve(data, "jpg")
        self.assertEqual([(h["offset"], h["length"]) for h in hits],
                         [(len(cut), len(second))])

    def test_ole_file_is_sized_from_its_allocation_table(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import imagebuild_office as office
        doc = office.build_doc()
        data = b"\x00" * 1024 + doc + b"\x55" * 8192
        hits = self._carve(data, "doc")
        self.assertEqual([(h["offset"], h["length"], h["method"]) for h in hits],
                         [(1024, len(doc), "structure")])

    def test_ole_file_holding_another_says_so_of_the_inner_one(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import imagebuild_office as office
        outer = office.build_cfb([("Embedded", office.build_doc()),
                                  ("WordDocument", b"W" * 5000)])
        data = outer + b"\x55" * 4096
        hits = self._carve(data, "doc")
        self.assertEqual((hits[0]["offset"], hits[0]["length"]),
                         (0, len(outer)))
        self.assertNotIn("inside", hits[0])
        self.assertEqual([h["inside"] for h in hits[1:]],
                         [{"offset": 0, "ext": "doc"}])

    def test_ole_file_out_of_place_is_not_sized(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import imagebuild_office as office
        doc = bytearray(office.build_doc())
        # A 1 KiB block wedged in after the header, as an ext2 indirect
        # block would be: the allocation table is no longer where it says.
        moved = bytes(doc[:512]) + b"\x01\x00\x00\x00" * 256 + bytes(doc[512:])
        self.assertIsNone(carve._size_ole(moved))

    def test_asf_is_sized_from_its_file_properties(self):
        wmv = _asf(4096)
        data = b"\x00" * 512 + wmv + b"\x00" * 512
        hits = self._carve(data, "wmv")
        self.assertEqual([(h["offset"], h["length"], h["method"]) for h in hits],
                         [(512, 4096, "structure")])

    def test_quicktime_movie_without_ftyp(self):
        mvhd = b"\x00\x00\x00\x6cmvhd" + b"\x00" * 100
        moov = (8 + len(mvhd)).to_bytes(4, "big") + b"moov" + mvhd
        mdat = (8 + 900).to_bytes(4, "big") + b"mdat" + b"\x33" * 900
        data = moov + mdat + b"\x00" * 1024
        hits = self._carve(data, "mov")
        self.assertEqual([(h["offset"], h["length"]) for h in hits],
                         [(0, len(moov) + len(mdat))])

    def test_bitmap_holding_its_own_magic_is_sized(self):
        pixels = (b"\x10" * 1000 + b"BM" + b"\x20" * 1000) * 2
        size = 54 + len(pixels)
        bmp = b"BM" + size.to_bytes(4, "little") + bytes(4) + \
            struct.pack("<IIIIHH", 54, 40, 10, 10, 1, 24) + bytes(24) + pixels
        # Put the inner "BM" on a sector boundary so it reads as a header.
        at = bmp.find(b"BM", 2)
        bmp = bmp[:at] + b"\x00" * (-at % 512) + bmp[at:]
        bmp = b"BM" + len(bmp).to_bytes(4, "little") + bmp[6:]
        data = bmp + b"\x00" * 1024
        hits = self._carve(data, "bmp")
        self.assertEqual(hits[0]["offset"], 0)
        self.assertEqual(hits[0]["length"], len(bmp))


def _pe(size, signature=0, pe32=False, revision=0x200, gap=0):
    """A program whose one section ends at `size`, with a digital signature
    of `signature` bytes after it (and `gap` other bytes in between)."""
    opt = 224 if pe32 else 240
    head = bytearray(b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" +
                     struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, opt, 2))
    optional = bytearray(opt)
    optional[:2] = b"\x0b\x01" if pe32 else b"\x0b\x02"
    table = 96 if pe32 else 112
    struct.pack_into("<I", optional, table - 4, 16)
    if signature:
        struct.pack_into("<II", optional, table + 32, size + gap, signature)
    head += optional + b".text\0\0\0" + struct.pack(
        "<IIII", size, 4096, size - 512, 512) + bytes(16)
    body = bytes(head).ljust(512, b"\0") + b"\x90" * (size - 512)
    if signature:
        body += b"\x11" * gap + struct.pack(
            "<IHH", signature, revision, 2) + b"\x30" * (signature - 8)
    return body


class WholeFiles(unittest.TestCase):
    """What a used Windows disk showed when its carved files were compared
    with the ones still on it."""

    def _carve(self, data, *exts, **kw):
        return carve.carve(FakeSource(data), extensions=exts, **kw)

    def _spans(self, data, *exts, **kw):
        return [(h["offset"], h["length"])
                for h in self._carve(data, *exts, **kw)]

    def test_a_program_keeps_its_signature(self):
        for kw in ({}, {"pe32": True}, {"gap": 700}):
            exe = _pe(4096, 1200, **kw)
            self.assertEqual(self._spans(bytes(512) + exe + b"\x07" * 4096,
                                         "exe"), [(512, len(exe))])

    def test_a_signature_that_is_not_there_is_not_taken_in(self):
        exe = _pe(4096, 1200, revision=0x777)
        self.assertEqual(self._spans(exe + bytes(4096), "exe"), [(0, 4096)])
        # Nor one that would lie past the end of what is searched.
        self.assertEqual(self._spans(_pe(4096, 1200)[:5000], "exe"),
                         [(0, 4096)])

    def test_files_larger_than_the_first_look(self):
        size = carve.PROBE + (1 << 20)
        exe = _pe(size, 1200)
        db = bytearray(b"SQLite format 3\0" + bytes(84)).ljust(size, b"\0")
        db[16:18] = (4096).to_bytes(2, "big")
        db[28:32] = (size // 4096).to_bytes(4, "big")
        bmp = (b"BM" + struct.pack("<IIIIIIHH", size, 0, 54, 40, 10, 10, 1,
                                   24)).ljust(size, b"\1")
        log = (b"ElfFile\0" + bytes(34) + struct.pack("<H", 144)).ljust(
            4096 + 144 * 65536, b"\0")
        for ext, data in (("exe", exe), ("sqlite", bytes(db)), ("bmp", bmp),
                          ("evtx", log)):
            self.assertEqual(self._spans(bytes(512) + data + bytes(512), ext),
                             [(512, len(data))], ext)
            # A file that would run past the end is not all there.
            self.assertEqual(self._spans(data[:-2048], ext), [], ext)

    def test_a_zip_larger_than_the_first_look(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("a.bin", _noise(5000) * 2000)
            z.writestr("b.txt", "end")
            z.comment = b"a comment"
        whole = out.getvalue()
        self.assertGreater(len(whole), carve.PROBE)
        data = bytes(512) + whole.ljust(-(-len(whole) // 512) * 512, b"\0")
        self.assertEqual(self._spans(data + whole + bytes(99), "zip"),
                         [(512, len(whole)), (len(data), len(whole))])
        # Its middle gone, the end does not belong to the start any more.
        self.assertEqual(self._spans(whole[:9000000] + whole[9000512:],
                                     "zip"), [])

    def test_two_letters_are_not_a_bitmap(self):
        self.assertEqual(self._spans(
            b"BM" + (3000).to_bytes(4, "little") + b"words " * 900, "bmp"),
            [])

    def test_a_file_inside_a_wrong_length_is_listed(self):
        # The program's end was overwritten by another program and a photo.
        lost = bytearray(_pe(65536))
        inner, png = _pe(4096), _png(1, 90)
        lost[8192:8192 + len(inner)] = inner
        lost[20480:20480 + len(png)] = png
        lost[30000:30000 + len(png)] = png        # not where a file starts
        hits = self._carve(bytes(lost), "exe", "png")
        self.assertEqual([(h["offset"], h["ext"], h.get("inside"))
                          for h in hits],
                         [(0, "exe", None),
                          (8192, "exe", {"offset": 0, "ext": "exe"}),
                          (20480, "png", {"offset": 0, "ext": "exe"})])
        # Every byte searched: what starts elsewhere is part of the program.
        self.assertEqual(self._spans(bytes(lost), "exe", "png", alignment=1),
                         [(0, 65536), (8192, 4096), (20480, len(png))])

    def test_many_files_inside_one(self):
        lost = bytearray(_pe(200 * 512 + 512))
        for i in range(1, 200):
            png = _png(1, 90)
            lost[i * 512:i * 512 + len(png)] = png
        hits = self._carve(bytes(lost), "exe", "png")
        self.assertEqual(len(hits), 200)
        self.assertTrue(all(h["inside"]["offset"] == 0 for h in hits[1:]))

    def test_the_grid_finds_what_a_full_search_does(self):
        rng = random.Random(9)
        for trial in range(60):
            buf = bytearray(rng.choice((bytes(40000), _noise(40000, trial))))
            pos, base = rng.randrange(5000), rng.choice((0, 512, 1024, 7168))
            for _ in range(40):
                sig = rng.choice(carve.SIGNATURES)
                raw = bytes(rng.randrange(256) if b is None else b
                            for b in sig.head.items)
                at = (base - pos) % 512 + 512 * rng.randrange(75) + \
                    sig.header_offset + rng.choice((0, 0, 0, 1))
                buf[at:at + len(raw)] = raw
            buf = bytes(buf[:rng.randrange(30000, 40000)])
            for step in (512, 4096):
                columns = {}
                for sig in carve.SIGNATURES:
                    want = [i for i in carve._anywhere(buf, sig, len(buf) - 99)
                            if (pos + i - sig.header_offset - base) % step
                            == 0]
                    self.assertEqual(want, list(carve._on_grid(
                        buf, sig, pos, step, base, len(buf) - 99, columns)))

    def test_a_carve_that_stops_early_says_where(self):
        png = _png(1, 90)
        data = png.ljust(512, b"\0") * 30
        ended = {}
        self.assertEqual(len(self._carve(data, "png", max_hits=20,
                                         ended=ended, window=5120)), 20)
        self.assertLessEqual(ended["at"], 20 * 512)
        self.assertGreater(ended["at"], 0)
        ended = {}
        self.assertEqual(len(self._carve(data, "png", ended=ended)), 30)
        self.assertEqual(ended, {})


def _gzip(data, name=b""):
    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    return (b"\x1f\x8b\x08" + bytes([8 if name else 0]) + bytes(6) +
            (name + b"\0" if name else b"") + c.compress(data) + c.flush() +
            struct.pack("<II", zlib.crc32(data), len(data)))


def _cab(blocks=3, signature=0, seed=5):
    body, data = b"", []
    for i in range(blocks):
        raw = _noise(1000 + i, seed + i)
        rest = struct.pack("<HH", len(raw), len(raw))
        total = 0
        for part in (raw, rest):
            whole = len(part) & ~3
            for j in range(0, whole, 4):
                total ^= struct.unpack("<I", part[j:j + 4])[0]
            total ^= int.from_bytes(part[whole:], "big")
        data.append(struct.pack("<I", total) + rest + raw)
    reserve = 20 if signature else 0
    first = 36 + (4 + reserve if signature else 0) + 8
    names = struct.pack("<IIHHHH", 3000, 0, 0, 0, 0, 0x20) + b"a.txt\0"
    body = b"".join(data)
    size = first + len(names) + len(body)
    head = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, size, 0, first, 0, 3, 1,
                                 1, 1, 4 if signature else 0, 7, 0)
    if signature:
        head += struct.pack("<HBB", reserve, 0, 0) + b"\0\0\x10\0" + \
            struct.pack("<II", size, signature) + bytes(8)
    return (head + struct.pack("<IHH", first + len(names), blocks, 0) + names +
            body + (b"\x30\x82" + _noise(signature - 2) if signature else b""))


def _icon(sizes=(16, 32)):
    pictures = []
    for n in sizes:
        pictures.append(struct.pack("<IiiHHIIiiII", 40, n, 2 * n, 1, 32, 0, 0,
                                    0, 0, 0, 0) + _noise(n * n * 4 + n * 4))
    pictures.append(_png(1, 200))
    rows, at = b"", 6 + 16 * len(pictures)
    for n, pic in zip(list(sizes) + [0], pictures):
        rows += struct.pack("<BBBBHHII", n, n, 0, 0, 1, 32, len(pic), at)
        at += len(pic)
    return b"\0\0\1\0" + struct.pack("<H", len(pictures)) + rows + \
        b"".join(pictures)


def _mp3(frames=40, tag=0, declared=None, end_tag=False, first=0):
    # MPEG 1 layer III, 128 kbit/s, 44100 Hz: 417 bytes a frame.
    head = b"\xff\xfb\x90\x00"
    out = b""
    if tag:
        out = b"ID3\x03\0\0" + bytes([0, 0, tag >> 7, tag & 127]) + bytes(tag)
    for i in range(frames):
        side = bytes([first if i == 0 else 90]) + bytes(31)
        body = _noise(417 - 36, i).replace(b"\xff", b"\x01")
        if i == 0 and declared is not None:
            side = bytes(32)
            body = (b"Info" + struct.pack(">II", 1, declared)).ljust(381,
                                                                    b"\0")
        out += head + side + body
    return out + (b"TAG" + bytes(125) if end_tag else b"")


def _lnk(name="a.txt"):
    return (b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46" +
            struct.pack("<I", 1 | 4 | 0x80) + bytes(52) +
            struct.pack("<H", 22) + bytes(22) +
            struct.pack("<H", len(name)) + name.encode("utf-16-le") +
            struct.pack("<II", 12, 0xA000000B) + bytes(4) + bytes(4))


class FilesReadToTheirEnd(unittest.TestCase):
    """Types that do not say how long they are in one place."""

    def _hits(self, data, *exts, **kw):
        return carve.carve(FakeSource(data), extensions=exts, **kw)

    def _one(self, ext, data, **kw):
        # Something else on both sides, as on a disk.
        disk = bytes(512) + data + bytes(-len(data) % 512) + _noise(5000, 77)
        hits = self._hits(disk, ext, **kw)
        self.assertEqual([(h["offset"], h["length"]) for h in hits],
                         [(512, len(data))], ext)
        return hits[0]

    def test_exact_ends(self):
        rtf = b"{\\rtf1 {\\b a\\} } \\bin3 }}} text\r\n}"
        for ext, data, content in (
                ("gz", _gzip(_noise(9000)), "ok"),
                ("gz", _gzip(b"text " * 90000, b"a.log"), "ok"),
                ("gz", _gzip(b"one") + _gzip(b"two"), "ok"),
                ("rtf", rtf, None), ("rtf", rtf + b"\r\n\0", None),
                ("rtf", rtf[:-1] + b"more " * 30000 + b"}", None),
                ("lnk", _lnk(), None),
                ("cab", _cab(), "ok"), ("cab", _cab(signature=900), "ok"),
                ("ico", _icon(), None),
                ("mp3", _mp3(), None), ("mp3", _mp3(tag=600), None),
                ("mp3", _mp3(tag=600, end_tag=True), None),
                ("mp3", _mp3(1000, declared=999), None)):
            for kw in ({}, {"alignment": 1}):
                hit = self._one(ext, data, **kw)
                self.assertEqual(hit.get("content"), content, ext)
                self.assertTrue(hit["bounded"], ext)
                self.assertNotIn("partial", hit)
        self.assertEqual(self._one("mp3", _mp3())["method"], "frames")
        self.assertEqual(self._one("mp3", _mp3(declared=39))["method"],
                         "structure")

    def test_overwritten_from_a_sector_on(self):
        words = b" ".join(b"%d" % (n * n) for n in range(4000))
        for ext, data in (("gz", _gzip(words)),
                          ("rtf", b"{\\rtf1 " + b"words " * 2000 + b"}"),
                          ("mp3", _mp3(declared=39))):
            data = data[:4096] + bytes(4096)
            hit, = self._hits(data, ext)
            self.assertEqual(hit["partial"]["reason"], "empty_sector"
                             if ext == "gz" else "not_this_file", ext)
            self.assertFalse(hit["bounded"])
            self.assertLessEqual(hit["length"], 4096 + 512, ext)
            self.assertGreater(hit["length"], 3000, ext)
            self.assertEqual(self._hits(data, ext, partial=False), [], ext)

    def test_a_gzip_file_written_over_by_others_hides_none(self):
        # Its data is stored as it is, so what is written over it still
        # decompresses, to the length it always had.
        gz = bytearray(_gzip(_noise(30000)))
        photo = _png(1, 300)
        gz[8192:8192 + len(photo)] = photo
        hits = self._hits(bytes(gz) + bytes(900), "gz", "png")
        self.assertEqual([(h["ext"], h["offset"], h["length"]) for h in hits],
                         [("gz", 0, 8192), ("png", 8192, len(photo))])
        self.assertEqual(hits[0]["partial"], {"reason": "other_file"})
        # What is left of one that was itself written over a program.
        lost = bytearray(_pe(65536))
        lost[8192:12288] = gz[:4096]
        lost[12288:12800] = bytes(512)
        self.assertEqual([(h["ext"], h["offset"], h["length"])
                          for h in self._hits(bytes(lost), "exe", "gz")],
                         [("exe", 0, 65536), ("gz", 8192, 4096)])

    def test_cut_off_by_the_end_or_an_existing_file(self):
        data = _gzip(_noise(20000))
        hit, = self._hits(data[:8192], "gz")
        self.assertEqual((hit["length"], hit["partial"]["reason"]),
                         (8192, "end_of_data"))
        hit, = self._hits(data, "gz", exclude=[(4096, 8192)])
        self.assertEqual((hit["length"], hit["partial"]["reason"]),
                         (4096, "allocated"))

    def test_damage_their_checksums_show(self):
        gz = bytearray(_gzip(_noise(9000)))
        gz[-8] ^= 1
        cab = bytearray(_cab())
        cab[-700] ^= 1
        png = bytearray(_png())
        png[3000] ^= 1
        packed = bytearray(_zip(4, 3000, method=zipfile.ZIP_STORED))
        packed[1000] ^= 1
        for ext, data in (("gz", gz), ("cab", cab), ("png", png),
                          ("zip", packed)):
            hit, = self._hits(bytes(data) + bytes(600), ext)
            self.assertEqual(hit.get("content"), "damaged", ext)
        for ext, data in (("png", _png()), ("zip", _zip())):
            hit, = self._hits(data + bytes(600), ext)
            self.assertEqual(hit.get("content"), "ok", ext)

    def test_a_database_with_a_page_overwritten(self):
        import sqlite3
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.db")
            db = sqlite3.connect(path)
            db.execute("pragma page_size=4096")
            db.execute("create table t(a integer primary key, b)")
            db.executemany("insert into t(b) values(?)",
                           [("row %d " % i * 20,) for i in range(2000)])
            db.commit()
            db.close()
            with open(path, "rb") as f:
                data = f.read()
        hit, = self._hits(data, "sqlite")
        self.assertNotIn("content", hit)       # it keeps no checksum
        hit, = self._hits(data[:40960] + b"\x07" * 4096 + data[45056:],
                          "sqlite")
        self.assertEqual(hit.get("content"), "damaged")

    def test_a_song_cut_off_is_partial(self):
        song = _mp3(40)
        hit, = self._hits(song[:417 * 20 + 100], "mp3")
        self.assertEqual((hit["length"], hit["partial"]),
                         (417 * 20, {"reason": "end_of_data"}))

    def test_short_headers_in_other_data(self):
        for ext, data in (
                ("ico", b"\0\0\1\0" + bytes(2000)),
                ("ico", b"\0\0\1\0\1\0" + b"\x10\x10\0\0\1\0\x20\0" +
                 struct.pack("<II", 500, 22) + _noise(900)),
                ("mp3", b"\xff\xfb\x90\x00" + _noise(4000)),
                ("mp3", _mp3(3)), ("mp3", _mp3(first=40)[:417 * 30]),
                ("mp3", b"ID3\x03\0\0\0\0\0\x10" + _noise(3000)),
                ("mp3", b"\xff" * 9000),
                ("cab", b"MSCF" + bytes(3000)),
                ("gz", b"\x1f\x8b\x08\0" + bytes(6) + b"\xff" * 3000),
                ("gz", b"\x1f\x8b\x08\xe0" + bytes(3000)),
                ("jpg", b"\xff\xd8\xff\xd9" + bytes(3000)),
                ("jpg", b"\xff\xd8\xff\x8b" + _noise(300) + b"\xff\xd9")):
            self.assertEqual(self._hits(data, ext), [], (ext, data[:12]))

    def test_a_song_is_listed_once(self):
        # Frames further on start on sectors too, and the cover has a header.
        song = _mp3(1300, tag=5000)
        song = song[:512] + _png(1, 90) + song[512 + len(_png(1, 90)):]
        for kw in ({}, {"alignment": 1}):
            hits = self._hits(song + bytes(600), "mp3", "png", **kw)
            self.assertEqual([(h["ext"], h["offset"], h["length"])
                              for h in hits], [("mp3", 0, len(song))])


class Spread:
    """size bytes, of which only pieces are kept: [(offset, bytes), ...].
    The rest reads as fill."""

    def __init__(self, size, pieces, fill=b"\xa5"):
        self.size, self.pieces, self.fill = size, pieces, fill

    def read_at(self, offset, n):
        n = max(0, min(n, self.size - offset))
        out = bytearray(self.fill * n)
        for at, data in self.pieces:
            a, b = max(at, offset), min(at + len(data), offset + n)
            if a < b:
                out[a - offset:b - offset] = data[a - at:b - at]
        return bytes(out)


class LargeFiles(unittest.TestCase):
    """A file is carved whole, whatever its size, where its format shows how
    long it is. Each was left out or cut short above 8, 64 or 128 MB."""

    BIG = 200 << 20

    def _carve(self, size, pieces, ext, room=1 << 20, **kw):
        return carve.carve(Spread(size + room, pieces), extensions=[ext],
                           window=64 << 20, **kw)

    def _mp4(self, media, index=True):
        head = struct.pack(">I4s4sI4s4s", 24, b"ftyp", b"isom", 0, b"isom",
                           b"mp42")
        box = struct.pack(">I4sQ", 1, b"mdat", media)
        moov = struct.pack(">I4s", 600, b"moov") + bytes(592) if index else b""
        return 24 + media + len(moov), [(0, head + box), (24 + media, moov)]

    def _made(self):
        big = self.BIG
        size, pieces = self._mp4(big)
        yield "mp4", size, pieces
        pe = bytearray(_pe(4096))
        at = struct.unpack("<I", pe[60:64])[0]
        row = at + 24 + struct.unpack("<H", pe[at + 20:at + 22])[0]
        start, = struct.unpack("<I", pe[row + 20:row + 24])
        pe[row + 16:row + 20] = struct.pack("<I", big - start)
        yield "exe", big, [(0, bytes(pe[:1024]))]
        db = bytearray(b"SQLite format 3\0" + bytes(84))
        db[16:18] = b"\x10\0"
        db[28:32] = (big // 4096).to_bytes(4, "big")
        yield "sqlite", big, [(0, bytes(db))]
        yield "wav", big, [(0, b"RIFF" + struct.pack("<I", big - 8) +
                            b"WAVEfmt ")]
        first = b"RIFF" + struct.pack("<I", big - 8) + b"AVI LIST" + \
            struct.pack("<I", 300) + b"hdrl"
        more = b"RIFF" + struct.pack("<I", 1000) + b"AVIX"
        yield "avi", big + 1008, [(0, first), (big, more)]

        def member(name, n):
            return struct.pack("<HHHHHIIIHH", 45, 0, 0, 0, 0, 1, n, n,
                               len(name), 0) + name
        listing = b"PK\1\2" + struct.pack("<H", 45) + member(b"a", big)[:-1] \
            + struct.pack("<HHHII", 0, 0, 0, 0, 0) + b"a"
        tail = listing + b"PK\5\6" + struct.pack(
            "<HHHHIIH", 0, 0, 1, 1, len(listing), big, 0)
        yield "zip", big + len(tail), [(0, b"PK\3\4" + member(b"a", big)),
                                       (big, tail)]
        # ZIP64: its own end record and a locator come before the old one.
        rec = b"PK\6\6" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, 1, 1,
                                      len(listing), big)
        tail = listing + rec + b"PK\6\7" + struct.pack(
            "<IQI", 0, big + len(listing), 1) + b"PK\5\6" + struct.pack(
            "<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 2 ** 32 - 1, 2 ** 32 - 1, 0)
        yield "zip", big + len(tail), [(0, b"PK\3\4" + member(b"a", big)),
                                       (big, tail)]
        table = b"xref\n0 1\n0000000000 65535 f \ntrailer<<>>\nstartxref\n"
        end = table + b"%d\n%%%%EOF\n" % big
        # Made to be read while it loads: it has an end near its start too.
        yield "pdf", big + len(end), [
            (0, b"%PDF-1.5\n"), (900, b"startxref\n0\n%%EOF\n"), (big, end)]

    def test_whole_at_any_size(self):
        for ext, size, pieces in self._made():
            hits = self._carve(size, pieces, ext)
            self.assertEqual([(h["offset"], h["length"], h["method"])
                              for h in hits], [(0, size, "structure")], ext)

    def test_pictures_beyond_the_first_look(self):
        n = 9 << 20
        scan = (_noise(1 << 16).replace(b"\xff", b"\x7f") + b"\xff\0") * (
            n >> 16)
        photo = _jpeg(scan)
        png = _png(300, 32768)
        gif = b"GIF89a\x09\0\x09\0\0\0\0,\0\0\0\0\x09\0\x09\0\0\x08" + \
            (b"\xff" + bytes(range(255))) * (n >> 8) + b"\0;"
        for ext, data in (("jpg", photo), ("png", png), ("gif", gif)):
            self.assertGreater(len(data), carve.PROBE)
            hit, = carve.carve(FakeSource(data + bytes(5000)),
                               extensions=[ext])
            self.assertEqual((hit["length"], hit["method"]),
                             (len(data), "structure"), ext)
        self.assertEqual(carve.carve(FakeSource(png), extensions=["png"])[0]
                         ["content"], "ok")
        bad = bytearray(png)
        bad[-5000] ^= 1
        hit, = carve.carve(FakeSource(bytes(bad)), extensions=["png"])
        self.assertEqual(hit["partial"], {"reason": "checksum"})
        self.assertGreater(hit["length"], carve.PROBE)

    def test_the_examiners_own_limit(self):
        for ext, size, pieces in self._made():
            ended = {}
            self.assertEqual(self._carve(size, pieces, ext, ended=ended,
                                         max_size=100 << 20), [], ext)
            self.assertEqual(ended, {"over": [
                {"offset": 0, "ext": ext, "length": size}]}, ext)
            ended = {}
            self.assertEqual(len(self._carve(size, pieces, ext, ended=ended,
                                             max_size=size)), 1, ext)
            self.assertEqual(ended, {}, ext)
        ended = {}
        hit, = self._carve(0, [(0, _gzip(_noise(9000)))], "gz", ended=ended,
                           max_size=4096)
        self.assertEqual((hit["length"], hit["partial"], ended),
                         (4096, {"reason": "limit"}, {}))
        self.assertEqual(self._carve(0, [(0, _gzip(_noise(9000)))], "gz",
                                     ended=ended, max_size=4096,
                                     partial=False), [])
        self.assertEqual(ended["over"], [
            {"offset": 0, "ext": "gz", "length": None}])

    def test_a_length_that_cannot_be(self):
        # More than there is, or from a header that is itself damaged.
        for ext, size, pieces in self._made():
            if ext in ("exe", "sqlite", "zip", "pdf"):
                hits = carve.carve(Spread(size - 4096, pieces),
                                   extensions=[ext], window=64 << 20)
                self.assertEqual([h["length"] for h in hits
                                  if h.get("content") != "damaged"], [], ext)
        db = bytearray(b"SQLite format 3\0" + bytes(84))
        db[16:18], db[24:28] = b"\x10\0", b"\0\0\0\7"
        db[28:32] = (self.BIG // 4096).to_bytes(4, "big")
        self.assertEqual(self._carve(self.BIG, [(0, bytes(db))], "sqlite"),
                         [])

    def test_a_video_without_its_index(self):
        size, pieces = self._mp4(20 << 20, index=False)
        hit, = self._carve(size, pieces, "mp4")
        self.assertEqual((hit["length"], hit["content"]), (size, "damaged"))

    def test_a_custom_footer_far_on(self):
        spec = {"name": "Mine", "ext": "my", "header": '"MYHEAD"',
                "footer": '"MYFOOT"', "max_size": 64 << 20}
        for mode, want in (("first", 20 << 20), ("last", 30 << 20)):
            sigs, _ = carve.signatures_for([], [dict(spec, footer_mode=mode)])
            hits = carve.carve(Spread(50 << 20, [
                (0, b"MYHEAD"), (20 << 20, b"MYFOOT"), (30 << 20, b"MYFOOT"),
                (40 << 20, b"MYHEAD")]), signatures=sigs)
            self.assertEqual([(h["offset"], h["length"]) for h in hits],
                             [(0, want + 6)], mode)


def _scan_bytes(n, seed, restart_every=0):
    """n bytes shaped like JPEG entropy-coded data: noise with every 0xFF
    stuffed with 0x00, and restart markers in sequence every restart_every
    bytes when asked."""
    out = bytearray()
    raw = _noise(n, seed)
    rst, since = 0, 0
    for b in raw:
        out.append(b)
        if b == 0xFF:
            out.append(0x00)
        since += 1
        if restart_every and since >= restart_every:
            out += bytes([0xFF, 0xD0 + rst])
            rst, since = (rst + 1) % 8, 0
        if len(out) >= n:
            break
    return bytes(out[:n]).rstrip(b"\xff")


def _photo(scan_len=20000, seed=4, restart_every=0, progressive=False,
           end=True):
    """A JPEG laid out as cameras write one: SOI, APP0, DQT, SOF, DHT, DRI
    when restart markers are asked for, SOS, compressed data, EOI. With
    progressive, a second table and scan follow the first."""
    def seg(marker, body):
        return bytes([0xFF, marker]) + struct.pack(">H", len(body) + 2) + body
    out = b"\xff\xd8"
    out += seg(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
    out += seg(0xDB, b"\x00" + bytes(range(1, 65)))
    out += seg(0xC2 if progressive else 0xC0,
               struct.pack(">BHHB", 8, 480, 640, 3)
               + b"\x01\x22\x00\x02\x11\x00\x03\x11\x00")
    out += seg(0xC4, b"\x00" + b"\x00\x01\x05\x01\x01\x01\x01\x01\x01"
               + b"\x00" * 7 + bytes(range(12)))
    if restart_every:
        out += seg(0xDD, struct.pack(">H", 40))
    sos = seg(0xDA, b"\x03\x01\x00\x02\x11\x03\x11\x00\x3f\x00")
    out += sos + _scan_bytes(scan_len, seed, restart_every)
    if progressive:
        out += seg(0xC4, b"\x10" + b"\x00\x01\x05\x01\x01\x01\x01\x01\x01"
                   + b"\x00" * 7 + bytes(range(12)))
        out += sos + _scan_bytes(scan_len, seed + 1, restart_every)
    return out + (b"\xff\xd9" if end else b"")


class PartialPhotos(unittest.TestCase):
    """A photo whose end was overwritten keeps the part checked to still be
    it, marked as partial with the reason it stops there."""

    S = 512

    def _cut(self, photo, sectors):
        return photo[:sectors * self.S]

    def _at(self, data, offset, **kw):
        hits = carve.carve(FakeSource(data), extensions=["jpg", "png"],
                           alignment=self.S, **kw)
        return [h for h in hits if h["offset"] == offset]

    def _partial(self, data, offset, length, reason, **kw):
        hits = self._at(data, offset, **kw)
        self.assertEqual(len(hits), 1, hits)
        h = hits[0]
        self.assertEqual((h["length"], h["method"], h["partial"]),
                         (length, "partial", {"reason": reason}))
        self.assertFalse(h["bounded"])
        return h

    def test_photo_overwritten_by_another_photo(self):
        lead = b"\x00" * (2 * self.S)
        cut = self._cut(_photo(seed=4), 20)
        second = _photo(seed=5)
        data = lead + cut + second + b"\x00" * 4096
        self._partial(data, len(lead), len(cut), "next_header")
        whole = self._at(data, len(lead) + len(cut))
        self.assertEqual([(h["length"], h["method"]) for h in whole],
                         [(len(second), "structure")])

    def test_photo_followed_by_an_empty_sector(self):
        cut = self._cut(_photo(), 12)
        self._partial(cut + b"\x00" * 4096, 0, len(cut), "empty_sector")
        self._partial(cut + b"\xff" * 4096, 0, len(cut), "empty_sector")

    def test_photo_overwritten_by_text(self):
        cut = self._cut(_photo(), 12)
        text = b"Dear Sir, please find the invoice attached.\r\n" * 200
        self._partial(cut + text, 0, len(cut), "not_image_data")

    def test_photo_overwritten_by_another_file_type(self):
        cut = self._cut(_photo(), 12)
        self._partial(cut + _zip(), 0, len(cut), "other_file")

    def test_noise_is_cut_at_the_sector_before_its_first_bad_marker(self):
        # Before this, the hit ran on to the end marker inside the noise.
        cut = self._cut(_photo(), 12)
        tail = b"\x12" * 100 + b"\xff\x37" + _noise(3000) + b"\xff\xd9" + \
            b"\x00" * 1024
        self._partial(cut + tail, 0, len(cut), "not_image_data")

    def test_photo_cut_off_at_the_end_of_the_data(self):
        cut = self._cut(_photo(), 12)
        self._partial(cut, 0, len(cut), "end_of_data")

    def test_allocated_data_stops_it(self):
        cut = self._cut(_photo(), 12)
        data = cut + _photo(seed=9)[2 * self.S:]
        self._partial(data, 0, len(cut), "allocated",
                      exclude=[[len(cut), len(data)]])

    def test_restart_markers_out_of_sequence(self):
        photo = _photo(restart_every=300)
        cut = self._cut(photo, 12)
        # Another restart-marked stream that does not continue the count.
        other = _scan_bytes(4096, 11, restart_every=300)
        at = other.find(b"\xff\xd0")
        tail = other[:at] + b"\xff\xd5" + other[at + 2:]
        got = self._at(cut + tail, 0)[0]
        self.assertEqual(got["partial"], {"reason": "not_image_data"})
        self.assertLessEqual(got["length"], len(cut) + at)
        self.assertGreaterEqual(got["length"], len(cut))

    def test_restart_marker_that_never_comes(self):
        photo = _photo(restart_every=300)
        cut = self._cut(photo, 12)
        # Data with no 0xFF at all (so no marker of any kind), not text.
        tail = bytes(b % 0xFE + 1 for b in _noise(8192, 12))
        got = self._at(cut + tail, 0)[0]
        self.assertEqual(got["partial"], {"reason": "not_image_data"})
        self.assertLess(got["length"], len(cut) + 3 * self.S)
        self.assertGreaterEqual(got["length"], len(cut))

    def test_progressive_photo_keeps_its_later_scans(self):
        photo = _photo(scan_len=4000, progressive=True)
        cut = self._cut(photo, 14)
        self.assertGreater(len(cut), photo.rfind(b"\xff\xda"))
        self._partial(cut + b"\x00" * 1024, 0, len(cut), "empty_sector")

    def test_headers_that_do_not_parse_are_not_carved(self):
        junk = b"\xff\xd8\xff\xe0\x00\x10" + _noise(6000)
        self.assertEqual(self._at(junk + b"\x00" * 1024, 0), [])
        # A frame header with the wrong length for its components.
        photo = bytearray(self._cut(_photo(), 12))
        at = photo.find(b"\xff\xc0")
        photo[at + 2:at + 4] = struct.pack(">H", 14)
        self.assertEqual(self._at(bytes(photo) + b"\x00" * 1024, 0), [])

    def test_whole_files_only_when_asked(self):
        cut = self._cut(_photo(), 12)
        self.assertEqual(self._at(cut + b"\x00" * 1024, 0, partial=False),
                         [])

    def test_a_whole_photo_is_not_partial(self):
        photo = _photo()
        hits = self._at(photo + b"\x00" * 1024, 0)
        self.assertEqual([(h["length"], h["method"]) for h in hits],
                         [(len(photo), "structure")])
        self.assertNotIn("partial", hits[0])

    def test_a_partial_hit_inside_another_is_dropped_a_whole_one_kept(self):
        # Cameras end the EXIF block with the next image's start-of-image,
        # so the main image reads as a second photo inside the first; and
        # the thumbnail inside it is a whole photo.
        thumb = _photo(scan_len=1500, seed=7)
        thumb += b"\x00" * (-len(thumb) % self.S)
        app1 = b"Exif\x00\x00" + b"\x00" * (self.S - 12) + thumb + b"\xff\xd8"
        head = b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
        inner = len(head) - 2
        self.assertEqual(inner % self.S, 0)
        photo = head + _photo(seed=8)[2:]
        cut = photo[:inner + 20 * self.S]
        hits = carve.carve(FakeSource(cut + b"\x00" * 2048),
                           extensions=["jpg"], alignment=self.S)
        got = [(h["offset"], h["method"]) for h in hits]
        self.assertIn((0, "partial"), got)
        self.assertIn((self.S, "structure"), got)
        self.assertNotIn(inner, [h["offset"] for h in hits])

    def test_png_keeps_every_chunk_whose_crc_checks(self):
        png = _png(idat_chunks=6)
        cut = png[:len(png) * 2 // 3]
        last = 8
        while True:
            n = struct.unpack(">I", png[last:last + 4])[0]
            if last + 12 + n > len(cut):
                break
            last += 12 + n
        data = cut + b"\x00" * (-len(cut) % self.S) + _noise(4096, 13)
        self._partial(data, 0, last, "checksum")
        self._partial(cut, 0, last, "end_of_data")

    def test_png_with_no_image_data_left_is_not_carved(self):
        png = _png()
        cut = png[:33 + 20]
        self.assertEqual(self._at(cut + _noise(2048), 0), [])


if __name__ == "__main__":
    unittest.main()
