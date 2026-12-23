import os
import struct
import sys
import unittest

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

    def test_ole_file_holding_another_ole_file_is_one_hit(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import imagebuild_office as office
        outer = office.build_cfb([("Embedded", office.build_doc()),
                                  ("WordDocument", b"W" * 5000)])
        data = outer + b"\x55" * 4096
        hits = self._carve(data, "doc")
        self.assertEqual([(h["offset"], h["length"]) for h in hits],
                         [(0, len(outer))])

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
        bmp = b"BM" + size.to_bytes(4, "little") + b"\x00" * 48 + pixels
        # Put the inner "BM" on a sector boundary so it reads as a header.
        at = bmp.find(b"BM", 2)
        bmp = bmp[:at] + b"\x00" * (-at % 512) + bmp[at:]
        bmp = b"BM" + len(bmp).to_bytes(4, "little") + bmp[6:]
        data = bmp + b"\x00" * 1024
        hits = self._carve(data, "bmp")
        self.assertEqual(hits[0]["offset"], 0)
        self.assertEqual(hits[0]["length"], len(bmp))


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
