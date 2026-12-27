"""Unit tests for engine.ewf2 (EWF2 / Ex01), fed synthetic images from
imagebuild_ewf2 -- built independently from libyal's EWF2 specification,
not from engine.ewf2 itself. Cross-validated during development against
pyewf (libewf's own Python bindings, the real reference implementation):
it reads these same synthetic fixtures identically to engine.ewf2. No
real-world Ex01 image is used or available; corroborate with another tool
before relying on this reader for a real exhibit.
"""

import hashlib
import os
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_ewf2 as build                                   # noqa: E402
from engine import chunktable, ewf, ewf2                                      # noqa: E402


class TempDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="strata-ewf2-test-")
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path


class Basics(TempDir):

    def test_looks_like_ewf2(self):
        self.assertTrue(ewf2.looks_like_ewf2(build.EVF2_SIG + bytes(100)))
        self.assertFalse(ewf2.looks_like_ewf2(b"EVF\x09\x0d\x0a\xff\x00"))

    def test_small_uncompressed_round_trips(self):
        data = bytes(range(256)) * 16            # 4096 bytes, 2 chunks
        path = self.write("a.Ex01", build.build_ex01(data, compress=False))
        img = ewf2.Ewf2Image(path)
        self.assertEqual(img.size, len(data))
        self.assertEqual(img.read_at(0, img.size), data)
        img.close()

    def test_compressed_round_trips(self):
        data = (bytes(range(256)) * 16) + (b"A" * 2048)   # compressible
        path = self.write("a.Ex01", build.build_ex01(data, compress=True))
        img = ewf2.Ewf2Image(path)
        self.assertEqual(img.read_at(0, img.size), data)
        img.close()

    def test_mixed_compressed_and_stored_chunks(self):
        compressible = bytes(range(256)) * 8      # 2048 bytes, compresses well
        incompressible = os.urandom(2048)
        data = compressible + incompressible
        path = self.write("a.Ex01", build.build_ex01(data, chunk_size=2048))
        img = ewf2.Ewf2Image(path)
        self.assertEqual(img.read_at(0, img.size), data)
        img.close()

    def test_partial_and_overlapping_reads(self):
        data = bytes((i * 7) & 0xFF for i in range(4096))
        path = self.write("a.Ex01", build.build_ex01(data, chunk_size=1024))
        img = ewf2.Ewf2Image(path)
        self.assertEqual(img.read_at(10, 100), data[10:110])
        self.assertEqual(img.read_at(1020, 20), data[1020:1040])  # crosses a chunk
        self.assertEqual(img.read_at(img.size - 5, 100), data[-5:])
        self.assertEqual(img.read_at(img.size, 10), b"")
        img.close()

    def test_read_seek_interface(self):
        data = bytes(range(256)) * 8
        path = self.write("a.Ex01", build.build_ex01(data, chunk_size=1024))
        img = ewf2.Ewf2Image(path)
        img.seek(100)
        self.assertEqual(img.read(50), data[100:150])
        self.assertEqual(img.read(), data[150:])
        img.close()

    def test_info_reports_format_and_sizes(self):
        data = bytes(range(256)) * 8
        path = self.write("a.Ex01", build.build_ex01(data, chunk_size=1024))
        img = ewf2.Ewf2Image(path)
        info = img.info()
        self.assertEqual(info["format"], "EWF v2 (Ex01)")
        self.assertEqual(info["size"], len(data))
        self.assertEqual(info["chunk_size"], 1024)
        self.assertEqual(info["bytes_per_sector"], 512)
        img.close()


class PatternFill(TempDir):

    def test_pattern_fill_chunk_round_trips(self):
        pattern = b"\xAB\xCD\x00\x00\x00\x00\x00\x00"
        chunk0 = bytes(range(256)) * 8
        chunk1 = pattern * (2048 // 8)
        data = chunk0 + chunk1
        path = self.write("a.Ex01", build.build_ex01(
            data, chunk_size=2048, pattern_fill_chunks={1}))
        img = ewf2.Ewf2Image(path)
        self.assertEqual(img.read_at(0, img.size), data)
        # The pattern chunk costs (almost) nothing on disk.
        self.assertLess(os.path.getsize(path), len(data))
        img.close()


class Metadata(TempDir):

    def test_device_and_case_tags_are_read(self):
        data = bytes(range(256)) * 8
        path = self.write("a.Ex01", build.build_ex01(
            data, chunk_size=1024,
            device_tags={"sn": "SN-123", "md": "Model X"},
            case_tags={"nm": "Case name", "ex": "J Examiner"}))
        img = ewf2.Ewf2Image(path)
        self.assertEqual(img.header["drive_serial_number"], "SN-123")
        self.assertEqual(img.header["drive_model"], "Model X")
        self.assertEqual(img.header["description"], "Case name")
        self.assertEqual(img.header["examiner"], "J Examiner")
        img.close()

    def test_escaped_tabs_and_newlines_round_trip(self):
        data = bytes(range(256)) * 8
        path = self.write("a.Ex01", build.build_ex01(
            data, chunk_size=1024,
            case_tags={"nm": "Name\twith\ttabs\nand\nnewlines"}))
        img = ewf2.Ewf2Image(path)
        self.assertEqual(img.header["description"], "Name\twith\ttabs\nand\nnewlines")
        img.close()

    def test_sectors_per_chunk_from_case_data(self):
        data = bytes(range(256)) * 16
        path = self.write("a.Ex01", build.build_ex01(data, chunk_size=2048))
        img = ewf2.Ewf2Image(path)
        self.assertEqual(img.sectors_per_chunk, 4)
        self.assertEqual(img.chunk_size, 2048)
        img.close()


class Hashes(TempDir):

    def test_matching_stored_hashes_verify(self):
        data = bytes(range(256)) * 16
        md5, sha1 = hashlib.md5(data).digest(), hashlib.sha1(data).digest()
        path = self.write("a.Ex01", build.build_ex01(data, md5=md5, sha1=sha1))
        img = ewf2.Ewf2Image(path)
        result = img.verify()
        self.assertEqual(result["computed_md5"], md5.hex())
        self.assertTrue(result["md5_match"])
        self.assertTrue(result["sha1_match"])
        img.close()

    def test_mismatched_stored_hash_does_not_verify(self):
        data = bytes(range(256)) * 16
        path = self.write("a.Ex01", build.build_ex01(data, md5=b"\x00" * 16))
        img = ewf2.Ewf2Image(path)
        self.assertFalse(img.verify()["md5_match"])
        img.close()

    def test_no_stored_hash_reports_none(self):
        data = bytes(range(256)) * 16
        path = self.write("a.Ex01", build.build_ex01(data))
        img = ewf2.Ewf2Image(path)
        result = img.verify()
        self.assertIsNone(result["stored_md5"])
        self.assertFalse(result["md5_match"])
        img.close()


class Refusals(TempDir):

    def test_encrypted_volume_is_refused(self):
        path = self.write("a.Ex01", build.build_encrypted_ex01())
        with self.assertRaises(ewf2.Ewf2Error):
            ewf2.Ewf2Image(path)

    def test_bzip2_compression_is_refused(self):
        path = self.write("a.Ex01", build.build_bzip2_ex01())
        with self.assertRaises(ewf2.Ewf2Error):
            ewf2.Ewf2Image(path)

    def test_unknown_compression_method_is_refused(self):
        seg = build.SegmentBuilder(compression_method=99)
        path = self.write("a.Ex01", seg.finish())
        with self.assertRaises(ewf2.Ewf2Error):
            ewf2.Ewf2Image(path)

    def test_not_an_ewf2_file_is_refused(self):
        path = self.write("a.Ex01", b"hello world" * 10)
        with self.assertRaises(ewf2.Ewf2Error):
            ewf2.Ewf2Image(path)

    def test_no_chunk_table_is_refused(self):
        seg = build.SegmentBuilder()
        seg.add_object_section(build.SECTION_DEVICE, {"bp": 512, "ts": 4})
        path = self.write("a.Ex01", seg.finish())
        with self.assertRaises(ewf2.Ewf2Error):
            ewf2.Ewf2Image(path)

    def test_open_image_dispatches_and_wraps_unsupported(self):
        path = self.write("a.Ex01", build.build_bzip2_ex01())
        with self.assertRaises(ewf.UnsupportedContainer):
            ewf.open_image(path)


class Dispatch(TempDir):

    def test_open_image_reads_a_real_ex01(self):
        data = bytes(range(256)) * 16
        path = self.write("a.Ex01", build.build_ex01(data))
        img = ewf.open_image(path)
        self.assertIsInstance(img, ewf2.Ewf2Image)
        self.assertEqual(img.read_at(0, img.size), data)
        img.close()


class SegmentDiscovery(TempDir):
    """String-level only: discover_segments() just needs the right names
    and a plausible signature to find and order a multi-segment set."""

    def test_numbered_ex01_segments_are_found_in_order(self):
        self.write("eX1.Ex01", build.EVF2_SIG + bytes(24))
        self.write("eX1.Ex02", build.EVF2_SIG + bytes(24))
        found = ewf.discover_segments(os.path.join(self.dir, "eX1.Ex01"))
        self.assertEqual([os.path.basename(p) for p in found],
                         ["eX1.Ex01", "eX1.Ex02"])

    def test_lettered_segments_follow_ex99(self):
        self.write("b.Ex01", build.EVF2_SIG + bytes(24))
        self.write("b.Ex99", build.EVF2_SIG + bytes(24))
        self.write("b.ExAA", build.EVF2_SIG + bytes(24))
        found = ewf.discover_segments(os.path.join(self.dir, "b.Ex01"))
        names = [os.path.basename(p) for p in found]
        self.assertEqual(names[0], "b.Ex01")
        self.assertEqual(names[-1], "b.ExAA")

    def test_lx01_naming_is_also_discovered(self):
        self.write("c.Lx01", build.EVF2_SIG + bytes(24))
        self.write("c.Lx02", build.EVF2_SIG + bytes(24))
        found = ewf.discover_segments(os.path.join(self.dir, "c.Lx01"))
        self.assertEqual(len(found), 2)

    def test_single_segment_with_no_siblings(self):
        path = self.write("solo.Ex01", build.EVF2_SIG + bytes(24))
        found = ewf.discover_segments(path)
        self.assertEqual(found, [path])


class Resilience(TempDir):
    """Damage degrades to zero-filled bytes and a finding, the same
    resilience EWF1's reader applies to a bad chunk -- it does not make
    the rest of the image unreadable."""

    def test_corrupted_compressed_chunk_zero_fills_with_a_finding(self):
        data = (b"A" * 2048) + (b"B" * 2048)
        seg = build.SegmentBuilder()
        seg.add_object_section(build.SECTION_DEVICE, {"bp": 512, "ts": 8})
        seg.add_object_section(build.SECTION_CASE, {"sb": 4, "tb": 2})
        chunks = [data[0:2048], data[2048:4096]]
        sectors_start = seg.length
        sectors = bytearray()
        entries = []
        for chunk in chunks:
            stored, flags = build.chunk_entry(chunk, True)
            entries.append((sectors_start + len(sectors), len(stored), flags))
            sectors += stored
        seg.add_section(build.SECTION_SECTORS, bytes(sectors))
        seg.add_table(0, entries)
        raw = bytearray(seg.finish())
        # Corrupt a byte well inside the first chunk's compressed bytes.
        raw[entries[0][0] + 3] ^= 0xFF
        path = self.write("a.Ex01", bytes(raw))
        img = ewf2.Ewf2Image(path)
        got = img.read_at(0, img.size)
        self.assertEqual(got[2048:], data[2048:])          # second chunk unaffected
        self.assertNotEqual(got[:2048], data[:2048])
        self.assertTrue(img.findings)
        img.close()

    def test_gap_in_chunk_table_zero_fills_that_chunk(self):
        # Build two independent one-chunk images and splice the second
        # image's table entries in at chunk index 2, leaving chunk 1 with
        # no entry at all.
        seg = build.SegmentBuilder()
        seg.add_object_section(build.SECTION_DEVICE, {"bp": 512, "ts": 12})
        seg.add_object_section(build.SECTION_CASE, {"sb": 4, "tb": 3})
        chunk0 = bytes(range(256)) * 8
        chunk2 = b"Z" * 2048
        sectors = chunk0 + chunk2
        seg.add_section(build.SECTION_SECTORS, sectors)
        base = seg.length - len(sectors) - build.SECTION_DESC_SIZE
        entries = [
            (base, len(chunk0), 0),
            (base + len(chunk0), len(chunk2), 0),
        ]
        # Deliberately number these as chunks 0 and 2, skipping 1.
        def table_section(first_chunk, entry):
            header = struct.pack("<QII", first_chunk, 1, 0)
            header += struct.pack("<I", zlib.adler32(header) & 0xFFFFFFFF)
            header += bytes(12)
            body = struct.pack("<QII", *entry)
            footer = struct.pack("<I", zlib.adler32(body) & 0xFFFFFFFF)
            footer += bytes(12)
            return header + body + footer

        seg.add_section(build.SECTION_TABLE, table_section(0, entries[0]))
        seg.add_section(build.SECTION_TABLE, table_section(2, entries[1]))

        path = self.write("a.Ex01", seg.finish())
        img = ewf2.Ewf2Image(path)
        self.assertEqual(len(img.chunks), 3)
        got = img.read_at(0, img.size)
        self.assertEqual(got[0:2048], chunk0)
        self.assertEqual(got[2048:4096], bytes(2048))     # the gap
        self.assertEqual(got[4096:6144], chunk2)
        self.assertTrue(any("gap" in f for f in img.findings))
        img.close()


class ChunkIndexBound(TempDir):

    def test_chunk_index_past_declared_size_is_ignored(self):
        data = b"A" * 2048
        seg = build.SegmentBuilder()
        seg.add_object_section(build.SECTION_DEVICE, {"bp": 512, "ts": 4})
        seg.add_object_section(build.SECTION_CASE, {"sb": 4, "tb": 1})
        seg.add_section(build.SECTION_SECTORS, data)
        base = seg.length - len(data) - build.SECTION_DESC_SIZE
        for first in (0, 1 << 40):
            header = struct.pack("<QII", first, 1, 0)
            header += struct.pack("<I", zlib.adler32(header) & 0xFFFFFFFF)
            header += bytes(12)
            body = struct.pack("<QII", base, len(data), 0)
            footer = struct.pack("<I", zlib.adler32(body) & 0xFFFFFFFF)
            footer += bytes(12)
            seg.add_section(build.SECTION_TABLE, header + body + footer)
        img = ewf2.Ewf2Image(self.write("a.Ex01", seg.finish()))
        self.assertEqual(len(img.chunks), 1)
        self.assertEqual(img.read_at(0, img.size), data)
        self.assertTrue(any("past" in f for f in img.findings))
        img.close()



class FuzzRegressions(TempDir):
    """Found by the Ex01 fuzz target (tests/fuzz.py)."""

    def test_missing_sectors_per_chunk_uses_the_default(self):
        # With no usable "sb" in the case data the chunk size stayed 0 and
        # every read raised ZeroDivisionError.
        data = bytes(range(256)) * 256           # two 32 KiB chunks
        for sb in (0, "x", -4):
            with self.subTest(sb=sb):
                path = self.write("a.Ex01", build.build_ex01(
                    data, chunk_size=32768, case_tags={"sb": sb}))
                img = ewf2.Ewf2Image(path)
                self.assertEqual(img.chunk_size, 32768)
                self.assertEqual(img.read_at(0, img.size), data)
                self.assertTrue(any("default" in f for f in img.findings))
                img.close()

    def test_negative_sector_count_reads_as_unsized(self):
        data = bytes(range(256)) * 8
        path = self.write("a.Ex01", build.build_ex01(
            data, chunk_size=1024, device_tags={"ts": -8}))
        img = ewf2.Ewf2Image(path)
        self.assertGreaterEqual(img.size, 0)
        self.assertEqual(img.read_at(0, len(data)), data)
        img.close()


if __name__ == "__main__":
    unittest.main()


def _descs(seg):
    """[(type, desc_pos, data_start, data_size)] of one in-memory segment,
    in file order (descriptors chain backwards from the end)."""
    out, pos = [], len(seg) - build.SECTION_DESC_SIZE
    while pos >= build.FILE_HEADER_SIZE:
        type_, _fl, prev, dsize = struct.unpack_from("<IIQQ", seg, pos)
        out.append((type_, pos, pos - dsize, dsize))
        if prev == 0 or prev >= pos:
            break
        pos = prev
    return list(reversed(out))


def _desc(seg, type_):
    return next(d for d in _descs(seg) if d[0] == type_)


def _refix(seg, desc_pos):
    struct.pack_into("<I", seg, desc_pos + 60,
                     zlib.adler32(bytes(seg[desc_pos:desc_pos + 60])) & 0xFFFFFFFF)


# 22 sectors in 4-sector chunks: five full chunks and one of 2 sectors.
SET_DATA = bytes((i * 7 + i // 512) & 0xFF for i in range(22 * 512))
CS = build.CHUNK_SIZE


def build_set(per_segment=2, md5=True, sha1=True, set_id=None):
    """Ex01 segments (bytes) holding SET_DATA, `per_segment` chunks each, with
    absolute chunk numbers in every table."""
    chunks = [SET_DATA[i:i + CS] for i in range(0, len(SET_DATA), CS)]
    groups = [chunks[i:i + per_segment] for i in range(0, len(chunks), per_segment)]
    set_id = set_id or bytes(range(100, 116))
    out, first = [], 0
    for n, group in enumerate(groups, 1):
        seg = build.SegmentBuilder(segment_number=n, segment_set_id=set_id)
        if n == 1:
            seg.add_object_section(build.SECTION_DEVICE,
                                   {"bp": 512, "ts": len(SET_DATA) // 512})
            seg.add_object_section(build.SECTION_CASE,
                                   {"sb": CS // 512, "tb": len(chunks)})
        blob, entries = bytearray(), []
        for chunk in group:
            stored, flags = build.chunk_entry(chunk, n % 2 == 0)
            entries.append((len(blob), len(stored), flags))
            blob += stored
        seg.add_section(build.SECTION_SECTORS, bytes(blob))
        base = seg.length - len(blob) - build.SECTION_DESC_SIZE
        seg.add_table(first, [(base + o, sz, fl) for o, sz, fl in entries])
        last = n == len(groups)
        if last:
            seg.add_hash(md5=hashlib.md5(SET_DATA).digest() if md5 else None,
                         sha1=hashlib.sha1(SET_DATA).digest() if sha1 else None)
        out.append(seg.finish(last=last))
        first += len(group)
    return out


class SegmentSet(TempDir):

    def open_set(self, segs, skip=()):
        for n, data in enumerate(segs, 1):
            if n not in skip:
                self.write("s.Ex%02d" % n, bytes(data))
        first = [n for n in range(1, len(segs) + 1) if n not in skip][0]
        img = ewf2.Ewf2Image(os.path.join(self.dir, "s.Ex%02d" % first))
        self.addCleanup(img.close)
        return img

    def test_intact_set_is_clean(self):
        img = self.open_set(build_set())
        v = img.verify()
        self.assertEqual(img.findings, [])
        self.assertEqual(v["verdict"], "verified")
        self.assertEqual(img.read_at(0, img.size), SET_DATA)

    def test_missing_tail_segment_is_reported(self):
        img = self.open_set(build_set(), skip=(3,))
        self.assertTrue(any("chunk tables end at chunk 4 of the 6" in f
                            for f in img.findings), img.findings)
        self.assertTrue(any("ends with a 'next'" in f for f in img.findings))
        v = img.verify()
        self.assertEqual(v["verdict"], "no_stored_hash")
        self.assertTrue(any("Only" in f for f in v["findings"]))
        self.assertEqual(v["computed_md5"],
                         hashlib.md5(img.read_at(0, img.size)).hexdigest())

    def test_missing_middle_segment_is_reported(self):
        img = self.open_set(build_set(), skip=(2,))
        self.assertTrue(any("Segment number 2 is missing" in f
                            for f in img.findings), img.findings)
        got = img.read_at(0, img.size)
        self.assertEqual(got[2 * CS:3 * CS], bytes(CS))
        self.assertEqual(got[4 * CS:], SET_DATA[4 * CS:])
        self.assertEqual(img.verify()["verdict"], "mismatch")

    def test_wrong_segment_number_is_reported(self):
        segs = [bytearray(x) for x in build_set()]
        struct.pack_into("<I", segs[1], 12, 7)
        img = self.open_set(segs)
        self.assertTrue(any("named as segment 2 but its file header says it "
                            "is segment 7" in f for f in img.findings),
                        img.findings)
        self.assertTrue(any("missing" in f for f in img.findings))
        # chunk numbers are absolute, so the data itself still reads
        self.assertEqual(img.read_at(0, img.size), SET_DATA)
        self.assertEqual(img.verify()["verdict"], "verified_with_findings")

    def test_duplicate_segment_number_is_reported(self):
        segs = build_set()
        segs[2] = segs[1]
        img = self.open_set(segs)
        self.assertTrue(any("claimed by more than one file" in f
                            for f in img.findings), img.findings)

    def test_segment_of_another_set_is_reported(self):
        segs = [bytearray(x) for x in build_set()]
        segs[1][16:32] = bytes(range(16))
        img = self.open_set(segs)
        self.assertTrue(any("s.Ex02" in f and "different segment set" in f
                            for f in img.findings), img.findings)
        self.assertEqual(img.verify()["verdict"], "verified_with_findings")

    def test_swapped_file_names_are_reported(self):
        a, b, c = build_set()
        img = self.open_set([a, c, b])
        self.assertTrue(any("named as segment 2 but its file header says it "
                            "is segment 3" in f for f in img.findings))
        self.assertEqual(img.read_at(0, img.size), SET_DATA)


class StoredHashChecks(TempDir):

    def open_last_modified(self, mutate, **kw):
        segs = [bytearray(x) for x in build_set(**kw)]
        mutate(segs[-1])
        for n, data in enumerate(segs, 1):
            self.write("h.Ex%02d" % n, bytes(data))
        img = ewf2.Ewf2Image(os.path.join(self.dir, "h.Ex01"))
        self.addCleanup(img.close)
        return img

    def test_zeroed_md5_is_not_read_as_never_stored(self):
        def zero(seg):
            d = _desc(seg, 8)
            seg[d[2]:d[2] + d[3]] = bytes(d[3])
        img = self.open_last_modified(zero)
        self.assertTrue(any("stored MD5 is all zeros" in f
                            for f in img.findings), img.findings)
        v = img.verify()
        self.assertIsNone(v["stored_md5"])
        self.assertTrue(v["sha1_match"])
        self.assertEqual(v["verdict"], "verified_with_findings")

    def test_zeroed_sha1_and_md5_give_no_stored_hash(self):
        def zero(seg):
            for t in (8, 9):
                d = _desc(seg, t)
                seg[d[2]:d[2] + d[3]] = bytes(d[3])
        v = self.open_last_modified(zero).verify()
        self.assertEqual(v["verdict"], "no_stored_hash")
        self.assertEqual(sum("all zeros" in f for f in v["findings"]), 2)

    def test_hash_section_cut_off(self):
        def cut(seg):
            d = _desc(seg, 8)
            struct.pack_into("<Q", seg, d[1] + 16, 8)   # declares 8 bytes
            _refix(seg, d[1])
        img = self.open_last_modified(cut)
        self.assertTrue(any("MD5 section" in f and "cut off" in f
                            for f in img.findings), img.findings)
        self.assertIsNone(img.verify()["stored_md5"])

    def test_hash_checksum_failure_is_reported(self):
        def flip(seg):
            seg[_desc(seg, 9)[2]] ^= 0x01
        img = self.open_last_modified(flip)
        self.assertTrue(any("SHA1 section" in f and "Adler-32" in f
                            for f in img.findings), img.findings)
        self.assertEqual(img.verify()["verdict"], "mismatch")

    def test_table_entries_checksum(self):
        segs = [bytearray(x) for x in build_set()]
        d = _desc(segs[0], build.SECTION_TABLE)
        segs[0][d[2] + 32 + 16 * 1 + 9] ^= 0x01     # a byte of entry 1
        img = self.open_set_files(segs)
        self.assertTrue(any("entries checksum" in f for f in img.findings),
                        img.findings)

    def open_set_files(self, segs):
        for n, data in enumerate(segs, 1):
            self.write("t.Ex%02d" % n, bytes(data))
        img = ewf2.Ewf2Image(os.path.join(self.dir, "t.Ex01"))
        self.addCleanup(img.close)
        return img


class ChunkClamp(TempDir):

    def test_overlong_stored_last_chunk_is_clamped(self):
        # 22 sectors, last chunk 2 sectors: a stored chunk entry longer than
        # that must not add bytes after the image
        data = bytes(range(256)) * 20              # 10 sectors: 2 chunks + 2
        path = self.write("c.Ex01", build.build_ex01(data, compress=False))
        img = ewf2.Ewf2Image(path)
        self.addCleanup(img.close)
        c = img.chunks[-1]
        # reads 4 bytes of the table
        img.chunks.add(len(img.chunks) - 1, c.seg, chunktable.ENTRY.pack(
            c.offset, c.size + 4, c.flags))
        got = img.read_at(0, 10 ** 6)
        self.assertEqual(len(got), len(data))
        self.assertTrue(any("Chunk 2 holds" in f for f in img.findings))
        self.assertEqual(img.verify()["computed_md5"],
                         hashlib.md5(got).hexdigest())

    def test_findings_are_not_repeated(self):
        segs = build_set()
        seg = bytearray(segs[0])
        d = _desc(seg, build.SECTION_SECTORS)
        seg[d[2] + 3] ^= 0xFF                      # first stored chunk's data
        segs[0] = bytes(seg)
        for n, data in enumerate(segs, 1):
            self.write("d.Ex%02d" % n, bytes(data))
        img = ewf2.Ewf2Image(os.path.join(self.dir, "d.Ex01"))
        self.addCleanup(img.close)
        img._cache_max = 1
        img.read_at(0, img.size)
        first = list(img.findings)
        self.assertTrue(first)
        img.read_at(0, img.size)
        img.verify()
        img.verify()
        self.assertEqual(img.findings, first)
        self.assertEqual(img.verify()["findings"], first)


class ReviewRegressions2(SegmentSet):

    def test_damaged_segment_number_is_bounded(self):
        segs = [bytearray(b) for b in build_set()]
        struct.pack_into("<I", segs[1], 12, 0x7FFFFFFF)
        img = self.open_set([bytes(b) for b in segs])
        self.assertTrue(any("not plausible" in f for f in img.findings),
                        img.findings)
        self.assertTrue(all(len(f) < 2000 for f in img.findings))

    def test_gaps_are_listed_as_ranges(self):
        text = ewf2._range_text([2, 3, 4, 5, 9, 12, 13])
        self.assertEqual(text, "2-5, 9, 12-13")

    def test_name_numbers_past_exzz(self):
        self.assertEqual(ewf2._name_number2("a.Ex01", "E"), 1)
        self.assertEqual(ewf2._name_number2("a.ExAA", "E"), 100)
        self.assertEqual(ewf2._name_number2("a.ExZZ", "E"), 775)
        self.assertEqual(ewf2._name_number2("a.EyAA", "E"), 776)
        self.assertIsNone(ewf2._name_number2("a.LxAA", "E"))

    def test_good_set_with_one_renamed_file_has_no_name_finding(self):
        img = ewf2.Ewf2Image(self.write("disk.Ex01", build_set(per_segment=6)[0]))
        self.addCleanup(img.close)
        self.assertFalse(any("named as" in f for f in img.findings))

