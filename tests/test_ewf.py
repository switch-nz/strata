"""Unit tests for image containers (engine.ewf): EWF v1 segment sets, raw
images, split raw sets and OffsetReader, fed files from imagebuild_ewf."""

import gc
import hashlib
import io
import os
import struct
import sys
import tempfile
import unittest
import warnings
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_ewf as build                                    # noqa: E402
from engine import ewf                                            # noqa: E402

MEDIA = build.media()                  # 14 sectors: 3 full chunks + 1 short


class TempDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="strata-ewf-test-")
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def write_segments(self, segments, stem="x"):
        paths = [self.write(os.path.basename(n), s) for n, s in
                 zip(build.segment_names(stem, len(segments)), segments)]
        return paths[0]

    def open(self, path):
        img = ewf.open_image(path)
        self.addCleanup(img.close)
        return img


class SingleSegment(TempDir):
    def setUp(self):
        super(SingleSegment, self).setUp()
        self.img = self.open(self.write_segments(build.build_e01()))

    def test_opens_as_ewf(self):
        self.assertIsInstance(self.img, ewf.EwfImage)

    def test_volume_geometry(self):
        info = self.img.info()
        self.assertEqual(info["format"], "EWF v1 (E01)")
        self.assertEqual(info["segments"], ["x.E01"])
        self.assertEqual(info["size"], len(MEDIA))
        self.assertEqual(info["sector_count"], 14)
        self.assertEqual(info["bytes_per_sector"], 512)
        self.assertEqual(info["sectors_per_chunk"], build.SECTORS_PER_CHUNK)
        self.assertEqual(info["chunk_size"], build.CHUNK_SIZE)
        self.assertEqual(info["chunk_count"], 4)
        self.assertEqual(info["compressed_chunks"], 2)
        self.assertEqual(info["media_type"], 1)
        self.assertEqual(info["compression_level"], 1)
        self.assertEqual(info["findings"], [])

    def test_header_section(self):
        acq = self.img.info()["acquisition"]
        self.assertEqual(acq["case_number"], "CASE-1")
        self.assertEqual(acq["evidence_number"], "EV-7")
        self.assertEqual(acq["examiner"], "Examiner")
        self.assertEqual(acq["acquisition_date"], "2026 9 16 10 0 0")

    def test_newer_header(self):
        """Its dates are seconds since 1970, and it names the drive."""
        text = ("3\nmain\nn\tt\tmd\tsn\tm\tu\n"
                "EV-7\t\tDisk A\t0042\t1644987120\t1644987120\n\n")
        self.img.header = {}
        self.img._section_data = lambda *a: zlib.compress(
            text.encode("utf-16-le"))
        self.img._parse_header(0, None, True)
        self.assertEqual(self.img.header, {
            "evidence_number": "EV-7", "drive_model": "Disk A",
            "drive_serial_number": "0042",
            "acquisition_date": "2022-02-16 04:52:00 UTC",
            "system_date": "2022-02-16 04:52:00 UTC"})

    def test_read_back_mixed_chunks(self):
        self.assertEqual(self.img.read_at(0, len(MEDIA)), MEDIA)
        self.assertEqual(self.img.findings, [])

    def test_read_across_chunk_boundaries(self):
        for off, n in ((2000, 100), (4095, 2), (6000, 5000), (0, 1)):
            self.assertEqual(self.img.read_at(off, n), MEDIA[off:off + n])

    def test_read_past_end(self):
        self.assertEqual(self.img.read_at(len(MEDIA), 10), b"")
        with self.assertRaises(ValueError):
            self.img.read_at(-1, 10)

    def test_file_like_read_and_seek(self):
        self.img.seek(100)
        self.assertEqual(self.img.read(10), MEDIA[100:110])
        self.assertEqual(self.img.seek(5, io.SEEK_CUR), 115)
        self.img.seek(-12, io.SEEK_END)
        self.assertEqual(self.img.read(), MEDIA[-12:])

    def test_stored_md5_and_verify(self):
        md5 = hashlib.md5(MEDIA).hexdigest()
        self.assertEqual(self.img.stored_md5, md5)
        got = self.img.verify()
        self.assertEqual(got["computed_md5"], md5)
        self.assertEqual(got["computed_sha1"], hashlib.sha1(MEDIA).hexdigest())
        self.assertTrue(got["md5_match"])
        self.assertIsNone(got["stored_sha1"])

    def test_all_uncompressed_and_all_compressed(self):
        for name, fn in (("u", lambda i: False), ("c", lambda i: True)):
            path = self.write_segments(build.build_e01(compress=fn), name)
            img = self.open(path)
            self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
            self.assertEqual(img.findings, [])


class SplitSegments(TempDir):
    def test_e01_e02_read_back(self):
        segs = build.build_e01(per_segment=2)
        self.assertEqual(len(segs), 2)
        img = self.open(self.write_segments(segs))
        self.assertEqual(img.info()["segments"], ["x.E01", "x.E02"])
        self.assertEqual(len(img.chunks), 4)
        self.assertEqual([c.seg for c in img.chunks], [0, 0, 1, 1])
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertTrue(img.verify()["md5_match"])
        self.assertEqual(img.findings, [])

    def test_three_segments_opened_from_the_middle(self):
        self.write_segments(build.build_e01(per_segment=1), "m")
        img = self.open(os.path.join(self.dir, "m.E02"))
        self.assertEqual(len(img.segment_paths), 4)
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_discover_segments_orders_numerically(self):
        for ext in ("E10", "E02", "E01", "E09"):
            self.write("s." + ext, b"")
        self.write("other.E03", b"")
        got = [os.path.basename(p) for p in
               ewf.discover_segments(os.path.join(self.dir, "s.E01"))]
        self.assertEqual(got, ["s.E01", "s.E02", "s.E09", "s.E10"])

    # A three-letter sibling such as x.txt fits the lettered segment names
    # used past .E99, so it must not join a set that has no .E99.
    def test_unrelated_sidecar_file_is_not_a_segment(self):
        path = self.write_segments(build.build_e01())
        self.write("x.txt", b"acquisition notes\n")
        img = self.open(path)
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertEqual(img.info()["segments"], ["x.E01"])

    def test_lettered_segments_follow_e99_when_they_are_ewf(self):
        for n in range(1, 100):
            self.write("s.E%02d" % n, b"")
        self.write("s.EAB", ewf.EVF_SIG)
        self.write("s.EAA", ewf.EVF_SIG)
        self.write("s.txt", b"acquisition notes\n")
        got = [os.path.basename(p) for p in
               ewf.discover_segments(os.path.join(self.dir, "s.E01"))]
        self.assertEqual(got, ["s.E%02d" % n for n in range(1, 100)]
                         + ["s.EAA", "s.EAB"])


class Integrity(TempDir):
    def corrupt(self, index, fn):
        def mutate(i, raw):
            return fn(raw) if i == index else raw
        img = self.open(self.write_segments(
            build.build_e01(chunk_mutator=mutate)))
        return img, img.read_at(0, len(MEDIA))

    @staticmethod
    def flip(pos):
        def fn(raw):
            b = bytearray(raw)
            b[pos] ^= 0x01
            return bytes(b)
        return fn

    def test_uncompressed_chunk_checksum_mismatch_is_reported(self):
        img, data = self.corrupt(1, self.flip(5))
        self.assertNotEqual(data, MEDIA)
        self.assertTrue(any("Chunk 1" in f and "Adler-32" in f
                            for f in img.findings), img.findings)

    def test_corrupt_compressed_chunk_is_reported(self):
        img, data = self.corrupt(0, self.flip(20))
        self.assertEqual(len(data), len(MEDIA))
        self.assertEqual(data[:build.CHUNK_SIZE], bytes(build.CHUNK_SIZE))
        self.assertTrue(any("Chunk 0" in f for f in img.findings))

    def test_verify_detects_mismatch(self):
        img, _data = self.corrupt(1, self.flip(5))
        self.assertFalse(img.verify()["md5_match"])

    def test_truncated_compressed_chunk_is_reported(self):
        img, data = self.corrupt(0, lambda raw: raw[:len(raw) // 2])
        self.assertTrue(any("Chunk 0" in f for f in img.findings),
                        "short read (%d of %d bytes) with no finding"
                        % (len(data), len(MEDIA)))

    def test_truncated_chunk_does_not_end_the_read(self):
        # Chunk 0 is cut short; everything after it must still read, at the
        # right offsets, with the missing part of chunk 0 as zeros.
        img, data = self.corrupt(0, lambda raw: raw[:len(raw) // 2])
        cs = build.CHUNK_SIZE
        self.assertEqual(len(data), len(MEDIA))
        self.assertEqual(data[cs:], MEDIA[cs:])
        got = len(data[:cs].rstrip(b"\x00"))
        self.assertEqual(data[:got], MEDIA[:got])

    def test_damaged_compressed_chunk_is_zero_filled_not_partial(self):
        # Half the chunk as a flushed deflate block, then an invalid block.
        # What decoded before the error is unverified, so none of it is used.
        half = build.CHUNK_SIZE // 2

        def damaged(raw):
            co = zlib.compressobj()
            return (co.compress(MEDIA[:half]) + co.flush(zlib.Z_SYNC_FLUSH)
                    + b"\xff\xff\xff\xff")
        img, data = self.corrupt(0, damaged)
        self.assertTrue(any("Chunk 0" in f for f in img.findings))
        self.assertEqual(data[:build.CHUNK_SIZE], bytes(build.CHUNK_SIZE))
        self.assertEqual(data[build.CHUNK_SIZE:], MEDIA[build.CHUNK_SIZE:])

    def test_compressed_chunk_missing_only_its_checksum_is_reported(self):
        img, data = self.corrupt(0, lambda raw: raw[:-4])
        self.assertTrue(any("Chunk 0" in f and "verified" in f
                            for f in img.findings))
        self.assertEqual(data, MEDIA)

    def test_short_final_compressed_chunk_is_not_a_finding(self):
        img = self.open(self.write_segments(
            build.build_e01(compress=lambda i: True)))
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertEqual([f for f in img.findings if "Chunk" in f], [])

    def test_section_descriptor_checksum_mismatch_is_reported(self):
        seg = bytearray(build.build_e01()[0])
        seg[13 + 60] ^= 0xFF                 # padding of the header section
        img = self.open(self.write_segments([bytes(seg)]))
        self.assertTrue(any("descriptor checksum" in f for f in img.findings))
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_table_header_checksum_mismatch_is_reported(self):
        seg = bytearray(build.build_e01()[0])
        table = self.find_section(seg, "table")
        seg[table + build.DESC + 4] ^= 0xFF    # padding inside table header
        img = self.open(self.write_segments([bytes(seg)]))
        self.assertTrue(any("Table header checksum" in f
                            for f in img.findings))

    @staticmethod
    def find_section(seg, type_):
        off = 13
        while True:
            name = bytes(seg[off:off + 16]).split(b"\x00")[0].decode()
            if name == type_:
                return off
            off = struct.unpack_from("<Q", seg, off + 16)[0]


def _sections(seg):
    """[(type, start, size)] of one in-memory segment, following the chain."""
    out, off = [], 13
    while True:
        name = bytes(seg[off:off + 16]).split(b"\x00")[0].decode()
        nxt, size = struct.unpack_from("<QQ", seg, off + 16)
        out.append((name, off, size))
        if name in ("done", "next") or nxt <= off:
            return out
        off = nxt


def _section(seg, type_):
    return next(s for s in _sections(seg) if s[0] == type_)


def _fix_adler(seg, start, length, at):
    """Recompute the Adler-32 of seg[start:start+length] into seg[at:at+4]."""
    struct.pack_into("<I", seg, at, zlib.adler32(bytes(seg[start:start + length]))
                     & 0xFFFFFFFF)


class SegmentSets(TempDir):
    """A set of segment files is checked against itself: the number in each
    file header, the sections each ends with, the chunk counts."""

    def four(self, **kw):
        # 14 sectors in 4-sector chunks: four chunks, one per segment.
        return build.build_e01(per_segment=1, **kw)

    def open_named(self, files):
        """files: {extension: bytes}."""
        for ext, data in files.items():
            self.write("x." + ext, data)
        img = self.open(os.path.join(self.dir, "x.E01"))
        return img

    def names(self, segs, order=None):
        order = order or range(1, len(segs) + 1)
        return {"E%02d" % n: bytes(s) for n, s in zip(order, segs)}

    def test_intact_set_is_clean_and_verified(self):
        img = self.open_named(self.names(self.four()))
        v = img.verify()
        self.assertEqual(img.findings, [])
        self.assertEqual(v["verdict"], "verified")
        self.assertEqual(v["findings"], [])
        self.assertTrue(v["md5_match"])

    def test_missing_middle_segment_keeps_later_chunks_in_place(self):
        segs = self.four()
        files = self.names(segs)
        del files["E02"]
        img = self.open_named(files)
        cs = build.CHUNK_SIZE
        self.assertTrue(any("x.E02 is missing" in f for f in img.findings),
                        img.findings)
        data = img.read_at(0, img.size)
        self.assertEqual(len(data), len(MEDIA))
        self.assertEqual(data[:cs], MEDIA[:cs])
        self.assertEqual(data[cs:2 * cs], bytes(cs))      # what E02 held
        self.assertEqual(data[2 * cs:], MEDIA[2 * cs:])   # not shifted
        v = img.verify()
        self.assertEqual(v["verdict"], "mismatch")
        self.assertEqual(v["computed_md5"], hashlib.md5(data).hexdigest())

    def test_missing_first_segment_is_placed_from_the_data_section(self):
        files = self.names(self.four())
        del files["E01"]
        img = self.open(self.write_files(files, "x.E02"))
        cs = build.CHUNK_SIZE
        self.assertEqual(img.size, len(MEDIA))
        self.assertTrue(any("x.E01 is missing" in f for f in img.findings))
        self.assertEqual(img.read_at(cs, img.size - cs), MEDIA[cs:])

    def write_files(self, files, open_name):
        for ext, data in files.items():
            self.write("x." + ext, data)
        return os.path.join(self.dir, open_name)

    def test_missing_last_segment_is_reported(self):
        files = self.names(self.four())
        del files["E04"]
        img = self.open_named(files)
        self.assertTrue(any("does not end with a 'done'" in f
                            for f in img.findings), img.findings)
        self.assertTrue(any("tables hold 3 chunks" in f for f in img.findings))
        v = img.verify()
        self.assertEqual(v["verdict"], "no_stored_hash")
        self.assertTrue(any("Only" in f and "could be read" in f
                            for f in v["findings"]))

    def test_swapped_segment_names_still_verify(self):
        a, b, c, d = self.four()
        img = self.open_named({"E01": a, "E02": c, "E03": b, "E04": d})
        v = img.verify()
        self.assertTrue(v["md5_match"])
        self.assertEqual(v["computed_md5"], hashlib.md5(MEDIA).hexdigest())
        self.assertEqual(v["verdict"], "verified_with_findings")
        self.assertTrue(any("named as segment 2 but its file header says it "
                            "is segment 3" in f for f in img.findings))

    def test_duplicate_segment_is_read_once(self):
        a, b, c, d = self.four()
        img = self.open_named({"E01": a, "E02": b, "E03": b, "E04": d})
        self.assertTrue(any("Segment number 2 is claimed by more than one "
                            "file" in f for f in img.findings), img.findings)
        # the copy adds no chunks: segment 3 is what is missing
        self.assertTrue(any("x.E03 is missing" in f for f in img.findings))
        cs = build.CHUNK_SIZE
        data = img.read_at(0, img.size)
        self.assertEqual(data[:2 * cs], MEDIA[:2 * cs])
        self.assertEqual(data[2 * cs:3 * cs], bytes(cs))
        self.assertEqual(data[3 * cs:], MEDIA[3 * cs:])

    def test_wrong_segment_number_is_reported(self):
        a, b, c, d = self.four()
        b = bytearray(b)
        struct.pack_into("<H", b, 9, 7)
        img = self.open_named({"E01": a, "E02": bytes(b), "E03": c, "E04": d})
        self.assertTrue(any("named as segment 2 but its file header says it "
                            "is segment 7" in f for f in img.findings))
        self.assertTrue(any("missing" in f for f in img.findings))

    def test_chunk_count_disagreeing_with_volume_is_reported(self):
        seg = bytearray(build.build_e01()[0])
        vol = _section(seg, "volume")
        body = vol[1] + build.DESC
        struct.pack_into("<I", seg, body + 4, 9)
        _fix_adler(seg, body, 1048, body + 1048)
        img = self.open(self.write_segments([bytes(seg)]))
        self.assertTrue(any("tables hold 4 chunks where the volume section "
                            "declares 9" in f for f in img.findings),
                        img.findings)
        self.assertTrue(any("needs 4" in f for f in img.findings))

    def test_sector_count_disagreeing_with_tables_is_reported(self):
        seg = bytearray(build.build_e01()[0])
        body = _section(seg, "volume")[1] + build.DESC
        struct.pack_into("<Q", seg, body + 16, 30)
        _fix_adler(seg, body, 1048, body + 1048)
        img = self.open(self.write_segments([bytes(seg)]))
        self.assertTrue(any("declared sector count needs 8" in f
                            for f in img.findings), img.findings)


class StoredHashes(TempDir):
    def one(self, mutate=None, **kw):
        seg = bytearray(build.build_e01(**kw)[0])
        if mutate:
            mutate(seg)
        return self.open(self.write_segments([bytes(seg)]))

    def test_zeroed_hash_is_not_read_as_never_stored(self):
        def zero(seg):
            sec = _section(seg, "hash")
            seg[sec[1] + build.DESC:sec[1] + sec[2]] = bytes(sec[2] - build.DESC)
        img = self.one(zero)
        v = img.verify()
        self.assertIsNone(v["stored_md5"])
        self.assertEqual(v["verdict"], "no_stored_hash")
        self.assertTrue(any("stored MD5" in f and "all zeros" in f
                            for f in v["findings"]), v["findings"])

    def test_cut_off_hash_section_is_a_finding(self):
        seg = build.build_e01()[0]
        sec = _section(bytearray(seg), "hash")
        img = self.open(self.write_segments(
            [seg[:sec[1] + build.DESC + 8]]))
        self.assertTrue(any("'hash' section" in f and "cut off" in f
                            for f in img.findings), img.findings)
        self.assertIsNone(img.verify()["stored_md5"])

    def test_hash_and_digest_that_disagree_are_reported(self):
        md5 = hashlib.md5(MEDIA).digest()
        img = self.one(digest=(bytes(16 * [1]), hashlib.sha1(MEDIA).digest()))
        self.assertEqual(img.stored_md5, bytes(16 * [1]).hex())
        self.assertNotEqual(img.stored_md5, md5.hex())
        self.assertTrue(any("'hash' section" in f and "disagree" in f
                            for f in img.findings), img.findings)
        self.assertEqual(img.verify()["verdict"], "mismatch")

    def test_agreeing_hash_and_digest_are_clean(self):
        img = self.one(digest=(hashlib.md5(MEDIA).digest(),
                               hashlib.sha1(MEDIA).digest()))
        v = img.verify()
        self.assertEqual(v["findings"], [])
        self.assertTrue(v["md5_match"] and v["sha1_match"])
        self.assertEqual(v["verdict"], "verified")

    def test_hash_body_checksum_is_checked(self):
        def flip(seg):
            sec = _section(seg, "hash")
            seg[sec[1] + build.DESC + 3] ^= 0x01
        img = self.one(flip)
        self.assertTrue(any("'hash'" in f and "Adler-32" in f
                            for f in img.findings), img.findings)

    def test_verdict_values(self):
        img = self.one()
        self.assertEqual(img.verify()["verdict"], "verified")
        img.findings.append("something odd")
        self.assertEqual(img.verify()["verdict"], "verified_with_findings")
        img.stored_md5 = "00" * 16
        self.assertEqual(img.verify()["verdict"], "mismatch")
        img.stored_md5 = None
        self.assertEqual(img.verify()["verdict"], "no_stored_hash")

    def test_verify_keeps_its_old_keys(self):
        v = self.one().verify()
        for key in ("computed_md5", "computed_sha1", "stored_md5",
                    "stored_sha1", "md5_match", "sha1_match"):
            self.assertIn(key, v)


class SectionChecksums(TempDir):
    def one(self, mutate):
        seg = bytearray(build.build_e01()[0])
        mutate(seg)
        return self.open(self.write_segments([bytes(seg)]))

    def test_volume_body_checksum(self):
        def flip(seg):
            seg[_section(seg, "volume")[1] + build.DESC + 1000] ^= 0xFF
        img = self.one(flip)
        self.assertTrue(any("'volume'" in f and "Adler-32" in f
                            for f in img.findings), img.findings)
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_table_entries_checksum(self):
        def flip(seg):
            seg[_section(seg, "table")[1] + build.DESC + 24 + 4] ^= 0x01
        img = self.one(flip)
        self.assertTrue(any("Table entries checksum" in f
                            for f in img.findings), img.findings)

    def test_table_and_table2_that_differ_are_reported(self):
        def flip(seg):
            seg[_section(seg, "table2")[1] + build.DESC + 24 + 8] ^= 0x01
        img = self.one(flip)
        self.assertTrue(any("backup table2" in f and "differ" in f
                            for f in img.findings), img.findings)
        # table is intact, so its offsets are the ones used
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_damaged_table_is_replaced_by_an_intact_table2(self):
        def flip(seg):
            seg[_section(seg, "table")[1] + build.DESC + 24 + 8] ^= 0x01
        img = self.one(flip)
        self.assertTrue(any("table2 was used" in f for f in img.findings),
                        img.findings)
        v = img.verify()
        self.assertEqual(v["computed_md5"], hashlib.md5(MEDIA).hexdigest())
        self.assertEqual(v["verdict"], "verified_with_findings")

    def test_damaged_header_section_is_reported(self):
        def flip(seg):
            seg[_section(seg, "header")[1] + build.DESC + 10] ^= 0x20
        img = self.one(flip)
        self.assertTrue(any("Header section" in f for f in img.findings),
                        img.findings)


class ChunkLengths(TempDir):
    """Every chunk is clamped to the length the image expects of it, and
    verify() hashes what read_at() serves."""

    def test_long_payload_in_the_short_last_chunk_is_cut(self):
        # chunk 3 (stored) is the short one: 1024 bytes
        img = self.open(self.write_segments(build.build_e01(
            chunk_mutator=lambda i, raw: raw + b"JUNKJUNK" if i == 3 else raw)))
        data = img.read_at(0, 10 ** 6)
        self.assertEqual(len(data), len(MEDIA))
        self.assertTrue(any("Chunk 3 holds" in f and "extra bytes" in f
                            for f in img.findings), img.findings)
        v = img.verify()
        self.assertEqual(v["computed_md5"], hashlib.md5(data).hexdigest())

    def test_failed_short_last_chunk_is_zero_filled_to_its_own_length(self):
        img = self.open(self.write_segments(build.build_e01(
            compress=lambda i: True,
            chunk_mutator=lambda i, raw: b"\xff" * len(raw) if i == 3 else raw)))
        data = img.read_at(0, 10 ** 6)
        self.assertEqual(len(data), len(MEDIA))
        v = img.verify()
        self.assertEqual(v["computed_md5"], hashlib.md5(data).hexdigest())
        self.assertEqual(data[3 * build.CHUNK_SIZE:], bytes(1024))

    def test_findings_are_not_repeated(self):
        segs = build.build_e01(
            chunk_mutator=lambda i, raw: raw[:-1] + b"\x00"
            if i == 1 else raw)
        path = self.write_segments(segs)
        img = ewf.EwfImage(path, cache_chunks=1)
        self.addCleanup(img.close)
        img.read_at(0, len(MEDIA))
        first = list(img.findings)
        img.read_at(0, len(MEDIA))
        img.verify()
        img.verify()
        self.assertEqual(img.findings, first)
        self.assertEqual(len(set(img.findings)), len(img.findings))
        self.assertEqual(img.verify()["findings"], first)


class RawVerdict(TempDir):
    def test_raw_verify_has_a_verdict(self):
        img = self.open(self.write("a.dd", MEDIA))
        v = img.verify()
        self.assertEqual(v["verdict"], "no_stored_hash")
        self.assertEqual(v["findings"], [])
        self.assertEqual(v["computed_md5"], hashlib.md5(MEDIA).hexdigest())


class Robustness(TempDir):
    def test_garbage_after_signature(self):
        path = self.write("g.E01", build.EVF_SIG + bytes(500))
        with self.assertRaises(ewf.EwfError):
            ewf.EwfImage(path)

    def test_signature_only(self):
        with self.assertRaises(ewf.EwfError):
            ewf.EwfImage(self.write("s.E01", build.EVF_SIG))

    def test_not_ewf_at_all(self):
        with self.assertRaises(ewf.EwfError):
            ewf.EwfImage(self.write("n.E01", b"hello world" * 100))

    def test_malformed_ewf2_is_refused(self):
        # EWF2 is now read (engine/ewf2.py); a signature with no valid
        # section structure behind it still fails to open, as
        # UnsupportedContainer -- the same exception shape every other
        # recognised-but-unreadable container uses.
        with self.assertRaises(ewf.UnsupportedContainer):
            ewf.open_image(self.write("v2.Ex01", ewf.EVF2_SIG + bytes(100)))

    def test_known_unsupported_container(self):
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(self.write("q.qcow2", b"QFI\xfb" + bytes(100)))
        self.assertIn("QCOW", cm.exception.format)

    def test_truncated_at_every_section_boundary(self):
        seg = build.build_e01()[0]
        cuts = [13 + 38, len(seg) // 3, len(seg) // 2, len(seg) - 200,
                len(seg) - build.DESC - 10]
        for cut in cuts:
            path = self.write("t%d.E01" % cut, seg[:cut])
            try:
                img = ewf.EwfImage(path)
            except ewf.EwfError:
                continue
            try:
                img.read_at(0, len(MEDIA))
                img.info()
            finally:
                img.close()

    def test_truncated_before_hash_still_reads(self):
        seg = build.build_e01()[0]
        hash_at = Integrity.find_section(seg, "hash")
        img = self.open(self.write_segments([seg[:hash_at]]))
        self.assertIsNone(img.stored_md5)
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertFalse(img.verify()["md5_match"])

    def test_non_advancing_section_chain(self):
        seg = bytearray(build.build_e01()[0])
        at = Integrity.find_section(seg, "table2")
        struct.pack_into("<Q", seg, at + 16, at)
        struct.pack_into("<I", seg, at + 72, build.adler(bytes(seg[at:at + 72])))
        img = self.open(self.write_segments([bytes(seg)]))
        self.assertTrue(any("non-advancing" in f for f in img.findings))
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_backwards_section_pointer(self):
        seg = bytearray(build.build_e01()[0])
        at = Integrity.find_section(seg, "table2")
        struct.pack_into("<Q", seg, at + 16, 13)
        img = self.open(self.write_segments([bytes(seg)]))
        self.assertTrue(img.findings)

    def test_implausible_table_entry_count(self):
        seg = bytearray(build.build_e01()[0])
        at = Integrity.find_section(seg, "table")
        struct.pack_into("<I", seg, at + build.DESC, 0xFFFFFFFF)
        at2 = Integrity.find_section(seg, "table2")
        struct.pack_into("<I", seg, at2 + build.DESC, 0)
        with self.assertRaises(ewf.EwfError):
            ewf.EwfImage(self.write_segments([bytes(seg)]))

    def test_section_size_beyond_file(self):
        seg = bytearray(build.build_e01()[0])
        at = Integrity.find_section(seg, "table")
        struct.pack_into("<Q", seg, at + 16, 1 << 40)
        img = self.open(self.write_segments([bytes(seg)]))
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)


class HostileSizes(TempDir):
    """Sizes and offsets in a segment file are untrusted: none of them may
    decide how much is allocated.  Found by tests/fuzz.py, where each of
    these raised MemoryError, OverflowError or OSError."""

    HUGE = 1 << 62

    @staticmethod
    def set_size(seg, type_, size):
        at = Integrity.find_section(seg, type_)
        struct.pack_into("<Q", seg, at + 24, size)
        struct.pack_into("<I", seg, at + 72, build.adler(bytes(seg[at:at + 72])))
        return at

    def open_mutated(self, seg):
        return self.open(self.write_segments([bytes(seg)]))

    def assertFinding(self, img, text):
        self.assertTrue(any(text in f for f in img.findings), img.findings)

    def test_huge_volume_section(self):
        seg = bytearray(build.build_e01()[0])
        self.set_size(seg, "volume", self.HUGE)
        img = self.open_mutated(seg)
        self.assertFinding(img, "Section 'volume'")
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_huge_header_section(self):
        seg = bytearray(build.build_e01()[0])
        self.set_size(seg, "header", self.HUGE)
        img = self.open_mutated(seg)
        self.assertFinding(img, "Section 'header'")
        self.assertEqual(img.info()["acquisition"]["case_number"], "CASE-1")

    def test_huge_hash_section(self):
        seg = bytearray(build.build_e01()[0])
        self.set_size(seg, "hash", self.HUGE)
        img = self.open_mutated(seg)
        self.assertFinding(img, "Section 'hash'")
        self.assertEqual(img.stored_md5, hashlib.md5(MEDIA).hexdigest())

    def test_implausible_chunk_geometry(self):
        seg = bytearray(build.build_e01()[0])
        at = Integrity.find_section(seg, "volume") + build.DESC
        struct.pack_into("<II", seg, at + 8, 0xFFFFFFFF, 0xFFFFFFFF)
        img = self.open_mutated(seg)
        self.assertFinding(img, "bytes per sector")
        self.assertFinding(img, "sectors per chunk")
        self.assertLessEqual(img.chunk_size, ewf.MAX_CHUNK_SIZE)
        img.read_at(0, len(MEDIA))

    def test_chunk_offset_past_end_of_segment(self):
        seg = bytearray(build.build_e01()[0])
        at = Integrity.find_section(seg, "table") + build.DESC
        struct.pack_into("<Q", seg, at + 8, self.HUGE)
        struct.pack_into("<I", seg, at + 20, build.adler(bytes(seg[at:at + 20])))
        img = self.open_mutated(seg)
        img.read_at(0, len(MEDIA))
        self.assertFinding(img, "Chunk 0 declares")

    def test_huge_final_chunk(self):
        # The last chunk's length runs to the end of the sectors section.
        seg = bytearray(build.build_e01()[0])
        self.set_size(seg, "sectors", self.HUGE)
        img = self.open_mutated(seg)
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertFinding(img, "Chunk 3 declares")

    def test_section_pointer_past_end_of_segment(self):
        seg = bytearray(build.build_e01()[0])
        at = Integrity.find_section(seg, "table2")
        struct.pack_into("<Q", seg, at + 16, (1 << 64) - 1)
        struct.pack_into("<I", seg, at + 72, build.adler(bytes(seg[at:at + 72])))
        img = self.open_mutated(seg)
        self.assertFinding(img, "past the end of segment")
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_failed_open_releases_the_file(self):
        path = self.write("g.E01", build.EVF_SIG + bytes(500))
        gc.collect()                    # what earlier tests left behind
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            with self.assertRaises(ewf.EwfError):
                ewf.EwfImage(path)
            gc.collect()
        self.assertEqual([w for w in caught
                          if issubclass(w.category, ResourceWarning)], [])


class Raw(TempDir):
    def test_raw_image(self):
        path = self.write("disk.dd", MEDIA)
        img = self.open(path)
        self.assertIsInstance(img, ewf.RawImage)
        self.assertEqual(img.size, len(MEDIA))
        self.assertEqual(img.read_at(1000, 50), MEDIA[1000:1050])
        self.assertEqual(img.read_at(len(MEDIA) - 5, 50), MEDIA[-5:])
        self.assertEqual(img.read_at(len(MEDIA), 1), b"")
        img.seek(-3, io.SEEK_END)
        self.assertEqual(img.read(), MEDIA[-3:])
        got = img.verify()
        self.assertEqual(got["computed_md5"], hashlib.md5(MEDIA).hexdigest())
        self.assertIsNone(got["md5_match"])
        self.assertEqual(img.info()["format"], "Raw / dd")

    def test_empty_raw_image(self):
        img = self.open(self.write("empty.img", b""))
        self.assertEqual(img.size, 0)
        self.assertEqual(img.read_at(0, 10), b"")

    def write_split(self, piece, first=1, skip=(), prefix="split",
                    style="ftk"):
        pieces = build.split_raw(MEDIA, piece)
        names = build.split_names(prefix, len(pieces), style=style,
                                  first=first)
        for i, data in enumerate(pieces):
            if first + i not in skip:
                self.write(names[i], data)
        return names

    def test_split_raw_set(self):
        names = self.write_split(3000)
        self.write("split.txt", b"acquisition notes\n")
        self.write("other.002", b"not part of the set")
        img = self.open(os.path.join(self.dir, "split.001"))
        self.assertEqual(img.size, len(MEDIA))
        self.assertEqual(img.read_at(2990, 20), MEDIA[2990:3010])
        self.assertEqual(img.read_at(0, len(MEDIA) + 10), MEDIA)
        self.assertEqual(img.verify()["computed_md5"],
                         hashlib.md5(MEDIA).hexdigest())
        self.assertEqual(img.info()["segments"], names)
        self.assertEqual(img.info()["findings"], [])

    def test_split_raw_set_opened_from_a_later_piece(self):
        self.write_split(3000)
        img = self.open(os.path.join(self.dir, "split.002"))
        self.assertEqual(img.size, len(MEDIA))
        self.assertEqual(img.read_at(0, 10), MEDIA[:10])

    def test_split_raw_set_numbered_from_zero(self):
        names = self.write_split(3000, first=0)
        img = self.open(os.path.join(self.dir, "split.000"))
        self.assertEqual(img.info()["segments"], names)
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_lone_numbered_file_is_a_single_image(self):
        self.write("disk.001", MEDIA)
        img = self.open(os.path.join(self.dir, "disk.001"))
        self.assertEqual(img.info()["segments"], ["disk.001"])
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertEqual(img.findings, [])

    def test_missing_piece_is_reported(self):
        self.assertGreater(len(MEDIA), 3 * 2000)
        self.write_split(2000, skip=(3,))
        img = self.open(os.path.join(self.dir, "split.001"))
        self.assertEqual(img.size, 4000)
        self.assertEqual(img.read_at(0, 4000), MEDIA[:4000])
        self.assertEqual(len(img.findings), 1)
        self.assertIn("missing split.003", img.findings[0])
        self.assertIn("split.004", img.findings[0])

        after = self.open(os.path.join(self.dir, "split.004"))
        self.assertEqual(after.info()["segments"], ["split.004"])
        self.assertEqual(after.read_at(0, 10), MEDIA[6000:6010])
        self.assertEqual(len(after.findings), 1)
        self.assertIn("read on its own", after.findings[0])
        self.assertIn("missing split.003", after.findings[0])

    def test_missing_piece_is_reported_when_both_0_and_1_are_absent(self):
        # Regression: when the earliest present piece index is >= 2, `run`
        # starts out empty (piece 1 itself is missing), which used to hit an
        # early return that silently dropped this finding entirely.
        self.assertGreater(len(MEDIA), 3 * 2000)
        self.write_split(2000, skip=(1, 2))
        img = self.open(os.path.join(self.dir, "split.003"))
        self.assertEqual(img.info()["segments"], ["split.003"])
        self.assertEqual(len(img.findings), 1)
        self.assertIn("read on its own", img.findings[0])
        self.assertIn("missing split.001", img.findings[0])

    def test_lone_file_with_a_numeric_extension_is_not_called_incomplete(self):
        self.write("capture.2024", MEDIA[:2000])
        img = self.open(os.path.join(self.dir, "capture.2024"))
        self.assertEqual(img.info()["segments"], ["capture.2024"])
        self.assertEqual(len(img.findings), 1)
        self.assertIn("no other piece is beside it", img.findings[0])
        self.assertNotIn("missing", img.findings[0])

    def test_piece_of_the_wrong_size_is_reported(self):
        self.write_split(3000)
        self.write("split.002", MEDIA[3000:5000])
        img = self.open(os.path.join(self.dir, "split.001"))
        self.assertEqual(len(img.findings), 1)
        self.assertIn("split.002 is 2000 bytes", img.findings[0])

    def test_guymager_four_digit_set(self):
        names = self.write_split(3000, first=0, prefix="gm",
                                 style="guymager")
        self.write("gm.info", b"guymager info\n")
        img = self.open(os.path.join(self.dir, "gm.0000"))
        self.assertEqual(img.info()["segments"], names)
        self.assertEqual(img.size, len(MEDIA))
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertEqual(img.findings, [])

    def test_split_alphabetic_set(self):
        names = self.write_split(3000, first=0, prefix="disk.dd",
                                 style="split")
        img = self.open(os.path.join(self.dir, "disk.dd.aa"))
        self.assertEqual(img.info()["segments"], names)
        self.assertEqual(img.size, len(MEDIA))
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertEqual(img.findings, [])

    def test_split_numeric_two_digit_set(self):
        names = self.write_split(3000, first=0, prefix="disk.dd",
                                 style="splitd")
        img = self.open(os.path.join(self.dir, "disk.dd.00"))
        self.assertEqual(img.info()["segments"], names)
        self.assertEqual(img.size, len(MEDIA))
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)
        self.assertEqual(img.findings, [])

    def test_ftk_summary_sidecar_is_not_a_piece(self):
        names = self.write_split(3000, prefix="ev")
        self.write("ev.001.txt", b"Image Summary\n")
        img = self.open(os.path.join(self.dir, "ev.001"))
        self.assertEqual(img.info()["segments"], names)
        self.assertNotIn("ev.001.txt", img.info()["segments"])
        self.assertEqual(img.read_at(0, len(MEDIA)), MEDIA)

    def test_alphabetic_run_must_start_at_aa(self):
        self.write("notes.ab", MEDIA[:100])
        self.write("notes.ac", MEDIA[100:200])
        img = self.open(os.path.join(self.dir, "notes.ab"))
        self.assertEqual(img.info()["segments"], ["notes.ab"])
        self.assertEqual(img.findings, [])

    def test_ordinary_lettered_files_are_not_a_set(self):
        self.write("report.txt", MEDIA[:100])
        self.write("report.log", MEDIA[100:200])
        img = self.open(os.path.join(self.dir, "report.txt"))
        self.assertEqual(img.info()["segments"], ["report.txt"])
        self.assertEqual(img.findings, [])

    def test_mixed_width_set_is_joined_with_a_finding(self):
        pieces = build.split_raw(MEDIA[:9000], 3000)
        self.assertEqual(len(pieces), 3)
        for name, data in zip(["ev.001", "ev.002", "ev.0003"], pieces):
            self.write(name, data)
        img = self.open(os.path.join(self.dir, "ev.001"))
        self.assertEqual(img.info()["segments"],
                         ["ev.001", "ev.002", "ev.0003"])
        self.assertEqual(img.read_at(0, 9000), MEDIA[:9000])
        self.assertEqual(len(img.findings), 1)
        self.assertIn("mixes", img.findings[0])

    def test_missing_piece_names_the_sets_own_width(self):
        self.assertGreater(len(MEDIA), 3 * 2000)
        self.write_split(2000, first=0, skip=(2,), prefix="gm",
                         style="guymager")
        img = self.open(os.path.join(self.dir, "gm.0000"))
        self.assertEqual(img.size, 4000)
        self.assertEqual(len(img.findings), 1)
        self.assertIn("gm.0002", img.findings[0])
        self.assertNotIn("gm.002;", img.findings[0])

    def test_many_pieces_keep_few_files_open(self):
        piece = len(MEDIA) // 40 + 1
        names = self.write_split(piece)
        self.assertGreater(len(names), ewf.RawImage.MAX_OPEN)
        img = self.open(os.path.join(self.dir, "split.001"))
        got = bytearray()
        for off in range(0, len(MEDIA), 777):
            got += img.read_at(off, 777)
        self.assertEqual(bytes(got), MEDIA)
        self.assertLessEqual(len(img._handles), ewf.RawImage.MAX_OPEN)


def _seg_ext(n, base="E"):
    """Independent re-derivation of libewf's segment extensions."""
    if n < 100:
        return "%s%02d" % (base, n)
    m = n - 100
    return "%s%s%s" % (chr(ord(base) + m // 676), chr(65 + (m // 26) % 26),
                       chr(65 + m % 26))


class ReviewRegressions(TempDir):

    def test_smart_incompressible_last_chunk_of_table(self):
        for smart in (True, False):
            data = os.urandom(build.CHUNK_SIZE * 5 + 1024)
            data = data[:len(data) // 512 * 512]
            segs = build.build_e01(data, per_segment=3, smart=smart,
                                   compress=lambda i: True)
            path = self.write_segments(segs, stem="r%d" % smart)
            img = self.open(path)
            self.assertEqual(img.read_at(0, img.size), data)
            v = img.verify()
            self.assertEqual(v["verdict"], "verified", v["findings"])

    def test_segment_names_past_ezz(self):
        self.assertEqual(ewf._name_number("a.EZZ", "E"), 775)
        self.assertEqual(ewf._name_number("a.FAA", "E"), 776)
        self.assertEqual(ewf._name_number("a.eaa", "E"), 100)
        self.assertEqual(ewf._name_number("a.LAA", "L"), 100)
        self.assertEqual(ewf._name_number("a.SBA", "S"), 126)
        self.assertIsNone(ewf._name_number("a.ewf", None))
        self.assertIsNone(ewf._name_number("a.bin", "E"))
        self.assertEqual(ewf._segment_name("a.E01", 776), "a.FAA")
        self.assertEqual(ewf._segment_name("a.E01", 100), "a.EAA")
        self.assertEqual(ewf._segment_name("a.e01", 776), "a.faa")
        self.assertEqual(ewf._segment_name("a.L01", 5), "a.L05")

    def test_818_segment_set_has_no_name_findings(self):
        n = 818
        data = build.media(4 * n)
        segs = build.build_e01(data, per_segment=1)
        paths = []
        for i, seg in enumerate(segs, 1):
            paths.append(self.write("big." + _seg_ext(i), seg))
        self.assertEqual(os.path.basename(paths[774]), "big.EZZ")
        self.assertEqual(os.path.basename(paths[775]), "big.FAA")
        img = self.open(paths[0])
        self.assertEqual(len(img.segment_paths), n)
        self.assertEqual(img.findings, [])
        self.assertEqual(img.read_at(0, 8), data[:8])

    def test_renamed_single_file_has_no_name_finding(self):
        for name in ("disk.ewf", "x.bin"):
            img = self.open(self.write(name, build.build_e01()[0]))
            self.assertEqual(img.findings, [], name)

    def test_findings_name_the_segment(self):
        segs = [bytearray(b) for b in build.build_e01(per_segment=2)]
        for seg in segs:
            table = Integrity.find_section(seg, "table")
            seg[table + build.DESC + 4] ^= 0xFF
            seg[13 + 60] ^= 0xFF
        img = self.open(self.write_segments([bytes(b) for b in segs]))
        th = [f for f in img.findings if "Table header checksum" in f]
        sd = [f for f in img.findings if "descriptor checksum" in f]
        self.assertEqual(len(th), 2, img.findings)
        self.assertEqual(len(sd), 2, img.findings)
        self.assertTrue("x.E01" in th[0] and "x.E02" in th[1])

    def test_damaged_segment_number_does_not_exhaust_memory(self):
        segs = [bytearray(b) for b in build.build_e01(per_segment=2)]
        struct.pack_into("<H", segs[1], 9, 0xFFFF)
        img = self.open(self.write_segments([bytes(b) for b in segs]))
        self.assertTrue(any("missing" in f for f in img.findings))
        self.assertTrue(any(len(f) < 2000 for f in img.findings))
        self.assertTrue(all(len(f) < 2000 for f in img.findings))

    def _bytes_beyond_size_image(self):
        data = build.media() + b"tail" * 25               # 100 extra bytes
        chunks = [(data[i:i + build.CHUNK_SIZE], i // build.CHUNK_SIZE % 2 == 0)
                  for i in range(0, len(data), build.CHUNK_SIZE)]
        md5 = hashlib.md5(data).digest()
        seg = build.segment(1, chunks, True, len(chunks),
                            len(build.media()) // 512, md5)
        return data, seg

    def test_hash_over_bytes_beyond_declared_size(self):
        data, seg = self._bytes_beyond_size_image()
        img = self.open(self.write_segments([seg]))
        v = img.verify()
        self.assertEqual(v["verdict"], "verified_with_findings")
        self.assertTrue(v["md5_match"])
        self.assertEqual(v["computed_md5"], hashlib.md5(data).hexdigest())
        self.assertTrue(any("beyond" in f and "stored hash" in f
                            for f in v["findings"]), v["findings"])

    def test_real_mismatch_beyond_declared_size_stays_mismatch(self):
        data, seg = self._bytes_beyond_size_image()
        seg = bytearray(seg)
        i = seg.index(hashlib.md5(data).digest())
        seg[i] ^= 0xFF
        # the hash section checksum is wrong now too, but the hash is read
        img = self.open(self.write_segments([bytes(seg)]))
        self.assertEqual(img.verify()["verdict"], "mismatch")


class OffsetReaderTests(unittest.TestCase):
    class Mem(object):
        bytes_per_sector = 4096

        def read_at(self, off, n):
            return MEDIA[off:off + n] if off >= 0 else b""

    def setUp(self):
        self.r = ewf.OffsetReader(self.Mem(), 1000, 2000, "p1")

    def test_window(self):
        self.assertEqual(self.r.bytes_per_sector, 4096)
        self.assertEqual(self.r.read_at(0, 10), MEDIA[1000:1010])
        self.assertEqual(self.r.read_at(1990, 100), MEDIA[2990:3000])
        self.assertEqual(self.r.read_at(2000, 1), b"")

    def test_negative_and_empty(self):
        self.assertEqual(self.r.read_at(-10, 20), b"")
        self.assertEqual(self.r.read_at(10, 0), b"")

    def test_read_and_seek(self):
        self.r.seek(-4, io.SEEK_END)
        self.assertEqual(self.r.read(), MEDIA[2996:3000])
        self.r.seek(0)
        self.assertEqual(len(self.r.read()), 2000)


if __name__ == "__main__":
    unittest.main()
