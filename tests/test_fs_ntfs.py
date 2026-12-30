"""Unit tests for the NTFS parser (engine.fs.ntfs), LZNT1 (engine.fs.lznt1)
and the GPT reader (engine.volume.parse_gpt).

Images come from tests/imagebuild_ntfs.py and are opened the way the server
opens evidence: ewf.open_image -> volume.scan -> OffsetReader -> ntfs.open_fs.
"""

import datetime
import os
import random
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_ntfs as build                                  # noqa: E402
from test_fs_fat import BytesImage, ImageFiles, by_name, \
    open_first_volume                                            # noqa: E402
from engine import timeline, treecache, volume                   # noqa: E402
from engine.ewf import OffsetReader                              # noqa: E402
from engine.fs import lznt1, ntfs                                # noqa: E402
from engine.fs.streams import NoSuchStream                       # noqa: E402

C = build.CLUSTER
REC = build.REC


class NtfsOnGpt(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.files = ImageFiles()
        cls.volume = build.build_ntfs()
        cls.image = cls.files.open(build.wrap_gpt(cls.volume))
        cls.layout, cls.part, cls.fs = open_first_volume(cls.image)
        cls.root = by_name(cls.fs.listdir(5))

    @classmethod
    def tearDownClass(cls):
        cls.files.close()

    # -- partition table and boot sector ------------------------------------

    def test_gpt_partition_detected(self):
        scheme, parts, findings = volume.parse_gpt(self.image)
        self.assertEqual(scheme, "GPT")
        self.assertEqual(findings, [])
        self.assertEqual(len(parts), 1)
        p = parts[0]
        self.assertEqual(p["type"], "Microsoft Basic Data")
        self.assertEqual(p["name"], "Strata data")
        self.assertEqual(p["offset"], 2048 * 512)
        self.assertEqual(p["size"], len(self.volume))
        self.assertEqual(self.layout["scheme"], "GPT")
        self.assertEqual(self.part["detected"], "NTFS")
        self.assertEqual(self.part["label"], build.VOLUME_LABEL)

    def test_damaged_primary_gpt_falls_back_to_backup(self):
        disk = bytearray(build.wrap_gpt(self.volume))
        disk[2 * 512 + 60] ^= 0xFF                 # inside the entry name
        scheme, parts, findings = volume.parse_gpt(BytesImage(disk))
        self.assertEqual(scheme, "GPT")
        self.assertEqual(len(parts), 1)
        self.assertEqual(parts[0]["name"], "Strata data")
        text = " ".join(findings)
        self.assertIn("checksum", text)
        self.assertIn("backup", text)

    def test_mbr_view_is_protective(self):
        scheme, parts = volume.parse_mbr(self.image)
        self.assertEqual(scheme, "GPT protective")

    def test_boot_sector_fields(self):
        self.assertIsInstance(self.fs, ntfs.NtfsFS)
        info = self.fs.info()
        self.assertEqual(info["label"], build.VOLUME_LABEL)
        self.assertEqual(info["bytes_per_sector"], 512)
        self.assertEqual(info["sectors_per_cluster"], 2)
        self.assertEqual(info["cluster_size"], C)
        self.assertEqual(info["mft_offset"], build.MFT_LCN * C)
        self.assertEqual(info["mft_record_size"], build.RECORD)
        self.assertEqual(info["mft_records"], build.MFT_RECORDS)
        self.assertEqual(info["serial"], "%016X" % build.SERIAL)
        self.assertEqual(self.fs.mftmirr_cluster, build.MFTMIRR_LCN)

    # -- records, fixups, names, timestamps ---------------------------------

    def test_root_listing(self):
        for name in ("hello.txt", "big.bin", "ads.txt", "deleted.txt", "Docs",
                     "sparse.bin", "compressed.txt",
                     "Long filename document.txt", "fixup.txt", "torn.txt",
                     "$MFT", "$Volume"):
            self.assertIn(name, self.root)
        self.assertNotIn("note.txt", self.root)
        self.assertEqual(self.root["hello.txt"]["path"], "/hello.txt")
        self.assertTrue(self.root["Docs"]["is_dir"])
        self.assertTrue(self.root["$MFT"]["system"])

    def test_directory_listing(self):
        docs = self.root["Docs"]
        inside = self.fs.listdir(docs["mft"], "/Docs")
        self.assertEqual([e["name"] for e in inside], ["note.txt"])
        self.assertEqual(inside[0]["path"], "/Docs/note.txt")
        self.assertEqual(self.fs.read_file(inside[0]), build.NOTE_TEXT)

    def test_fixups_restore_bytes_at_stride_end(self):
        e = self.root["fixup.txt"]
        self.assertTrue(e["fixup_ok"])
        self.assertEqual(self.fs.read_file(e), build.fixup_content())

    def test_torn_record_flagged(self):
        e = self.root["torn.txt"]
        self.assertFalse(e["fixup_ok"])
        self.assertTrue(self.root["hello.txt"]["fixup_ok"])

    def test_apply_fixups_directly(self):
        raw = build.mft_record(40, [build.resident_attr(
            0x80, bytes(range(256)) * 3)])
        self.assertEqual(raw[510:512], build.USN)
        fixed, ok = ntfs.apply_fixups(raw, 512)
        self.assertTrue(ok)
        self.assertNotEqual(fixed[510:512], build.USN)
        torn = build.mft_record(40, [], tear=True)
        self.assertFalse(ntfs.apply_fixups(torn, 512)[1])
        self.assertEqual(ntfs.apply_fixups(b"FILE", 512), (b"FILE", False))

    def test_each_name_of_a_hard_link_has_its_own_times(self):
        """One name was made when the file was, the other years later."""
        later = {k: t + datetime.timedelta(days=900)
                 for k, t in build.SI_TIMES.items()}
        number = REC["hello"]
        attrs = [build.resident_attr(0x10, build.std_info(build.SI_TIMES)),
                 build.resident_attr(0x30, build.file_name_body(
                     "LATER~1.TXT", REC["docs"], times=later, namespace=2)),
                 build.resident_attr(0x30, build.file_name_body(
                     "later name.txt", REC["docs"], times=later, namespace=1)),
                 build.resident_attr(0x30, build.file_name_body(
                     "first.txt", 5, times=build.SI_TIMES, namespace=1)),
                 build.resident_attr(0x80, b"x")]
        disk = bytearray(self.volume)
        at = build.MFT_LCN * C + number * build.RECORD
        disk[at:at + build.RECORD] = build.mft_record(number, attrs)

        with tempfile.TemporaryDirectory() as tmp:
            kept = os.path.join(tmp, "tree.sqlite")
            fs = ntfs.NtfsFS(BytesImage(disk))
            treecache.save(kept, fs.build_tree(), "stamp")
            again = ntfs.NtfsFS(BytesImage(disk))
            again._tree = treecache.load(kept, "stamp")
        for fs in fs, again:
            first = next(e for e in fs.listdir() if e["name"] == "first.txt")
            second = next(e for e in fs.listdir(REC["docs"], "/Docs")
                          if e["name"] == "later name.txt")
            for entry, times in (first, build.SI_TIMES), (second, later):
                self.assertEqual(
                    [entry["fn_" + k] for k in sorted(times)],
                    [build.iso(times[k]) for k in sorted(times)])
            # Only the name that came later is newer than the file says.
            self.assertEqual(timeline.anomalies(first), [])
            self.assertEqual([a["kind"] for a in timeline.anomalies(second)],
                             ["si_before_fn"])
            events, _marks = timeline.events_of(second, 0)
            self.assertEqual(sum(e["source"] == "$FILE_NAME" for e in events),
                             4)

    def test_si_and_fn_timestamps_are_kept_apart(self):
        rec = self.fs.record(REC["hello"])
        si, fn = build.SI_TIMES, build.FN_TIMES
        self.assertEqual(rec.si["created"], build.iso(si["created"]))
        self.assertEqual(rec.si["modified"], build.iso(si["modified"]))
        self.assertEqual(rec.si["mft_modified"], build.iso(si["mft_modified"]))
        self.assertEqual(rec.si["accessed"], build.iso(si["accessed"]))
        name = rec.names[0]
        self.assertEqual(name["fn_created"], build.iso(fn["created"]))
        self.assertEqual(name["fn_modified"], build.iso(fn["modified"]))
        self.assertEqual(name["fn_mft_modified"],
                         build.iso(fn["mft_modified"]))
        self.assertEqual(name["fn_accessed"], build.iso(fn["accessed"]))
        node = self.root["hello.txt"]
        self.assertEqual(node["created"], build.iso(si["created"]))
        self.assertEqual(node["fn_created"], build.iso(fn["created"]))
        self.assertEqual(node["fn_modified"], build.iso(fn["modified"]))

    def test_win32_name_preferred_over_dos_name(self):
        e = self.root["Long filename document.txt"]
        names = self.fs.stat(e)["names"]
        self.assertEqual({n["name"]: n["namespace"] for n in names},
                         {"Long filename document.txt": 1, "LONGFI~1.TXT": 2})
        self.assertNotIn("LONGFI~1.TXT", self.root)

    def test_deleted_record(self):
        e = self.root["deleted.txt"]
        self.assertTrue(e["deleted"])
        self.assertFalse(self.fs.record(REC["deleted"]).in_use)
        self.assertEqual(self.fs.read_file(e), build.DELETED_TEXT)
        self.assertIn("recovery", self.fs.stat(e))
        live = {s for s, _ in self.fs.allocated_extents()}
        self.assertIn(40 * C, live)

    # -- $DATA --------------------------------------------------------------

    def test_resident_data(self):
        e = self.root["hello.txt"]
        self.assertTrue(e["resident"])
        self.assertEqual(e["size"], len(build.HELLO_TEXT))
        self.assertEqual(self.fs.read_file(e), build.HELLO_TEXT)
        self.assertEqual(self.fs.read_range(e, 7, 4), b"NTFS")
        data = [a for a in self.fs.stat(e)["attributes"]
                if a["type"] == "$DATA"]
        self.assertTrue(data[0]["resident"])
        self.assertNotIn("slack", self.fs.stat(e))

    def test_non_resident_data_runs_and_slack(self):
        e = self.root["big.bin"]
        self.assertIsNone(e["resident"])
        want = build.big_content()
        self.assertEqual(self.fs.read_file(e), want)
        self.assertEqual(self.fs.read_range(e, 2000, 100), want[2000:2100])
        self.assertEqual(self.fs.read_file(e, max_bytes=10), want[:10])
        info = self.fs.stat(e)
        self.assertEqual(
            [(r["offset"], r["length"], r["used"]) for r in info["runs"]],
            [(40 * C, 2 * C, 2 * C), (60 * C, C, build.BIG_SIZE - 2 * C)])
        self.assertEqual(info["slack"], {"offset": 60 * C + C - 300,
                                         "length": 300})
        self.assertEqual(self.fs.source.read_at(60 * C + C - 300, 300),
                         build.fill(300, build.SLACK_MARK))

    def test_sparse_runs_read_as_zeros(self):
        e = self.root["sparse.bin"]
        want = build.sparse_content()
        self.assertEqual(self.fs.read_file(e), want)
        self.assertEqual(self.fs.read_range(e, 1000, 2200),
                         want[1000:3200])
        runs = self.fs.stat(e)["runs"]
        self.assertEqual([r["sparse"] for r in runs], [False, True, False])

    def test_decode_runlist_vector(self):
        # (40 x2) (+20 -> 60 x1) (sparse x3) (-50 -> 10 x1)
        raw = b"\x11\x02\x28\x11\x01\x14\x01\x03\x11\x01\xCE\x00"
        self.assertEqual(ntfs.decode_runlist(raw),
                         [(40, 2), (60, 1), (None, 3), (10, 1)])
        # The builder encodes the same list to the same bytes.
        self.assertEqual(build.encode_runs(
            [(40, 2), (60, 1), (None, 3), (10, 1)]), raw)

    def test_decode_runlist_stops_at_impossible_runs(self):
        findings = []
        runs = ntfs.decode_runlist(b"\x11\x02\x05\x11\x40\x01\x00", 20,
                                   findings)
        self.assertEqual(runs, [(5, 2)])
        self.assertEqual(findings, [ntfs.RUN_TOO_LONG])
        findings = []
        self.assertEqual(ntfs.decode_runlist(b"\x11\x01\xF0\x00", 20,
                                             findings), [])
        self.assertEqual(findings, [ntfs.RUN_OUT_OF_VOLUME])
        self.assertEqual(ntfs.decode_runlist(b"\x44\x01"), [])

    def test_decode_runlist_sparse_run_longer_than_volume(self):
        # A sparse file's hole can span more clusters than the volume holds;
        # only runs that occupy clusters are bounded by it.
        # (5 x2) (sparse x300) (+10 -> 15 x1), on a 20-cluster volume
        findings = []
        raw = b"\x11\x02\x05\x02\x2C\x01\x11\x01\x0A\x00"
        self.assertEqual(ntfs.decode_runlist(raw, 20, findings),
                         [(5, 2), (None, 300), (15, 1)])
        self.assertEqual(findings, [])

    # -- alternate data streams ---------------------------------------------

    def test_alternate_data_streams(self):
        e = self.root["ads.txt"]
        self.assertEqual(e["size"], len(build.ADS_MAIN))
        self.assertEqual(e["streams"], [
            {"name": "Zone.Identifier", "size": len(build.ZONE_ID)},
            {"name": "secret", "size": build.SECRET_SIZE}])
        self.assertEqual(self.fs.read_file(e), build.ADS_MAIN)
        self.assertEqual(self.fs.read_file(e, stream="Zone.Identifier"),
                         build.ZONE_ID)
        self.assertEqual(self.fs.read_file(e, stream="secret"),
                         build.secret_content())
        self.assertEqual(self.fs.read_range(e, 10, 5, stream="secret"),
                         build.secret_content()[10:15])
        streams = {s["name"]: s for s in self.fs.streams(e)}
        self.assertTrue(streams[""]["default"])
        self.assertTrue(streams["Zone.Identifier"]["resident"])
        self.assertFalse(streams["secret"]["resident"])
        info = self.fs.stat(e, "secret")
        self.assertEqual(info["runs"][0]["offset"], build.SECRET_LCN * C)
        self.assertEqual(info["slack"]["length"], C - build.SECRET_SIZE)

    def test_missing_stream(self):
        e = self.root["ads.txt"]
        with self.assertRaises(NoSuchStream) as ctx:
            self.fs.read_file(e, stream="nope")
        self.assertEqual(ctx.exception.available,
                         ["Zone.Identifier", "secret"])
        self.assertTrue(self.fs.stat(e, "nope")["stream_missing"])

    # -- compression --------------------------------------------------------

    def test_lznt1_compressed_attribute(self):
        e = self.root["compressed.txt"]
        self.assertEqual(self.fs.read_file(e), build.COMPRESSED_TEXT)
        self.assertEqual(self.fs.read_range(e, 600, 30),
                         build.COMPRESSED_TEXT[600:630])
        info = self.fs.stat(e)
        self.assertTrue(info["runs_compressed"])
        self.assertNotIn("undecodable_bytes", info)
        self.assertEqual(self.fs.findings, [])

    def test_where_a_file_starts_is_found_without_reading_it(self):
        """The timeline asks this of every file on a volume."""
        entries = list(timeline.walk(self.fs))
        want = [self.fs.stat(e).get("runs") or [] for e in entries]
        self.assertIn(True, [self.fs.stat(e).get("runs_compressed")
                             for e in entries])
        with mock.patch.object(self.fs, "stat", side_effect=AssertionError), \
                mock.patch.object(self.fs, "_undecodable",
                                  side_effect=AssertionError):
            self.assertEqual([self.fs.content_runs(e) for e in entries], want)
            built = timeline.build(self.fs, 512)
        starts = {next(r["offset"] for r in runs if not r.get("sparse")) + 512
                  for runs in want if any(not r.get("sparse") for r in runs)}
        self.assertEqual({e["offset"] for e in built["events"]} - {None},
                         starts)

    def test_compressed_content_overwritten_since(self):
        """Clusters that now hold something else: zeros and a word about
        it, never the other data run through the decompressor."""
        volume = bytearray(self.volume)
        at = build.COMPRESSED_LCN * build.CLUSTER
        volume[at:at + build.CLUSTER] = (b"Some other file's text. " * 200)[
            :build.CLUSTER]
        fs = ntfs.NtfsFS(BytesImage(bytes(volume)))
        e = {x["name"]: x for x in fs.listdir()}["compressed.txt"]
        size = len(build.COMPRESSED_TEXT)
        for deleted in (False, True):
            info = fs.stat(dict(e, deleted=deleted))
            self.assertEqual(info["undecodable_bytes"], size)
            self.assertIn("deleted file had" if deleted else "damaged",
                          info["note"])
        self.assertEqual(fs.read_file(e), bytes(size))
        self.assertEqual(fs.read_range(e, 10, 20), bytes(20))
        self.assertEqual(len(fs.findings), 1)
        self.assertIn("MFT record %d " % e["mft"], fs.findings[0])

    def test_lznt1_damage_is_counted_and_stays_in_place(self):
        def stored(byte):
            return struct.pack("<H", 0x3FFF) + byte * 4096
        good = b"".join(stored(b) for b in (b"a", b"b", b"c"))
        self.assertEqual(lznt1.decompress_checked(good, 12288),
                         (b"a" * 4096 + b"b" * 4096 + b"c" * 4096, 0))
        self.assertEqual(lznt1.decompress_checked(good + b"junk", 9000),
                         (b"a" * 4096 + b"b" * 4096 + b"c" * 808, 0))
        # A chunk whose tokens point before its start: 1 byte, then zeros,
        # and what follows is still where it belongs.
        hurt = stored(b"a") + b"\x03\xb0\x02x\xff\xff" + stored(b"c")
        data, bad = lznt1.decompress_checked(hurt, 12288)
        self.assertEqual(bad, 4095)
        self.assertEqual(data[4096:8192], b"x" + bytes(4095))
        self.assertEqual(data[8192:], b"c" * 4096)
        # Not chunks at all, and a stream that ends too early.
        self.assertEqual(lznt1.decompress_checked(b"text" * 9, 50),
                         (bytes(50), 50))
        self.assertEqual(lznt1.decompress_checked(stored(b"a"), 5000),
                         (b"a" * 4096 + bytes(904), 904))

    # -- known engine bugs --------------------------------------------------

    def test_invalid_record_stays_invalid_on_second_lookup(self):
        fs = ntfs.NtfsFS(BytesImage(self.volume))
        self.assertIsNone(fs.record(30))
        self.assertIsNone(fs.record(30))


class Lznt1(unittest.TestCase):

    def test_back_reference(self):
        self.assertEqual(lznt1.decompress(b"\x05\xb0\x08abc\x06\x20"),
                         b"abcabcabcabc")

    def test_displacement_width_grows_with_position(self):
        # 17 literals, then token 0x8007 at position 17: 5 displacement bits
        # and 11 length bits -> offset 17, length 10. A decoder still on the
        # 4/12 split would read offset 9 instead.
        body = (b"\x00ABCDEFGH" + b"\x00IJKLMNOP" + b"\x02Q"
                + struct.pack("<H", 0x8007))
        chunk = struct.pack("<H", 0xB000 | (len(body) - 1)) + body
        self.assertEqual(lznt1.decompress(chunk),
                         b"ABCDEFGHIJKLMNOPQ" + b"ABCDEFGHIJ")

    def test_uncompressed_chunk_and_padding(self):
        self.assertEqual(lznt1.decompress(b"\x04\x30hello"), b"hello")
        self.assertEqual(lznt1.decompress(b"\x04\x30hello", 8),
                         b"hello\x00\x00\x00")
        self.assertEqual(lznt1.decompress(b"\x00\x00trailing"), b"")

    def test_malformed_input_does_not_raise(self):
        good = b"\x05\xb0\x08abc\x06\x20"
        for cut in range(len(good)):
            self.assertIsInstance(lznt1.decompress(good[:cut]), bytes)
        # Back-reference before the start of output.
        self.assertEqual(lznt1.decompress(b"\x02\xb0\x01\x05\x00"), b"")
        rng = random.Random(3)
        for _ in range(200):
            junk = bytes(rng.getrandbits(8) for _ in range(64))
            self.assertIsInstance(lznt1.decompress(junk, 4096), bytes)


class NtfsRobustness(unittest.TestCase):
    """Nothing here lists a damaged volume: listdir walks every record the
    MFT claims."""

    @classmethod
    def setUpClass(cls):
        cls.good = build.build_ntfs()

    def open_bytes(self, data):
        return ntfs.open_fs(OffsetReader(BytesImage(data), 0, len(data)))

    def test_unpartitioned_probe(self):
        img = BytesImage(self.good)
        self.assertEqual(volume.identify_fs(img, 0), "NTFS")
        part = volume.scan(img)["partitions"][0]
        self.assertEqual(part["detected"], "NTFS")
        self.assertEqual(part["label"], build.VOLUME_LABEL)

    def test_random_garbage_is_not_a_filesystem(self):
        rng = random.Random(11)
        junk = bytes(rng.getrandbits(8) for _ in range(16384))
        with self.assertRaises(ValueError):
            self.open_bytes(junk)
        with self.assertRaises(ValueError):
            ntfs.NtfsFS(BytesImage(junk))

    def test_truncated_volume(self):
        files = ImageFiles()
        self.addCleanup(files.close)
        image = files.open(self.good[:8192])
        fs = ntfs.open_fs(OffsetReader(image, 0, image.size))
        self.assertIsNone(fs.record(REC["hello"]))
        self.assertIsInstance(fs.info(), dict)

    def test_mutated_boot_sector(self):
        for at in range(11, 80):
            for value in (0x00, 0x80, 0xFF):
                data = bytearray(self.good)
                data[at] = value
                with self.subTest(offset=at, value=value):
                    try:
                        fs = self.open_bytes(data)
                    except ValueError:
                        continue
                    rec = fs.record(REC["hello"])
                    if rec is not None:
                        self.assertIsInstance(rec.names, list)

    def record_offset(self, n):
        return build.MFT_LCN * C + n * build.RECORD

    def test_zero_attribute_length(self):
        data = bytearray(self.good)
        at = self.record_offset(REC["hello"]) + 56 + 4       # first attr
        struct.pack_into("<I", data, at, 0)
        fs = ntfs.NtfsFS(BytesImage(data))
        rec = fs.record(REC["hello"])
        self.assertTrue(rec.valid)
        self.assertEqual(rec.attrs, [])
        self.assertEqual(fs.read_file({"mft": REC["hello"]}), b"")

    def test_implausible_compression_unit_is_refused(self):
        # Found by coverage-guided fuzzing (#84): the compression unit is a
        # 16-bit shift, so a damaged header asked for 2^65535-cluster units
        # and a zero-fill of real_size bytes (MemoryError).
        data = bytearray(self.good)
        base = self.record_offset(REC["compressed"])
        attr = self.good.index(struct.pack("<HH", 72, 4), base,
                               base + build.RECORD) - 32
        struct.pack_into("<H", data, attr + 34, 0xFFFF)
        struct.pack_into("<Q", data, attr + 48, 1 << 40)     # real size
        fs = ntfs.NtfsFS(BytesImage(bytes(data)))
        entry = {"mft": REC["compressed"]}
        with self.assertRaises(ValueError):
            fs.read_file(entry, 4096)
        with self.assertRaises(ValueError):
            fs.read_range(entry, 0, 100)
        info = fs.stat(entry)
        self.assertIn("implausible", info["note"])

    def with_valid_data_length(self, vdl):
        data = bytearray(self.good)
        base = self.record_offset(REC["big"])
        runs = self.good.index(b"\x11\x02\x28", base, base + build.RECORD)
        attr = runs - 64                     # unnamed, uncompressed header
        self.assertEqual(struct.unpack_from("<Q", data, attr + 48)[0],
                         build.BIG_SIZE)     # real size, so attr is right
        struct.pack_into("<Q", data, attr + 56, vdl)
        return ntfs.NtfsFS(BytesImage(data))

    def test_bytes_past_valid_data_length_read_as_zeros(self):
        fs = self.with_valid_data_length(1000)
        want = build.big_content()[:1000] + bytes(build.BIG_SIZE - 1000)
        entry = {"mft": REC["big"]}
        self.assertEqual(fs.read_file(entry), want)
        self.assertEqual(fs.read_range(entry, 900, 3000), want[900:3900])
        self.assertEqual(fs.read_range(entry, 2000, 50), bytes(50))
        info = fs.stat(entry)
        self.assertEqual(info["valid_data_length"], 1000)
        self.assertIn("read as zeros", info["note"])
        # The stale bytes themselves are still where the runs say.
        first = info["runs"][0]
        self.assertEqual(fs.source.read_at(first["offset"] + 1000, 16),
                         build.big_content()[1000:1016])

    def test_zero_valid_data_length_reads_all_zeros(self):
        fs = self.with_valid_data_length(0)
        self.assertEqual(fs.read_file({"mft": REC["big"]}),
                         bytes(build.BIG_SIZE))

    def test_valid_data_length_past_the_file_size_changes_nothing(self):
        fs = self.with_valid_data_length(build.BIG_SIZE * 4)
        self.assertEqual(fs.read_file({"mft": REC["big"]}),
                         build.big_content())
        self.assertNotIn("valid_data_length", fs.stat({"mft": REC["big"]}))

    def test_run_longer_than_volume(self):
        data = bytearray(self.good)
        base = self.record_offset(REC["big"])
        at = self.good.index(b"\x11\x02\x28", base, base + build.RECORD)
        data[at + 1] = 0xF0                           # 240 clusters > 127
        fs = ntfs.NtfsFS(BytesImage(data))
        self.assertEqual(fs.read_file({"mft": REC["big"]}), b"")
        self.assertIn(ntfs.RUN_TOO_LONG, fs.findings)

    def test_random_record_damage(self):
        base = self.record_offset(REC["big"])
        rng = random.Random(8)
        for trial in range(60):
            data = bytearray(self.good)
            for _ in range(8):
                data[base + rng.randrange(0, 510)] = rng.getrandbits(8)
            with self.subTest(trial=trial):
                fs = ntfs.NtfsFS(BytesImage(data))
                rec = fs.record(REC["big"])
                if rec is None:
                    continue
                for a in rec.data_attrs():
                    fs.read_attr(a, max_bytes=1 << 16)
                fs.stat({"mft": REC["big"]})

    def test_extension_record_is_not_a_tree_node_of_its_own(self):
        # Found on a real multi-gigabyte volume: every MFT record whose
        # attributes overflowed into another record (a heavily fragmented
        # file, one with many alternate streams or hard links) was also
        # listed as its own top-level file, named "<record number>" since it
        # carries no $FILE_NAME, because build_tree() did not look at
        # base_reference. On that volume this was ~27,000 spurious entries.
        fs = ntfs.NtfsFS(BytesImage(self.good))
        nodes, children = fs.build_tree()
        ext = REC["extension"]
        rec = fs.record(ext, cache=False)
        self.assertTrue(rec.valid)
        self.assertTrue(rec.in_use)
        self.assertEqual(rec.base_reference, REC["hello"])
        self.assertNotIn(ext, nodes)
        self.assertNotIn(ext, children.get(5, []))
        names = {n["name"] for n in fs.listdir(5)}
        self.assertNotIn("<%d>" % ext, names)
        # the file it belongs to is unaffected
        self.assertIn("hello.txt", names)

    def test_deleted_data_its_attribute_list_no_longer_names(self):
        # Found on a used Windows 11 disk: Windows had cut the list of a file
        # with many names short before it gave the file up, and the content
        # was still in the record beside it. It was shown as an empty file.
        n, ext = 30, REC["extension"]
        entry = struct.pack("<IHBBQQH", 0x30, 32, 0, 26, 0,
                            1 << 48 | ext, 0).ljust(32, b"\0")

        def volume(in_use, base=n):
            fn = build.file_name_body("many.txt", 5, size=5)
            data = bytearray(self.good)
            for at, rec in (
                    (n, build.mft_record(n, [
                        build.resident_attr(0x10, build.std_info()),
                        build.resident_attr(0x20, entry)], in_use=in_use)),
                    (ext, build.mft_record(ext, [
                        build.resident_attr(0x30, fn, indexed=True),
                        build.resident_attr(0x80, b"left\n")],
                        in_use=in_use, base_reference=base))):
                pos = 4 * build.CLUSTER + at * build.RECORD
                data[pos:pos + build.RECORD] = rec
            return ntfs.NtfsFS(BytesImage(data))

        fs = volume(False)
        self.assertEqual(fs.read_file({"mft": n}), b"left\n")
        self.assertEqual(fs.build_tree()[0][n]["size"], 5)
        # Not from a record that is another file's by now, nor for a file that
        # is there, whose list is what counts.
        self.assertEqual(volume(False, 16).record(n).size(), 0)
        self.assertEqual(volume(True).record(n).size(), 0)

    def test_a_deleted_file_whose_attribute_list_is_gone(self):
        # Seen on a public Windows 11 disk: the list was outside the record
        # and its place is used by something else. The records it named still
        # say whose they are.
        n, big = 29, 4 * build.CLUSTER
        fn = build.file_name_body("a long name.msi", 5, size=big)
        first = build.nonresident_attr(0x80, [(90, 4)], big)

        def volume(seq=7, in_use=False, part_seq=6):
            data = bytearray(self.good)
            data[100 * build.CLUSTER:101 * build.CLUSTER] = \
                b"another file's".ljust(build.CLUSTER, b"x")
            for at, rec in (
                    (n, build.mft_record(n, [
                        build.resident_attr(0x10, build.std_info()),
                        build.nonresident_attr(0x20, [(100, 1)], 96)],
                        in_use=in_use, seq=seq)),
                    (30, build.mft_record(30, [
                        build.resident_attr(0x30, fn, indexed=True)],
                        in_use=in_use, base_reference=n | part_seq << 48)),
                    (31, build.mft_record(
                        31, [first], in_use=in_use,
                        base_reference=n | part_seq << 48))):
                pos = 4 * build.CLUSTER + at * build.RECORD
                data[pos:pos + build.RECORD] = rec
            return ntfs.NtfsFS(BytesImage(data)), \
                bytes(data[90 * build.CLUSTER:94 * build.CLUSTER])

        fs, want = volume()
        node = fs.build_tree()[0][n]
        self.assertEqual((node["name"], node["size"], node["deleted"]),
                         ("a long name.msi", big, True))
        self.assertEqual(fs.read_file({"mft": n, "deleted": True}), want)
        # The parts are of a file that had the record before this one.
        fs, _ = volume(part_seq=3)
        e = {"mft": n, "deleted": True}
        self.assertEqual(fs.build_tree()[0][n]["size"], 0)
        with self.assertRaisesRegex(ValueError, "The list of the file rec"):
            fs.read_file(e)
        self.assertIn("The list of the file rec", fs.stat(e)["recovery"])
        # Of a file that is there, only what its list says is taken.
        self.assertEqual(volume(in_use=True)[0].record(n).size(), 0)

    def pieces(self, in_use, owners=(29, 29), listed=(0, 2)):
        """A file whose content is described by the records 30 and 31, two
        clusters each, of which `owners` have them now."""
        n, runs = 29, ((90, 2), (94, 2))
        body = b"".join(struct.pack(
            "<IHBBQQH", 0x80, 32, 0, 26, vcn, 1 << 48 | 30 + vcn // 2,
            0).ljust(32, b"\0") for vcn in listed)
        fn = build.file_name_body("big.msi", 5, size=4 * build.CLUSTER)
        recs = [(n, build.mft_record(n, [
            build.resident_attr(0x10, build.std_info()),
            build.resident_attr(0x20, body),
            build.resident_attr(0x30, fn, indexed=True)], in_use=in_use))]
        for k, owner in enumerate(owners):
            data = bytearray(build.nonresident_attr(
                0x80, [runs[k]], 4 * build.CLUSTER if not k else 0))
            struct.pack_into("<QQ", data, 16, 2 * k, 2 * k + 1)
            recs.append((30 + k, build.mft_record(
                30 + k, [bytes(data)], in_use=in_use or owner != n,
                base_reference=owner)))
        vol = bytearray(self.good)
        for at, rec in recs:
            pos = 4 * build.CLUSTER + at * build.RECORD
            vol[pos:pos + build.RECORD] = rec
        want = b"".join(vol[a * build.CLUSTER:(a + c) * build.CLUSTER]
                        for a, c in runs)
        return ntfs.NtfsFS(BytesImage(vol)), want

    def test_a_record_of_the_list_that_is_another_files_now(self):
        """A deleted file was given the size and content of the file that has
        its second record by now."""
        big = 4 * build.CLUSTER
        for in_use in (True, False):
            e = {"mft": 29, "deleted": not in_use}
            said = "note" if in_use else "recovery"
            fs, want = self.pieces(in_use)
            self.assertEqual(fs.read_file(e), want)
            self.assertNotIn("another file now", fs.stat(e).get(said, ""))
            # The first piece is gone: nothing is known of the content.
            fs, _ = self.pieces(in_use, (16, 29))
            self.assertEqual(fs.build_tree()[0][29]["size"], 0)
            for read in (lambda: fs.read_file(e),
                         lambda: fs.read_range(e, 0, 5)):
                with self.assertRaisesRegex(ValueError, "another file now"):
                    read()
            self.assertIn("another file now", fs.stat(e)[said])
            self.assertNotIn("intact", fs.stat(e)[said])
            # The second is: the first is what can be read.
            fs, want = self.pieces(in_use, (29, 16))
            self.assertEqual(fs.read_file(e), want[:big // 2])
            self.assertIn("the first %d of %d bytes" % (big // 2, big),
                          fs.stat(e)[said])
        # A piece in the middle that is not there does not move the next.
        fs, _ = self.pieces(True, listed=(2,))
        with self.assertRaises(ValueError):
            fs.read_file({"mft": 29})

    def test_record_count_bounded_by_volume(self):
        data = bytearray(self.good[:4096])
        data[13] = 8                                  # 4096-byte clusters
        fs = ntfs.NtfsFS(BytesImage(data))
        most = fs.cluster_count * fs.cluster_size // fs.record_size
        self.assertLessEqual(fs.record_count, most)



class NameLongerThanItsContent(unittest.TestCase):
    """Found against MFTECmd (December 2026): a $FILE_NAME whose declared
    content length is shorter than its name, with the name still inside the
    attribute (seen in a deleted record of a Windows XP volume), was cut to
    the declared length: "win98.c" read as "win98"."""

    def test_the_whole_name_is_read(self):
        fn = build.file_name_body("win98.c", 5, namespace=3)
        attr = bytearray(build.resident_attr(0x30, fn))
        struct.pack_into("<I", attr, 16, len(fn) - 4)     # declared short
        raw = build.mft_record(40, [build.resident_attr(0x10, build.std_info()),
                                    bytes(attr)])

        class Fs(object):
            bytes_per_sector = build.SECTOR
        rec = ntfs.MftRecord(40, raw, Fs(), follow_list=False)
        self.assertEqual([n["name"] for n in rec.names], ["win98.c"])

class CutOffAttribute(unittest.TestCase):

    def test_one_damaged_record_does_not_lose_the_listing(self):
        vol = bytearray(build.build_ntfs())
        at = build.MFT_LCN * C + REC["deleted"] * build.RECORD
        struct.pack_into("<H", vol, at + 20, build.RECORD - 24)
        struct.pack_into("<IIBB", vol, at + build.RECORD - 24, 0x80, 16, 1, 0)
        fs = ntfs.NtfsFS(BytesImage(vol))
        names = by_name(fs.listdir(5))
        self.assertIn("hello.txt", names)
        self.assertIn("<%d>" % REC["deleted"], names)
        self.assertIn(ntfs.ATTR_CUT_OFF, fs.findings)


if __name__ == "__main__":
    unittest.main()
