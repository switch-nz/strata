"""Unit tests for QEMU QCOW2 disks (engine.qcow2): clusters are found
through the two-level table, unallocated and zero-flagged clusters read as
zeros, compressed clusters are inflated, clusters in parts, in a file of
their own or encrypted are read, and disks that hold only a difference or use
features Strata cannot read are refused rather than misread."""

import hashlib
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_luks                                           # noqa: E402
import imagebuild_qcow2 as build                                 # noqa: E402
import qcow2data                                                 # noqa: E402
from engine import ewf, qcow2, raid                               # noqa: E402

CS = 4096


def pattern(n, seed):
    return bytes((seed + i * 7) & 0xFF for i in range(n))


class QcowCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def open(self, data, name="disk.qcow2"):
        path = os.path.join(self.dir.name, name)
        with open(path, "wb") as fh:
            fh.write(data)
        img = ewf.open_image(path)
        self.addCleanup(img.close)
        return img

    def refused(self, data, text):
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            self.open(data)
        self.assertIn(text, str(cm.exception))
        return cm.exception


class Reading(QcowCase):
    def setUp(self):
        QcowCase.setUp(self)
        self.c0, self.c2 = pattern(CS, 1), pattern(CS, 9)
        self.data = build.build(6 * CS, {0: self.c0, 2: self.c2, 4: "zero"},
                                version=3)
        self.img = self.open(self.data)

    def test_is_opened_as_a_qcow2(self):
        self.assertIsInstance(self.img, qcow2.Qcow2Image)
        self.assertEqual(self.img.size, 6 * CS)

    def test_reads_clusters_and_zeros_elsewhere(self):
        self.assertEqual(self.img.read_at(0, CS), self.c0)
        self.assertEqual(self.img.read_at(CS, CS), bytes(CS))
        self.assertEqual(self.img.read_at(2 * CS, CS), self.c2)
        self.assertEqual(self.img.read_at(4 * CS, CS), bytes(CS))   # zero flag
        self.assertEqual(self.img.read_at(5 * CS, CS), bytes(CS))

    def test_the_zero_flag_wins_over_data_still_behind_the_cluster(self):
        img = self.open(build.build(2 * CS, {0: ("zero+", pattern(CS, 4)),
                                             1: pattern(CS, 5)}, version=3))
        self.assertEqual(img.read_at(0, CS), bytes(CS))
        self.assertEqual(img.read_at(CS, CS), pattern(CS, 5))

    def test_reads_across_cluster_boundaries(self):
        want = self.c0[-8:] + bytes(CS) + self.c2[:8]
        self.assertEqual(self.img.read_at(CS - 8, CS + 16), want)

    def test_read_past_end_is_empty_and_short_at_end(self):
        self.assertEqual(self.img.read_at(6 * CS, 10), b"")
        self.assertEqual(len(self.img.read_at(6 * CS - 4, 100)), 4)
        self.assertEqual(self.img.read_at(-1, 10), b"")

    def test_version_2_reads_the_same(self):
        img = self.open(build.build(6 * CS, {0: self.c0, 2: self.c2}))
        self.assertEqual(img.read_at(0, 3 * CS), self.c0 + bytes(CS) + self.c2)
        self.assertIn("version 2", img.info()["format"])

    def test_info_and_verify(self):
        import hashlib
        info = self.img.info()
        self.assertIn("QCOW2, version 3", info["format"])
        self.assertEqual(info["acquisition"]["cluster size"], CS)
        self.assertEqual(info["findings"], [])
        whole = self.img.read_at(0, 6 * CS)
        self.assertEqual(self.img.verify()["computed_sha1"],
                         hashlib.sha1(whole).hexdigest())

    def test_other_cluster_sizes(self):
        for bits in (9, 16):
            cs = 1 << bits
            img = self.open(build.build(3 * cs, {1: pattern(cs, 5)},
                                        cluster_bits=bits), "c%d.qcow2" % bits)
            self.assertEqual(img.read_at(cs, cs), pattern(cs, 5))
            self.assertEqual(img.read_at(0, cs), bytes(cs))

    def test_a_disk_needing_several_l2_tables(self):
        # 512-byte clusters hold 64 entries per L2 table.
        cs = 512
        img = self.open(build.build(200 * cs, {3: pattern(cs, 1),
                                               130: pattern(cs, 2)},
                                    cluster_bits=9))
        self.assertEqual(img.read_at(3 * cs, cs), pattern(cs, 1))
        self.assertEqual(img.read_at(130 * cs, cs), pattern(cs, 2))
        self.assertEqual(img.read_at(70 * cs, cs), bytes(cs))


class Compressed(QcowCase):
    def test_compressed_clusters_are_inflated(self):
        text = (b"strata compressed cluster " * 200)[:CS]
        img = self.open(build.build(
            4 * CS, {0: pattern(CS, 1), 1: ("z", text),
                     3: ("z", bytes(CS))}))
        self.assertEqual(img.read_at(CS, CS), text)
        self.assertEqual(img.read_at(3 * CS, CS), bytes(CS))
        self.assertEqual(img.read_at(0, CS), pattern(CS, 1))
        self.assertEqual(img.info()["findings"], [])

    def test_packed_streams_at_unaligned_offsets(self):
        # QEMU writes each stream right after the last, at a byte offset:
        # the entry's sector count is measured from the sector it starts in.
        parts = {i: ("z", pattern(CS, i * 3)) for i in range(6)}
        img = self.open(build.build(6 * CS, parts, pack=True))
        for i in range(6):
            self.assertEqual(img.read_at(i * CS, CS), pattern(CS, i * 3))
        self.assertEqual(img.info()["findings"], [])

    def test_several_compressed_clusters_in_a_row(self):
        parts = {i: ("z", pattern(CS, i)) for i in range(6)}
        img = self.open(build.build(6 * CS, parts))
        for i in range(6):
            self.assertEqual(img.read_at(i * CS, CS), pattern(CS, i))

    def test_a_damaged_compressed_cluster_is_reported_not_raised(self):
        data = bytearray(build.build(2 * CS, {0: ("z", pattern(CS, 3))}))
        # Find the compressed entry in the L2 table and damage the start of
        # its deflate stream.
        entry_at = None
        for at in range(0, len(data) - 8, 8):
            if struct.unpack_from(">Q", data, at)[0] >> 62 & 1 \
                    and at > CS:
                entry_at = at
        self.assertIsNotNone(entry_at)
        host = struct.unpack_from(">Q", data, entry_at)[0] & 0xFFFFFFFF
        for i in range(host, host + 8):
            data[i] ^= 0xFF
        img = self.open(bytes(data), "bad.qcow2")
        got = img.read_at(0, CS)
        self.assertEqual(len(got), CS)
        self.assertTrue(any("would not inflate" in f
                            for f in img.info()["findings"]))


class MadeByQemu(QcowCase):
    """Disks QEMU made, against the digests of what it reads from them."""

    def put(self, name, change=None):
        data = qcow2data.file(name)
        path = os.path.join(self.dir.name, name)
        with open(path, "wb") as fh:
            fh.write(change(data) if change else data)
        return path

    def check(self, path, password=None):
        img = ewf.open_image(path, password)
        self.addCleanup(img.close)
        whole = img.read_at(0, img.size)
        self.assertEqual(hashlib.sha256(whole).hexdigest(),
                         qcow2data.DIGESTS[os.path.basename(path)])
        for at in range(0, img.size - 700, 3333):
            self.assertEqual(img.read_at(at, 700), whole[at:at + 700])
        return img

    def test_clusters_in_parts_and_zstandard(self):
        img = self.check(self.put("parts0.qcow2"))
        info = img.info()["acquisition"]
        self.assertEqual((info["subcluster size"], info["compression"]),
                         (512, "Zstandard"))

    def test_parts_left_to_the_backing_file(self):
        self.put("parts0.qcow2")
        self.check(self.put("parts1.qcow2"))

    def test_a_part_marked_as_stored_and_as_zeros(self):
        def change(data):
            data = bytearray(data)
            l1, = struct.unpack_from(">Q", data, 40)
            l2 = struct.unpack_from(">Q", data, l1)[0] & 0xFFFFFFFFFFFE00
            states, = struct.unpack_from(">Q", data, l2 + 16 * 2 + 8)
            self.assertTrue(states >> 16 & 1)
            struct.pack_into(">Q", data, l2 + 16 * 2 + 8,
                             states | 1 << (16 + 32))
            return bytes(data)
        img = ewf.open_image(self.put("parts0.qcow2", change))
        self.addCleanup(img.close)
        self.assertEqual(img.read_at(40960, 512), bytes(512))
        self.assertIn("contradicts itself", " ".join(img.info()["findings"]))

    def test_clusters_in_a_file_of_their_own(self):
        data = self.put("own.data")
        img = self.check(self.put("own.qcow2"))
        self.assertEqual(img.read_at(0, 512), b"\x05" * 512)
        self.assertEqual(img.segment_paths[1:], [os.path.realpath(data)])
        self.assertEqual(img.parent_paths(), [])
        self.assertIn("own.data", " ".join(img.info()["findings"]))

    def test_a_data_file_that_is_a_link_is_not_followed(self):
        real = os.path.join(self.dir.name, "elsewhere")
        with open(real, "wb") as fh:
            fh.write(bytes(65536))
        try:
            os.symlink(real, os.path.join(self.dir.name, "own.data"))
        except OSError:
            self.skipTest("no links here")
        with self.assertRaises(ewf.UnsupportedContainer):
            ewf.open_image(self.put("own.qcow2"))

    def test_the_older_encryption(self):
        path = self.put("older.qcow2")
        img = self.check(path, "older-key")
        self.assertIn("encrypted", img.info()["format"])
        self.assertIn("whether a password is right",
                      " ".join(img.info()["findings"]))
        img = ewf.open_image(path, "not it")
        self.addCleanup(img.close)
        self.assertNotEqual(img.read_at(1024, 512), b"\x07" * 512)


class Encrypted(QcowCase):
    """A disk with a LUKS header, as QEMU writes them."""

    WORDS = "the right one"

    def make(self, name="disk.qcow2", backing=None, clusters=None):
        self.clusters = clusters or {0: pattern(CS, 3), 2: pattern(CS, 8)}
        data = bytearray(build.build(
            6 * CS, self.clusters, version=3, crypt=2, backing=backing,
            backing_format=b"qcow2" if backing else None))
        luks, key = imagebuild_luks.build_luks1(self.WORDS)
        l1, = struct.unpack_from(">Q", data, 40)
        l2 = struct.unpack_from(">Q", data, l1)[0] & 0xFFFFFFFFFFFE00
        for n in self.clusters:
            at = struct.unpack_from(">Q", data, l2 + 8 * n)[0] & 0xFFFFFFFFFE00
            for i in range(at, at + CS, 512):
                data[i:i + 512] = imagebuild_luks._xts_encrypt(
                    key, i // 512, bytes(data[i:i + 512]))
        data += bytes(-len(data) % CS)
        end = 112                       # after the header's other extensions
        if backing:
            end += 8 + 8
        struct.pack_into(">IIQQ", data, end, 0x0537BE77, 16, len(data),
                         len(luks))
        path = os.path.join(self.dir.name, name)
        with open(path, "wb") as fh:
            fh.write(bytes(data) + luks)
        return path

    def test_is_read_with_its_password(self):
        img = ewf.open_image(self.make(), self.WORDS)
        self.addCleanup(img.close)
        self.assertEqual(img.read_at(0, 3 * CS), self.clusters[0] +
                         bytes(CS) + self.clusters[2])
        self.assertEqual(img.read_at(2 * CS + 100, 1000),
                         self.clusters[2][100:1100])
        self.assertIn("LUKS", img.info()["acquisition"]["encryption"])
        img.require_password(self.WORDS)
        for given in None, "another":
            with self.assertRaises(ewf.PasswordNeeded):
                img.require_password(given)
        with self.assertRaises(raid.RaidError) as cm:
            raid.RaidImage({"name": "x", "level": "snapshot", "snapshot": "1",
                            "members": [{"path": img.path}]})
        self.assertIn("password", str(cm.exception))

    def test_asks_for_it(self):
        path = self.make()
        for given, wrong in (None, False), ("another", True):
            with self.assertRaises(ewf.PasswordNeeded) as cm:
                ewf.open_image(path, given)
            self.assertEqual(cm.exception.wrong, wrong)
            self.assertIn("QCOW2", cm.exception.format)

    def test_so_does_a_disk_made_from_it(self):
        self.make("base.qcow2")
        base = self.clusters
        for path in (self.make("top.qcow2", b"base.qcow2",
                               {1: pattern(CS, 4)}),
                     self.plain(b"base.qcow2")):
            with self.assertRaises(ewf.PasswordNeeded):
                ewf.open_image(path)
            img = ewf.open_image(path, self.WORDS)
            self.addCleanup(img.close)
            self.assertEqual(img.read_at(0, 3 * CS), base[0] +
                             pattern(CS, 4) + base[2])
            self.assertTrue(hasattr(img, "require_password"))

    def plain(self, backing):
        path = os.path.join(self.dir.name, "plain.qcow2")
        with open(path, "wb") as fh:
            fh.write(build.build(6 * CS, {1: pattern(CS, 4)}, version=3,
                                 backing=backing, backing_format=b"qcow2"))
        return path

    def test_a_damaged_header_is_not_called_a_wrong_password(self):
        path = self.make()
        with open(path, "r+b") as fh:
            fh.seek(112 + 8)
            fh.write(struct.pack(">Q", 1 << 40))
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            ewf.open_image(path, self.WORDS)
        self.assertNotIsInstance(cm.exception, ewf.PasswordNeeded)
        self.assertIn("LUKS header", str(cm.exception))


class Refusals(QcowCase):
    def test_a_disk_without_its_backing_file_is_refused(self):
        exc = self.refused(build.build(2 * CS, {0: pattern(CS, 1)},
                                       backing=b"/somewhere/base.qcow2"),
                           "base.qcow2")
        self.assertIn("same folder", exc.advice)

    def test_a_disk_encrypted_in_an_unknown_way_is_refused(self):
        self.refused(build.build(2 * CS, {}, crypt=3), "encrypted")
        self.refused(build.build(2 * CS, {}, crypt=1), "Enter its password")

    def test_a_disk_without_its_data_file_is_refused(self):
        self.refused(build.build(2 * CS, {}, version=3, incompatible=1 << 2),
                     "another file")
        exc = self.refused(qcow2data.file("own.qcow2"), "own.data")
        self.assertIn("same folder", exc.advice)

    def test_clusters_too_small_for_parts_are_refused(self):
        self.refused(build.build(2 * CS, {}, version=3, incompatible=1 << 4),
                     "2^12")

    def test_other_compression_types_are_refused(self):
        self.refused(build.build(2 * CS, {}, version=3, incompatible=1 << 3,
                                 compression=2), "method 2")

    def test_unknown_incompatible_features_are_refused(self):
        self.refused(build.build(2 * CS, {}, version=3, incompatible=1 << 9),
                     "0x200")

    def test_version_1_and_unknown_versions_are_refused(self):
        for v in (0, 1, 4):
            data = bytearray(build.build(2 * CS, {}))
            struct.pack_into(">I", data, 4, v)
            self.refused(bytes(data), "version %d" % v)

    def test_bad_cluster_sizes_are_refused(self):
        for bits in (0, 8, 22, 63):
            data = bytearray(build.build(2 * CS, {}))
            struct.pack_into(">I", data, 20, bits)
            self.refused(bytes(data), "cluster size")

    def test_a_misplaced_or_oversized_l1_table_is_refused(self):
        self.refused(build.build(2 * CS, {}, l1_offset=1 << 30),
                     "L1 table")
        data = bytearray(build.build(2 * CS, {}))
        struct.pack_into(">Q", data, 40, 100)          # not cluster aligned
        self.refused(bytes(data), "L1 table")

    def test_a_short_header_is_not_a_qcow2(self):
        self.refused(b"QFI\xfb" + bytes(20), "QCOW")


class Damaged(QcowCase):
    def test_an_l1_shorter_than_the_disk_needs_says_so(self):
        cs = 512
        data = build.build(200 * cs, {3: pattern(cs, 1)}, cluster_bits=9,
                           l1_entries=1)
        img = self.open(data)
        self.assertEqual(img.read_at(3 * cs, cs), pattern(cs, 1))
        self.assertEqual(img.read_at(150 * cs, cs), bytes(cs))
        self.assertTrue(any("L1 table holds 1 entries" in f
                            for f in img.info()["findings"]))

    def test_an_oversized_l1_is_not_read_past_the_disk(self):
        data = bytearray(build.build(2 * CS, {0: pattern(CS, 1)}))
        struct.pack_into(">I", data, 36, 1 << 28)      # claimed L1 size
        img = self.open(bytes(data))
        self.assertEqual(len(img._l1), 1)
        self.assertEqual(img.read_at(0, CS), pattern(CS, 1))

    def test_a_cluster_past_the_end_of_the_file_reads_as_zeros_and_says_so(self):
        data = build.build(2 * CS, {0: pattern(CS, 1)})
        # The data cluster is the last thing written before the L2 table.
        img = self.open(data[:-CS - CS // 2])
        got = img.read_at(0, CS)
        self.assertEqual(len(got), CS)
        self.assertTrue(any("runs past the end" in f or
                            "not a whole cluster" in f
                            for f in img.info()["findings"]))

    def test_an_l2_pointer_outside_the_file_is_reported(self):
        data = bytearray(build.build(2 * CS, {0: pattern(CS, 1)}))
        struct.pack_into(">Q", data, CS, (1 << 63) | (1 << 40))
        img = self.open(bytes(data))
        self.assertEqual(img.read_at(0, CS), bytes(CS))
        self.assertTrue(any("L2 table" in f for f in img.info()["findings"]))

    def test_snapshots_and_dirty_flag_are_reported(self):
        img = self.open(build.build(2 * CS, {0: pattern(CS, 1)}, version=3,
                                    incompatible=1, snapshots=2))
        findings = " ".join(img.info()["findings"])
        self.assertIn("2 internal snapshot", findings)
        self.assertIn("not closed cleanly", findings)
        self.assertEqual(img.read_at(0, CS), pattern(CS, 1))

    def test_truncation_at_every_boundary_never_raises_from_reads(self):
        data = build.build(3 * CS, {0: pattern(CS, 1),
                                    2: ("z", pattern(CS, 2))})
        for cut in (10, 72, 111, 112, CS, CS + 4, 2 * CS, 3 * CS,
                    len(data) - 1):
            path = os.path.join(self.dir.name, "cut%d.qcow2" % cut)
            with open(path, "wb") as fh:
                fh.write(data[:cut])
            try:
                img = ewf.open_image(path)
            except ewf.UnsupportedContainer:
                continue
            try:
                if isinstance(img, qcow2.Qcow2Image):
                    img.read_at(0, img.size)
            finally:
                img.close()


class Snapshots(QcowCase):
    def setUp(self):
        QcowCase.setUp(self)
        self.old, self.older = pattern(CS, 40), pattern(CS, 80)
        self.now = pattern(CS, 1)
        self.path = os.path.join(self.dir.name, "vm.qcow2")
        self.write(build.build(
            4 * CS, {0: self.now, 3: self.now}, version=3, snapshots=[
                ("1", "before update", 1700000000, 2 * CS, 0,
                 {0: self.older}),
                ("2", "", 1700000100, None, 5000, {0: self.old, 1: "zero"})]))

    def write(self, data):
        with open(self.path, "wb") as fh:
            fh.write(data)

    def at(self, sid, path=None):
        img = raid.RaidImage(raid.clean_definition(
            {"name": "then", "level": "snapshot", "snapshot": sid,
             "members": [{"path": path or self.path}]}))
        self.addCleanup(img.close)
        return img

    def test_the_image_lists_them_and_reads_the_current_state(self):
        img = ewf.open_image(self.path)
        self.addCleanup(img.close)
        info = img.info()
        self.assertEqual(
            [(s["id"], s["name"], s["taken"], s["size"], s["memory"])
             for s in info["snapshots"]],
            [("1", "before update", "2023-11-14T22:13:20Z", 2 * CS, 0),
             ("2", "", "2023-11-14T22:15:00Z", 4 * CS, 5000)])
        self.assertIn("exhibit of its own", " ".join(info["findings"]))
        self.assertEqual(img.read_at(0, 4 * CS),
                         self.now + bytes(2 * CS) + self.now)

    def test_each_is_read_as_the_disk_was(self):
        one, two = self.at("1"), self.at("2")
        self.assertEqual(one.size, 2 * CS)
        self.assertEqual(one.read_at(0, 9 * CS), self.older + bytes(CS))
        self.assertEqual(two.size, 4 * CS)
        self.assertEqual(two.read_at(0, 9 * CS), self.old + bytes(3 * CS))
        info = one.info()
        self.assertEqual(info["acquisition"]["snapshot"], "before update")
        self.assertNotIn("snapshots", info)
        self.assertNotIn("not read", " ".join(info["findings"]))
        self.assertIn("5000 bytes", " ".join(two.info()["findings"]))

    def test_the_digests_are_of_the_snapshot(self):
        r = self.at("1").verify()
        self.assertEqual(r["computed_md5"],
                         hashlib.md5(self.older + bytes(CS)).hexdigest())
        self.assertIn("no checksum of a snapshot", r["note"])

    def test_an_unknown_one_and_other_images_are_refused(self):
        with self.assertRaises(raid.RaidError) as cm:
            self.at("3")
        self.assertIn("id 3", str(cm.exception))
        raw = os.path.join(self.dir.name, "plain.raw")
        with open(raw, "wb") as fh:
            fh.write(bytes(8192))
        with self.assertRaises(raid.RaidError):
            self.at("1", raw)
        for wrong in ({"snapshot": ""}, {"snapshot": 1}, {"members": []}):
            d = {"name": "x", "level": "snapshot", "snapshot": "1",
                 "members": [{"path": raw}]}
            d.update(wrong)
            with self.assertRaises(ValueError):
                raid.clean_definition(d)

    def test_a_damaged_list_says_so(self):
        with open(self.path, "rb") as fh:
            data = bytearray(fh.read())
        at, = struct.unpack_from(">Q", data, 64)
        struct.pack_into(">H", data, at + 40 + 16 + 1 + 13 + 2 + 12, 65535)
        self.write(bytes(data))
        img = ewf.open_image(self.path)
        self.addCleanup(img.close)
        self.assertEqual(len(img.snapshots), 1)
        self.assertIn("Only the first 1", " ".join(img.info()["findings"]))
        struct.pack_into(">Q", data, 64, 1 << 50)
        self.write(bytes(data))
        img = ewf.open_image(self.path)
        self.addCleanup(img.close)
        self.assertIn("cannot be read", " ".join(img.info()["findings"]))
        self.assertEqual(img.read_at(0, CS), self.now)


class WholeDisk(QcowCase):
    def test_a_real_filesystem_round_trips_byte_for_byte(self):
        import imagebuild_ntfs
        raw = imagebuild_ntfs.build_ntfs()
        cs = 4096
        cl = {i // cs: raw[i:i + cs].ljust(cs, b"\x00")
              for i in range(0, len(raw), cs) if any(raw[i:i + cs])}
        comp = {k: ("z", c) if k % 2 else c for k, c in cl.items()}
        img = self.open(build.build(len(raw), comp, pack=True, version=3))
        self.assertEqual(img.size, len(raw))
        self.assertEqual(img.read_at(0, len(raw)), raw)


if __name__ == "__main__":
    unittest.main()
