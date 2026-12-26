"""Images that leave out what was never written: Apple's sparse images and
sparse bundles, and Android's sparse images."""

import os
import struct
import sys
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_sparse as b                                     # noqa: E402
from engine import ewf, server, sparse                            # noqa: E402
from test_chain import Case, pattern                              # noqa: E402

BAND = 8192


class SparseImage(Case):
    def test_bands_stand_where_their_number_says(self):
        bands = {0: pattern(BAND, 1), 2: pattern(BAND, 2), 5: pattern(BAND, 3)}
        self.write("a.sparseimage", b.sparseimage(
            6 * BAND, bands, BAND, order=[5, 0, 2]))
        img = self.open("a.sparseimage")
        self.reads(img, bands[0] + bytes(BAND) + bands[2] + bytes(2 * BAND)
                   + bands[5])
        self.assertEqual(img.info()["findings"], [])
        self.assertEqual(img.info()["acquisition"]["bands in the image"], 3)

    def test_a_disk_that_ends_within_its_last_band(self):
        self.write("a.sparseimage", b.sparseimage(
            BAND + 1024, {1: pattern(BAND, 4)}, BAND))
        self.reads(self.open("a.sparseimage"),
                   bytes(BAND) + pattern(BAND, 4)[:1024])

    def test_the_list_of_bands_goes_on_in_further_parts(self):
        small, count = 512, 1008 + 1010 + 7
        bands = {i: struct.pack("<I", i + 1) * 128 for i in range(count)
                 if i % 97}
        order = sorted(bands, key=lambda i: (i * 7919) % count)
        order += [i for i in range(count) if i not in bands]
        data = b.sparseimage(count * small, bands, small, order=order)
        self.write("a.sparseimage", data)
        img = self.open("a.sparseimage")
        self.assertEqual(img.nodes, 3)
        self.assertEqual(img.read_at(0, img.size), b"".join(
            bands.get(i, bytes(small)) for i in range(count)))
        # Without the second part, which bands are missing is unknown.
        at = struct.unpack_from(">Q", data, 20)[0]
        self.write("b.sparseimage", data[:at] + b"junk" + data[at + 4:])
        self.refused("b.sparseimage", "Part 2 of the list")
        self.write("c.sparseimage", data[:at + 12] + struct.pack(">Q", at)
                   + data[at + 20:])
        self.refused("c.sparseimage", "Part 3 of the list")

    def test_damage_is_reported(self):
        whole = b.sparseimage(4 * BAND, {0: pattern(BAND, 1),
                                         3: pattern(BAND, 2)}, BAND)
        self.write("cut.sparseimage", whole[:-100])
        img = self.open("cut.sparseimage")
        self.assertIn("1 of its 2 bands", img.findings[0])
        self.assertEqual(img.read_at(3 * BAND, BAND),
                         pattern(BAND, 2)[:-100] + bytes(100))
        self.write("odd.sparseimage", b.sparseimage(
            4 * BAND, {0: pattern(BAND, 1)}, BAND, extra=(9, 1)))
        text = " ".join(self.open("odd.sparseimage").findings)
        self.assertIn("names band 9, but the disk has 4", text)
        self.assertIn("Band 1 is listed twice", text)

    def test_what_is_not_read_is_refused(self):
        self.write("a.sparseimage", b.sparseimage(
            BAND, {0: b""}, BAND, version=2))
        self.refused("a.sparseimage", "Version 2")
        self.write("b.sparseimage", b"sprs" + bytes(100))
        self.refused("b.sparseimage", "Apple sparse image")
        self.write("c.sparseimage", b.sparseimage(0, {}, BAND))
        self.refused("c.sparseimage", "no disk size")
        two = bytearray(b.sparseimage(BAND, {0: b""}, BAND))
        two[35] ^= 1
        self.write("d.sparseimage", bytes(two))
        self.refused("d.sparseimage", "two different disk sizes")

    def test_encrypted_apple_images_are_named(self):
        self.write("a.sparseimage", b"encrcdsa" + bytes(5000))
        self.refused("a.sparseimage", "Encrypted Apple disk image")
        self.write("b.dmg", bytes(5000) + b"cdsaencr")
        self.refused("b.dmg", "Encrypted Apple disk image")


class Bundle(Case):
    def bundle(self, *args, **kw):
        return b.bundle(os.path.join(self.dir, "t.sparsebundle"), *args, **kw)

    def test_bands_are_files(self):
        folder = self.bundle(20 * BAND + 512, {
            0: pattern(BAND, 1), 0x11: pattern(700, 2), 0x14: pattern(512, 3)},
            BAND)
        want = (pattern(BAND, 1) + bytes(16 * BAND)
                + pattern(700, 2) + bytes(3 * BAND - 700) + pattern(512, 3))
        img = self.open("t.sparsebundle")
        self.reads(img, want)
        self.assertEqual(img.findings, [])
        self.assertEqual(img.segment_paths, [folder])
        # Its property list stands for it, in the file dialogs.
        self.reads(self.open("t.sparsebundle/Info.plist"), want)

    def test_many_bands_do_not_exhaust_the_open_files(self):
        self.bundle(200 * 512, {i: bytes([i + 1]) * 512 for i in range(200)},
                    512)
        img = self.open("t.sparsebundle")
        self.assertEqual(img.read_at(0, img.size), b"".join(
            bytes([i + 1]) * 512 for i in range(200)))
        self.assertLessEqual(len(img._handles), sparse.MAX_HANDLES)

    def test_what_cannot_be_a_band_is_left_out_and_said(self):
        folder = self.bundle(3 * BAND, {0: pattern(BAND, 1),
                                        7: pattern(BAND, 2),
                                        1: pattern(BAND + 5, 3)}, BAND)
        self.write("secret", b"S" * BAND)
        try:
            os.symlink(os.path.join(self.dir, "secret"),
                       os.path.join(folder, "bands", "2"))
        except (OSError, NotImplementedError):
            os.mkdir(os.path.join(folder, "bands", "2"))
        self.write("t.sparsebundle/bands/.DS_Store", b"x")
        img = self.open("t.sparsebundle")
        self.reads(img, pattern(BAND, 1) + pattern(BAND + 5, 3)[:BAND]
                   + bytes(BAND))
        text = " ".join(img.findings)
        self.assertIn("Not used from the folder of bands: 2, 7.", text)
        self.assertIn("Band 1 is longer", text)

    def test_a_damaged_property_list(self):
        self.bundle(BAND, {0: pattern(BAND, 1)}, BAND)
        self.write("t.sparsebundle/Info.plist", b"<plist")
        img = self.open("t.sparsebundle")
        self.reads(img, pattern(BAND, 1))
        self.assertIn("Info.bckup", img.findings[0])
        self.write("t.sparsebundle/Info.bckup", b"")
        self.refused("t.sparsebundle", "property list")

    def test_refusals(self):
        self.bundle(BAND, {}, BAND, token=b"encrcdsa" + bytes(100))
        self.refused("t.sparsebundle", "encryption")
        for i, info in enumerate(({"size": 0}, {"band-size": "x"},
                                  {"size": 1 << 60})):
            b.bundle(os.path.join(self.dir, "%d.sparsebundle" % i), BAND, {},
                     BAND, info=info)
            self.refused("%d.sparsebundle" % i, "size")

    def test_no_bands_at_all_is_said(self):
        self.bundle(BAND, {}, BAND)
        self.assertIn("holds no bands", self.open(
            "t.sparsebundle").findings[0])

    def test_an_ordinary_folder_is_not_one(self):
        self.write("plain/bands/0", b"x")
        self.write("plain/Info.plist", b"<plist/>")
        self.assertIsNone(sparse.bundle_of(os.path.join(self.dir, "plain")))
        self.assertIsNone(sparse.bundle_of(
            os.path.join(self.dir, "plain", "Info.plist")))

    def test_the_app_treats_it_as_one_image(self):
        folder = self.bundle(4 * BAND, {0: pattern(BAND, 1)}, BAND)
        self.write("other/x.dd", b"x")
        items = {i["name"]: i for i in server._browse(self.dir)["items"]}
        self.assertFalse(items["t.sparsebundle"]["dir"])
        self.assertTrue(items["other"]["dir"])
        # A dialog that wants any file can still look inside.
        items = {i["name"]: i
                 for i in server._browse(self.dir, None)["items"]}
        self.assertTrue(items["t.sparsebundle"]["dir"])
        s = server.Session()
        s.open(os.path.join(folder, "Info.plist"))
        self.addCleanup(s.case.close)
        self.addCleanup(s.close, s.active_id)
        self.assertEqual(s.current.path, folder)
        self.assertEqual(s.case.path,
                         os.path.join(self.dir, "t.strata"))
        with self.assertRaises(server.EvidenceWriteRefused):
            server._refuse_evidence_write(
                s, os.path.join(folder, "bands", "1"))


class Asif(Case):
    CHUNK = 32768                      # one group in a table, 2,048 chunks

    def test_chunks_whole_in_part_and_not_at_all(self):
        n = self.CHUNK
        states = [1] * 5 + [0] * 9 + [2] * 3 + [1] * (n // 512 - 17)
        chunks = {0: (b.WHOLE, pattern(n, 1), None),
                  3: (b.PARTLY, pattern(n, 2), states),
                  4: (b.DISCARDED, b"", None),
                  2050: (b.WHOLE, pattern(n, 3), None)}
        kept = b"".join(
            pattern(n, 2)[i * 512:(i + 1) * 512] if s == 1 else bytes(512)
            for i, s in enumerate(states))
        want = (pattern(n, 1) + bytes(2 * n) + kept + bytes(2046 * n)
                + pattern(n, 3)[:1536])
        for behind in (False, True):
            self.write("a.asif", b.asif(2050 * n + 1536, chunks, n,
                                        most=1 << 30, behind=behind))
            img = self.open("a.asif")
            self.reads(img, want)
            for at, size in ((3 * n + 2559, 3), (3 * n + 700, 9000),
                             (3 * n - 5, 5000)):
                self.assertEqual(img.read_at(at, size), want[at:at + size])
            self.assertEqual(len(img.findings), 2)
            self.assertIn("discarded", img.findings[0])
            self.assertEqual(
                img.info()["acquisition"]["chunks in the image"], 3)

    def test_damage(self):
        n = self.CHUNK
        good = {0: (b.WHOLE, pattern(n, 1), None),
                1: (b.WHOLE, pattern(n, 2), None)}
        self.write("cut.asif", b.asif(3 * n, good, n, most=1 << 30,
                                      cut=n + 100))
        img = self.open("cut.asif")
        self.reads(img, pattern(n, 1)[:-100] + bytes(2 * n + 100))
        text = " ".join(img.findings)
        self.assertIn("1 of its 2 chunks lie past its end", text)
        self.assertIn("ends before what it lists", text)
        # A part that says it was written nowhere in particular.
        good[1] = (b.PARTLY, pattern(n, 2), None)
        self.write("odd.asif", b.asif(3 * n, good, n, most=1 << 30))
        img = self.open("odd.asif")
        self.reads(img, pattern(n, 1) + bytes(2 * n))
        self.assertIn("1 chunks of the disk are marked", img.findings[0])
        good[1] = (b.PARTLY, pattern(n, 2), [3] * (n // 512))
        self.write("map.asif", b.asif(3 * n, good, n, most=1 << 30))
        img = self.open("map.asif")
        self.reads(img, pattern(n, 1) + bytes(2 * n))
        self.assertIn("marks that Strata does not know", img.findings[0])

    def test_refusals(self):
        data = b.asif(self.CHUNK, {}, self.CHUNK, most=1 << 30)
        for at, value in ((48, bytes(8)), (64, b"\0\0\0\1"),
                          (64, struct.pack(">I", 512)), (70, b"\0\1"),
                          (16, b"\xff" * 16)):
            self.write("a.asif", data[:at] + value + data[at + len(value):])
            self.refused("a.asif", "Apple sparse image (ASIF)")


class Android(Case):
    def test_every_kind_of_chunk(self):
        for block, sizes in ((4096, (28, 12)), (1024, (32, 16))):
            data, disk = b.android([
                (b.RAW, 2, pattern(2 * block, 1)), (b.FILL, 3, b"\1\2\3\4"),
                (b.DONT_CARE, 4, b""), (b.RAW, 1, pattern(block, 2)),
                (b.FILL, 1, bytes(4)), (b.CRC, 0, b"")], block,
                header=sizes[0], chunk_header=sizes[1])
            self.write("a.simg", data)
            img = self.open("a.simg")
            self.reads(img, disk)
            # From the middle of the four bytes.
            self.assertEqual(img.read_at(2 * block + 3, 6),
                             b"\4\1\2\3\4\1")
            self.assertEqual(len(img.findings), 1)
            self.assertIn("%d of its %d bytes unspecified" % (
                4 * block, 11 * block), img.findings[0])

    def test_the_checksum_is_compared(self):
        chunks = [(b.RAW, 1, pattern(4096, 1)), (b.FILL, 1, b"abcd")]
        _data, disk = b.android(chunks)
        good = zlib.crc32(disk) & 0xFFFFFFFF
        for name, data in (
                ("chunk", b.android(chunks + [(b.CRC, 0, b"")])[0]),
                ("header", b.android(chunks, checksum=good)[0])):
            self.write(name, data)
            img = self.open(name)
            self.assertIn("matches", img.verify()["note"])
            self.assertEqual(img.findings, [])
            at = data.index(b"abcd")
            self.write(name, data[:at] + b"abce" + data[at + 4:])
            img = self.open(name)
            self.assertIn("does not match", img.verify()["note"])
            self.assertIn("%08x" % good, img.findings[0])
        self.write("none", b.android(chunks)[0])
        self.assertIn("no acquisition hash",
                      self.open("none").verify()["note"])

    def test_damage(self):
        data, disk = b.android([(b.RAW, 2, pattern(8192, 1)),
                                (b.RAW, 2, pattern(8192, 2))])
        self.write("cut", data[:-5000])
        img = self.open("cut")
        self.reads(img, disk[:-5000] + bytes(5000))
        self.assertIn("from byte %d on" % (len(disk) - 5000),
                      img.findings[0])
        self.write("gone", data[:28 + 12 + 8192])
        img = self.open("gone")
        self.reads(img, disk[:8192] + bytes(8192))
        self.assertIn("1 of its 2 chunks are missing", img.findings[0])
        self.write("less", b.android([(b.FILL, 1, b"abcd")], blocks=3)[0])
        img = self.open("less")
        self.reads(img, b"abcd" * 1024 + bytes(8192))
        self.assertIn("4096 of the disk's 12288 bytes", img.findings[0])
        self.write("fill", b.android([(b.FILL, 1, b"abcd")])[0][:-2])
        img = self.open("fill")
        self.reads(img, bytes(4096))
        self.assertIn("within chunk 0", img.findings[0])

    def test_refusals(self):
        good = b.android([(b.FILL, 1, b"abcd")])[0]
        for name, at, value, text in (
                ("kind", 28, b"\0\0", "Chunk 0"),
                ("many", 32, b"\2", "Chunk 0"),
                ("block", 12, b"\1\0\0\0", "header"),
                ("chunk header", 10, b"\0\0", "header")):
            self.write(name, good[:at] + value + good[at + len(value):])
            self.refused(name, "Android sparse image", text)


class AndroidInParts(Case):
    """An image of ten blocks: 0-3, 4-6 and 8 are in one part each."""

    def parts(self, name="super.img_sparsechunk.%d", first=0, crc=()):
        whole = [(b.RAW, 4, pattern(16384, 3)), (b.FILL, 3, b"wxyz"),
                 (b.DONT_CARE, 1, b""), (b.RAW, 1, pattern(4096, 4)),
                 (b.DONT_CARE, 1, b"")]
        disk = b.android(whole)[1]
        for n, i in enumerate((0, 1, 3)):
            before = sum(c[1] for c in whole[:i])
            chunks = [(b.DONT_CARE, before, b"")] if before else []
            chunks += [whole[i],
                       (b.DONT_CARE, 10 - before - whole[i][1], b"")]
            if n in crc:
                chunks.append((b.CRC, 0, b""))
            self.write(name % (n + first), b.android(chunks)[0])
        return disk

    def test_any_part_opens_the_whole(self):
        disk = self.parts()
        for n in range(3):
            img = self.open("super.img_sparsechunk.%d" % n)
            self.reads(img, disk)
            info = img.info()
            self.assertEqual(info["segments"], [
                "super.img_sparsechunk.%d" % i for i in range(3)])
            self.assertEqual(len(info["findings"]), 1)
            self.assertIn("8192 of the 40960 bytes", info["findings"][0])
            self.assertIn("first at byte 28672", info["findings"][0])
            self.assertIn("no acquisition hash", img.verify()["note"])

    def test_parts_numbered_from_one_past_ten(self):
        self.parts("system_%d.img", first=9)
        img = self.open("system_10.img")
        self.assertEqual(img.info()["segments"],
                         ["system_9.img", "system_10.img", "system_11.img"])
        self.assertIn("missing: 1, 2, 3, 4, 5, 6, 7, 8.", img.findings[0])

    def test_a_part_that_is_missing_or_damaged(self):
        disk = self.parts()
        os.remove(os.path.join(self.dir, "super.img_sparsechunk.1"))
        img = self.open("super.img_sparsechunk.2")
        self.reads(img, disk[:16384] + bytes(12288) + disk[28672:])
        self.assertIn("missing: 1.", img.findings[0])
        self.write("super.img_sparsechunk.1",
                   b.android([(b.FILL, 1, b"abcd")], block=4096)[0][:12])
        img = self.open("super.img_sparsechunk.2")
        self.assertIn("super.img_sparsechunk.1", img.findings[0])
        self.assertIn("cannot be read", img.findings[0])

    def test_the_checksums_of_the_parts(self):
        self.parts(crc=(0, 2))
        self.assertIn("2 of the 3 parts match",
                      self.open("super.img_sparsechunk.0").verify()["note"])
        path = os.path.join(self.dir, "super.img_sparsechunk.0")
        with open(path, "r+b") as fh:
            fh.seek(100)
            fh.write(b"\xff\xff")
        img = self.open("super.img_sparsechunk.0")
        self.assertIn("does not match", img.verify()["note"])
        self.assertIn("damaged or was changed", img.findings[-1])

    def test_images_with_similar_names_are_not_joined(self):
        for n in (1, 2):
            self.write("userdata_%d.img" % n, b.android(
                [(b.RAW, 1, pattern(4096, n)), (b.DONT_CARE, 1, b"")])[0])
        self.write("userdata_3.img", b"not one")
        img = self.open("userdata_2.img")
        self.reads(img, pattern(4096, 2) + bytes(4096))
        self.assertEqual(img.info()["segments"], ["userdata_2.img"])
        self.assertEqual(len(img.findings), 1)


class Names(unittest.TestCase):
    def test_offered_when_browsing_for_images(self):
        for end in (".sparseimage", ".asif", ".simg"):
            self.assertIn(end, server.IMAGE_EXTS)
        self.assertFalse(ewf.identify_unsupported(b"sprs"))


if __name__ == "__main__":
    unittest.main()
