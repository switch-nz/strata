"""Encrypted Apple disk images: engine/appleenc.py and how they are opened."""

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_appleenc as b                               # noqa: E402
import imagebuild_dmg                                         # noqa: E402
import imagebuild_sparse                                      # noqa: E402
from engine import appleenc, ewf, sessions                    # noqa: E402
from engine.crypto import des                                 # noqa: E402

DISK = b"".join(b"sector %06d " % i + bytes(498) for i in range(300))


class TripleDes(unittest.TestCase):
    def test_a_known_answer(self):
        # From openssl enc -des-ede3-cbc -nopad.
        key = bytes(range(24))
        iv = bytes(range(8))
        want = bytes.fromhex("53dd65377de16c4342f17435401aee94")
        self.assertEqual(des.cbc_encrypt(key, iv, b"sixteen bytes ok"), want)
        self.assertEqual(des.cbc_decrypt(key, iv, want), b"sixteen bytes ok")


class Opening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def open(self, data, password="secret", name="a.dmg"):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        img = ewf.open_image(path, password)
        self.addCleanup(img.close)
        return img

    def check(self, img, disk=DISK):
        self.assertEqual(img.size, len(disk))
        self.assertEqual(img.read_at(0, img.size), disk)
        for at, n in ((0, 1), (511, 2), (65535, 70000), (len(disk) - 3, 9)):
            self.assertEqual(img.read_at(at, n), disk[at:at + n])

    def test_a_plain_disk(self):
        for bits in (128, 256):
            img = self.open(b.build(DISK, bits=bits))
            self.check(img)
            self.assertIn("encrypted (AES-%d)" % bits, img.info()["format"])
            self.assertEqual(img.findings, [])

    def test_larger_chunks(self):
        self.check(self.open(b.build(DISK, block=4096)))

    def test_a_dmg_inside(self):
        img = self.open(b.build(imagebuild_dmg.build([("d", 0, DISK)])))
        self.check(img)
        self.assertIn("(DMG), encrypted", img.info()["format"])

    def test_a_sparse_bundle(self):
        folder = os.path.join(self.tmp, "a.sparsebundle")
        band = 65536
        got = b.keys()
        imagebuild_sparse.bundle(folder, len(DISK), {
            i // band: b.content(DISK[i:i + band], got)
            for i in range(0, len(DISK), band)}, band,
            token=b.header(0, "secret", got))
        with self.assertRaises(ewf.PasswordNeeded):
            ewf.open_image(folder)
        img = ewf.open_image(folder, "secret")
        self.addCleanup(img.close)
        self.check(img)

    def test_no_password_and_a_wrong_one(self):
        for password, wrong in ((None, False), ("Secret", True), ("", True)):
            with self.assertRaises(ewf.PasswordNeeded) as cm:
                self.open(b.build(DISK), password)
            self.assertEqual(cm.exception.wrong, wrong)

    def test_a_file_cut_short_says_so(self):
        img = self.open(b.build(DISK)[:-1024])
        self.assertIn("1024 bytes", img.findings[0])
        self.assertEqual(img.read_at(0, img.size),
                         DISK[:-1024] + bytes(1024))

    def test_what_is_not_read_is_named(self):
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            self.open(b.build(DISK, kind=2))
        self.assertNotIsInstance(cm.exception, ewf.PasswordNeeded)
        self.assertIn("certificate", str(cm.exception))
        data = bytearray(b.build(DISK))
        data[8:12] = b"\0\0\0\7"
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            self.open(bytes(data))
        self.assertIn("Version 7", str(cm.exception))

    def test_a_shared_image_asks_everyone(self):
        path = os.path.join(self.tmp, "a.dmg")
        with open(path, "wb") as fh:
            fh.write(b.build(DISK))
        shared = sessions.Registry(factory=None, opener=ewf.open_image)
        img = shared.image(path, password="secret")
        self.addCleanup(img.close)
        for password in (None, "guess"):
            with self.assertRaises(ewf.PasswordNeeded):
                shared.image(path, password=password)
        self.assertIs(shared.image(path, password="secret"), img)


class InACase(unittest.TestCase):
    """The password goes nowhere but into the opening."""

    def test_it_is_not_kept(self):
        from engine import server
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path, case = (os.path.join(tmp, n) for n in ("a.dmg", "c.strata"))
        with open(path, "wb") as fh:
            fh.write(b.build(DISK, password="correct horse"))
        s = server.Session()
        state = s.open(path, case, "E", password="correct horse")
        self.assertIn("AES-128", state["image"]["format"])
        log = json.dumps(s.case.report(), default=str)
        self.assertIn("AES-128", log)
        s.case.close()
        s.items[state["evidence_id"]].image.close()
        for base, _folders, files in os.walk(tmp):
            for name in files:
                with open(os.path.join(base, name), "rb") as fh:
                    self.assertNotIn(b"correct horse", fh.read(), name)


if __name__ == "__main__":
    unittest.main()
