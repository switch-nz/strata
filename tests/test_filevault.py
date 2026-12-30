"""Unit tests for FileVault: Core Storage volumes (engine/filevault.py) and
encrypted APFS volumes (engine/fs/apfskeys.py, engine/fs/apfs.py), on the
synthetic volumes of imagebuild_filevault, plus the server's unlock flow
with a Recovery HD holding the wipekey of a system volume.

The synthetic volumes only show that Strata reads what the builder writes;
tests/crosscheck.py opens the same volumes, and two real dfVFS test
volumes, with libfvde and libfsapfs to tie both to the real formats."""

import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_apfs as apfs_build                           # noqa: E402
import imagebuild_filevault as build                           # noqa: E402
import imagebuild_gpt as gpt                                   # noqa: E402
import imagebuild_hfsplus as hfs_build                         # noqa: E402
from engine import filevault                                   # noqa: E402
from engine import server                                      # noqa: E402
from engine.fs import apfs                                     # noqa: E402
from engine.fs.hfsplus import HfsPlus                          # noqa: E402
from engine.volume import probe_vbr                            # noqa: E402


class Mem(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size:
            return b""
        return self.data[offset:offset + length]


class Plain(object):
    """read_at over an unlocked vault, as the server's DecryptedReader."""

    bytes_per_sector = 512

    def __init__(self, vault):
        self.v = vault
        self.size = vault.plaintext_size

    def read_at(self, offset, length):
        return self.v.read(offset, length)


def _cs(**kw):
    img, wipekey, plain = build.build_corestorage(**kw)
    return filevault.CoreStorage(Mem(img)), img, wipekey, plain


class Primitives(unittest.TestCase):
    def test_rfc3394_vector(self):
        kek = bytes(range(16))
        wrapped = bytes.fromhex(
            "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")
        iv, key = filevault.aes_unwrap(kek, wrapped)
        self.assertEqual(iv, bytes.fromhex("A6A6A6A6A6A6A6A6"))
        self.assertEqual(key, bytes.fromhex(
            "00112233445566778899AABBCCDDEEFF"))

    def test_plist_types_and_references(self):
        doc = (b'<plist version="1.0"><dict>'
               b'<key>a</key><string ID="1">x &amp; y</string>'
               b'<key>b</key><string IDREF="1"/>'
               b'<key>n</key><integer size="32">0x1F</integer>'
               b'<key>d</key><data>AAEC</data>'
               b'<key>t</key><true/>'
               b'<key>l</key><array><integer>3</integer></array>'
               b'</dict></plist>')
        got = filevault.parse_plist(doc)
        self.assertEqual(got["a"], "x & y")
        self.assertEqual(got["b"], "x & y")
        self.assertEqual(got["n"], 31)
        self.assertEqual(got["d"], b"\x00\x01\x02")
        self.assertIs(got["t"], True)
        self.assertEqual(got["l"], [3])

    def test_plist_refuses_entities(self):
        doc = (b'<!DOCTYPE plist [<!ENTITY x "boom">]>'
               b'<plist><string>&x;</string></plist>')
        with self.assertRaises(filevault.PlistError):
            filevault.parse_plist(doc)

    def test_probe_names_core_storage(self):
        _v, img, _w, _p = _cs()
        self.assertEqual(probe_vbr(Mem(img), 0), "Core Storage")
        self.assertTrue(filevault.looks_like_corestorage(img[:4096]))


class CoreStorageVolume(unittest.TestCase):
    def test_locked_volume_reports_its_users(self):
        v, _img, _w, _p = _cs()
        self.assertTrue(v.valid, v.findings)
        self.assertFalse(v.unlocked)
        info = v.info()
        self.assertEqual(info["type"], "filevault")
        kinds = sorted(u["kind"] for u in info["users"])
        self.assertIn("recovery", kinds)
        with self.assertRaises(filevault.Unsupported):
            v.read(0, 512)

    def test_password_unlocks_and_hfs_reads(self):
        v, _img, _w, plain = _cs(gap_blocks=3)
        r = v.unlock(build.PASSWORD)
        self.assertTrue(r["unlocked"], r)
        self.assertEqual(r["encryption"], "AES-XTS 128")
        # the whole logical volume, across the segment gap, byte for byte
        self.assertEqual(v.read(0, len(plain)), plain)
        self.assertEqual(v.read(4095, 1030), plain[4095:5125])
        fs = HfsPlus(Plain(v))
        files = {e["name"]: e for e in fs.listdir()}
        for name, data in build.HFS_FILES:
            self.assertEqual(fs.read_file(files[name]), data)

    def test_a_place_in_the_volume_is_found_on_the_partition(self):
        v = _cs()[0]
        v.unlock(build.PASSWORD)
        v.encrypted = False                     # read what is stored
        size, at, moved = v.plaintext_size, 0, False
        while at < size:
            where, left = v.place(at)
            if where is not None:
                moved = moved or where != at
                self.assertEqual(v.source.read_at(where, min(left, 4096)),
                                 v.read(at, min(left, 4096)))
            at += left
        self.assertTrue(moved)
        self.assertIsNone(v.place(size))

    def test_recovery_key_unlocks(self):
        v, _img, _w, plain = _cs()
        r = v.unlock(build.RECOVERY)
        self.assertTrue(r["unlocked"], r)
        self.assertTrue(r["protector"].startswith("recovery"))
        self.assertEqual(v.read(1024, 2), b"H+")

    def test_wrong_password_names_the_user_count(self):
        v, _img, _w, _p = _cs()
        r = v.unlock("not it")
        self.assertFalse(r["unlocked"])
        self.assertIn("2 users", r["reason"])
        self.assertFalse(v.unlocked)

    def test_bad_header_checksum_is_a_finding(self):
        _v, img, _w, _p = _cs()
        bad = bytearray(img)
        bad[200] ^= 0xFF
        v = filevault.CoreStorage(Mem(bytes(bad)))
        joined = " ".join(v.findings).lower()
        self.assertIn("checksum", joined)

    def test_wiped_volume_needs_the_wipekey(self):
        v, _img, wipekey, plain = _cs(wiped=True)
        self.assertIsNotNone(wipekey)
        self.assertTrue(v.valid, v.findings)
        self.assertIsNone(v.context)
        r = v.unlock(build.PASSWORD)
        self.assertFalse(r["unlocked"])
        self.assertFalse(v.set_wipekey(b"\x00" * 512))
        self.assertTrue(v.set_wipekey(wipekey))
        self.assertTrue(v.unlock(build.PASSWORD)["unlocked"])
        self.assertEqual(v.read(0, len(plain)), plain)

    def test_export_and_restore_key(self):
        v, img, _w, plain = _cs()
        v.unlock(build.PASSWORD)
        key = v.export_key()
        self.assertEqual(len(key), 16)
        v2 = filevault.CoreStorage(Mem(img))
        self.assertFalse(v2.restore_key(b"\x01" * 16))
        self.assertFalse(v2.unlocked)
        self.assertTrue(v2.restore_key(key))
        self.assertEqual(v2.read(0, 8192), plain[:8192])


class EncryptedApfs(unittest.TestCase):
    def volume(self, **kw):
        img, files = build.build_apfs_encrypted(**kw)
        return apfs.ApfsContainer(Mem(img)).default_volume(), img, files

    def entries(self, vol):
        return {e["name"]: e for e in vol.listdir()}

    def test_plain_container_is_not_a_vault(self):
        img = apfs_build.build_apfs()
        self.assertIsNone(apfs.open_vault(Mem(img)))

    def test_locked_volume_lists_nothing(self):
        vol, _img, _f = self.volume()
        self.assertTrue(vol.encrypted)
        self.assertTrue(vol.locked)
        self.assertEqual(vol.listdir(), [])
        users = vol.keybag_users()
        self.assertTrue(users)

    def test_wrong_then_right_password(self):
        vol, _img, files = self.volume()
        self.assertFalse(vol.unlock("nope")["unlocked"])
        self.assertTrue(vol.locked)
        r = vol.unlock(build.PASSWORD)
        self.assertTrue(r["unlocked"], r)
        got = self.entries(vol)
        for name, data in files.items():
            self.assertEqual(vol.read_file(got[name]), data, name)
        big = files["big.bin"]
        self.assertEqual(vol.read_range(got["big.bin"], 4000, 5000),
                         big[4000:9000])

    def test_a_key_tied_to_the_macs_chip(self):
        # Its password was called incorrect, the right one too.
        vol, img, _files = self.volume(chip=bytes(range(1, 17)))
        self.assertTrue(vol.chip_bound())
        self.assertIn("security chip", vol.locked_note())
        got = vol.unlock(build.PASSWORD)
        self.assertFalse(got["unlocked"])
        self.assertIn("security chip", got["reason"])
        self.assertNotIn("Incorrect", got["reason"])
        found = apfs.open_vault(Mem(img)).info()["findings"]
        self.assertIn("security chip", " ".join(found))
        self.assertFalse(self.volume()[0].chip_bound())

    def test_core_storage_compatible_128_bit_key(self):
        vol, _img, files = self.volume(cs_compatible=True)
        self.assertTrue(vol.unlock(build.PASSWORD)["unlocked"])
        got = self.entries(vol)
        self.assertEqual(vol.read_file(got["big.bin"]), files["big.bin"])

    def test_restore_key_checks_the_key(self):
        vol, img, files = self.volume()
        vol.unlock(build.PASSWORD)
        key = vol.export_key()
        vol2 = apfs.ApfsContainer(Mem(img)).default_volume()
        self.assertFalse(vol2.restore_key(b"\x02" * 32))
        self.assertTrue(vol2.locked)
        self.assertTrue(vol2.restore_key(key))
        self.assertEqual(vol2.read_file(self.entries(vol2)["live.txt"]),
                         files["live.txt"])

    def test_vault_interface(self):
        img, files = build.build_apfs_encrypted()
        v = apfs.open_vault(Mem(img))
        self.assertIsNotNone(v)
        self.assertFalse(v.unlocked)
        info = v.info()
        self.assertEqual(info["type"], "apfs")
        self.assertTrue(info["recoverable"])
        self.assertTrue(v.unlock(build.PASSWORD)["unlocked"])
        self.assertTrue(v.unlocked)
        names = {e["name"] for e in v.filesystem.listdir()}
        self.assertTrue(set(files) <= names)
        with self.assertRaises(ValueError):
            v.read(0, 512)


APPLE_BOOT = "426f6f74-0000-11aa-aa11-00306543ecac"
APPLE_CS = "53746f72-6167-11aa-aa11-00306543ecac"
APPLE_APFS = "7c3457ef-0000-11aa-aa11-00306543ecac"


class _FakeHandler(object):
    def __init__(self, session):
        self._sess = session
        self.sent = None

    def _session(self):
        return self._sess

    def _send(self, code, body, ctype="application/json"):
        self.sent = (code, body)


class ServerUnlock(unittest.TestCase):
    """A Mac disk: a FileVault system volume whose context lives only on
    the Recovery HD beside it, and an encrypted APFS volume. The server
    finds the wipekey by itself and both unlock through /api/unlock."""

    @classmethod
    def setUpClass(cls):
        cs_img, wipekey, cls.cs_plain = build.build_corestorage(wiped=True)
        recovery = hfs_build.build([
            hfs_build.Dir("com.apple.boot.R", [
                hfs_build.Dir("System", [
                    hfs_build.Dir("Library", [
                        hfs_build.Dir("Caches", [
                            hfs_build.Dir("com.apple.corestorage", [
                                hfs_build.File(
                                    "EncryptedRoot.plist.wipekey",
                                    wipekey)])])])])])],
            name="Recovery HD")
        ap_img, cls.ap_files = build.build_apfs_encrypted()
        lba = 64
        parts = []
        cls.offsets = {}
        for kind, name, content in ((APPLE_CS, "Macintosh HD", cs_img),
                                    (APPLE_BOOT, "Recovery HD", recovery),
                                    (APPLE_APFS, "Data", ap_img)):
            n = (len(content) + 511) // 512 + 8
            parts.append((lba, n, kind, name, content))
            cls.offsets[name] = lba * 512
            lba += n + 8
        cls.tmp = tempfile.mkdtemp(prefix="strata-fv-")
        cls.path = os.path.join(cls.tmp, "mac.raw")
        with open(cls.path, "wb") as fh:
            fh.write(gpt.build(parts, lba + 64)[0])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.s = server.Session()
        self.s.open(self.path, case_path=os.path.join(
            self.tmp, "case-%s.strata" % self._testMethodName))
        self.addCleanup(self._close)

    def _close(self):
        for name in ("close", "close_all"):
            fn = getattr(self.s, name, None)
            if fn is not None:
                try:
                    fn()
                except Exception:
                    pass
                break

    def unlock(self, offset, secret):
        fh = _FakeHandler(self.s)
        server.Handler._api_post(fh, "/api/unlock",
                                 {"part": offset, "secret": secret})
        code, body = fh.sent
        self.assertEqual(code, 200, body)
        tid = body.get("task") or body.get("id")
        deadline = time.time() + 60
        while tid is not None and time.time() < deadline:
            t = self.s.tasks[tid]
            if t["state"] not in ("running", "queued"):
                return t
            time.sleep(0.05)
        return body

    def test_system_volume_unlocks_with_the_recovery_hd_wipekey(self):
        off = self.offsets["Macintosh HD"]
        v = self.s.vault(off)
        self.assertIsInstance(v, filevault.CoreStorage)
        self.assertIsNotNone(v.context, "wipekey not found on Recovery HD")
        t = self.unlock(off, build.PASSWORD)
        self.assertEqual(t.get("state"), "done", t)
        self.assertTrue(t["result"]["unlocked"], t)
        names = {e["name"] for e in self.s.fs(off).listdir()}
        self.assertIn("hello.txt", names)

    def test_wipekey_given_as_a_key_file(self):
        off = self.offsets["Macintosh HD"]
        v = self.s.vault(off)
        v.context = None                  # as if the Recovery HD were gone
        fh = _FakeHandler(self.s)
        server.Handler._api_post(fh, "/api/unlock", {
            "part": off, "secret": build.PASSWORD, "keyfile": self.tmp})
        self.assertEqual(fh.sent[0], 400)  # a folder, not a key file
        path = os.path.join(self.tmp, "EncryptedRoot.plist.wipekey")
        with open(path, "wb") as out:
            out.write(build.build_corestorage(wiped=True)[1])
        fh = _FakeHandler(self.s)
        server.Handler._api_post(fh, "/api/unlock", {
            "part": off, "secret": build.PASSWORD, "keyfile": path})
        self.assertEqual(fh.sent[0], 200, fh.sent)
        self.assertIsNotNone(v.context)

    def test_apfs_volume_unlocks(self):
        off = self.offsets["Data"]
        v = self.s.vault(off)
        self.assertIsInstance(v, apfs.ApfsVault)
        t = self.unlock(off, build.PASSWORD)
        self.assertEqual(t.get("state"), "done", t)
        self.assertTrue(t["result"]["unlocked"], t)
        fs = self.s.fs(off)
        got = {e["name"]: e for e in fs.listdir()}
        self.assertEqual(fs.read_file(got["live.txt"]),
                         self.ap_files["live.txt"])


if __name__ == "__main__":
    unittest.main()
