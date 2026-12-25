"""Unit tests for engine.bitlocker, fed a synthetic FVE volume from
imagebuild_bitlocker. There was no prior test file for this module at all,
so this covers both the pre-existing password/recovery-password unlock
paths (regression) and the new clear-key and startup-key (.BEK) paths."""

import os
import struct
import sys
import types
import unittest
import uuid
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_bitlocker as build                              # noqa: E402
from engine import bitlocker, registry, server, volume           # noqa: E402
from engine.fs import ntfs                                       # noqa: E402


class MemImage:
    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read_at(self, offset, length):
        if offset < 0:
            return b""
        return self.data[offset:offset + length]


class ProtectorTypes(unittest.TestCase):
    """The numeric protector-type values, verified against the libyal/libbde
    format spec and cross-checked against bitlocker2john.c -- TPM and
    Startup key sit in the high byte (0x0100/0x0200), not 0x0001/0x0002."""

    def test_startup_key_is_0x0200_not_0x0002(self):
        name, kind, _ = bitlocker.PROTECTOR_TYPES[0x0200]
        self.assertEqual((name, kind), ("Startup key", "keyfile"))
        self.assertNotIn(0x0002, bitlocker.PROTECTOR_TYPES)

    def test_tpm_is_0x0100_not_0x0001(self):
        name, kind, _ = bitlocker.PROTECTOR_TYPES[0x0100]
        self.assertEqual((name, kind), ("TPM", "tpm"))
        self.assertNotIn(0x0001, bitlocker.PROTECTOR_TYPES)

    def test_clear_key_recovery_and_password_unchanged(self):
        self.assertEqual(bitlocker.PROTECTOR_TYPES[0x0000][1], "none")
        self.assertEqual(bitlocker.PROTECTOR_TYPES[0x0800][1], "recovery")
        self.assertEqual(bitlocker.PROTECTOR_TYPES[0x2000][1], "password")

    def test_an_unrecognised_type_value_falls_back_cleanly(self):
        p = bitlocker.Protector(__import__("uuid").uuid4(), None, 0x0300, [])
        self.assertEqual(p.kind, "unknown")
        self.assertFalse(p.usable)
        self.assertIn("0x0300", p.name)


class ParseBekFile(unittest.TestCase):

    def test_well_formed_file_yields_the_raw_key(self):
        key_id = __import__("uuid").uuid4()
        raw = b"\x55" * 32
        data = build.build_bek_file(key_id, raw)
        self.assertEqual(bitlocker.parse_bek_file(data), raw)

    def test_too_short_to_hold_a_header_returns_none(self):
        self.assertIsNone(bitlocker.parse_bek_file(b"\x00" * 10))

    def test_garbage_after_a_valid_header_returns_none(self):
        header = build.build_bek_file(__import__("uuid").uuid4(), b"\x00" * 32)[:48]
        self.assertIsNone(bitlocker.parse_bek_file(header + b"not an entry"))


class SyntheticVolume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image, cls.bek_file = build.build_bitlocker_volume()
        cls.image_no_clear, _ = build.build_bitlocker_volume(include_clear=False)

    def vault(self, image=None):
        return bitlocker.BitLocker(MemImage(image if image is not None
                                            else self.image),
                                   size=len(image if image is not None
                                            else self.image))

    def test_looks_like_bitlocker_detects_the_signature(self):
        self.assertTrue(bitlocker.looks_like_bitlocker(self.image[:16]))
        self.assertFalse(bitlocker.looks_like_bitlocker(b"\x00" * 16))

    def test_all_four_protectors_are_recognised_and_usable(self):
        v = self.vault()
        by_kind = {p.kind: p for p in v.protectors}
        self.assertEqual(set(by_kind), {"none", "keyfile", "recovery", "password"})
        self.assertTrue(all(p.usable for p in v.protectors))

    def test_metadata_larger_than_4_kib_is_read_whole(self):
        # A Windows 11 system drive with a TPM protector has 17 KB of it.
        img = bytearray(self.image)
        at = build.META_OFF + 64
        size = struct.unpack_from("<I", img, at)[0]
        entries = bytes(img[at + 48:at + size])
        big = struct.pack("<HHHH", 14408, 0x11, 7, 1) + bytes(14400)
        img[at + 48:at + size + len(big)] = big + entries
        struct.pack_into("<I", img, at, size + len(big))
        struct.pack_into("<I", img, at + 12, size + len(big))
        v = self.vault(bytes(img))
        self.assertTrue(v.valid, v.findings)
        self.assertEqual(len(v.protectors), 4)
        self.assertTrue(v.unlock(build.PASSWORD)["unlocked"])

    def test_info_reports_every_usable_kind_as_accepted(self):
        info = self.vault().info()
        self.assertTrue(info["recoverable"])
        self.assertEqual(set(info["accepts"]),
                         {"none", "keyfile", "recovery", "password"})
        self.assertEqual(info["encryption"], "AES-XTS 256")


class ToGo(unittest.TestCase):
    """A removable drive: a FAT volume in front, holding Windows' reader, and
    the BitLocker identifier in its boot code."""

    @classmethod
    def setUpClass(cls):
        plain, _ = build.build_bitlocker_volume()
        image = bytearray(plain)
        front = bytearray(512)
        front[0:11] = b"\xeb\x58\x90MSWIN4.1"
        front[11:13] = plain[11:13]
        front[82:90] = b"FAT32   "
        front[0x1A8:0x1D0] = plain[0xA0:0xC8]
        front[510:512] = b"\x55\xAA"
        image[0:512] = front
        cls.image = bytes(image)

    def test_it_is_an_encrypted_volume_and_not_fat32(self):
        img = MemImage(self.image)
        self.assertEqual(volume.identify_fs(img, 0), "BitLocker")
        with self.assertRaises(ntfs.EncryptedVolume):
            ntfs.open_fs(img)

    def test_it_unlocks_like_any_other(self):
        v = bitlocker.BitLocker(MemImage(self.image), size=len(self.image))
        self.assertTrue(v.valid)
        self.assertEqual(v.findings, [])
        self.assertTrue(v.unlock("")["unlocked"])

    def test_an_ordinary_fat32_volume_is_left_alone(self):
        front = bytearray(self.image[:512])
        front[0x1A8:0x1D0] = bytes(0x28)
        self.assertFalse(bitlocker.looks_like_bitlocker(bytes(front)))
        self.assertEqual(volume.identify_fs(MemImage(bytes(front)), 0),
                         "FAT32")


class Unlock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image, cls.bek_file = build.build_bitlocker_volume()
        cls.image_no_clear, _ = build.build_bitlocker_volume(include_clear=False)

    def vault(self, image=None):
        image = self.image if image is None else image
        return bitlocker.BitLocker(MemImage(image), size=len(image))

    def test_clear_key_unlocks_with_no_secret_at_all(self):
        r = self.vault().unlock("")
        self.assertTrue(r["unlocked"])
        self.assertEqual(r["protector"], "Clear key")
        self.assertTrue(r["verified"])
        self.assertEqual(r["verified_filesystem"], "NTFS")

    def test_startup_key_unlocks_with_the_matching_bek_file(self):
        bek_key = bitlocker.parse_bek_file(self.bek_file)
        r = self.vault().unlock("", bek_key=bek_key, kind="keyfile")
        self.assertTrue(r["unlocked"])
        self.assertEqual(r["protector"], "Startup key")
        self.assertTrue(r["verified"])

    def test_startup_key_rejects_the_wrong_key_file(self):
        r = self.vault().unlock("", bek_key=b"\x00" * 32, kind="keyfile")
        self.assertFalse(r["unlocked"])

    def test_startup_key_without_a_bek_file_finds_nothing_to_try(self):
        r = self.vault().unlock("", kind="keyfile")
        self.assertFalse(r["unlocked"])

    def test_recovery_password_unlocks(self):
        r = self.vault().unlock(build.RECOVERY_KEY, kind="recovery")
        self.assertTrue(r["unlocked"])
        self.assertEqual(r["protector"], "Recovery password")
        self.assertTrue(r["verified"])

    def test_password_unlocks(self):
        r = self.vault().unlock(build.PASSWORD, kind="password")
        self.assertTrue(r["unlocked"])
        self.assertEqual(r["protector"], "Password")
        self.assertTrue(r["verified"])

    def test_wrong_password_is_rejected_without_a_clear_key_present(self):
        r = self.vault(self.image_no_clear).unlock("not the password")
        self.assertFalse(r["unlocked"])
        self.assertIn("Incorrect", r["reason"])

    def test_right_password_still_unlocks_without_a_clear_key_present(self):
        r = self.vault(self.image_no_clear).unlock(build.PASSWORD)
        self.assertTrue(r["unlocked"])

    def test_empty_secret_without_a_clear_key_or_bek_asks_for_one(self):
        r = self.vault(self.image_no_clear).unlock("")
        self.assertFalse(r["unlocked"])
        self.assertEqual(r["reason"], "No password or key supplied.")

    def test_a_recovery_key_typed_into_the_password_field_is_not_confused(self):
        # _is_recovery_format's own shape check should route a 48-digit
        # string to the recovery protector, not fail as a wrong password.
        # No clear key here, or it would win regardless of what routing
        # happened underneath it.
        r = self.vault(self.image_no_clear).unlock(build.RECOVERY_KEY)
        self.assertTrue(r["unlocked"])
        self.assertEqual(r["protector"], "Recovery password")


class AutoUnlock(unittest.TestCase):
    """A data drive opened with the key Windows keeps for it in the system
    drive's registry, wrapped with a key in that drive's own metadata."""

    KEY = b"\x5A" * 32
    KEYFILE_GUID = uuid.UUID("00000000-0000-0000-0000-000000000002")

    def setUp(self):
        self.system = bitlocker.BitLocker(MemImage(
            build.build_bitlocker_volume(auto_unlock_key=self.KEY)[0]))
        self.data = bitlocker.BitLocker(MemImage(
            build.build_bitlocker_volume(include_clear=False)[0]))

    def entries(self, key=None, guid=None):
        return bitlocker.auto_unlock_entries(registry.open_hive(
            build.build_auto_unlock_hive(key or self.KEY, [
                (uuid.UUID(int=0x77), b"\x01" * 32),
                (guid or self.KEYFILE_GUID, build.BEK_KEY)]), "SYSTEM"))

    def test_the_key_opens_the_data_drive(self):
        self.assertTrue(self.system.unlock("")["unlocked"])
        self.assertEqual(self.system.auto_unlock_key, self.KEY)
        entries = self.entries()
        self.assertEqual(len(entries), 2)
        mine = self.data.auto_unlock_match(entries)
        self.assertEqual([e["protector"] for e in mine], [self.KEYFILE_GUID])
        self.assertIn("FVEAutoUnlock", mine[0]["path"])
        key = self.data.open_auto_unlock_entry(mine[0], self.system)
        self.assertEqual(key, build.BEK_KEY)
        r = self.data.unlock("", bek_key=key)
        self.assertTrue(r["unlocked"] and r["verified"], r)

    def test_nothing_opens_while_the_system_drive_is_locked(self):
        mine = self.data.auto_unlock_match(self.entries())
        self.assertIsNone(self.data.open_auto_unlock_entry(
            mine[0], self.system))

    def test_a_key_wrapped_by_another_system_drive_does_not_open(self):
        self.system.unlock("")
        mine = self.data.auto_unlock_match(self.entries(key=b"\x11" * 32))
        self.assertIsNone(self.data.open_auto_unlock_entry(
            mine[0], self.system))

    def test_a_drive_windows_keeps_no_key_for_has_no_match(self):
        self.assertEqual(self.data.auto_unlock_match(
            self.entries(guid=uuid.UUID(int=0x99))), [])

    def test_the_server_finds_the_key_on_any_exhibit_of_the_case(self):
        hive = registry.open_hive(build.build_auto_unlock_hive(
            self.KEY, [(self.KEYFILE_GUID, build.BEK_KEY)]), "SYSTEM")
        entry = {"path": "/Windows/System32/config/SYSTEM"}
        other = types.SimpleNamespace(path="/e/system.E01", unlocked={
            4096: self.system})
        case = types.SimpleNamespace(
            items={1: types.SimpleNamespace(path="/e/data.E01", unlocked={}),
                   2: other},
            fs=lambda offset, ev=None: None,
            hive=lambda offset, e, ev=None: hive)
        with mock.patch.object(server, "_resolve_path",
                               lambda fs, path: entry):
            self.assertEqual(server._auto_unlock_keys(case, self.data), [])
            self.system.unlock("")
            found = server._auto_unlock_keys(case, self.data)
        self.assertEqual([f["key"] for f in found], [build.BEK_KEY])
        self.assertIn("system.E01, partition at 4096", found[0]["from"])
        self.assertIn("FVEAutoUnlock", found[0]["from"])
        self.assertNotIn(build.BEK_KEY.hex(), found[0]["from"])

    def test_a_drive_without_the_entry_has_no_such_key(self):
        self.assertTrue(self.data.unlock(build.PASSWORD)["unlocked"])
        self.assertIsNone(self.data.auto_unlock_key)


class ElephantDiffuser(unittest.TestCase):
    """AES-CBC 128 with the Elephant diffuser (method 0x8000, Vista/Win7),
    round-tripped through a real encrypt (imagebuild_bitlocker) / decrypt
    (engine.bitlocker) pair."""

    @classmethod
    def setUpClass(cls):
        cls.image = build.build_diffuser_volume()

    def vault(self):
        return bitlocker.BitLocker(MemImage(self.image), size=len(self.image))

    def test_encryption_method_is_reported(self):
        info = self.vault().info()
        self.assertEqual(info["encryption"], "AES-CBC 128 with Elephant diffuser")
        self.assertEqual(info["mode"], "cbc-diffuser")

    def test_password_unlocks_and_diffuser_round_trips_the_boot_sector(self):
        r = self.vault().unlock(build.PASSWORD, kind="password")
        self.assertTrue(r["unlocked"])
        self.assertTrue(r["verified"], r["reason"])
        self.assertEqual(r["verified_filesystem"], "NTFS")

    def test_wrong_password_is_rejected(self):
        r = self.vault().unlock("not the password", kind="password")
        self.assertFalse(r["unlocked"])

    def test_tweak_key_lives_in_its_own_256_bit_slot(self):
        # Regression guard for the fixed-slot layout (fvek[:n] and
        # fvek[0x20:0x20+n]), not XTS's tight fvek[:n]/fvek[n:2n] packing --
        # confirmed against dislocker's dis_crypt_set_fvekey(). Corrupting
        # the padding bytes between the two real keys (0x10:0x20) must not
        # affect decryption.
        v = self.vault()
        v.unlock(build.PASSWORD, kind="password")
        good = v.read(build.VH_OFF, 512)
        v2 = bitlocker.BitLocker(MemImage(self.image), size=len(self.image))
        v2.unlock(build.PASSWORD, kind="password")
        v2.fvek = v2.fvek[:0x10] + b"\xff" * 0x10 + v2.fvek[0x20:]
        v2._kc = None
        self.assertEqual(v2.read(build.VH_OFF, 512), good)


if __name__ == "__main__":
    unittest.main()


class KeptKey(unittest.TestCase):
    """Exported volume keys restore a vault; the case never keeps them."""

    @classmethod
    def setUpClass(cls):
        cls.image, _ = build.build_bitlocker_volume(include_clear=False)

    def vault(self):
        return bitlocker.BitLocker(MemImage(self.image), size=len(self.image))

    def test_restored_key_unlocks_a_fresh_vault_without_a_secret(self):
        first = self.vault()
        self.assertTrue(first.unlock(build.PASSWORD, kind="password")["unlocked"])
        again = self.vault()
        self.assertFalse(again.unlocked)
        self.assertTrue(again.restore_key(first.export_key()))
        self.assertTrue(again.unlocked)
        self.assertEqual(again.read(0, 512), first.read(0, 512))

    def test_a_wrong_key_is_refused_and_leaves_the_vault_locked(self):
        v = self.vault()
        self.assertFalse(v.restore_key(b"\x01" * 32))
        self.assertFalse(v.unlocked)

    def test_the_case_never_keeps_a_volume_key(self):
        import shutil
        import tempfile
        from engine.casedb import Case
        d = tempfile.mkdtemp(prefix="strata-key-test-")
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        path = os.path.join(d, "case")
        first = self.vault()
        self.assertTrue(first.unlock(build.PASSWORD, kind="password")["unlocked"])
        key = first.export_key()
        c = Case(path, name="t", examiner="A")
        # A case written by an older version carries the key.
        c.db.execute("CREATE TABLE volume_keys (evidence_id INTEGER, "
                     "part INTEGER, kind TEXT, key BLOB, saved_at TEXT)")
        c.db.execute("INSERT INTO volume_keys VALUES (1, 2048, 'bitlocker', "
                     "?, '')", (key,))
        c.db.commit()
        c.close()
        c = Case(path, name="t", examiner="A")
        self.addCleanup(c.close)
        tables = [r[0] for r in c.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        self.assertNotIn("volume_keys", tables)
        c.close()
        for name in os.listdir(path):
            if os.path.isfile(os.path.join(path, name)):
                with open(os.path.join(path, name), "rb") as f:
                    self.assertNotIn(key, f.read(), name)


class ReadsAsWindowsShowsIt(unittest.TestCase):
    """What the Windows-made volumes of Dissect's test data showed, read
    the same way by libbde, dislocker and Dissect: the metadata blocks and
    the moved boot sectors read as zeroes, sectors past the point a
    conversion reached are plaintext, and a volume BitLocker was turned off
    on needs no key."""

    MARK = b"PLAINTEXT-SECTOR".ljust(build.SECTOR_SIZE, b".")
    AT = 0x18000

    def _volume(self, state=None, encrypted_size=None):
        img, _ = build.build_bitlocker_volume(include_clear=False)
        img = bytearray(img)
        img[self.AT:self.AT + build.SECTOR_SIZE] = self.MARK
        if state is not None:
            struct.pack_into("<HH", img, build.META_OFF + 12, state, state)
        if encrypted_size is not None:
            struct.pack_into("<Q", img, build.META_OFF + 16, encrypted_size)
        return bitlocker.BitLocker(MemImage(bytes(img)))

    def test_metadata_and_moved_boot_sectors_read_as_zeroes(self):
        v = self._volume()
        self.assertTrue(v.unlock(build.PASSWORD)["unlocked"])
        self.assertEqual(v.read(build.META_OFF, 512), bytes(512))
        self.assertEqual(v.read(build.VH_OFF, 512), bytes(512))
        self.assertEqual(v.read(0, 512)[3:11], b"NTFS    ")

    def test_past_the_encrypted_size_is_plaintext(self):
        v = self._volume(encrypted_size=self.AT)
        self.assertTrue(v.unlock(build.PASSWORD)["unlocked"])
        self.assertEqual(v.read(self.AT, len(self.MARK)), self.MARK)

    def test_before_the_encrypted_size_is_decrypted(self):
        v = self._volume(encrypted_size=self.AT + build.SECTOR_SIZE)
        self.assertTrue(v.unlock(build.PASSWORD)["unlocked"])
        self.assertNotEqual(v.read(self.AT, len(self.MARK)), self.MARK)

    def test_a_decrypted_volume_needs_no_key(self):
        v = self._volume(state=bitlocker.BitLocker.DECRYPTED)
        r = v.unlock("")
        self.assertTrue(r["unlocked"])
        self.assertTrue(v.unlocked)
        self.assertEqual(v.read(self.AT, len(self.MARK)), self.MARK)
