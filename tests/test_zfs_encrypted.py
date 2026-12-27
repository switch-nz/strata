"""Encrypted ZFS datasets: locked, unlocked in each way, and damaged."""

import os
import shutil
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_zfs as build                                    # noqa: E402
import test_notes_api                                             # noqa: E402
from engine.fs import ntfs, zfs, zfskeys                          # noqa: E402
from imagebuild_zfs import CONTENT, Lock                          # noqa: E402

WORDS = "a long passphrase"
RAW = bytes(range(100, 132))


class Bytes(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = data, len(data)

    def read_at(self, offset, length):
        return bytes(self.data[offset:offset + length])


def vault(lock, **how):
    return zfs.open_vault(Bytes(build.build(lock=lock, **how)))


def secret(fs):
    top = {e["name"]: e for e in fs.listdir()}
    at = top["secret"]["inode"]
    return top["secret"], at, {
        e["name"]: e for e in fs.listdir(at, "/secret")}


class Unlocking(unittest.TestCase):
    def check(self, v):
        self.assertFalse(v.filesystem.locked)
        _, _, names = secret(v.filesystem)
        fs = v.filesystem
        for name, want in (("plain.txt", "plain"), ("large.bin", "large"),
                           ("tiny.txt", "tiny")):
            self.assertEqual(fs.read_file(names[name]), CONTENT[want], name)
        self.assertEqual(fs.read_file(names["pieces.bin"]),
                         CONTENT["plain"][:8192])
        self.assertEqual(names["plain.txt"]["uid"], 1000)
        self.assertTrue(fs.stat(names["large.bin"])["xattrs"])
        self.assertEqual(fs.pool.damaged, 0)

    def test_locked(self):
        v = vault(Lock(8, 3, WORDS.encode()))
        self.assertTrue(v.encrypted and v.filesystem.locked)
        self.assertFalse(v.unlocked)
        entry, at, names = secret(v.filesystem)
        self.assertTrue(entry["locked"])
        self.assertEqual(names, {})
        self.assertIn("AES-256-GCM", v.filesystem.locked_at(at))
        self.assertIsNone(v.filesystem.locked_at(v.filesystem.root_node))
        # The rest of the pool is as it was.
        top = {e["name"]: e for e in v.filesystem.listdir()}
        self.assertEqual(v.filesystem.read_file(top["large.bin"]),
                         CONTENT["large"])
        info = v.info()
        self.assertTrue(info["recoverable"] and info["optional"])

    def test_passphrase(self):
        for suite in (3, 5, 8):
            v = vault(Lock(suite, 3, WORDS.encode()))
            for wrong in ("A long passphrase", WORDS + " ", "short", ""):
                self.assertFalse(v.unlock(wrong)["unlocked"])
                self.assertTrue(v.filesystem.locked)
            self.assertEqual(v.keyring.secrets, [])
            r = v.unlock(WORDS)
            self.assertTrue(r["unlocked"], r)
            self.assertEqual(r["still_locked"], [])
            self.check(v)

    def test_passphrase_in_a_file(self):
        v = vault(Lock(8, 3, WORDS.encode()))
        self.assertTrue(v.unlock(None, bek_key=WORDS.encode() + b"\r\n")[
            "unlocked"])
        self.check(v)

    def test_keys(self):
        for form in (zfskeys.RAW, zfskeys.HEX):
            v = vault(Lock(5, form, RAW))
            self.assertFalse(v.unlock(None, bek_key=RAW[::-1])["unlocked"])
            self.assertTrue(v.unlock(RAW.hex())["unlocked"])
            self.check(v)
        v = vault(Lock(5, zfskeys.RAW, RAW))
        self.assertTrue(v.unlock(None, bek_key=RAW)["unlocked"])
        self.check(v)
        v = vault(Lock(5, zfskeys.HEX, RAW))
        self.assertTrue(v.unlock(None, bek_key=RAW.hex().encode() + b"\n")[
            "unlocked"])

    def test_deleted_files(self):
        v = vault(Lock(8, 3, WORDS.encode()), drop=("plain.txt", "large.bin"))
        v.unlock(WORDS)
        fs = v.filesystem
        gone = {n: e for n, e in secret(fs)[2].items() if e["deleted"]}
        self.assertEqual(set(gone), {"plain.txt", "large.bin"})
        self.assertEqual(fs.read_file(gone["large.bin"]), CONTENT["large"])

    def test_a_pool_with_nothing_encrypted(self):
        # This one is said to be encrypted, and has no record of a key.
        v = zfs.open_vault(Bytes(build.build()))
        self.assertIsNone(v)
        self.assertEqual(ntfs.open_fs(Bytes(build.build())).name, "ZFS")


class Damaged(unittest.TestCase):
    def test_changed_content_is_refused(self):
        lock = Lock(8, 3, WORDS.encode())
        data = bytearray(build.build(lock=lock))
        v = zfs.open_vault(Bytes(data))
        v.unlock(WORDS)
        fs = v.filesystem
        e = secret(fs)[2]["large.bin"]
        run = fs.stat(e)["runs"][0]
        data[run["offset"] + 10] ^= 1
        with self.assertRaisesRegex(ValueError, "checksum"):
            fs.read_file(e)

    def test_records(self):
        good = Lock(8, 3, WORDS.encode()).record()
        zfskeys.Record(good)
        for name in ("keyformat", "DSL_CRYPTO_ROOT_DDOBJ"):
            with self.assertRaises(ValueError):
                zfskeys.Record(dict(good, **{name: []}))
        for change in ({"DSL_CRYPTO_SUITE": 2}, {"DSL_CRYPTO_IV": b"1"},
                       {"DSL_CRYPTO_MAC": 7}, {"pbkdf2iters": [1, 2]},
                       {"DSL_CRYPTO_HMAC_KEY_1": b""}):
            self.assertRaises(ValueError, zfskeys.Record, dict(good, **change))
        # Rounds that would take for ever are not tried.
        ring = zfskeys.Keyring()
        ring.add(WORDS)
        self.assertIsNone(ring.key(zfskeys.Record(dict(
            good, pbkdf2iters=1 << 60))))

    def test_a_block_of_objects_that_is_damaged(self):
        record = zfskeys.Record(Lock(8, 3, WORDS.encode()).record())
        key = zfskeys.Key(record, bytes(32))
        bp = zfs.Pointer(struct.pack("<16Q", *[0] * 6, 10 << 48, *[0] * 9))
        for raw in (b"\xff" * 16384, bytes(16384), b"\1" * 700, b""):
            self.assertEqual(len(key.decrypt(bp, raw)), len(raw))


class Server(unittest.TestCase):
    def setUp(self):
        test_notes_api._PORT.clear()
        self.dir = tempfile.mkdtemp(prefix="strata-zfs-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.c = test_notes_api.Client()
        self.c.call("GET", "/")
        self.key = self.write("a.key", RAW)
        image = self.write("pool.img", build.build(lock=Lock(8, 1, RAW)))
        status, r = self.c.call("POST", "/api/open", {
            "path": image, "case": os.path.join(self.dir, "c.strata"),
            "examiner": "Alice"})
        self.assertEqual(status, 200, r)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def unlock(self, **how):
        status, t = self.c.call("POST", "/api/unlock", dict(how, part=0))
        self.assertEqual(status, 200, t)
        for _ in range(300):
            _, r = self.c.call("GET", "/api/task?id=" + t["id"])
            if r.get("state") in ("done", "error"):
                self.assertEqual(r["state"], "done", r)
                return r["result"]
            time.sleep(0.05)
        self.fail("task did not finish")

    def listing(self, node=None):
        status, r = self.c.call("GET", "/api/dir?part=0" + (
            "&node=%d" % node if node is not None else ""))
        self.assertEqual(status, 200, r)
        return r, {e["name"]: e for e in r["entries"]}

    def test_locked_then_unlocked_with_a_key_file(self):
        _, top = self.listing()
        self.assertTrue(top["secret"]["locked"])
        self.assertIn("plain.txt", top)
        r, names = self.listing(top["secret"]["inode"])
        self.assertTrue(r["encrypted"])
        self.assertIn("AES-256-GCM", r["error"])
        self.assertEqual(names, {})
        self.assertFalse(self.unlock(secret="not the key")["unlocked"])
        r = self.unlock(keyfile=self.key)
        self.assertTrue(r["unlocked"], r)
        _, top = self.listing()
        self.assertNotIn("locked", top["secret"])
        r, names = self.listing(top["secret"]["inode"])
        self.assertFalse(r.get("locked"))
        self.assertIn("plain.txt", names)
        # The key is not in the case.
        self.c.call("POST", "/api/case/close", {})
        looked = 0
        for at, _, names in os.walk(os.path.join(self.dir, "c.strata")):
            for name in names:
                with open(os.path.join(at, name), "rb") as fh:
                    data = fh.read()
                looked += len(data)
                self.assertNotIn(RAW, data, name)
                self.assertNotIn(RAW.hex().encode(), data, name)
        self.assertGreater(looked, 0)


if __name__ == "__main__":
    unittest.main()
