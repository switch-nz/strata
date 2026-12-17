"""Keys found in a memory image, tried on a LUKS volume in the same case,
through the real HTTP server: the volume unlocks by its own check, and the
key itself never reaches the case's log or any response."""

import json
import os
import shutil
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_luks as luks_build  # noqa: E402
from engine import memkeys  # noqa: E402
from test_notes_api import Client  # noqa: E402


class MemoryKeysApi(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-memkeys-api-")
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self.c = Client()
        self.c.call("GET", "/")

    def task(self, r):
        tid = r["task"] if "task" in r else r["id"]
        for _ in range(600):
            status, t = self.c.call("GET", "/api/task?id=" + tid)
            self.assertEqual(status, 200, t)
            if t["state"] != "running":
                self.assertEqual(t["state"], "done", t)
                return t["result"]
            time.sleep(0.05)
        self.fail("task did not finish")

    def test_key_found_in_memory_unlocks_luks(self):
        disk, mk = luks_build.build_luks1("not-the-point")
        half = len(mk) // 2
        mem = bytearray(os.urandom(2 << 20))
        for at, key in ((0x40000, mk[:half]), (0x40200, mk[half:]),
                        (0x90000, os.urandom(32))):
            sched = memkeys._expanded(key)
            mem[at:at + len(sched)] = sched
        mem_path = os.path.join(self.dir, "ram.mem")
        disk_path = os.path.join(self.dir, "disk.dd")
        with open(mem_path, "wb") as fh:
            fh.write(mem)
        with open(disk_path, "wb") as fh:
            fh.write(disk)
        status, r = self.c.call("POST", "/api/case/new", {
            "path": os.path.join(self.dir, "case"), "name": "keys",
            "examiner": "Alice"})
        self.assertEqual(status, 200, r)
        status, r = self.c.call("POST", "/api/open", {"path": mem_path})
        self.assertEqual(status, 200, r)
        status, r = self.c.call("POST", "/api/memory/keys", {})
        self.assertEqual(status, 200, r)
        found = self.task(r)
        self.assertEqual(sorted(k["bits"] for k in found["keys"]),
                         [128, 128, 256])
        self.assertNotIn(mk[:half].hex(), json.dumps(found))
        status, r = self.c.call("POST", "/api/open",
                                {"path": disk_path, "add": True})
        self.assertEqual(status, 200, r)
        status, enc = self.c.call("GET", "/api/encryption?part=0")
        self.assertEqual(status, 200, enc)
        self.assertTrue(enc["encrypted"], enc)
        self.assertEqual(enc["memory_keys"], 3)
        status, r = self.c.call("POST", "/api/unlock",
                                {"part": 0, "memory_keys": True})
        self.assertEqual(status, 200, r)
        out = self.task(r)
        self.assertTrue(out["unlocked"], out)
        self.assertIn("0x40000", out["from"])
        status, audit = self.c.call("GET", "/api/audit")
        text = json.dumps(audit)
        self.assertIn("key found in memory", text)
        for key in (mk, mk[:half], mk[half:]):
            self.assertNotIn(key.hex(), text)
            self.assertNotIn(key.hex().upper(), text)


if __name__ == "__main__":
    unittest.main()
