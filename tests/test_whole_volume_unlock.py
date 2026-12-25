"""An image that is one encrypted volume, with no partition table: once it is
unlocked, the hex view, searches, exports and the free-space index read what
was decrypted, as they do for an encrypted partition."""

import base64
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_luks                                             # noqa: E402
import test_notes_api                                              # noqa: E402
from test_notes_api import Client                                  # noqa: E402

TEXT = b"STRATA-LUKS1-PLAINTEXT-"


def setUpModule():
    test_notes_api._PORT.clear()


class WholeVolume(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-whole-")
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self.data = imagebuild_luks.build_luks1("secret")[0]
        path = os.path.join(self.dir, "volume.raw")
        with open(path, "wb") as fh:
            fh.write(self.data)
        self.c = Client()
        self.c.call("GET", "/")
        status, r = self.c.call("POST", "/api/open", {
            "path": path, "case_path": os.path.join(self.dir, "case"),
            "examiner": "T"})
        self.assertEqual(status, 200, r)
        self.addCleanup(lambda: self.c.call("POST", "/api/case/close", {}))
        parts = r["volumes"]["partitions"]
        self.assertEqual([(p["offset"], p["detected"]) for p in parts],
                         [(0, "LUKS")])

    def task(self, path, body):
        status, t = self.c.call("POST", path, body)
        self.assertEqual(status, 200, t)
        for _ in range(400):
            _, r = self.c.call("GET", "/api/task?id=" + t["id"])
            if r["state"] != "running":
                break
            time.sleep(0.025)
        self.assertEqual(r["state"], "done", r)
        return r["result"]

    def hex(self, where):
        _, r = self.c.call("GET", "/api/hex?%soffset=0&length=23" % where)
        return base64.b64decode(r["data"])

    def found(self, **scope):
        return [h["offset"] for h in self.task(
            "/api/search", dict(scope, terms=[TEXT.decode()]))["hits"]]

    def test_what_is_decrypted_is_what_is_read(self):
        self.assertEqual(self.hex("part=0&"), self.data[:23])
        self.assertEqual(self.found(part=0), [])
        self.assertTrue(self.task("/api/unlock", {
            "part": 0, "secret": "secret"})["unlocked"])
        self.assertEqual(self.hex("part=0&"), TEXT)
        self.assertEqual(self.found(part=0)[:2], [0, len(TEXT)])

        out = os.path.join(self.dir, "out.bin")
        status, r = self.c.call("POST", "/api/export", {
            "part": 0, "offset": 0, "length": len(TEXT), "dest": out})
        self.assertEqual(status, 200, r)
        with open(out, "rb") as fh:
            self.assertEqual(fh.read(), TEXT)

        # The image itself is still there to look at, as it was acquired.
        self.assertEqual(self.hex(""), self.data[:23])
        self.assertEqual(self.found(), [])


if __name__ == "__main__":
    unittest.main()
