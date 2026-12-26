"""An image that is one encrypted volume, with no partition table: once it is
unlocked, the hex view, searches, exports and the free-space index read what
was decrypted, as they do for an encrypted partition."""

import base64
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ext4                                             # noqa: E402
import imagebuild_logfile                                          # noqa: E402
import imagebuild_luks                                             # noqa: E402
import test_notes_api                                              # noqa: E402
from test_notes_api import Client                                  # noqa: E402
from engine import luks                                            # noqa: E402
from test_filevault import Mem                                     # noqa: E402

TEXT = b"STRATA-LUKS1-PLAINTEXT-"


def setUpModule():
    test_notes_api._PORT.clear()


class WholeVolume(unittest.TestCase):

    def setUp(self):
        self.data = imagebuild_luks.build_luks1("secret")[0]
        self.open()
        self.assertEqual([(p["offset"], p["detected"])
                          for p in self.layout()], [(0, "LUKS")])

    def open(self):
        self.dir = tempfile.mkdtemp(prefix="strata-whole-")
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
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

    def layout(self):
        return self.c.call("GET", "/api/state")[1]["volumes"]["partitions"]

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

    def test_a_file_is_placed_where_its_encrypted_bytes_are(self):
        """The data of a LUKS volume starts after its header, so a place in
        the volume is not that place in the image."""
        ext4 = imagebuild_ext4.build_ext4()
        self.data = imagebuild_luks.build_luks1("secret", ext4)[0]
        self.open()
        got = self.task("/api/unlock", {"part": 0, "secret": "secret"})
        self.assertTrue(got["volumes"]["partitions"][0]["displaced"])
        after = luks.Luks(Mem(self.data), len(self.data)).payload_offset
        self.assertGreater(after, 0)
        _, r = self.c.call("GET", "/api/dir?part=0")
        placed = 0
        for e in r["entries"]:
            _, st = self.c.call("GET", "/api/stat?part=0&entry=" + quote(
                json.dumps(e)))
            for run in st.get("runs") or []:
                if run.get("offset") is not None:
                    self.assertEqual(run.get("absolute"),
                                     after + run["offset"], (e, run))
                    placed += 1
        self.assertTrue(placed)
        self.c.call("POST", "/api/lock", {"part": 0})
        self.assertNotIn("displaced", self.layout()[0])

    def test_the_note_on_the_file_system_inside(self):
        """That a volume was not closed cleanly can be told once it is
        unlocked."""
        log = imagebuild_logfile.logfile([], log_pages=1, clean=False)[0]
        self.data = imagebuild_luks.build_luks1(
            "secret", imagebuild_logfile.ntfs_with_logfile(log))[0]
        self.open()
        before = self.layout()
        self.assertNotIn("closed cleanly", before[0].get("note") or "")
        got = self.task("/api/unlock", {"part": 0, "secret": "secret"})
        self.assertIn("This NTFS volume was not closed cleanly",
                      got["volumes"]["partitions"][0]["note"])
        self.c.call("POST", "/api/lock", {"part": 0})
        self.assertEqual(self.layout(), before)

    def test_a_mark_in_such_a_volume_says_which_volume(self):
        self.c.call("POST", "/api/bookmark", {
            "offset": 40, "length": 4, "label": "here", "frame": "volume",
            "part": 0, "mark_in": "Partition 1"})
        _, marks = self.c.call("GET", "/api/bookmarks")
        self.assertEqual([(m["offset"], m["frame"], m["part"])
                          for m in marks], [(40, "volume", 0)])
        from engine import report
        self.assertIn("0x28 in Partition 1", report.render(
            {"bookmarks": marks}))


if __name__ == "__main__":
    unittest.main()
