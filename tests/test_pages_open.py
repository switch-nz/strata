"""Every page the app asks for with an image open answers without an error.

The Triage view and the list of artefacts failed on every image from 0.15.0
to 0.17.0, and nothing noticed, since no test asked the server for them."""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ext4                                             # noqa: E402
import imagebuild_fat                                              # noqa: E402
import imagebuild_ntfs                                             # noqa: E402
import test_notes_api                                              # noqa: E402
from test_notes_api import Client                                  # noqa: E402

PAGES = """analysts artefacts artifacts artifacts/presence attack audit
bookmark/categories bookmarks carve/types case/prefs case/pulse case/templates
dir encryption evidence filetypes hashes hashes/duplicates hashes/similar
hashmap hashsets index/status lnk logfile notes plugins recyclebin
registry/report report searches snapshots state structure tags tasks timezone
triage usn volumemap vss whoami""".split()


def setUpModule():
    test_notes_api._PORT.clear()


class PagesOpen(unittest.TestCase):

    def check(self, data, detected):
        folder = tempfile.mkdtemp(prefix="strata-pages-")
        self.addCleanup(lambda: shutil.rmtree(folder, ignore_errors=True))
        image = os.path.join(folder, "disk.raw")
        with open(image, "wb") as fh:
            fh.write(data)
        c = Client()
        c.call("GET", "/")
        status, r = c.call("POST", "/api/open", {
            "path": image, "case_path": os.path.join(folder, "case"),
            "examiner": "T"})
        self.assertEqual(status, 200, r)
        self.addCleanup(lambda: c.call("POST", "/api/case/close", {}))
        self.assertEqual(
            [p["detected"] for p in r["volumes"]["partitions"]], [detected])
        for page in PAGES:
            with self.subTest(page=page):
                status, r = c.call("GET", "/api/%s?part=0" % page)
                self.assertEqual(status, 200, r)
        return c

    def test_ntfs(self):
        c = self.check(imagebuild_ntfs.build_ntfs(), "NTFS")
        _, r = c.call("GET", "/api/artifacts")
        self.assertTrue(all(a["available"] for a in r["artifacts"]), r)

    def test_ext4(self):
        c = self.check(imagebuild_ext4.build_ext4(), "ext4")
        _, r = c.call("GET", "/api/artifacts")
        why = {a["id"]: a.get("unavailable_because") for a in r["artifacts"]}
        self.assertIn("No volume of a kind that Windows writes to was found on "
                      "this image.", why.values())
        self.assertNotIn("No readable filesystem on this image.",
                         why.values())

    def test_fat(self):
        self.check(imagebuild_fat.build_fat(), "FAT16")


if __name__ == "__main__":
    unittest.main()
