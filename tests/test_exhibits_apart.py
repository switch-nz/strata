"""Several exhibits in one case: what is said, kept and read of one is never
taken for another's. Through the real HTTP server."""

import os
import shutil
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_ntfs                                             # noqa: E402
import test_notes_api                                              # noqa: E402
from test_notes_api import Client                                  # noqa: E402


def setUpModule():
    test_notes_api._PORT.clear()


class ExhibitsApart(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-apart-")
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self.c = Client()
        self.c.call("GET", "/")
        self.addCleanup(self.close)
        self.data = imagebuild_ntfs.build_ntfs()
        self.ids = [self.open("one"), self.open("two", add=True)]

    def close(self):
        for _ in range(100):
            status, r = self.c.call("POST", "/api/case/close", {})
            if status != 409:
                return r
            time.sleep(0.05)
        self.fail(r)

    def open(self, folder, add=False, case="case"):
        path = os.path.join(self.dir, folder, "image.raw")
        if not os.path.exists(path):
            os.makedirs(os.path.dirname(path))
            with open(path, "wb") as fh:
                fh.write(self.data)
        status, r = self.c.call("POST", "/api/open", {
            "path": path, "case": os.path.join(self.dir, case),
            "examiner": "T", "add": add})
        self.assertEqual(status, 200, r)
        return r["active_id"]

    def get(self, path, exhibit, want=200):
        status, r = self.c.call("GET", "/api/%s%sexhibit=%s" % (
            path, "&" if "?" in path else "?", exhibit))
        self.assertEqual(status, want, r)
        return r

    def post(self, path, exhibit, **body):
        status, r = self.c.call(
            "POST", "/api/%s?exhibit=%s" % (path, exhibit), body)
        self.assertEqual(status, 200, r)
        while r.get("id") and r.get("state") == "running":
            time.sleep(0.02)
            r = self.get("task?id=" + r["id"], exhibit)
        return r

    def tag(self, exhibit):
        return self.post("tag", exhibit, tag="T", part=0, items=[{
            "mft": 16, "path": "/hello.txt", "name": "hello.txt", "size": 13}])

    def finding(self, kind):
        return [f for f in self.get("triage", self.ids[0])["findings"]
                if f["kind"] == kind]

    def test_two_images_with_one_name_can_be_told_apart(self):
        labels = [e["label"] for e in self.get("state", self.ids[0])["evidence"]]
        self.assertEqual(labels, ["image.raw", "two/image.raw"])
        self.open("one", add=True)          # again: nothing is renamed
        self.assertEqual(labels, [e["label"] for e in self.get(
            "state", self.ids[0])["evidence"]])

    def test_tags_stay_with_an_exhibit_that_is_still_there(self):
        one, two = self.ids
        self.tag(one)
        for folder in ("two", "one", "two"):
            self.open(folder, add=True)
        self.assertEqual(len(self.get("tags", one)["items"]), 1)
        self.assertEqual(self.get("tags", two)["items"], [])
        self.close()                        # Windows keeps an open file
        os.remove(os.path.join(self.dir, "one", "image.raw"))
        self.open("three")                  # one is open no more, and gone
        self.assertEqual(
            [t["path"] for t in self.get("tags", 3)["items"]], ["/hello.txt"])

    def test_counts_are_of_the_exhibit_and_name_the_rest(self):
        one, two = self.ids
        self.tag(one)
        self.assertEqual(self.get("tags", one)["counts"], {"T": 1})
        self.assertEqual(self.get("tags", two)["counts"], {})
        self.assertEqual(self.get("elsewhere", two)["tags"], 1)
        self.assertEqual(self.get("elsewhere", one),
                         {"tags": 0, "marks": 0, "attack": 0})

    def test_an_exhibit_that_is_not_open_is_not_answered_for(self):
        for page in ("dir?part=0", "tags", "hex?offset=0"):
            r = self.get(page, 99, want=409)
            self.assertIn("no longer open", r["error"])
        self.assertEqual(self.get("state", 99)["open"], True)

    def test_triage_names_what_was_not_looked_at(self):
        one, two = self.ids
        self.assertTrue(self.finding("filetype")[0]["not_run"])
        self.assertTrue(self.finding("registry")[0]["not_run"])
        self.post("filetypes/scan", one)
        self.post("registry/report", one)
        for kind in ("filetype", "registry"):
            said = self.finding(kind)[0]
            self.assertFalse(said.get("not_run"), said)
            self.assertIn("yet on: two/image.raw.", said["detail"])
        self.post("filetypes/scan", two)
        self.post("registry/report", two)
        for kind in ("filetype", "registry"):
            self.assertNotIn("yet on", self.finding(kind)[0]["detail"])

    def test_the_registry_of_one_case_is_not_shown_in_the_next(self):
        self.post("registry/report", self.ids[0], all_evidence=True)
        self.assertFalse(self.finding("registry")[0].get("not_run"))
        self.close()
        self.open("one", case="next")
        self.assertTrue(self.finding("registry")[0]["not_run"])

    def test_the_report_names_exhibits_the_index_lacks(self):
        self.post("search/index", self.ids[0], full=True)
        self.assertIn("two/image.raw is not in the index.",
                      " ".join(f["detail"] for f in self.finding("index")))
        status, r = self.c.call("POST", "/api/report/write", {})
        self.assertEqual(status, 200, r)
        with open(r["path"], encoding="utf-8") as fh:
            self.assertIn("two/image.raw is not in the index.", fh.read())


if __name__ == "__main__":
    unittest.main()
