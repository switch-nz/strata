"""The content index through the server, as the screens use it: what a search
says it did not cover, and that the case report repeats it."""

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
os.environ.setdefault("STRATA_CONFIG_DIR",
                      tempfile.mkdtemp(prefix="strata-cfg-"))

import imagebuild_fat                                            # noqa: E402
from engine import server, textindex                             # noqa: E402


class Api(unittest.TestCase):
    """A server with a case and one disk open in it."""

    def volume(self):
        return imagebuild_fat.build_fat(16)

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-indexapi-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        patch = mock.patch.dict(os.environ, {
            "STRATA_CONFIG_DIR": os.path.join(self.dir, "cfg")})
        patch.start()
        self.addCleanup(patch.stop)
        # Which address requests must name; other tests have their own.
        bound = mock.patch.dict(server._BOUND)
        bound.start()
        self.addCleanup(bound.stop)
        self.httpd = server._Server(("127.0.0.1", 0), server.Handler)
        server.set_bound_address("127.0.0.1", self.httpd.server_address[1])
        threading.Thread(target=self.httpd.serve_forever,
                         daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.cookie = None
        disk = os.path.join(self.dir, "disk.img")
        with open(disk, "wb") as fh:
            fh.write(imagebuild_fat.wrap_mbr(self.volume()))
        code, r = self.call("open", {
            "path": disk, "examiner": "Tester",
            "case": os.path.join(self.dir, "case")})
        self.assertEqual(code, 200, r)
        self.addCleanup(self.close)

    @property
    def session(self):
        """The session of this test's own client: an earlier test can have
        left server.SESSION to another one."""
        s = next(rec["session"]
                 for rec in list(server.REGISTRY._sessions.values())
                 if rec["session"].current is not None and
                 rec["session"].current.path.startswith(self.dir))
        s.pin()
        return s

    def close(self):
        """Closed once nothing is still running in the background, which the
        next test's disk could otherwise not be opened beside."""
        for _ in range(600):
            if not self.call("tasks")[1]["running"]:
                break
            time.sleep(0.05)
        self.call("close", {})

    def call(self, path, body=None, raw=False):
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/%s" % (self.httpd.server_address[1],
                                            path),
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"})
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                code, data, got = r.status, r.read(), r.headers
        except urllib.error.HTTPError as exc:
            code, data, got = exc.code, exc.read(), exc.headers
        if got.get("Set-Cookie"):
            self.cookie = got["Set-Cookie"].split(";")[0]
        return code, data.decode() if raw else json.loads(data)


class IndexApi(Api):

    def build(self, **body):
        code, t = self.call("search/index", dict(
            {"full": True, "whole_disk": True}, **body))
        self.assertEqual(code, 200, t)
        for _ in range(600):
            t = self.call("task?id=" + t["id"])[1]
            if t["state"] != "running":
                break
            time.sleep(0.05)
        self.assertEqual(t["state"], "done", t)
        return t["result"]

    def search(self, term="zebracrossing"):
        code, r = self.call("search/indexed", {"terms": [term]})
        self.assertEqual(code, 200, r)
        return r

    def test_what_a_whole_index_says(self):
        self.build()
        got = self.search()["coverage"]
        # The disk has a deleted file whose end is gone, and that is said.
        self.assertTrue(got["swept_raw"])
        self.assertEqual(got["limits"], ["Only part of 1 other file was read."])

    def test_a_capped_index_says_so(self):
        with mock.patch.object(textindex, "FULL_TEXT_PER_FILE", 4):
            self.build()
        for _ in range(2):              # with every search, not only once
            got = self.search()["coverage"]
            self.assertFalse(got["complete"])
            self.assertIn("more text than is indexed", got["summary"])

    def test_the_case_report_repeats_it(self):
        with mock.patch.object(textindex, "FULL_TEXT_PER_FILE", 4):
            self.build()
        self.assertIn("more text than is indexed",
                      self.call("report?format=html", raw=True)[1])

    def test_an_exhibit_that_was_not_indexed_is_named(self):
        self.build()
        other = os.path.join(self.dir, "second.img")
        shutil.copy(os.path.join(self.dir, "disk.img"), other)
        code, r = self.call("open", {
            "path": other, "add": True, "examiner": "Tester",
            "case": os.path.join(self.dir, "case")})
        self.assertEqual(code, 200, r)
        said = self.search()["coverage"]["limits"]
        self.assertEqual(sum("is not in the index" in x for x in said), 1,
                         said)


if __name__ == "__main__":
    unittest.main()
