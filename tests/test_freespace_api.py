"""The search of all the free space of a ZFS pool, through the real HTTP
server: it is a task, what it finds is listed, and it is in the case's log."""

import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_zfs as build                                    # noqa: E402
from engine.fs import zfsfree                                     # noqa: E402
import test_mempagefile_api as api                                # noqa: E402


class FreeSpaceApi(unittest.TestCase):
    setUp, task = api.PageFileApi.setUp, api.PageFileApi.task

    def open(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        status, r = self.c.call("POST", "/api/open", {"path": path})
        self.assertEqual(status, 200, r)

    def names(self):
        status, r = self.c.call("GET", "/api/dir?part=0")
        self.assertEqual(status, 200, r)
        return {e["name"] for e in r["entries"] if e["deleted"]}, r

    def test_the_rest_is_searched(self):
        status, r = self.c.call("POST", "/api/case/new", {
            "path": os.path.join(self.dir, "case"), "name": "zfs",
            "examiner": "Alice"})
        self.assertEqual(status, 200, r)
        with mock.patch.object(zfsfree, "FREE_READ", 1):
            self.open("pool.img", build.build(drop=("plain.txt",), forget=2))
            self.assertNotIn("plain.txt", self.names()[0])
            status, r = self.c.call("POST", "/api/free-space", {"part": 0})
            self.assertEqual(status, 200, r)
            got = self.task(r)
        self.assertGreaterEqual(got["found"], 1)
        self.assertEqual(got["searched"], got["free"])
        self.assertIn("plain.txt", self.names()[0])
        status, r = self.c.call("GET", "/api/audit")
        self.assertIn("deleted.free_space", str(r))

    def test_only_where_it_can_be(self):
        self.open("none.img", bytes(1 << 20))
        status, r = self.c.call("POST", "/api/free-space", {"part": 0})
        self.assertEqual(status, 400, r)


if __name__ == "__main__":
    unittest.main()
