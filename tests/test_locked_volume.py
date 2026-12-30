"""A locked APFS volume: whatever reads it says that it is locked, not that
nothing was found on it."""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_filevault as build                              # noqa: E402
import test_notes_api                                             # noqa: E402
import test_whole_volume_unlock as whole                          # noqa: E402
from test_notes_api import Client                                 # noqa: E402

LISTS = ("browser", "messages", "appusage", "autostart", "commands", "mail",
         "leveldb", "wallets", "linuxlogs", "logins", "timeline",
         "search/index")


def setUpModule():
    test_notes_api._PORT.clear()


class LockedApfs(unittest.TestCase):

    task = whole.WholeVolume.task

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-locked-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        path = os.path.join(self.dir, "mac.raw")
        with open(path, "wb") as fh:
            fh.write(build.build_apfs_encrypted()[0])
        self.c = Client()
        self.c.call("GET", "/")
        self.c.call("POST", "/api/open", {
            "path": path, "examiner": "T",
            "case": os.path.join(self.dir, "case")})
        self.addCleanup(lambda: self.c.call("POST", "/api/case/close", {}))

    def test_every_list_says_so(self):
        for name in LISTS:
            _status, r = self.c.call("POST", "/api/" + name, {"part": 0})
            self.assertIn("locked", r.get("error") or "", (name, r))
        _status, r = self.c.call("POST", "/api/search/files",
                                 {"part": 0, "terms": ["live"]})
        self.assertIn("locked", r.get("error") or "", r)
        _status, r = self.c.call("GET", "/api/dir?part=0")
        self.assertTrue(r["encrypted"])
        self.assertIn("locked", r["error"])

    def test_it_is_read_once_unlocked(self):
        got = self.task("/api/unlock", {"part": 0, "secret": build.PASSWORD})
        self.assertTrue(got["unlocked"], got)
        _status, r = self.c.call("GET", "/api/dir?part=0")
        self.assertIn("live.txt", [e["name"] for e in r["entries"]])
        got = self.task("/api/browser", {"part": 0})
        self.assertNotIn("error", got)


if __name__ == "__main__":
    unittest.main()
