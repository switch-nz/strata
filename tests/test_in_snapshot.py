"""A file opened, hashed, tagged or exported in a snapshot is the snapshot's,
wherever it is asked for, and never the volume's as it is now."""

import contextlib
import csv
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
os.environ.setdefault("STRATA_CONFIG_DIR",
                      tempfile.mkdtemp(prefix="strata-cfg-"))

import imagebuild_apfs                                           # noqa: E402
import imagebuild_vss as build                                   # noqa: E402
from engine import server, vss                                   # noqa: E402
from engine.fs import ntfs                                       # noqa: E402
from test_index_api import Api                                   # noqa: E402

# What each viewer asks for, by the request it makes.
GET = ("stat", "preview", "file", "thumbnail", "document", "archive",
       "render", "registry", "registry/value", "registry/deleted", "hex",
       "mail/attachment", "entry")
POST = ("evtx", "sqlite", "ese", "leveldb", "profile", "hash", "export/file",
        "export/folder", "dir/recurse")


class InShadowCopy(Api):

    def volume(self):
        return build.build_vss_disk()

    def setUp(self):
        super().setUp()
        self.part = next(
            p["offset"] for p in self.call("state")[1]["volumes"]["partitions"]
            if (p.get("detected") or "").startswith("NTFS"))
        self.entry = next(e for e in self.listed() if e["name"] == "big.bin")

    def listed(self, **more):
        while True:
            got = self.get("dir", **more)
            if not got.get("building"):
                return got["entries"]

    def get(self, path, **more):
        return self.call(path + "?" + urllib.parse.urlencode(
            dict(more, part=self.part)))[1]

    def run_task(self, path, **body):
        code, t = self.call(path, dict(body, part=self.part))
        self.assertEqual(code, 200, t)
        while t.get("state") == "running" or "result" not in t:
            t = self.call("task?id=" + t["id"])[1]
            self.assertIn(t["state"], ("running", "done"), t)
        return t["result"]

    def digest(self, **more):
        out = tempfile.mkdtemp(dir=self.dir)
        code, got = self.call("export/file", dict(
            more, part=self.part, dir=out, entry=self.entry))
        self.assertEqual(code, 200, got)
        with open(got["path"], "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def test_every_request_reads_the_snapshot(self):
        asked = []

        def fs_at(_self, _offset, snap=None, ev=None):
            asked.append(snap)
            raise ValueError("asked")

        def fs(_self, _offset, ev=None, snap=None):
            asked.append(snap)
            raise ValueError("asked")

        entry = json.dumps(self.entry)
        for path in GET + POST:
            asked.clear()
            with mock.patch.object(server.Session, "fs_at", fs_at), \
                    mock.patch.object(server.Session, "fs", fs), \
                    contextlib.redirect_stderr(io.StringIO()):
                if path in GET:
                    self.call(path + "?" + urllib.parse.urlencode({
                        "part": self.part, "entry": entry, "kept": entry,
                        "snap": 0}), raw=True)
                else:
                    self.call(path, {
                        "part": self.part, "snap": 0, "scope": "item",
                        "entry": dict(self.entry,
                                      is_dir=path == "export/folder")},
                        raw=True)
            self.assertEqual([str(a) for a in asked], ["0"], path)

    def test_a_snapshot_opens_before_its_tree_is_built(self):
        self.assertEqual({e["name"] for e in self.listed(snap=0)},
                         {e["name"] for e in self.listed()})

    def test_a_file_that_was_not_kept_is_named(self):
        entry = json.dumps(self.entry)
        self.assertEqual(self.get("stat", entry=entry, snap=0)["not_kept"], 0)
        with mock.patch.object(vss.SnapshotReader, "not_kept",
                               lambda _self, _at, n: n):
            lost = self.get("stat", entry=entry, snap=0)["not_kept"]
            self.assertGreaterEqual(lost, self.entry["size"])
            self.assertEqual(self.run_task(
                "hash", scope="item", entry=self.entry,
                snap=0)["rows"][0]["not_kept"], lost)
            out = tempfile.mkdtemp(dir=self.dir)
            done = self.run_task("export/folder", snap=0, dest=out, entry={
                "name": "", "path": "/", "is_dir": True, "mft": 5})
        with open(os.path.join(out, "manifest.csv"), newline="") as f:
            notes = {r["source"]: r["note"] for r in csv.DictReader(f)}
        self.assertIn("did not keep %d bytes" % lost,
                      notes[self.entry["path"]])
        self.assertEqual(done["noted"], sum(map(bool, notes.values())))

    def test_the_list_of_an_export_says_what_is_missing(self):
        def read_range(_self, _entry, off=0, _n=None, *_a):
            if _entry["name"] == "big.bin":
                raise ValueError("no such luck")
            return b"x" if not off else b""

        out = tempfile.mkdtemp(dir=self.dir)
        with mock.patch.object(ntfs.NtfsFS, "read_range", read_range), \
                mock.patch.object(ntfs.NtfsFS, "read_file", read_range):
            done = self.run_task("export/folder", dest=out, entry={
                "name": "", "path": "/", "is_dir": True, "mft": 5})
        with open(os.path.join(out, "manifest.csv"), newline="") as f:
            rows = {r["source"]: r for r in csv.DictReader(f)}
        big = rows.pop("/big.bin")
        self.assertEqual((big["exported_to"], big["note"]),
                         ("", "Not exported: no such luck"))
        self.assertGreater(done["failed"], 0)
        cut = [r for r in rows.values() if r["exported_to"]
               and int(r["listed_size"]) > 1]
        for r in cut:
            self.assertEqual(r["note"], "Only 1 of the file's %s bytes could "
                             "be read." % r["listed_size"])

    def test_content_is_the_snapshots(self):
        now, then = self.digest(), self.digest(snap=0)
        self.assertNotEqual(now, then)
        entry = json.dumps(self.entry)
        for snap, want in ((None, now), (0, then)):
            more = {} if snap is None else {"snap": snap}
            row = self.run_task("hash", scope="item", entry=self.entry,
                                **more)["rows"][0]
            self.assertEqual(row["sha256"], want)
            self.assertEqual(
                "hashes" in self.get("stat", entry=entry, **more),
                snap is None)
        # The case still has the hash of the file as it is now.
        kept = self.call("hashes")[1]["items"]
        self.assertEqual([h["sha256"] for h in kept], [now])

    def test_a_tag_and_a_mark_say_which(self):
        for snap in ({}, {"snap": 0}):
            code, got = self.call("tag", dict(
                snap, part=self.part, item=self.entry, tag="Key"))
            self.assertEqual(code, 200, got)
        now, then = sorted(self.call("tags")[1]["items"],
                           key=lambda t: t["snap"] or "")
        self.assertEqual((now["snap"], then["snap"]), (None, "0"))
        self.assertTrue(then["snap_name"].startswith("shadow copy of "))
        self.assertEqual(self.get(
            "entry", snap=0, kept=json.dumps(then))["entry"]["path"],
            self.entry["path"])
        self.call("bookmark", {"offset": 4, "part": self.part, "snap": 0,
                               "frame": "file", "node": now["node"],
                               "mark_in": "big.bin"})
        self.assertEqual(self.call("bookmarks")[1][0]["snap"], "0")
        self.assertEqual(self.call("report?format=html", raw=True)[1].count(
            "(in the snapshot: %s)" % then["snap_name"]), 2)
        done = self.run_task("timeline", scope="tagged")
        self.assertEqual((done["tagged"], done["files"],
                          done["unresolved_count"]), (2, 2, 0))


class InApfsSnapshot(Api):

    def volume(self):
        return imagebuild_apfs.build_apfs()

    def test_a_folder_and_a_file_by_the_snapshots_name(self):
        part = next(p["offset"] for p in self.call(
            "state")[1]["volumes"]["partitions"]
            if (p.get("detected") or "").startswith("APFS"))
        name = imagebuild_apfs.SNAP_NAME
        listed = self.call("dir?" + urllib.parse.urlencode(
            {"part": part, "snap": name}))[1]["entries"]
        entry = next(e for e in listed if not e["is_dir"])
        with tempfile.TemporaryDirectory() as out:
            code, got = self.call("export/file", {
                "part": part, "snap": name, "entry": entry, "dir": out})
            self.assertEqual(code, 200, got)
            # Slack starts right after the file's last byte.
            got = self.call("stat?" + urllib.parse.urlencode({
                "part": part, "snap": name, "entry": json.dumps(entry)}))[1]
            self.assertEqual(got["slack"]["offset"],
                             got["runs"][-1]["offset"] + entry["size"])
            with open(os.path.join(out, "manifest.csv"), newline="") as f:
                self.assertEqual(next(csv.DictReader(f))["snapshot"], name)


class Pages(unittest.TestCase):

    def test_the_page_passes_the_snapshot_on(self):
        with open(os.path.join(os.path.dirname(HERE), "web", "app.js"),
                  encoding="utf-8") as f:
            page = f.read()
        # Events, and mail of a whole volume, are never a snapshot's.
        live = {"timeline/flag", "mail/attachment"}
        for m in re.finditer(r"api\.(?:get|post)\('([^']+)'", page):
            depth, at = 1, m.end()
            while depth:
                depth += {"(": 1, ")": -1}.get(page[at], 0)
                at += 1
            asked = page[m.end():at]
            if re.search(r"\bpart\b", asked) and re.search(
                    r"\b(entry|node)\b", asked) and m[1] not in live:
                self.assertRegex(asked, r"\bsnap\b", m[1])


if __name__ == "__main__":
    unittest.main()
