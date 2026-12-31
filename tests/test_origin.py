"""Where a result is from, and deleted ones apart from the others: in what the
case keeps, the manifest, the lists, the timeline and the report."""

import csv
import io
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import test_index_api                                            # noqa: E402
import test_timeline_store                                       # noqa: E402
from engine import (casedb, origin, report, text,    # noqa: E402
                    timeline, triagelists)
from engine.fs import extgone                                    # noqa: E402

LIVE, GONE = "folder entry", "folder entry marked as deleted"


class Text(unittest.TestCase):

    def test_each_says_which_record(self):
        for fs, entry, want in (
                ("NTFS", {"mft": 7}, "file table (MFT), record 7"),
                ("NTFS", {"mft": 7, "deleted": True}, "not in use"),
                ("NTFS", {"deleted": True}, "a record marked as not in use"),
                ("NTFS", {"mft": -3, "deleted": True, "name_only": True},
                 "folder's index"),
                ("exFAT", {"start_cluster": 5}, LIVE),
                ("FAT12", {"start_cluster": 5, "deleted": True}, GONE),
                ("ext4", {"inode": 12}, "inode, listed in its folder"),
                ("ext4", {"inode": 12, "deleted": True}, "not in use"),
                ("ext3", {"inode": 12 | extgone.ON_DISK << 32,
                          "deleted": True}, "inode table"),
                ("ext3", {"inode": 12 | 4 << 32, "deleted": True}, "journal"),
                ("ext2", {"inode": 12 | extgone.NAME_ONLY << 32,
                          "deleted": True}, "the name, no content"),
                ("HFS+", {"cnid": 20, "deleted": True, "_found": "a place"},
                 "recovered from a place"),
                ("APFS", {"oid": 20}, "the volume's own records"),
                ("Btrfs", {"inode": 20, "deleted": True}, "older or unused"),
                ("AD1", {"oid": 1, "deleted": True}, "marks it as deleted"),
                ("FAT16", {"made": True, "is_dir": True}, "made by Strata")):
            with self.subTest(fs=fs, entry=entry):
                self.assertIn(want, origin.of(fs, entry))

    def test_every_text_is_there(self):
        with open(origin.__file__, encoding="utf-8") as fh:
            keys = set(re.findall(r'"(origin\.[a-z.]+)"', fh.read()))
        self.assertGreater(len(keys), 15)
        for key in keys:
            self.assertIn(key, text.strings())


class InTheCase(test_index_api.Api):

    def setUp(self):
        super().setUp()
        part = next(p for p in self.call("state")[1]["volumes"]["partitions"]
                    if p.get("allocated"))
        self.part = part["offset"]
        found = self.task(self.call("search/files", {
            "terms": ["."], "mode": "name", "part": self.part})[1])
        self.hits = found["hits"]
        self.live = next(h for h in self.hits if not h["deleted"])
        self.gone = next(h for h in self.hits if h["deleted"])

    def task(self, r):
        for _ in range(200):
            got = self.call("task?id=" + r["id"])[1]
            if got["state"] != "running":
                self.assertEqual(got["state"], "done", got)
                return got["result"]
            time.sleep(0.05)
        self.fail("still running")

    def test_hits_tags_hashes_and_report(self):
        self.assertEqual(self.live["came_from"], LIVE)
        self.assertIn(GONE, self.gone["came_from"])
        for h in (self.gone, self.live):
            self.assertEqual(self.call("tag", {
                "item": h["entry"], "tag": "Notable",
                "part": self.part})[0], 200)
        tags = {t["path"]: t["came_from"]
                for t in self.call("tags")[1]["items"]}
        self.assertEqual(tags, {h["path"]: h["came_from"]
                                for h in (self.live, self.gone)})
        rows = self.task(self.call("hash", {"part": self.part})[1])["rows"]
        self.assertTrue(rows)
        for r in rows:
            self.assertIn(GONE if r["deleted"] else LIVE, r["came_from"])
        dest = os.path.join(self.dir, "r.html")
        self.assertEqual(self.call("report/write", {"path": dest})[0], 200)
        with open(dest, encoding="utf-8") as fh:
            page = fh.read()
        at = [page.index(x) for x in (
            "Existing files and folders: 1", self.live["name"],
            "Deleted or recovered files and folders: 1", self.gone["name"])]
        self.assertEqual(at, sorted(at))
        self.assertIn(GONE, page)

    def test_manifest(self):
        out = os.path.join(self.dir, "out")
        for h in (self.live, self.gone):
            self.call("export/file", {"part": self.part, "entry": h["entry"],
                                      "dir": out})
        with open(os.path.join(out, "manifest.csv"), newline="",
                  encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual([r["came_from"] for r in rows],
                         [self.live["came_from"], self.gone["came_from"]])


class Timeline(unittest.TestCase):

    def test_existing_or_deleted_files_alone(self):
        d = tempfile.mkdtemp(prefix="strata-origin-")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "t.sqlite")
        batches = test_timeline_store.make_batches()
        test_timeline_store.write_new(path, batches)
        every = [e for b in batches for e in b["events"]]
        for gone in (False, True):
            want = sum(e["deleted"] == gone for e in every)
            page = timeline.page(path, gone=gone)
            self.assertEqual(page["matched"], want)
            self.assertEqual({bool(r["deleted"]) for r in page["rows"]},
                             {gone})
            self.assertEqual(sum(timeline.histogram(path, gone=gone)["bins"]),
                             want)


class Lists(unittest.TestCase):

    def setUp(self):
        self.got = triagelists.Reading("leveldb", {"local_storage": [
            {"origin": "o", "key": "k%d" % i, "value": "v", "file": "f",
             "sequence": i, **more} for i, more in enumerate((
                 {"older": True}, {}, {"file_deleted": True}, {},
                 {"deleted": True}))], "total": 5})

    def test_recovered_rows_come_after_the_others(self):
        self.assertEqual(self.got.ordered("local_storage"),
                         ([1, 3, 0, 2, 4], 3))

    def test_a_flag_of_the_app_is_a_record_like_any_other(self):
        for kind, row in (("mail", {"deleted_flag": True}),
                          ("messages", {"removed": True})):
            raw = {"messages": [row]}
            got = triagelists.Reading(kind, raw)
            self.assertEqual(got.ordered("messages")[1], 0)

    def test_export(self):
        data, n = triagelists.export(self.got, "E1", "V", [], lambda r: r)
        self.assertEqual(n, 5)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            about = z.read("about.txt").decode("utf-8-sig")
            rows = list(csv.DictReader(io.StringIO(z.read(
                "leveldb-local_storage.csv").decode("utf-8-sig"))))
        self.assertEqual([r["deleted_or_recovered"] for r in rows],
                         ["", "", "yes", "yes", "yes"])
        self.assertIn("3 of these are deleted or recovered", about)

    def test_report(self):
        rows = [dict(self.got.row("local_storage", i).kept(), read_id=1,
                     kind="leveldb", rows=5, read_at="2024-01-01T00:00:00Z",
                     chosen_at="2024-01-01T00:00:00Z", notes=[])
                for i in range(5)]
        for old in (False, True):       # chosen with an older version
            with self.subTest(old=old):
                if old:
                    for r in rows:
                        r["deleted"] = None
                page = report.render({"lists": rows})
                self.assertIn("From existing files and records: 2", page)
                self.assertGreaterEqual(int(re.search(
                    r"Deleted or recovered: (\d+)", page).group(1)), 3)


class OlderCase(unittest.TestCase):

    def test_columns_are_added(self):
        d = tempfile.mkdtemp(prefix="strata-origin-")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "case.sqlite")
        case = casedb.Case(path, examiner="T")
        kept = case.db_path
        case.close()
        db = sqlite3.connect(kept)
        for table in ("tagged_items", "file_hashes", "search_hits"):
            db.execute("ALTER TABLE %s DROP COLUMN came_from" % table)
        db.execute("ALTER TABLE report_rows DROP COLUMN deleted")
        db.commit()
        db.close()
        case = casedb.Case(path, examiner="T")
        self.addCleanup(case.close)
        case.tag_item(1, {"mft": 5, "path": "/a", "name": "a"}, "Notable",
                      came_from="x")
        self.assertEqual(case.tagged()[0]["came_from"], "x")


if __name__ == "__main__":
    unittest.main()
