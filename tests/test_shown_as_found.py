"""What a request, a list, an export and the case say of the evidence: which
exhibit it is of, each number as it is recorded, and what was not read."""

import csv
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.parse
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import imagebuild_fat                                             # noqa: E402
from engine import casedb, report, server, verdict               # noqa: E402
from engine.archive import Zip                                    # noqa: E402
from test_index_api import Api                                    # noqa: E402


NOTE = "HELLO.TXT"
TEXTS = b"Hello, FAT!\n", b"Other bytes\n"


def disk(text):
    """One disk or the other: the same file, and other bytes in it."""
    data = imagebuild_fat.build_fat()
    assert data.count(TEXTS[0]) == 1
    return data.replace(TEXTS[0], text)


class TwoExhibits(Api):

    def volume(self):
        return disk(TEXTS[0])

    def setUp(self):
        super().setUp()
        self.first = self.call("state")[1]["active_id"]
        other = os.path.join(self.dir, "other.img")
        with open(other, "wb") as f:
            f.write(imagebuild_fat.wrap_mbr(disk(TEXTS[1])))
        code, got = self.call("open", {"path": other, "add": True})
        self.assertEqual(code, 200, got)
        self.second = self.call("state")[1]["active_id"]
        self.assertNotEqual(self.first, self.second)
        self.part = next(p["offset"] for p in self.call(
            "state")[1]["volumes"]["partitions"] if p.get("detected"))

    def note(self, exhibit):
        while True:
            got = self.call("dir?part=%d&exhibit=%d" % (
                self.part, exhibit))[1]
            if not got.get("building"):
                return next(e for e in got["entries"]
                            if e["name"] == NOTE)

    def test_a_request_is_answered_from_the_exhibit_it_names(self):
        for exhibit, want in zip((self.first, self.second), TEXTS):
            self.assertEqual(self.call("file?" + urllib.parse.urlencode({
                "part": self.part, "exhibit": exhibit,
                "entry": json.dumps(self.note(exhibit))}), raw=True)[1],
                want.decode())
        # Asking about one does not choose it for everybody else.
        self.assertEqual(self.call("state")[1]["active_id"], self.second)

    def test_a_task_stays_with_the_exhibit_it_was_started_on(self):
        session = server.Session()
        session.items = {1: None, 2: None}
        session.active_id = 1
        seen, go = [], threading.Event()

        def work(_progress):
            go.wait(10)
            seen.append(session.active_id)

        task = session.start_task("test", work)
        session.active_id = 2
        go.set()
        while task["state"] == "running":
            pass
        self.assertEqual((seen, session.active_id), ([1], 2))

    def test_exports_keep_each_other_and_say_whose_they_are(self):
        out = tempfile.mkdtemp(dir=self.dir)
        for exhibit in (self.first, self.second):
            code, got = self.call(
                "export/file?exhibit=%d" % exhibit,
                {"part": self.part, "dir": out, "entry": self.note(exhibit)})
            self.assertEqual(code, 200, got)
        with open(os.path.join(out, "manifest.csv"), newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([os.path.basename(r["exhibit"]) for r in rows],
                         ["disk.img", "other.img"])
        for r, text in zip(rows, TEXTS):
            with open(os.path.join(out, r["exported_to"]), "rb") as f:
                self.assertEqual(f.read(), text)
            self.assertEqual(r["sha256"], hashlib.sha256(text).hexdigest())

    def test_bytes_exported_twice_and_past_the_end(self):
        out = tempfile.mkdtemp(dir=self.dir)
        got = [self.call("export", {"offset": 0, "length": n, "dir": out})[1]
               for n in (100, 200, 100)]
        self.assertEqual([os.path.getsize(g["path"]) for g in got],
                         [100, 200, 100])
        self.assertNotEqual(got[0]["path"], got[1]["path"])
        self.assertEqual(got[0]["path"], got[2]["path"])     # the same bytes
        end = os.path.getsize(os.path.join(self.dir, "other.img"))
        cut = self.call("export", {"offset": end - 10, "length": 50,
                                   "dir": out})[1]
        self.assertEqual((cut["short"], os.path.getsize(cut["path"])),
                         (40, 10))
        self.assertEqual(got[0]["short"], 0)
        entry = next(e for e in self.call("audit?limit=50")[1]["entries"]
                     if e["action"].startswith("export."))
        detail = entry["detail"]
        detail = json.loads(detail) if isinstance(detail, str) else detail
        self.assertEqual((detail["evidence_id"], detail["asked_for"]),
                         (self.second, 50))


class AsRecorded(unittest.TestCase):

    def test_numbers_a_browser_would_change_are_sent_as_text(self):
        big = (1 << 53) + 1
        self.assertEqual(
            server._exact({"a": [big, -big, 1 << 52, True, 1.0, 0.5, None,
                                 float("inf"), "x"]}),
            {"a": [str(big), str(-big), 1 << 52, True, "1.0", 0.5, None,
                   "inf", "x"]})
        self.assertEqual(server._exact(float("nan")), "nan")

    def test_a_file_that_is_there_comes_before_a_deleted_one(self):
        gone, live = {"deleted": True}, {"deleted": False}
        self.assertIs(server._live_first(gone, live), live)
        self.assertIs(server._live_first(live, gone), live)
        self.assertIs(server._live_first(None, gone), gone)

    def test_both_files_of_one_name_in_a_zip(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.zip")
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("a.txt", "one")
                with self.assertWarns(UserWarning):
                    z.writestr("a.txt", "two")
            with open(path, "rb") as f:
                data = f.read()
        z = Zip(data)
        self.assertEqual([z.read({"name": e.name,
                                  "offset": e.local_offset})[0]
                          for e in z.entries], [b"one", b"two"])


class InTheCase(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "case")

    def case(self):
        case = casedb.Case(self.path, "Tester")
        self.addCleanup(case.close)
        return case

    def verified(self, **result):
        kept = verdict.to_keep(result)
        return {"id": 1, "label": "disk.E01", "size": 5000,
                "stored_md5": result.get("stored_md5"),
                "stored_sha1": result.get("stored_sha1"),
                "verified_md5": result.get("computed_md5"),
                "verified_sha1": result.get("computed_sha1"),
                "verified_at": "2024-01-02T03:04:05Z", "verification": kept}

    def test_a_right_md5_beside_a_wrong_sha1_is_a_mismatch(self):
        row = self.verified(stored_md5="aa", computed_md5="aa", md5_match=True,
                            stored_sha1="bb", computed_sha1="cc",
                            sha1_match=False)
        self.assertEqual(row["verification"]["verdict"], "mismatch")

    def test_an_exhibit_verified_by_an_earlier_version(self):
        row = {"verified_at": "2024-01-02T03:04:05Z", "verification": None,
               "stored_md5": "AA", "verified_md5": "aa",
               "stored_sha1": "bb", "verified_sha1": "cc"}
        self.assertEqual(verdict.of_case_row(row)["verdict"], "mismatch")
        row["verified_sha1"] = "BB"
        self.assertEqual(verdict.of_case_row(row)["verdict"], "verified")
        self.assertIsNone(verdict.of_case_row(dict(row, verified_at=None)))

    def test_damage_an_earlier_version_found_is_read_from_the_audit_log(self):
        case = self.case()
        ids = [case.add_evidence("/e/%d.E01" % n, {"format": "E01"})
               for n in (1, 2)]
        result = {"computed_md5": "aa", "stored_md5": "aa", "md5_match": True}
        case.record_verification(ids[0], dict(result, findings=["bad chunk"]))
        case.record_verification(ids[1], dict(result, findings=[]))
        case.db.execute("UPDATE evidence SET verification=NULL")
        case.db.commit()
        got = {e["id"]: e["verification"] for e in case.summary()["evidence"]}
        self.assertEqual(got[ids[0]]["verdict"], "verified_with_findings")
        self.assertEqual(got[ids[0]]["findings"], ["bad chunk"])
        self.assertEqual(got[ids[1]]["verdict"], "verified")

    def test_a_time_with_an_offset_is_the_same_moment_in_the_report(self):
        text = report._when("2024-01-15T10:00:00+13:00")
        self.assertIn("2024-01-14 21:00:00", text)

    def test_a_saved_search_keeps_where_each_hit_is(self):
        case = self.case()
        sid = case.save_search(1, "n", "q", [
            {"name": "a", "evidence": 2, "part": 512, "snap": 0},
            {"name": "b", "raw": True, "offset": 77}], 1024, "stopped early")
        got = case.search_hits(sid)
        self.assertEqual(got["summary"], "stopped early")
        hits = got["hits"]
        self.assertEqual([(h["evidence_id"], h["part"], h["snap"], h["offset"])
                          for h in hits],
                         [(2, 512, "0", None), (1, 1024, None, 77)])

    def test_a_case_of_an_earlier_version_opens(self):
        case = self.case()
        case.close()
        base = next(os.path.join(d, n) for d, _, names in os.walk(self.path)
                    for n in names if n.endswith((".db", ".sqlite", ".strata")))
        db = sqlite3.connect(base)
        for table, column in (("evidence", "verification"),
                              ("saved_searches", "summary"),
                              ("search_hits", "evidence_id"),
                              ("search_hits", "more_in_file"),
                              ("attack_tags", "target_label")):
            db.execute("ALTER TABLE %s RENAME COLUMN %s TO old_%s"
                       % (table, column, column))
        db.commit()
        db.close()
        case = self.case()
        sid = case.save_search(1, "n", "q", [{"name": "a"}])
        self.assertEqual(case.search_hits(sid)["hits"][0]["evidence_id"], 1)


if __name__ == "__main__":
    unittest.main()
