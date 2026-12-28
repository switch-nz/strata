"""Safari's history and downloads: engine.safari, on databases made with
SQLite and property lists of the shape Safari writes."""

import datetime
import os
import plistlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import safari, sqlitedb                               # noqa: E402

# As Safari 14 makes them.
SCHEMA = """
CREATE TABLE history_items (id INTEGER PRIMARY KEY AUTOINCREMENT,
  url TEXT NOT NULL UNIQUE, domain_expansion TEXT NULL,
  visit_count INTEGER NOT NULL, daily_visit_counts BLOB NOT NULL,
  weekly_visit_counts BLOB NULL, autocomplete_triggers BLOB NULL,
  should_recompute_derived_visit_counts INTEGER NOT NULL,
  visit_count_score INTEGER NOT NULL);
CREATE TABLE history_visits (id INTEGER PRIMARY KEY AUTOINCREMENT,
  history_item INTEGER NOT NULL REFERENCES history_items(id)
    ON DELETE CASCADE,
  visit_time REAL NOT NULL, title TEXT NULL,
  load_successful BOOLEAN NOT NULL DEFAULT 1,
  http_non_get BOOLEAN NOT NULL DEFAULT 0,
  synthesized BOOLEAN NOT NULL DEFAULT 0,
  redirect_source INTEGER NULL UNIQUE, redirect_destination INTEGER NULL
    UNIQUE, origin INTEGER NOT NULL DEFAULT 0,
  generation INTEGER NOT NULL DEFAULT 0,
  attributes INTEGER NOT NULL DEFAULT 0, score INTEGER NOT NULL DEFAULT 0);
CREATE TABLE history_tombstones (id INTEGER PRIMARY KEY AUTOINCREMENT,
  start_time REAL NOT NULL, end_time REAL NOT NULL, url TEXT,
  generation INTEGER NOT NULL DEFAULT 0);
"""

ITEM = "INSERT INTO history_items VALUES (?,?,?,?,x'00',NULL,NULL,0,100)"
VISIT = ("INSERT INTO history_visits (id, history_item, visit_time, title, "
         "load_successful, http_non_get, redirect_source, "
         "redirect_destination, origin) VALUES (?,?,?,?,?,?,?,?,?)")


def fuzz_seed():
    """A small History.db, for tests/fuzz.py."""
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "History.db")
        con = sqlite3.connect(path, isolation_level=None)
        con.execute("PRAGMA secure_delete = 0")
        con.executescript(SCHEMA)
        for n in range(1, 9):
            con.execute(ITEM, (n, "https://example.com/%d" % n, "example", 1))
            con.execute(VISIT, (n, n, 634783160.5 + n, "Page %d" % n, 1, 0,
                                None, None, 0))
        con.execute("INSERT INTO history_tombstones (start_time, end_time, "
                    "url) VALUES (1.5, 2.5, NULL)")
        con.execute("DELETE FROM history_visits WHERE id = 8")
        con.close()
        with open(path, "rb") as fh:
            return fh.read()


class HistoryDb(unittest.TestCase):

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, "History.db")
        self.con = sqlite3.connect(self.path, isolation_level=None)
        self.con.executescript(SCHEMA)
        for row in ((1, "http://example.com/", "example", 1),
                    (2, "https://example.com/", "example", 2),
                    (3, "https://bookmark.example/", None, 0)):
            self.con.execute(ITEM, row)
        for row in ((1, 1, 634783160.971176, None, 1, 0, None, 2, 0),
                    (2, 2, 634783160.971582, "Example", 1, 0, 1, None, 0),
                    (3, 2, 634783200, "Example", 0, 1, None, None, 1)):
            self.con.execute(VISIT, row)

    def tearDown(self):
        self.con.close()
        self.folder.cleanup()

    def open(self):
        with open(self.path, "rb") as fh:
            data = fh.read()
        wal = None
        if os.path.exists(self.path + "-wal"):
            with open(self.path + "-wal", "rb") as fh:
                wal = fh.read()
        return sqlitedb.open_db(data, wal)

    def test_each_visit_with_its_address_and_time(self):
        db = self.open()
        self.assertTrue(safari.is_history(db))
        first, second, third, never = safari.history(db)
        self.assertEqual(first["url"], "http://example.com/")
        self.assertEqual(first["visited_at"], "2021-02-12T00:39:20.971176Z")
        self.assertIsNone(first["transition"])
        self.assertIn("redirected to https://example.com/", first["note"])
        self.assertEqual(second["title"], "Example")
        self.assertEqual(second["transition"], "redirect")
        self.assertIn("redirected from http://example.com/", second["note"])
        self.assertEqual(third["visited_at"], "2021-02-12T00:40:00Z")
        for said in ("did not load", "sent a form", "another device"):
            self.assertIn(said, third["note"])
        self.assertEqual(never["url"], "https://bookmark.example/")
        self.assertIsNone(never["visited_at"])
        self.assertIn("no visit", never["note"])

    def test_a_visit_whose_address_is_gone_is_still_listed(self):
        self.con.execute("DELETE FROM history_items WHERE id = 1")
        got = safari.history(self.open())[0]
        self.assertIsNone(got["url"])
        self.assertEqual(got["visited_at"], "2021-02-12T00:39:20.971176Z")
        self.assertIn("item 1", got["note"])

    def test_deleted_history_is_told(self):
        for start, end, url in ((-63114076800.0, 531790043.5, None),
                                (531772220.0, 531775820.0, None),
                                (1.0, 531775820.0, "https://gone.example/")):
            self.con.execute(
                "INSERT INTO history_tombstones (start_time, end_time, url) "
                "VALUES (?,?,?)", (start, end, url))
        everything, hour, one = safari.cleared(self.open())
        self.assertIn("all addresses was deleted, up to 2017-11-07T23:27:23.5",
                      everything)
        self.assertIn("from 2017-11-07T18:30:20Z to 2017-11-07T19:30:20Z",
                      hour)
        self.assertIn("https://gone.example/", one)

    def test_visits_deleted_in_the_wal_file_get_their_address_back(self):
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA wal_autocheckpoint=0")
        self.con.execute("DELETE FROM history_visits WHERE history_item = 2")
        self.con.execute("DELETE FROM history_items WHERE id = 2")
        db = self.open()
        self.assertNotIn("https://example.com/",
                         [r["url"] for r in safari.history(db)])
        got = [r for r in safari.recovered(db) if r["visited_at"]]
        self.assertEqual(
            sorted((r["visited_at"], r["url"], r["title"]) for r in got),
            [("2021-02-12T00:39:20.971582Z", "https://example.com/",
              "Example"),
             ("2021-02-12T00:40:00Z", "https://example.com/", "Example")])
        self.assertTrue(all(r["deleted"] for r in got))

    def test_what_is_still_there_is_not_called_deleted(self):
        self.assertEqual(safari.recovered(self.open()), [])

    def test_other_databases_are_not_taken_for_it(self):
        self.con.execute("DROP TABLE history_visits")
        self.assertFalse(safari.is_history(self.open()))


class Lists(unittest.TestCase):

    def test_history_before_2014(self):
        got = safari.history_plist(plistlib.dumps({
            "WebHistoryFileVersion": 1, "WebHistoryDates": [
                {"": "http://a.example/", "title": "A",
                 "lastVisitedDate": "363885964.9", "visitCount": 5,
                 "redirectURLs": ["http://b.example/"]},
                {"": "http://c.example/", "lastVisitedDate": "x",
                 "displayTitle": "http://c.ex\u2026",
                 "visitCount": 1, "lastVisitWasFailure": True}, "no"]},
            fmt=plistlib.FMT_BINARY))
        self.assertEqual([r["url"] for r in got],
                         ["http://a.example/", "http://c.example/"])
        self.assertEqual(got[0]["visited_at"], "2012-07-13T15:26:04.900000Z")
        self.assertIn("last visit", got[0]["note"])
        self.assertIn("http://b.example/", got[0]["note"])
        self.assertIsNone(got[1]["visited_at"])
        self.assertIsNone(got[1]["title"])
        self.assertIn("did not load", got[1]["note"])

    def test_downloads(self):
        when = datetime.datetime(2021, 2, 12, 1, 2, 3)
        got = safari.downloads(plistlib.dumps({"DownloadHistory": [
            {"DownloadEntryURL": "https://a.example/x.dmg",
             "DownloadEntryPath": "~/Downloads/x.dmg",
             "DownloadEntryDateAddedKey": when,
             "DownloadEntryDateFinishedKey": when,
             "DownloadEntryProgressBytesSoFar": 10,
             "DownloadEntryProgressTotalToLoad": 10},
            {"DownloadEntryProgressBytesSoFar": 4451099,
             "DownloadEntryProgressTotalToLoad": 11577281},
            {"DownloadEntryProgressBytesSoFar": 5,
             "DownloadEntryProgressTotalToLoad": -1}]}))
        self.assertEqual(got[0]["started_at"], "2021-02-12T01:02:03Z")
        self.assertEqual(got[0]["finished_at"], "2021-02-12T01:02:03Z")
        self.assertEqual(got[0]["state"], "finished")
        self.assertEqual(got[1]["state"],
                         "not finished: 4,451,099 of 11,577,281 bytes")
        self.assertIsNone(got[1]["started_at"])
        self.assertIsNone(got[2]["state"])
        self.assertIsNone(got[2]["total_bytes"])

    def test_damaged_lists_are_refused_not_empty(self):
        whole = plistlib.dumps({"DownloadHistory": [{"DownloadEntryURL": "x"}],
                                "WebHistoryDates": []},
                               fmt=plistlib.FMT_BINARY)
        for data in (b"", b"bplist00", whole[:-9], whole[8:], b"<plist>",
                     plistlib.dumps([]), plistlib.dumps({"a": 1})):
            self.assertIsNone(safari.downloads(data), data)
            self.assertIsNone(safari.history_plist(data), data)
        self.assertEqual(safari.downloads(
            plistlib.dumps({"DownloadHistory": []})), [])


class Places(unittest.TestCase):

    def test_which_files_are_read(self):
        home = "/Users/a/Library/"
        inner = home + "Containers/com.apple.Safari/Data/Library/Safari/"
        for path, want in (
                (home + "Safari/History.db", "history_db"),
                (home + "Safari/History.plist", "history_plist"),
                (home + "Safari/Downloads.plist", "downloads"),
                (inner + "Profiles/0A1B/History.db", "history_db"),
                ("/private/var/mobile/Containers/Data/Application/1/Library/"
                 "Safari/Downloads/Downloads.plist", "downloads"),
                (home + "Safari/TopSites.plist", None),
                (home + "Safari/History.db-wal", None),
                ("/Users/a/Chrome/History.db", None), (None, None)):
            self.assertEqual(safari.classify(path), want, path)
        self.assertEqual(
            safari.profile_folder(inner + "Profiles/0A1B/History.db"), "0A1B")
        self.assertIsNone(safari.profile_folder(home + "Safari/History.db"))

    def test_what_is_left_out_is_known(self):
        home = "/Users/a/Library/"
        for path, want in ((home + "Safari/Bookmarks.plist", True),
                           (home + "Safari/LastSession.plist", True),
                           (home + "Cookies/Cookies.binarycookies", True),
                           (home + "Caches/com.apple.Safari/Cache.db", True),
                           (home + "Safari/History.db", False),
                           (home + "Mail/Bookmarks.plist", False)):
            self.assertEqual(safari.is_other(path), want, path)


if __name__ == "__main__":
    unittest.main()
