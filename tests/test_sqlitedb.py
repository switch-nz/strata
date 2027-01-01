"""SQLite databases, against SQLite itself: tests/crosscheck_sqlite.py makes
them, and Python's own sqlite3 says what is in them."""
import os
import random
import shutil
import sqlite3
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))

import crosscheck_sqlite as made                                  # noqa: E402
from crosscheck_knownartefacts import Strata                      # noqa: E402
from engine import browser, sqlitedb                              # noqa: E402

CHROME = """
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,
  title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,
  typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,
  hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,
  visit_time INTEGER NOT NULL,from_visit INTEGER,
  transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER);
"""
TIME = 13427000000000000


class Folder(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def history(self, wal=False):
        """A Chrome history kept open, so its -wal file stays."""
        self.path = os.path.join(self.dir, "Google", "Chrome", "User Data",
                                 "Default", "History")
        os.makedirs(os.path.dirname(self.path))
        con = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(con.close)
        if wal:
            con.execute("PRAGMA journal_mode = wal")
        con.executescript(CHROME)
        return con

    def visit(self, con, n, url=None):
        con.execute("INSERT INTO urls VALUES (?,?,?,1,0,?,0)",
                    (n, url or "https://example.org/%d" % n, "Page %d" % n,
                     TIME + n))
        con.execute("INSERT INTO visits(id,url,visit_time) VALUES (?,?,?)",
                    (n, n, TIME + n))

    def read(self):
        out = []
        for path in (self.path, self.path + "-wal"):
            data = None
            if os.path.exists(path):
                with open(path, "rb") as f:
                    data = f.read()
            out.append(data)
        return sqlitedb.open_db(*out)


class AgainstSqlite(Folder):
    def test_databases_of_every_shape(self):
        for seed in range(40):
            folder = os.path.join(self.dir, str(seed))
            os.mkdir(folder)
            count, wrong = made.compare(made.one(seed, folder))
            self.assertEqual(wrong[:5], [], "seed %d" % seed)

    def test_what_is_not_a_column(self):
        got = sqlitedb.table_layout(
            'CREATE TABLE t ("a,b" INT, c DECIMAL(10,2) DEFAULT (1), '
            "[d e] TEXT DEFAULT 'x, y', CHECK (c > 1), "
            "FOREIGN KEY (c) REFERENCES u(v)) STRICT")
        self.assertEqual(got["columns"], ["a,b", "c", "d e"])
        self.assertEqual(got["defaults"]["d e"], "x, y")

    def test_a_header_or_schema_that_cannot_be_right(self):
        path = os.path.join(self.dir, "t.db")
        con = sqlite3.connect(path)
        con.execute("CREATE TABLE t (a)")
        con.execute("INSERT INTO t VALUES (1)")
        con.commit()
        con.execute("PRAGMA writable_schema=ON")
        con.execute("UPDATE sqlite_master SET rootpage='x'")
        con.commit()
        con.close()
        with open(path, "rb") as f:
            data = f.read()
        self.assertEqual(sqlitedb.open_db(data).read_table("t")["rows"], [])
        for size in (b"\0\0", b"\0\7", b"\3\0"):
            self.assertIsNone(sqlitedb.open_db(data[:16] + size + data[18:]))

    # Older versions of SQLite answer some of these differently: for a text
    # column's DEFAULT true, one gave the number 1 and 3.45.1 gives "1".
    @unittest.skipIf(sqlite3.sqlite_version_info < (3, 45),
                     "SQLite is too old to compare defaults with")
    def test_what_rows_older_than_a_column_have_in_it(self):
        path = os.path.join(self.dir, "t.db")
        values = ("'nan'", "'inf'", "'Infinity'", "1e999", "-1e999",
                  "'1e999'", "'1_000'", "'\u0661'", "' 12 '", "'12abc'",
                  "9223372036854775808", "0x7fff", "-0x10",
                  "+5", "1e3", "1e19", "word", "true", "NULL")
        for kind in ("INTEGER", "REAL", "NUMERIC", "TEXT", "BLOB", ""):
            con = sqlite3.connect(path)
            con.execute("DROP TABLE IF EXISTS t")
            con.execute("CREATE TABLE t (a INT)")
            con.execute("INSERT INTO t VALUES (1)")
            # Versions of SQLite differ on these: see UNCONVERTED there.
            tried = [v for v in values if kind not in made.UNCONVERTED
                     or not v.lstrip("-").startswith("1e")]
            for i, v in enumerate(tried):
                con.execute("ALTER TABLE t ADD COLUMN c%d %s DEFAULT %s"
                            % (i, kind, v))
            con.commit()
            want = con.execute("SELECT * FROM t").fetchone()[1:]
            con.close()
            with open(path, "rb") as f:
                got = sqlitedb.open_db(f.read()).read_table("t")["rows"][0]
            for i, v in enumerate(tried):
                self.assertEqual(repr(got["c%d" % i]), repr(want[i]),
                                 "%s DEFAULT %s" % (kind, v))


class Wal(Folder):
    def test_changes_not_yet_in_the_file_are_read(self):
        con = self.history(wal=True)
        self.visit(con, 1)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.visit(con, 2)
        db = self.read()
        self.assertEqual([h["url"][-1] for h in browser.history(db)],
                         ["2", "1"])
        self.assertTrue(any("newer page" in f for f in db.findings))
        with open(self.path, "rb") as f:
            alone = sqlitedb.open_db(f.read())
        self.assertEqual(len(browser.history(alone)), 1)
        self.assertIn(sqlitedb.NO_WAL, alone.findings)

    def test_rows_of_pages_given_back_are_recovered(self):
        path = os.path.join(self.dir, "many.db")
        con = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(con.close)
        con.execute("PRAGMA secure_delete = 0")
        con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER, "
                    "time REAL, title TEXT, a INTEGER, b INTEGER)")
        con.execute("BEGIN")
        for n in range(2000):
            con.execute("INSERT INTO t VALUES (?,?,?,?,0,1)",
                        (n, n * 3, 6e8 + n / 8, "Title %d" % n))
        con.execute("COMMIT")
        con.execute("DELETE FROM t WHERE id >= 200")
        free = con.execute("PRAGMA freelist_count").fetchone()[0]
        self.assertGreater(free, 5)
        with open(path, "rb") as f:
            got = sqlitedb.open_db(f.read()).recover()
        found = {tuple(r["values"][1:]) for r in got["records"]
                 if len(r["values"]) == 6 and None not in r["values"][1:]}
        gone = {(n * 3, 6e8 + n / 8, "Title %d" % n, 0, 1)
                for n in range(200, 2000)}
        # Some lie where SQLite wrote again.
        self.assertGreater(len(gone & found), 0.9 * len(gone))
        self.assertEqual(got["freelist_pages"], free)

    def test_nothing_is_called_deleted_that_is_not(self):
        """What a database had at any time is kept here, and each row that is
        recovered must be one of those, and no longer there."""
        r = random.Random(4)
        words = "alpha beta gamma d\u00e9lta \u6771\u4eac login mail".split()
        path = os.path.join(self.dir, "busy.db")
        con = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(con.close)
        con.execute("PRAGMA secure_delete = 0")
        con.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, "
                    "title TEXT, visits INTEGER, last INTEGER)")
        con.execute("CREATE INDEX by_url ON urls(url)")
        there, ever, n = {}, set(), 0
        con.execute("BEGIN")
        for _step in range(4000):
            what = r.random()
            if what < 0.6 or not there:
                n += 1
                there[n] = ("https://%s.example/%s?q=%d" % (
                    r.choice(words[:3]), "/".join(r.choices(words, k=4)), n),
                    " ".join(r.choices(words, k=r.randrange(6))) or None, 1,
                    TIME + r.randrange(10 ** 12))
                con.execute("INSERT INTO urls VALUES (?,?,?,?,?)",
                            (n,) + there[n])
                ever.add((n,) + there[n])
                continue
            k = r.choice(list(there))
            if what < 0.75:
                url, title, visits, last = there[k]
                there[k] = (url, title, visits + 1, last + r.randrange(10**9))
                con.execute("UPDATE urls SET visits = ?, last = ? WHERE "
                            "id = ?", there[k][2:] + (k,))
                ever.add((k,) + there[k])
            else:
                del there[k]
                con.execute("DELETE FROM urls WHERE id = ?", (k,))
        con.execute("COMMIT")
        with open(path, "rb") as f:
            got = sqlitedb.open_db(f.read()).recover()["records"]
        rows = [x for x in got if len(x["values"]) == 5]
        index = [x for x in got if len(x["values"]) == 2]
        self.assertGreater(len(rows), 100)
        self.assertEqual(len(rows) + len(index), len(got))
        now = {(k,) + v for k, v in there.items()}
        for x in rows:
            k, values = x["rowid"], tuple(x["values"][1:])
            was = {e for e in ever if e[1:] == values}
            self.assertTrue(was, values)
            self.assertFalse(was & now, values)
            if k is not None:
                self.assertIn((k,) + values, was)
                self.assertNotIn(k, there)
            self.assertEqual(any(e[1] == values[0] for e in now),
                             "still there" in x.get("note", ""))
        for x in index:
            url, k = x["values"]
            self.assertIn((k, url), {e[:2] for e in ever})
            self.assertNotIn(k, there)

    def test_a_number_before_a_deleted_row_does_not_hide_it(self):
        path = os.path.join(self.dir, "one.db")
        con = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(con.close)
        con.execute("PRAGMA secure_delete = 0")
        con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, item INTEGER, "
                    "time REAL, title TEXT, %s)" % ", ".join(
                        "c%d INTEGER" % n for n in range(9)))
        for n in range(1, 9):       # row 8: 8 is the length of a header, too
            con.execute("INSERT INTO t VALUES (?,?,?,?,1,0,0,NULL,NULL,"
                        "0,0,0,0)", (n, n, 634783160.5 + n, "Page %d" % n))
        con.execute("DELETE FROM t WHERE id = 8")
        with open(path, "rb") as f:
            got = sqlitedb.open_db(f.read()).recover()["records"]
        self.assertIn([None, 8, 634783168.5, "Page 8", 1, 0, 0, None, None,
                       0, 0, 0, 0], [r["values"] for r in got])

    def older(self, table, rows):
        """A table's page as SQLite 3.31 and others leave it, which write
        over the first 4 bytes of a row at the start of the page's content
        when it is deleted, and then count it as unallocated: (the file,
        where the last row was)."""
        path = os.path.join(self.dir, "older.db")
        con = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(con.close)
        con.execute("PRAGMA page_size = 4096")
        con.execute(table)
        for row in rows:
            con.execute("INSERT INTO t VALUES (%s)" % ",".join(
                "?" * len(row)), row)
        with open(path, "rb") as f:
            data = bytearray(f.read())
        cells, start = struct.unpack_from(">HH", data, 4096 + 3)
        last = struct.unpack_from(">H", data, 4096 + 8 + 2 * (cells - 1))[0]
        self.assertEqual(start, last)
        before = struct.unpack_from(">H", data, 4096 + 8 + 2 * (cells - 2))[0]
        struct.pack_into(">HH", data, 4096 + 3, cells - 1, before)
        struct.pack_into(">HH", data, 4096 + last, 0, before - last)
        return data, 4096 + last

    def test_a_deleted_row_whose_start_an_older_sqlite_wrote_over(self):
        data, _at = self.older(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, url TEXT, n INTEGER)",
            [(n, "https://example.org/%d" % n, 1000 + n) for n in (1, 2, 3)])
        got = sqlitedb.open_db(bytes(data)).recover()["records"]
        self.assertEqual([(r["values"], r["source"]) for r in got],
                         [([None, "https://example.org/3", 1003],
                           "unallocated")])

    def test_a_first_text_whose_length_was_written_over_too(self):
        names = ["first", "second", "x" * 70]   # the kind of that: 2 bytes
        data, _at = self.older(
            "CREATE TABLE t (id TEXT, name TEXT, n INTEGER)",
            [("id-%d" % n, name, 1000 + n) for n, name in enumerate(names)])
        got = sqlitedb.open_db(bytes(data)).recover()["records"]
        self.assertEqual([r["values"] for r in got],
                         [["id-2", names[2], 1002]])

    def test_a_row_that_begins_with_text_is_one_there_was(self):
        """Deleted rows of a table that starts with a text, most with their
        first 4 bytes written over and some joined into one free space."""
        r = random.Random(7)
        words = "alpha beta gamma d\u00e9lta \u6771\u4eac login mail".split()
        path = os.path.join(self.dir, "text.db")
        con = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(con.close)
        con.execute("PRAGMA secure_delete = 0")
        con.execute("CREATE TABLE t (id TEXT, title TEXT, size INTEGER, "
                    "url TEXT)")
        ever, there, n = set(), [], 0
        con.execute("BEGIN")
        for _step in range(3000):
            if r.random() < 0.6 or not there:
                n += 1
                row = ("%x-%d" % (r.randrange(16 ** r.randrange(1, 12)), n),
                       " ".join(r.choices(words, k=r.randrange(6))) or None,
                       r.randrange(1 << r.randrange(1, 40)),
                       "https://%s.example/%d" % (r.choice(words[:3]), n))
                con.execute("INSERT INTO t VALUES (?,?,?,?)", row)
                ever.add(row)
                there.append(row)
            else:
                row = there.pop(r.randrange(len(there)))
                con.execute("DELETE FROM t WHERE id = ?", row[:1])
        con.execute("COMMIT")
        with open(path, "rb") as f:
            got = sqlitedb.open_db(f.read()).recover()["records"]
        self.assertGreater(len(got), 100)
        for x in got:
            self.assertIn(tuple(x["values"]), ever)
            self.assertNotIn(tuple(x["values"]), there)

    def test_a_row_whose_end_was_written_over_is_not_listed(self):
        rows = [(n, "https://example.org/%d" % n, 1000 + n)
                for n in range(1, 5)]
        table = "CREATE TABLE t (id INTEGER PRIMARY KEY, url TEXT, n INTEGER)"
        data, last = self.older(table, rows)
        # Row 3 goes the way of row 4, but is whole.
        third = struct.unpack_from(">H", data, 4096 + 8 + 4)[0]
        second = struct.unpack_from(">H", data, 4096 + 8 + 2)[0]
        struct.pack_into(">HH", data, 4096 + 3, 2, second)

        def numbers():
            got = sqlitedb.open_db(bytes(data)).recover()["records"]
            return sorted(r["values"][2] for r in got)
        self.assertEqual(numbers(), [1003, 1004])
        # A free space that begins in its last byte, up to the page's end.
        struct.pack_into(">HH", data, 4096 + second - 1, 0, 4097 - second)
        self.assertEqual(numbers(), [1004])
        self.assertLess(last - 4096, third)

    def test_rows_it_deleted_are_recovered_from_the_file(self):
        con = self.history(wal=True)
        for n in (1, 2):
            self.visit(con, n)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("PRAGMA secure_delete = on")
        con.execute("DELETE FROM urls WHERE id = 1")
        con.execute("DELETE FROM visits WHERE id = 1")
        db = self.read()
        self.assertEqual([h["url"] for h in browser.history(db)],
                         ["https://example.org/2"])
        got = [r["url"] for r in browser.recovered_urls(db)]
        self.assertEqual(got, ["https://example.org/1"])

    def test_one_for_another_database_is_not_used(self):
        con = self.history(wal=True)
        self.visit(con, 1)
        con.execute("PRAGMA wal_checkpoint(PASSIVE)")
        with open(self.path, "rb") as f:
            data = f.read()
        with open(self.path + "-wal", "rb") as f:
            wal = bytearray(f.read())
        wal[20] ^= 1
        db = sqlitedb.open_db(data, bytes(wal))
        self.assertEqual(len(browser.history(db)), 1)
        self.assertTrue(any("not used" in f for f in db.findings))


class Browser(Folder):
    def test_more_visits_than_were_once_read(self):
        con = self.history()
        con.execute("BEGIN")
        for n in range(1, 20102):
            self.visit(con, n)
        con.execute("COMMIT")
        got = browser.history(self.read())
        self.assertEqual(len(got), 20101)
        self.assertEqual(got[-1]["url"], "https://example.org/1")
        self.assertFalse([h for h in got if not h["url"]])

    def test_a_column_added_later(self):
        con = self.history()
        self.visit(con, 1)
        con.execute("ALTER TABLE visits ADD COLUMN visit_duration INTEGER "
                    "DEFAULT 0 NOT NULL")
        self.visit(con, 2)
        got = browser.history(self.read())
        self.assertEqual([h["visited_at"] for h in got],
                         [browser.chromium_time(TIME + n) for n in (2, 1)])
        self.assertEqual([h["duration_us"] for h in got], [0, 0])

    def test_firefox_cookies_say_when_they_end_in_either_unit(self):
        want = "2027-01-15T08:00:00Z"
        self.assertEqual(browser._firefox_expiry(1800000000), want)
        self.assertEqual(browser._firefox_expiry(1800000000000), want)

    def test_typed_only_when_it_was_in_the_address_bar(self):
        con = self.history()
        for n, kind in enumerate((0x32000001, 0x30000001, 0x30000007, 8), 1):
            self.visit(con, n)
            con.execute("UPDATE visits SET transition = ? WHERE id = ?",
                        (kind, n))
        self.assertEqual(
            [h["transition"] for h in browser.history(self.read())][::-1],
            ["typed", "typed (not from the address bar)", "form submit",
             "reload"])

    def test_firefox_downloads_and_kinds_of_visit(self):
        self.path = os.path.join(self.dir, "places.sqlite")
        con = sqlite3.connect(self.path)
        self.addCleanup(con.close)
        con.executescript("""
            CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT,
              title TEXT, visit_count INTEGER, last_visit_date INTEGER);
            CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,
              place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
            CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY,
              name TEXT);
            CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER,
              anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER,
              lastModified INTEGER);
            INSERT INTO moz_anno_attributes VALUES
              (1, 'downloads/destinationFileURI'), (2, 'downloads/metaData');
            INSERT INTO moz_places VALUES (1, 'http://a/x.zip', NULL, 0, 9),
              (2, 'http://a/y', NULL, 0, 9);
            INSERT INTO moz_historyvisits VALUES (1, 1, 5, 7), (2, 1, 6, 42);
            INSERT INTO moz_annos VALUES
              (1, 1, 1, 'file:///C:/Users/a/caf%C3%A9%20(1).zip',
               1800000000000000, 1800000001000000),
              (2, 1, 2, '{"state":1,"endTime":1800000002500,"fileSize":77}',
               1, 1),
              (3, 2, 1, 'file:///home/a/y%231', 1800000000000000, NULL),
              (4, 2, 2, '[broken', 1, 1)""")
        con.commit()
        db = self.read()
        self.assertEqual({h["transition"] for h in browser.history(db)
                          if h["visited_at"]} - {None}, {"download", "42"})
        first, second = browser.downloads(db)
        self.assertEqual(
            (first["target"], first["bytes"], first["state"],
             first["started_at"], first["finished_at"]),
            ("C:\\Users\\a\\caf\u00e9 (1).zip", 77, "finished",
             "2027-01-15T08:00:01Z", "2027-01-15T08:00:02.500000Z"))
        self.assertEqual((second["target"], second["bytes"], second["state"],
                          second["finished_at"]),
                         ("/home/a/y#1", None, None, None))
        self.assertEqual(browser._file_path("file://server/s/a.txt"),
                         "\\\\server\\s\\a.txt")

    def test_the_whole_way_through(self):
        con = self.history(wal=True)
        self.visit(con, 1)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.visit(con, 2)
        copy = os.path.join(self.dir, "evidence")
        shutil.copytree(os.path.join(self.dir, "Google"),
                        os.path.join(copy, "Google"))
        s = Strata(copy)
        try:
            got = s.task("browser", recover=True)
        finally:
            s.close()
        self.assertEqual(len([h for h in got["history"]
                              if not h.get("deleted")]), 2)
        self.assertTrue(any("newer page" in f for f in got["findings"]))


if __name__ == "__main__":
    unittest.main()
