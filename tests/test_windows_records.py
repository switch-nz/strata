"""Scheduled tasks, SRUM's names and the Windows Search index, on small
examples laid out as Windows 11 lays them out. The whole of each is compared
with Windows' own answers by tests/crosscheck_knownrecords.py."""
import hashlib
import os
import shutil
import sqlite3
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))

from crosscheck_knownartefacts import Strata                      # noqa: E402
from engine import schedtasks, sqlitedb, srum, winsearch          # noqa: E402

TASK = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Author>A</Author></RegistrationInfo>
<Triggers><CalendarTrigger><StartBoundary>2031-03-04T05:06:07</StartBoundary>
<ScheduleByDay><DaysInterval>3</DaysInterval></ScheduleByDay></CalendarTrigger>
<LogonTrigger /></Triggers>
<Principals><Principal id="Author"><UserId>S-1-5-18</UserId></Principal></Principals>
<Settings><Hidden>true</Hidden><Enabled>false</Enabled></Settings>
<Actions><Exec><Command>c:\\a.exe</Command><Arguments>/x</Arguments></Exec></Actions>
</Task>"""


def text(s):
    raw = s.encode("utf-16-le")
    return struct.pack("<I", len(raw)) + raw


def actions(command, arguments):
    return struct.pack("<H", 3) + text("Author") + struct.pack("<H", 0x6666) \
        + text("") + text(command) + text(arguments) + text("") + b"\0\0"


def record(data, **over):
    acts, whole = schedtasks.parse_actions(actions("C:\\a.exe", "/x"))
    rec = {"id": "{1}", "path": "\\T", "actions": acts,
           "actions_whole": whole, "hash": hashlib.sha256(
               data[2:]).digest(), "in_tree": True, "listed": True,
           "last_run": "2026-01-02T03:04:05Z", "last_result": 7}
    rec.update(over)
    return {"\\t": rec}


def merged(data, records):
    rows, unread = schedtasks.merge(
        [("\\T", {"path": "/Windows/System32/Tasks/T"}, data)]
        if data else [], [], records)
    return rows[0]


class Tasks(unittest.TestCase):
    data = TASK.encode("utf-16")

    def test_a_task_file(self):
        got = schedtasks.parse_xml(self.data)
        self.assertEqual((got["user"], got["hidden"], got["enabled"]),
                         ("S-1-5-18", True, False))
        self.assertEqual(got["actions"][0]["command"], "c:\\a.exe")
        self.assertEqual(len(got["triggers"]), 2)
        self.assertIn("3 days", got["triggers"][0])

    def test_what_is_not_a_task_file(self):
        for data in (b"", b"\0" * 400, b"<html></html>", self.data[:300],
                     TASK.replace("<Task ", "<!DOCTYPE x><Task ", 1)
                     .encode("utf-16")):
            self.assertIsNone(schedtasks.parse_xml(data))

    def test_nothing_is_said_of_an_ordinary_one(self):
        got = merged(self.data, record(self.data))
        self.assertEqual(got["findings"], [])
        self.assertEqual((got["last_run"], got["last_result"]),
                         ("2026-01-02T03:04:05Z", 7))

    def test_one_hidden_by_its_security_descriptor(self):
        got = merged(self.data, record(self.data, listed=False))
        self.assertIn("no security descriptor", got["findings"][0])

    def test_one_changed_after_it_was_registered(self):
        other = TASK.replace("/x", "/y").encode("utf-16")
        got = merged(other, record(self.data))
        self.assertEqual(len(got["findings"]), 2)
        self.assertIn("changed", got["findings"][0])
        self.assertIn("C:\\a.exe /x", got["findings"][1])

    def test_one_side_only(self):
        self.assertIn("no record", merged(self.data, {})["findings"][0])
        got = merged(None, record(self.data))
        self.assertIn("file is gone", got["findings"][0])
        self.assertEqual(got["summary"], "C:\\a.exe /x")
        # With no hive to look in, nothing can be said of it.
        self.assertEqual(merged(self.data, None)["findings"], [])

    def test_a_job_file(self):
        texts = b"".join(struct.pack("<H", len(t) + 1)
                         + (t + "\0").encode("utf-16-le")
                         for t in ("cmd.exe", "/c ver", "C:\\", "me", "note"))
        head = struct.pack("<HH", 0x0A00, 1) + b"\1" * 16
        tail = struct.pack("<HHHHHI", 0, 0, 60, 10, 0, 0)
        trig_at = 20 + 48 + 2 + len(texts) + 20
        body = struct.pack("<HH", 70, trig_at) + tail[:16].ljust(16, b"\0")
        data = head + body
        data += struct.pack("<III", 3, 0x41300, 0x200)
        data += struct.pack("<8H", 2026, 2, 3, 24, 5, 6, 7, 8)
        data = data.ljust(70, b"\0") + texts + b"\0" * 20
        data += struct.pack("<H", 1) + struct.pack(
            "<10H4I3H", 48, 0, 2026, 1, 2, 0, 0, 0, 4, 5, 0, 0, 0, 2, 1, 4,
            0) + b"\0" * 10
        got = schedtasks.parse_job(data)
        self.assertEqual(got["actions"][0]["arguments"], "/c ver")
        self.assertEqual(got["last_run_local"], "2026-02-24T05:06:07.008000")
        self.assertTrue(got["hidden"])
        self.assertIn("Tuesday", got["triggers"][0])
        self.assertIsNone(schedtasks.parse_job(data[:60]))

    def test_actions_cut_short_are_not_trusted(self):
        raw = actions("C:\\a.exe", "/x")
        for n in range(2, len(raw) - 2):
            acts, whole = schedtasks.parse_actions(raw[:n])
            self.assertFalse(whole and acts, n)


class Srum(unittest.TestCase):
    def test_how_a_program_is_named(self):
        got = srum.program("\\Device\\HarddiskVolume4\\a\\b.exe\0")
        self.assertEqual(got["program"], "b.exe")
        got = srum.program("svchost.exe!2026/01/02:03:04:05!1a2B![Dnscache]")
        self.assertEqual((got["program"], got["linked"], got["services"]),
                         ("svchost.exe", "2026-01-02T03:04:05Z",
                          "[Dnscache]"))
        self.assertEqual(srum.program("")["program"], "(not named)")

    def test_a_user(self):
        raw = bytes([1, 2]) + (5).to_bytes(6, "big") + struct.pack(
            "<II", 32, 544)
        self.assertEqual(srum.sid_text(raw), "S-1-5-32-544")
        self.assertIsNone(srum.sid_text(raw[:-1]))


class SrumTables(unittest.TestCase):
    """The tables as an open ESE database gives them."""

    def read(self, ids, **tables):
        tables = {getattr(srum, k): v for k, v in tables.items()}
        tables[srum.IDS] = [
            {"IdType": 3 if isinstance(b, bytes) else 0, "IdIndex": i,
             "IdBlob": b if isinstance(b, bytes) else b.encode("utf-16-le")}
            for i, b in ids.items()]

        class Db:
            findings = []

            def catalog(self):
                return {"tables": [{"name": n} for n in tables]}

            def table(self, name):
                return {"name": name}

            def rows(self, table, limit=None):
                return {"rows": tables[table["name"]]}

        with mock.patch.object(srum.esedb, "open_db", lambda data: Db()):
            return srum.read(b"")

    SYSTEM = bytes([1, 1]) + (5).to_bytes(6, "big") + struct.pack("<I", 18)
    T = "2026-01-02T03:04:05Z"

    def test_a_short_run_is_put_with_the_program_of_that_name(self):
        ids = {1: self.SYSTEM, 2: "\\Device\\V4\\Tools\\A.exe",
               3: "a.exe!2026/01/01:00:00:00!0!",
               4: "\\Device\\V4\\one\\b.exe", 5: "\\Device\\V4\\two\\b.exe",
               6: "b.exe!2026/01/01:00:00:00!0!"}
        row = {"UserId": 1, "TimeStamp": self.T}
        got = self.read(
            ids, NETWORK=[dict(row, AppId=2, BytesSent=5, BytesRecvd=6)],
            TIMELINE=[dict(row, AppId=3, EndTime=134000000000000000,
                           InFocusS=60), dict(row, AppId=6, EndTime=0)])
        a = [p for p in got["programs"] if p["program"].lower() == "a.exe"]
        self.assertEqual(len(a), 1)
        self.assertEqual((a[0]["path"], a[0]["sent"], a[0]["focus_seconds"],
                          a[0]["user"]),
                         ("\\Device\\V4\\Tools\\A.exe", 5, 60, "SYSTEM"))
        self.assertTrue(a[0]["ran_last"].startswith("2025-08-18T14:13:20"))
        # Two programs have the other name, so it is not said which it was.
        b = [p for p in got["programs"] if p["program"] == "b.exe"]
        self.assertEqual([p.get("path") for p in b], [None])

    def test_the_total_of_a_card_is_not_a_program(self):
        got = self.read({1: self.SYSTEM, 2: "x.exe", 7: ""}, NETWORK=[
            {"UserId": 1, "AppId": 2, "TimeStamp": self.T, "BytesSent": 5},
            {"UserId": 9, "AppId": 7, "TimeStamp": self.T, "BytesSent": 8}])
        self.assertEqual([p["program"] for p in got["programs"]], ["x.exe"])
        self.assertEqual([r["sent"] for r in got["network"]
                          if r.get("total")], [8])

    def test_another_database_is_said_not_to_be_srum(self):
        class Db:
            findings = []
            catalog = staticmethod(lambda: {"tables": []})
            table = staticmethod(lambda name: None)
        with mock.patch.object(srum.esedb, "open_db", lambda data: Db()):
            self.assertIn("not SRUM", srum.read(b"")["findings"][0])


class Search(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        where = os.path.join(self.dir, "ProgramData", "Microsoft", "Search",
                             "Data", "Applications", "Windows")
        os.makedirs(where)
        os.makedirs(os.path.join(self.dir, "Users", "a"))
        with open(os.path.join(self.dir, "Users", "a", "Kept 1%.txt"),
                  "w") as f:
            f.write("x")
        self.path = os.path.join(where, "Windows.db")
        con = sqlite3.connect(self.path)
        con.execute("CREATE TABLE SystemIndex_1_PropertyStore_Metadata("
                    "Id INTEGER PRIMARY KEY, Name TEXT)")
        con.execute("CREATE TABLE SystemIndex_1_PropertyStore(WorkId INTEGER,"
                    " ColumnId INTEGER, Value, PRIMARY KEY(WorkId, ColumnId))"
                    " WITHOUT ROWID")
        names = ["System.ItemUrl", "System.Size", "System.Search.GatherTime",
                 "System.Kind", "System.Search.AutoSummary", "System.Other"]
        con.executemany("INSERT INTO SystemIndex_1_PropertyStore_Metadata "
                        "VALUES (?, ?)", list(enumerate(names, 1)))
        for n, url in enumerate((
                "file:C:/Users/a/Kept 1%.txt", "file:C:/Users/a/Gone.txt",
                "file:D:/Elsewhere/x.txt", "winrt://note/1"), 1):
            con.executemany(
                "INSERT INTO SystemIndex_1_PropertyStore VALUES (?, ?, ?)",
                [(n, 1, url), (n, 2, struct.pack("<Q", 5000 + n)),
                 (n, 3, struct.pack("<Q", 134000000000000000 + n)),
                 (n, 4, "document\0text\0".encode("utf-16-le")),
                 (n, 5, "words " * 1000), (n, 6, "not shown")])
        con.commit()
        con.close()

    def test_an_index(self):
        with open(self.path, "rb") as f:
            got = winsearch.read(sqlitedb.open_db(f.read()))
        x = got["items"][0]
        self.assertEqual((x["path"], x["size"], x["kind"]),
                         ("C:\\Users\\a\\Kept 1%.txt", 5001,
                          "document; text"))
        self.assertTrue(x["indexed"].startswith("2025-08-18T14:13:20"))
        self.assertLess(len(x["summary"]), 2100)

    def test_which_items_are_gone(self):
        s = Strata(self.dir)
        try:
            got = s.task("winsearch")
        finally:
            s.close()
        by = {x["url"]: x for x in got["items"]}
        self.assertEqual([u for u, x in by.items() if x.get("gone")],
                         ["file:C:/Users/a/Gone.txt"])
        # Another drive is not judged.
        self.assertIsNone(by["file:D:/Elsewhere/x.txt"].get("entry"))
        self.assertTrue(by["file:C:/Users/a/Kept 1%.txt"]["entry"])
        self.assertEqual(got["gone"], 1)

    def test_odd_addresses_are_not_judged(self):
        items = [{"path": winsearch.path_of(u)} for u in (
            "file:C:foo", "file:C:", "file:C:/", "file:", "file:///", "x",
            "file:C://", "file://server/share/a.txt", None, 5)]
        for paths in ({"/users", "/users/a"}, set(), {""}):
            self.assertEqual(winsearch.mark_gone(items, paths), 0)
        self.assertFalse([x for x in items if x.get("gone")])

    def test_another_database_is_not_an_index(self):
        con = sqlite3.connect(self.path)
        con.execute("DROP TABLE SystemIndex_1_PropertyStore")
        con.commit()
        con.close()
        with open(self.path, "rb") as f:
            self.assertIsNone(winsearch.read(sqlitedb.open_db(f.read())))


if __name__ == "__main__":
    unittest.main()
