"""Creating a case writes its schema as one transaction (engine.casedb).

Each CREATE run on its own is a separate commit with its own flush to disk.
On Windows a flush can take a large fraction of a second, so a new case
with well over a hundred of them took tens of seconds, and the API tests
that create cases timed out. These tests hold the number of commits down
and check that a schema which fails part way leaves nothing behind.
"""
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import casedb                                         # noqa: E402


class OneTransaction(unittest.TestCase):

    def test_a_schema_is_one_commit(self):
        conn = sqlite3.connect(":memory:")
        seen = []
        conn.set_trace_callback(seen.append)
        casedb._run_schema(conn, casedb.SCHEMA)
        commits = [s for s in seen if s.strip().upper().startswith("COMMIT")]
        self.assertEqual(len(commits), 1, commits)
        self.assertFalse(conn.in_transaction)
        tables = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()
        self.assertGreater(tables[0], 10)

    def test_a_failing_schema_leaves_nothing(self):
        conn = sqlite3.connect(":memory:")
        with self.assertRaises(sqlite3.Error):
            casedb._run_schema(conn, "CREATE TABLE a (x);\nNOT SQL;")
        self.assertFalse(conn.in_transaction)
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name='a'").fetchone())

    def test_a_new_case_opens_and_reopens(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "case")
        case = casedb.Case(path, name="n", examiner="A")
        self.assertEqual(case.get("name"), "n")
        case.close()
        case = casedb.Case(path, examiner="A")
        self.addCleanup(case.close)
        self.assertEqual(case.get("created_by"), "A")


if __name__ == "__main__":
    unittest.main()
