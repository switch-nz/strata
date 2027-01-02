"""A case is closed while it is still being used: nothing is lost by it, and
the program stays up."""

import os
import sqlite3
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import casedb, server                                  # noqa: E402


class Closing(unittest.TestCase):

    def connection(self):
        conn = casedb._connect_shared(":memory:")
        conn.execute("CREATE TABLE t (n)")
        conn.executemany("INSERT INTO t VALUES (?)", [(n,) for n in range(9)])
        conn.commit()
        return conn

    def closes_only_after(self, ask):
        """`ask` is given a connection and calls slow() on it: the close must
        wait until it is through."""
        conn, asked = self.connection(), threading.Event()
        go_on = threading.Event()

        def slow(n):
            if n:                       # the first row is not held up
                asked.set()
                go_on.wait(10)
            return n
        conn.create_function("slow", 1, slow)
        asker = threading.Thread(target=ask, args=(conn,))
        asker.start()
        self.assertTrue(asked.wait(10))
        closer = threading.Thread(target=conn.close)
        closer.start()
        closer.join(0.3)
        self.assertTrue(closer.is_alive())
        go_on.set()
        asker.join(10)
        closer.join(10)
        self.assertFalse(closer.is_alive())
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    def test_a_close_waits_for_the_question_being_asked(self):
        self.closes_only_after(lambda c: c.execute("SELECT slow(5)"))

    def test_a_close_waits_for_the_row_being_read(self):
        def rows(conn):
            try:
                for _row in conn.execute("SELECT slow(n) FROM t"):
                    pass
            except sqlite3.ProgrammingError:
                pass                    # closed between two rows
        self.closes_only_after(rows)
        self.closes_only_after(
            lambda c: c.execute("SELECT slow(n) FROM t").fetchall())

    def test_rows_asked_for_after_the_close_are_refused(self):
        conn = self.connection()
        rows = conn.execute("SELECT n FROM t")
        self.assertEqual(next(rows)[0], 0)
        conn.close()
        for ask in (rows.fetchone, rows.fetchall, lambda: next(rows)):
            with self.assertRaises(sqlite3.ProgrammingError):
                ask()

    def test_a_task_runs_until_its_list_is_kept(self):
        session = server.Session()
        seen = []
        session.keep_artefact = lambda *a: seen.append(
            len(session.running_tasks()))
        session.note_damage = lambda: seen.append(
            len(session.running_tasks()))
        task = session.start_task("lnk", lambda progress: {"rows": []},
                                  keep=("lnk", 0))
        for _ in range(500):
            if task["state"] != "running":
                break
            time.sleep(0.01)
        self.assertEqual(task["state"], "done", task)
        self.assertEqual(seen, [1, 1])


if __name__ == "__main__":
    unittest.main()
