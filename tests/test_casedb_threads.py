"""Requests are answered at the same moment, and all read one case."""

import os
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import casedb                                         # noqa: E402


def together(*jobs):
    """Run the jobs at once; what any of them raised."""
    raised = []

    def run(job):
        try:
            job()
        except Exception as exc:
            raised.append(repr(exc))

    threads = [threading.Thread(target=run, args=(job,)) for job in jobs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return raised


class ReadAtOnce(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.case = casedb.Case(os.path.join(self.tmp, "case.strata"),
                                name="t", examiner="ci")
        self.addCleanup(self.case.close)

    def test_a_list_is_whole(self):
        for n in range(6):
            self.case.db.execute(
                "INSERT INTO type_mismatches (evidence_id, part, node, path, "
                "name, severity, found_at) VALUES (?,0,?,?,'n','high','x')",
                (n % 2 + 1, str(n), "/p%d" % (n // 2)))
        self.case.db.commit()
        want = [m["id"] for m in self.case.type_mismatches()]
        self.assertEqual(len(want), 6)
        wrong = []

        def read():
            for _ in range(500):
                got = [m["id"] for m in self.case.type_mismatches()]
                if got != want:
                    wrong.append(got)

        self.assertEqual(together(read, read, read, read), [])
        self.assertEqual(wrong, [])

    def test_the_audit_log_holds_while_values_are_read(self):
        for n in range(50):
            self.case.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)",
                                 ("k%d" % n, "v%d" % n))
        self.case.db.commit()
        wrong = []

        def read():
            for n in range(4000):
                got = self.case.get("k%d" % (n % 50))
                if got != "v%d" % (n % 50):
                    wrong.append((n % 50, got))

        def write():
            for n in range(150):
                self.case.log("test", {"n": n})

        self.assertEqual(together(read, read, write), [])
        self.assertEqual(wrong, [])
        self.assertTrue(self.case.verify_audit()["intact"])


if __name__ == "__main__":
    unittest.main()
