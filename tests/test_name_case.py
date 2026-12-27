"""Names that differ only in the case of their letters are two files on Linux,
and one on Windows."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import server                                       # noqa: E402


class Fs:
    root_node = 2

    def __init__(self, name, tree):
        self.name, self.tree = name, tree

    def listdir(self, node, path="/"):
        return [dict({"name": n, "inode": i, "is_dir": i in self.tree,
                      "size": 1, "deleted": False,
                      "path": path.rstrip("/") + "/" + n}, **more)
                for n, i, more in self.tree[node]]


class Case(unittest.TestCase):
    def path(self, fs, path):
        got = server._resolve_path(fs, path)
        return got and got["inode"]

    def test_the_name_as_it_is_comes_first(self):
        fs = Fs("ext4", {2: [("cache", 3, {}), ("Cache", 4, {})],
                         3: [("a", 5, {})], 4: [("a", 6, {})]})
        self.assertEqual(self.path(fs, "/Cache/a"), 6)
        self.assertEqual(self.path(fs, "/cache/a"), 5)
        self.assertEqual(self.path(fs, "/CACHE/a"), 5)

    def test_one_that_is_there_before_a_deleted_one(self):
        fs = Fs("NTFS", {2: [("SYSTEM", 3, {"deleted": True}),
                             ("system", 4, {})]})
        self.assertEqual(self.path(fs, "/SYSTEM"), 4)

    def beside(self, kind, names):
        fs = Fs(kind, {2: [(n, 10 + i, {}) for i, n in enumerate(names)]})
        return [e["name"] for e in server._beside(
            fs, {"name": "A.db", "path": "/A.db"}, ("-wal",))]

    def test_a_database_gets_its_own_log(self):
        self.assertEqual(self.beside("ext4", ["a.db-wal", "A.db-wal"]),
                         ["A.db-wal"])
        self.assertEqual(self.beside("ext4", ["a.db-wal"]), [])
        self.assertEqual(self.beside("NTFS", ["a.db-WAL"]), ["a.db-WAL"])


if __name__ == "__main__":
    unittest.main()
