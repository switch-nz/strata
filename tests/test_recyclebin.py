"""The Recycle Bin (engine/recyclebin.py), with and without a folder for each
user. Real ones are compared with other tools' in crosscheck_ez.py."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import recyclebin                                  # noqa: E402

WHEN = 132000000000000000


def note(path):
    raw = (path + "\0").encode("utf-16-le")
    return struct.pack("<QQQI", 2, 5, WHEN, len(raw) // 2) + raw


def info2(path):
    name = path.encode("latin-1").ljust(260, b"\0")
    rec = name + struct.pack("<IIQI", 1, 4, WHEN, 5)
    return struct.pack("<IIIII", 5, 0, 0, 800, 0) + \
        (rec + path.encode("utf-16-le")).ljust(800, b"\0")


class Fs(object):
    """Folders as {name: content, or a folder}."""

    def __init__(self, tree):
        self.tree = tree

    def listdir(self, node, path):
        at = self.tree
        for part in path.strip("/").split("/"):
            at = at[part] if part else at
        return [{"name": n, "is_dir": isinstance(v, dict), "inode": 1,
                 "path": path.rstrip("/") + "/" + n, "size": 5}
                for n, v in at.items()]

    def read_file(self, entry, max_bytes=None):
        at = self.tree
        for part in entry["path"].strip("/").split("/"):
            at = at[part]
        return at


def scan(tree):
    fs = Fs(tree)
    return recyclebin.scan(fs, fs.listdir, 1)


def told(out):
    return [(i["sid"], i["original_path"], bool(i.get("entry")))
            for i in out["items"]]


class Bins(unittest.TestCase):
    def test_a_folder_for_each_user(self):
        out = scan({"$Recycle.Bin": {"S-1-5-21-1": {
            "$IABC.txt": note("C:\\a.txt"), "$RABC.txt": b"hello",
            "desktop.ini": b""}}})
        self.assertEqual(told(out), [("S-1-5-21-1", "C:\\a.txt", True)])
        self.assertEqual((out["bins"], out["findings"]), (1, []))

    def test_none_on_fat_and_exfat(self):
        out = scan({"$RECYCLE.BIN": {
            "$IABC.txt": note("E:\\a.txt"), "$RABC.txt": b"hello",
            "$IDEF": note("E:\\folder"),
            "$RDEF": {"$Inner": b"", "b.txt": b""}, "desktop.ini": b""}})
        self.assertEqual(sorted(told(out), key=str), [
            (None, "E:\\a.txt", True), (None, "E:\\folder", True)])
        self.assertEqual((out["bins"], out["findings"]), (1, []))

    def test_windows_98_and_xp_on_fat(self):
        out = scan({"RECYCLED": {"INFO2": info2("E:\\old.txt"),
                                 "De1.txt": b"hello", "De2": {"x": b""}}})
        self.assertEqual(told(out), [(None, "E:\\old.txt", False)])
        self.assertEqual(out["bins"], 1)

    def test_an_empty_bin(self):
        self.assertEqual(scan({"$Recycle.Bin": {"S-1-5-18": {}}})["items"], [])
        self.assertEqual(scan({"RECYCLED": {}})["items"], [])


if __name__ == "__main__":
    unittest.main()
