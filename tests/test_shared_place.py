"""FAT and exFAT: a deleted file and the one that has its place now are two
files, for hashes, tags and whatever else a case keeps about them."""

import json
import os
import struct
import sys
import tempfile
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
os.environ.setdefault("STRATA_CONFIG_DIR",
                      tempfile.mkdtemp(prefix="strata-cfg-"))

import hashlib                                                   # noqa: E402
import imagebuild_fat as build                                   # noqa: E402
from engine import nodes, server                                 # noqa: E402
from engine.fs import fat                                        # noqa: E402
from test_fs_fat import BytesImage                               # noqa: E402
from test_index_api import Api                              # noqa: E402


def volume():
    """HELLO.TXT's cluster was a deleted file's before, which was longer: its
    second cluster is still free, so what is there is shown with a warning."""
    data = bytearray(build.build_fat(16))
    fs = fat.FatFS(BytesImage(bytes(data)))
    listed = {e["name"]: e for e in fs.listdir(0)}
    hello, over = listed["HELLO.TXT"], listed["_ELETED.TXT"]
    start = over["start_cluster"]
    struct.pack_into("<H", data, hello["entry_offset"] + 26, start)
    for n in range(fs.num_fats):
        at = (fs.reserved_sectors + n * fs.fat_size) * fs.bytes_per_sector
        struct.pack_into("<H", data, at + 2 * start, 0xFFFF)
    at = fs.cluster_offset(start)
    data[at:at + over["size"]] = b"plain text".ljust(over["size"], b".")
    data[over["entry_offset"]:over["entry_offset"] + 32] = build.short_entry(
        b"\xE5AST    TXT", 0x20, start, over["size"])
    return bytes(data)


class SharedPlace(Api):

    def volume(self):
        return volume()

    def setUp(self):
        super().setUp()
        self.part = next(
            p["offset"] for p in self.call("state")[1]["volumes"]["partitions"]
            if (p.get("detected") or "").startswith("FAT"))
        got = self.call("dir?part=%d" % self.part)[1]["entries"]
        self.now, self.gone = (next(e for e in got if e["name"] == n)
                               for n in ("HELLO.TXT", "_AST.TXT"))
        self.assertEqual(self.now["start_cluster"], self.gone["start_cluster"])

    def run_task(self, path, body):
        code, t = self.call(path, body)
        self.assertEqual(code, 200, t)
        while t.get("state") == "running" or "result" not in t:
            t = self.call("task?id=" + t["id"])[1]
            self.assertNotEqual(t["state"], "failed", t)
        return t["result"]

    def content(self, entry):
        return self.call("file?" + urllib.parse.urlencode({
            "part": self.part, "entry": json.dumps(entry)}), raw=True)[1]

    def test_neither_replaces_the_other_when_exported(self):
        with tempfile.TemporaryDirectory() as out:
            paths = []
            # The name both had, and one of them exported once more.
            for e in (self.now, self.gone, self.now):
                code, got = self.call("export/file", {
                    "part": self.part, "dir": out,
                    "entry": dict(e, path="/HELLO.TXT")})
                self.assertEqual(code, 200, got)
                paths.append(os.path.relpath(got["path"], out))
                with open(got["path"], "rb") as f:
                    self.assertEqual(hashlib.sha256(f.read()).hexdigest(),
                                     got["sha256"])
            self.assertEqual(paths, ["HELLO.TXT", "HELLO (2).TXT",
                                     "HELLO.TXT"])
            self.assertEqual(sorted(os.listdir(out)), [
                "HELLO (2).TXT", "HELLO.TXT", "manifest.csv"])

    def test_each_has_its_own_hash(self):
        self.run_task("hash", {"part": self.part, "scope": "all"})
        kept = {h["path"]: h for h in self.call("hashes")[1]["items"]}
        shown = self.call("hashmap?part=%d" % self.part)[1]["map"]
        for e in (self.now, self.gone):
            want = hashlib.sha256(self.content(e).encode()).hexdigest()
            row = kept[e["path"]]
            self.assertEqual((row["sha256"], row["size"], row["read_bytes"]),
                             (want, e["size"], e["size"]))
            self.assertEqual(nodes.lookup(shown, e)["sha256"], want)
            stat = self.call("stat?" + urllib.parse.urlencode({
                "part": self.part, "entry": json.dumps(e)}))[1]
            self.assertEqual(stat["hashes"]["sha256"], want)
        self.assertNotEqual(kept[self.now["path"]]["sha256"],
                            kept[self.gone["path"]]["sha256"])

    def test_each_has_its_own_tag_and_opens_as_itself(self):
        for e in (self.now, self.gone):
            self.call("tag", {"part": self.part, "tag": "look", "item": e})
        rows = self.call("tags")[1]["items"]
        self.assertEqual({r["path"] for r in rows},
                         {self.now["path"], self.gone["path"]})
        for row in rows:
            got = self.call("entry?" + urllib.parse.urlencode({
                "part": self.part, "kept": json.dumps(row)}))[1]["entry"]
            self.assertEqual(got, self.now if row["path"] == self.now["path"]
                             else self.gone)


class Keys(unittest.TestCase):

    def test_older_cases(self):
        now = {"path": "/a", "start_cluster": 5, "id": "0:64"}
        gone = dict(now, deleted=True, id="0:96")
        old = {"5": {"path": "/a", "deleted": 0, "md5": "x"}}
        self.assertIs(nodes.lookup(old, now), old["5"])
        self.assertIsNone(nodes.lookup(old, gone))
        self.assertIsNone(nodes.lookup(old, dict(now, path="/b")))

    def test_other_file_systems_keep_their_handle(self):
        for key in ("mft", "inode", "oid", "cnid"):
            self.assertEqual(nodes.node_key({key: 7, "id": "x"}), "7")


if __name__ == "__main__":
    unittest.main()
