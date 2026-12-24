"""The log of a ZFS pool that lost power, on small pools made in memory. Real
ones, and what Linux made of them, are in crosscheck_knownzfs.py."""

import unittest

import imagebuild_zfs as build
from imagebuild_zfs import entry, made, put
from engine import volume
from test_fs_zfs import mount, named


def child(log, **how):
    """The dataset with a log: (file system, {name: entry}, deleted)."""
    fs = mount(build.build(state=0, log=log, **how))
    rows = fs.listdir(named(fs)["child"]["inode"])
    return fs, {e["name"]: e for e in rows if not e["deleted"]}, \
        [e for e in rows if e["deleted"]]


class EveryKind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fs, cls.now, cls.gone = child(True)

    def note(self, name):
        return self.fs.stat(self.now[name])["note"]

    def test_names(self):
        self.assertEqual({n: (e["number"], e["type"], e["links"])
                          for n, e in self.now.items()}, {
            "second": (50, "file", 2), "sub": (51, "dir", 2),
            "brief": (52, "file", 1), "way": (53, "symlink", 1),
            "renamed": (40, "file", 1)})
        self.assertEqual({n: e["number"] for n, e in named(
            self.fs, self.now["sub"]["inode"]).items()},
            {"moved": 50, "below": 55})

    def test_content(self):
        read = self.fs.read_file
        far = b"far".ljust(4096, b".")
        self.assertEqual(read(self.now["second"]),
                         b"first".ljust(4096, b"\0") + far)
        # A hole, a block the log points to with a part cleared, and the end.
        self.assertEqual(read(self.now["brief"]),
                         bytes(4096) + far[:4] + bytes(100) + far[104:])
        self.assertEqual(read(self.now["renamed"]), b"cHild")
        self.assertEqual(read(self.now["way"]), b"sub/below")

    def test_attributes(self):
        e = self.now["second"]
        self.assertEqual((e["mode"], e["uid"], e["gid"]),
                         ("-rw-------", 7, 1001))
        self.assertEqual((e["created"], e["modified"]),
                         ("2023-11-14T22:13:25Z", None))
        for name, want in (("second", {"user.b": "dHdv"}),
                           ("renamed", {"user.old": "d2F5"})):
            info = self.fs.stat(self.now[name])
            self.assertEqual({a["name"]: a["value"]
                              for a in info["xattrs"]}, want)

    def test_what_is_said(self):
        self.assertIn("renamed from in-child.txt", self.note("renamed"))
        self.assertIn("times are those from before", self.note("renamed"))
        self.assertIn("1 bytes of its content", self.note("renamed"))
        self.assertIn("only in the pool's log", self.note("second"))
        self.assertNotIn("last written", self.note("way"))
        self.assertEqual(self.fs.stat(self.now["second"]).get("runs", []),
                         [])

    def test_deleted_in_the_log(self):
        self.assertEqual({e["name"]: e["type"] for e in self.gone},
                         {"brief": "file", "gone": "dir"})
        e = next(e for e in self.gone if e["name"] == "brief")
        self.assertEqual(self.fs.read_file(e), b"was here")
        self.assertIn("Only the pool's log", self.fs.stat(e)["recovery"])


class Ends(unittest.TestCase):
    def test_several_blocks(self):
        fs, now, _ = child([[made(50, b"a")], [put(50, 0, b"one")],
                            [put(50, 1, b"two")]])
        self.assertEqual(fs.read_file(now["a"]), b"otwo")

    def test_a_block_that_is_not_whole(self):
        rows = [[made(50, b"a")], [put(50, 0, b"this one")], [made(51, b"b")]]
        data = build.build(state=0, log=rows)
        at = data.index(b"this one")
        data = data[:at] + b"T" + data[at + 1:]
        fs = mount(data)
        now = named(fs, named(fs)["child"]["inode"])
        self.assertEqual(sorted(now), ["a", "in-child.txt"])
        self.assertEqual(now["a"]["size"], 0)

    def test_what_the_pool_has_already(self):
        fs, now, _ = child([[entry(5, 34, b"in-child.txt\0", txg=build.TXG),
                             made(50, b"a")]])
        self.assertEqual(sorted(now), ["a", "in-child.txt"])

    def test_a_kind_that_is_not_known(self):
        fs, now, _ = child([[made(50, b"a"), entry(77, 1), made(51, b"b")]])
        self.assertEqual(sorted(now), ["a", "in-child.txt"])
        self.assertIn("tank/child", fs.waiting())

    def test_records_that_cannot_be_applied(self):
        def note(fs):
            return volume.scan(fs.source)["partitions"][0]["note"]
        fs, now, _ = child([[made(50, b"a"), put(99, 0, b"no such file"),
                             entry(5, 34, b"no such name\0")]])
        self.assertEqual(sorted(now), ["a", "in-child.txt"])
        info = fs.info()
        self.assertEqual((info["log_replayed"], info["log_skipped"]),
                         ({"tank/child": 1}, {"tank/child": 2}))
        self.assertIn("(1 item)", note(fs))
        self.assertIn("skipped: 2 in tank/child.", note(fs))
        # Also when there is nothing else in the log.
        fs, _, _ = child([[put(99, 0, b"no such file")]])
        self.assertIn("skipped: 1 in tank/child.", note(fs))
        self.assertIs(fs.clean(), False)
        fs, _, _ = child([[made(50, b"a")]])
        self.assertEqual(fs.info()["log_skipped"], {})
        self.assertNotIn("skipped", note(fs))

    def test_the_other_system(self):
        """FreeBSD has other numbers for what a record sets."""
        fs, now, _ = child([[made(50, b"a"), entry(
            11, 50, 0x82, 0o640, 0, 0, 3, 0, 0, 0, 0)]])
        self.assertEqual((now["a"]["mode"], now["a"]["size"]),
                         ("-rw-r-----", 3))
        # What only some systems have: the time of creation, and flags.
        words = 3 | 0x101 << 32, 0, 0x100, 5, 0, 0, 0, 0, 0
        fs, now, _ = child([[made(50, b"a"), entry(
            11, 50, 0x10300, 0, 0, 0, 0, 5, 0, 5, 0, *words)]])
        self.assertEqual({now["a"][k] for k in (
            "created", "modified", "accessed")}, {"1970-01-01T00:00:05Z"})
        note = fs.stat(now["a"])["note"]
        self.assertIn("its time of creation was set", note)
        self.assertIn("its flags were changed", note)

    def test_deleted_from_the_pool(self):
        fs, now, gone = child([[entry(5, 34, b"in-child.txt\0"),
                                made(50, b"in-child.txt")]])
        self.assertEqual(now["in-child.txt"]["number"], 50)
        self.assertEqual([(e["name"], fs.read_file(e)) for e in gone],
                         [("in-child.txt", b"child")])


if __name__ == "__main__":
    unittest.main()
