"""What Strata says around its results: that nothing in it is untrue, or surer
than the evidence allows."""

import os
import struct
import sys
import unittest
import uuid
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ext4                                         # noqa: E402
import imagebuild_ntfs                                         # noqa: E402
import test_recyclebin as bins                                 # noqa: E402
import test_unread as listed                                   # noqa: E402
import test_whole_volume_unlock as whole                       # noqa: E402
from engine import (autostart, browser, filetype, lnk, recyclebin,  # noqa: E402
                    reglog, server, sqlitedb, triagelists, unread)
from engine.fs import ntfs, reused                             # noqa: E402


def setUpModule():
    whole.setUpModule()


class Bin(unittest.TestCase):
    BIN = {"S-1-5-21-1": {"$IABC.txt": bins.note("C:\\Users\\a.txt")}}

    def scan(self, tree, find=True):
        fs = bins.Fs(tree)

        def at(path):
            return server._resolve_path(Paths(tree), path)
        return recyclebin.scan(fs, fs.listdir, 1, find=at if find else None)

    def test_a_file_put_back_is_not_said_to_be_gone(self):
        out = self.scan({"$Recycle.Bin": self.BIN,
                         "users": {"A.txt": b"hello"}})
        self.assertEqual(out["items"][0]["now_at"], "/users/A.txt")
        self.assertIn("at its old path now: /users/A.txt", out["findings"][0])
        row, = triagelists.Reading("recyclebin", out).rows()
        self.assertIn("something is at the old path", row.values["missing"])

    def test_nothing_there(self):
        out = self.scan({"$Recycle.Bin": self.BIN, "Users": {}})
        self.assertNotIn("now_at", out["items"][0])
        self.assertIn("nothing is at its old path", out["findings"][0])

    def test_not_looked_for(self):
        out = self.scan({"$Recycle.Bin": self.BIN}, find=False)
        self.assertNotIn("old path", out["findings"][0])
        for said in out["findings"]:
            self.assertNotIn("survive", said)


class Paths(bins.Fs):
    """Listed by path alone, as the server's lookup asks for it."""
    name = "NTFS"

    def listdir(self, node, path="/"):
        return super().listdir(node, path)


class FromDeletedFiles(unittest.TestCase):
    """Rows that were read from a deleted file stand apart and say so."""

    def test_each_list(self):
        gone, here = {"deleted": True}, {"deleted": False}
        for kind, got in (
                ("lnk", lambda e: {"items": [{"target_path": "a",
                                              "entry": e}]}),
                ("lnk", lambda e: {"jumplists": [{
                    "kind": "automatic", "entry": e,
                    "entries": [{"path": "a"}]}]}),
                ("prefetch", lambda e: {"items": [{"name": "a",
                                                   "entry": e}]}),
                ("recyclebin", lambda e: {"items": [{
                    "original_path": "a", "deleted_entry": e["deleted"]}]}),
                ("mail", lambda e: {"messages": [{"subject": "a",
                                                  "store_entry": e}]})):
            old, = triagelists.Reading(kind, got(gone)).rows()
            new, = triagelists.Reading(kind, got(here)).rows()
            self.assertEqual((old.apart(), new.apart()), (True, False), kind)
            self.assertEqual(old.values["state"], "from a deleted file", kind)
            self.assertTrue(old.kept()["deleted"] and old.deleted())
            self.assertIsNone(new.values["state"])
            # A row chosen before there was such a value is still found.
            self.assertEqual(old.key(), new.key())


class Types(unittest.TestCase):

    def test_a_program_for_several_processors_is_not_java(self):
        for count, magic in ((2, "cafebabe"), (3, "cafebabe")):
            data = bytes.fromhex(magic) + struct.pack(">I", count) + bytes(40)
            self.assertEqual(filetype.detect(data), "macho")
        java = bytes.fromhex("cafebabe") + struct.pack(">HH", 0, 52)
        self.assertEqual(filetype.detect(java + bytes(40)), "class")

    def test_a_mac_so_is_what_it_says(self):
        self.assertFalse(filetype.examine(
            bytes.fromhex("cffaedfe") + bytes(40), "_a.so")["mismatch"])

    def test_the_path_in_a_link_is_not_content(self):
        fs = mock.Mock(read_file=lambda e, n: b"../lib/picture-1.png")
        got = filetype.scan(fs, [
            {"name": "a.png", "size": 20, "type": "symlink"},
            {"name": "b.png", "size": 20, "type": "file"}])
        self.assertEqual((got["checked"], got["mismatch_count"]), (1, 1))

    def test_a_deleted_file_hides_nothing(self):
        fs = mock.Mock(read_file=lambda e, n: b"\x1f\x8b\x08" + bytes(40))
        row, = filetype.scan(fs, [{"name": "a.txt", "size": 20, "path": "/a",
                                   "deleted": True}])["mismatches"]
        self.assertEqual((row["severity"], filetype.hides(row)),
                         ("low", False))
        self.assertIn("another file's", row["why"])
        self.assertNotIn("overlooked", row["why"])

    def test_only_a_text_extension_is_said_to_be_one(self):
        rows = [dict(filetype.examine(data, name))
                for data, name in ((b"\x1f\x8b\x08" + bytes(40), "a.txt"),
                                   (b"\x1f\x8b\x08" + bytes(40), "a.pdf"))]
        self.assertEqual([r["severity"] for r in rows], ["high", "high"])
        self.assertEqual([filetype.hides(r) for r in rows], [True, False])


class Small(unittest.TestCase):

    def shortcut(self, node):
        droid = uuid.UUID(fields=(1, 2, 0x11ed, 0x80, 0, node)).bytes_le
        block = struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + \
            b"pc".ljust(16, b"\0") + droid * 4
        header = struct.pack("<I", 0x4C) + uuid.UUID(
            "00021401-0000-0000-c000-000000000046").bytes_le
        return lnk.parse(header.ljust(0x4C, b"\0") + block + bytes(4))

    def test_a_random_number_is_no_network_card(self):
        self.assertEqual(self.shortcut(0x001122334455)["mac_address"],
                         "00:11:22:33:44:55")
        self.assertIsNone(self.shortcut(0x874265A08228).get("mac_address"))

    def test_a_page_an_app_opened_was_not_typed(self):
        rows = [{"transition": "typed"}, {"transition": "link"}]
        app = browser.by_app([dict(r) for r in rows],
                             "/x/Widgets/EBWebView/Default/History")
        self.assertIn("by an app", app[0]["transition"])
        self.assertEqual(app[1]["transition"], "link")
        self.assertEqual(browser.by_app(rows, "/x/Edge/Default/History")[0]
                         ["transition"], "typed")

    def test_a_dirty_hive_is_not_said_to_be_the_older_one(self):
        self.assertNotIn("before the last", reglog.summarise({"dirty": True}))

    def test_a_row_at_the_very_end_of_a_page(self):
        db = sqlitedb.Database.__new__(sqlitedb.Database)
        self.assertIsNone(db._whole_row(b"\x05\x01", 2, 2))

    def test_the_damage_of_a_deleted_file_is_not_the_volumes(self):
        for in_use in (True, False):
            fs = ntfs.NtfsFS.__new__(ntfs.NtfsFS)
            fs.findings, fs.cluster_size = [], 512
            fs.record = lambda n: mock.Mock(in_use=in_use)
            fs._read_clusters = lambda c, n: b"\xff" * n
            fs._compression_unit(mock.Mock(record=7), 0, [1] + [None] * 15,
                                 16, 4096)
            self.assertEqual(len(fs.findings), int(in_use))


class Unread(unittest.TestCase):

    def test_what_a_linux_starts_by_itself(self):
        got = listed.found(listed.Fs(
            "etc/cron.d/backup", "etc/cron.d/.placeholder",
            "etc/systemd/system/a.service", "home/ann/.config/autostart/b"))
        self.assertEqual(got, {
            "scheduled": ["/etc/cron.d/backup"],
            "starts": ["/etc/systemd/system/a.service",
                       "/home/ann/.config/autostart/b"]})
        for path in ("/etc/cron.d/backup", "/etc/cron.daily/apt",
                     "/etc/systemd/system/x.wants/a.service",
                     "/usr/lib/systemd/system/a.timer",
                     "/var/spool/cron/crontabs/ann",
                     "/home/ann/.config/autostart/b.desktop"):
            self.assertEqual(autostart.classify(path)[0], "other", path)
        for path in ("/etc/cron.d/.placeholder", "/etc/hosts",
                     "/usr/share/systemd/a.service"):
            self.assertIsNone(autostart.classify(path), path)

    def test_what_a_mac_keeps(self):
        tcc = "Library/Application Support/com.apple.TCC/TCC.db"
        fs = listed.Fs("private/var/log/asl/a.asl", tcc,
                       "private/var/db/locationd/clients.plist",
                       "Users/ann/" + tcc, "Users/ann/.Trash/.DS_Store")
        self.assertEqual({x["kind"]: x["paths"] for x in unread.mac(fs, 2)}, {
            "signins": ["/private/var/log/asl/a.asl"],
            "privacy": ["/" + tcc, "/Users/ann/" + tcc],
            "location": ["/private/var/db/locationd/clients.plist"]})
        self.assertEqual(unread.mac(listed.Fs("photos/a.jpg"), 2), [])


class Taken(object):
    """A volume whose deleted files have all lost their space."""
    name = "HFS+"
    GONE = ("A.EXE-0A1B2C3D.pf", "a.lnk", "letters", "x/Local Storage/1.ldb")

    def listdir(self, node, path="/"):
        return [{"name": n.rpartition("/")[2], "path": "/" + n,
                 "is_dir": False, "size": 99, "cnid": 20 + i, "deleted": True}
                for i, n in enumerate(self.GONE)]

    def read_file(self, entry, max_bytes=None):
        raise reused.AnothersContent("/b")


class InACase(unittest.TestCase):

    def open(self, data=None):
        t = whole.WholeVolume("task")
        t.data = data or imagebuild_ext4.build_ext4()
        t.open()
        self.addCleanup(t.doCleanups)
        return t

    def test_what_was_left_out_on_purpose_is_not_unreadable(self):
        t = self.open()
        with mock.patch.object(server.Session, "fs",
                               lambda self, part, **kw: Taken()), \
                mock.patch.object(server.Session, "fs_at",
                                  lambda self, part, **kw: Taken()):
            mail = t.task("/api/mail", {"part": 0})
            self.assertEqual(len(mail["findings"]), 1)
            self.assertIn("4 deleted file(s) were left out",
                          mail["findings"][0])
            got = t.task("/api/prefetch", {"part": 0})
            self.assertEqual((got["failed"], got["reused"]), (0, 1))
            got = t.task("/api/leveldb", {"part": 0})
            self.assertEqual((got["unreadable"], got["reused"]), (0, 1))
            got = t.task("/api/hash", {"part": 0})
            self.assertEqual((got["failed"], got["reused"]), (0, 4))
            got = t.task("/api/search/files", {
                "part": 0, "terms": ["x"], "content": True})
            self.assertEqual((got["unreadable"], got["reused"]), (0, 4))
            stat = t.c.call("GET", "/api/lnk?part=0")[1]["stat"]
            self.assertEqual((stat["empty"], stat["reused"]), (0, 1))

    def test_a_list_that_stops_is_in_the_log(self):
        t = self.open()
        with mock.patch.object(server.browser_mod, "is_internet_explorer",
                               side_effect=IndexError("out of range")):
            _, task = t.c.call("POST", "/api/browser", {"part": 0})
            for _ in range(400):
                r = t.c.call("GET", "/api/task?id=" + task["id"])[1]
                if r["state"] != "running":
                    break
                whole.time.sleep(0.025)
        self.assertEqual(r["state"], "error")
        rows = t.c.call("GET", "/api/audit")[1]["entries"]
        self.assertTrue([a for a in rows if a["action"] == "list.failed"])

    def test_the_journal_that_was_read_is_not_called_unread(self):
        s = server.Session()
        self.addCleanup(s.close_case)
        t = self.open(imagebuild_ntfs.build_ntfs())
        s.open(os.path.join(t.dir, "volume.raw"),
               os.path.join(t.dir, "second"))
        s.usn[0] = {"part": 0, "records": [{"reasons": ["deleted"]}],
                    "stats": {"records": 1}}
        found = [f for f in server._triage(s)["findings"]
                 if f["kind"] == "usn"]
        self.assertEqual([f.get("not_run") for f in found], [None])

    def test_a_disk_without_windows_is_not_said_to_have_hives(self):
        s = server.Session()
        self.addCleanup(s.close_case)
        t = self.open()
        s.open(os.path.join(t.dir, "volume.raw"),
               os.path.join(t.dir, "second"))
        found = [f for f in server._triage(s)["findings"]
                 if f["kind"] == "registry"]
        self.assertIn("does not show that Windows is here",
                      found[0]["detail"])

    def test_the_report_names_the_list_until_it_is_made(self):
        s = server.Session()
        self.addCleanup(s.close_case)
        t = self.open()
        s.open(os.path.join(t.dir, "volume.raw"),
               os.path.join(t.dir, "second"))
        s.note_failed("browser", 0, "IndexError: x", s.active_id)
        self.assertIn("Lists that could not be made",
                      server._render_report(s))
        s.note_failed("browser", 0, "", s.active_id)
        self.assertNotIn("Lists that could not be made",
                         server._render_report(s))


if __name__ == "__main__":
    unittest.main()
