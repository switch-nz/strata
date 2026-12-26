"""Changes that wait in the journal of an HFS+ volume (engine/fs/hfsjournal.py),
on built volumes. crosscheck_macos.py copies real ones while macOS uses them
and compares with what macOS makes of the copies."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_gpt as gpt                                 # noqa: E402
import imagebuild_hfsplus as hb                               # noqa: E402
from engine import filesearch, volume                         # noqa: E402
from engine.fs import hfsgone, hfsjournal, hfsplus            # noqa: E402
from test_hfsplus_fragmented import Mem                       # noqa: E402

OLD = b"the first text".ljust(5000, b".")
NEW = b"the later text".ljust(5000, b"!")


def image(after):
    """The volume before or after; both have the same layout. The content is
    in place in both: macOS writes only the system files to the journal."""
    name, cnid = ("new.txt", 911) if after else ("old.txt", 901)
    return hb.build(hb.journal_files() + [
        hb.Dir("Docs", [hb.File("kept.txt", b"kept", cnid=21),
                        hb.File(name, NEW, cnid=cnid)], cnid=20)])


BEFORE, AFTER = image(False), image(True)


def waiting(**how):
    return hb.with_journal(AFTER, BEFORE, **how)


def names(data):
    fs = hfsplus.HfsPlus(Mem(bytes(data)))
    folder = [e for e in fs.listdir() if e["name"] == "Docs"][0]
    return fs, sorted(e["name"] for e in fs.listdir(folder["cnid"], "/Docs"))


def note(data):
    return volume.scan(Mem(bytes(data)))["partitions"][0].get("note")


def in_parts(changed, numbers=(5, 6, 7)):
    n = max(1, len(changed) // len(numbers))
    cuts = [changed[i * n:(i + 1) * n if i + 1 < len(numbers) else None]
            for i in range(len(numbers))]
    return [(number, True, cut) for number, cut in zip(numbers, cuts)]


def spoil(data, list_no=0, inside=False, list_size=4096):
    """Damage a list's header, or the first block that follows it."""
    at = hb._named(BEFORE)[".journal"] + 512
    for _ in range(list_no):
        at += struct.unpack_from("<I", data, at + 4)[0]
    data[at + (list_size + 7 if inside else 5)] ^= 0xFF
    return data


class Volumes(unittest.TestCase):

    def check_after(self, data, transactions=1):
        fs, got = names(data)
        self.assertEqual(got, ["kept.txt", "new.txt"])
        self.assertEqual(fs.replayed["transactions"], transactions)
        self.assertFalse(fs.replayed["damaged"])
        self.assertGreater(fs.replayed["blocks"], 0)
        self.assertEqual(fs.info()["findings"], [])
        self.assertEqual(fs.info()["damage"], [])
        return fs

    def check_before(self, data):
        fs, got = names(data)
        self.assertEqual(got, ["kept.txt", "old.txt"])
        return fs


class Replay(Volumes):

    def test_the_changes_are_put_in_place(self):
        fs = self.check_after(waiting())
        e = [x for x in filesearch.collect(fs, fs.root_node)
             if x["path"] == "/Docs/new.txt"][0]
        self.assertEqual(fs.read_file(e), NEW)
        text = note(waiting())
        self.assertIn("not unmounted cleanly", text)
        self.assertIn("1 transactions", text)
        self.assertIn("as macOS does", text)

    def test_the_evidence_is_as_it_was(self):
        data = bytes(waiting())
        fs = hfsplus.HfsPlus(Mem(data))
        self.assertIs(fs.disk.data, data)
        self.assertNotEqual(fs.source.read_at(0, len(data)), data)
        for at, n in ((0, 700), (1000, 600), (5000, 9000)):
            self.assertEqual(fs.source.read_at(at, n),
                             fs.source.read_at(0, len(data))[at:at + n])

    def test_of_a_big_endian_mac(self):
        self.check_after(waiting(order=">"))

    def test_several_transactions(self):
        self.check_after(waiting(lists=in_parts), 3)

    def test_one_of_several_lists(self):
        def lists(changed):
            return [(5, not i, cut) for i, (_n, _f, cut)
                    in enumerate(in_parts(changed))]
        self.check_after(waiting(lists=lists))

    def test_a_journal_that_goes_round(self):
        end = hb.JOURNAL_BLOCKS * 4096
        for start in (end - 512, end - 4096 - 512, end - 4096 - 1024):
            self.check_after(waiting(lists=in_parts, start=start), 3)

    def test_the_last_copy_counts(self):
        def lists(changed):
            wrong = [(n, b"\xEE" * len(b)) for n, b in changed]
            return [(5, True, wrong), (6, True, changed)]
        self.check_after(waiting(lists=lists), 2)

    def test_a_block_that_is_not_to_be_written(self):
        def lists(changed):
            return [(5, True, [(hfsjournal.SKIP, b"\xEE" * 512)] + changed)]
        self.check_after(waiting(lists=lists))

    def test_past_the_end_its_header_gives(self):
        self.check_after(waiting(lists=in_parts, header_end=0), 3)

    def test_but_not_what_is_left_from_the_last_time_round(self):
        def lists(changed):
            return [(5, True, changed),
                    (3, True, [(n, b"\xEE" * len(b)) for n, b in changed])]
        self.check_after(waiting(lists=lists, header_end=0))

    def test_none_waits(self):
        data = waiting()
        at = hb._named(BEFORE)[".journal"]
        data[at + 8:at + 16] = data[at + 16:at + 24]
        fs = self.check_before(data)
        self.assertIsNone(fs.replayed)
        self.assertIn("no change waiting", note(data))


class Damaged(Volumes):

    def test_the_first_list(self):
        for inside in (False, True):
            data = spoil(waiting(), inside=inside)
            fs = self.check_before(data)
            self.assertEqual(fs.replayed["transactions"], 0)
            self.assertTrue(fs.replayed["damaged"])
            self.assertIn("could not read", note(data))
            self.assertTrue(fs.info()["findings"])

    def test_a_later_one(self):
        """What came before it is used, as macOS does."""
        def lists(changed):
            return [(5, True, changed), (6, True, changed)]
        data = spoil(waiting(lists=lists), 1, True)
        fs, got = names(data)
        self.assertEqual(got, ["kept.txt", "new.txt"])
        self.assertEqual(fs.replayed["transactions"], 1)
        self.assertTrue(fs.replayed["damaged"])
        self.assertIn("Part of the journal is damaged", note(data))
        # If its header is damaged, nothing says that the one before ended.
        fs = self.check_before(spoil(waiting(lists=lists), 1))
        self.assertTrue(fs.replayed["damaged"])

    def test_a_transaction_that_is_not_whole(self):
        def lists(changed):
            return [(5, not i, cut) for i, (_n, _f, cut)
                    in enumerate(in_parts(changed))]
        fs = self.check_before(spoil(waiting(lists=lists), 2))
        self.assertEqual(fs.replayed["blocks"], 0)

    def test_a_number_out_of_turn(self):
        def lists(changed):
            return [(5, True, changed), (9, True, changed)]
        fs, got = names(waiting(lists=lists))
        self.assertEqual(fs.replayed["transactions"], 1)
        self.assertTrue(fs.replayed["damaged"])

    def test_a_header_that_makes_no_sense(self):
        at = hb._named(BEFORE)[".journal"]
        for off, raw in ((0, b"nope"), (4, bytes(4)), (8, b"\1" + bytes(7)),
                         (8, b"\xFF" * 8), (24, bytes(8)), (24, b"\xFF" * 8),
                         (32, bytes(4)), (40, bytes(4)), (40, b"\3\0\0\0")):
            data = waiting()
            data[at + off:at + off + len(raw)] = raw
            fs = self.check_before(data)
            self.assertTrue(fs.replayed["damaged"], (off, raw))
            # Nothing waits on a volume that was closed.
            struct.pack_into(">I", data, 1024 + 4, 1 << 13 | 1 << 8)
            self.assertIsNone(self.check_before(data).replayed)
            self.assertIsNone(note(data))

    def test_a_block_past_the_volume(self):
        def lists(changed):
            return [(5, True, changed + [(1 << 40, bytes(512))])]
        self.assertTrue(
            self.check_before(waiting(lists=lists)).replayed["damaged"])

    def test_a_volume_header_that_is_none(self):
        def lists(changed):
            return [(5, True, [(2, b"\xEE" * 512)])]
        self.assertTrue(
            self.check_before(waiting(lists=lists)).replayed["damaged"])


class NotReplayed(Volumes):

    def test_another_system_used_it_since(self):
        data = waiting(by=b"H+Lx")
        fs = self.check_before(data)
        self.assertEqual(fs.replayed["blocks"], 0)
        self.assertIn("a system other than macOS", note(data))

    def test_it_is_elsewhere_or_was_never_written(self):
        for flags in (2, 5):
            data = waiting(flags=flags)
            self.assertIsNone(self.check_before(data).replayed)
            self.assertIn("no journal that Strata can read", note(data))

    def test_closed_volumes_have_no_note(self):
        self.assertIsNone(note(BEFORE))


class InATable(unittest.TestCase):

    def test_names_that_differ_by_case_are_no_contradiction(self):
        """The partition table has one type for HFS+ and HFSX."""
        for kind, signature in ((b"H+", "HFS+"), (b"HX", "HFSX")):
            data = bytearray(BEFORE)
            data[1024:1026] = kind
            disk, _ = gpt.build([(64, len(data) // 512, gpt.HFS, "Mac",
                               bytes(data))], len(data) // 512 + 200)
            part = [p for p in volume.scan(Mem(bytes(disk)))["partitions"]
                    if p["allocated"]][0]
            self.assertEqual(part["detected"], signature)
            self.assertIsNone(part.get("note"))


class Deleted(unittest.TestCase):

    def test_what_the_journal_deletes_is_found_in_its_old_place(self):
        data = waiting()
        struct.pack_into(">I", data, 1024 + 64, 2000)
        fs, _got = names(data)
        got = [e for e in filesearch.collect(fs, fs.root_node)
               if e.get("deleted")]
        self.assertEqual([e["path"] for e in got], ["/Docs/old.txt"])
        self.assertIn(hfsgone.REPLACED, fs.stat(got[0])["recovery"])


if __name__ == "__main__":
    unittest.main()
