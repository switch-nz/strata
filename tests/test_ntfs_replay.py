"""An NTFS volume that was cut off: the changes that only its log has
(engine/fs/ntfsreplay.py). How it compares with Windows itself and with
ntfsrecover is in tests/crosscheck_knownstorage.py and
tests/crosscheck_ntfslog.py."""

import random
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import imagebuild_logfile as lf                     # noqa: E402
import imagebuild_ntfs as ntfs                      # noqa: E402
import imagebuild_replay as b                       # noqa: E402
from engine import volume                           # noqa: E402
from engine.fs import ntfsreplay as replay          # noqa: E402
from engine.fs.ntfs import open_fs                  # noqa: E402


class Mem(object):
    bytes_per_sector = 512

    def __init__(self, d):
        self.d, self.size = bytes(d), len(d)

    def read_at(self, off, n):
        return self.d[off:off + n] if 0 <= off < self.size else b""


def change(spec, lsn=1000):
    keys = ("redo_op", "undo_op", "redo", "undo", "attr", "lcns", "rec_off",
            "attr_off", "cluster_index", "vcn")
    return replay._Record(lf.record(lsn, lf.client_data(
        **{k: v for k, v in spec.items() if k in keys})))


def shown(buf):
    """What a file record or index block says, without what is numbered
    anew."""
    buf = bytearray(buf)
    index = buf[:4] == b"INDX"
    at, count = struct.unpack_from("<HH", buf, 4)
    buf[at:at + 2 * count] = bytes(2 * count)
    if index:
        return bytes(buf[:24 + struct.unpack_from("<I", buf, 28)[0]])
    used, = struct.unpack_from("<I", buf, 24)
    buf[40:42] = b"\0\0"
    at, = struct.unpack_from("<H", buf, 20)
    while struct.unpack_from("<I", buf, at)[0] != 0xFFFFFFFF:
        buf[at + 14:at + 16] = b"\0\0"
        if not buf[at + 8]:     # what lies between the content and the next
            size, = struct.unpack_from("<I", buf, at + 4)
            end = at + sum(struct.unpack_from("<IH", buf, at + 16))
            buf[end:at + size] = bytes(at + size - end)
        at += struct.unpack_from("<I", buf, at + 4)[0]
    return bytes(buf[:used])


INFO = ntfs.resident_attr(0x10, ntfs.std_info())
NAME = ntfs.resident_attr(0x30, ntfs.file_name_body("a.txt", 5), indexed=True)
OTHER = ntfs.resident_attr(0x30, ntfs.file_name_body("other name", 5),
                           indexed=True)
START = 56 + len(INFO)


def record(*attrs, **kw):
    links = kw.pop("links", 1)
    out = b.plain(ntfs.mft_record(20, attrs, **kw))
    struct.pack_into("<H", out, 18, links)
    return out


class OneChange(unittest.TestCase):
    """Each operation, made and undone, against records built as they are
    before and after it."""

    def both(self, before, after, spec, do=replay.change_file,
             fits=replay._attributes):
        r = change(spec)
        buf = bytearray(before)
        do(buf, r)
        fits(buf)
        self.assertEqual(shown(buf), shown(after))
        do(buf, r, True)
        fits(buf)
        self.assertEqual(shown(buf), shown(before))

    def test_an_attribute_comes_and_goes(self):
        data = ntfs.resident_attr(0x80, b"text")
        less = record(INFO, NAME, data)
        more = record(INFO, NAME, OTHER, data, links=2)
        at = START + len(NAME)
        self.both(less, more, b.on_record(20, 5, 6, at, redo=OTHER))
        self.both(more, less, b.on_record(20, 6, 5, at, undo=OTHER))

    def test_content_in_the_record_grows_and_shrinks(self):
        at = START + len(NAME)
        for old, new in ((b"text", b"a much longer text"), (b"text", b"Text"),
                         (b"a much longer text", b""), (b"1234", b"12345")):
            self.both(record(INFO, NAME, ntfs.resident_attr(0x80, old), OTHER),
                      record(INFO, NAME, ntfs.resident_attr(0x80, new), OTHER),
                      b.on_record(20, 7, 7, at, 24, redo=new, undo=old))

    def test_where_the_content_is(self):
        at = START + len(NAME)
        short, long = [(40, 2)], [(40, 2), (6000, 1), (None, 300)]
        pairs = [ntfs.encode_runs(r) for r in (short, long)]
        before = record(INFO, NAME, ntfs.nonresident_attr(0x80, short, 2000),
                        OTHER)
        after = record(INFO, NAME, ntfs.nonresident_attr(0x80, long, 2000),
                       OTHER)
        struct.pack_into("<Q", after, at + 40, 2 * ntfs.CLUSTER)
        self.both(before, after, b.on_record(
            20, 9, 9, at, 64, redo=pairs[1], undo=pairs[0]))
        self.both(after, before, b.on_record(
            20, 9, 9, at, 64, redo=pairs[0], undo=pairs[1]))

    def test_sizes(self):
        """The log has the valid size before the real one, the record after
        it."""
        at = START + len(NAME)
        before = record(INFO, NAME, ntfs.nonresident_attr(
            0x80, [(40, 2)], 2000))
        after = bytearray(before)
        struct.pack_into("<QQQ", after, at + 40, 4096, 3000, 100)
        self.both(before, after, b.on_record(
            20, 0x0B, 0x0B, at, redo=struct.pack("<QQQ", 4096, 100, 3000),
            undo=struct.pack("<QQQ", 2048, 2000, 2000)))

    def small_folder(self, *names):
        return ntfs.resident_attr(0x90, ntfs.index_root(
            [(30 + i, ntfs.file_name_body(n, 20))
             for i, n in enumerate(names)]), name="$I30")

    def test_a_name_in_a_small_folder(self):
        at = START + len(NAME)
        less = record(INFO, NAME, self.small_folder("one"), OTHER)
        more = record(INFO, NAME, self.small_folder("one", "two"), OTHER)
        one, two = (len(ntfs._index_entries([(30, ntfs.file_name_body(
            n, 20))])) - 16 for n in ("one", "two"))
        new = ntfs._index_entries([(31, ntfs.file_name_body("two", 20))])[:two]
        where = 32 + 32 + one
        self.both(less, more, b.on_record(20, 0x0C, 0x0D, at, where, redo=new))
        self.both(more, less, b.on_record(20, 0x0D, 0x0C, at, where, undo=new))

    def test_times_of_a_file_in_a_small_folder(self):
        at = START + len(NAME)
        before = record(INFO, NAME, self.small_folder("one"))
        after = bytearray(before)
        now = bytes(range(56))
        there = at + 64 + 24
        was = bytes(before[there:there + 56])
        after[there:there + 56] = now
        self.both(before, after, b.on_record(20, 0x13, 0x13, at, 64, redo=now,
                                             undo=was))

    def test_a_record_is_given_up(self):
        before = record(INFO, NAME, seq=7)
        after = record(INFO, NAME, seq=8, in_use=False)
        buf = bytearray(before)
        replay.change_file(buf, change(b.on_record(20, 3, 2, 0,
                                                   undo=bytes(before[:26]))))
        self.assertEqual(shown(buf), shown(after))
        buf = bytearray(record(INFO, NAME, seq=0xFFFF))
        replay.change_file(buf, change(b.on_record(20, 3, 2, 0)))
        self.assertEqual(struct.unpack_from("<H", buf, 16)[0], 1)

    def test_a_name_in_a_large_folder(self):
        names = [(30 + i, ntfs.file_name_body(n, 20))
                 for i, n in enumerate(("one", "three", "two"))]
        less = b.plain(ntfs.indx_block([names[0], names[2]]))
        more = b.plain(ntfs.indx_block(names))
        at, new = b.entry(more, "three")
        do = dict(do=replay.change_index, fits=replay._entries_fit)
        self.both(less, more, b.on_root(0x0E, 0x0F, at, redo=new), **do)
        self.both(more, less, b.on_root(0x0F, 0x0E, at, undo=new), **do)
        # Half of a block that is split goes to another one.
        end = 24 + struct.unpack_from("<I", more, 28)[0]
        rest = bytes(more[at:end])
        self.both(more, b.plain(ntfs.indx_block(names[:1])), b.on_root(
            0x10, 0x10, at, redo=rest[-16:], undo=rest), **do)

    def test_what_does_not_fit_is_refused(self):
        rec = record(INFO, NAME)
        block = b.plain(ntfs.indx_block([(30, ntfs.file_name_body("a", 20))]))
        for do, buf, spec in (
                (replay.change_file, rec, b.on_record(20, 6, 5, 900)),
                (replay.change_file, rec, b.on_record(20, 5, 6, START,
                                                      redo=bytes(24))),
                (replay.change_file, rec, b.on_record(
                    20, 7, 7, START, 24, redo=bytes(900), undo=b"a")),
                (replay.change_file, rec, b.on_record(
                    20, 9, 9, START, 64, redo=b"\0")),
                (replay.change_file, rec, b.on_record(
                    20, 0x0C, 0x0D, START, 64, redo=bytes(16))),
                (replay.change_index, block, b.on_root(
                    0x0E, 0x0F, 800, redo=bytes(16))),
                (replay.change_index, block, b.on_root(
                    0x0E, 0x0F, 64, redo=bytes(1000)))):
            with self.assertRaises(replay._Refused):
                do(bytearray(buf), change(spec))


def names(fs):
    nodes, children = fs.build_tree()
    return sorted(nodes[n]["name"] for n in children[5]
                  if not nodes[n]["deleted"] and not nodes[n]["system"])


def in_index(fs):
    raw = b.plain(fs.source.read_at(ntfs.ROOT_INDX_LCN * ntfs.CLUSTER,
                                    ntfs.INDEX_BLOCK))
    return [n for n in ("ads.txt", "another.txt", "big.bin", "hello.txt")
            if b.entry(raw, n)[1]]


class OnAVolume(unittest.TestCase):

    def opened(self, img):
        source = Mem(img)
        return open_fs(source)

    def note(self, img):
        return volume.scan(Mem(img))["partitions"][0].get("note") or ""

    def test_what_is_finished_is_done_and_the_rest_undone(self):
        for wide in (True, False):
            for version in ((1, 1), (2, 0)):
                img = b.with_unfinished(wide, version)
                fs = self.opened(img)
                self.assertEqual(fs.replayed["changes"], 5, fs.replayed)
                self.assertEqual(fs.replayed["undone"], 1)
                self.assertEqual(fs.replayed["refused"], 0)
                self.assertIn("another.txt", names(fs))
                self.assertNotIn("hello.txt", names(fs))
                self.assertEqual(in_index(fs), ["ads.txt", "another.txt",
                                                "big.bin"])
                nodes, _ = fs.build_tree()
                self.assertEqual(fs.read_file(nodes[16]), ntfs.HELLO_TEXT)
                self.assertEqual(fs.disk.d, img)
                self.assertEqual(fs.info()["log_replayed"], fs.replayed)
                self.assertIn("replayed the log in memory (changes made: 5; "
                              "unfinished ones undone: 1)",
                              self.note(img))

    def test_a_volume_that_was_closed_is_left_alone(self):
        img = lf.ntfs_with_logfile(lf.logfile([], log_pages=1)[0])
        fs = self.opened(img)
        self.assertIsNone(fs.replayed)
        self.assertIs(fs.source, fs.disk)

    def test_what_the_disk_has_already_is_not_done_again(self):
        """A file record says which change was the last to it; one that says a
        later one than the log has was written after it."""
        for lsn, newer in ((lf.lsn_for(7, 1 << 14), 0),
                           (lf.lsn_for(9, 1 << 14), 1)):
            img = bytearray(b.with_unfinished())
            at = ntfs.ROOT_INDX_LCN * ntfs.CLUSTER + 8
            struct.pack_into("<Q", img, at, lf.lsn_for(9, 1 << 14))
            at = ntfs.MFT_LCN * ntfs.CLUSTER + 16 * ntfs.RECORD + 8
            struct.pack_into("<Q", img, at, lsn)
            fs = self.opened(img)
            self.assertIn("another.txt" if not newer else "hello.txt",
                          names(fs))
            self.assertEqual(fs.replayed["newer"], 1 + newer)
            self.assertIn("written after the end of the log", self.note(img))

    def test_pages_that_are_on_the_disk_are_not_touched(self):
        img = ntfs.build_ntfs()
        fs = self.opened(b.volume(b.chained(b.renamed(img)), dirty_pages={}))
        self.assertEqual((fs.replayed["changes"], fs.replayed["unusable"]),
                         (0, None))
        self.assertIn("hello.txt", names(fs))
        self.assertIn("No change in the log is missing", self.note(
            b.volume(b.chained(b.renamed(img)), dirty_pages={})))

    def test_clusters_given_up_since_are_not_written(self):
        img = ntfs.build_ntfs()
        gone = dict(redo_op=0x0A, undo_op=0, redo=struct.pack(
            "<QQ", ntfs.ROOT_INDX_LCN - 1, 3))
        fs = self.opened(b.volume(b.chained(b.renamed(img)), after=[gone]))
        self.assertEqual(fs.replayed["changes"], 2)
        self.assertEqual(in_index(fs), ["ads.txt", "big.bin", "hello.txt"])

    def test_the_map_of_used_clusters(self):
        spec = dict(redo_op=0x15, undo_op=0x16, vcn=0,
                    lcns=(ntfs.BITMAP_LCN,), attr=b.place(b.BITMAP_ATTR),
                    redo=struct.pack("<II", 105, 10),
                    undo=struct.pack("<II", 105, 10))
        at = ntfs.BITMAP_LCN * ntfs.CLUSTER
        for end in (True, False):
            img = b.volume([], after=b.chained([spec], end=end))
            fs = self.opened(img)
            before = int.from_bytes(img[at:at + 16], "little")
            after = int.from_bytes(fs.source.read_at(at, 16), "little")
            self.assertEqual(after, before | 0x3FF << 105 if end else before)

    def test_content_that_the_log_does_not_have_is_said(self):
        img = ntfs.build_ntfs()
        rec = b.record_of(img, 16)
        at, _ = b.attribute(rec, 0x80)
        spec = b.on_record(16, 7, 7, at, 24, undo=ntfs.HELLO_TEXT)
        real = lf.client_data

        def no_data(*a, **kw):
            out = bytearray(real(*a, **kw))
            if kw.get("redo_op") == 7:
                struct.pack_into("<HH", out, 4, len(out), 30)
            return bytes(out)
        lf.client_data = no_data
        try:
            img = b.volume(b.chained([spec]))
        finally:
            lf.client_data = real
        fs = self.opened(img)
        nodes, _ = fs.build_tree()
        self.assertEqual(fs.read_file(nodes[16]), bytes(30))
        self.assertEqual(fs.replayed["blank"], 1)
        self.assertIn("reads as zeros", " ".join(fs.damage.of("mft:16")))
        self.assertIn("is not in the log", self.note(img))

    def refuses(self, img, why):
        fs = self.opened(img)
        self.assertIn(why, fs.replayed["unusable"] or "")
        self.assertIn("hello.txt", names(fs))
        self.assertIs(fs.source, fs.disk)
        self.assertIn("Strata could not use (%s)" % why, self.note(img))

    def test_a_log_with_a_gap_is_not_used(self):
        img = ntfs.build_ntfs()
        filler = dict(redo_op=0, undo_op=0, redo=bytes(3000))
        good = b.chained(b.renamed(img)) + 3 * [filler]
        log, starts = b.log(good)
        self.assertEqual(self.opened(lf.ntfs_with_logfile(log)).replayed[
            "changes"], 4)
        for page, why in ((5, "the log has a gap before its last checkpoint"),
                          (starts[-1] // 4096,
                           "the last checkpoint is missing")):
            torn = bytearray(log)
            torn[page * 4096 + 510] ^= 0xFF
            self.refuses(lf.ntfs_with_logfile(bytes(torn)), why)

    def test_what_comes_after_a_gap_is_not_used(self):
        img = ntfs.build_ntfs()
        filler = dict(redo_op=0, undo_op=0, redo=bytes(3000))
        log, starts = b.log(b.chained(b.renamed(img)), after=3 * [
            filler] + b.chained(b.removed_later(img)))
        whole = self.opened(lf.ntfs_with_logfile(log))
        self.assertEqual(in_index(whole), ["ads.txt", "another.txt"])
        torn = bytearray(log)
        page = starts[-2] // 4096
        torn[(page - 1) * 4096 + 510] ^= 0xFF
        img = lf.ntfs_with_logfile(bytes(torn))
        fs = self.opened(img)
        self.assertEqual(in_index(fs), ["ads.txt", "another.txt", "big.bin"])
        self.assertTrue(fs.replayed["cut"])
        self.assertIn("the very last changes can be missing", self.note(img))

    def test_a_change_that_does_not_fit_leaves_the_record_as_it_was(self):
        img = ntfs.build_ntfs()
        specs = b.renamed(img)
        specs[1] = dict(specs[1], rec_off=600)
        img = b.volume(b.chained(specs))
        fs = self.opened(img)
        self.assertEqual(fs.replayed["refused"], 1)
        self.assertEqual(fs.record(16).best_name(), "hello.txt")
        self.assertIn("did not fit", self.note(img))

    def test_a_listing_kept_without_the_log_is_not_used(self):
        from types import SimpleNamespace as S
        from unittest import mock
        from engine import server
        stamps = []
        for img in (b.with_unfinished(), ntfs.build_ntfs()):
            case = S(cache_dir=lambda create: "/nowhere")
            with mock.patch.object(server.treecache_mod, "stamp") as stamp:
                server.Session._attach_tree_cache(
                    S(case=case), self.opened(img), S(image=S(), path="a"), 0)
            stamps.append(stamp.call_args[1]["extra"])
        self.assertEqual(stamps, [" log", ""])

    def test_damage_is_never_more_than_a_log_that_is_not_used(self):
        img = b.with_unfinished()
        start = 101 * ntfs.CLUSTER
        rng = random.Random(11)
        for _ in range(300):
            bad = bytearray(img)
            for _ in range(rng.randint(1, 12)):
                at = start + rng.randrange(8192, 8192 + 2600)
                bad[at] = rng.choice((0, 1, 0xFF, rng.randrange(256)))
            fs = self.opened(bad)
            self.assertIsNotNone(fs.replayed)
            fs.build_tree()


if __name__ == "__main__":
    unittest.main()
