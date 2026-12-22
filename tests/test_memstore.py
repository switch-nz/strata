"""Pages Windows 10 keeps compressed in memory, read through a synthetic
store laid out as engine/memstore.py describes, with every entry kind the
store manager writes."""

import os
import random
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf, memstore, memvirt                       # noqa: E402
import imagebuild_memory as build                               # noqa: E402

PAGE = 0x1000


def text_page(seed):
    rnd = random.Random(seed)
    words = [b"alpha", b"bravo", b"charlie", b"delta", b"echo", b"fox"]
    out = b""
    while len(out) < PAGE:
        out += rnd.choice(words) + b" %d\n" % rnd.randrange(1000)
    return out[:PAGE]


class CompressedStore(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        # Cleanups run last-in first-out, so the images opened in a test
        # are closed before the folder goes (Windows will not delete an
        # open file).
        self.addCleanup(shutil.rmtree, self.tmp)

    def build(self, pages, **kw):
        p = build.PagedMemory("x64", size=48 << 20)
        ident, layout, table, procs, expected = build.compressed_store(
            p, pages, **kw)
        path = os.path.join(self.tmp, "s%d.lime" % len(os.listdir(self.tmp)))
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(img.close)
        store = memstore.Store(img, ident, layout, procs, table=table)
        return img, p, store, expected

    def test_every_kind_of_page(self):
        raw = bytes(random.Random(1).randrange(256) for _ in range(PAGE))
        pages = [(0x10000, text_page(1), "xpress"),
                 (0x11000, raw, "raw"),
                 (0x12000, bytes(PAGE), "zero"),
                 (0x13000, text_page(2), "redirect"),
                 (0x14000, text_page(3), "swizzled"),
                 (0x15000, text_page(4), "gone"),
                 (0x16000, text_page(5), "xpress")]
        img, p, store, expected = self.build(pages)
        self.assertIsNone(store.why_not)
        self.assertEqual(store.number, 2)
        paging = memvirt.Paging(img, p.dtb, "x64")
        self.assertIsNone(paging.store)          # not attached yet
        with self.assertRaises(memvirt.Unavailable) as cm:
            paging.translate(0x10000)
        self.assertIn("page file", cm.exception.reason)
        memstore.attach(img, store)
        paging = memvirt.Paging(img, p.dtb, "x64")
        for va, want in expected.items():
            pa, size, state = paging.translate(va + 0x10)
            self.assertEqual(state, "compressed")
            self.assertEqual(pa[0], "store")
            got = paging.read_present(va, PAGE)
            self.assertEqual(got, want, hex(va))
        # Reading across two compressed pages, from the middle of one.
        data, missing = paging.read(0x10800, PAGE)
        self.assertEqual(missing, [])
        self.assertEqual(data, expected[0x10000][0x800:] +
                         expected[0x11000][:0x800])
        walked = {va: state for va, _, n, state in paging.walk(0, 1 << 20)}
        self.assertEqual({va for va, st in walked.items()
                          if st == "compressed"}, set(expected))
        s = store.summary()
        self.assertTrue(s["read"])
        self.assertIn("not from Microsoft's symbols", s["label"])
        self.assertEqual(s["pages_read"], 6)
        self.assertEqual(list(s["not_read"].values()), [1])
        self.assertIn("not in memory", list(s["not_read"])[0])

    def test_windows11_layout(self):
        # SmGlobals points into a pool allocation, keys carry no page file
        # number, pages are LZ4 and the store has no algorithm field.
        raw = bytes(random.Random(2).randrange(256) for _ in range(PAGE))
        pages = [(0x10000, text_page(1), "xpress"),
                 (0x11000, raw, "raw"),
                 (0x12000, bytes(PAGE), "zero"),
                 (0x13000, text_page(2), "redirect"),
                 (0x14000, text_page(3), "xpress"),
                 (0x15000, text_page(4), "gone")]
        img, p, store, expected = self.build(pages, win11=True,
                                             invalid_mask=0)
        self.assertIsNone(store.why_not)
        self.assertEqual(store.owns((2 << 12) | (0x100 << 32) | 0x90), 0x100)
        memstore.attach(img, store)
        paging = memvirt.Paging(img, p.dtb, "x64")
        for va, want in expected.items():
            self.assertEqual(paging.read_present(va, PAGE), want, hex(va))
        s = store.summary()
        self.assertEqual(s["pages_read"], 5)
        self.assertEqual(list(s["not_read"].values()), [1])

    def test_windows11_table_is_not_read_as_windows10(self):
        # A Windows 10 entry on a Windows 11 store finds no index.
        p = build.PagedMemory("x64", size=48 << 20)
        ident, layout, table, procs, _ = build.compressed_store(
            p, [(0x10000, text_page(1), "xpress")], win11=True)
        path = os.path.join(self.tmp, "w.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(img.close)
        store = memstore.Store(img, ident, layout, procs,
                               table=build.STORE_TABLE)
        self.assertIn("index", store.why_not)

    def test_lz4_writer(self):
        from engine import snappy
        for seed in range(4):
            page = text_page(seed)
            blob = build.lz4_block(page)
            self.assertLess(len(blob), PAGE * 3 // 4)
            self.assertEqual(snappy._lz4_block_decompress_py(blob, PAGE),
                             page)
            self.assertEqual(snappy.lz4_block_decompress(blob, PAGE), page)

    def test_store_of_another_process_is_not_read(self):
        img, p, store, expected = self.build(
            [(0x10000, text_page(1), "xpress")], owner_ok=False)
        memstore.attach(img, store)
        paging = memvirt.Paging(img, p.dtb, "x64")
        self.assertIsNone(paging.read_present(0x10000, PAGE))
        self.assertIn("does not belong", list(store.summary()["not_read"])[0])

    def test_other_page_file_entries_are_not_the_store(self):
        img, p, store, expected = self.build(
            [(0x10000, text_page(1), "xpress")], store_number=1)
        self.assertEqual(store.number, 1)
        self.assertIsNone(store.owns((2 << 12) | (0x100 << 32) | 0x90))
        self.assertIsNotNone(store.owns((1 << 12) | (0x100 << 32) | 0x90))
        # Prototype and transition entries never name the store.
        self.assertIsNone(store.owns((1 << 12) | (0x100 << 32) | 0x490))
        self.assertIsNone(store.owns((1 << 12) | (0x100 << 32) | 0x890))

    def test_build_not_in_table_is_not_read(self):
        p = build.PagedMemory("x64", size=48 << 20)
        ident, layout, table, procs, _ = build.compressed_store(
            p, [(0x10000, text_page(1), "xpress")])
        path = os.path.join(self.tmp, "n.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(img.close)
        store = memstore.Store(img, ident, layout, procs, table={"builds": {}})
        self.assertIn("not in Strata's store table", store.why_not)
        memstore.attach(img, store)
        self.assertIsNone(getattr(img, "strata_store"))
        no_sym = dict(layout, symbols={})
        store = memstore.Store(img, ident, no_sym, procs, table=table)
        self.assertIn("no compressed store", store.why_not)
        store = memstore.Store(img, ident, layout, [], table=table)
        self.assertIn("MemCompression", store.why_not)

    def test_shipped_table(self):
        t = memstore.load_table()
        self.assertIn("not from Microsoft's symbols", t["about"])
        for key, b in t["builds"].items():
            self.assertEqual(set(b["smkm_store"]),
                             set(build.STORE_TABLE["builds"][
                                 build.STORE_KEY]["smkm_store"]))
            self.assertTrue(b["checked_on"])


if __name__ == "__main__":
    unittest.main()
