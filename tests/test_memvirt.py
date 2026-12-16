import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf, memvirt                                 # noqa: E402
import imagebuild_memory as build                               # noqa: E402

PAGE = 0x1000


class PagingModes(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def image(self, paged, name):
        path = os.path.join(self.tmp, name)
        build.write_lime(path, bytes(paged.mem), [(0, len(paged.mem))])
        return ewf.open_image(path)

    def check_mode(self, mode):
        p, kbase, facts = build.windows_like(mode)
        img = self.image(p, mode + ".lime")
        try:
            paging = memvirt.Paging(img, p.dtb, mode)
            for va, (pa, state) in p.expect.items():
                va = paging.canonical(va)
                if pa is None:
                    with self.assertRaises(memvirt.Unavailable):
                        paging.translate(va)
                    continue
                got = paging.translate(va + 0x123)
                self.assertEqual(got[0], pa + 0x123, hex(va))
                self.assertEqual(got[2], state, hex(va))
            # The walk sees exactly what the builder mapped.
            walked = {}
            for va, pa, n, state in paging.walk():
                for off in range(0, n, PAGE):
                    walked[(va + off) & ((1 << paging.va_bits) - 1)] = (
                        pa + off, state)
            mapped = {va & ((1 << paging.va_bits) - 1): v
                      for va, v in p.expect.items() if v[0] is not None}
            for va, v in mapped.items():
                self.assertEqual(walked.get(va), v, hex(va))
            ident = memvirt.identify(img)
            self.assertEqual(ident["os"], "Windows")
            self.assertEqual(ident["mode"], mode)
            self.assertEqual(ident["dtb"], "0x%X" % p.dtb)
            k = ident["kernel"]
            self.assertEqual(k["base"], paging.canonical(kbase))
            self.assertEqual(k["guid"], facts["guid"])
            self.assertEqual(k["age"], facts["age"])
            # The loose record identifies nothing.
            self.assertEqual(len(ident["kernels"]), 1)
            return paging, ident
        finally:
            img.close()

    def test_x64(self):
        _, ident = self.check_mode("x64")
        self.assertEqual(ident["windows_version"], "10.0 build 19045 (shared data page)")

    def test_pae(self):
        _, ident = self.check_mode("pae")
        self.assertEqual(ident["windows_version"], "5.1 (shared data page)")

    def test_x86(self):
        self.check_mode("x86")

    def test_unavailable_reasons(self):
        p, _, _ = build.windows_like("x64")
        img = self.image(p, "r.lime")
        try:
            paging = memvirt.Paging(img, p.dtb, "x64")
            reasons = []
            for off in (2, 3, 4):
                with self.assertRaises(memvirt.Unavailable) as cm:
                    paging.translate(0x10000 + off * PAGE)
                reasons.append(cm.exception.reason)
            self.assertIn("page file", reasons[0])
            self.assertIn("prototype", reasons[1])
            self.assertIn("demand zero", reasons[2])
            data, missing = paging.read(0x10000, 3 * PAGE)
            self.assertEqual(missing, [(0x12000, PAGE)])
            self.assertEqual(data[2 * PAGE:], b"\0" * PAGE)
        finally:
            img.close()

    def test_uncaptured_page_table(self):
        p, _, _ = build.windows_like("x64")
        path = os.path.join(self.tmp, "gap.lime")
        # Leave the top-level table out of the capture.
        build.write_lime(path, bytes(p.mem), [(0, p.dtb),
                                              (p.dtb + PAGE,
                                               len(p.mem) - p.dtb - PAGE)])
        img = ewf.open_image(path)
        try:
            paging = memvirt.Paging(img, p.dtb, "x64")
            with self.assertRaises(memvirt.Unavailable) as cm:
                paging.translate(0x10000)
            self.assertIn("not captured", cm.exception.reason)
        finally:
            img.close()

    def test_header_dtb_checked(self):
        p, kbase, _ = build.windows_like("x64")
        path = os.path.join(self.tmp, "d.dmp")
        build.write_complete_dump(path, bytes(p.mem),
                                  [(0x1000, len(p.mem) - 0x1000)],
                                  dtb=p.dtb + PAGE)
        img = ewf.open_image(path)
        try:
            ident = memvirt.identify(img)
            self.assertTrue(any("not a self-referencing" in f
                                for f in ident["findings"]))
            self.assertEqual(ident["dtb"], "0x%X" % p.dtb)
            self.assertIn("scan", ident["dtb_source"])
        finally:
            img.close()

    def test_linux_banner(self):
        mem = bytearray(4 << 20)
        banner = b"Linux version 6.1.0-test (builder@example) (gcc) #1 SMP"
        mem[0x200000:0x200000 + len(banner)] = banner
        path = os.path.join(self.tmp, "l.lime")
        build.write_lime(path, bytes(mem), [(0, len(mem))])
        img = ewf.open_image(path)
        try:
            ident = memvirt.identify(img)
            self.assertEqual(ident["os"], "Linux")
            self.assertEqual(ident["linux_banners"], [banner.decode()])
        finally:
            img.close()

    def test_nothing_identified(self):
        path = os.path.join(self.tmp, "z.lime")
        build.write_lime(path, bytes(1 << 20), [(0, 1 << 20)])
        img = ewf.open_image(path)
        try:
            ident = memvirt.identify(img)
            self.assertIsNone(ident["os"])
        finally:
            img.close()


if __name__ == "__main__":
    unittest.main()
