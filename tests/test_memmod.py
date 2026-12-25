"""Loaded modules (engine/memmod.py) on Windows-like memory built entry by
entry: the kernel's module list, a process's DLL list, a cut back link,
a name whose page is missing, loader data not in memory, and a layout for
another build."""

import os
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, memmod, memproc, memvirt  # noqa: E402
import imagebuild_memory as build  # noqa: E402
from test_memproc import layout_for  # noqa: E402

MODS_RVA = 0x5000
AREA = 0xFFFF800000200000       # where the entries and strings are built
PEB = 0xFFFF800000300000


def mod_layout(kernel):
    layout = layout_for(kernel)
    f = lambda off, size, typ="pointer": {  # noqa: E731
        "offset": off, "size": size, "type": typ}
    layout["symbols"]["PsLoadedModuleList"] = MODS_RVA
    layout["types"].update({
        "_UNICODE_STRING": {"size": 16, "fields": {
            "Length": f(0, 2, "unsigned short"),
            "MaximumLength": f(2, 2, "unsigned short"),
            "Buffer": f(8, 8)}},
        "_LDR_DATA_TABLE_ENTRY": {"size": 0x80, "fields": {
            "InLoadOrderLinks": f(0, 16, "_LIST_ENTRY"),
            "DllBase": f(0x30, 8),
            "SizeOfImage": f(0x40, 4, "unsigned long"),
            "FullDllName": f(0x48, 16, "_UNICODE_STRING"),
            "BaseDllName": f(0x58, 16, "_UNICODE_STRING")}},
        "_PEB": {"size": 0x100, "fields": {
            "Ldr": f(0x18, 8), "ProcessParameters": f(0x20, 8)}},
        "_CURDIR": {"size": 0x18, "fields": {
            "DosPath": f(0, 16, "_UNICODE_STRING")}},
        "_RTL_USER_PROCESS_PARAMETERS": {"size": 0x100, "fields": {
            "CurrentDirectory": f(0x38, 0x18, "_CURDIR"),
            "ImagePathName": f(0x60, 16, "_UNICODE_STRING"),
            "CommandLine": f(0x70, 16, "_UNICODE_STRING"),
            "Environment": f(0x80, 8),
            "EnvironmentSize": f(0x88, 8, "unsigned long long")}},
        "_PEB_LDR_DATA": {"size": 0x58, "fields": {
            "InLoadOrderModuleList": f(0x10, 16, "_LIST_ENTRY")}},
    })
    return layout


class Modules(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, names, bad_back=None, missing_name=None, ldr=True,
              env_size=None, params_header=None):
        """The kernel's module list and one process's DLL list, both holding
        `names` in order. bad_back: index whose back link is wrong;
        missing_name: index whose name strings are on a page not in the
        image; ldr=False: the process's loader data is not in memory."""
        p, kbase, _ = build.windows_like("x64")
        heads = {"kernel": kbase + MODS_RVA}
        p.map(AREA)
        p.map(AREA + 0x10000)
        p.map(PEB)
        if ldr:
            p.map(PEB + 0x1000)
        heads["dlls"] = PEB + 0x1000 + 0x10
        p.write_virtual(PEB + 0x18, struct.pack("<Q", PEB + 0x1000))
        # Process parameters, on the PEB's page past the PEB itself.
        params, text = PEB + 0x400, PEB + 0x800
        for at, value in ((0x38, "C:\\Users\\a\\"),
                          (0x60, "C:\\Windows\\x.exe"),
                          (0x70, "x.exe --flag \"quoted arg\"\0S-1-5-18")):
            data = value.encode("utf-16-le")
            p.write_virtual(text, data)
            p.write_virtual(params + at, struct.pack(
                "<HHIQ", len(data), len(data), 0, text))
            text += len(data) + 0x10
        p.write_virtual(PEB + 0x20, struct.pack("<Q", params))
        if params_header:       # MaximumLength, Length, Flags
            p.write_virtual(params, struct.pack("<III", *params_header))
        # The environment block, on a page of its own, ended by an empty
        # string; EnvironmentSize left 0 (as on XP) unless env_size.
        env = "=C:=C:\\Users\0PATH=C:\\Windows\0TEMP=C:\\t\0\0"
        env = env.encode("utf-16-le")
        p.map(PEB + 0x3000)
        p.write_virtual(PEB + 0x3000, env)
        p.write_virtual(params + 0x80, struct.pack(
            "<QQ", PEB + 0x3000, env_size or 0))
        for kind, area in (("kernel", AREA), ("dlls", AREA + 0x10000)):
            entries = [area + i * 0x100 for i in range(len(names))]
            links = [heads[kind]] + entries
            for n, at in enumerate(links):
                prv = links[n - 1]
                if n and n - 1 == bad_back:
                    prv = area + 0x8000
                if (at & ~0xFFF) in p.expect:
                    p.write_virtual(at, struct.pack(
                        "<QQ", links[(n + 1) % len(links)], prv))
            for i, (name, e) in enumerate(zip(names, entries)):
                text = name.encode("utf-16-le")
                path = ("C:\\Windows\\" + name).encode("utf-16-le")
                strings = e + 0x80 if i != missing_name else \
                    0xFFFF800000700000
                if i != missing_name:
                    p.write_virtual(strings, text + path)
                p.write_virtual(e + 0x30, struct.pack(
                    "<Q", 0x7FF600000000 + i * 0x100000))
                p.write_virtual(e + 0x40, struct.pack("<I", 0x1000 * (i + 1)))
                p.write_virtual(e + 0x48, struct.pack(
                    "<HHIQ", len(path), len(path), 0, strings + len(text)))
                p.write_virtual(e + 0x58, struct.pack(
                    "<HHIQ", len(text), len(text), 0, strings))
        path = os.path.join(self.tmp, "mem.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        self.img = img
        self.ident = memvirt.identify(img)
        self.layout = mod_layout(self.ident["kernel"])
        self.process = {"pid": 4, "name": "x.exe", "peb": "0x%X" % PEB,
                        "dtb": self.ident["dtb"]}
        return (memmod.kernel_modules(img, self.ident, self.layout),
                memmod.process_dlls(img, self.ident, self.layout,
                                    self.process))

    def test_intact_lists(self):
        names = ["ntoskrnl.exe", "hal.dll", "kdcom.dll"]
        k, d = self.build(names)
        for r, key in ((k, "modules"), (d, "dlls")):
            self.assertEqual(r["findings"], [])
            ms = r[key]
            self.assertEqual([m["name"] for m in ms], names)
            self.assertEqual(ms[1]["path"], "C:\\Windows\\hal.dll")
            self.assertEqual(ms[2]["base"], "0x7FF600200000")
            self.assertEqual(ms[2]["size"], 0x3000)
            self.assertEqual({m["reached"] for m in ms}, {"forward"})

    def test_broken_back_link_is_reported_and_walked_round(self):
        k, d = self.build(["a.sys", "b.sys", "c.sys"], bad_back=1)
        for r, key in ((k, "modules"), (d, "dlls")):
            self.assertEqual([(m["name"], m["reached"]) for m in r[key]],
                             [("a.sys", "forward"), ("c.sys", "backward"),
                              ("b.sys", "backward")])
            self.assertTrue(any("does not link back" in f
                                for f in r["findings"]))

    def test_name_not_in_memory_is_left_empty(self):
        k, _ = self.build(["a.sys", "b.sys"], missing_name=1)
        self.assertEqual([m["name"] for m in k["modules"]], ["a.sys", None])
        self.assertEqual(k["modules"][1]["base"], "0x7FF600100000")

    def test_names_that_are_other_data_are_not_shown(self):
        for junk in ("a\0\u3340\u7ff8.dll", "\x07b.dll"):
            _, d = self.build(["a.dll", junk])
            self.assertEqual([(m["name"], m["path"]) for m in d["dlls"]],
                             [("a.dll", "C:\\Windows\\a.dll"), (None, None)])
            self.assertEqual(d["dlls"][1]["base"], "0x7FF600100000")
            self.assertIn("The names of 1 DLL(s) are not shown",
                          d["findings"][0])

    def test_what_cannot_be_a_name(self):
        for text in ("\0\0", "\\\u4449\x02\0\x04", "\ucccc\u8348\uffff"):
            self.assertTrue(memmod.not_a_name(text), text)
        for text in (None, "", "a.exe\0b", "\u6587\u4ef6.txt", "a\uf03ab"):
            self.assertFalse(memmod.not_a_name(text), text)

    def test_loader_data_not_in_memory(self):
        _, d = self.build(["a.dll"], ldr=False)
        self.assertEqual(d["dlls"], [])
        self.assertIn("not in the captured memory", d["unavailable"])

    def test_wow64_process_says_its_32_bit_dlls_are_not_listed(self):
        self.build(["a.dll"])
        r = memmod.process_dlls(self.img, self.ident, self.layout,
                                dict(self.process, wow64=True))
        self.assertEqual([m["name"] for m in r["dlls"]], ["a.dll"])
        self.assertTrue(any("32-bit DLLs" in f for f in r["findings"]))

    def test_process_parameters(self):
        self.build(["a.dll"])
        r = memmod.process_parameters(self.img, self.ident, self.layout,
                                      self.process)
        self.assertEqual(r, {"image_path": "C:\\Windows\\x.exe",
                             "command_line": 'x.exe --flag "quoted arg"\0S-1-5-18',
                             "current_directory": "C:\\Users\\a\\"})
        r = memmod.process_parameters(self.img, self.ident, self.layout,
                                      dict(self.process, peb=None))
        self.assertIn("no PEB", r["unavailable"])

    def test_parameters_block_that_holds_other_data(self):
        # With the build's MaximumLength, Length and Flags, a block that
        # does not have them as Windows writes them is not read: here the
        # values a capture showed for a page that changed while memory was
        # being captured.
        f = lambda off: {"offset": off, "size": 4,  # noqa: E731
                         "type": "unsigned long"}
        self.build(["a.dll"], params_header=(0x800, 0x800, 1))
        t = self.layout["types"]["_RTL_USER_PROCESS_PARAMETERS"]
        t["fields"].update(MaximumLength=f(0), Length=f(4), Flags=f(8))
        r = memmod.process_parameters(self.img, self.ident, self.layout,
                                      self.process)
        self.assertEqual(r["image_path"], "C:\\Windows\\x.exe")
        self.assertTrue(memmod.process_environment(
            self.img, self.ident, self.layout, self.process)["variables"])
        for header in ((0x80C4E898, 0x2CA, 0x80C4E938), (0x800, 0x800, 0),
                       (0x80, 0x80, 1), (0x900, 0x800, 1),
                       (0x1000, 0x1800, 1)):
            self.build(["a.dll"], params_header=header)
            t = self.layout["types"]["_RTL_USER_PROCESS_PARAMETERS"]
            t["fields"].update(MaximumLength=f(0), Length=f(4), Flags=f(8))
            for fn in (memmod.process_parameters,
                       memmod.process_environment):
                r = fn(self.img, self.ident, self.layout, self.process)
                self.assertIn("holds other data", r["unavailable"], header)

    def test_parameters_block_as_windows_xp_writes_it(self):
        # XP keeps the size of the allocated pages in MaximumLength, not
        # the block's length: values from a public XP image.
        f = lambda off: {"offset": off, "size": 4,  # noqa: E731
                         "type": "unsigned long"}
        self.build(["a.dll"], params_header=(0x1000, 0x7A0, 0x20001))
        t = self.layout["types"]["_RTL_USER_PROCESS_PARAMETERS"]
        t["fields"].update(MaximumLength=f(0), Length=f(4), Flags=f(8))
        r = memmod.process_parameters(self.img, self.ident, self.layout,
                                      self.process)
        self.assertEqual(r["image_path"], "C:\\Windows\\x.exe")
        self.assertTrue(memmod.process_environment(
            self.img, self.ident, self.layout, self.process)["variables"])

    def test_environment(self):
        want = [["=C:", "C:\\Users"], ["PATH", "C:\\Windows"],
                ["TEMP", "C:\\t"]]
        self.build(["a.dll"])
        r = memmod.process_environment(self.img, self.ident, self.layout,
                                       self.process)
        self.assertEqual(r["variables"], want)
        self.assertIsNone(r["note"])
        # With the size recorded, exactly that many bytes are read.
        self.build(["a.dll"], env_size=2 * len("=C:=C:\\Users\0"))
        r = memmod.process_environment(self.img, self.ident, self.layout,
                                       self.process)
        self.assertEqual(r["variables"], want[:1])

    def test_environment_block_running_off_captured_memory(self):
        class OnePage:      # only the page at 0x1000 is captured
            def raw(self, va, n):
                if 0x1000 <= va and va + n <= 0x2000:
                    return ("A=" + "x" * 2047).encode("utf-16-le")[
                        va - 0x1000:va - 0x1000 + n]
                return None
        data, note = memmod._environment_block(OnePage(), 0x1000, None)
        self.assertEqual(len(data), 0x1000)
        self.assertIn("stops at 0x2000", note)
        self.assertEqual(memmod.parse_environment(data[:20]),
                         [("A", "x" * 8)])

    def test_process_without_peb(self):
        self.build(["a.dll"])
        r = memmod.process_dlls(self.img, self.ident, self.layout,
                                dict(self.process, peb=None))
        self.assertIn("no PEB", r["unavailable"])

    def test_layout_for_another_build_is_refused(self):
        self.build(["a.sys"])
        other = dict(self.layout, key="ntkrnlmp.pdb/0000")
        with self.assertRaises(memproc.ProcessListError):
            memmod.kernel_modules(self.img, self.ident, other)
        with self.assertRaises(memproc.ProcessListError):
            memmod.process_dlls(self.img, self.ident, other, self.process)


if __name__ == "__main__":
    unittest.main()
