"""The active process list (engine/memproc.py) on Windows-like memory built
entry by entry: an intact list, a cut back link, a missing page, a process
unlinked from the list, and a layout for another build."""

import os
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, memproc, memvirt  # noqa: E402
import imagebuild_memory as build  # noqa: E402

HEAD_RVA = 0x4000
POOL = 0xFFFF800000100000
EPROCESS_AT = 0x40


def layout_for(kernel):
    f = lambda off, size, typ="unsigned long long": {  # noqa: E731
        "offset": off, "size": size, "type": typ}
    return {
        "key": kernel["symbol_key"], "pointer_size": 8,
        "symbols": {"PsActiveProcessHead": HEAD_RVA},
        "types": {
            "_LIST_ENTRY": {"size": 16, "fields": {
                "Flink": f(0, 8, "pointer"), "Blink": f(8, 8, "pointer")}},
            "_POOL_HEADER": {"size": 16, "fields": {
                "BlockSize": {"offset": 2, "size": 2, "bits": [0, 8],
                              "type": "bitfield 0:8 of unsigned short"},
                "PoolTag": f(4, 4, "unsigned long")}},
            "_KPROCESS": {"size": 0x438, "fields": {
                "DirectoryTableBase": f(0x28, 8)}},
            "_EPROCESS": {"size": 0x850, "fields": {
                "Pcb": f(0, 0x438, "_KPROCESS"),
                "UniqueProcessId": f(0x440, 8, "pointer"),
                "ActiveProcessLinks": f(0x448, 16, "_LIST_ENTRY"),
                "CreateTime": f(0x468, 8, "_LARGE_INTEGER"),
                "InheritedFromUniqueProcessId": f(0x540, 8, "pointer"),
                "Peb": f(0x550, 8, "pointer"),
                "ImageFileName": f(0x5A8, 15, "array[15] of unsigned char"),
                "ActiveThreads": f(0x5F0, 4, "unsigned long"),
            }},
        },
    }


class ActiveList(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, names, unlink=None, bad_back=None, unmapped=None):
        """A list head and one EPROCESS per name, linked in order.
        unlink: index of a process its neighbours link around; bad_back:
        index whose back link is wrong; unmapped: index whose page is not
        in the image."""
        p, kbase, _ = build.windows_like("x64")
        head = kbase + HEAD_RVA
        eps = []
        for i, name in enumerate(names):
            page = POOL + i * 0x1000
            if i != unmapped:
                p.map(page)
            eps.append(page + EPROCESS_AT)
        listed = [i for i in range(len(names)) if i != unlink]
        links = [head] + [eps[i] + 0x448 for i in listed]

        def put(va, data):
            if (va & ~0xFFF) in p.expect:
                p.write_virtual(va, data)

        for n, at in enumerate(links):
            nxt = links[(n + 1) % len(links)]
            prv = links[n - 1]
            if n and listed[n - 1] == bad_back:
                prv = POOL + 0x99000
            put(at, struct.pack("<QQ", nxt, prv))
        for i, name in enumerate(names):
            e = eps[i]
            put(e + 0x28, struct.pack("<Q", 0x1000 * (i + 1)))
            put(e + 0x440, struct.pack("<Q", 4 * (i + 1)))
            put(e + 0x468, struct.pack("<Q", 133000000000000000 + i))
            put(e + 0x540, struct.pack("<Q", 4 * i))
            put(e + 0x5A8, name.encode().ljust(15, b"\0")[:15])
            put(e + 0x5F0, struct.pack("<I", i + 1))
            # The pool allocation the object lives in: a header with the
            # process tag just before the object headers.
            put(e - 0x30, struct.pack("<HHI", 0, (0x30 + 0x850) // 16 + 1,
                                      0x636F7250))
            if unlink == i:     # its own links still point at neighbours
                put(e + 0x448, struct.pack("<QQ", head, head))
        path = os.path.join(self.tmp, "mem.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        ident = memvirt.identify(img)
        layout = layout_for(ident["kernel"])
        self.both = memproc.processes(img, ident, layout)
        return memproc.active_processes(img, ident, layout)

    def test_intact_list(self):
        r = self.build(["System", "smss.exe", "csrss.exe", "a-very-long-name.exe"])
        self.assertEqual(r["findings"], [])
        ps = r["processes"]
        self.assertEqual([p["name"] for p in ps],
                         ["System", "smss.exe", "csrss.exe",
                          "a-very-long-nam"])
        self.assertEqual([p["pid"] for p in ps], [4, 8, 12, 16])
        self.assertEqual(ps[1]["ppid"], 4)
        self.assertEqual(ps[2]["dtb"], "0x3000")
        self.assertEqual(ps[3]["threads"], 4)
        self.assertTrue(ps[0]["created"].startswith("2022-"))
        self.assertEqual({p["reached"] for p in ps}, {"forward"})
        self.assertEqual(ps[0]["eprocess"], "0x%X" % (POOL + EPROCESS_AT))

    def test_unlinked_process_is_not_on_the_list(self):
        r = self.build(["System", "hidden.exe", "csrss.exe"], unlink=1)
        self.assertEqual([p["name"] for p in r["processes"]],
                         ["System", "csrss.exe"])
        self.assertEqual(r["findings"], [])
        # The pool scan finds it, off the list, with no exit time.
        both = {p["name"]: p for p in self.both["processes"]}
        self.assertEqual(self.both["listed"], 2)
        self.assertEqual(self.both["scanned"], 3)
        self.assertFalse(both["hidden.exe"]["on_list"])
        self.assertTrue(both["hidden.exe"]["in_scan"])
        self.assertTrue(both["System"]["on_list"] and
                        both["System"]["in_scan"])
        self.assertTrue(any("unlinked" in f for f in self.both["findings"]))

    def test_intact_list_and_scan_agree(self):
        self.build(["System", "smss.exe"])
        self.assertEqual(self.both["findings"], [])
        self.assertTrue(all(p["on_list"] and p["in_scan"]
                            for p in self.both["processes"]))

    def test_scan_finds_names_that_fill_the_array(self):
        # A 15-character name leaves no NUL in a 15-byte ImageFileName.
        self.build(["System", "a-very-long-name.exe"])
        self.assertEqual(self.both["findings"], [])
        both = {p["name"]: p for p in self.both["processes"]}
        self.assertTrue(both["a-very-long-nam"]["in_scan"])

    def test_scan_marks_objects_in_freed_blocks(self):
        self.build(["System", "hidden.exe"], unlink=1)
        both = {p["name"]: p for p in self.both["processes"]}
        self.assertFalse(both["hidden.exe"]["freed"])

    def test_broken_back_link_is_reported_and_walked_round(self):
        r = self.build(["System", "a.exe", "b.exe", "c.exe"], bad_back=2)
        self.assertEqual([(p["name"], p["reached"]) for p in r["processes"]],
                         [("System", "forward"), ("a.exe", "forward"),
                          ("c.exe", "backward"), ("b.exe", "backward")])
        self.assertTrue(any("does not link back" in f
                            for f in r["findings"]))

    def test_missing_page_is_reported(self):
        r = self.build(["System", "a.exe", "b.exe", "c.exe"], unmapped=2)
        names = [p["name"] for p in r["processes"]]
        self.assertEqual(names, ["System", "a.exe", "c.exe"])
        self.assertTrue(any("not in the captured memory" in f
                            for f in r["findings"]))

    def test_layout_for_another_build_is_refused(self):
        p, _, _ = build.windows_like("x64")
        path = os.path.join(self.tmp, "m.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        ident = memvirt.identify(img)
        other = dict(layout_for(ident["kernel"]), key="ntkrnlmp.pdb/X1")
        with self.assertRaises(memproc.ProcessListError):
            memproc.active_processes(img, ident, other)
        with self.assertRaises(memproc.ProcessListError):
            memproc.active_processes(img, ident, None)


class Parents(unittest.TestCase):
    """Parent links, with PID reuse: a process created after the child
    that holds the child's parent PID is not its parent."""

    def p(self, pid, ppid, created, **kw):
        return dict(pid=pid, ppid=ppid, created=created, **kw)

    def test_parents(self):
        procs = [
            self.p(4, 0, None),                          # System, no time
            self.p(72, 4, "2025-01-01T00:00:00Z"),       # before System
            self.p(400, 4, "2025-01-01T00:01:00Z"),
            self.p(500, 400, "2025-01-01T00:02:00Z"),
            # PID 600 exited; its PID now belongs to a later process.
            self.p(700, 600, "2025-01-01T00:03:00Z"),
            self.p(600, 400, "2025-01-01T00:04:00Z"),
            self.p(800, 900, "2025-01-01T00:05:00Z"),    # parent gone
            # A stale copy of 500 is never anyone's parent.
            self.p(500, 400, "2025-01-01T00:02:00Z", copy_of_listed=True),
            self.p(1000, 500, "2025-01-01T00:06:00Z"),
        ]
        memproc._link_parents(procs)
        self.assertEqual([(q["parent"], q["parent_note"]) for q in procs], [
            (None, None), (0, None), (0, None), (2, None),
            (None, "pid_reused"), (2, None), (None, "absent"),
            (None, None), (3, None)])

    def test_latest_earlier_holder_of_the_pid_is_the_parent(self):
        procs = [self.p(8, 4, "2025-01-01T00:00:00Z", exited="x"),
                 self.p(8, 4, "2025-01-01T00:10:00Z"),
                 self.p(12, 8, "2025-01-01T00:20:00Z")]
        memproc._link_parents(procs)
        self.assertEqual(procs[2]["parent"], 1)


if __name__ == "__main__":
    unittest.main()
