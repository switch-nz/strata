"""Linux kernels and processes in a memory image: found, described, and
refused with a reason when the image does not hold what is needed."""

import os
import shutil
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_linuxmem as build  # noqa: E402
from engine import btf, linuxmem, linuxproc, memvirt  # noqa: E402

PAGE = 0x1000


class Phys:
    """Physical memory, with pages left out."""

    memory = True

    def __init__(self, data, absent=()):
        self.data, self.size = data, len(data)
        self.absent = {pa // PAGE for pa in absent}

    def present(self, off, n):
        out = []
        end = min(off + n, self.size)
        while off < end:
            take = min(PAGE - off % PAGE, end - off)
            if off // PAGE not in self.absent:
                if out and out[-1][0] + out[-1][1] == off:
                    out[-1] = (out[-1][0], out[-1][1] + take)
                else:
                    out.append((off, take))
            off += take
        return out

    def runs_present(self):
        return self.present(0, self.size)

    def read_at(self, off, n):
        out = bytearray(max(0, min(n, self.size - off)))
        for at, k in self.present(off, n):
            out[at - off:at - off + k] = self.data[at:at + k]
        return bytes(out)


def machine(**kw):
    m = build.LinuxMemory(**kw)
    root = m.path(["usr", "bin", "known"])
    data = m.path(["data"], None)
    inner = m.path(["deep", "er"], data)
    m.process(1, b"init", args=[b"/sbin/init"], exe=root, cwd=inner)
    m.process(2, b"kthreadd", kernel_name=b"kthreadd")
    m.process(70, b"kworker/R-a_lon", parent=m.tasks[1],
              kernel_name=b"kworker/R-a_long_name")
    m.process(300, b"known", parent=m.tasks[0], uid=1000, start=5 * 10**9,
              args=[b"/known", b"two words", b"", b"last"],
              env=[b"A=1=2", b"B="], exe=root, cwd=inner)
    return m


def by_pid(r):
    return {p["pid"]: p for p in r["processes"]}


class Kernels(unittest.TestCase):

    def test_symbol_tables_of_every_form(self):
        for form, listed in (("percpu", True), ("plain", True),
                             ("place", True), ("percpu", False)):
            with self.subTest(form=form, listed=listed):
                m = machine(form=form, listed=listed)
                k = linuxmem.attach(Phys(m.finish()))
                self.assertIsNotNone(k)
                self.assertIsNone(k.load().why_not)
                self.assertEqual(k.release, "6.1.0-test")
                self.assertEqual(k.symbols.count, len(m.symbols))
                for name, va in m.symbols.items():
                    self.assertEqual(k.symbols.get(name), va, name)

    def test_symbols_are_found_in_parts_of_the_kernel(self):
        # Wherever a part ends, the next has the whole of what it cut.
        m = machine(form="percpu", listed=False)
        phys = Phys(m.finish())
        for size in (48, 52, 60, 100):
            with mock.patch.object(linuxmem, "PART", size << 10), \
                    mock.patch.object(linuxmem, "KEEP_PART", 40 << 10):
                k = linuxmem.attach(phys)
                self.assertIsNone(k.load().why_not, size)
                self.assertEqual(k.symbols.count, len(m.symbols))

    def test_damaged_symbol_addresses_stay_addresses(self):
        raw = struct.pack("<2i", -(1 << 31), 0x7FFFFFFF)
        for base in (0, (1 << 64) - 1):
            for form in linuxmem._addresses(raw, 2, base, base):
                for va in form:
                    self.assertTrue(0 <= va < 1 << 64, hex(va))

    def test_five_level_page_tables(self):
        r = linuxproc.processes(Phys(machine(five=True).finish()))
        self.assertEqual(r["listed"], 4)
        self.assertEqual(r["scanned"], 4)

    def test_identify(self):
        ident = memvirt.identify(Phys(machine().finish()))
        self.assertEqual(ident["os"], "Linux")
        self.assertEqual(ident["linux"]["release"], "6.1.0-test")
        self.assertEqual(ident["findings"], [])

    def test_a_record_whose_page_tables_do_not_agree_is_not_used(self):
        m = machine()
        data = bytearray(m.finish())
        good = m.note()
        at = data.find(good[:40])
        data[at:at + PAGE] = m.note(**{
            "NUMBER(phys_base)": str(build.PHYS_BASE + PAGE)}).ljust(
                PAGE, b"\0")
        phys = Phys(bytes(data))
        self.assertIsNone(linuxmem.attach(phys))
        ident = memvirt.identify(phys)
        self.assertEqual(ident["os"], "Linux")
        self.assertNotIn("linux", ident)
        self.assertIn("vmcoreinfo", ident["findings"][0])

    def test_no_type_information(self):
        phys = Phys(machine(btf=False).finish())
        self.assertIn("without type information",
                      linuxmem.attach(phys).load().why_not)
        self.assertIn("without type information",
                      memvirt.identify(phys)["findings"][0])
        with self.assertRaises(linuxmem.LinuxError):
            linuxproc.processes(phys)

    def test_type_information_not_captured(self):
        m = machine()
        data = m.finish()
        phys = Phys(data, [m.phys(m.symbols["__start_BTF"])])
        self.assertIn("not in the captured memory",
                      linuxmem.attach(phys).load().why_not)

    def test_symbols_that_disagree_with_the_kernels_record(self):
        m = machine()
        data = bytearray(m.finish())
        at = m.phys(m.at["relative_base"])
        data[at:at + 8] = struct.pack("<Q", build.TEXT + 16)
        self.assertIn("symbol table",
                      linuxmem.attach(Phys(bytes(data))).load().why_not)


class Processes(unittest.TestCase):

    def test_list(self):
        m = machine()
        r = linuxproc.processes(Phys(m.finish()))
        self.assertEqual(r["findings"], [])
        p = by_pid(r)
        self.assertEqual(sorted(p), [1, 2, 70, 300])
        self.assertTrue(all(q["on_list"] and q["in_table"] and q["in_scan"]
                            for q in p.values()))
        self.assertEqual((p[300]["name"], p[300]["ppid"], p[300]["uid"],
                          p[300]["state"], p[300]["kernel_thread"]),
                         ("known", 1, 1000, "S", False))
        self.assertEqual(p[70]["name"], "kworker/R-a_long_name")
        self.assertEqual(r["processes"][p[300]["parent"]]["pid"], 1)
        # 1,700,000,000 s, and five seconds.
        self.assertTrue(p[300]["created"].startswith("2023-11-14T22:13:25"),
                        p[300]["created"])

    def test_hidden_from_the_list(self):
        m = machine()
        m.process(400, b"rootkit", listed=False)
        r = linuxproc.processes(Phys(m.finish()))
        q = by_pid(r)[400]
        self.assertFalse(q["on_list"])
        self.assertTrue(q["in_table"])
        self.assertIn("rootkit (PID 400)", " ".join(r["findings"]))
        self.assertIn("hide", " ".join(r["findings"]))

    def test_hidden_from_the_table(self):
        m = machine()
        m.process(400, b"rootkit", table=False)
        r = linuxproc.processes(Phys(m.finish()))
        self.assertIn("On the task list but not in the PID table: rootkit",
                      " ".join(r["findings"]))

    def test_hidden_from_both_and_ended(self):
        m = machine()
        m.process(400, b"rootkit", listed=False, table=False)
        # Its parent's structure went to a process that started later.
        m.process(401, b"done", listed=False, table=False, state=0x80,
                  exit_state=16, parent=m.tasks[3], start=10**9, uid=7)
        r = linuxproc.processes(Phys(m.finish()))
        found = " ".join(r["findings"])
        self.assertIn("not recorded as ended: rootkit (PID 400)", found)
        self.assertIn("1 task structures were found", found)
        q = by_pid(r)[401]
        self.assertEqual((q["state"], q["ppid"], q["uid"], q["parent"]),
                         ("X", None, None, None))

    def test_one_removed_as_the_memory_was_captured(self):
        m = machine()
        data = bytearray(m.finish())
        at = m.phys(m.tasks[1]) + 32
        data[at:at + 8] = struct.pack("<Q", build.REMOVED)
        r = linuxproc.processes(Phys(bytes(data)))
        self.assertEqual(sum(p["on_list"] for p in r["processes"]), 3)
        self.assertIn("followed past them", r["findings"][0])

    def test_broken_list_is_walked_backward(self):
        m = machine()
        data = bytearray(m.finish())
        at = m.phys(m.tasks[1]) + 24
        data[at:at + 8] = struct.pack("<Q", m.direct + 0x7FF000)
        r = linuxproc.processes(Phys(bytes(data)))
        self.assertEqual({p["pid"]: p["reached"] for p in r["processes"]}, {
            1: "forward", 2: "forward", 70: "backward", 300: "backward"})
        self.assertIn("breaks at", r["findings"][0])

    def test_looping_pid_table_ends(self):
        m = machine()
        data = bytearray(m.finish())
        at = m.phys(m.pid_ns) + 24
        root, = struct.unpack_from("<Q", data, at)
        slot = m.phys(root - 2) + 40 + 8 * 9
        data[slot:slot + 8] = struct.pack("<Q", root)
        r = linuxproc.processes(Phys(bytes(data)))
        self.assertEqual(r["listed"], 4)

    def test_missing_pages_never_raise(self):
        m = machine()
        data = m.finish()
        for pa in range(m.phys(m.tasks[0]) & ~0xFFF, m._heap, PAGE):
            phys = Phys(data, [pa])
            try:
                r = linuxproc.processes(phys)
            except linuxproc.ERRORS:
                continue
            for p in r["processes"]:
                linuxproc.details(phys, int(p["task"], 16))


class Details(unittest.TestCase):

    def one(self, **kw):
        m = machine()
        t = m.process(500, b"one", **kw)
        return linuxproc.details(Phys(m.finish()), t)

    def test_command_line_and_paths(self):
        m = machine()
        d = linuxproc.details(Phys(m.finish()), m.tasks[3])
        self.assertEqual(d["arguments"], ["/known", "two words", "", "last"])
        self.assertEqual(d["environment"], [["A", "1=2"], ["B", ""]])
        self.assertEqual(d["exe"], "/usr/bin/known")
        self.assertEqual(d["cwd"], "/data/deep/er")
        self.assertEqual(d["findings"], [])

    def test_page_whose_access_was_taken_away(self):
        d = self.one(args=[b"/x", b"y"], no_access=True)
        self.assertEqual(d["arguments"], ["/x", "y"])

    def test_renamed_itself(self):
        d = self.one(args=[b"new title"], end=b"", env=[b" and on", b"X=1"])
        self.assertTrue(d["renamed_itself"])
        self.assertEqual(d["arguments"], ["new title and on"])
        # The title is no variable.
        self.assertEqual(d["environment"], [["X", "1"]])
        self.assertIn("written over the start of its environment",
                      d["findings"][0])
        d = self.one(args=[b"new title"], end=b"", env=[
            b" and on", b"cut", b"X=1", b"=", b"Y=2"])
        self.assertEqual(d["environment"], [["X", "1"], ["Y", "2"]])

    def test_title_that_ends_where_the_environment_starts(self):
        # Linux itself reads on into the first variable for the title.
        d = self.one(args=[b"new title"], end=b"", env=[b"X=1", b"Y=2"])
        self.assertEqual(d["arguments"], ["new titleX=1"])
        self.assertEqual(d["environment"], [["X", "1"], ["Y", "2"]])
        self.assertEqual(d["findings"], [])

    def test_renamed_itself_within_its_arguments(self):
        d = self.one(args=[b"title", b"left"], end=b"!", env=[b"X=1"])
        self.assertEqual(d["findings"], [])
        self.assertEqual(d["environment"], [["X", "1"]])

    def test_program_deleted_since(self):
        m = machine()
        t = m.process(500, b"one", args=[b"/x"],
                      exe=m.path(["tmp", "x"], deleted=True))
        self.assertEqual(linuxproc.details(Phys(m.finish()), t)["exe"],
                         "/tmp/x (deleted)")

    def test_program_run_from_memory(self):
        # memfd_create: a file in no folder, in a mount that is nowhere.
        m = machine()
        mnt, d = m.path(["memfd:x"], deleted=True)
        m.poke(d + 16, struct.pack("<Q", d))
        t = m.process(500, b"one", args=[b"/x"], exe=(mnt, d))
        self.assertEqual(linuxproc.details(Phys(m.finish()), t)["exe"],
                         "/memfd:x (deleted)")

    def test_kernel_thread(self):
        d = self.one(kernel_name=b"worker")
        self.assertIsNone(d["arguments"])
        self.assertIn("kernel thread", d["findings"][0])

    def test_arguments_not_in_memory_are_not_shown(self):
        m = machine()
        t = m.process(500, b"one", args=[b"/x"])
        page = m.phys(m.direct) + (m.mem.find(b"/x\0") & ~0xFFF)
        d = linuxproc.details(Phys(m.finish(), [page]), t)
        self.assertIsNone(d["arguments"])
        self.assertIn("not in the captured memory", d["findings"][0])


class TypeInformation(unittest.TestCase):

    def test_fields(self):
        b = btf.Btf(build.make_btf())
        self.assertEqual(b.field("task_struct", "exit_state")[:2], (4, 4))
        self.assertEqual(b.field("file", "f_path.dentry")[:2], (24, 8))
        self.assertEqual(b.struct_size("task_struct"), 512)
        for bad in (("task_struct", "nothing"), ("nothing", "x"),
                    ("task_struct", "pid.x")):
            with self.assertRaises(btf.BtfError):
                b.field(*bad)

    def test_same_name_twice(self):
        s = dict(build.STRUCTS)
        raw = build.make_btf(s).replace(b"\0kthread\0", b"\0mystery\0") \
            .replace(b"\0xarray\0", b"\0kernfs\0")
        self.assertFalse(btf.Btf(raw).has("kthread"))

    def test_damaged(self):
        raw = build.make_btf()
        for n in range(0, len(raw), 7):
            for bad in (raw[:n], raw[:n] + b"\xff" * 4 + raw[n + 4:]):
                try:
                    b = btf.Btf(bad)
                    for s in build.STRUCTS:
                        b.has(s)
                    b.field("task_struct", "comm")
                except btf.BtfError:
                    pass


class Api(unittest.TestCase):

    def setUp(self):
        from test_notes_api import Client
        self.dir = tempfile.mkdtemp(prefix="strata-linux-api-")
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self.c = Client()
        self.c.call("GET", "/")

    def task(self, r):
        for _ in range(600):
            status, t = self.c.call("GET", "/api/task?id=" + (
                r["task"] if "task" in r else r["id"]))
            self.assertEqual(status, 200, t)
            if t["state"] != "running":
                self.assertEqual(t["state"], "done", t)
                return t["result"]
            time.sleep(0.05)
        self.fail("task did not finish")

    def test_list_and_one_process(self):
        path = os.path.join(self.dir, "ram.mem")
        with open(path, "wb") as fh:
            import test_linuxkernel
            fh.write(test_linuxkernel.full_machine().finish())
        status, r = self.c.call("POST", "/api/case/new", {
            "path": os.path.join(self.dir, "case"), "name": "linux",
            "examiner": "Alice"})
        self.assertEqual(status, 200, r)
        status, r = self.c.call("POST", "/api/open", {"path": path})
        self.assertEqual(status, 200, r)
        status, r = self.c.call("POST", "/api/memory/linux/process",
                                {"task": "0x1"})
        self.assertEqual(status, 400, r)
        _, r = self.c.call("POST", "/api/memory/identify", {})
        self.assertEqual(self.task(r)["linux"]["release"], "6.1.0-test")
        _, r = self.c.call("POST", "/api/memory/processes", {})
        p = by_pid(self.task(r))[300]
        status, r = self.c.call("POST", "/api/memory/linux/process",
                                {"task": p["task"]})
        self.assertEqual(status, 200, r)
        r = self.task(r)
        self.assertEqual(r["arguments"],
                         ["/known", "two words", "", "last"])
        self.assertIn("/dev/null", [f["name"]
                                    for f in r["open_files"]["files"]])
        _, r = self.c.call("POST", "/api/memory/modules", {})
        self.assertEqual(len(self.task(r)["modules"]), 2)
        _, r = self.c.call("POST", "/api/memory/network", {})
        self.assertEqual(self.task(r)["connections"][0]["protocol"], "TCPv4")


if __name__ == "__main__":
    unittest.main()
