"""What a Linux kernel in a memory image keeps besides its processes:
modules, open files and sockets."""

import os
import socket
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_linuxmem as build  # noqa: E402
from engine import linuxfiles, linuxmod, linuxnet  # noqa: E402
from test_linuxmem import Phys, machine  # noqa: E402

LOCAL = socket.inet_aton("10.0.0.5")
REMOTE = socket.inet_aton("192.0.2.9")


def full_machine(**kw):
    """The machine of test_linuxmem with modules, open files and sockets."""
    m = machine(**kw)
    known = m.tasks[-1]
    second = m.module(b"second")
    m.module(b"first", uses=1, taints=1 << 12 | 1 << 13, used_by=[second])
    m.known_module = second
    listener, a = m.socket(2, 10, LOCAL, 22, table="listen", number=11)
    _c, b = m.socket(2, 1, LOCAL, 22, REMOTE, 50000, table="tcp", uid=1000)
    m.listener = listener
    m.socket(2, 6, LOCAL, 22, REMOTE, 50001, table="tcp")
    _u, u = m.socket(10, 7, socket.inet_pton(socket.AF_INET6, "2001:db8::1"),
                     53, kind=2, protocol=17, table="udp")
    _r, r = m.socket(2, 7, bytes(4), 1, kind=3, protocol=1, table="raw")
    _p, p = m.socket(17, 7, kind=3, table="packet", extra=struct.pack(
        "<IIH", 0, 1, 0x0300))
    name = m.alloc(64)
    m.poke(name, struct.pack("<II", 11, 0) + b"\1\0\0abstract")
    _x, x = m.socket(1, 10, extra=struct.pack("<Q", name))
    _n, n = m.socket(16, 7)
    m.open(known, {
        0: m.file(m.path(["dev", "null"]), mode=0o020666, flags=0x8000),
        1: m.file(m.path(["log"], deleted=True), can=2, position=99),
        3: a, 4: b, 5: u, 6: r, 7: p, 8: x, 9: n,
        10: m.file(m.path([]), b"pipefs", 0o010600, 5),
        63: m.file(m.path(["[eventpoll]"]), b"anon_inodefs", 0o600, 6)})
    return m


def rows(m, **kw):
    return linuxmod.modules(Phys(m.finish(), **kw))


class Modules(unittest.TestCase):

    def test_every_source_agrees(self):
        for form in ("percpu", "place"):
            r = rows(full_machine(form=form, five=form == "place"))
            self.assertEqual(r["findings"], [])
            self.assertEqual([m["name"] for m in r["modules"]],
                             ["second", "first"])
            first = r["modules"][1]
            self.assertEqual((first["state"], first["uses"], first["size"],
                              first["used_by"], first["taints"]),
                             ("live", 1, 8192, ["second"], "OE"))
            for m in r["modules"]:
                self.assertTrue(m["on_list"] and m["in_sysfs"]
                                and m["in_tree"] and m["in_scan"])

    def test_module_that_hides(self):
        for gone, said in (
                ({"listed": False}, "the module list."),
                ({"listed": False, "sysfs": False},
                 "the module list and /sys/module."),
                ({"listed": False, "sysfs": False, "tree": False},
                 "the module list and /sys/module and the address tree.")):
            m = full_machine()
            m.module(b"rootkit", **gone)
            r = rows(m)
            self.assertEqual(len(r["findings"]), 1)
            self.assertIn("Module rootkit is loaded, but missing from "
                          + said, r["findings"][0])
            self.assertEqual(r["listed"], 2)

    def test_module_on_its_way_out_is_not_called_hidden(self):
        m = full_machine()
        m.module(b"leaving", listed=False, state=2)
        r = rows(m)
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["modules"][-1]["state"], "unloading")

    def test_list_that_breaks(self):
        m = full_machine()
        data = bytearray(m.finish())
        at = m.phys(m.known_module + 8)
        data[at:at + 8] = bytes(8)
        r = linuxmod.modules(Phys(bytes(data)))
        self.assertEqual(len(r["modules"]), 2)
        self.assertTrue(any("Part of the module list" in f
                            for f in r["findings"]))
        self.assertFalse(any("hides" in f for f in r["findings"]))


class OpenFiles(unittest.TestCase):

    def files(self, m, **kw):
        return linuxfiles.open_files(Phys(m.finish(), **kw), m.tasks[-1])

    def test_names_as_linux_gives_them(self):
        r = self.files(full_machine())
        self.assertEqual(r["findings"], [])
        f = {f["fd"]: f for f in r["files"]}
        self.assertEqual({n: f[n]["name"] for n in (0, 1, 3, 10, 63)}, {
            0: "/dev/null", 1: "/log (deleted)", 3: "socket:[11]",
            10: "pipe:[5]", 63: "anon_inode:[eventpoll]"})
        self.assertEqual((f[1]["access"], f[1]["position"], f[0]["type"],
                          f[3]["type"]),
                         ("write", 99, "character device", "socket"))

    def test_namespace(self):
        m = full_machine()
        ops, ns = m.alloc(8), m.alloc(24)
        m.poke(ops, struct.pack("<Q", m.text(b"net")))
        m.poke(ns + 8, struct.pack("<Q", ops))
        m.open(m.tasks[-1], {0: m.file(m.path([]), b"nsfs", number=99,
                                       private=ns)})
        self.assertEqual(self.files(m)["files"][0]["name"], "net:[99]")

    def test_thread_with_a_table_of_its_own(self):
        m = full_machine()
        t = m.process(301, b"known", listed=False)
        m.poke(t + 44, struct.pack("<I", 300))
        m.open(t, {5: m.file(m.path(["own"]))})
        r = self.files(m)       # the last on the list is still 300
        own = [f for f in r["files"] if f["thread"] == 301]
        self.assertEqual([(f["fd"], f["name"]) for f in own], [(5, "/own")])

    def test_table_not_captured(self):
        m = full_machine()
        at = m.open(m.tasks[-1], {0: m.file(m.path(["x"]))}, 1024)
        fdt, = struct.unpack_from("<Q", m.mem, m.phys(at + 32))
        fd, = struct.unpack_from("<Q", m.mem, m.phys(fdt + 8))
        r = self.files(m, absent=[m.phys(fd) + 0x1000])
        self.assertEqual(len(r["files"]), 1)
        self.assertIn("may be missing here", r["findings"][0])


class Sockets(unittest.TestCase):

    def net(self, m):
        r = linuxnet.connections(Phys(m.finish()))
        return r, {(c["protocol"], c["state"], c["remote_port"]): c
                   for c in r["connections"]}

    def test_every_kind(self):
        r, by = self.net(full_machine())
        self.assertEqual(len(r["findings"]), 1)
        self.assertIn("1 open sockets of other kinds", r["findings"][0])
        c = by["TCPv4", "ESTABLISHED", 50000]
        self.assertEqual((c["local_address"], c["local_port"],
                          c["remote_address"], c["uid"], c["namespace"]),
                         ("10.0.0.5", 22, "192.0.2.9", 1000, 4026531840))
        self.assertEqual(c["processes"],
                         [{"pid": 300, "name": "known", "fd": 4}])
        self.assertEqual(by["TCPv4", "TIME_WAIT", 50001]["processes"], [])
        self.assertEqual(by["TCPv4", "LISTENING", None]["local_port"], 22)
        self.assertEqual(by["UDPv6", None, None]["local_address"],
                         "2001:db8::1")
        self.assertEqual(by["Raw IPv4", None, None]["detail"], "ICMP")
        p = by["Packet", None, None]
        self.assertEqual((p["local_address"], p["detail"]),
                         ("lo", "all traffic"))
        x = by["Unix", "LISTENING", None]
        self.assertEqual((x["local_address"], x["in_table"]),
                         ("@abstract", False))

    def test_socket_taken_out_of_the_table(self):
        m = full_machine()
        m.sockets["listen"].remove(m.listener)
        r, by = self.net(m)
        self.assertFalse(by["TCPv4", "LISTENING", None]["in_table"])
        self.assertTrue(any("TCPv4 10.0.0.5:22 (PID 300)" in f
                            for f in r["findings"]), r["findings"])

    def test_network_of_a_container(self):
        m = full_machine()
        net = m.namespace(4026532000)
        m.socket(2, 10, LOCAL, 80, table="listen", net=net)
        r, _ = self.net(m)
        c = [c for c in r["connections"] if c["local_port"] == 80][0]
        self.assertEqual((c["own_namespace"], c["namespace"]),
                         (False, 4026532000))
        self.assertEqual(r["namespaces"], 2)

    def test_chain_that_loops(self):
        m = full_machine()
        data = bytearray(m.finish())
        sk = m.sockets["udp"][0]
        at = m.phys(sk + 104)
        data[at:at + 8] = struct.pack("<Q", sk + 104)
        r = linuxnet.connections(Phys(bytes(data)))
        self.assertTrue(any("could not be followed" in f
                            for f in r["findings"]))


if __name__ == "__main__":
    unittest.main()
