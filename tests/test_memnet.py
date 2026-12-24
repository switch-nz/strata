"""Network connections in memory (engine/memnet.py) on Windows-like memory
built object by object: a listening TCP socket, an established TCP
connection with both addresses, a UDP socket bound to one address, one in
a freed pool block, and objects that must be refused (owner not a process,
unknown address family, impossible state); plus the refusal of a
tcpip.sys build that is not in the table."""

import os
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, memnet, memvirt  # noqa: E402
import imagebuild_memory as build  # noqa: E402

KEY = "tcpip.pdb/00112233445566778899AABBCCDDEEFF1"
OBJ = 0xFFFF800000800000      # pool blocks, one per 0x400
DATA = 0xFFFF800000900000     # address families, addresses, owner
EP = DATA + 0x800             # the owning process object


def F(off, size):
    return {"offset": off, "size": size}


def table():
    t = {"mode": "x64", "pointer_size": 8, "pool_unit": 16,
         "pool_tag_offset": 4, "types": {
             "_TCP_ENDPOINT": {"fields": {
                 "InetAF": F(0x10, 8), "AddrInfo": F(0x18, 8),
                 "State": F(0x6C, 4), "LocalPort": F(0x70, 2),
                 "RemotePort": F(0x72, 2), "Owner": F(0x2D8, 8),
                 "CreateTime": F(0x2E8, 8)}},
             "_TCP_LISTENER": {"fields": {
                 "InetAF": F(0x28, 8), "Owner": F(0x30, 8),
                 "CreateTime": F(0x40, 8), "LocalAddr": F(0x60, 8),
                 "Port": F(0x72, 2)}},
             "_UDP_ENDPOINT": {"local_address": "_LOCAL_ADDRESS_UDP",
                               "fields": {
                 "InetAF": F(0x20, 8), "Owner": F(0x28, 8),
                 "CreateTime": F(0x58, 8), "Port": F(0xA0, 2),
                 "LocalAddr": F(0xA8, 8)}},
             "_LOCAL_ADDRESS": {"deref": 2, "fields": {"pData": F(0x10, 8)}},
             "_LOCAL_ADDRESS_UDP": {"deref": 1,
                                    "fields": {"pData": F(0, 8)}},
             "_ADDRINFO": {"fields": {"Local": F(0, 8), "Remote": F(0x10, 8)}},
             "_INETAF": {"fields": {"AddressFamily": F(0x18, 2)}}}}
    for s in t["types"].values():
        s["size"] = max(f["offset"] + f["size"] for f in s["fields"].values())
    return {KEY: t}


TIME = 133856000000000000     # 2025-03-04 22:13:20 UTC


class Network(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def build(self, est_tag=b"TcpE"):
        p, _kbase, _ = build.windows_like("x64")
        pages = {}
        for va in range(OBJ, OBJ + 0x3000, 0x1000):
            pages[va] = p.map(va)
        p.map(DATA)
        ep_pa = p.map(EP & ~0xFFF) + (EP & 0xFFF)
        q = lambda va, v: p.write_virtual(va, struct.pack("<Q", v))  # noqa
        af4, af6, af9 = DATA, DATA + 0x40, DATA + 0x80
        for at, fam in ((af4, 2), (af6, 23), (af9, 9)):
            p.write_virtual(at + 0x18, struct.pack("<H", fam))
        # Addresses: 10.0.0.4 (local, through two pointers), 20.7.2.167
        # (remote), 127.0.0.1 (UDP, through one).
        p.write_virtual(DATA + 0x100, bytes([10, 0, 0, 4]))
        q(DATA + 0x110, DATA + 0x100)              # *pData -> address
        q(DATA + 0x120 + 0x10, DATA + 0x110)        # local address record
        p.write_virtual(DATA + 0x140, bytes([20, 7, 2, 167]))
        q(DATA + 0x160, DATA + 0x120)               # addrinfo.Local
        q(DATA + 0x170, DATA + 0x140)               # addrinfo.Remote
        p.write_virtual(DATA + 0x180, bytes([127, 0, 0, 1]))
        q(DATA + 0x190, DATA + 0x180)               # UDP record -> address

        def block(n, tag, freed=False):
            head = OBJ + n * 0x400
            p.write_virtual(head, struct.pack(
                "<BBBB4s", 0, 0, 0x30, 0 if freed else 2, tag))
            return head + 16

        lst = block(0, b"TcpL")
        q(lst + 0x28, af4); q(lst + 0x30, EP); q(lst + 0x40, TIME)  # noqa
        p.write_virtual(lst + 0x72, struct.pack(">H", 22))
        est = block(1, est_tag)
        q(est + 0x10, af4); q(est + 0x18, DATA + 0x160)  # noqa
        p.write_virtual(est + 0x6C, struct.pack("<I", 4))
        p.write_virtual(est + 0x70, struct.pack(">HH", 49749, 443))
        q(est + 0x2D8, EP); q(est + 0x2E8, TIME + 1)  # noqa
        udp = block(3, b"UdpA")
        q(udp + 0x20, af4); q(udp + 0x28, EP); q(udp + 0x58, TIME)  # noqa
        p.write_virtual(udp + 0xA0, struct.pack(">H", 50965))
        q(udp + 0xA8, DATA + 0x190)
        old = block(4, b"UdpA", freed=True)
        q(old + 0x20, af6); q(old + 0x28, EP); q(old + 0x58, TIME)  # noqa
        p.write_virtual(old + 0xA0, struct.pack(">H", 5353))
        # Refused: owner not a process, family 9, state 10.
        bad1 = block(5, b"TcpL")
        q(bad1 + 0x28, af4); q(bad1 + 0x30, DATA + 0x200)  # noqa
        q(bad1 + 0x40, TIME)
        bad2 = block(6, b"TcpL")
        q(bad2 + 0x28, af9); q(bad2 + 0x30, EP); q(bad2 + 0x40, TIME)  # noqa
        bad3 = block(7, b"TcpE")
        q(bad3 + 0x10, af4); q(bad3 + 0x2D8, EP)  # noqa
        p.write_virtual(bad3 + 0x6C, struct.pack("<I", 10))
        path = os.path.join(self.tmp, "mem.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(getattr(img, "close", lambda: None))
        ident = memvirt.identify(img)
        owners = {ep_pa: {"pid": 912, "name": "sshd.exe"}}
        return img, ident, owners

    def run_scan(self, key=KEY, est_tag=b"TcpE", tags=None):
        img, ident, owners = self.build(est_tag)
        t = table()
        if tags:
            t[KEY]["tags"] = tags
        with mock.patch.object(memnet, "tcpip_build",
                               return_value={"base": "0x0", "key": key}), \
                mock.patch.object(memnet, "_owner_map",
                                  return_value=owners):
            return memnet.connections(img, ident, None, table=t)

    def test_build_with_its_own_pool_tag(self):
        # Windows 11 tags TCP connections TTcb; the table says so.
        tags = {"_TCP_ENDPOINT": "TTcb"}
        r = self.run_scan(est_tag=b"TTcb", tags=tags)
        self.assertIn(("TCPv4", 49749, "ESTABLISHED"), [
            (c["protocol"], c["local_port"], c["state"])
            for c in r["connections"]])
        # A TcpE block is not a connection on such a build.
        r = self.run_scan(tags=tags)
        self.assertNotIn("ESTABLISHED", [c["state"]
                                         for c in r["connections"]])

    def test_connections(self):
        r = self.run_scan()
        got = [(c["protocol"], c["local_address"], c["local_port"],
                c["remote_address"], c["remote_port"], c["state"],
                c["pid"], c["freed"]) for c in r["connections"]]
        self.assertEqual(got, [
            ("TCPv4", "0.0.0.0", 22, None, None, "LISTENING", 912, False),
            ("TCPv4", "10.0.0.4", 49749, "20.7.2.167", 443, "ESTABLISHED",
             912, False),
            ("UDPv4", "127.0.0.1", 50965, None, None, None, 912, False),
            ("UDPv6", "::", 5353, None, None, None, 912, True)])
        self.assertEqual(r["connections"][0]["created"],
                         "2025-03-04T22:13:20Z")
        self.assertIn("not from Microsoft's symbols", r["label"])
        self.assertIn("1 of these were found in freed pool blocks",
                      r["findings"][0])

    def test_windows_xp_objects(self):
        p, _kbase, _ = build.windows_like("x86")
        base = 0x80800000
        p.map(base)
        p.map(base + 0x1000)

        def block(n, tag, size, kind=5):
            head = base + n * 0x200
            p.write_virtual(head, struct.pack(
                "<I4s", kind << 25 | (size // 8) << 16, tag))
            return head + 8

        def conn(at, pid, port=1082):
            p.write_virtual(at + 12, bytes([205, 161, 7, 134]) + bytes(
                [192, 168, 2, 7]) + struct.pack(">HH", 80, port)
                + struct.pack("<I", pid))

        def sock(at, pid, port, protocol, when=TIME):
            p.write_virtual(at + 0x2C, bytes(4) + struct.pack(">H", port)
                            + struct.pack("<H", protocol))
            p.write_virtual(at + 0x148, struct.pack("<I", pid))
            p.write_virtual(at + 0x158, struct.pack("<Q", when))

        conn(block(0, b"TCPT", 0x198), 912)
        conn(block(1, b"TCPT", 0x198, kind=0), 2392)     # freed
        sock(block(2, b"TCPA", 0x170), 912, 135, 6)
        sock(block(3, b"TCPA", 0x170), 4, 0, 47)
        # Refused: a PID that is not one, no real time, a small block.
        conn(block(4, b"TCPT", 0x198), 4287933200 + 1)
        sock(block(5, b"TCPA", 0x170), 912, 1, 17, when=1)
        conn(block(6, b"TCPT", 0x10), 912)
        path = os.path.join(self.tmp, "xp.lime")
        build.write_lime(path, bytes(p.mem), [(0, len(p.mem))])
        img = ewf.open_image(path)
        self.addCleanup(img.close)
        key = "tcpip.pdb/91B27CE446904F588CBF4D4E772FEB662"
        owners = {1: {"pid": 912, "name": "svchost.exe"},
                  2: {"pid": 4, "name": "System"},
                  3: {"pid": 4, "name": "other"}}
        with mock.patch.object(memnet, "tcpip_build",
                               return_value={"base": "0x0", "key": key}), \
                mock.patch.object(memnet, "_owner_map",
                                  return_value=owners):
            r = memnet.connections(img, memvirt.identify(img), None)
        end = ("205.161.7.134", 80)
        self.assertEqual(
            [(c["protocol"], c["local_address"], c["local_port"],
              c["remote_address"], c["remote_port"], c["pid"], c["process"],
              c["freed"], c["created"]) for c in r["connections"]],
            [("GRE", "0.0.0.0", 0, None, None, 4, None, False,
              "2025-03-04T22:13:20Z"),
             ("TCPv4", "0.0.0.0", 135, None, None, 912, "svchost.exe", False,
              "2025-03-04T22:13:20Z"),
             ("TCPv4", "192.168.2.7", 1082) + end +
             (912, "svchost.exe", False, None),
             ("TCPv4", "192.168.2.7", 1082) + end + (2392, None, True, None)])
        self.assertIn("does not record a connection's state",
                      r["findings"][0])

    def test_build_not_in_table_is_not_read(self):
        r = self.run_scan(key="tcpip.pdb/FFFF1")
        self.assertNotIn("connections", r)
        self.assertIn("not in Strata's network table", r["unavailable"])

    def test_module_address_not_captured(self):
        img, ident, _owners = self.build()
        with mock.patch.object(memnet.memmod, "kernel_modules",
                               return_value={"modules": [
                                   {"name": "tcpip.sys", "base": None}]}):
            r = memnet.tcpip_build(img, ident, None)
        self.assertIsNone(r["key"])
        self.assertIn("not in the captured memory", r["why"])

    def test_shipped_table_is_well_formed(self):
        for key, t in memnet.load_table().items():
            self.assertRegex(key, r"^tcpip\.pdb/[0-9A-F]{32}[0-9A-F]+$")
            self.assertIn(t["mode"], ("x64", "x86"))
            self.assertTrue(t["checked_on"])
            if "_XP_SOCKET" in t["types"]:
                self.assertEqual(t["mode"], "x86")
                self.assertIn("_XP_CONNECTION", t["types"])
                continue
            for name in ("_TCP_LISTENER", "_UDP_ENDPOINT"):
                self.assertIn("Owner", t["types"][name]["fields"])
            if "_TCP_ENDPOINT" not in t["types"]:
                self.assertTrue(t["not_read"])


if __name__ == "__main__":
    unittest.main()
