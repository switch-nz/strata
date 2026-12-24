"""Network connections and listening sockets in a Windows memory image.

The structures are tcpip.sys's own, and Microsoft's public symbols for
tcpip.sys carry no types, so these offsets cannot come from symbols the
way the kernel's do (engine/kernelsyms.py). They come from
engine/nettables.json instead: one entry per exact tcpip.sys build, keyed
like the kernel's (the PDB name, GUID and age from tcpip.sys's own debug
record in memory). Every offset there was checked against the memory of a
machine running that build. A build that is not in the table is not read:
offsets are never borrowed from a neighbouring build. Everything shown
from this module carries that label.

Connection objects are found by their pool allocations (tags TcpE for TCP
connections, TcpL for listening TCP sockets, UdpA for UDP sockets), the
way the process scan finds processes. Each candidate is kept only if its
owner is a process object found in the same image, its address family is
IPv4 or IPv6 and its creation time is a real time; a connection whose
block was freed is kept and marked, since what follows a freed block's
header may already be reused.

Windows XP keeps two other kinds of object: connections (tag TCPT), which
name both ends and the owning process, and sockets (tag TCPA, its "address
objects"), which name one end, the IP protocol and when it was opened. They
hold the owner's PID, not a pointer to its process object, so a candidate
is kept only if its values are ones Windows can have written: a possible
PID and, for a socket, a real time and protocol number.
"""

import ipaddress
import json
import os
import struct

from . import memmod, memproc, memvirt

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE_PATH = os.path.join(HERE, "nettables.json")
TAGS = {b"TcpE": "_TCP_ENDPOINT", b"TcpL": "_TCP_LISTENER",
        b"UdpA": "_UDP_ENDPOINT"}
XP_TAGS = {b"TCPT": "_XP_CONNECTION", b"TCPA": "_XP_SOCKET"}
AF_INET, AF_INET6 = 2, 23
MAX_PID = 1 << 24
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE",
                255: "Raw IP"}
XP_NOTES = [
    "Windows XP does not record a connection's state here, or in a socket "
    "row whether a TCP socket was listening: it can also be the local end of "
    "an outgoing connection.",
    "IPv6 sockets are not read on Windows XP (a separate driver, "
    "tcpip6.sys, keeps them)."]
STATES = ["CLOSED", "LISTENING", "SYN_SENT", "SYN_RCVD", "ESTABLISHED",
          "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK",
          "", "", "TIME_WAIT", "DELETE_TCB"]
SCAN_CHUNK = 16 << 20
WINDOW = 0x40                 # how far past the pool header an object may start
LABEL = ("Read with offsets Strata keeps for this exact tcpip.sys build, "
         "checked against memory from a machine running it. Microsoft's "
         "public symbols for tcpip.sys carry no structure layouts, so "
         "these offsets are not from Microsoft's symbols.")


class NetworkError(Exception):

    def __init__(self, message):
        super().__init__(message)
        self.message = message


def load_table(path=TABLE_PATH):
    with open(path, encoding="utf-8") as f:
        return json.load(f)["builds"]


def tcpip_build(phys, ident, layout):
    """tcpip.sys as loaded: {"base", "key"} with key the PDB name, GUID and
    age of its own debug record ("tcpip.pdb/GUIDage"), or a reason it
    could not be read."""
    mods = memmod.kernel_modules(phys, ident, layout)
    paging = memvirt.Paging(phys, int(ident["dtb"], 16), ident["mode"])

    def read(va, n):
        data, missing = paging.read(va, n)
        return None if missing else data

    for m in mods.get("modules", []):
        if (m.get("name") or "").lower() != "tcpip.sys":
            continue
        if m["base"] is None:
            return {"base": None, "key": None,
                    "why": "tcpip.sys's address on the module list was not "
                           "in the captured memory, so its exact build is "
                           "not known."}
        base = int(m["base"], 16)
        pe = memvirt.parse_pe(read, base)
        if pe is None:
            return {"base": m["base"], "key": None,
                    "why": "tcpip.sys's header was not in the captured "
                           "memory, so its exact build is not known."}
        cv = memvirt.codeview_of(read, base, pe)
        rec = read(cv, 24 + 64) if cv else None
        if not rec or rec[:4] != b"RSDS":
            return {"base": m["base"], "key": None,
                    "why": "tcpip.sys's debug record was not in the "
                           "captured memory, so its exact build is not "
                           "known."}
        name = rec[24:].split(b"\0", 1)[0].decode("ascii", "replace")
        age = struct.unpack_from("<I", rec, 20)[0]
        key = "%s/%s%X" % (name.lower(), memvirt.guid_text(rec[4:20]), age)
        return {"base": m["base"], "key": key}
    return {"base": None, "key": None,
            "why": "tcpip.sys is not on the kernel's module list."}


def _address(r, at, family):
    """The address stored at kernel address `at` as text, or None."""
    n = 4 if family == AF_INET else 16
    raw = r.raw(at, n)
    if raw is None:
        return None
    return str(ipaddress.ip_address(raw))


class _Net:

    def __init__(self, phys, ident, table):
        self.phys = phys
        self.paging = memvirt.Paging(phys, int(ident["dtb"], 16),
                                     ident["mode"])
        self.r = memproc._Reader(self.paging, table)
        self.t = table
        self.ptr = table["pointer_size"]
        self.unit = table["pool_unit"]

    def f(self, struct_name, field):
        return self.t["types"][struct_name]["fields"].get(field)

    def at(self, base, struct_name, field):
        return base + self.t["types"][struct_name]["fields"][field]["offset"]

    def ptr_at(self, va):
        v = self.r.pointer(va)
        return self.paging.canonical(v) if v else v

    def local_from(self, local_ptr, family, kind="_LOCAL_ADDRESS"):
        """LocalAddr (a local address record of type `kind`) -> its
        address; False if a pointer on the way is unreadable."""
        data = self.ptr_at(self.at(local_ptr, kind, "pData"))
        for _ in range(self.t["types"][kind].get("deref", 1) - 1):
            if not data:
                break
            data = self.ptr_at(data)
        if not data:
            return False
        return _address(self.r, data, family) or False


def _owner_map(phys, ident, layout):
    """{physical address of a process object: process} for the processes
    on the list and those found by the scan."""
    out = {}
    got = memproc.processes(phys, ident, layout)
    for p in got["processes"]:
        if p.get("physical"):
            out[int(p["physical"], 16)] = p
    return out


def connections(phys, ident, layout, table=None, progress=None):
    """{"tcpip": {...}, "label", "connections": [...], "findings": [...]}
    or {"unavailable": reason}."""
    build = tcpip_build(phys, ident, layout)
    if not build.get("key"):
        return {"tcpip": build, "unavailable": build.get("why")}
    builds = load_table() if table is None else table
    t = builds.get(build["key"])
    if t is None:
        return {"tcpip": build, "unavailable":
                "This tcpip.sys build (%s) is not in Strata's network "
                "table, so its connections are not read. Offsets are "
                "never borrowed from another build." % build["key"]}
    if t.get("mode") != ident["mode"]:
        return {"tcpip": build, "unavailable":
                "Strata's table entry for this tcpip.sys build is for "
                "another processor mode."}
    n = _Net(phys, ident, t)
    # Pool tags, as the table gives them where a build differs (Windows 11
    # tags TCP connections TTcb).
    tags = {(t.get("tags") or {}).get(v, k.decode()).encode("ascii"): v
            for k, v in list(TAGS.items()) + list(XP_TAGS.items())}
    owners = _owner_map(phys, ident, layout)
    kernel_lo = memvirt.kernel_range(ident["mode"])[0]
    rows, seen = [], set()
    runs = phys.runs_present()
    total = sum(x for _, x in runs) or 1
    done = 0
    for start, length in runs:
        pos = start
        while pos < start + length:
            size = min(SCAN_CHUNK, start + length - pos)
            data = phys.read_at(pos, size + 4)
            for tag, struct_name in tags.items():
                # A build's table names the kinds of object it has.
                if struct_name not in t["types"]:
                    continue
                i = data.find(tag)
                while 0 <= i < size:
                    head = pos + i - t["pool_tag_offset"]
                    if head % n.unit == 0:
                        for row in _candidates(n, head, struct_name, owners,
                                               kernel_lo):
                            k = (row["physical"], row["protocol"])
                            if k not in seen:
                                seen.add(k)
                                rows.append(row)
                    i = data.find(tag, i + 1)
            pos += size
            done += size
            if progress:
                progress(done / total)
    rows.sort(key=lambda x: (x["protocol"], x["local_port"] or 0,
                             x["physical"]))
    findings = [t["not_read"]] if t.get("not_read") else []
    if "_XP_SOCKET" in t["types"]:
        findings += XP_NOTES
    freed = sum(1 for x in rows if x["freed"])
    if freed:
        findings.append(
            "%d of these were found in freed pool blocks: the connection "
            "had been closed, and what follows a freed block's header may "
            "already be reused." % freed)
    return {"tcpip": build, "label": LABEL, "connections": rows,
            "findings": findings}


def _candidates(n, head, struct_name, owners, kernel_lo):
    """The connection object in the pool block at physical `head`, tried
    at each pointer-aligned start just past the header."""
    hdr = n.phys.read_at(head, n.unit)
    if len(hdr) < n.unit:
        return []
    # Pool type: the top byte of the header's first word on x64, its top
    # seven bits on x86. Zero means the block was freed.
    freed = (hdr[3] >> 1 == 0) if n.ptr == 4 else (hdr[3] == 0)
    if struct_name in XP_TAGS.values():
        # The object starts straight after the header and fills its block.
        size = (struct.unpack_from("<H", hdr, 2)[0] & 0x1FF) * n.unit
        if size < n.unit + n.t["types"][struct_name]["size"]:
            return []
        row = _read_xp(n, head + n.unit, struct_name, owners)
        if row is None:
            return []
        row["freed"] = freed
        return [row]
    for skip in range(n.unit, n.unit + WINDOW, n.ptr):
        pa = head + skip
        row = _read_at_physical(n, pa, struct_name, owners, kernel_lo)
        if row is not None:
            row["freed"] = freed
            return [row]
    return []


def _read_xp(n, pa, struct_name, owners):
    """A Windows XP connection or socket at physical `pa`, or None."""
    t = n.t["types"][struct_name]
    raw = n.phys.read_at(pa, t["size"])
    if n.phys.present(pa, t["size"]) != [(pa, t["size"])]:
        return None

    def field(name, order="little"):
        f = t["fields"][name]
        return int.from_bytes(raw[f["offset"]:f["offset"] + f["size"]],
                              order)

    def address(name):
        at = t["fields"][name]["offset"]
        return str(ipaddress.IPv4Address(raw[at:at + 4]))

    pid = field("Pid")
    if not pid or pid % 4 or pid >= MAX_PID:
        return None
    named = {p.get("name") for p in owners.values() if p.get("pid") == pid}
    row = {"physical": "0x%X" % pa, "pid": pid, "process": None,
           "owner": None, "created": None, "state": None,
           "remote_address": None, "remote_port": None,
           "local_address": address("LocalAddr"),
           "local_port": field("LocalPort", "big")}
    if struct_name == "_XP_CONNECTION":
        row["protocol"] = "TCPv4"
        row["remote_address"] = address("RemoteAddr")
        row["remote_port"] = field("RemotePort", "big")
        if not row["local_port"] or not row["remote_port"]:
            return None
    else:
        created, protocol = field("CreateTime"), field("Protocol")
        if not memproc.FILETIME_MIN <= created <= memproc.FILETIME_MAX or \
                not 0 < protocol < 256:
            return None
        row["created"] = memproc.filetime(created)
        row["protocol"] = IP_PROTOCOLS.get(
            protocol, "IP protocol %d" % protocol) + (
                "v4" if protocol in (6, 17) else "")
    # A PID can have been used again: name the process only if every one
    # found with it has the same name.
    if len(named) == 1:
        row["process"] = named.pop()
    return row


def _read_at_physical(n, pa, struct_name, owners, kernel_lo):
    t = n.t["types"][struct_name]
    raw = n.phys.read_at(pa, t["size"])
    if len(raw) < t["size"] or n.phys.present(pa, t["size"]) != \
            [(pa, t["size"])]:
        return None
    pfmt = "<Q" if n.ptr == 8 else "<I"

    def field_ptr(name):
        f = t["fields"].get(name)
        if f is None:
            return None
        v = struct.unpack_from(pfmt, raw, f["offset"])[0]
        return n.paging.canonical(v) if v else 0

    def field_u16be(name):
        f = t["fields"].get(name)
        return None if f is None else \
            struct.unpack_from(">H", raw, f["offset"])[0]

    owner_va = field_ptr("Owner")
    if not owner_va or owner_va < kernel_lo:
        return None
    try:
        owner_pa = n.paging.translate(owner_va)[0]
    except memvirt.Unavailable:
        return None
    proc = owners.get(owner_pa)
    if proc is None:
        return None
    # Some builds keep no creation time in some of these objects (Vista's
    # listeners and connections); where there is one it must be real.
    created = 0
    if "CreateTime" in t["fields"]:
        created = struct.unpack_from(
            "<Q", raw, t["fields"]["CreateTime"]["offset"])[0]
    if created and not \
            memproc.FILETIME_MIN <= created <= memproc.FILETIME_MAX:
        return None
    af_ptr = field_ptr("InetAF")
    if not af_ptr or af_ptr < kernel_lo:
        return None
    fam = n.r.raw(n.at(af_ptr, "_INETAF", "AddressFamily"), 2)
    if fam is None:
        return None
    family = struct.unpack("<H", fam)[0]
    if family not in (AF_INET, AF_INET6):
        return None
    v6 = family == AF_INET6
    row = {"physical": "0x%X" % pa, "pid": proc.get("pid"),
           "process": proc.get("name"), "owner": "0x%X" % owner_va,
           "created": memproc.filetime(created), "state": None,
           "remote_address": None, "remote_port": None}
    if struct_name == "_TCP_ENDPOINT":
        state = struct.unpack_from(
            "<I", raw, t["fields"]["State"]["offset"])[0]
        if state >= len(STATES) or not STATES[state]:
            return None
        row["protocol"] = "TCPv6" if v6 else "TCPv4"
        row["state"] = STATES[state]
        row["local_port"] = field_u16be("LocalPort")
        row["remote_port"] = field_u16be("RemotePort")
        info = field_ptr("AddrInfo")
        local = remote = None
        if info and info >= kernel_lo:
            lp = n.ptr_at(n.at(info, "_ADDRINFO", "Local"))
            local = n.local_from(lp, family) if lp else None
            rp = n.ptr_at(n.at(info, "_ADDRINFO", "Remote"))
            remote = _address(n.r, rp, family) if rp else None
        row["local_address"] = local or None
        row["remote_address"] = remote
    else:
        tcp = struct_name == "_TCP_LISTENER"
        row["protocol"] = ("TCP" if tcp else "UDP") + ("v6" if v6 else "v4")
        if tcp:
            row["state"] = "LISTENING"
        row["local_port"] = field_u16be("Port")
        lp = field_ptr("LocalAddr")
        local = n.local_from(lp, family, t.get("local_address",
                                               "_LOCAL_ADDRESS")) \
            if lp else None
        if local is False:
            return None
        row["local_address"] = local or ("::" if v6 else "0.0.0.0")
    return row
