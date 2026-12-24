"""Network connections and sockets in a Linux memory image, read with the
running kernel's own symbols and type information (engine/linuxmem.py).

Two sources, put together:

- the tables the kernel finds a socket in when a packet arrives (TCP
  connections and listeners, UDP, raw IP, packet sockets), which /proc/net
  and ss list. They cover every network namespace, so containers too, and
  include connections no process has any more, such as those in TIME_WAIT;
- the open files of every process, which say whose a socket is. They also
  find one that is in no table: a Unix socket (named by its path), or an
  Internet socket that is not bound yet, or that was taken out to hide it.
"""

import ipaddress
import struct

from . import linuxfiles, linuxmem, linuxproc

UNIX, INET, INET6, PACKET = 1, 2, 10, 17
FAMILIES = {INET: "v4", INET6: "v6"}
TCP, UDP, RAW = 6, 17, 3                # RAW is a kind of socket (SOCK_RAW)
PROTOCOLS = {TCP: "TCP", UDP: "UDP", 136: "UDP-Lite", 132: "SCTP",
             262: "MPTCP"}
# For raw sockets, the protocol they receive.
IP_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "ICMPv6",
            255: "sending only"}
KINDS = {1: "stream", 2: "datagram", 3: "raw", 5: "sequenced packets"}
STATES = ("", "ESTABLISHED", "SYN_SENT", "SYN_RCVD", "FIN_WAIT1",
          "FIN_WAIT2", "TIME_WAIT", "CLOSED", "CLOSE_WAIT", "LAST_ACK",
          "LISTENING", "CLOSING", "SYN_RCVD")
TIME_WAIT, CLOSED, NEW_SYN = 6, 7, 12
ETH_ALL = 3
MAX_BUCKETS = 1 << 22
MAX_SOCKETS = 1 << 20


class _Tables:
    """The sockets in the kernel's tables: {address: table}, and how many
    lists could not be followed to their end."""

    def __init__(self, k):
        self.k, self.found, self.lost = k, {}, 0

    def buckets(self, at, count, each, head, link, name):
        """Every socket in a table of `count` places of `each` bytes, a
        list's first entry `head` bytes into each, linked at `link` in a
        socket."""
        if not at or not 0 < count <= MAX_BUCKETS:
            self.lost += 1
            return
        step = max(1, (1 << 20) // each)
        for i in range(0, count, step):
            n = min(step, count - i)
            raw, missing = self.k.paging.read(at + i * each, n * each)
            self.lost += sum(-(-length // each) for _, length in missing)
            for j in range(n):
                first, = struct.unpack_from("<Q", raw, j * each + head)
                if first and not first & 1:
                    self.chain(first, link, name)

    def chain(self, first, link, name):
        got, whole = self.k.chain(first)
        self.lost += not whole
        for node in got:
            if len(self.found) < MAX_SOCKETS:
                self.found.setdefault(node - link, name)

    def tcp(self, info):
        k, t = self.k, self.k.types
        entry = t.offset("sock_common", "skc_nulls_node")
        mask = k.value(info, "inet_hashinfo", "ehash_mask")
        self.buckets(k.value(info, "inet_hashinfo", "ehash"),
                     0 if mask is None else mask + 1,
                     t.struct_size("inet_ehash_bucket"),
                     t.offset("inet_ehash_bucket", "chain"), entry, "tcp")
        mask = k.value(info, "inet_hashinfo", "lhash2_mask")
        # Up to 5.18 or so, listeners are in this table by a link of its own.
        old = t.has("inet_connection_sock", "icsk_listen_portaddr_node")
        self.buckets(
            k.value(info, "inet_hashinfo", "lhash2"),
            0 if mask is None else mask + 1,
            t.struct_size("inet_listen_hashbucket"),
            t.offset("inet_listen_hashbucket",
                     "head" if old else "nulls_head"),
            t.offset("inet_connection_sock", "icsk_listen_portaddr_node")
            if old else entry, "tcp")

    def udp(self, table):
        k, t = self.k, self.k.types
        mask = k.value(table, "udp_table", "mask")
        self.buckets(k.value(table, "udp_table", "hash"),
                     0 if mask is None else mask + 1,
                     t.struct_size("udp_hslot"),
                     t.offset("udp_hslot", "head"),
                     t.offset("sock_common", "skc_node"), "udp")

    def raw(self, info):
        at, size, _ = self.k.types.field("raw_hashinfo", "ht")
        self.buckets(info + at, size // 8, 8, 0,
                     self.k.types.offset("sock_common", "skc_node"), "raw")


def namespaces(k):
    """([every `struct net`, the machine's own first], whether that is all
    of them)."""
    own = k.symbol("init_net")
    at = k.types.offset("net", "list")
    got, whole = k.ring(k.symbol("net_namespace_list"))
    nets = [e - at for e in got]
    return [own] + [n for n in nets if n != own], whole and own in nets


def interfaces(k, net):
    """{number: name} of a namespace's network interfaces."""
    t = k.types
    at = t.offset("net_device", "dev_list")
    name, size, _ = t.field("net_device", "name")
    return {k.value(e - at, "net_device", "ifindex"):
            k.text(e - at + name, size)
            for e in k.ring(net + t.offset("net", "dev_base_head"))[0]}


def _tables(k, nets):
    tables, t = _Tables(k), k.types
    tcp, udp = {k.symbols.get("tcp_hashinfo")}, {k.symbols.get("udp_table")}
    link = t.offset("sock_common", "skc_node")
    for net in nets:
        # From 6.1 on a namespace can have tables of its own.
        if t.has("net", "ipv4.tcp_death_row.hashinfo"):
            tcp.add(k.value(net, "net", "ipv4.tcp_death_row.hashinfo"))
        if t.has("net", "ipv4.udp_table"):
            udp.add(k.value(net, "net", "ipv4.udp_table"))
        if t.has("net", "packet.sklist"):
            first = k.value(net, "net", "packet.sklist.first")
            if first:
                tables.chain(first, link, "packet")
            tables.lost += first is None
    for at in sorted(a for a in tcp if a):
        tables.tcp(at)
    for at in sorted(a for a in udp if a):
        tables.udp(at)
    for name in ("raw_v4_hashinfo", "raw_v6_hashinfo"):
        at = k.symbols.get(name)
        if at:
            tables.raw(at)
    return tables


def owners(tasks):
    """({socket: [(PID, process name, number of the open file)]}, how many
    processes' tables of open files could not be read whole)."""
    k, t = tasks.k, tasks.k.types
    to_socket = t.offset("socket_alloc", "socket") - \
        t.offset("socket_alloc", "vfs_inode")
    ops = k.symbols.get("socket_file_ops")
    out, lost = {}, 0
    for pid, group in linuxfiles.threads_of(tasks).items():
        bad = False
        for files, _thread in linuxfiles.tables(tasks, group):
            got, missing, whole = linuxfiles.table(k, files)
            bad = bad or got is None or missing > 0 or not whole
            for number, file in sorted((got or {}).items()):
                if ops is not None and \
                        k.value(file, "file", "f_op") != ops:
                    continue
                inode = k.value(file, "file", "f_inode")
                if not inode or ops is None and \
                        linuxfiles.fs_type(k, inode) != "sockfs":
                    continue
                sk = k.value(inode + to_socket, "socket", "sk")
                if sk:
                    out.setdefault(sk, []).append(
                        (pid, tasks.name(group[0]), number))
        lost += bad
    return out, lost


def _address(raw):
    if raw is None:
        return None
    a = ipaddress.ip_address(raw)
    if a.version == 6 and a.ipv4_mapped:
        return "::ffff:%s" % a.ipv4_mapped
    return str(a)


def _unix(k, sk):
    """The path or abstract name (as Linux writes it, with @) a Unix
    socket is bound to."""
    at = k.value(sk, "unix_sock", "addr")
    if not at:
        return None if at is None else ""
    size = k.value(at, "unix_address", "len")
    name = k.types.offset("unix_address", "name")
    raw = k.paging.read_present(at + name, size) \
        if size is not None and 2 <= size <= 110 else None
    if raw is None:
        return None
    raw = raw[2:]                       # after the address family
    text = raw.split(b"\0", 1)[0] if raw[:1] != b"\0" else \
        raw.replace(b"\0", b"@")
    return text.decode("utf-8", "backslashreplace")


class _Sockets:

    def __init__(self, k, nets):
        self.k, self.nets, self.names = k, nets, {}

    def interface(self, net, number):
        if net not in self.names:
            self.names[net] = interfaces(self.k, net) if net in self.nets \
                else {}
        return self.names[net].get(number) or "interface %d" % number

    def describe(self, sk, table):
        """One socket, or None when what is there can't be one. `table` is
        the one it is in; without, it was reached from an open file."""
        k, t = self.k, self.k.types
        c = lambda f: k.value(sk, "sock_common", f)     # noqa: E731
        family, state = c("skc_family"), c("skc_state")
        net = c("skc_net.net")
        if family is None or state is None or not 0 < state < len(STATES):
            return None
        # What is left of a connection has a smaller structure.
        whole = state not in (TIME_WAIT, NEW_SYN)
        kind = k.value(sk, "sock", "sk_type") \
            if whole and t.has("sock", "sk_type") else None
        number = k.value(sk, "sock", "sk_protocol") \
            if whole and t.has("sock", "sk_protocol") else None
        row = {"socket": "0x%X" % sk, "local_address": None,
               "local_port": None, "remote_address": None,
               "remote_port": None, "state": None, "detail": None,
               "uid": k.value(sk, "sock", "sk_uid.val") if whole else None,
               "in_table": table is not None,
               "namespace": k.value(net, "net", "ns.inum") if net else None,
               "own_namespace": net == self.nets[0]}
        if family == UNIX:
            row.update(protocol="Unix", local_address=_unix(k, sk),
                       detail=KINDS.get(kind),
                       state={1: "ESTABLISHED", 10: "LISTENING"}.get(state))
            return row
        if family == PACKET:
            kinds = k.value(sk, "packet_sock", "prot_hook.type")
            at = k.value(sk, "packet_sock", "ifindex")
            row.update(protocol="Packet", local_address=None if at is None
                       else self.interface(net, at) if at else
                       "every interface",
                       detail=None if kinds is None else
                       "all traffic" if kinds == ETH_ALL << 8 else
                       "nothing yet" if not kinds else "Ethernet type 0x%04X"
                       % (kinds >> 8 | (kinds & 0xFF) << 8))
            return row
        if family not in FAMILIES:
            return None
        if table == "tcp":
            number, kind = TCP, 1
        size, prefix = (16, "skc_v6_") if family == INET6 else (4, "skc_")
        here, there = (k.paging.read_present(sk + t.offset(
            "sock_common", prefix + f, size), size)
            for f in ("rcv_saddr", "daddr"))
        port, dport = c("skc_num"), c("skc_dport")
        dport = None if dport is None else dport >> 8 | (dport & 0xFF) << 8
        if kind == RAW:
            row.update(protocol="Raw IP" + FAMILIES[family],
                       local_address=_address(here),
                       remote_address=_address(there) if any(there or b"")
                       else None,
                       detail=IP_NAMES.get(port, "protocol %s" % port))
            return row
        name = PROTOCOLS.get(number, "protocol %s" % number)
        connected = bool(dport)
        row.update(protocol=name + FAMILIES[family],
                   local_address=_address(here), local_port=port,
                   remote_address=_address(there) if connected else None,
                   remote_port=dport if connected else None)
        if number in (UDP, 136):
            row["state"] = STATES[1] if state == 1 else None
        else:
            if state == TIME_WAIT and \
                    t.has("inet_timewait_sock", "tw_substate"):
                state = k.value(sk, "inet_timewait_sock", "tw_substate") \
                    or state
            row["state"] = STATES[state] if state < len(STATES) else None
        return row


def connections(phys, progress=None):
    """Every socket from the kernel's tables and the processes' open files,
    with the processes that have it."""
    tasks = linuxproc.Tasks(linuxmem.attach(phys))
    k = tasks.k
    findings = []
    nets, whole = namespaces(k)
    if not whole:
        findings.append("The kernel's list of network namespaces could not "
                        "be followed to its end; sockets of some containers "
                        "may be missing.")
    tables = _tables(k, nets)
    if tables.lost:
        findings.append(
            "%d lists of the kernel's socket tables could not be followed to "
            "their end: they were not captured, or changed while the memory "
            "was being captured." % tables.lost)
    if progress:
        progress(0.3)
    held, lost = owners(tasks)
    if lost:
        findings.append("The open files of %d processes could not all be "
                        "read, so a socket of theirs may show no process."
                        % lost)
    reader = _Sockets(k, nets)
    rows, other, hidden = [], 0, []
    for sk in dict.fromkeys(list(tables.found) + list(held)):
        table = tables.found.get(sk)
        r = reader.describe(sk, table)
        if r is None:
            other += table is None
            continue
        r["processes"] = [{"pid": p, "name": n, "fd": fd}
                          for p, n, fd in held.get(sk, ())]
        rows.append(r)
        if table is None and r["protocol"][:3] in ("TCP", "UDP") and (
                r["state"] not in (None, "CLOSED") or
                r["protocol"][:3] == "UDP" and r["local_port"]):
            hidden.append(r)
    if hidden and not tables.lost:
        findings.append(
            "In no table of the kernel's, though a process has it open and "
            "it is in use: %s. A socket can be between the two for a moment; "
            "otherwise it was taken out to hide it." % ", ".join(
                "%s %s:%s (PID %d)" % (
                    r["protocol"], r["local_address"], r["local_port"],
                    r["processes"][0]["pid"]) for r in hidden[:8]))
    if other:
        findings.append(
            "%d open sockets of other kinds (such as netlink, by which "
            "programs talk to the kernel) are not listed here; each process's "
            "open files show them." % other)
    order = {"TCP": 0, "UDP": 1, "Raw": 2, "Pac": 3, "Uni": 5}
    rows.sort(key=lambda r: (order.get(r["protocol"][:3], 4), r["protocol"],
                             r["state"] != "LISTENING", r["local_port"] or 0,
                             r["local_address"] or ""))
    return {"os": "Linux", "connections": rows, "findings": findings,
            "layout": k.key, "namespaces": len(nets)}
