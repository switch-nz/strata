"""Builds a small physical memory image of a make-believe x86-64 Linux
kernel: page tables, a vmcoreinfo page, a symbol table in each of the forms
kernels have used, type information (BTF) with offsets of its own, and
processes, with modules, open files and sockets when a test adds them. Only
what the engine/linux*.py modules read."""

import struct

PAGE = 0x1000
KERNEL_MAP = 0xFFFFFFFF80000000
TEXT = 0xFFFFFFFF81000000
DIRECT = 0xFFFF888000000000
MODULES = 0xFFFFFFFFC0000000
PHYS_BASE = -0xF00000                   # the kernel starts at 1 MiB
SIZE = 8 << 20
REMOVED = 0xDEAD000000000122

# name: (size, [(member, byte offset, type)]). A type is a number of bytes,
# ("array", bytes, count), "ptr", or the name of another structure here. A
# member without a name is an unnamed structure inside this one.
STRUCTS = {
    "list_head": (16, [("next", 0, "ptr"), ("prev", 8, "ptr")]),
    "hlist_node": (16, [("next", 0, "ptr"), ("pprev", 8, "ptr")]),
    "kid": (4, [("val", 0, 4)]),
    "timespec64": (16, [("tv_sec", 0, 8), ("tv_nsec", 8, 8)]),
    "timekeeper": (64, [("wall_to_monotonic", 16, "timespec64"),
                        ("offs_real", 40, 8), ("offs_boot", 48, 8)]),
    "unnamed_state": (16, [("__state", 0, 4), ("exit_state", 4, 4),
                           ("flags", 8, 4)]),
    "task_struct": (512, [
        ("", 0, "unnamed_state"), ("tasks", 24, "list_head"),
        ("pid", 40, 4), ("tgid", 44, 4), ("real_parent", 48, "ptr"),
        ("group_leader", 56, "ptr"), ("signal", 64, "ptr"),
        ("real_cred", 72, "ptr"), ("mm", 80, "ptr"), ("fs", 88, "ptr"),
        ("start_boottime", 96, 8), ("sched_class", 104, "ptr"),
        ("comm", 112, ("array", 1, 16)), ("pid_links", 128, "hlist_node"),
        ("worker_private", 144, "ptr"), ("files", 152, "ptr")]),
    "signal_struct": (16, [("nr_threads", 8, 4)]),
    "cred": (64, [(n, 8 + 4 * i, "kid") for i, n in enumerate((
        "uid", "gid", "suid", "sgid", "euid", "egid", "fsuid", "fsgid"))]),
    "kthread": (32, [("full_name", 16, "ptr")]),
    "mm_struct": (128, [("pgd", 8, "ptr"), ("arg_start", 16, 8),
                        ("arg_end", 24, 8), ("env_start", 32, 8),
                        ("env_end", 40, 8), ("exe_file", 48, "ptr")]),
    "path": (16, [("mnt", 0, "ptr"), ("dentry", 8, "ptr")]),
    "file": (64, [("f_mode", 0, 4), ("f_flags", 4, 4), ("f_inode", 8, "ptr"),
                  ("f_path", 16, "path"), ("f_op", 32, "ptr"),
                  ("f_pos", 40, 8)]),
    "fs_struct": (64, [("pwd", 24, "path")]),
    "qstr": (16, [("hash", 0, 4), ("len", 4, 4), ("name", 8, "ptr")]),
    "dentry": (64, [("d_hash", 0, "hlist_node"), ("d_parent", 16, "ptr"),
                    ("d_name", 24, "qstr")]),
    "vfsmount": (16, [("mnt_root", 0, "ptr")]),
    "mount": (64, [("mnt_parent", 16, "ptr"), ("mnt_mountpoint", 24, "ptr"),
                   ("mnt", 32, "vfsmount")]),
    "xarray": (16, [("xa_head", 8, "ptr")]),
    "idr": (24, [("idr_rt", 0, "xarray")]),
    "pid_namespace": (64, [("idr", 16, "idr")]),
    "xa_node": (576, [("shift", 0, 1), ("slots", 40, ("array", 8, 64))]),
    "pid": (64, [("tasks", 16, ("array", 8, 4))]),
    # modules
    "kobject": (64, [("name", 0, "ptr"), ("entry", 8, "list_head")]),
    "kset": (64, [("list", 0, "list_head")]),
    "module_kobject": (72, [("kobj", 0, "kobject"), ("mod", 64, "ptr")]),
    "rb_node": (24, [("rb_right", 8, "ptr"), ("rb_left", 16, "ptr")]),
    "rb_root": (8, [("rb_node", 0, "ptr")]),
    "latch_tree_node": (48, [("node", 0, ("array", 8, 6))]),
    "latch_tree_root": (24, [("tree", 8, ("array", 8, 2))]),
    "mod_tree_node": (56, [("mod", 0, "ptr"), ("node", 8, "latch_tree_node")]),
    "mod_tree_root": (40, [("root", 0, "latch_tree_root")]),
    "module_memory": (72, [("base", 0, "ptr"), ("size", 8, 4),
                           ("mtn", 16, "mod_tree_node")]),
    "atomic": (4, [("counter", 0, 4)]),
    "module": (320, [
        ("state", 0, 4), ("list", 8, "list_head"),
        ("name", 24, ("array", 1, 56)), ("mkobj", 80, "module_kobject"),
        ("version", 160, "ptr"), ("srcversion", 168, "ptr"),
        ("taints", 176, 8), ("refcnt", 184, "atomic"),
        ("source_list", 192, "list_head"), ("mem", 208, "module_memory")]),
    "module_use": (48, [("source_list", 0, "list_head"),
                        ("source", 32, "ptr")]),
    # open files
    "files_struct": (64, [("fdt", 32, "ptr")]),
    "fdtable": (56, [("max_fds", 0, 4), ("fd", 8, "ptr")]),
    "inode": (128, [("i_mode", 0, 2), ("i_sb", 40, "ptr"), ("i_ino", 64, 8),
                    ("i_private", 72, "ptr")]),
    "super_block": (64, [("s_type", 40, "ptr")]),
    "file_system_type": (16, [("name", 0, "ptr")]),
    "ns_common": (24, [("ops", 8, "ptr"), ("inum", 16, 4)]),
    "proc_ns_operations": (8, [("name", 0, "ptr")]),
    # sockets
    "hlist_head": (8, [("first", 0, "ptr")]),
    "possible_net": (8, [("net", 0, "ptr")]),
    "sock_common": (136, [
        ("skc_daddr", 0, 4), ("skc_rcv_saddr", 4, 4), ("skc_dport", 12, 2),
        ("skc_num", 14, 2), ("skc_family", 16, 2), ("skc_state", 18, 1),
        ("skc_net", 48, "possible_net"), ("skc_v6_daddr", 56,
                                          ("array", 1, 16)),
        ("skc_v6_rcv_saddr", 72, ("array", 1, 16)),
        ("skc_node", 104, "hlist_node"),
        ("skc_nulls_node", 104, "hlist_node")]),
    "sock": (160, [("__sk_common", 0, "sock_common"),
                   ("sk_socket", 136, "ptr"), ("sk_type", 144, 2),
                   ("sk_protocol", 146, 2), ("sk_uid", 148, "kid")]),
    "socket": (32, [("sk", 24, "ptr")]),
    "socket_alloc": (160, [("socket", 0, "socket"),
                           ("vfs_inode", 32, "inode")]),
    "inet_hashinfo": (80, [("ehash", 0, "ptr"), ("ehash_mask", 16, 4),
                           ("lhash2_mask", 60, 4), ("lhash2", 64, "ptr")]),
    "inet_ehash_bucket": (8, [("chain", 0, "hlist_head")]),
    "inet_listen_hashbucket": (16, [("nulls_head", 8, "hlist_head")]),
    "udp_table": (24, [("hash", 0, "ptr"), ("mask", 16, 4)]),
    "udp_hslot": (16, [("head", 0, "hlist_head")]),
    "raw_hashinfo": (40, [("ht", 8, ("array", 8, 4))]),
    "netns_packet": (16, [("sklist", 0, "hlist_head")]),
    "net": (128, [("list", 0, "list_head"), ("ns", 16, "ns_common"),
                  ("dev_base_head", 48, "list_head"),
                  ("packet", 64, "netns_packet")]),
    "net_device": (64, [("name", 0, ("array", 1, 16)),
                        ("dev_list", 16, "list_head"), ("ifindex", 32, 4)]),
    "packet_type": (16, [("type", 0, 2)]),
    "packet_sock": (192, [("ifindex", 164, 4),
                          ("prot_hook", 168, "packet_type")]),
    "unix_address": (8, [("len", 0, 4), ("name", 8, ("array", 1, 0))]),
    "unix_sock": (176, [("addr", 160, "ptr")]),
    "inet_timewait_sock": (144, [("tw_substate", 140, 1)]),
}


def make_btf(structs=None):
    structs = structs or STRUCTS
    strings, names = bytearray(b"\0"), {}

    def name(s):
        if s not in names:
            names[s] = len(strings)
            strings.extend(s.encode() + b"\0")
        return names[s] if s else 0

    names[""] = 0
    # 1 to 4: unsigned numbers of 1, 2, 4 and 8 bytes; 5: a void pointer.
    out = b"".join(struct.pack("<IIII", name("u%d" % (n * 8)), 1 << 24, n,
                               n * 8) for n in (1, 2, 4, 8))
    out += struct.pack("<III", 0, 2 << 24, 0)
    numbers = {1: 1, 2: 2, 4: 3, 8: 4, "ptr": 5}
    ids, nxt = {}, 6
    arrays = {}
    for s, (_size, members) in structs.items():
        for _m, _o, t in members:
            if isinstance(t, tuple) and t not in arrays:
                arrays[t] = nxt
                out += struct.pack("<IIIIII", 0, 3 << 24, 0, numbers[t[1]],
                                   3, t[2])
                nxt += 1
    for s in structs:
        ids[s] = nxt
        nxt += 1
    for s, (size, members) in structs.items():
        out += struct.pack("<III", 0 if s.startswith("unnamed") else name(s),
                           4 << 24 | len(members), size)
        for m, off, t in members:
            out += struct.pack("<III", name(m), arrays.get(t) or
                               numbers.get(t) or ids[t], off * 8)
    return struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(out), len(out),
                       len(strings)) + out + bytes(strings)


class LinuxMemory:
    """`form` is how the symbol table stores addresses: "percpu" (up to
    6.14), "plain" or "place" (each relative to its own entry). `listed`
    puts the table's address in vmcoreinfo, as 6.0 and later do."""

    def __init__(self, form="percpu", listed=True, btf=True, five=False,
                 btf_data=None):
        self.mem = bytearray(SIZE)
        self.module_pages = {}
        self.form, self.listed, self.five = form, listed, five
        self.symbols = {"_stext": TEXT}
        self._next = 0x100000           # kernel image, from 1 MiB
        self._heap = 0x500000           # everything else
        self.alloc_image(PAGE)          # the code
        self.pgd = self.alloc_image(PAGE, "init_top_pgt", PAGE)
        self.symbols["swapper_pg_dir"] = self.pgd
        self._map_kernel()
        self.alloc_image(16, "init_uts_ns")
        for i, c in enumerate(("fair", "rt", "dl", "stop", "idle")):
            self.alloc_image(16, c + "_sched_class")
        at = self.alloc_image(8, "page_offset_base")
        self.poke(at, struct.pack("<Q", self.direct))
        self.init_task = self.alloc_image(512, "init_task")
        self.poke(self.init_task + 112, b"swapper/0\0")
        self.pid_ns = self.alloc_image(64, "init_pid_ns")
        core = self.alloc_image(128, "tk_core")
        real = 1_700_000_100 * 10**9 + 5
        self.poke(core + 8 + 16, struct.pack(
            "<qq", -1_700_000_101, 10**9 - 5))
        self.poke(core + 8 + 40, struct.pack("<qq", real, 100 * 10**9))
        self.tasks, self.table = [], {}
        self.modules, self.kinds = [], {}
        self.sockets, self.nets = {}, []
        for name, size in (("modules", 16), ("mod_tree", 40),
                           ("tcp_hashinfo", 80), ("udp_table", 24),
                           ("raw_v4_hashinfo", 40), ("init_net", 128),
                           ("net_namespace_list", 16),
                           ("socket_file_ops", 16)):
            self.alloc_image(size, name)
        self.kset = self.alloc(64)
        self.poke(self.alloc_image(8, "module_kset"),
                  struct.pack("<Q", self.kset))
        net = self.symbols["init_net"]
        self.poke(net + 32, struct.pack("<I", 4026531840))
        self.nets.append(net)
        self.interface(net, 1, b"lo")
        if btf:
            data = btf_data or make_btf()
            at = self.alloc_image(len(data), "__start_BTF", PAGE)
            self.poke(at, data)
            self.symbols["__stop_BTF"] = at + len(data)
            self.alloc_image(0, align=PAGE)

    # --- memory ----------------------------------------------------------------

    @property
    def direct(self):
        return 0xFF11000000000000 if self.five else DIRECT

    def phys(self, va):
        if va & ~(PAGE - 1) in self.module_pages:
            return self.module_pages[va & ~(PAGE - 1)] + va % PAGE
        return va - KERNEL_MAP + PHYS_BASE if va >= KERNEL_MAP else \
            va - self.direct

    def poke(self, va, data):
        pa = self.phys(va)
        self.mem[pa:pa + len(data)] = data

    def alloc_image(self, size, symbol=None, align=16):
        self._next += -self._next % align
        va = self._next - PHYS_BASE + KERNEL_MAP
        self._next += size
        if symbol:
            self.symbols[symbol] = va
        return va

    def alloc(self, size, align=64):
        self._heap += -self._heap % align
        at = self._heap
        self._heap += size
        return self.direct + at

    def _entry(self, table, index, value):
        self.mem[table + index * 8:table + index * 8 + 8] = struct.pack(
            "<Q", value)

    def _down(self, top, va):
        """The physical address of the page table for `va`, made if
        needed."""
        table = top
        for shift in ([48] if self.five else []) + [39, 30, 21]:
            i = va >> shift & 511
            e, = struct.unpack_from("<Q", self.mem, table + i * 8)
            if not e & 1:
                e = self.phys(self.alloc(PAGE, PAGE)) | 0x67
                self._entry(table, i, e)
            table = e & 0xFFFFFFFFF000
        return table

    def map(self, top, va, pa, flags=0x67):
        self._entry(self._down(top, va), va >> 12 & 511, pa | flags)

    def _map_kernel(self):
        top = self.phys(self.pgd)
        for pa in range(0, SIZE, PAGE):
            self.map(top, self.direct + pa, pa, 0x63)
        for pa in range(0x100000, 0x500000, PAGE):
            self.map(top, pa - PHYS_BASE + KERNEL_MAP, pa, 0x63)

    # --- processes ----------------------------------------------------------------

    def path(self, parts, mnt=None, deleted=False):
        """(mount, dentry) of a path in the root filesystem, or in one
        mounted at `mnt` (a pair from this function)."""
        root = self.alloc(64)
        self.poke(root + 16, struct.pack("<Q", root))
        mount = self.alloc(64)
        above, at = (mnt[0] - 32, mnt[1]) if mnt else (mount, root)
        self.poke(mount + 16, struct.pack("<QQQ", above, at, root))
        d = root
        for part in parts:
            raw = part.encode()
            n = self.alloc(len(raw))
            self.poke(n, raw)
            child = self.alloc(64)
            self.poke(child, struct.pack("<QQQIIQ", 0, d, d, 0, len(raw), n))
            d = child
        if deleted:
            self.poke(d + 8, bytes(8))
        return mount + 32, d

    def process(self, pid, name, parent=None, listed=True, table=True,
                args=None, env=(), exe=None, cwd=None, uid=0, state=1,
                exit_state=0, start=0, kernel_name=None, scan=True,
                no_access=False, end=b"\0"):
        t = self.alloc(512)
        signal, cred = self.alloc(16), self.alloc(64)
        self.poke(signal + 8, struct.pack("<I", 1))
        self.poke(cred + 8, struct.pack("<I", uid) * 8)
        mm = fs = private = 0
        if args is not None:
            mm = self.alloc(128)
            pgd = self.alloc(PAGE, PAGE)
            page = self.alloc(PAGE, PAGE)
            raw = b"\0".join(args) + end
            area = raw + b"".join(e + b"\0" for e in env)
            self.poke(page + 0x100, area)
            va, pa = 0x7FFC00000000, self.phys(page)
            if no_access:
                self.map(self.phys(pgd), va, ~pa & 0xFFFFFFFFFF000, 0x120)
            else:
                self.map(self.phys(pgd), va, pa)
            self.poke(mm + 8, struct.pack(
                "<QQQQQ", pgd, va + 0x100, va + 0x100 + len(raw),
                va + 0x100 + len(raw), va + 0x100 + len(area)))
            if exe:
                f = self.alloc(64)
                self.poke(f + 16, struct.pack("<QQ", *exe))
                self.poke(mm + 48, struct.pack("<Q", f))
        if cwd:
            fs = self.alloc(64)
            self.poke(fs + 24, struct.pack("<QQ", *cwd))
        if kernel_name:
            private, n = self.alloc(32), self.alloc(64)
            self.poke(n, kernel_name + b"\0")
            self.poke(private + 16, struct.pack("<Q", n))
        self.poke(t, struct.pack("<III", state, exit_state,
                                 0x200000 if kernel_name else 0))
        self.poke(t + 40, struct.pack(
            "<IIQQQQQQQQ", pid, pid, parent or self.init_task, t, signal,
            cred, mm, fs, start, self.symbols["fair_sched_class"]
            if scan else 0))
        self.poke(t + 112, name.ljust(16, b"\0"))
        self.poke(t + 144, struct.pack("<Q", private))
        self.poke(t + 24, struct.pack("<QQ", self.init_task + 24, REMOVED))
        if listed:
            self.tasks.append(t)
        if table:
            self.table[pid] = t
        return t

    # --- modules -----------------------------------------------------------------

    def module(self, name, listed=True, sysfs=True, tree=True, state=0,
               uses=0, taints=0, used_by=()):
        """A loaded module, two pages of its own in the modules' part of the
        address space: code, then its structure."""
        va = MODULES + len(self.modules) * 4 * PAGE
        for i in range(2):
            self.module_pages[va + i * PAGE] = pa = \
                self.phys(self.alloc(PAGE, PAGE))
            self.map(self.phys(self.pgd), va + i * PAGE, pa)
        m = va + PAGE + 64
        self.poke(m, struct.pack("<I", state))
        self.poke(m + 24, name)
        self.poke(m + 80 + 64, struct.pack("<Q", m))
        self.poke(m + 176, struct.pack("<QI", taints, uses + 1))
        self.poke(m + 208, struct.pack("<QI", va, 2 * PAGE))
        self.poke(m + 208 + 16, struct.pack("<Q", m))
        uses_at = [self.alloc(48) for _ in used_by]
        for at, user in zip(uses_at, used_by):
            self.poke(at + 32, struct.pack("<Q", user))
        self.ring([m + 192] + uses_at)
        self.modules.append((m, listed, sysfs, tree))
        return m

    def ring(self, entries):
        for i, e in enumerate(entries):
            self.poke(e, struct.pack("<QQ", entries[(i + 1) % len(entries)],
                                     entries[i - 1]))

    def _link_modules(self):
        """The list, /sys/module (with a part of the kernel itself, which
        has no module), and the tree: here each node the right child of the
        one before."""
        self.ring([self.symbols["modules"]] + [
            m + 8 for m, listed, _s, _t in self.modules if listed])
        built_in = self.alloc(72)
        self.ring([self.kset, built_in + 8] + [
            m + 80 + 8 for m, _l, sysfs, _t in self.modules if sysfs])
        at = self.symbols["mod_tree"] + 8
        for m, _l, _s, tree in self.modules:
            if tree:
                node = m + 208 + 16 + 8
                self.poke(at, struct.pack("<Q", node))
                at = node + 8

    # --- open files and sockets --------------------------------------------------

    def text(self, raw):
        at = self.alloc(len(raw) + 1)
        self.poke(at, raw + b"\0")
        return at

    def filesystem(self, name):
        if name not in self.kinds:
            kind, sb = self.alloc(16), self.alloc(64)
            self.poke(kind, struct.pack("<Q", self.text(name)))
            self.poke(sb + 40, struct.pack("<Q", kind))
            self.kinds[name] = sb
        return self.kinds[name]

    def file(self, path, kind=b"ext4", mode=0o100644, number=7, flags=0,
             position=0, can=1, inode=None, op=0, private=0):
        """An open file; `path` is a pair from path()."""
        inode = inode or self.alloc(128)
        self.poke(inode, struct.pack("<H", mode))
        self.poke(inode + 40, struct.pack("<Q", self.filesystem(kind)))
        self.poke(inode + 64, struct.pack("<QQ", number, private))
        f = self.alloc(64)
        self.poke(f, struct.pack("<IIQQQQQ", can, flags, inode, path[0],
                                 path[1], op, position))
        return f

    def open(self, task, files, size=64):
        """Give `task` a table of open files: {number: file}."""
        at, fdt, fd = self.alloc(64), self.alloc(56), \
            self.alloc(size * 8, PAGE)
        self.poke(at + 32, struct.pack("<Q", fdt))
        self.poke(fdt, struct.pack("<QQ", size, fd))
        for n, f in files.items():
            self.poke(fd + n * 8, struct.pack("<Q", f))
        self.poke(task + 152, struct.pack("<Q", at))
        return at

    def socket(self, family, state, local=b"", port=0, remote=b"", dport=0,
               kind=1, protocol=6, table=None, net=None, uid=0, extra=b"",
               number=0):
        """A socket and the open file for it: (socket, file)."""
        sk = self.alloc(192)
        if len(local) == 16 or len(remote) == 16:
            self.poke(sk + 56, remote.ljust(16, b"\0") + local)
        else:
            self.poke(sk, remote.ljust(4, b"\0") + local.ljust(4, b"\0"))
        self.poke(sk + 12, struct.pack(">H", dport) + struct.pack(
            "<HHB", port, family, state))
        self.poke(sk + 48, struct.pack("<Q", net or self.symbols["init_net"]))
        self.poke(sk + 144, struct.pack("<HHI", kind, protocol, uid))
        self.poke(sk + 160, extra)
        if table is not None:
            self.sockets.setdefault(table, []).append(sk)
        alloc = self.alloc(160)
        self.poke(alloc + 24, struct.pack("<Q", sk))
        return sk, self.file(self.path([]), b"sockfs", 0o140777, number,
                             inode=alloc + 32,
                             op=self.symbols["socket_file_ops"], can=3)

    def namespace(self, number):
        net = self.alloc(128)
        self.poke(net + 32, struct.pack("<I", number))
        self.ring([net + 48])
        self.nets.append(net)
        return net

    def interface(self, net, number, name):
        d = self.alloc(64)
        self.poke(d, name)
        self.poke(d + 32, struct.pack("<I", number))
        self.ring([net + 48, d + 16])

    def _link_sockets(self):
        """Two buckets in each table; all of a kind go in the second."""
        def chain(first_at, socks, end):
            for sk in socks:
                self.poke(first_at, struct.pack("<Q", sk + 104))
                first_at = sk + 104
            self.poke(first_at, struct.pack("<Q", end))

        self.ring([self.symbols["net_namespace_list"]] + self.nets)
        tcp, udp = self.symbols["tcp_hashinfo"], self.symbols["udp_table"]
        e, l, u = (self.alloc(32) for _ in range(3))
        self.poke(tcp, struct.pack("<QQI", e, 0, 1))
        self.poke(tcp + 60, struct.pack("<IQ", 1, l))
        self.poke(udp, struct.pack("<QQI", u, 0, 1))
        for at in (e, l + 8):
            self.poke(at, struct.pack("<Q", 1))
        chain(e + 8, self.sockets.get("tcp", ()), 3)
        chain(l + 24, self.sockets.get("listen", ()), 3)
        chain(u + 16, self.sockets.get("udp", ()), 0)
        chain(self.symbols["raw_v4_hashinfo"] + 16,
              self.sockets.get("raw", ()), 0)
        chain(self.symbols["init_net"] + 64,
              self.sockets.get("packet", ()), 0)

    def _link(self):
        self._link_modules()
        self._link_sockets()
        ring = [self.init_task] + self.tasks
        for i, t in enumerate(ring):
            self.poke(t + 24, struct.pack(
                "<QQ", ring[(i + 1) % len(ring)] + 24, ring[i - 1] + 24))
        if not self.table:
            return
        nodes = {}
        top = self.alloc(576)
        self.poke(top, b"\x06")
        for pid, t in self.table.items():
            hi, lo = divmod(pid, 64)
            if hi not in nodes:
                nodes[hi] = self.alloc(576)
                self.poke(top + 40 + 8 * hi, struct.pack(
                    "<Q", nodes[hi] + 2))
            p = self.alloc(64)
            self.poke(p + 16, struct.pack("<Q", t + 128))
            self.poke(nodes[hi] + 40 + 8 * lo, struct.pack("<Q", p))
        self.poke(self.pid_ns + 24, struct.pack("<Q", top + 2))

    # --- symbols --------------------------------------------------------------------

    def _kallsyms(self):
        """Every symbol, each letter its own token, with 1,100 more so the
        table is as big as the smallest that is looked for."""
        for i in range(1100):
            self.symbols["filler_%d" % i] = TEXT + i
        rows = sorted(self.symbols.items(), key=lambda kv: kv[1])
        tokens = [bytes([i]) if i else b"" for i in range(256)]
        table = b"".join(t + b"\0" for t in tokens)
        index, pos = b"", 0
        for t in tokens:
            index += struct.pack("<H", pos)
            pos += len(t) + 1
        names, marks = b"", []
        for i, (n, _) in enumerate(rows):
            if not i % 256:
                marks.append(len(names))
            names += bytes([len(n) + 1]) + b"D" + n.encode()
        at = {}

        def put(name, data):
            at[name] = self.alloc_image(len(data), align=8)
            self.poke(at[name], data)
        size = len(rows) * 4
        offsets = self.alloc_image(size, align=8)
        at["offsets"] = offsets
        self.poke(offsets, b"".join(struct.pack(
            "<i", {"percpu": TEXT - 1 - va, "plain": va - TEXT,
                   "place": va - offsets - 4 * i}[self.form])
            for i, (_, va) in enumerate(rows)))
        if self.form != "place":
            put("relative_base", struct.pack("<Q", TEXT))
        put("num_syms", struct.pack("<Q", len(rows)))
        put("names", names)
        put("markers", struct.pack("<%dI" % len(marks), *marks))
        put("token_table", table)
        put("token_index", index)
        return at

    def note(self, release="6.1.0-test", **changes):
        """A vmcoreinfo page's text."""
        v = {"SYMBOL(%s)" % n: "%x" % self.symbols[n] for n in (
            "init_uts_ns", "swapper_pg_dir", "_stext", "init_top_pgt")}
        if self.listed:
            v.update(("SYMBOL(kallsyms_%s)" % n, "%x" % va)
                     for n, va in self.at.items() if n != "markers")
        v["NUMBER(phys_base)"] = str(PHYS_BASE)
        v["NUMBER(pgtable_l5_enabled)"] = str(int(self.five))
        v.update(changes)
        return ("OSRELEASE=%s\nBUILD-ID=%s\nPAGESIZE=4096\n" % (
            release, "ab" * 20) + "".join(
                "%s=%s\n" % kv for kv in v.items())).encode()

    def finish(self):
        self._link()
        self.at = self._kallsyms()
        self.poke(self.alloc(PAGE, PAGE), self.note())
        banner = b"Linux version 6.1.0-test (builder@test) #1 SMP\0"
        self.poke(self.alloc(256), banner)
        return bytes(self.mem)
