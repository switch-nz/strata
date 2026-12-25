"""Check what Strata reads from the memory of Linux kernels started for the
purpose against what those kernels said about themselves, and against
Volatility 3.

A distribution's kernel package is booted in QEMU with a small known set of
processes (tests/linuxboot/), which writes what Linux reports about each one
to its console. The machine is then stopped and its memory saved, so the
image is of one moment, and the record is of a few seconds before it.

    python tests/crosscheck_linuxboot.py boot --kernel linux-image-X.deb \\
        [--modules linux-modules-X.deb] --out DIR [--cpu max]
    python tests/crosscheck_linuxboot.py check DIR [DIR ...] \\
        [--results docs/CROSSCHECK-LINUXBOOT-RESULTS.md]

`boot` needs qemu-system-x86_64, a static busybox, gcc, cpio, dpkg-deb and
zstd.
With `--cpu max` the machine has five-level page tables. `check` compares
with Volatility too where DIR/isf holds symbols for the kernel (dwarf2json
from its debug package) and STRATA_VOL_PYTHON names a Python that has
Volatility 3. Nothing here touches evidence.
"""

import argparse
import datetime
import glob
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent import futures

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import (ewf, linuxfiles, linuxmem, linuxmod, linuxnet,  # noqa: E402
                    linuxproc)
from crosscheck_knownstate import Check  # noqa: E402

MEMORY = 512
LOW48 = (1 << 48) - 1
# In the order they are loaded: each after the ones it uses.
MODULES = ("llc.ko", "stp.ko", "garp.ko", "mrp.ko", "8021q.ko", "bridge.ko",
           "dummy.ko numdummies=2")


# --- making the image ------------------------------------------------------------

def add_modules(deb, work, root):
    subprocess.run(["dpkg-deb", "-x", deb, work + "/mods"], check=True)
    os.makedirs(root + "/modules")
    for m in MODULES:
        name = m.split()[0]
        path = glob.glob(work + "/mods/**/" + name + "*", recursive=True)[0]
        if path.endswith(".zst"):
            subprocess.run(["zstd", "-dq", path, "-o",
                            root + "/modules/" + name], check=True)
        else:
            shutil.copy(path, root + "/modules/" + name)
    with open(root + "/modules/order", "w") as fh:
        fh.write("\n".join(MODULES) + "\n")


def boot(deb, out, cpu, modules=None, timeout=600):
    os.makedirs(out)
    work = tempfile.mkdtemp()
    try:
        subprocess.run(["dpkg-deb", "-x", deb, work + "/deb"], check=True)
        kernel = glob.glob(work + "/deb/boot/vmlinuz*")[0]
        root = work + "/root"
        for d in ("bin", "proc", "sys", "tmp", "dev"):
            os.makedirs(os.path.join(root, d))
        shutil.copy(shutil.which("busybox"), root + "/bin/busybox")
        shutil.copy(HERE + "/linuxboot/init", root + "/init")
        os.chmod(root + "/init", 0o700)
        subprocess.run(["gcc", "-static", "-O1", "-pthread", "-o",
                        root + "/known", HERE + "/linuxboot/known.c"],
                       check=True)
        if modules:
            add_modules(modules, work, root)
        names = "\n".join(os.path.relpath(os.path.join(d, f), root)
                          for d, ds, fs in os.walk(root) for f in ds + fs)
        with open(work + "/initrd", "wb") as fh:
            subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=root,
                           input=names.encode(), stdout=fh, check=True)
        console = os.path.abspath(out) + "/console.txt"
        control = work + "/qmp"
        vm = subprocess.Popen(
            ["qemu-system-x86_64", "-cpu", cpu, "-m", str(MEMORY), "-smp",
             "2", "-display", "none", "-no-reboot", "-nic", "none",
             "-kernel", kernel, "-initrd", work + "/initrd", "-append",
             "console=ttyS0 rdinit=/init quiet panic=1", "-serial",
             "file:" + console, "-monitor", "none", "-qmp",
             "unix:%s,server,nowait" % control], stdin=subprocess.DEVNULL)
        try:
            stop = time.time() + timeout
            while True:
                time.sleep(1)
                if os.path.exists(console):
                    with open(console, "rb") as fh:
                        if b"\nTRUTH-END" in fh.read():
                            break
                if vm.poll() is not None or time.time() > stop:
                    with open(console, errors="replace") as fh:
                        raise SystemExit("The kernel did not start:\n"
                                         + fh.read()[-4000:])
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(control)
                talk = s.makefile("rw")
                talk.readline()
                for name, args in (
                        ("qmp_capabilities", {}), ("stop", {}),
                        ("pmemsave", {
                            "val": 0, "size": MEMORY << 20, "filename":
                            os.path.abspath(out) + "/memory.mem"})):
                    talk.write(json.dumps({"execute": name,
                                           "arguments": args}) + "\n")
                    talk.flush()
                    while True:
                        r = json.loads(talk.readline())
                        if "error" in r:
                            raise SystemExit("%s: %s" % (name, r["error"]))
                        if "return" in r:
                            break
        finally:
            vm.kill()
            vm.wait()
    finally:
        shutil.rmtree(work)


def read_truth(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    body = text.split("TRUTH-START", 1)[1].split("TRUTH-END")[0]
    t = {"processes": {}, "symbols": {}, "net": {}, "modules": []}
    p = None
    for line in body.replace("\r", "").splitlines():
        word, _, rest = line.partition(" ")
        if word == "P":
            p = t["processes"].setdefault(int(rest), {
                "fd": {}, "info": {}, "maps": []})
        elif word == "SYM":
            va, _kind, name = rest.split()
            t["symbols"][name] = int(va, 16)
        elif word == "NET":
            kind, _, row = rest.partition(" ")
            t["net"].setdefault(kind, []).append(row)
        elif word == "NSNET":
            pid, kind, row = rest.split(" ", 2)
            t["net"].setdefault((int(pid), kind), []).append(row)
        elif word == "MODULE":
            t["modules"].append(rest)
        elif word in ("VERSION", "SYMCOUNT", "BTIME", "NOW"):
            t[word.lower()] = rest
        elif line[:4] in ("Uid:", "Gid:"):
            p[line[:3]] = [int(v) for v in line[4:].split()]
        elif word == "fd":
            n, _, what = rest.partition(" ")
            p["fd"][int(n)] = what
        elif word == "info":
            n, _, what = rest.partition(" ")
            p["info"][int(n)] = what.split()
        elif word == "maps":
            p["maps"].append(rest)
        elif p is not None:
            p[word] = rest
    return t


# --- against Linux itself -----------------------------------------------------------

def same_name(want, got):
    """/proc adds what a worker thread is doing to its name ("-events", or
    "+" while it does it), and before 6.10 or so gave only 15 characters
    where the kernel keeps the whole name."""
    return want == got or (got.startswith("kworker/") and (
        want.startswith((got + "-", got + "+")) or want == got[:15]))


def check_processes(c, phys, truth, listing):
    listed = {p["pid"]: p for p in listing["processes"] if p["on_list"]}
    btime = int(truth["btime"].split()[1])
    for pid, q in sorted(truth["processes"].items()):
        p = listed.get(pid)
        if not c("Processes", "PID %d listed" % pid, p is not None,
                 "%s is not listed" % q.get("comm")):
            continue
        stat = q["stat"][q["stat"].rindex(")") + 2:].split()
        what = "PID %d (%s) " % (pid, q["comm"])
        c("Processes", what + "name", same_name(q["comm"], p["name"]),
          "Strata %s" % p["name"])
        c("Processes", what + "parent", p["ppid"] == int(stat[1]),
          "Linux %s, Strata %s" % (stat[1], p["ppid"]))
        c("Processes", what + "threads", p["threads"] ==
          (len(q["tasks"].split()) or 1), "Strata %s" % p["threads"])
        # Between the two a process that works can start or stop doing so.
        if p["state"] != stat[0] and "R" in (p["state"], stat[0]):
            c.note("Processes", what + "state", "%s, then %s" % (
                stat[0], p["state"]))
        else:
            c("Processes", what + "state", p["state"] == stat[0],
              "Linux %s, Strata %s" % (stat[0], p["state"]))
        c("Processes", what + "users", q["Uid"] == [
            p[f] for f in ("uid", "euid", "suid", "fsuid")] and q["Gid"] == [
            p[f] for f in ("gid", "egid", "sgid", "fsgid")], "Strata %s" % p)
        # Linux gives whole seconds for when it started.
        at = datetime.datetime.strptime(
            p["created"][:-1].ljust(26, "0") if "." in p["created"] else
            p["created"][:-1] + ".000000", "%Y-%m-%dT%H:%M:%S.%f").replace(
            tzinfo=datetime.timezone.utc).timestamp()
        since = at - btime - int(stat[19]) / 100
        c("Processes", what + "start", 0 <= since < 1.02,
          "%.2f s from Linux's" % since)
        d = linuxproc.details(phys, int(p["task"], 16))
        args = b"" if d["arguments"] is None else b"\0".join(
            a.encode() for a in d["arguments"]) + b"\0"
        want = bytes.fromhex(q["cmdline"])
        c("Process details", what + "command line",
          want.rstrip(b"\0") == args.rstrip(b"\0"),
          "Linux %r, Strata %r" % (want, args))
        env = b"".join(b"=".join(v.encode() for v in e) + b"\0"
                       for e in d["environment"] or [])
        c("Process details", what + "environment",
          bytes.fromhex(q["environ"]) == env, "Strata %r" % env)
        c("Process details", what + "program", (q["exe"] or None) == d["exe"],
          "Linux %s, Strata %s" % (q["exe"], d["exe"]))
        c("Process details", what + "folder", (q["cwd"] or None) == d["cwd"],
          "Linux %s, Strata %s" % (q["cwd"], d["cwd"]))
    for pid in sorted(set(listed) - set(truth["processes"])):
        c.note("Processes", "PID %d (%s)" % (pid, listed[pid]["name"]),
               "started after Linux was asked")


TAGS = {"live": "Live", "loading": "Loading", "unloading": "Unloading"}


def as_proc_modules(m):
    """A module as its line of /proc/modules."""
    return "%s %s %s %s %s 0x%s%s" % (
        m["name"], m["size"], m["uses"], "".join(
            u + "," for u in m["used_by"]) or "-", TAGS.get(m["state"]),
        m["base"][2:].lower(), " (%s)" % m["taints"] if m["taints"] else "")


class Altered:
    """A memory image with some bytes changed."""

    def __init__(self, phys, changes):
        self._phys, self._changes = phys, changes

    def __getattr__(self, name):
        if name.startswith("strata_"):
            raise AttributeError(name)
        return getattr(self._phys, name)

    def read_at(self, at, n):
        data = bytearray(self._phys.read_at(at, n))
        for pa, raw in self._changes:
            for i, b in enumerate(raw):
                if 0 <= pa + i - at < len(data):
                    data[pa + i - at] = b
        return bytes(data)


def unlink(k, entry):
    """What taking an entry off a list writes to memory: its neighbours
    pointed at each other."""
    a, b = k.pointer(entry), k.pointer(entry + 8)
    to = [(b, a)]
    if a and not a & 1:
        to.append((a + 8, b))
    return [(k.paging.translate(va)[0], v.to_bytes(8, "little"))
            for va, v in to]


def check_modules(c, phys, lines):
    r = linuxmod.modules(phys)
    c("Kernel modules", "nothing hidden", not r["findings"], r["findings"])
    got = {m["name"]: m for m in r["modules"] if m["on_list"]}
    for line in lines:
        name = line.split()[0]
        mine = as_proc_modules(got[name]) if name in got else None
        c("Kernel modules", name, mine == line.rstrip(),
          "Linux %r, Strata %r" % (line, mine))
        c("Kernel modules", name + " in every source", name in got and all(
            got[name][s] for s, _ in linuxmod.SOURCES), "not in all")
    for name in sorted(set(got) - {n.split()[0] for n in lines}):
        c("Kernel modules", name, False, "Linux does not list it")
    return r


def check_hidden_module(c, phys):
    """A module taken off the list, and out of /sys/module, as rootkits do
    it."""
    k = linuxmem.attach(phys)
    m = int([m for m in linuxmod.modules(phys)["modules"]
             if m["name"] == "dummy"][0]["module"], 16)
    t = k.types
    first = unlink(k, m + t.offset("module", "list"))
    both = first + unlink(k, m + t.offset("module", "mkobj.kobj.entry"))
    for changes, gone in ((first, ("the module list",)),
                          (both, ("the module list", "/sys/module"))):
        r = linuxmod.modules(Altered(phys, changes))
        c("Hidden on purpose", "module missing from " + " and ".join(gone),
          len(r["findings"]) == 1 and r["findings"][0].startswith(
              "Module dummy is loaded, but missing from %s." % " and ".join(
                  gone)), r["findings"])


def check_files(c, phys, truth, listing):
    listed = {p["pid"]: p for p in listing["processes"] if p["on_list"]}
    for pid, q in sorted(truth["processes"].items()):
        if pid not in listed:
            continue                    # said by check_processes
        r = linuxfiles.open_files(phys, int(listed[pid]["task"], 16))
        what = "PID %d (%s) " % (pid, q["comm"])
        got = {f["fd"]: f for f in r["files"]}
        c("Open files", what + "numbers", set(got) == set(q["fd"]) and
          not r["findings"], "Linux %s, Strata %s %s" % (
              sorted(q["fd"]), sorted(got), r["findings"]))
        for fd, name in q["fd"].items():
            f = got.get(fd)
            if f is None:
                continue
            c("Open files", what + "%d" % fd, name == f["name"],
              "Linux %s, Strata %s" % (name, f["name"]))
            info = q["info"][fd]
            if name == "/init" and pid == 1:
                continue                # it is reading this script on
            # Linux shows two flags without storing them so: that it is
            # closed by exec is kept elsewhere, and O_LARGEFILE is shown.
            c("Open files", what + "%d position and flags" % fd,
              [int(info[1]), int(info[3], 8) & ~0o2000000] == [
                  f["position"], f["flags"]], "Linux %s, Strata %s, %o" % (
                  info, f["position"], f["flags"]))


def proc_net_address(text):
    raw, port = text.split(":")
    raw = b"".join(bytes.fromhex(raw[i:i + 8])[::-1]
                   for i in range(0, len(raw), 8))
    return linuxnet._address(raw), int(port, 16)


def from_proc_net(kind, rows):
    """/proc/net/tcp and its like as (protocol, local, port, remote, port,
    state, inode, user)."""
    out = []
    for f in (r.split() for r in rows[1:]):
        six = kind.endswith("6")
        (a, p), (b, q) = (proc_net_address(f[i]) for i in (1, 2))
        state = linuxnet.STATES[int(f[3], 16)]
        inode, uid = int(f[9]), int(f[7])
        if kind[:3] == "raw":
            out.append(("Raw IP" + ("v6" if six else "v4"), a, None, None,
                        None, linuxnet.IP_NAMES.get(p, "protocol %d" % p),
                        inode, uid))
            continue
        if kind[:3] == "udp" and state != "ESTABLISHED":
            state = None
        out.append((kind[:3].upper() + ("v6" if six else "v4"), a, p,
                    b if q else None, q or None, state, inode,
                    None if state == "TIME_WAIT" else uid))
    return out


def as_proc_net(phys, r, inodes):
    k = linuxmem.attach(phys)
    held = [inodes.get((p["pid"], p["fd"])) for p in r["processes"]]
    return (r["protocol"], r["local_address"], r["local_port"],
            r["remote_address"], r["remote_port"],
            r["detail"] if r["protocol"][:3] == "Raw" else r["state"],
            held[0] if held else _inode(k, int(r["socket"], 16), r), r["uid"])


def _inode(k, sk, r):
    """The number of a socket no process has open."""
    if r["state"] == "TIME_WAIT":
        return 0
    s = k.value(sk, "sock", "sk_socket")
    t = k.types
    return k.value(s - t.offset("socket_alloc", "socket") + t.offset(
        "socket_alloc", "vfs_inode"), "inode", "i_ino") if s else 0


def check_sockets(c, phys, truth):
    """The kernel's tables against /proc/net, each socket's owner against
    /proc/PID/fd."""
    net = linuxnet.connections(phys)
    c("Sockets", "nothing hidden", not [
        f for f in net["findings"] if "of other kinds" not in f],
      net["findings"])
    inodes = {(pid, fd): int(name[8:-1])
              for pid, q in truth["processes"].items()
              for fd, name in q["fd"].items() if name.startswith("socket:[")}
    rows = net["connections"]
    owned = {}
    for r in rows:
        for p in r["processes"]:
            owned[p["pid"], p["fd"]] = r
    skipped = len(set(inodes) - set(owned))
    other = [f for f in net["findings"] if "of other kinds" in f]
    c("Sockets", "every open socket listed", bool(other) or not skipped,
      "%d are not" % skipped)
    want = {own: [] for own in (True, False)}
    for kind, lines in truth["net"].items():
        own = isinstance(kind, str)
        name = kind if own else kind[1]
        if name[:3] in ("tcp", "udp", "raw"):
            want[own] += from_proc_net(name, lines)
    for own, title in ((True, ""), (False, "other namespace: ")):
        got = [as_proc_net(phys, r, inodes) for r in rows
               if r["in_table"] and r["own_namespace"] == own
               and r["protocol"] != "Packet"]
        for w in sorted(want[own], key=str):
            if w[5] == "TIME_WAIT" and w not in got:
                c.note("Sockets", title + "%s" % (w,), "its minute was over")
                continue
            c("Sockets", title + "%s %s:%s %s" % (w[0], w[1], w[2], w[5]),
              w in got, "not found with these values")
        for g in got:
            c("Sockets", title + "%s %s:%s %s is Linux's" % (
                g[0], g[1], g[2], g[5]), g in want[own], "%s" % (g,))
    unix = {}
    for line in truth["net"].get("unix", ())[1:]:
        f = line.split(None, 7)
        unix[int(f[6])] = (f[3], f[4], f[7] if len(f) > 7 else "")
    for key, inode in sorted(inodes.items()):
        r = owned.get(key)
        if inode not in unix or r is None:
            continue
        flags, kind, path = unix[inode]
        c("Sockets", "Unix %d %s" % (inode, path), (
            r["protocol"], r["local_address"], r["detail"],
            r["state"] == "LISTENING") == (
            "Unix", path, linuxnet.KINDS[int(kind)], int(flags, 16)
            & 0x10000 != 0),
          "%s" % r)
    packets = sorted((f[-1], f[3], f[4]) for f in (
        line.split() for line in truth["net"].get("packet", ())[1:]))
    c("Sockets", "packet sockets", packets == sorted((
        str(inodes.get((r["processes"][0]["pid"], r["processes"][0]["fd"]))),
        "0003" if r["detail"] == "all traffic" else r["detail"],
        "1" if r["local_address"] == "lo" else r["local_address"])
        for r in rows if r["protocol"] == "Packet"), packets)
    return net


def check_hidden_socket(c, phys):
    """A listener taken out of the kernel's table, which its process still
    has open."""
    k = linuxmem.attach(phys)
    r = [r for r in linuxnet.connections(phys)["connections"]
         if r["local_port"] == 4242 and r["state"] == "LISTENING"][0]
    old = k.types.has("inet_connection_sock", "icsk_listen_portaddr_node")
    at = int(r["socket"], 16) + (
        k.types.offset("inet_connection_sock", "icsk_listen_portaddr_node")
        if old else k.types.offset("sock_common", "skc_nulls_node"))
    r = linuxnet.connections(Altered(phys, unlink(k, at)))
    c("Hidden on purpose", "listening socket out of the table", any(
        f.startswith("In no table of the kernel's") and
        "TCPv4 127.0.0.1:4242 (PID" in f for f in r["findings"]),
      r["findings"])


def check_symbols(c, kernel, truth):
    c("Kernel", "symbols", kernel.symbols.count == int(truth["symcount"]),
      "Linux %s, Strata %d" % (truth["symcount"], kernel.symbols.count))
    for name, va in truth["symbols"].items():
        c("Kernel", name, kernel.symbols.get(name) == va, "Strata %s"
          % kernel.symbols.get(name))


def check_no_access(c, folder, phys, listing):
    """A page Linux still holds for a process that has no access to it."""
    with open(folder + "/console.txt", errors="replace") as fh:
        m = re.search(r"NOACCESS (\d+) ([0-9a-f]+)", fh.read())
    p = [p for p in listing["processes"] if p["pid"] == int(m.group(1))][0]
    k = linuxmem.attach(phys)
    mm = k.value(int(p["task"], 16), "task_struct", "mm")
    user = k.user(k.value(mm, "mm_struct", "pgd"))
    c("Kernel", "page without access", user.read(int(m.group(2), 16), 26)[0]
      == b"known page without access\0", "not read")


# --- against Volatility ----------------------------------------------------------------

def volatility(folder, plugin):
    out = subprocess.run(
        [os.path.join(os.path.dirname(os.environ["STRATA_VOL_PYTHON"]),
                      "vol"), "-q", "--offline", "-r",
         "json", "-s", os.path.join(folder, "isf"), "-f",
         os.path.join(folder, "memory.mem"), "linux." + plugin],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if out.returncode:
        raise SystemExit("Volatility's %s failed: %s" % (
            plugin, out.stderr.decode()[-2000:]))
    return json.loads(out.stdout)


PLUGINS = ("pslist.PsList", "pidhashtable.PIDHashTable", "psscan.PsScan",
           "psaux.PsAux", "envars.Envars", "lsmod.Lsmod", "lsof.Lsof",
           "sockstat.Sockstat")


def same_start(theirs, ours, boot):
    """Whether two start times agree. Volatility counts from the whole second
    the machine started in, as `ps` does; Strata from the moment itself."""
    def when(text):
        return datetime.datetime.strptime(
            text[:19] + (text[19:].rstrip("Z").split("+")[0] or ".0"),
            "%Y-%m-%dT%H:%M:%S.%f")
    if not theirs or not ours or not boot:
        return not theirs and not ours
    part = when(boot) - when(boot).replace(microsecond=0)
    return abs((when(ours) - when(theirs) - part).total_seconds()) < 1e-5


def leader_of(phys, at):
    """Where the task structure at a physical address says it is itself (it
    names the first task of its process; these are the first)."""
    k = linuxmem.attach(phys)
    off = k.types.offset("task_struct", "group_leader", 8)
    base = k.pointer(k.symbols.get("page_offset_base"))
    return int.from_bytes(phys.read_at(at + off, 8), "little") - base


def check_volatility(c, folder, phys, listing):
    area = "Volatility"
    with futures.ThreadPoolExecutor(4) as pool:
        vol = dict(zip(PLUGINS, pool.map(
            lambda p: volatility(folder, p), PLUGINS)))
    rows = {int(p["task"], 16) & LOW48: p for p in listing["processes"]}
    theirs = {v["OFFSET (V)"] & LOW48: v
              for v in vol["pslist.PsList"]}
    mine = {va for va, p in rows.items() if p["on_list"]}
    # Its last thread has gone (Z), or its users have been given up already.
    ended = {va for va in mine - set(theirs)
             if rows[va]["state"] == "Z" or rows[va]["ended"]}
    if ended:
        c.note(area, "task list", "Volatility leaves out processes that have "
               "ended and are still on the list; Linux lists them, "
               "and so does Strata: PID %s" % ", ".join(
                   str(rows[a]["pid"]) for a in sorted(ended)))
    c(area, "task list", set(theirs) == mine - ended, "only Volatility: %s, only "
      "Strata: %s" % ([theirs[a]["COMM"] for a in set(theirs) - mine],
                      [rows[a]["name"] for a in mine - set(theirs)]))
    fields = (("PID", "pid"), ("PPID", "ppid"), ("UID", "uid"),
              ("GID", "gid"), ("EUID", "euid"), ("EGID", "egid"))
    for va, v in theirs.items():
        p = rows.get(va)
        if p is None:
            continue
        c(area, "PID %d" % v["PID"], p["name"][:15] == v["COMM"][:15] and all(
            v[a] == p[b] for a, b in fields), "%s, Strata %s" % (v, p))
        c(area, "PID %d start" % v["PID"], same_start(
            v["CREATION TIME"], p["created"], listing["boot_time"]),
          "%s, Strata %s" % (v["CREATION TIME"], p["created"]))
    hashed = {v["OFFSET"] & LOW48
              for v in vol["pidhashtable.PIDHashTable"]
              if v["PID"] == v["TID"]}
    table = {va for va, p in rows.items() if p["in_table"]}
    c(area, "PID table", hashed == table, "%d, Strata %d" % (
        len(hashed), len(table)))
    found = {v["OFFSET (P)"] for v in vol["psscan.PsScan"]
             if v["PID"] == v["TID"]}
    every = {int(p["physical"], 16) for p in listing["processes"]}
    copies = {at for at in found - every if leader_of(phys, at) in every}
    if copies:
        c.note(area, "scan", "%d of Volatility's are copies, lying elsewhere "
               "in memory, of task structures that are on both lists: each "
               "names the original as itself" % len(copies))
        found -= copies
    ours = {int(p["physical"], 16) for p in listing["processes"]
            if p["in_scan"]}
    c(area, "scan", found == ours, "only Volatility: %s, only Strata: %s" % (
        sorted(found - ours), sorted(ours - found)))
    args = {v["PID"]: v["ARGS"] for v in vol["psaux.PsAux"]}
    env = {}
    for v in vol["envars.Envars"]:
        env.setdefault(v["PID"], []).append([v["KEY"], v["VALUE"]])
    for va in sorted(mine):
        p = rows[va]
        d = linuxproc.details(phys, int(p["task"], 16))
        what = "PID %d " % p["pid"]
        if d.get("renamed_itself"):
            c.note(area, what + "command line", "the process wrote over its "
                   "arguments; Strata gives what Linux itself gives then, "
                   "which goes on into the environment, and Volatility stops "
                   "at the arguments")
        elif d["arguments"] is not None:
            c(area, what + "command line", " ".join(d["arguments"])
              == args.get(p["pid"]), "%r, Strata %r" % (
                  args.get(p["pid"]), d["arguments"]))
        c(area, what + "environment", (d["environment"] or [])
          == env.get(p["pid"], []), "%s" % env.get(p["pid"]))
    check_volatility_more(c, phys, listing, vol)


def check_volatility_more(c, phys, listing, vol):
    """Modules, open files and sockets."""
    area = "Volatility"
    mods = {int(m["module"], 16) & LOW48: m
            for m in linuxmod.modules(phys)["modules"] if m["on_list"]}
    theirs = {v["Offset"] & LOW48: v["Module Name"]
              for v in vol["lsmod.Lsmod"]}
    c(area, "modules", theirs == {a: m["name"] for a, m in mods.items()},
      "%s, Strata %s" % (theirs, mods))
    files = {}
    for p in listing["processes"]:
        if p["on_list"]:
            for f in linuxfiles.open_files(phys, int(p["task"], 16))["files"]:
                files[p["pid"], f["fd"]] = (f["name"], f["inode"])
    # It puts a space before the path of a deleted file.
    theirs = {(v["PID"], v["FD"]): (v["Path"].strip(), v["Inode"])
              for v in vol["lsof.Lsof"] if v["PID"] == v["TID"]}
    numbered = 0
    for key in sorted(set(files) | set(theirs)):
        name, inode = files.get(key, ("", 0))
        if name.startswith("anon_inode:") and theirs.get(key) in (
                ("anon_inode:[%d]" % inode, inode),
                ("<unsupported d_op symbol> pidfs_dname:[%d]" % inode, inode)):
            numbered += 1
            continue
        c(area, "PID %d open file %d" % key, files.get(key)
          == theirs.get(key), "%s, Strata %s" % (
              theirs.get(key), files.get(key)))
    if numbered:
        c.note(area, "open files", "%d are the kernel's own objects: Linux "
               "names their kind (anon_inode:[eventfd]), and so does Strata; "
               "Volatility gives their number" % numbered)
    mine = {}
    listing = linuxnet.connections(phys)
    for r in listing["connections"]:
        for p in r["processes"]:
            mine[p["pid"], p["fd"]] = r
    seen, others = set(), set()
    for v in vol["sockstat.Sockstat"]:
        key = v["PID"], v["FD"]
        if key not in mine and v["Family"] not in (
                "AF_INET", "AF_INET6", "AF_UNIX"):
            others.add(v["Sock Offset"])
            continue
        r = mine.get(key)
        seen.add(key)
        if r is None:
            c(area, "PID %d socket %d" % key, False, "%s" % v)
            continue
        good = int(r["socket"], 16) & LOW48 == v["Sock Offset"] & LOW48 and \
            r["namespace"] == v["NetNS"]
        if r["protocol"][:3] in ("TCP", "UDP"):
            good = good and (r["local_address"], str(r["local_port"]),
                             str(r["remote_port"] or 0)) == (
                v["Source Addr"], v["Source Port"], v["Destination Port"])
            if r["remote_port"]:
                good = good and r["remote_address"] == v["Destination Addr"]
        elif r["protocol"] == "Unix" and r["local_address"][:1] == "/":
            good = good and r["local_address"] == v["Source Addr"]
        c(area, "PID %d socket %d (%s)" % (key + (r["protocol"],)), good,
          "%s, Strata %s" % (v, r))
    said = [int(f.split()[0]) for f in listing["findings"]
            if "of other kinds" in f]
    c(area, "sockets of other kinds", [len(others)] * bool(others) == said,
      "%d, Strata says %s" % (len(others), said))
    c(area, "sockets of processes", seen == set(mine), "only one has %s"
      % sorted(seen ^ set(mine)))


# --- putting it together ----------------------------------------------------------------

def check_sample(folder):
    truth = read_truth(folder + "/console.txt")
    c = Check()
    phys = ewf.open_image(folder + "/memory.mem")
    kernel = linuxmem.attach(phys)
    if not c("Kernel", "identified", kernel is not None, "it was not"):
        return truth, None, c
    c("Kernel", "release", truth["version"].split()[2] == kernel.release,
      "Strata %s" % kernel.release)
    if kernel.load().why_not:
        want = "__start_BTF" not in truth["symbols"]
        c("Kernel", "refused, having no type information", want and
          "without type information" in kernel.why_not, kernel.why_not)
        check_symbols(c, kernel, truth)
        return truth, kernel, c
    check_symbols(c, kernel, truth)
    listing = linuxproc.processes(phys)
    for f in listing["findings"]:
        c.note("Findings", "Strata says", f)
    check_processes(c, phys, truth, listing)
    check_no_access(c, folder, phys, listing)
    check_files(c, phys, truth, listing)
    check_modules(c, phys, truth["modules"])
    check_sockets(c, phys, truth)
    if truth["modules"]:
        check_hidden_module(c, phys)
    check_hidden_socket(c, phys)
    if os.path.isdir(folder + "/isf") and "STRATA_VOL_PYTHON" in os.environ:
        check_volatility(c, folder, phys, listing)
    return truth, kernel, c


def write_results(path, samples):
    lines = [
        "# Linux kernels started for the check: results", "",
        "Generated by `tests/crosscheck_linuxboot.py`: kernels from their "
        "distribution's packages, booted in QEMU with known processes, and "
        "what Strata reads from their memory against what Linux itself said "
        "a few seconds before. Rows named Volatility compare with "
        "Volatility 3, given the symbols of the kernel's debug package.", ""]
    for truth, kernel, c in samples:
        lines += ["## " + (kernel.release if kernel else truth["version"]),
                  "", "%s page tables. %s" % (
                      "Five-level" if kernel and kernel.paging.five
                      else "Four-level", truth["version"]), "",
                  "| Area | Agree | Differ | Noted, not counted |",
                  "|---|---|---|---|"]
        for a in dict.fromkeys(r[0] for r in c.rows):
            rs = [r[2] for r in c.rows if r[0] == a]
            lines.append("| %s | %d | %d | %d |" % (
                a, rs.count(True), rs.count(False), rs.count(None)))
        lines += [""] + ["- %s: %s %s: %s" % (
            "noted" if r[2] is None else "DIFFERS", r[0], r[1], r[3])
            for r in c.rows if not r[2]] + [""]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines).rstrip("\n") + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="what", required=True)
    b = sub.add_parser("boot")
    b.add_argument("--kernel", required=True)
    b.add_argument("--modules", help="the kernel's linux-modules package")
    b.add_argument("--out", required=True)
    b.add_argument("--cpu", default="max,la57=off")
    k = sub.add_parser("check")
    k.add_argument("samples", nargs="+")
    k.add_argument("--results")
    args = ap.parse_args(argv)
    if args.what == "boot":
        boot(args.kernel, args.out, args.cpu, args.modules)
        return 0
    samples = [check_sample(s) for s in args.samples]
    for truth, kernel, c in samples:
        print("%s: %d checks agree, %d differ, %d noted" % (
            truth["version"][:60], sum(1 for r in c.rows if r[2]),
            len(c.failed), sum(1 for r in c.rows if r[2] is None)))
        for area, item, good, detail in [r for r in c.rows if not r[2]][:40]:
            print("  %s %s: %s %s" % ("NOTED" if good is None else "DIFF",
                                      area, item, detail[:300]))
    if args.results:
        write_results(args.results, samples)
    return 1 if any(c.failed for _t, _k, c in samples) else 0


if __name__ == "__main__":
    sys.exit(main())
