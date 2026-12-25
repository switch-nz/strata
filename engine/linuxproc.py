"""Linux processes in a memory image, read with the running kernel's own
symbols and type information (engine/linuxmem.py).

Three sources, side by side, because hiding a process means taking it out
of some of them:

- the task list, the kernel's linked list of processes, headed at
  init_task and walked both ways as the Windows list is;
- the PID table, which finds a process from its number (what kill and /proc
  use), read whole;
- a scan of physical memory for task structures, each of which points at one
  of the kernel's scheduling classes. This finds processes that have ended
  too, while their memory has not been reused.
"""

import datetime
import re
import struct

from . import btf as btf_mod
from . import linuxmem, memvirt

# What reading a damaged or unusual image can raise, each with a message.
ERRORS = (linuxmem.LinuxError, btf_mod.BtfError)

MAX_PROCESSES = 1 << 17
MAX_TASKS = 1 << 19
VARIABLE = re.compile(br"[A-Za-z_][A-Za-z0-9_]*=")
MAX_ARGS = 2 << 20                      # what is read of a command line
PF_KTHREAD = 0x00200000
PID_LIMIT = 1 << 22                     # PID_MAX_LIMIT on 64-bit

STATES = "RSDTtXZP"
TASK_REPORT = 0x7F
TASK_IDLE = 0x402
# What the kernel leaves in the back link of an entry it takes off a list
# that others may still be reading (LIST_POISON2). Its forward link stays.
REMOVED = 0xDEAD000000000122

IDS = (("uid", "uid"), ("euid", "euid"), ("suid", "suid"),
       ("fsuid", "fsuid"), ("gid", "gid"), ("egid", "egid"),
       ("sgid", "sgid"), ("fsgid", "fsgid"))


def _hex(v):
    return None if v is None else "0x%X" % v


def boot_time(k):
    """Seconds since 1970 (UTC) at which the machine was started by its own
    clock as it stood when the memory was captured, or None. The clock's
    record is found in tk_core by its own arithmetic: the wall clock offset
    is kept twice, once negated as seconds and nanoseconds."""
    # 6.17 on keeps several, the machine's own clock first.
    core = k.symbols.get("tk_core") or k.symbols.get("timekeeper_data")
    if core is None:
        return None
    try:
        size = k.types.struct_size("timekeeper")
        real, boot, sec, nsec = (k.types.offset("timekeeper", f, 8) for f in (
            "offs_real", "offs_boot", "wall_to_monotonic.tv_sec",
            "wall_to_monotonic.tv_nsec"))
    except btf_mod.BtfError:
        return None
    for at in range(0, 128, 8):
        raw = k.paging.read_present(core + at, size)
        if raw is None:
            continue
        r, b, s, n = (struct.unpack_from("<q", raw, o)[0]
                      for o in (real, boot, sec, nsec))
        if r > 0 and b >= 0 and 0 <= n < 10**9 and \
                -(s * 10**9 + n) == r:
            return (r - b) / 1e9
    return None


def _when(boot, ns):
    if boot is None or ns is None:
        return None
    try:
        return (datetime.datetime(1970, 1, 1) + datetime.timedelta(
            seconds=boot + ns / 1e9)).isoformat() + "Z"
    except OverflowError:
        return None


class Tasks:
    """Reads task structures; `base` addresses are kernel virtual."""

    def __init__(self, kernel):
        self.k = linuxmem.usable(kernel)
        t = kernel.types
        self.boot = boot_time(kernel)
        self.state = "__state" if t.has("task_struct", "__state") else \
            "state"
        self.started = "start_boottime" \
            if t.has("task_struct", "start_boottime") else "real_start_time"
        self.head = kernel.symbol("init_task")

    def value(self, task, path):
        return self.k.value(task, "task_struct", path)

    def name(self, task):
        """The task's name. The kernel keeps 15 characters of it, and for
        its own threads the whole name apart (5.17 and later)."""
        t = self.k.types
        if (self.value(task, "flags") or 0) & PF_KTHREAD and \
                t.has("kthread", "full_name") and \
                t.has("task_struct", "worker_private"):
            own = self.value(task, "worker_private")
            full = self.k.value(own, "kthread", "full_name") if own else None
            text = self.k.text(full, 256) if full else None
            if text:
                return text
        off, size, _ = self.k.types.field("task_struct", "comm")
        raw = self.k.paging.read_present(task + off, size)
        return None if raw is None else \
            raw.split(b"\0", 1)[0].decode("utf-8", "replace")

    def _state(self, task):
        s, e = self.value(task, self.state), self.value(task, "exit_state")
        if s is None or e is None:
            return None
        if s == TASK_IDLE:
            return "I"
        if s & 0x1000 or s & 0x8000:    # waiting for a lock, or frozen
            s |= 2
        return STATES[((s | e) & TASK_REPORT).bit_length()]

    def describe(self, task, live=True):
        """The process led by `task`. With `live` false its structure is a
        leftover: what it points at may have been given to another process
        since, so only its own values are used, and its parent only if that
        one was already there when this one started."""
        k = self.k
        flags = self.value(task, "flags")
        parent = self.value(task, "real_parent")
        started = self.value(task, self.started)
        if parent and not live:
            before = self.value(parent, self.started)
            if None in (before, started) or before > started:
                parent = None
        signal = self.value(task, "signal") if live else None
        cred = self.value(task, "real_cred") if live else None
        out = {
            "task": _hex(task), "pid": self.value(task, "tgid"),
            "name": self.name(task), "state": self._state(task),
            "ppid": self.value(parent, "tgid") if parent else None,
            "parent_task": _hex(parent),
            "kernel_thread": None if flags is None else
            bool(flags & PF_KTHREAD),
            "threads": k.value(signal, "signal_struct", "nr_threads")
            if signal else None,
            "created": _when(self.boot, started),
            # A process that ends is marked so before it leaves the list.
            "ended": bool(self.value(task, "exit_state")),
        }
        for name, member in IDS:
            out[name] = k.value(cred, "cred", member + ".val") \
                if cred else None
        return out

    def _walk(self, ahead, back, limit):
        """Processes from the list head along one link, each checked
        against the other: ([tasks], how many had just been removed, the
        entry where the check failed or None)."""
        k, at = self.k, self.k.types.offset("task_struct", "tasks")
        head = self.head + at
        out, seen, removed = [], {head}, set()
        last, cur = head, k.pointer(head + ahead)
        while cur != head:
            if cur is None or cur in seen or len(out) >= limit:
                return out, len(removed), cur or last
            seen.add(cur)
            link = k.pointer(cur + back)
            if link == REMOVED and ahead < back:
                removed.add(cur)
            elif link != last and link not in removed:
                return out, len(removed), cur
            else:
                out.append(cur - at)
                last = cur
            cur = k.pointer(cur + ahead)
        return out, len(removed), None

    def listed(self, limit=MAX_PROCESSES):
        """([(task, "forward" or "backward")], findings, whether the whole
        list was walked). An entry the kernel had just taken off, as a
        process ended while the memory was being captured, still says what
        follows it, so the walk goes on past it. Where the links disagree
        in any other way, the rest is walked backward from the head."""
        nxt = self.k.types.offset("list_head", "next")
        prv = self.k.types.offset("list_head", "prev")
        out, removed, broke = self._walk(nxt, prv, limit)
        findings = []
        if removed:
            findings.append(
                "%d processes had just ended when the task list was "
                "captured; the list was followed past them." % removed)
        seen, rest = set(out), []
        at = self.k.types.offset("task_struct", "tasks")
        end = self.k.pointer(self.head + at + prv)
        if broke is not None or end != (out[-1] + at if out else
                                        self.head + at):
            back, _, _ = self._walk(prv, nxt, limit)
            rest = [t for t in back if t not in seen]
        if broke is not None:
            findings.append(
                "The task list breaks at 0x%X: its links do not agree there, "
                "or lead to memory that was not captured. It was altered, or "
                "changed while the memory was being captured. %d more "
                "processes were reached walking it backward." % (
                    broke, len(rest)))
        return [(t, "forward") for t in out] + [
            (t, "backward") for t in reversed(rest)], findings, \
            broke is None

    def pid_table(self, limit=MAX_TASKS):
        """({task address: PID} of every task the PID table of the first
        PID namespace finds, threads included, findings). The table is the
        kernel's radix tree (struct xa_node): an entry that ends in binary
        10 is a lower node, any other a struct pid."""
        k, t = self.k, self.k.types
        slots = t.offset("xa_node", "slots")
        count = t.field("xa_node", "slots")[1] // 8
        shift_at = t.offset("xa_node", "shift", 1)
        node_size = t.struct_size("xa_node")
        first = t.offset("pid", "tasks")
        link = t.offset("task_struct", "pid_links")
        root = k.pointer(k.symbol("init_pid_ns") + t.offset(
            "pid_namespace", "idr.idr_rt.xa_head"))
        out, findings, lost = {}, [], 0
        if root is None:
            return out, ["The kernel's PID table is not in the captured "
                         "memory."]
        todo, seen = [(root, None)], set()
        while todo and len(out) < limit:
            entry, above = todo.pop()
            if not entry:
                continue
            if entry & 3 == 2:
                if entry <= 4096 or entry in seen:
                    continue
                seen.add(entry)
                raw = k.paging.read_present(entry - 2, node_size)
                shift = raw[shift_at] if raw else None
                if raw is None or (above is not None and shift >= above):
                    lost += 1
                    continue
                todo += [(e, shift) for e in reversed(struct.unpack_from(
                    "<%dQ" % count, raw, slots))]
                continue
            node = k.pointer(entry + first)
            if node is None:
                lost += 1
            elif node:
                task = node - link
                pid = self.value(task, "pid")
                if pid is None:
                    lost += 1
                else:
                    out[task] = pid
        if lost:
            findings.append("%d entries of the kernel's PID table lead to "
                            "memory that was not captured, or that changed "
                            "while it was." % lost)
        return out, findings


# --- the scan --------------------------------------------------------------------

CLASSES = ("fair_sched_class", "rt_sched_class", "dl_sched_class",
           "stop_sched_class", "idle_sched_class", "ext_sched_class")


def scan(tasks, progress=None):
    """Process task structures found in physical memory by the scheduling
    class each points at: {physical address: kernel virtual address}. A
    structure counts when it says it leads its own process and its other
    values are possible ones."""
    k, t = tasks.k, tasks.k.types
    phys = k.phys
    base = k.symbols.get("page_offset_base")
    base = k.pointer(base) if base is not None else (
        0xFF11000000000000 if k.paging.five else 0xFFFF888000000000)
    if base is None:
        raise linuxmem.LinuxError("The kernel's record of where it maps "
                                  "memory is not in the captured memory.")
    size = t.struct_size("task_struct")
    at = {f: t.offset("task_struct", f, n) for f, n in (
        ("sched_class", 8), ("group_leader", 8), ("pid", 4), ("tgid", 4),
        ("comm", 16), ("tasks", 16), ("real_parent", 8))}
    needles = [struct.pack("<Q", va) for va in (
        k.symbols.get(c) for c in CLASSES) if va is not None]
    runs = phys.runs_present()
    total, done, out = sum(n for _, n in runs) or 1, 0, {}
    top = 1 << 63
    for start, length in runs:
        pos = start
        while pos < start + length:
            n = min(16 << 20, start + length - pos)
            data = phys.read_at(pos, n + 8)
            for needle in needles:
                i = data.find(needle)
                while 0 <= i < n:
                    pa = pos + i - at["sched_class"]
                    i = data.find(needle, i + 1)
                    if pa % 8 or pa < 0 or pa in out or \
                            phys.present(pa, size) != [(pa, size)]:
                        continue
                    raw = phys.read_at(pa, size)
                    q = lambda f, o=0: struct.unpack_from(  # noqa: E731
                        "<Q", raw, at[f] + o)[0]
                    pid, = struct.unpack_from("<I", raw, at["pid"])
                    tgid, = struct.unpack_from("<I", raw, at["tgid"])
                    comm = raw[at["comm"]:at["comm"] + 16]
                    if q("group_leader") != base + pa or pid != tgid or \
                            not 0 < pid < PID_LIMIT or b"\0" not in comm \
                            or not comm[0] or min(
                                q("tasks"), q("tasks", 8),
                                q("real_parent")) < top:
                        continue
                    out[pa] = base + pa
            pos += n
            done += n
            if progress:
                progress(done / total)
    return out


# --- side by side --------------------------------------------------------------------

def processes(phys, progress=None):
    """Every process from the task list, the PID table and the scan, with
    where each was found."""
    tasks = Tasks(linuxmem.attach(phys))
    listed, findings, whole = tasks.listed()
    table, more = tasks.pid_table()
    findings += more
    scanned = {va: pa for pa, va in scan(tasks, progress).items()}
    lead = {task for task, pid in table.items()
            if tasks.value(task, "tgid") == pid}
    rows, reached = [], dict(listed)
    for task in [a for a, _ in listed] + sorted(
            (lead | set(scanned)) - set(reached)):
        p = tasks.describe(task, live=task in reached or task in lead)
        pa = scanned.get(task)
        if pa is None:
            try:
                pa = tasks.k.paging.translate(task)[0]
            except memvirt.Unavailable:
                pass
        p.update(physical=_hex(pa), on_list=task in reached,
                 in_table=task in lead, in_scan=task in scanned,
                 reached=reached.get(task))
        rows.append(p)
    # The parent is a pointer to its task, so it is known outright; one
    # that has gone leaves its child to another process.
    index = {p["task"]: i for i, p in enumerate(rows)}
    for i, p in enumerate(rows):
        j = index.get(p["parent_task"])
        p["parent"] = j if j != i else None
    hidden = [p for p in rows if p["in_table"] and not p["on_list"]]
    absent = [p for p in rows if p["on_list"] and not p["in_table"]]
    gone = [p for p in rows if not p["on_list"] and not p["in_table"]]

    def names(ps):
        return ", ".join("%s (PID %s)" % (p["name"], p["pid"])
                         for p in ps[:8]) + (" and %d more" % (len(ps) - 8)
                                             if len(ps) > 8 else "")
    if hidden and not whole:
        findings.append(
            "%d processes are in the PID table and were not reached on the "
            "task list, which could not be walked to its end." % len(hidden))
    elif hidden:
        findings.append(
            "In the PID table but not on the task list: %s. A process can be "
            "between the two for a moment as it starts or ends; otherwise it "
            "was taken off the list to hide it." % names(hidden))
    if absent and table:
        findings.append(
            "On the task list but not in the PID table: %s. A process can be "
            "between the two for a moment as it starts or ends; otherwise it "
            "was taken out of the table to hide it." % names(absent))
    left = [p for p in gone if p["ended"]]
    if left:
        findings.append(
            "%d task structures were found in memory of processes that had "
            "ended, whose memory was not reused yet. Their users and number "
            "of threads are not known any more." % len(left))
    alive = [p for p in gone if not p["ended"]]
    if alive:
        findings.append(
            "Neither on the task list nor in the PID table, and not recorded "
            "as ended: %s. A process hidden from both looks like this; so "
            "does one that was only just being started." % names(alive))
    if tasks.boot is None:
        findings.append("The kernel's clock was not found, so start times "
                        "can't be given.")
    return {"os": "Linux", "processes": rows, "findings": findings,
            "layout": tasks.k.key, "listed": len(listed),
            "in_table": len(lead), "scanned": len(scanned),
            "threads": len(table),
            "boot_time": _when(tasks.boot, 0)}


# --- one process -----------------------------------------------------------------------

def entry_name(k, dentry):
    n = k.value(dentry, "dentry", "d_name.len")
    at = k.value(dentry, "dentry", "d_name.name")
    if n is None or not at or n > 4096:
        return None
    raw = k.paging.read_present(at, n)
    return None if raw is None else raw.decode("utf-8", "surrogateescape") \
        .encode("utf-8", "backslashreplace").decode("utf-8")


def path_of(k, mnt, dentry):
    """The full path of a kernel `struct path`: up through the folders,
    and at the top of each mounted filesystem on through the folder it is
    mounted on. A part that is not in memory ends it with "?"."""
    if not mnt or not dentry:
        return None
    parts = []
    mount = mnt - k.types.offset("mount", "mnt")
    # An unhashed entry is one whose file has been deleted.
    gone = k.value(dentry, "dentry", "d_hash.pprev") == 0 and \
        k.value(dentry, "dentry", "d_parent") != dentry
    for _ in range(4096):
        root = k.value(mount, "mount", "mnt.mnt_root")
        parent = k.value(dentry, "dentry", "d_parent")
        if root is None or parent is None:
            parts.append("?")
            break
        if dentry == root or dentry == parent:
            above = k.value(mount, "mount", "mnt_parent")
            if above is None:
                parts.append("?")
                break
            if dentry != root and not parts:
                # Never had a folder: a file made in memory (memfd), which
                # Linux names like this.
                return "/%s (deleted)" % (entry_name(k, dentry) or "?")
            if above == mount or dentry != root:
                # Not under the root folder: a mount that has been detached.
                break
            dentry = k.value(mount, "mount", "mnt_mountpoint")
            mount = above
            if not dentry:
                parts.append("?")
                break
            continue
        parts.append(entry_name(k, dentry) or "?")
        dentry = parent
    return "/" + "/".join(reversed(parts)) + (" (deleted)" if gone else "")


def _file_path(k, file):
    if not file:
        return None
    return path_of(k, k.value(file, "file", "f_path.mnt"),
                   k.value(file, "file", "f_path.dentry"))


def _text(raw):
    return raw.decode("utf-8", "backslashreplace")


def _area(user, start, end):
    """(bytes, how many of them are not in memory) of a user range."""
    if not start or not end or end < start:
        return None, 0
    data, missing = user.read(start, min(end - start, MAX_ARGS))
    return data, sum(n for _, n in missing)


def details(phys, task):
    """One process's command line, environment, program and folder."""
    tasks = Tasks(linuxmem.attach(phys))
    k = tasks.k
    out = {"process": tasks.describe(task), "findings": [],
           "arguments": None, "environment": None, "exe": None, "cwd": None}
    fs = tasks.value(task, "fs")
    if fs:
        out["cwd"] = path_of(k, k.value(fs, "fs_struct", "pwd.mnt"),
                             k.value(fs, "fs_struct", "pwd.dentry"))
    mm = tasks.value(task, "mm")
    if not mm:
        out["findings"].append(
            "A kernel thread has no command line or program."
            if out["process"]["kernel_thread"] else
            "This process had given up its memory (it was ending), so its "
            "command line can't be read." if mm == 0 else
            "The record of this process's memory was not captured.")
        return out
    out["exe"] = _file_path(k, k.value(mm, "mm_struct", "exe_file"))
    pgd = k.value(mm, "mm_struct", "pgd")
    user = k.user(pgd) if pgd else None
    if user is None:
        out["findings"].append("This process's page table was not captured, "
                               "so its own memory can't be read.")
        return out
    a0, a1, e0, e1 = (k.value(mm, "mm_struct", f) for f in (
        "arg_start", "arg_end", "env_start", "env_end"))
    args, lost = _area(user, a0, a1)
    over = 0            # bytes of the environment the title was written over
    if lost:
        out["findings"].append(
            "%d bytes of the command line are not in the captured memory "
            "(swapped out, or never read in); it is not shown." % lost)
    elif args:
        # A process that has renamed itself (setproctitle) wrote one string
        # over its arguments, and on over its environment if it was longer.
        out["renamed_itself"] = args[-1:] != b"\0"
        if out["renamed_itself"] and e0 == a1 and e1:
            args, lost = _area(user, a0, e1)
            args = args.split(b"\0", 1)[0]
            over = max(len(args) - (a1 - a0), 0)
        else:
            args = args[:-1] if args[-1:] == b"\0" else args
        out["arguments"] = [_text(a) for a in args.split(b"\0")]
    env, lost = _area(user, e0, e1)
    if lost:
        out["findings"].append(
            "%d bytes of the environment are not in the captured memory "
            "(swapped out, or never read in); it is not shown." % lost)
    elif env:
        # The first string is the end of that title, unless it reads like a
        # variable: then the title stopped where the environment starts.
        if over and not VARIABLE.match(env):
            env = env[over + 1:]
            if not VARIABLE.match(env):         # one that lost its name
                env = env.partition(b"\0")[2]
            out["findings"].append(
                "The title this process gave itself was written over the "
                "start of its environment. What it covered is gone, and the "
                "first variable shown may have lost its start.")
        else:
            over = 0
        out["environment"] = [
            [_text(v) for v in e.partition(b"=")[::2]]
            for e in env.split(b"\0") if e and not (over and e[:1] == b"=")]
    return out
