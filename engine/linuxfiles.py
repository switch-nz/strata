"""The files each process of a Linux memory image has open, as
/proc/PID/fd lists them, read with the running kernel's own type
information (engine/linuxmem.py).

A process's open files are a table of pointers by number. The table can be
shared: the threads of a process normally all use one, and one of them can
have its own.
"""

import struct

from . import linuxmem, linuxproc

MAX_FILES = 1 << 20
TYPES = {0o010000: "pipe", 0o020000: "character device", 0o040000: "folder",
         0o060000: "block device", 0o100000: "file", 0o120000: "link",
         0o140000: "socket"}


def file_name(k, file):
    """The name Linux gives an open file (d_path): its path, or for what
    has none, what it is and its number."""
    dentry = k.value(file, "file", "f_path.dentry")
    inode = k.value(file, "file", "f_inode")
    if not dentry or not inode:
        return None
    kind = fs_type(k, inode)
    number = k.value(inode, "inode", "i_ino")
    if kind in ("pipefs", "sockfs") and number is not None:
        # A named pipe or a socket's own file has a path elsewhere.
        return "%s:[%d]" % (kind[:-2].replace("sock", "socket"), number)
    if kind == "anon_inodefs":
        return "anon_inode:" + (linuxproc.entry_name(k, dentry) or "?")
    if kind == "pidfs":
        return "anon_inode:[pidfd]"
    if kind == "nsfs" and number is not None:
        ns = k.value(inode, "inode", "i_private")
        ops = k.value(ns, "ns_common", "ops") if ns else None
        name = k.value(ops, "proc_ns_operations", "name") if ops else None
        return "%s:[%d]" % (name and k.text(name, 32) or "?", number)
    return linuxproc.path_of(k, k.value(file, "file", "f_path.mnt"), dentry)


def fs_type(k, inode):
    sb = k.value(inode, "inode", "i_sb")
    kind = k.value(sb, "super_block", "s_type") if sb else None
    name = k.value(kind, "file_system_type", "name") if kind else None
    return k.text(name, 32) if name else None


def table(k, files):
    """({number: file} of the `struct files_struct` at `files`, how many
    of its places could not be read, whether it was read to its end)."""
    fdt = k.value(files, "files_struct", "fdt")
    count = k.value(fdt, "fdtable", "max_fds") if fdt else None
    at = k.value(fdt, "fdtable", "fd") if fdt else None
    if count is None or at is None:
        return None, 0, False
    whole, count = count <= MAX_FILES, min(count, MAX_FILES)
    out, lost, i = {}, 0, 0
    while i < count:
        n = min(count - i, (linuxmem.PAGE - (at + i * 8) %
                            linuxmem.PAGE) // 8 or 1)
        raw = k.paging.read_present(at + i * 8, n * 8)
        if raw is None:
            lost += n
        else:
            out.update((i + j, v) for j, v in enumerate(
                struct.unpack("<%dQ" % n, raw)) if v)
        i += n
    return out, lost, whole


def describe(k, file):
    inode = k.value(file, "file", "f_inode")
    mode = k.value(inode, "inode", "i_mode") if inode else None
    can = k.value(file, "file", "f_mode")
    return {
        "file": "0x%X" % file, "name": file_name(k, file),
        "type": None if mode is None else TYPES.get(mode & 0o170000),
        "inode": k.value(inode, "inode", "i_ino") if inode else None,
        "position": k.value(file, "file", "f_pos"),
        "flags": k.value(file, "file", "f_flags"),
        # Neither: opened only to name the file (O_PATH).
        "access": None if can is None else {
            1: "read", 2: "write", 3: "read and write"}.get(can & 3, "none")}


def threads_of(tasks):
    """{number of each process: [its tasks, the first one first]}."""
    k, out = tasks.k, {}
    found = dict.fromkeys([t for t, _ in tasks.listed()[0]])
    found.update(dict.fromkeys(tasks.pid_table()[0]))
    for task in found:
        tgid = k.value(task, "task_struct", "tgid")
        if tgid is not None:
            out.setdefault(tgid, []).append(task)
    return out


def tables(tasks, group):
    """[(address of a table of open files, thread number)] of a process's
    tasks, each table once."""
    out = {}
    for task in group:
        files = tasks.value(task, "files")
        if files:
            out.setdefault(files, tasks.value(task, "pid"))
    return list(out.items())


def open_files(phys, task):
    """The files the process led by `task` has open."""
    tasks = linuxproc.Tasks(linuxmem.attach(phys))
    k, pid = tasks.k, tasks.value(task, "tgid")
    group = [task] + [t for t in threads_of(tasks).get(pid, ()) if t != task]
    rows, findings = [], []
    for files, thread in tables(tasks, group):
        got, lost, whole = table(k, files)
        if got is None:
            findings.append("The table of open files of thread %s is not in "
                            "the captured memory." % thread)
            continue
        if lost or not whole:
            findings.append("Part of the table of open files is not in the "
                            "captured memory, or it is too long to be true; "
                            "some open files may be missing here.")
        for number, file in sorted(got.items()):
            r = describe(k, file)
            r.update(fd=number, thread=None if thread == pid else thread)
            rows.append(r)
    return {"files": rows, "findings": findings}
