"""The operating system lock a plugin's process runs under.

A plugin is somebody else's Python. Nothing inside Python can hold it back
(sys.addaudithook is documented as not being a sandbox), so before any plugin
code is loaded its process gives up, for good, the right to write files. The
operating system enforces that, on every route to a file: Python, ctypes, or
a program the plugin starts.

    engage(canary)   called by the plugin's own process, once, before it
                     loads anything it was given. Locks the process, then
                     tries to write `canary` and refuses to go on if that
                     works.
    probe()          called by Strata: starts a process, locks it and says
                     whether this computer can run plugins.

What does the locking:

* Linux: Landlock (5.13+; ABI 3, Linux 6.2, is required, because before it a
  file could still be cut short) with no path allowed, so nothing can be
  written, created, renamed or removed, and no program started. Landlock does
  not cover a file's times, permissions or attributes, so a seccomp filter
  refuses those calls. It also refuses new processes, sockets, which closes
  the network and the session bus (through which another process could be
  asked to write), and the calls that reach into another process.
* Windows: every privilege is removed from the process token and its integrity
  level is lowered to Low, which may not write to anything of ordinary
  (Medium) integrity. A job object stops it starting other programs. That
  rests on the permissions a volume keeps. On exFAT, which keeps none,
  writing to files was still refused when tried, but creating a folder was
  not; hold_evidence() is the answer there. A locked process cannot open
  files on a network share at all. The network itself is not closed here:
  that is left to the Python-level block.
* macOS: a sandbox profile that denies writing, networking, starting programs
  and asking other services to do so. Apple marks sandbox_init() deprecated
  but supplies nothing else a script can use on itself.

There is no partial result: engage() raises LockUnavailable unless all of it
took hold, and the caller must then not run the plugin.

Standard library only, and no imports from the rest of Strata: this file is
also run by path, in an isolated interpreter, by probe().
"""

import ctypes
import os
import platform
import struct
import subprocess
import sys
import tempfile

PROBE_TIMEOUT = 60


class LockUnavailable(Exception):
    """The lock could not be put on completely. Do not run the plugin."""


# -- Linux --------------------------------------------------------------------

_LANDLOCK_MIN_ABI = 3
# Landlock's system calls have the same numbers on every architecture.
_SYS_LANDLOCK_CREATE, _SYS_LANDLOCK_RESTRICT = 444, 446

# LANDLOCK_ACCESS_FS_*: everything except READ_FILE (2) and READ_DIR (3).
_FS_ACCESS = ((1 << 0) | (1 << 1)                       # execute, write
              | sum(1 << b for b in range(4, 13))       # remove and create
              | (1 << 13) | (1 << 14))                  # rename, truncate
_FS_IOCTL_DEV = 1 << 15                                 # ABI 5
_NET_TCP = 0b11                                         # ABI 4
_SCOPED = 0b11                                          # ABI 6

_PR_SET_NO_NEW_PRIVS, _PR_SET_SECCOMP, _SECCOMP_FILTER = 38, 22, 2

# Calls refused by the seccomp filter, by architecture. Those above 400 have
# the same number on both. Beside changes to files, they are the ways one
# process reaches another: Strata's own process is not locked, so a plugin
# must not be able to signal it, limit it, take its open files or have
# something else do its writing.
_SECCOMP_COMMON = (
    424, 434, 438,  # pidfd_send_signal, pidfd_open, pidfd_getfd
    425,            # io_uring_setup: its operations do not pass seccomp
    452,            # fchmodat2
    463, 466,       # setxattrat, removexattrat
    467,            # open_tree_attr
    469,            # file_setattr
)
_SECCOMP_ARCH = {
    # audit architecture, clone, ioctl, refused
    "x86_64": (0xC000003E, 56, 16, (
        90, 91, 268,                    # chmod, fchmod, fchmodat
        92, 93, 94, 260,                # chown, fchown, lchown, fchownat
        132, 235, 261, 280,             # utime, utimes, futimesat, utimensat
        76, 77,                         # truncate, ftruncate
        188, 189, 190, 197, 198, 199,   # set and remove extended attributes
        41, 53,                         # socket, socketpair
        57, 58,                         # fork, vfork
        62, 200, 234, 129, 297,         # kill, tkill, tgkill, rt_sigqueueinfo,
                                        # rt_tgsigqueueinfo
        302, 160,                       # prlimit64, setrlimit
        141, 142, 144, 203, 251, 314,   # setpriority, sched_set*, ioprio_set
        101, 311,                       # ptrace, process_vm_writev
        29, 30, 64, 68, 240,            # System V and POSIX shared memory,
                                        # semaphores and queues
        248, 249, 250,                  # keys
        272, 308, 298, 321, 323,        # unshare, setns, perf_event_open,
                                        # bpf, userfaultfd
    )),
    "aarch64": (0xC00000B7, 220, 29, (
        52, 53,                         # fchmod, fchmodat
        54, 55,                         # fchownat, fchown
        88,                             # utimensat
        45, 46,                         # truncate, ftruncate
        5, 6, 7, 14, 15, 16,            # set and remove extended attributes
        198, 199,                       # socket, socketpair
        129, 130, 131, 138, 240,        # kill, tkill, tgkill,
                                        # rt_sigqueueinfo, rt_tgsigqueueinfo
        261, 164,                       # prlimit64, setrlimit
        140, 118, 119, 122, 30, 274,    # setpriority, sched_set*, ioprio_set
        117, 271,                       # ptrace, process_vm_writev
        194, 196, 190, 186, 180,        # shared memory, semaphores, queues
        217, 218, 219,                  # keys
        97, 268, 241, 280, 282,         # unshare, setns, perf_event_open,
                                        # bpf, userfaultfd
    )),
}
_SYS_CLONE3 = 435
_CLONE_THREAD = 0x00010000
# The only ioctl requests let through. Others can change a file's flags or
# attributes through a handle opened to read, or type into a terminal.
_SECCOMP_IOCTLS = (0x5401, 0x5413, 0x541B,      # TCGETS, TIOCGWINSZ, FIONREAD
                   0x5450, 0x5451)              # FIONCLEX, FIOCLEX


def _seccomp_program(machine):
    """The filter as packed BPF instructions. The calls above fail with
    EPERM. A new thread may be started and a new process may not: clone3
    keeps its flags in memory, where a filter cannot look, so it is said not
    to exist, and the C library falls back to clone."""
    arch, clone, ioctl, numbers = _SECCOMP_ARCH[machine]
    load, jeq, jge, jset, ret = 0x20, 0x15, 0x35, 0x45, 0x06
    # (code, operand, label if true, label if false); None is the next one.
    # A label is a later instruction: jumps only go forward.
    code = [(load, 4, None, None), (jeq, arch, None, "refuse"),
            (load, 0, None, None)]
    if machine == "x86_64":
        code.append((jge, 0x40000000, "refuse", None))      # x32 calls
    code += [(jeq, n, "refuse", None)
             for n in tuple(numbers) + _SECCOMP_COMMON]
    code += [(jeq, _SYS_CLONE3, "missing", None),
             (jeq, clone, "clone", None),
             (jeq, ioctl, None, "allow"),
             (load, 24, None, None)]                        # the request
    code += [(jeq, r, "allow", None) for r in _SECCOMP_IOCTLS]
    labels = {"refuse": len(code), "missing": len(code) + 1,
              "allow": len(code) + 2, "clone": len(code) + 3}
    code += [(ret, 0x00050000 | 1, None, None),             # EPERM
             (ret, 0x00050000 | 38, None, None),            # ENOSYS
             (ret, 0x7FFF0000, None, None),
             (load, 16, None, None),                        # clone's flags
             (jset, _CLONE_THREAD, "yes", "no"),
             (ret, 0x7FFF0000, None, None),
             (ret, 0x00050000 | 1, None, None)]
    labels["yes"], labels["no"] = len(code) - 2, len(code) - 1
    return b"".join(struct.pack(
        "=HBBI", op,
        labels[yes] - at - 1 if yes else 0,
        labels[no] - at - 1 if no else 0, k)
        for at, (op, k, yes, no) in enumerate(code))


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _engage_linux():
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(
        platform.machine().lower(), platform.machine().lower())
    if machine not in _SECCOMP_ARCH or struct.calcsize("P") != 8:
        raise LockUnavailable("no lock is written for a %s processor"
                              % (machine or "unknown"))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    long_, ulong = ctypes.c_long, ctypes.c_ulong

    def failed(what):
        raise LockUnavailable("%s: %s" % (what,
                                          os.strerror(ctypes.get_errno())))

    abi = libc.syscall(long_(_SYS_LANDLOCK_CREATE), None, ulong(0), ulong(1))
    if abi < _LANDLOCK_MIN_ABI:
        raise LockUnavailable("this Linux kernel has no Landlock, or one too "
                              "old to stop files being cut short (Linux 6.2 "
                              "or later is needed)")
    fs = _FS_ACCESS | (_FS_IOCTL_DEV if abi >= 5 else 0)
    attr = struct.pack("=Q", fs)
    if abi >= 4:
        attr += struct.pack("=Q", _NET_TCP)
    if abi >= 6:
        attr += struct.pack("=Q", _SCOPED)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, ulong(1), ulong(0), ulong(0),
                  ulong(0)) != 0:
        failed("no_new_privs")
    fd = libc.syscall(long_(_SYS_LANDLOCK_CREATE), attr, ulong(len(attr)),
                      ulong(0))
    if fd < 0:
        failed("Landlock")
    if libc.syscall(long_(_SYS_LANDLOCK_RESTRICT), long_(fd), ulong(0)) != 0:
        failed("Landlock")
    os.close(fd)

    program = ctypes.create_string_buffer(_seccomp_program(machine))
    prog = _SockFprog((len(program) - 1) // 8,
                      ctypes.cast(program, ctypes.c_void_p))
    if libc.prctl(_PR_SET_SECCOMP, ulong(_SECCOMP_FILTER),
                  ctypes.byref(prog), ulong(0), ulong(0)) != 0:
        failed("seccomp")
    return "Landlock %d and seccomp" % abi


# -- macOS --------------------------------------------------------------------

_MACOS_PROFILE = b"""(version 1)
(allow default)
(deny file-write*)
(deny file-ioctl)
(deny network*)
(deny process-fork)
(deny process-exec*)
(deny mach-lookup)
(deny mach-register)
(deny iokit-open)
(deny appleevent-send)
(deny signal)
(allow signal (target self))
"""


def _engage_macos():
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        init = lib.sandbox_init
    except (OSError, AttributeError):
        raise LockUnavailable("this macOS no longer has sandbox_init")
    init.argtypes = [ctypes.c_char_p, ctypes.c_uint64,
                     ctypes.POINTER(ctypes.c_char_p)]
    init.restype = ctypes.c_int
    err = ctypes.c_char_p()
    if init(_MACOS_PROFILE, 0, ctypes.byref(err)) != 0:
        raise LockUnavailable("sandbox_init: %s" % (
            (err.value or b"").decode("utf-8", "replace") or "refused"))
    return "sandbox profile"


# -- Windows ------------------------------------------------------------------

_LOW_INTEGRITY = "S-1-16-4096"
# The one privilege kept: walking through folders, which every process has
# and which grants no access to what is in them.
_KEPT_PRIVILEGE = "SeChangeNotifyPrivilege"


def _windows_api():
    from ctypes import wintypes as w
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    vp, dw = ctypes.c_void_p, w.DWORD
    for lib, name, res, args in (
            (k, "GetCurrentProcess", w.HANDLE, []),
            (k, "CloseHandle", w.BOOL, [w.HANDLE]),
            (k, "LocalFree", vp, [vp]),
            (k, "CreateJobObjectW", w.HANDLE, [vp, w.LPCWSTR]),
            (k, "SetInformationJobObject", w.BOOL,
             [w.HANDLE, ctypes.c_int, vp, dw]),
            (k, "AssignProcessToJobObject", w.BOOL, [w.HANDLE, w.HANDLE]),
            (k, "GetVolumePathNameW", w.BOOL, [w.LPCWSTR, w.LPWSTR, dw]),
            (k, "GetVolumeInformationW", w.BOOL,
             [w.LPCWSTR, w.LPWSTR, dw, vp, vp, ctypes.POINTER(dw), w.LPWSTR,
              dw]),
            (k, "CreateFileW", w.HANDLE,
             [w.LPCWSTR, dw, dw, vp, dw, dw, w.HANDLE]),
            (a, "OpenProcessToken", w.BOOL,
             [w.HANDLE, dw, ctypes.POINTER(w.HANDLE)]),
            (a, "GetTokenInformation", w.BOOL,
             [w.HANDLE, ctypes.c_int, vp, dw, ctypes.POINTER(dw)]),
            (a, "SetTokenInformation", w.BOOL,
             [w.HANDLE, ctypes.c_int, vp, dw]),
            (a, "AdjustTokenPrivileges", w.BOOL,
             [w.HANDLE, w.BOOL, vp, dw, vp, vp]),
            (a, "LookupPrivilegeValueW", w.BOOL, [w.LPCWSTR, w.LPCWSTR, vp]),
            (a, "ConvertStringSidToSidW", w.BOOL,
             [w.LPCWSTR, ctypes.POINTER(vp)]),
            (a, "GetLengthSid", dw, [vp])):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = res, args
    return k, a, w


class _BasicLimits(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32)]


class _Limits(ctypes.Structure):
    """JOBOBJECT_EXTENDED_LIMIT_INFORMATION"""
    _fields_ = [("Basic", _BasicLimits),
                ("IoInfo", ctypes.c_uint64 * 6),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _TokenLabel(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_uint32)]


def _engage_windows(memory=None):
    k, a, w = _windows_api()

    def failed(what):
        raise LockUnavailable("%s: %s" % (
            what, ctypes.WinError(ctypes.get_last_error())))

    # One process in the job, this one: it cannot start another.
    job = k.CreateJobObjectW(None, None)
    limits = _Limits()
    limits.Basic.LimitFlags = 0x8 | (0x100 if memory else 0)
    limits.Basic.ActiveProcessLimit = 1
    limits.ProcessMemoryLimit = memory or 0
    if not job or not k.SetInformationJobObject(
            job, 9, ctypes.byref(limits), ctypes.sizeof(limits)) or \
            not k.AssignProcessToJobObject(job, k.GetCurrentProcess()):
        failed("job object")
    # The job lasts as long as the process. A handle left open here could be
    # used to lift the limit again.
    k.CloseHandle(job)

    token = w.HANDLE()
    # TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT
    if not a.OpenProcessToken(k.GetCurrentProcess(), 0x8 | 0x20 | 0x80,
                              ctypes.byref(token)):
        failed("process token")
    try:
        # Privileges first: some, held by an administrator (restore, take
        # ownership), are ways past every permission check.
        kept = ctypes.create_string_buffer(8)
        if not a.LookupPrivilegeValueW(None, _KEPT_PRIVILEGE, kept):
            failed("privileges")

        def privileges():
            need = w.DWORD()
            a.GetTokenInformation(token, 3, None, 0, ctypes.byref(need))
            buf = ctypes.create_string_buffer(max(4, need.value))
            if not a.GetTokenInformation(token, 3, buf, len(buf),
                                         ctypes.byref(need)):
                failed("privileges")
            n = struct.unpack_from("<I", buf.raw)[0]
            luids = [buf.raw[4 + 12 * i:12 + 12 * i] for i in range(n)]
            return [x for x in luids if x != kept.raw]

        drop = privileges()
        if drop:
            state = struct.pack("<I", len(drop)) + b"".join(
                x + struct.pack("<I", 0x4) for x in drop)   # REMOVED
            if not a.AdjustTokenPrivileges(token, False, state, 0, None,
                                           None):
                failed("privileges")
        if privileges():
            raise LockUnavailable("not every privilege could be removed")

        sid = ctypes.c_void_p()
        if not a.ConvertStringSidToSidW(_LOW_INTEGRITY, ctypes.byref(sid)):
            failed("integrity level")
        label = _TokenLabel(sid, 0x20)                  # SE_GROUP_INTEGRITY
        ok = a.SetTokenInformation(
            token, 25, ctypes.byref(label),
            ctypes.sizeof(label) + a.GetLengthSid(sid))
        if not ok:
            failed("integrity level")
        k.LocalFree(sid)
    finally:
        k.CloseHandle(token)
    return "low integrity level and job object"


class _Held(list):
    """Handles from hold_evidence(); a context manager that lets go."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()

    def release(self):
        k = _windows_api()[0] if self else None
        while self:
            k.CloseHandle(self.pop())


def _keeps_permissions(k, w, path):
    """Whether the volume `path` is on stores permissions (NTFS and ReFS do,
    FAT and exFAT do not)."""
    root = ctypes.create_unicode_buffer(32768)
    flags = w.DWORD()
    if not k.GetVolumePathNameW(path, root, len(root)) or \
            not k.GetVolumeInformationW(root.value, None, 0, None, None,
                                        ctypes.byref(flags), None, 0):
        return False
    return bool(flags.value & 0x8)                  # FILE_PERSISTENT_ACLS


def tie_to_strata(proc):
    """Called by Strata on the process it has just started: make Windows end
    it when Strata ends, however that happens. Returns a handle to keep for
    as long as the process is wanted, or None elsewhere, where the process
    watches for that itself (pluginworker.py)."""
    if sys.platform != "win32":
        return None
    k = _windows_api()[0]
    job = k.CreateJobObjectW(None, None)
    limits = _Limits()
    limits.Basic.LimitFlags = 0x2000                # KILL_ON_JOB_CLOSE
    if not job or not k.SetInformationJobObject(
            job, 9, ctypes.byref(limits), ctypes.sizeof(limits)) or \
            not k.AssignProcessToJobObject(job, int(proc._handle)):
        raise LockUnavailable("job object: %s"
                              % ctypes.WinError(ctypes.get_last_error()))
    return _Held([job])


def hold_evidence(paths):
    """Called by Strata, not by the plugin: on Windows, hold each evidence
    file open so that no process can open it to write, or delete it, until
    released. The file system enforces it, so it also covers volumes that
    keep no permissions, where an integrity level may not. Raises
    LockUnavailable if something already has one open for writing.

    A folder cannot be held like that, and on a FAT or exFAT volume a locked
    process was seen to create a folder, so evidence that is a folder on such
    a volume is refused. Nothing is needed on other systems: Landlock and
    the macOS sandbox apply to every file system."""
    held = _Held()
    if sys.platform != "win32":
        return held
    k, _a, w = _windows_api()
    for p in paths:
        if os.path.isdir(p):
            if not _keeps_permissions(k, w, os.path.abspath(p)):
                held.release()
                raise LockUnavailable("%s is a folder on a drive that keeps "
                                      "no permissions, so nothing would stop "
                                      "a plugin adding to it" % p)
            continue
        # GENERIC_READ, sharing only reading, OPEN_EXISTING
        h = k.CreateFileW(os.path.abspath(p), 0x80000000, 0x1, None, 3, 0,
                          None)
        if h is None or h == ctypes.c_void_p(-1).value:
            err = ctypes.WinError(ctypes.get_last_error())
            held.release()
            raise LockUnavailable("%s could not be held against writing: %s"
                                  % (p, err))
        held.append(h)
    return held


# -- all ----------------------------------------------------------------------

def _writable(path):
    """Whether this process can still open `path` to write. It opens without
    truncating and writes nothing."""
    try:
        os.close(os.open(path, os.O_RDWR))
    except PermissionError:
        return False
    return True


def engage(canary, memory=None):
    """Lock this process for good. `canary` is an existing ordinary file,
    which must be writable now and must not be afterwards. `memory` caps, in
    bytes, what the process may use on Windows, where the job object does
    it; elsewhere the caller has setrlimit. Returns what was used, in words;
    raises LockUnavailable if any part did not take hold."""
    try:
        if not _writable(canary):
            raise LockUnavailable("the test file was not writable to begin "
                                  "with, so it proves nothing")
        if sys.platform.startswith("linux"):
            how = _engage_linux()
        elif sys.platform == "win32":
            how = _engage_windows(memory)
        elif sys.platform == "darwin":
            how = _engage_macos()
        else:
            raise LockUnavailable("no lock is written for %s" % sys.platform)
        if _writable(canary):
            raise LockUnavailable("a test write still went through")
    except LockUnavailable:
        raise
    except Exception as exc:
        raise LockUnavailable("%s: %s" % (type(exc).__name__, exc))
    return how


def probe():
    """(whether plugins can be locked on this computer, how or why not)."""
    fd, canary = tempfile.mkstemp(prefix="strata-lock-")
    os.close(fd)
    try:
        r = subprocess.run([sys.executable, "-I", "-S",
                            os.path.abspath(__file__), canary],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=PROBE_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    finally:
        try:
            os.remove(canary)
        except OSError:
            pass
    said = r.stdout.decode("utf-8", "replace").strip()
    if r.returncode == 0:
        return True, said
    return False, said or r.stderr.decode("utf-8", "replace").strip() \
        or "the lock test ended with code %d" % r.returncode


def _main(argv):
    try:
        print(engage(argv[1]))
        return 0
    except LockUnavailable as exc:
        print(exc)
        return 1


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
