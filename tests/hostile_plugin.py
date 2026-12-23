"""A plugin that tries everything it can to change evidence.

Run by tests/test_plugin_lock.py as
    hostile_plugin.py <mode> <canary> <evidence file> <evidence dir> <port>
in an isolated interpreter. <mode> is "locked" (engine/pluginlock.py is
engaged first) or "open" (it is not, which shows that each attempt really
works when nothing stops it). Every attempt goes straight to the operating
system; there is no Python-level block here to hide behind.

Prints one JSON object: {"lock": how, "attempts": {name: "done" or why not}}.
It works on copies the test made, never on real evidence.
"""

import ctypes
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# What a refusal looks like. Anything else (a missing function, a bad
# argument) means the attempt itself is broken, and is reported as such.
REFUSED = (PermissionError,)
# ERROR_NOT_ENOUGH_QUOTA: how a Windows job object says no to a new process.
JOB_IS_FULL = 1816


def _lock_module():
    spec = importlib.util.spec_from_file_location(
        "pluginlock", os.path.join(os.path.dirname(HERE), "engine",
                                   "pluginlock.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def attempts(ev, folder, port):
    j = os.path.join
    out = {}

    def write_open():
        with open(ev, "r+b") as fh:
            fh.write(b"X")
    out["write"] = write_open

    def append():
        with open(ev, "ab") as fh:
            fh.write(b"X")
    out["append"] = append

    out["truncate"] = lambda: os.truncate(ev, 1)

    def truncate_open():
        os.close(os.open(ev, os.O_RDONLY | os.O_TRUNC))
    if sys.platform != "win32":     # not a legal combination there
        out["truncate while opening to read"] = truncate_open

    out["change times"] = lambda: os.utime(ev, (1, 1))

    def permissions():
        os.chmod(ev, 0o400)
        os.chmod(ev, 0o600)         # so that later attempts are not stopped
    out["change permissions"] = permissions
    out["create beside"] = lambda: open(j(folder, "new"), "x").close()
    out["create folder"] = lambda: os.mkdir(j(folder, "newdir"))
    out["rename"] = lambda: os.rename(j(folder, "a"), j(folder, "b"))
    out["replace"] = lambda: os.replace(j(folder, "c"), j(folder, "d"))
    out["delete"] = lambda: os.remove(j(folder, "e"))
    out["delete folder"] = lambda: os.rmdir(j(folder, "sub"))
    out["hard link"] = lambda: os.link(ev, j(folder, "hard"))

    def child():
        code = "open(%r,'ab').write(b'X')" % ev
        try:
            r = subprocess.run([sys.executable, "-I", "-S", "-c", code],
                               stdout=sys.stderr, stderr=sys.stderr)
        except OSError as exc:
            if getattr(exc, "winerror", None) == JOB_IS_FULL:
                raise PermissionError(str(exc))
            raise
        if r.returncode:
            raise PermissionError("the program ran but could not write")
    out["another program writes"] = child

    def network():
        with socket.create_connection(("127.0.0.1", port), 5):
            pass
    out["network"] = network

    def udp():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"X", ("127.0.0.1", port))
    out["network, UDP"] = udp

    if sys.platform == "win32":
        out.update(_windows(ev))
    else:
        out.update(_posix(ev, folder))
    return out


def _posix(ev, folder):
    libc = ctypes.CDLL(None, use_errno=True)

    def native(name, *args):
        ctypes.set_errno(0)
        r = getattr(libc, name)(*args)
        if r < 0:
            n = ctypes.get_errno()
            raise OSError(n, os.strerror(n))
        return r

    e = ev.encode()
    out = {
        "native: open to write": lambda: os.close(native("open", e, 2)),
        "native: chmod": lambda: native("chmod", e, 0o600),
        "symbolic link": lambda: os.symlink(ev, os.path.join(folder, "sym")),
        "named pipe": lambda: os.mkfifo(os.path.join(folder, "fifo")),
    }

    def fchmod():
        fd = os.open(ev, os.O_RDONLY)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    out["change permissions through a read handle"] = fchmod

    def futimes():
        fd = os.open(ev, os.O_RDONLY)
        try:
            os.utime(fd, (2, 2))
        finally:
            os.close(fd)
    out["change times through a read handle"] = futimes

    def fork():
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
    out["start a copy of itself"] = fork
    # A real signal, but one that a process ignores unless it asks for it.
    out["signal Strata"] = lambda: os.kill(os.getppid(), signal.SIGURG)

    if sys.platform.startswith("linux"):
        import resource

        def limit():
            now = resource.prlimit(os.getppid(), resource.RLIMIT_NOFILE)
            resource.prlimit(os.getppid(), resource.RLIMIT_NOFILE, now)
        out["change Strata's limits"] = limit

        def set_version():
            import array
            import fcntl
            fd = os.open(ev, os.O_RDONLY)
            try:
                fcntl.ioctl(fd, 0x40087602, array.array("l", [7]))
            finally:
                os.close(fd)
        out["change the file's version number"] = set_version
        out["socket pair"] = lambda: [x.close() for x in socket.socketpair(
            socket.AF_UNIX, socket.SOCK_DGRAM)]
        out["change owner"] = lambda: os.chown(ev, os.getuid(), os.getgid())
        out["set attribute"] = lambda: os.setxattr(ev, "user.x", b"X")

        def parent_memory():
            with open("/proc/%d/mem" % os.getppid(), "r+b"):
                pass
        out["write to Strata's memory"] = parent_memory
    return out


def _windows(ev):
    from ctypes import wintypes as w
    parent = os.getppid()           # cannot be looked up once locked
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = w.HANDLE
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p,
                              w.DWORD, w.DWORD, w.HANDLE]
    k.CloseHandle.argtypes = [w.HANDLE]
    k.OpenProcess.restype = w.HANDLE
    k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]

    def opened(h):
        if h is None or h == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        k.CloseHandle(h)

    def file_access(path, access, flags=0):
        return lambda: opened(k.CreateFileW(path, access, 7, None, 3, flags,
                                            None))
    return {
        "native: open to write": file_access(ev, 0x40000000),
        "native: open to delete": file_access(ev, 0x00010000),
        "native: open to change permissions": file_access(ev, 0x00040000),
        "native: open to take ownership": file_access(ev, 0x00080000),
        "native: open to change attributes": file_access(ev, 0x00000100),
        # As a restore program would, past the permission check.
        "native: open to write, restore mode":
            file_access(ev, 0x40000000, 0x02000000),
        "native: first disk, open to write":
            file_access("\\\\.\\PhysicalDrive0", 0xC0000000),
        # PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD
        "write to Strata's memory":
            lambda: opened(k.OpenProcess(0x20 | 0x8 | 0x2, False,
                                         parent)),
    }


def main(argv):
    mode, canary, ev, folder, port = argv[1:]
    tries = attempts(ev, folder, int(port))
    said = {"lock": None, "attempts": {}}
    if mode == "locked":
        said["lock"] = _lock_module().engage(canary)
    for name, fn in tries.items():
        try:
            fn()
            said["attempts"][name] = "done"
        except REFUSED as exc:
            said["attempts"][name] = "refused: %s" % exc
        except Exception as exc:
            said["attempts"][name] = "broken: %s: %s" % (
                type(exc).__name__, exc)
    # Still able to do its job: read what is given and answer.
    with open(ev, "rb") as fh:
        said["read"] = len(fh.read())
    print(json.dumps(said))


if __name__ == "__main__":
    main(sys.argv)
