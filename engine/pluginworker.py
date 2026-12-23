"""The process a plugin runs in. Started by engine/plugins.py, never imported
by the rest of Strata.

Order matters here:

1. Put on the operating system's lock (engine/pluginlock.py). Nothing the
   plugin supplied has been touched yet, and if this fails nothing will be.
2. Import Strata's own readers, so a plugin can use them.
3. Add a Python-level block on files, programs and the network. It is not a
   sandbox and is not relied on for keeping evidence unchanged; it covers
   what the lock leaves open (reading other files, and the network on
   Windows) against anything but a determined attempt.
4. Only then run the plugin's code, from the bytes Strata sent, which are the
   ones whose SHA-256 was approved.

The plugin gets file contents by asking for them over a pipe. It is never
told where the evidence is.
"""

import io
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# Strata's readers that take bytes and return what is in them. Anything else
# in the standard library or the engine can still be imported.
READERS = ("sqlitedb", "registry", "evtx", "leveldb", "esedb", "ole2", "lnk",
           "snappy", "lzxpress")

FRAME = struct.Struct("<cI")
MAX_READ = 8 << 20                  # one request; longer reads are split
MAX_WHOLE = 256 << 20               # what read() with no length will fetch
ROWS_PER_FRAME = 200
FRAME_CHARS = 256 << 10
# Strata refuses anything larger (engine/plugins.py uses the same number).
MAX_FRAME = 4 << 20
MAX_CELL = 32 << 10


class Pipe:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    def send(self, kind, obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_FRAME:
            raise ValueError("a row is too large to keep")
        self.writer.write(FRAME.pack(kind, len(raw)) + raw)
        self.writer.flush()

    def receive(self):
        head = self.reader.read(FRAME.size)
        if len(head) < FRAME.size:
            os._exit(0)                             # Strata has gone
        kind, n = FRAME.unpack(head)
        return kind, self.reader.read(n)


class File:
    """One file from the evidence, as a plugin sees it. Read-only: there is
    nothing here that writes, and nothing on the other end that would."""

    def __init__(self, pipe, about, which=0):
        self._pipe, self._about, self._which = pipe, about, which
        self.name = about.get("name") or ""
        self.path = about.get("path") or ""
        self.size = about.get("size") or 0
        self.deleted = bool(about.get("deleted"))
        self.created = about.get("created")
        self.modified = about.get("modified")
        self.accessed = about.get("accessed")

    def read_at(self, offset, length):
        """Up to `length` bytes from `offset`; fewer at the end."""
        offset, length = int(offset), int(length)
        if offset < 0 or length < 0:
            raise ValueError("offset and length cannot be negative")
        out = []
        while length > 0:
            n = min(length, MAX_READ)
            self._pipe.send(b"R", [self._which, offset, n])
            kind, data = self._pipe.receive()
            if kind != b"D":
                raise IOError(json.loads(data.decode("utf-8")))
            out.append(data)
            if len(data) < n:
                break
            offset += n
            length -= n
        return b"".join(out)

    def read(self):
        """The whole file."""
        if self.size > MAX_WHOLE:
            raise ValueError("this file is %d bytes, too large to read in "
                             "one piece; use read_at()" % self.size)
        return self.read_at(0, self.size)

    def companion(self, suffix):
        """The file beside this one whose name is this one's with `suffix`
        added ("-wal", say), or None. The suffix has to be listed under
        "companions" in plugin.json."""
        for i, c in enumerate(self._about.get("companions") or (), 1):
            if c["suffix"] == suffix:
                return File(self._pipe, c, i)
        return None

    def note(self, text):
        """Something the examiner should know about this file."""
        self._pipe.send(b"N", str(text)[:2000])


def _plain(value):
    # One character more than is kept, so that Strata sees it was cut.
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value[:MAX_CELL]).hex()[:MAX_CELL + 1]
    if isinstance(value, str):
        return value[:MAX_CELL + 1]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)[:MAX_CELL + 1]


def _send_rows(pipe, rows):
    batch, chars = [], 0
    for row in rows or ():
        if not isinstance(row, dict):
            raise TypeError("parse() must yield dictionaries, not %s"
                            % type(row).__name__)
        plain = {str(k): _plain(v) for k, v in row.items()}
        batch.append(plain)
        chars += sum(len(v) for v in plain.values() if isinstance(v, str))
        if len(batch) >= ROWS_PER_FRAME or chars >= FRAME_CHARS:
            pipe.send(b"W", batch)
            batch, chars = [], 0
    if batch:
        pipe.send(b"W", batch)


# -- the Python-level block ---------------------------------------------------

_REFUSED = ("ctypes.", "socket.", "subprocess.", "shutil.", "tempfile.",
            "winreg.", "_winapi.", "msvcrt.", "os.", "pty.", "fcntl.",
            "syslog.", "glob.", "pathlib.", "signal.", "webbrowser.",
            "ftplib.", "http.", "imaplib.", "nntplib.", "poplib.",
            "smtplib.", "telnetlib.", "urllib.", "resource.", "ensurepip.",
            "cpython.remote_debugger", "sys.remote_exec")


def _install_block():
    fold = os.path.normcase
    allowed = {fold(os.path.abspath(p)) for p in sys.path if p}
    allowed.discard(fold(ROOT))
    allowed.add(fold(HERE))
    allowed.add(fold(os.path.join(ROOT, "web", "strings")))
    allowed = tuple(p.rstrip(os.sep) for p in allowed)
    abspath, fsdecode, sep = os.path.abspath, os.fsdecode, os.sep
    refused = _REFUSED
    root = fold(ROOT)

    def readable(path):
        if path is None or isinstance(path, int):
            return False
        p = fold(abspath(fsdecode(path)))
        return any(p == a or p.startswith(a + sep) for a in allowed)

    writing = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

    def block(event, args):
        if event == "open":
            path, _mode, flags = args
            if (isinstance(flags, int) and flags & writing) \
                    or not readable(path):
                raise PermissionError("a plugin cannot open files; use the "
                                      "file it was given")
        elif event in ("os.listdir", "os.scandir"):
            # How import finds modules: Strata's own folder included.
            if not (readable(args[0]) or
                    fold(abspath(fsdecode(args[0] or "."))) == root):
                raise PermissionError("a plugin cannot list folders")
        elif event == "sqlite3.connect":
            if args[0] not in (":memory:", b":memory:"):
                raise PermissionError("a plugin cannot open files; read a "
                                      "database with engine.sqlitedb")
        elif event.startswith(refused):
            raise PermissionError("a plugin cannot do this (%s)" % event)

    sys.addaudithook(block)


def _limit_memory(limit):
    try:
        import resource
    except ImportError:
        return                      # Windows: the job object does it
    for name in ("RLIMIT_AS", "RLIMIT_DATA"):
        try:
            resource.setrlimit(getattr(resource, name), (limit, limit))
        except (AttributeError, ValueError, OSError):
            pass                    # macOS refuses some of these


def _end_with_strata():
    """End this process if Strata's ends, even while the plugin is busy. On
    Windows a job object does it (pluginlock.tie_to_strata)."""
    if sys.platform == "win32":
        return
    import threading
    import time
    parent = os.getppid()

    def watch():
        while os.getppid() == parent:
            time.sleep(1)
        os._exit(1)
    threading.Thread(target=watch, daemon=True).start()


def _describe(exc):
    """The last line of the plugin's own code it came from, and what."""
    line = None
    tb = exc.__traceback__
    while tb is not None:
        if tb.tb_frame.f_code.co_filename == "parser.py":
            line = tb.tb_lineno
        tb = tb.tb_next
    return "%s: %s%s" % (type(exc).__name__, exc,
                         " (parser.py line %d)" % line if line else "")


def main():
    # The pipes to Strata, moved out of the way of print() and input().
    reader = os.fdopen(os.dup(0), "rb")
    writer = os.fdopen(os.dup(1), "wb")
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)
    os.dup2(2, 1)
    sys.stdin = io.StringIO("")
    pipe = Pipe(reader, writer)

    _kind, raw = pipe.receive()
    setup = json.loads(raw.decode("utf-8"))
    sys.path.insert(0, HERE)
    import pluginlock
    sys.path.pop(0)
    _limit_memory(setup["memory"])              # the lock refuses this too
    try:
        how = pluginlock.engage(setup["canary"], setup["memory"])
    except pluginlock.LockUnavailable as exc:
        pipe.send(b"X", {"lock": str(exc)})
        return
    # A thread started now is under the lock; one started before is not.
    _end_with_strata()

    sys.dont_write_bytecode = True
    # The readers' Python versions: they give the same answers as the native
    # sidecar and leave no library loaded for a plugin to call into.
    os.environ["STRATA_FORCE_PURE"] = "1"
    sys.path.append(ROOT)
    import importlib
    for name in READERS:
        importlib.import_module("engine." + name)
    importlib.import_module("engine.text").strings()
    _install_block()

    space = {"__name__": "parser", "__file__": "parser.py"}
    try:
        exec(compile(setup["source"], "parser.py", "exec"), space)
        parse = space.get("parse")
        if not callable(parse):
            raise TypeError("parser.py has no parse() function")
    except Exception as exc:
        pipe.send(b"X", {"load": _describe(exc)})
        return
    pipe.send(b"L", how)

    while True:
        kind, raw = pipe.receive()
        if kind != b"F":
            return
        error = None
        try:
            _send_rows(pipe, parse(File(pipe, json.loads(
                raw.decode("utf-8")))))
        except MemoryError:
            error = "it needed more memory than a plugin is allowed"
        except Exception as exc:
            error = _describe(exc)
        pipe.send(b"E", error)


if __name__ == "__main__":
    main()
