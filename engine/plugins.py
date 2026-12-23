"""Plugins: parsers somebody else wrote, run apart from Strata.

A plugin is a folder holding plugin.json, which says what it is, which files
it wants and which columns it returns, and parser.py, which has one function:

    def parse(file):            # engine/pluginworker.py, File
        yield {"column": value, ...}

This module reads and checks a plugin, keeps the examiner's approvals, and
runs one: it starts engine/pluginworker.py, sends the approved bytes of
parser.py, and answers the plugin's requests for file contents. Everything
that comes back is treated as untrusted: sizes are capped, and only the
declared columns, holding text, numbers or true/false, are kept.

A plugin runs only if the operating system stops its process from writing
(engine/pluginlock.py). Every evidence file's size, times and permissions are
compared before and after.
"""

import datetime
import fnmatch
import hashlib
import json
import math
import os
import queue
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time

from . import pluginlock
from . import prefs
from .nodes import node_of
from .pluginworker import FRAME, MAX_CELL, MAX_FRAME, MAX_READ

API = 1
MANIFEST, PARSER = "plugin.json", "parser.py"
MAX_MANIFEST = 64 << 10
MAX_PARSER = 1 << 20
MAX_COLUMNS = 64
MAX_PATTERNS = 64
COLUMN_TYPES = ("text", "number", "time")

FILE_SECONDS = 300                  # one file, start to finish
START_SECONDS = 60
MEMORY = 1 << 30
MAX_ROWS = 200000
MAX_BYTES = 48 << 20                # all rows together, as text
MAX_NOTES = 200
MAX_FAILED_STARTS = 3
MAX_STDERR = 8 << 10
MAX_NUMBER = 1 << 63

_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
_KEY = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_lock = threading.Lock()


class PluginError(ValueError):
    """The plugin cannot be used, with a reason an examiner can act on."""


class EvidenceChanged(Exception):
    """An evidence file is not as it was before the plugin ran."""


# -- what a plugin is ---------------------------------------------------------

def _line(value, what, limit, need=True):
    if value is None and not need:
        return ""
    if not isinstance(value, str) or (need and not value.strip()):
        raise PluginError("plugin.json: \"%s\" is missing or not text" % what)
    value = value.strip()
    if len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise PluginError("plugin.json: \"%s\" must be one line of at most "
                          "%d characters" % (what, limit))
    return value


def _lines(value, what, limit):
    if not isinstance(value, list) or len(value) > limit:
        raise PluginError("plugin.json: \"%s\" must be a list of at most %d"
                          % (what, limit))
    return [_line(v, what, 200) for v in value]


def validate(m):
    """plugin.json, checked and reduced to what Strata knows."""
    if not isinstance(m, dict):
        raise PluginError("plugin.json does not hold an object")
    if m.get("api") != API:
        raise PluginError("plugin.json: \"api\" must be %d, the version this "
                          "Strata supports" % API)
    pid = _line(m.get("id"), "id", 40)
    if not _ID.match(pid):
        raise PluginError("plugin.json: \"id\" may use a to z, 0 to 9, - and "
                          "_ only, 2 to 40 characters")
    files = _lines(m.get("files"), "files", MAX_PATTERNS)
    if not files:
        raise PluginError("plugin.json: \"files\" must name at least one "
                          "file pattern")
    companions = _lines(m.get("companions") or [], "companions", 8)
    if any("/" in c or "\\" in c for c in companions):
        raise PluginError("plugin.json: a companion is a file name ending, "
                          "with no folder")
    columns, seen = [], set()
    given = m.get("columns")
    if not isinstance(given, list) or not 1 <= len(given) <= MAX_COLUMNS:
        raise PluginError("plugin.json: \"columns\" must list 1 to %d columns"
                          % MAX_COLUMNS)
    for c in given:
        if not isinstance(c, dict):
            raise PluginError("plugin.json: each column must be an object")
        key = _line(c.get("key"), "key", 40)
        kind = c.get("type", "text")
        if not _KEY.match(key) or key in seen:
            raise PluginError("plugin.json: column key \"%s\" is repeated or "
                              "is not a to z, 0 to 9 and _" % key)
        if kind not in COLUMN_TYPES:
            raise PluginError("plugin.json: column \"%s\" has a type other "
                              "than %s" % (key, ", ".join(COLUMN_TYPES)))
        seen.add(key)
        columns.append({"key": key, "type": kind,
                        "label": _line(c.get("label") or key, "label", 60)})
    return {"api": API, "id": pid, "name": _line(m.get("name"), "name", 80),
            "version": _line(m.get("version"), "version", 40),
            "author": _line(m.get("author"), "author", 120),
            "description": _line(m.get("description"), "description", 500,
                                 need=False),
            "files": files, "companions": companions, "columns": columns}


def digest_of(manifest_bytes, parser_bytes):
    """One SHA-256 over both files, with each one's length, so that nothing
    can move from one to the other unnoticed."""
    h = hashlib.sha256(b"strata-plugin-1\n")
    for data in (manifest_bytes, parser_bytes):
        h.update(b"%d\n" % len(data))
        h.update(data)
    return h.hexdigest()


def from_bytes(manifest_bytes, parser_bytes):
    try:
        text = manifest_bytes.decode("utf-8-sig")
        about = validate(json.loads(text))
    except PluginError:
        raise
    except (ValueError, RecursionError) as exc:
        raise PluginError("plugin.json could not be read: %s" % exc)
    try:
        source = parser_bytes.decode("utf-8-sig")
        compile(source, PARSER, "exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        raise PluginError("parser.py is not valid Python: %s" % exc)
    return dict(about, sha256=digest_of(manifest_bytes, parser_bytes),
                manifest_bytes=manifest_bytes, parser_bytes=parser_bytes,
                source=source)


def load(folder):
    """The plugin in `folder`. Its bytes are read once; what is checked,
    approved and run is that copy, not the folder."""
    got = []
    for name, limit in ((MANIFEST, MAX_MANIFEST), (PARSER, MAX_PARSER)):
        path = os.path.join(folder, name)
        try:
            with open(path, "rb") as fh:
                data = fh.read(limit + 1)
        except OSError as exc:
            raise PluginError("%s could not be read: %s"
                              % (path, exc.strerror or exc))
        if len(data) > limit:
            raise PluginError("%s is larger than %d KB" % (path, limit >> 10))
        got.append(data)
    return from_bytes(*got)


# -- approvals ----------------------------------------------------------------

def _approvals_path():
    return os.path.join(os.path.dirname(prefs.path()), "plugins.json")


def _approvals():
    try:
        with open(_approvals_path(), "r", encoding="utf-8") as fh:
            got = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise PluginError("the list of approved plugins could not be read: "
                          "%s" % exc)
    if not isinstance(got, dict):
        raise PluginError("the list of approved plugins is damaged")
    return {k: v for k, v in got.items() if isinstance(v, dict)
            and isinstance(v.get("folder"), str)}


def _save_approvals(rows):
    path = _approvals_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix="plugins-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(rows, fh, indent=1, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def approve(folder, examiner=None):
    """Record that the plugin in `folder`, exactly as it is now, may run."""
    folder = os.path.abspath(folder)
    p = load(folder)
    with _lock:
        rows = _approvals()
        rows[p["id"]] = {
            "folder": folder, "sha256": p["sha256"], "name": p["name"],
            "version": p["version"], "author": p["author"],
            "approved_by": examiner or None,
            "approved_at": datetime.datetime.now(
                datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        _save_approvals(rows)
    return p


def forget(pid):
    with _lock:
        rows = _approvals()
        if pid not in rows:
            return False
        del rows[pid]
        _save_approvals(rows)
        return True


def approved(pid):
    """The approved plugin `pid`, ready to run, or PluginError saying why it
    may not."""
    row = _approvals().get(pid)
    if row is None:
        raise PluginError("no plugin \"%s\" has been approved" % pid)
    p = load(row["folder"])
    if p["sha256"] != row.get("sha256") or p["id"] != pid:
        raise PluginError("%s has changed since it was approved. Check it, "
                          "then approve it again" % row.get("name", pid))
    p["approved_by"] = row.get("approved_by")
    p["approved_at"] = row.get("approved_at")
    return p


def listing():
    """Every approved plugin, with why it cannot run if it cannot."""
    out = []
    for pid, row in sorted(_approvals().items()):
        try:
            p = approved(pid)
            out.append({k: v for k, v in p.items()
                        if k != "source" and not k.endswith("_bytes")})
        except PluginError as exc:
            out.append({"id": pid, "name": row.get("name") or pid,
                        "version": row.get("version"),
                        "author": row.get("author"),
                        "sha256": row.get("sha256"), "problem": str(exc)})
    return out


# -- which files --------------------------------------------------------------

def wants(plugin, entry):
    """Whether a listed file matches the plugin's patterns. A pattern with a
    slash is matched against the end of the path, folder by folder; one
    without, against the name. Case does not matter."""
    name = (entry.get("name") or "").lower()
    parts = [p for p in (entry.get("path") or "").lower()
             .replace("\\", "/").split("/") if p] or [name]
    for pattern in plugin["files"]:
        want = [p for p in pattern.lower().replace("\\", "/").split("/") if p]
        have = parts[-len(want):] if len(want) > 1 else [name]
        if want and len(have) == len(want) and all(
                fnmatch.fnmatchcase(h, w) for h, w in zip(have, want)):
            return True
    return False


# -- evidence before and after ------------------------------------------------

def fingerprint(paths):
    """Size, modified time and permissions of each evidence file, and of
    everything in an evidence folder."""
    out = {}

    def add(p):
        try:
            st = os.lstat(p)
        except OSError:
            out[p] = None
            return
        out[p] = (stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode),
                  st.st_size if not stat.S_ISDIR(st.st_mode) else None,
                  st.st_mtime_ns)

    for path in paths:
        path = os.path.realpath(path)
        add(path)
        if os.path.isdir(path):
            for base, dirs, files in os.walk(path):
                for n in dirs + files:
                    add(os.path.join(base, n))
    return out


# -- running ------------------------------------------------------------------

class Source:
    """A file in the evidence as run() needs it: what to tell the plugin, and
    read_at(offset, length) to answer it. `companions` maps a suffix to the
    Source of that file."""

    def __init__(self, about, read_at, companions=None):
        self.about, self.read_at = about, read_at
        self.companions = companions or {}


_TOLD = ("name", "path", "size", "deleted", "created", "modified", "accessed")


def _tell(source):
    return {k: source.about.get(k) for k in _TOLD}


class _Stopped(Exception):
    pass


class _Worker:
    """The process, with a thread reading its answers so that waiting for one
    can be given up."""

    def __init__(self):
        env = {k: v for k, v in os.environ.items()
               if k.upper() in ("SYSTEMROOT", "WINDIR", "PATH", "TEMP",
                                "TMP", "LANG", "LC_ALL")}
        flags = 0x08000000 if sys.platform == "win32" else 0  # no console
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                "pluginworker.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, creationflags=flags,
            cwd=tempfile.gettempdir(), start_new_session=True)
        self.tie = None
        self.frames = queue.Queue(maxsize=4)
        self.answers = queue.Queue(maxsize=1)
        self.said = b""
        self.stopping = False
        self.threads = [threading.Thread(target=fn, daemon=True) for fn in (
            self._read, self._read_stderr, self._write)]
        for t in self.threads:
            t.start()
        try:
            self.tie = pluginlock.tie_to_strata(self.proc)
        except BaseException:
            self.stop()
            raise

    def _put(self, item):
        while not self.stopping:
            try:
                return self.frames.put(item, timeout=0.5)
            except queue.Full:
                pass

    def _read(self):
        out = self.proc.stdout
        try:
            while not self.stopping:
                head = out.read(FRAME.size)
                if len(head) < FRAME.size:
                    break
                kind, n = FRAME.unpack(head)
                if n > MAX_FRAME:
                    break
                data = out.read(n)
                if len(data) < n:
                    break
                self._put((kind, data))
        except (OSError, ValueError):
            pass
        self._put((None, b""))

    def _read_stderr(self):
        try:
            while True:
                got = self.proc.stderr.read1(4096)
                if not got:
                    return
                if len(self.said) < MAX_STDERR:
                    self.said += got[:MAX_STDERR - len(self.said)]
        except (OSError, ValueError):
            pass

    def _write(self):
        try:
            while True:
                data = self.answers.get()
                if data is None:
                    return
                self.proc.stdin.write(data)
                self.proc.stdin.flush()
        except (OSError, ValueError):
            pass            # it has ended, which receive() reports

    def send(self, kind, data, deadline, tick):
        """Hand over a frame. A plugin that asks and does not read the answer
        fills the pipe, so this waits no longer than receive() does."""
        if not isinstance(data, bytes):
            data = json.dumps(data).encode("utf-8")
        while True:
            tick()
            if self.proc.poll() is not None:
                raise _Stopped("the plugin stopped unexpectedly")
            if time.monotonic() >= deadline:
                raise _Stopped("the plugin ran out of time")
            try:
                return self.answers.put(FRAME.pack(kind, len(data)) + data,
                                        timeout=0.25)
            except queue.Full:
                pass

    def receive(self, deadline, tick):
        """The next frame. `tick` is called while waiting, and may raise."""
        while True:
            tick()
            left = deadline - time.monotonic()
            if left <= 0:
                raise _Stopped("the plugin ran out of time")
            try:
                kind, data = self.frames.get(timeout=min(0.25, left))
            except queue.Empty:
                continue
            if kind is None:
                raise _Stopped("the plugin stopped unexpectedly")
            return kind, data

    def stop(self):
        self.stopping = True
        try:
            self.proc.kill()
        except OSError:
            pass
        self.proc.wait()
        try:
            self.answers.put_nowait(None)
        except queue.Full:
            pass                # the writer fails on its next write instead
        for t in self.threads:
            t.join(5)
        # Closing a pipe that a thread is still using would wait for it.
        if not any(t.is_alive() for t in self.threads):
            for pipe in (self.proc.stdin, self.proc.stdout,
                         self.proc.stderr):
                try:
                    pipe.close()
                except (OSError, ValueError):
                    pass
        if self.tie is not None:
            self.tie.release()


def _cell(value):
    """(value to keep, whether it was altered)"""
    if value is None or isinstance(value, bool):
        return value, False
    if isinstance(value, int):
        # JavaScript and SQLite would each change a larger one.
        return (value, False) if abs(value) <= 1 << 53 else (str(value),
                                                             False)
    if isinstance(value, float):
        return (value, False) if math.isfinite(value) else (str(value), False)
    if isinstance(value, str):
        # A lone surrogate cannot be stored as UTF-8.
        clean = value.encode("utf-8", "replace").decode("utf-8")
        return clean[:MAX_CELL], len(clean) > MAX_CELL or clean != value
    return None, True


def _parsed(data):
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise _Stopped("the plugin sent something Strata could not read")


class _Collector:
    def __init__(self, plugin):
        self.keys = [c["key"] for c in plugin["columns"]]
        self.rows, self.notes, self.bytes = [], [], 0
        self.notes_dropped = 0
        self.full = False

    def note(self, text, path=None):
        if len(self.notes) < MAX_NOTES:
            self.notes.append({"path": path, "text": str(text)[:2000]})
        else:
            self.notes_dropped += 1

    def add(self, given, at, source):
        if not isinstance(given, list):
            raise _Stopped("the plugin sent something Strata could not read")
        path = source.about.get("path")
        for row in given:
            if not isinstance(row, dict):
                raise _Stopped("the plugin sent something Strata could not "
                               "read")
            if len(self.rows) >= MAX_ROWS or self.bytes >= MAX_BYTES:
                self.full = True
                return
            values, altered = {}, False
            for k in self.keys:
                values[k], cut = _cell(row.get(k))
                altered = altered or cut
                if isinstance(values[k], str):
                    self.bytes += len(values[k])
            self.bytes += 40
            out = {"file": at, "values": values}
            if altered:
                out["cut"] = True
            unknown = sorted(set(row) - set(self.keys) - {"_offset"})
            if unknown and not any(n.get("unknown") for n in self.notes):
                self.note("returned columns that plugin.json does not list, "
                          "which were left out: %s"
                          % ", ".join(unknown)[:300], path)
                self.notes[-1]["unknown"] = True
            off = row.get("_offset")
            if isinstance(off, int) and not isinstance(off, bool) \
                    and 0 <= off < (source.about.get("size") or 0):
                out["offset"] = off
            self.rows.append(out)


def _describe(source):
    return {"path": source.about.get("path"),
            "size": source.about.get("size") or 0,
            "deleted": bool(source.about.get("deleted")),
            "node": node_of(source.about)}


def _hash(source, record, tick):
    """Put the file's SHA-256 in `record`, or why there is none. Returns
    whether the whole file could be read. The hash is over what was read,
    and "short" says so when that is less than the file's size."""
    h, at, size = hashlib.sha256(), 0, record["size"]
    record["sha256"] = None
    while at < size:
        tick()
        try:
            data = source.read_at(at, min(MAX_READ, size - at))
        except Exception as exc:
            record["unreadable"] = "at byte %d: %s" % (at, exc)
            break
        if not data:
            break
        h.update(data)
        at += len(data)
    record["sha256"] = h.hexdigest()
    if at < size:
        record["short"] = at
        return False
    return True


def run(plugin, sources, evidence=(), progress=None, file_seconds=None,
        memory=MEMORY):
    """Run `plugin` (from approved() or load()) over `sources`.

    `evidence` is every file and folder that is evidence for the session.
    `progress(fraction)` is called often, also while a plugin is busy, and may
    raise to cancel. Returns the rows, which file each came from with its
    SHA-256, and everything that went wrong; `complete` is False if any file
    was not read to the end.

    Raises PluginError if the plugin did not run at all, and EvidenceChanged
    if an evidence file differs afterwards."""
    sources = list(sources)
    file_seconds = file_seconds or FILE_SECONDS
    evidence = [p for p in evidence if os.path.exists(p)]
    done = [0]

    def tick():
        if progress is not None:
            progress(min(1.0, done[0] / max(1, len(sources))))

    got = _Collector(plugin)
    files, how, incomplete = [], None, False
    failed_starts = 0
    worker = None
    fd, canary = tempfile.mkstemp(prefix="strata-lock-")
    os.close(fd)
    before = fingerprint(evidence)
    try:
        with pluginlock.hold_evidence(evidence):
            for at, source in enumerate(sources):
                tick()
                if got.full:
                    break
                record = dict(_describe(source), rows=0, error=None)
                had = len(got.rows)
                try:
                    if worker is None:
                        try:
                            worker, how = _start(plugin, canary, memory,
                                                 tick)
                        except (PluginError,
                                pluginlock.LockUnavailable) as exc:
                            # The first time, there is nothing to lose.
                            # Later there are other files' rows.
                            failed_starts += 1
                            if how is None or \
                                    failed_starts > MAX_FAILED_STARTS:
                                raise
                            raise _Stopped(str(exc))
                    files.append(record)
                    record["error"] = _one_file(worker, source, at, got, tick,
                                                file_seconds)
                except (PluginError, pluginlock.LockUnavailable) as exc:
                    if how is None:
                        raise
                    got.note("the plugin could not be started again, so the "
                             "remaining files were not read: %s" % exc)
                    incomplete = True
                    break
                except _Stopped as exc:
                    if not files or files[-1] is not record:
                        files.append(record)
                    # This process is finished with; the next file gets a
                    # new one, so one bad file does not lose the rest.
                    record["error"] = str(exc)
                    if worker is not None:
                        worker.stop()
                        if _said(worker):
                            got.note("printed: %s" % _said(worker),
                                     record["path"])
                    worker = None
                record["rows"] = len(got.rows) - had
                if record["error"]:
                    incomplete = True
                if not _hash(source, record, tick):
                    incomplete = True
                for suffix, c in sorted(source.companions.items()):
                    beside = _describe(c)
                    record.setdefault("companions", []).append(beside)
                    if not _hash(c, beside, tick):
                        incomplete = True
                done[0] += 1
            if worker is not None and _said(worker):
                got.note("printed: %s" % _said(worker))
    except pluginlock.LockUnavailable as exc:
        raise PluginError("the plugin was not run, because it could not be "
                          "stopped from writing to files: %s" % exc)
    finally:
        if worker is not None:
            worker.stop()
        os.unlink(canary)
        after = fingerprint(evidence)
        changed = sorted(p for p in set(before) | set(after)
                         if before.get(p) != after.get(p))
        if changed:
            raise EvidenceChanged(
                "Evidence changed while the plugin %s %s was running: %s. "
                "Verify it against its recorded hash before going on."
                % (plugin["name"], plugin["version"],
                   ", ".join(changed[:5])))
    for n in got.notes:
        n.pop("unknown", None)
    return {"rows": got.rows, "files": files, "notes": got.notes,
            "notes_dropped": got.notes_dropped, "lock": how,
            "truncated": got.full, "not_reached": len(sources) - len(files),
            "complete": not (incomplete or got.full)}


def _said(worker):
    return worker.said.decode("utf-8", "replace").strip()


def _start(plugin, canary, memory, tick):
    worker = _Worker()
    try:
        deadline = time.monotonic() + START_SECONDS
        worker.send(b"S", {"canary": canary, "memory": memory,
                           "source": plugin["source"]}, deadline, tick)
        kind, data = worker.receive(deadline, tick)
        said = _parsed(data)
        if kind == b"L":
            return worker, str(said)[:200]
        if kind == b"X" and isinstance(said, dict):
            if "lock" in said:
                raise pluginlock.LockUnavailable(str(said["lock"])[:500])
            raise PluginError("the plugin could not be loaded: %s"
                              % str(said.get("load"))[:500])
        raise _Stopped("the plugin's process gave an unexpected answer")
    except _Stopped as exc:
        worker.stop()
        raise PluginError("the plugin could not be started: %s. %s"
                          % (exc, _said(worker)[-500:]))
    except BaseException:
        worker.stop()
        raise


def _one_file(worker, source, at, got, tick, seconds):
    """Give one file to the plugin and answer it until it is done. Returns
    the plugin's error, or None."""
    deadline = time.monotonic() + seconds
    about = _tell(source)
    order = [source]
    about["companions"] = []
    for suffix, c in sorted(source.companions.items()):
        about["companions"].append(dict(_tell(c), suffix=suffix))
        order.append(c)
    worker.send(b"F", about, deadline, tick)
    while True:
        kind, data = worker.receive(deadline, tick)
        said = _parsed(data)
        if kind == b"R":
            if not (isinstance(said, list) and len(said) == 3 and all(
                    type(v) is int and 0 <= v < MAX_NUMBER for v in said)
                    and said[0] < len(order) and said[2] <= MAX_READ):
                raise _Stopped("the plugin asked for something Strata does "
                               "not provide")
            which, off, n = said
            try:
                answer = order[which].read_at(off, n) or b""
            except Exception as exc:
                worker.send(b"X", "Strata could not read this part of the "
                                  "file: %s" % exc, deadline, tick)
            else:
                worker.send(b"D", bytes(answer[:n]), deadline, tick)
        elif kind == b"W":
            got.add(said, at, source)
            if got.full:
                raise _Stopped("the plugin returned more than Strata keeps "
                               "(%d rows or %d MB)" % (MAX_ROWS,
                                                       MAX_BYTES >> 20))
        elif kind == b"N":
            got.note(said, source.about.get("path"))
        elif kind == b"E":
            return str(said)[:2000] if said is not None else None
        else:
            raise _Stopped("the plugin sent something Strata could not read")
