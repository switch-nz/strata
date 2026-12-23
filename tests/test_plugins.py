"""Plugins (engine/plugins.py): what is accepted, approved, run and kept."""

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
os.environ.setdefault("STRATA_CONFIG_DIR",
                      tempfile.mkdtemp(prefix="strata-cfg-"))

from engine import pluginlock, plugins                           # noqa: E402

LOCKED, WHY = pluginlock.probe()

ABOUT = {"api": 1, "id": "chat", "name": "Chat", "version": "1.0",
         "author": "A. Tester", "files": ["*.db"], "companions": ["-wal"],
         "columns": [{"key": "who"}, {"key": "text", "label": "Message"},
                     {"key": "n", "type": "number"}]}


def build(source, **changes):
    return plugins.from_bytes(
        json.dumps(dict(ABOUT, **changes)).encode("utf-8"),
        textwrap.dedent(source).encode("utf-8"))


def source_of(data, name="a.db", companions=None, **about):
    return plugins.Source(
        dict({"name": name, "path": "/x/" + name, "size": len(data)},
             **about),
        lambda off, n: data[off:off + n], companions)


class Manifest(unittest.TestCase):

    def test_what_is_refused(self):
        for change in ({"api": 2}, {"id": "../x"}, {"id": "A"}, {"files": []},
                       {"files": "*.db"}, {"name": "two\nlines"},
                       {"name": ""}, {"author": None}, {"columns": []},
                       {"columns": [{"key": "a"}, {"key": "a"}]},
                       {"columns": [{"key": "_offset"}]},
                       {"columns": [{"key": "a", "type": "html"}]},
                       {"companions": ["/../x"]}):
            with self.subTest(change=change):
                with self.assertRaises(plugins.PluginError):
                    build("def parse(f): pass", **change)

    def test_broken_files_are_refused(self):
        good = json.dumps(ABOUT).encode()
        for pair in ((b"{", b""), (b"[]", b""), (b"\xff", b""),
                     (b"[" * 100000, b""), (good, b"def ("),
                     (good, b"\0"), (good, b"# \xff")):
            with self.subTest(pair=pair[1][:9]):
                with self.assertRaises(plugins.PluginError):
                    plugins.from_bytes(*pair)

    def test_the_digest_covers_both_files_and_where_one_ends(self):
        d = plugins.digest_of
        self.assertEqual(len({d(b"ab", b"c"), d(b"a", b"bc"), d(b"ab", b"d"),
                              d(b"abc", b"")}), 4)

    def test_patterns(self):
        p = build("def parse(f): pass",
                  files=["*.db", "Chat App/*/history.dat"])
        for path, want in (("/a/B.DB", True), ("/a/b.db.txt", False),
                           ("/u/chat app/v1/History.dat", True),
                           ("/u/chat app/v1/x/history.dat", False),
                           ("/history.dat", False)):
            with self.subTest(path=path):
                self.assertEqual(plugins.wants(
                    p, {"name": path.rsplit("/", 1)[1], "path": path}), want)


class Approvals(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = mock.patch.dict(os.environ, {
            "STRATA_CONFIG_DIR": os.path.join(self.dir.name, "cfg")})
        env.start()
        self.addCleanup(env.stop)
        self.folder = os.path.join(self.dir.name, "chat")
        os.mkdir(self.folder)
        self.put("plugin.json", json.dumps(ABOUT))
        self.put("parser.py", "def parse(f): pass\n")

    def put(self, name, text):
        with open(os.path.join(self.folder, name), "w") as fh:
            fh.write(text)

    def test_only_what_was_approved_runs(self):
        with self.assertRaises(plugins.PluginError):
            plugins.approved("chat")
        plugins.approve(self.folder, "Tester")
        self.assertEqual(plugins.approved("chat")["approved_by"], "Tester")
        self.assertNotIn("problem", plugins.listing()[0])
        for name, text in (("parser.py", "def parse(f): pass\n\n"),
                           ("plugin.json", json.dumps(dict(ABOUT,
                                                           files=["*"])))):
            with self.subTest(changed=name):
                plugins.approve(self.folder)
                self.put(name, text)
                with self.assertRaises(plugins.PluginError):
                    plugins.approved("chat")
                self.assertIn("changed", plugins.listing()[0]["problem"])

    def test_forgotten_plugins_do_not_run(self):
        plugins.approve(self.folder)
        self.assertTrue(plugins.forget("chat"))
        self.assertFalse(plugins.forget("chat"))
        self.assertEqual(plugins.listing(), [])

    def test_a_damaged_list_approves_nothing(self):
        plugins.approve(self.folder)
        with open(plugins._approvals_path(), "w") as fh:
            fh.write("{")
        with self.assertRaises(plugins.PluginError):
            plugins.approved("chat")
        with self.assertRaises(plugins.PluginError):
            plugins.approve(self.folder)            # and does not replace it


@unittest.skipUnless(LOCKED, "no lock here: %s" % WHY)
class Running(unittest.TestCase):

    def run_one(self, source, data=b"0123456789", **kw):
        return plugins.run(build(source), [source_of(data)], **kw)

    def test_a_database_with_strata_s_own_reader(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "m.db")
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE messages (who TEXT, body TEXT)")
            db.execute("INSERT INTO messages VALUES ('ana', 'kia ora')")
            db.commit()
            db.close()
            with open(path, "rb") as fh:
                data = fh.read()
        out = self.run_one("""
            from engine import sqlitedb
            def parse(file):
                db = sqlitedb.open_db(file.read())
                for r in db.read_table("messages")["rows"]:
                    yield {"who": r["who"], "text": r["body"], "_offset": 7}
            """, data)
        self.assertEqual(out["rows"], [{"file": 0, "offset": 7, "values": {
            "who": "ana", "text": "kia ora", "n": None}}])
        self.assertTrue(out["complete"])
        self.assertEqual(out["files"][0]["sha256"],
                         hashlib.sha256(data).hexdigest())

    def test_every_reader_can_be_imported(self):
        from engine import pluginworker
        out = self.run_one("""
            from engine import %s
            import csv, plistlib, sqlite3, struct, xml.etree.ElementTree
            def parse(file):
                sqlite3.connect(":memory:").close()
                yield {"text": "ok"}
            """ % ", ".join(pluginworker.READERS))
        self.assertEqual(len(out["rows"]), 1, out)

    def test_companions_and_notes(self):
        p = build("""
            def parse(file):
                file.note("looked")
                yield {"text": file.companion("-wal").read().decode(),
                       "who": str(file.companion("-shm"))}
            """)
        out = plugins.run(p, [source_of(b"x", companions={
            "-wal": source_of(b"journal", "a.db-wal")})])
        self.assertEqual(out["rows"][0]["values"]["text"], "journal")
        self.assertEqual(out["rows"][0]["values"]["who"], "None")
        self.assertEqual(out["notes"], [{"path": "/x/a.db",
                                         "text": "looked"}])

    def test_values_are_reduced_to_plain_ones(self):
        out = self.run_one("""
            import datetime
            def parse(file):
                yield {"who": b"\\x01\\xff", "text": "\\ud800", "n": 1 << 60}
                yield {"n": float("nan"), "who": datetime.date(2026, 1, 2),
                       "text": "x" * 100000, "other": 1, "_offset": 99}
            """)
        a, b = out["rows"]
        self.assertEqual(a["values"], {"who": "01ff", "text": "?",
                                       "n": str(1 << 60)})
        self.assertTrue(a["cut"])
        self.assertEqual(b["values"]["n"], "nan")
        self.assertEqual(b["values"]["who"], "2026-01-02")
        self.assertEqual(len(b["values"]["text"]), plugins.MAX_CELL)
        self.assertNotIn("offset", b)
        self.assertIn("other", out["notes"][0]["text"])

    def test_one_bad_file_does_not_lose_the_others_or_pass_unnoticed(self):
        p = build("""
            import os
            def parse(file):
                yield {"text": file.name}
                if file.name == "raise.db":
                    raise ValueError("bad header")
                if file.name == "exit.db":
                    os._exit(3)
            """)
        out = plugins.run(p, [source_of(b"1", n) for n in (
            "a.db", "raise.db", "exit.db", "b.db")])
        self.assertFalse(out["complete"])
        errors = [f["error"] for f in out["files"]]
        self.assertIsNone(errors[0])
        self.assertIn("bad header (parser.py line 6)", errors[1])
        self.assertIn("stopped", errors[2])
        self.assertIsNone(errors[3])
        self.assertIn("b.db", [r["values"]["text"] for r in out["rows"]])

    def test_a_plugin_that_does_not_finish_is_stopped(self):
        t = time.monotonic()
        out = self.run_one("""
            def parse(file):
                while True:
                    pass
            """, file_seconds=1)
        self.assertIn("time", out["files"][0]["error"])
        self.assertFalse(out["complete"])
        self.assertLess(time.monotonic() - t, 20)

    def test_a_busy_plugin_can_be_cancelled(self):
        class Cancelled(Exception):
            pass
        start = time.monotonic()

        def progress(_p):
            if time.monotonic() - start > 1:
                raise Cancelled()
        with self.assertRaises(Cancelled):
            self.run_one("def parse(f):\n while True: pass",
                         progress=progress)

    @unittest.skipIf(sys.platform == "darwin", "macOS has no such limit")
    def test_memory_is_limited(self):
        out = self.run_one("def parse(f):\n x = bytearray(1 << 30)\n yield {}",
                           memory=512 << 20)
        self.assertIsNotNone(out["files"][0]["error"])

    def test_too_many_rows_is_said(self):
        with mock.patch.object(plugins, "MAX_ROWS", 500):
            out = self.run_one("def parse(f):\n while True: yield {'n': 1}")
        self.assertEqual(len(out["rows"]), 500)
        self.assertTrue(out["truncated"])
        self.assertFalse(out["complete"])

    def test_printing_does_not_disturb_the_answers(self):
        out = self.run_one("""
            print("hello")
            def parse(file):
                print("again")
                yield {"text": file.read().decode()}
            """)
        self.assertEqual(out["rows"][0]["values"]["text"], "0123456789")

    def test_a_forged_answer_ends_the_run_of_that_file(self):
        # Past the File object, straight onto the pipe.
        for kind, body in ((b"R", [0, -1, 5]), (b"R", [7, 0, 5]),
                           (b"R", [0, 0, 1 << 40]), (b"R", {}), (b"Z", 1),
                           (b"W", 5), (b"W", [5])):
            with self.subTest(kind=kind, body=body):
                out = self.run_one(
                    "def parse(f):\n f._pipe.send(%r, %r)\n"
                    " f._pipe.receive()\n yield {}" % (kind, body))
                self.assertTrue(out["files"][0]["error"])

    def test_a_plugin_that_asks_and_never_reads_is_stopped(self):
        t = time.monotonic()
        out = plugins.run(build("""
            import time
            def parse(file):
                for _ in range(8):
                    file._pipe.send(b"R", [0, 0, 8 << 20])
                time.sleep(600)
                yield {}
            """), [source_of(bytes(8 << 20))], file_seconds=2)
        self.assertIn("time", out["files"][0]["error"])
        self.assertLess(time.monotonic() - t, 25)

    def test_a_plugin_can_use_threads(self):
        out = self.run_one("""
            import threading
            def parse(file):
                got = []
                t = threading.Thread(target=lambda: got.append("ran"))
                t.start()
                t.join()
                yield {"text": got[0]}
            """)
        self.assertEqual(out["rows"][0]["values"]["text"], "ran", out)

    def test_what_strata_cannot_read_is_never_complete(self):
        def broken(off, n):
            raise IOError("bad sector")
        about = {"name": "a.db", "path": "/x/a.db", "size": 4}
        swallow = build("""
            def parse(file):
                for f in (file, file.companion("-wal")):
                    try:
                        yield {"text": f.read().decode()}
                    except Exception:
                        pass
            """)
        for sources in (
                [source_of(b"good"), plugins.Source(about, broken)],
                [source_of(b"good", companions={
                    "-wal": plugins.Source(about, broken)})]):
            with self.subTest(files=len(sources)):
                out = plugins.run(swallow, sources)
                self.assertFalse(out["complete"])
                self.assertEqual(out["rows"][0]["values"]["text"], "good")
                self.assertIn("bad sector", json.dumps(out["files"]))

    def test_companions_are_recorded(self):
        out = plugins.run(build("def parse(f): return []"), [source_of(
            b"x", companions={"-wal": source_of(b"journal", "a.db-wal")})])
        self.assertEqual(
            out["files"][0]["companions"][0]["sha256"],
            hashlib.sha256(b"journal").hexdigest())

    @unittest.skipIf(sys.platform == "win32", "looks for a Unix process")
    def test_a_plugin_ends_when_strata_does(self):
        import signal
        import subprocess
        code = textwrap.dedent("""
            import sys, tempfile
            sys.path[:0] = %r
            import test_plugins as t
            from engine import plugins
            real = plugins._Worker.__init__
            def init(self):
                real(self)
                print(self.proc.pid, flush=True)
            plugins._Worker.__init__ = init
            plugins.run(t.build("def parse(f):\\n while True: pass"),
                        [t.source_of(b"x")])
            """) % [HERE, os.path.dirname(HERE)]
        p = subprocess.Popen([sys.executable, "-c", code],
                             stdout=subprocess.PIPE)
        self.addCleanup(p.stdout.close)
        pid = int(p.stdout.readline())
        time.sleep(1.5)
        os.kill(pid, 0)                 # it is there
        p.send_signal(signal.SIGKILL)
        p.wait()
        for _ in range(100):
            try:
                os.kill(pid, 0)
                with open("/proc/%d/stat" % pid) as fh:
                    if fh.read().rsplit(")", 1)[1].split()[0] == "Z":
                        return          # ended; nobody collects it here
            except FileNotFoundError:
                if sys.platform.startswith("linux"):
                    return
            except ProcessLookupError:
                return
            time.sleep(0.1)
        os.kill(pid, signal.SIGKILL)
        self.fail("the plugin's process outlived Strata")

    def test_the_python_level_block(self):
        library = "ctypes.CDLL(%s)" % (     # Windows has no CDLL(None)
            "'kernel32'" if sys.platform == "win32" else "None")
        tries = ["open('%s')" % __file__.replace("\\", "/"),
                 "open('new', 'w')",
                 "os.listdir('..')", "os.system('echo')", "os.remove('x')",
                 "subprocess.run(['x'])", "socket.socket()",
                 library, "sqlite3.connect('x.db')",
                 "io.open(0)", "pathlib.Path('/').read_text()"]
        out = self.run_one("""
            import ctypes, io, os, pathlib, socket, sqlite3, subprocess
            def parse(file):
                for t in %r:
                    try:
                        eval(t)
                        yield {"who": t, "text": "done"}
                    except PermissionError as exc:
                        yield {"who": t, "text": "refused"}
            """ % tries)
        self.assertEqual([r["values"]["text"] for r in out["rows"]],
                         ["refused"] * len(tries), out)

    def test_it_does_not_learn_where_the_evidence_is(self):
        with tempfile.TemporaryDirectory(prefix="secret-place-") as d:
            ev = os.path.join(d, "image.dd")
            with open(ev, "wb") as fh:
                fh.write(b"x")
            out = self.run_one("""
                import os, sys
                def parse(file):
                    yield {"text": repr((sys.argv, dict(os.environ),
                                         vars(file)))}
                """, evidence=[ev])
        self.assertNotIn("secret-place", out["rows"][0]["values"]["text"])

    def test_changed_evidence_raises_the_alarm(self):
        with tempfile.TemporaryDirectory() as d:
            for target in (os.path.join(d, "image.dd"), d):
                with self.subTest(target=target):
                    with open(os.path.join(d, "image.dd"), "wb") as fh:
                        fh.write(b"x")

                    def read_at(off, n):
                        # Something else changes the evidence meanwhile.
                        os.utime(os.path.join(d, "image.dd"), (5, 5))
                        return b"y"
                    src = plugins.Source({"name": "a", "path": "/a",
                                          "size": 1}, read_at)
                    with self.assertRaises(plugins.EvidenceChanged):
                        plugins.run(build("def parse(f):\n f.read()\n"
                                          " yield {}"), [src],
                                    evidence=[target])

    def test_no_lock_no_run(self):
        real = plugins._Worker.send

        def send(self, kind, data, *rest):
            if kind == b"S":
                data = dict(data, canary=os.path.dirname(data["canary"]))
            return real(self, kind, data, *rest)
        with mock.patch.object(plugins._Worker, "send", send):
            with self.assertRaises(plugins.PluginError) as caught:
                self.run_one("def parse(f): yield {}")
        self.assertIn("was not run", str(caught.exception))

    def test_the_example_and_the_test_command(self):
        import subprocess
        root = os.path.dirname(HERE)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, ".bash_history")
            with open(path, "wb") as fh:
                fh.write(b"ls\n#1700000000\ncat a # b\n#note\n\nexit")
            r = subprocess.run(
                [sys.executable, os.path.join(root, "run.py"),
                 "--test-plugin", os.path.join(root, "docs",
                                               "plugin-example"), path],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        said = r.stderr.decode("utf-8")
        self.assertEqual(r.returncode, 0, said)
        self.assertEqual(
            [json.loads(x) for x in r.stdout.decode("utf-8").splitlines()],
            [{"line": 1, "time": None, "command": "ls", "_offset": 0},
             {"line": 3, "time": "2023-11-14T22:13:20Z",
              "command": "cat a # b", "_offset": 15},
             {"line": 4, "time": None, "command": "#note", "_offset": 25},
             {"line": 6, "time": None, "command": "exit", "_offset": 32}])
        self.assertIn("no line ending", said)
        self.assertNotIn("would not match", said)


if __name__ == "__main__":
    unittest.main()
