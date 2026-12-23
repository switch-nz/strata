"""Plugin runs through the server: recorded, labelled, and off by default."""

import csv
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
os.environ.setdefault("STRATA_CONFIG_DIR",
                      tempfile.mkdtemp(prefix="strata-cfg-"))

import run as run_py                                             # noqa: E402
from engine import pluginlock, plugins, report, server           # noqa: E402
from engine.casedb import Case                                   # noqa: E402

LOCKED, WHY = pluginlock.probe()

ABOUT = {"api": 1, "id": "chat", "name": "Chat <b>", "version": "1.0",
         "author": "A. Tester", "files": ["*.chat"], "companions": ["-old"],
         "columns": [{"key": "text", "label": "Message"}]}
PARSER = """
def parse(file):
    old = file.companion("-old")
    for line in (file.read() + (old.read() if old else b"")).splitlines():
        yield {"text": line.decode(), "_offset": 0}
    if file.name == "bad.chat":
        raise ValueError("bad file")
"""


@unittest.skipUnless(LOCKED, "no lock here: %s" % WHY)
class PluginRuns(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-pluginrun-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        for patch in (mock.patch.dict(os.environ, {
                "STRATA_CONFIG_DIR": os.path.join(self.dir, "cfg")}),
                mock.patch.object(server, "PLUGINS", True)):
            patch.start()
            self.addCleanup(patch.stop)
        self.plugin = os.path.join(self.dir, "plugin")
        self.evidence = os.path.join(self.dir, "evidence")
        os.makedirs(self.plugin)
        os.makedirs(self.evidence)
        self.write(self.plugin, "plugin.json", json.dumps(ABOUT))
        self.write(self.plugin, "parser.py", PARSER)
        self.write(self.evidence, "a.chat", "hello\n=1+1\n<i>x</i>\n")
        self.write(self.evidence, "a.chat-old", "older\n")
        self.write(self.evidence, "other.txt", "no\n")
        plugins.approve(self.plugin, "Tester")

        self.httpd = server._Server(("127.0.0.1", 0), server.Handler)
        server.set_bound_address("127.0.0.1", self.httpd.server_address[1])
        threading.Thread(target=self.httpd.serve_forever,
                         daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.cookie = None

    def write(self, folder, name, text):
        with open(os.path.join(folder, name), "w", newline="") as fh:
            fh.write(text)

    def call(self, path, body=None, raw=False):
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/%s" % (self.httpd.server_address[1],
                                            path),
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"})
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                code, data, got = r.status, r.read(), r.headers
        except urllib.error.HTTPError as exc:
            code, data, got = exc.code, exc.read(), exc.headers
        if got.get("Set-Cookie"):
            self.cookie = got["Set-Cookie"].split(";")[0]
        return code, data.decode("utf-8-sig") if raw else json.loads(data)

    def open_case(self):
        code, r = self.call("open", {
            "path": self.evidence, "kind": "folder", "examiner": "Tester",
            "case": os.path.join(self.dir, "case")})
        self.assertEqual(code, 200, r)
        return r["volumes"]["partitions"][0]["offset"]

    def run_plugin(self, part):
        code, t = self.call("plugins/run", {"id": "chat", "part": part})
        self.assertEqual(code, 200, t)
        for _ in range(300):
            t = self.call("task?id=" + t["id"])[1]
            if t["state"] != "running":
                return t
            time.sleep(0.1)
        self.fail("the run did not end")

    def audit(self):
        return [(a["action"], json.loads(a["detail"]))
                for a in self.call("audit")[1]["entries"]][::-1]

    def test_from_run_to_report(self):
        t = self.run_plugin(self.open_case())
        self.assertEqual(t["state"], "done", t)
        run = t["result"]["run"]
        self.assertTrue(t["result"]["complete"])

        got = self.call("plugins/rows?run=%d" % run)[1]
        self.assertEqual([r["values"]["text"] for r in got["rows"]],
                         ["hello", "=1+1", "<i>x</i>", "older"])
        self.assertEqual(got["run"]["detail"]["files"][0]["path"], "/a.chat")
        self.assertEqual([r["seq"] for r in self.call(
            "plugins/rows?run=%d&from=1&limit=2" % run)[1]["rows"]], [1, 2])

        log = dict(self.audit())
        self.assertEqual(log["plugin.start"]["approved_by"], "Tester")
        self.assertEqual(log["plugin.finish"]["rows"], 4)
        sha = log["plugin.start"]["sha256"]

        # Not among Strata's own artefacts.
        self.assertEqual(self.call("artefacts")[1]["items"], {})

        sheet = list(csv.reader(io.StringIO(
            self.call("plugins/csv?run=%d" % run, raw=True)[1])))
        self.assertEqual(len(sheet), 5)
        self.assertIn(sha, sheet[1])
        self.assertIn("not from Strata", sheet[1][0])
        self.assertEqual(sheet[2][-1], "'=1+1")

        case = Case(os.path.join(self.dir, "case"), examiner="Tester")
        self.addCleanup(case.close)
        self.assertNotIn(sha, report.render(dict(case.report(), audit=[])))
        self.assertEqual(self.call("plugins/report", {
            "run": run, "rows": [2], "on": True})[1], {"changed": 1})
        page = report.render(dict(case.report(), audit=[]))
        self.assertIn(sha, page)
        self.assertIn("Plugin result", page)
        self.assertIn("&lt;i&gt;x&lt;/i&gt;", page)
        self.assertIn("Chat &lt;b&gt;", page)
        self.assertNotIn("hello", page)

        # The code is kept, and matches what was approved.
        row = case.db.execute("SELECT * FROM plugin_code").fetchone()
        self.assertEqual(plugins.digest_of(row["manifest"], row["parser"]),
                         sha)

    def test_every_run_is_kept_and_a_bad_file_shows(self):
        self.write(self.evidence, "bad.chat", "one\n")
        part = self.open_case()
        self.run_plugin(part)
        self.run_plugin(part)
        runs = self.call("plugins")[1]["runs"]
        self.assertEqual(len(runs), 2)
        self.assertFalse(runs[0]["complete"])
        self.assertEqual(runs[0]["problems"], 1)

    def test_a_folder_that_cannot_be_listed_is_not_passed_over(self):
        part = self.open_case()
        real = server.filesearch_mod.collect

        def collect(fs, root, state=None, **kw):
            out = real(fs, root, state=state, **kw)
            state["unreadable"] = 1
            return out
        with mock.patch.object(server.filesearch_mod, "collect", collect):
            t = self.run_plugin(part)
        self.assertFalse(t["result"]["complete"])

    def test_the_log_has_an_end_when_keeping_a_run_fails(self):
        part = self.open_case()
        with mock.patch.object(Case, "save_plugin_run",
                               side_effect=OSError("disk full")):
            self.assertEqual(self.run_plugin(part)["state"], "error")
        self.assertIn("disk full", dict(self.audit())["plugin.failed"]["error"])

    def test_changed_after_approval(self):
        part = self.open_case()
        self.write(self.plugin, "parser.py", PARSER + "\n")
        code, r = self.call("plugins/run", {"id": "chat", "part": part})
        self.assertEqual(code, 400)
        self.assertIn("changed", r["error"])

    def test_off_unless_asked_for(self):
        part = self.open_case()
        with mock.patch.object(server, "PLUGINS", False):
            self.assertEqual(self.call("plugins/run", {
                "id": "chat", "part": part})[0], 403)
            got = self.call("plugins")[1]
            self.assertFalse(got["enabled"])
            self.assertEqual(got["plugins"], [])

    def test_not_with_no_token(self):
        with mock.patch.object(sys, "argv", ["run.py", "--plugins",
                                             "--no-token"]), \
                mock.patch.object(run_py, "serve") as serve:
            with self.assertRaises(SystemExit) as caught:
                run_py.main()
        self.assertIn("--no-token", str(caught.exception))
        serve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
