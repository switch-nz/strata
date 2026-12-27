"""The lists under Triage in the report, the timeline and the CSV files."""

import csv
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
os.environ.setdefault("STRATA_CONFIG_DIR",
                      tempfile.mkdtemp(prefix="strata-cfg-"))

from engine import server, text, timeline, triagelists           # noqa: E402

T1, T2, T3 = ("2024-01-0%dT10:00:00Z" % d for d in (1, 2, 3))


def one(kind, row, section=None, **more):
    """A list's result with one row in it."""
    under = {
        "recyclebin": "items", "prefetch": "items", "tasks": "items",
        "winsearch": "items", "bam": "items", "access": "items",
        "defender": "items", "logins": "items", "mail": "messages",
        "messages": "messages", "appusage": "items", "autostart": "items",
        "leveldb": "local_storage", "vss": "snapshots",
        "snapshots": "snapshots", "usn": "records", "logfile": "records",
        "srum": "programs"}
    if kind in under:
        return {under[kind]: [row], **more}
    if kind in ("evtx", "linuxlogs"):
        return {"events": [dict(row, log=0)], "logs": [more or {}]}
    if kind in ("powershell", "commands"):
        return {"items": [dict(row, file=0)], "files": [more or {}]}
    if kind == "shellbags":
        return {"users": [dict(more, entries=[row])]}
    if kind == "lnk":
        return {"items": [row]} if section != "jumplists" else {
            "jumplists": [dict({"kind": "automatic"}, **more,
                               entries=[row])]}
    if kind == "appcompat":
        return {"shimcache": [dict(more, entries=[row])]} \
            if section == "shimcache" else {"amcache": {section: [row]}}
    return {section: [row], **more}          # browser, wallets


def happened(kind, row, section=None, **more):
    got = triagelists.Reading(kind, one(kind, row, section, **more))
    return [(when, what) for r in got.rows() for when, what in r.happened()]


class Declared(unittest.TestCase):

    def test_every_list_on_the_screen_is_declared(self):
        with open(os.path.join(ROOT, "web", "app.js"),
                  encoding="utf-8") as fh:
            order = re.search(r"const ART_ORDER = \[(.*?)\]", fh.read(),
                              re.S).group(1)
        self.assertEqual(set(re.findall(r"'(\w+)'", order)),
                         set(triagelists.LISTS))

    def test_every_text_a_list_names_exists(self):
        with open(os.path.join(ROOT, "web", "strings", "en-GB",
                               "engine.json"), encoding="utf-8") as fh:
            have = json.load(fh)
        want = set()
        for kind, what in triagelists.LISTS.items():
            want.add("lists.name." + kind)
            if not text.page("help.json", kind + ".what"):
                want.add("lists.about." + kind)
            for s in what.sections:
                if len(what.sections) > 1:
                    want.add("lists.part." + s.name)
                for c in s.columns:
                    want.add("lists.col." + c.key)
                    if isinstance(c.event, str):
                        want.add("lists.ev." + c.event)
        with open(triagelists.__file__, encoding="utf-8") as fh:
            source = fh.read()
        want |= {"lists.ref." + x
                 for x in re.findall(r'_ref\("(\w+)"', source)}
        # What happened, where the name is made from the record's kind.
        want |= {"lists.ev.app_%s%s" % (k, end) for k in (
            "front", "used", "web", "media") for end in ("", "_end")}
        want |= {"lists.ev." + x for x in (
            "app_install", "app_remove", "msg_sent", "msg_received",
            "msg_reaction", "msg_event", "msg_recovered", "msg_read_here",
            "msg_read_there", "login_session", "login_failed", "login_boot",
            "login_stop", "login_last", "login_clock_old",
            "login_clock_new", "login_end")}
        want |= set(re.findall(r'"(lists\.[a-z_.]*[a-z])"', source))
        self.assertEqual(sorted(want - set(have)), [])

    def test_columns_of_one_part_have_names_of_their_own(self):
        for kind, what in triagelists.LISTS.items():
            for s in what.sections:
                keys = [c.key for c in s.columns]
                self.assertEqual(len(keys), len(set(keys)), (kind, s.name))

    def test_a_row_with_nothing_in_it_is_no_event_and_no_error(self):
        # Results kept by an earlier version have fewer values.
        for kind, what in triagelists.LISTS.items():
            for s in what.sections:
                got = triagelists.Reading(kind, one(kind, {}, s.name))
                self.assertEqual(got.count(), 1, (kind, s.name))
                row = next(got.rows(s.name))
                self.assertEqual(row.happened(), [], (kind, s.name))
                json.dumps(row.kept())
                got.notes()
                triagelists.export(got, "x", "y", [], dict)
            empty = triagelists.Reading(kind, {})
            self.assertEqual(empty.count(), 0)
            empty.notes()


class Times(unittest.TestCase):
    """Only what a record says happened, at the time it gives."""

    def test_what_is_an_event(self):
        for kind, row, section, more, want in (
            ("recyclebin", {"deleted_at": T1}, None, {}, [(T1, "recycled")]),
            ("prefetch", {"run_times": [T2, T1], "last_run": T2,
                          "run_count": 40}, None, {},
             [(T2, "prefetch"), (T1, "prefetch")]),
            ("bam", {"last_run": T1}, None, {}, [(T1, "bam")]),
            ("browser", {"visited_at": T1, "visit": 4}, "history", {},
             [(T1, "visit")]),
            ("browser", {"visited_at": T1, "note": "no visit is kept"},
             "history", {}, [(T1, "last_visit")]),
            ("browser", {"visited_at": T1, "deleted": True, "page": 7},
             "history", {}, [(T1, "visit_recovered")]),
            ("browser", {"created_at": T1, "last_access": T2,
                         "expires_at": T3}, "cookies", {},
             [(T1, "cookie_made"), (T2, "cookie_used")]),
            ("access", {"started": T1, "stopped": T2}, None, {},
             [(T1, "access_start"), (T2, "access_stop")]),
            ("access", {"started": T1, "stopped": T1}, None, {},
             [(T1, "access_start")]),
            ("srum", {"ran_last": T2, "ran_first": T1, "last": T3}, None, {},
             [(T2, "srum_ran")]),
            ("srum", {"last": T3, "first": T1}, None, {},
             [(T3, "srum_recorded")]),
            ("shellbags", {"last_opened": T1, "key_written": T1,
                           "shell_modified": T2}, None, {},
             [(T1, "bag_opened")]),
            ("shellbags", {"key_written": T1}, None, {}, [(T1, "bag_key")]),
            ("logins", {"kind": "session", "time": T1, "end": T2,
                        "ended_by": "end"}, None, {},
             [(T1, "login_session"), (T2, "login_end")]),
            ("logins", {"kind": "session", "time": T1, "end": T2,
                        "ended_by": "crash"}, None, {},
             [(T1, "login_session")]),
            ("logins", {"kind": "clock", "clock": "old", "time": T1}, None,
             {}, [(T1, "login_clock_old")]),
            ("mail", {"date": T1, "submitted": T1, "delivered": T2}, None, {},
             [(T1, "mail_sent"), (T2, "mail_delivered")]),
            ("mail", {"date": "2024-01-01T10:00:00 (no timezone in header)"},
             None, {}, [("2024-01-01T10:00:00", "mail_date")]),
            ("appcompat", {"linked_at": T1, "install_date": "2024-01-01"},
             "files", {}, []),
            ("powershell", {"command": "dir"}, None, {"modified": T1}, []),
            ("logfile", {"lsn": 1, "names": [{"name": "a", "times": {
                "created": T1}}]}, None, {}, []),
            ("browser", {"visited_at": T1, "place": 2}, "history", {},
             [(T1, "last_visit")]),
            ("messages", {"at": T1, "kind": "message", "from_me": True,
                          "delivered_at": T2, "read_at": T3}, None, {},
             [(T1, "msg_sent"), (T2, "msg_delivered"),
              (T3, "msg_read_there")]),
            ("messages", {"at": T1, "kind": "message", "deleted": True,
                          "from": "free space", "page": 3,
                          "edits": [{"at": T2, "text": "x"}]}, None, {},
             [(T1, "msg_recovered")]),
            ("appusage", {"kind": "front", "start": T1, "end": T2}, None, {},
             [(T1, "app_front"), (T2, "app_front_end")]),
            ("appusage", {"kind": "install", "start": T1, "end": T2}, None,
             {}, [(T1, "app_install")]),
            ("tasks", {"registered": T1, "last_run": T2}, None, {},
             [(T2, "task_run")]),
        ):
            with self.subTest(kind=kind, row=row):
                self.assertEqual(happened(kind, row, section, **more), want)

    def test_an_event_says_which_file_and_record(self):
        got = triagelists.Reading("evtx", one(
            "evtx", {"time": T1, "event_id": 4624, "record_id": 77},
            source="/Windows/a.evtx", deleted=True,
            entry={"inode": 5, "path": "/Windows/a.evtx"}), T3)
        (event,), untimed, _ = triagelists.events(got, parse=timeline._parse)
        self.assertEqual((event["path"], event["detail"], event["list"],
                          event["deleted"], untimed),
                         ("/Windows/a.evtx", "record 77", "evtx", True, 0))

    def test_rows_without_a_time_are_counted(self):
        got = triagelists.Reading("commands", {
            "files": [{"path": "/h"}],
            "items": [{"command": "a", "file": 0, "line": 1},
                      {"command": "b", "file": 0, "line": 2, "time": T1},
                      {"command": "c", "file": 0, "line": 3,
                       "time": "2024-01-01T10:00:00"}]})
        events, untimed, unzoned = triagelists.events(got, parse=timeline._parse)
        self.assertEqual((len(events), untimed, unzoned), (2, 1, 1))

    def test_a_time_that_is_no_time_is_left_out_of_the_timeline(self):
        for bad in ("yesterday", "2024-13-45T99:99:99Z", 5, ["x"], {}):
            got = triagelists.Reading("bam", one("bam", {"last_run": bad}))
            self.assertEqual(
                triagelists.events(got, parse=timeline._parse)[0], [], bad)


class Rows(unittest.TestCase):

    def test_recovered_rows_come_with_their_warning(self):
        for kind, section, key in (
                ("browser", "history", "recovered_browser_rows"),
                ("messages", None, "messages.recovered")):
            warning = text.page("help.json", key)
            self.assertTrue(warning)
            for more, there in (({"page": 9}, True), ({}, False),
                                ({"from": "deleted in the -wal file"}, True)):
                got = triagelists.Reading(kind, one(
                    kind, dict(more, deleted=True), section))
                self.assertEqual(warning in got.notes(), there)
                row = next(got.rows())
                said = "can be wrong" in str(row.values)
                self.assertEqual(said, there, (kind, more))

    def test_when_a_startup_program_starts(self):
        row = next(triagelists.Reading("autostart", one("autostart", {
            "kind": "daemon", "label": "a.b", "arguments": ["/x", "-y"],
            "when": [{"at": "load"}, {"at": "interval", "seconds": 60},
                     {"at": "calendar", "times": [
                         {"weekday": 7, "hour": 3, "minute": 5}]}],
            "states": [{"by": "launchd", "off": True, "user": "ann"}]
        })).rows()).values
        self.assertEqual(row["starts"], "when the Mac starts; every 60 s; "
                                        "at set times: Sunday 03:05")
        self.assertEqual(row["command"], "/x -y")
        self.assertIn("ann", row["state"])
        self.assertNotIn("{", "".join(str(v) for v in row.values()))

    def test_a_key_is_the_same_after_keeping_and_differs_by_record(self):
        rows = [{"program": "C:\\a.exe", "user_id": u, "moderator": "BAM",
                 "last_run": T1, "entry": {"path": "/SYSTEM"}}
                for u in ("S-1", "S-2")]
        got = triagelists.Reading("bam", {"items": rows})
        again = triagelists.Reading("bam",
                                    json.loads(json.dumps({"items": rows})))
        keys = [r.key() for r in got.rows()]
        self.assertEqual(keys, [r.key() for r in again.rows()])
        self.assertEqual(len(set(keys)), 2)

    def test_the_file_has_what_the_list_has(self):
        rows = [{"command": c, "file": 0, "line": i} for i, c in enumerate(
            ["=1+1", "a,\"b\"\nc", "\u6771 \udcff", "x" * 40000])]
        rows[1]["time"] = T1
        got = triagelists.Reading("commands", {
            "items": rows, "files": [{"path": "/home/a/.bash_history",
                                      "shell": "bash"}]}, T3, "A")
        data, n = triagelists.export(got, "EX", "Vol", ["head"],
                                     server._csv_safe)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            self.assertEqual(z.namelist(), ["commands-items.csv",
                                            "about.txt"])
            raw, about = (z.read(x) for x in z.namelist())
        self.assertIn(hashlib.sha256(raw).hexdigest(), about.decode())
        self.assertIn("head", about.decode("utf-8-sig"))
        out = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"),
                                              newline="")))
        self.assertEqual((n, len(out)), (4, 4))
        self.assertEqual([r["command"] for r in out],
                         ["'=1+1", "a,\"b\"\nc", "\u6771 \\udcff",
                          "x" * 40000])
        self.assertEqual([r["time"] for r in out], ["", T1, "", ""])
        self.assertEqual(out[1]["time_zone"], "UTC")
        self.assertEqual({(r["source_file"], r["exhibit"], r["volume"])
                          for r in out},
                         {("/home/a/.bash_history", "EX", "Vol")})
        self.assertEqual([r["source_record"] for r in out],
                         ["line %d" % i for i in range(4)])

    def test_words_are_found_in_what_is_shown(self):
        got = triagelists.Reading("bam", {"items": [
            {"program": "C:\\Tools\\%d.EXE" % i} for i in range(50)]})
        self.assertEqual(list(got.find("items", " tools\\7.exe ")), [7])
        self.assertEqual(len(got.find("items", "")), 50)


class ThroughTheServer(unittest.TestCase):

    HISTORY = "#1700000000\nid\n#1700000100\ncurl <b>x</b>\n=2+2\n"

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-lists-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        home = os.path.join(self.dir, "evidence", "home", "ann")
        os.makedirs(home)
        with open(os.path.join(home, ".bash_history"), "w",
                  newline="") as fh:
            fh.write(self.HISTORY)
        self.httpd = server._Server(("127.0.0.1", 0), server.Handler)
        server.set_bound_address("127.0.0.1", self.httpd.server_address[1])
        threading.Thread(target=self.httpd.serve_forever,
                         daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.cookie = None
        code, r = self.call("open", {
            "path": os.path.join(self.dir, "evidence"), "kind": "folder",
            "examiner": "Tester", "case": os.path.join(self.dir, "case")})
        self.assertEqual(code, 200, r)
        self.part = r["volumes"]["partitions"][0]["offset"]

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
        return code, data if raw else json.loads(data)

    def run_task(self, path, body):
        code, t = self.call(path, body)
        self.assertEqual(code, 200, t)
        for _ in range(300):
            t = self.call("task?id=" + t["id"])[1]
            if t["state"] != "running":
                self.assertEqual(t["state"], "done", t)
                return t["result"]
            time.sleep(0.1)
        self.fail("the task did not end")

    def rows(self, more=""):
        return self.call("lists/rows?part=%d&kind=commands%s"
                         % (self.part, more))

    def choose(self, **body):
        return self.call("lists/report", dict(body, part=self.part,
                                              kind="commands"))

    def audit(self, action):
        return [json.loads(a["detail"])
                for a in self.call("audit")[1]["entries"]
                if a["action"] == action][::-1]

    def report(self):
        """The report without its audit log, which names every record."""
        code, r = self.call("report/write", {"dest": self.dir})
        self.assertEqual(code, 200, r)
        with open(r["path"], encoding="utf-8") as fh:
            return fh.read().split("<h2>Audit log</h2>")[0]

    def test_from_the_list_to_the_report(self):
        self.assertEqual(self.rows()[0], 404)
        self.run_task("commands", {"part": self.part})
        got = self.rows()[1]
        self.assertEqual([r["values"]["command"] for r in got["rows"]],
                         ["id", "curl <b>x</b>", "=2+2"])
        self.assertEqual(self.rows("&q=curl")[1]["total"], 1)
        # Nothing is in the report by itself.
        self.assertNotIn("curl &lt;b&gt;", self.report())

        curl = got["rows"][1]
        code, r = self.choose(on=True, rows=[[curl["at"], curl["key"]]])
        self.assertEqual((code, r["changed"], r["chosen"]), (200, 1, 1), r)
        self.assertEqual(self.choose(
            on=True, rows=[[curl["at"], curl["key"]]])[1]["changed"], 0)
        page = self.report()
        self.assertIn("curl &lt;b&gt;x&lt;/b&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        self.assertNotIn("=2+2", page)
        self.assertIn("/home/ann/.bash_history", page)
        self.assertIn("line 4", page)
        self.assertIn("2023-11-14 22:15:00", page)
        self.assertIn("1 of 3 rows", page)

        # A list that was read again since is not added from.
        self.assertEqual(self.choose(on=True, rows=[[0, curl["key"]]])[0],
                         409)
        self.assertEqual(self.choose(on=True, rows=[[99, "x"]])[0], 409)
        self.assertEqual(self.choose(on=True, all=True)[1]["chosen"], 3)
        self.assertEqual(self.rows("&chosen=1")[1]["total"], 3)
        self.assertEqual(self.choose(
            on=False, keys=[curl["key"]])[1]["chosen"], 2)
        self.assertEqual(self.choose(on=False)[1]["chosen"], 0)
        said = self.audit("report.rows")
        self.assertEqual([(x.get("added"), x.get("removed")) for x in said],
                         [(1, None), (2, None), (None, 1), (None, 2)])

    def test_a_chosen_row_stays_as_it_was_read(self):
        self.run_task("commands", {"part": self.part})
        row = self.rows()[1]["rows"][0]
        self.choose(on=True, rows=[[row["at"], row["key"]]])
        path = os.path.join(self.dir, "evidence", "home", "ann",
                            ".bash_history")
        with open(path, "w") as fh:
            fh.write("other\n")
        self.run_task("commands", {"part": self.part})
        self.assertEqual(self.rows()[1]["total"], 1)
        page = self.report()
        self.assertIn("1 of 3 rows", page)
        self.assertIn("2023-11-14 22:13:20", page)

    def test_too_many_rows_at_once(self):
        with open(os.path.join(self.dir, "evidence", "home", "ann",
                               ".zsh_history"), "w") as fh:
            fh.write("".join("ls %d\n" % i
                             for i in range(triagelists.AT_ONCE)))
        self.run_task("commands", {"part": self.part})
        code, r = self.choose(on=True, all=True)
        self.assertEqual(code, 400)
        self.assertIn(str(triagelists.AT_ONCE), r["error"])

    def test_export(self):
        self.run_task("commands", {"part": self.part})
        code, data = self.call("lists/export?part=%d&kind=commands"
                               % self.part, raw=True)
        self.assertEqual(code, 200)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            about = z.read("about.txt").decode("utf-8-sig")
            rows = list(csv.DictReader(io.StringIO(
                z.read("commands-items.csv").decode("utf-8-sig"),
                newline="")))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[2]["command"], "'=2+2")
        self.assertIn("Tester", about)
        self.assertEqual(self.audit("export.list")[0]["sha256"],
                         hashlib.sha256(data).hexdigest())
        self.assertEqual(self.call("lists/export?part=%d&kind=no"
                                   % self.part)[0], 404)

    def test_the_timeline_has_what_was_read_and_says_so(self):
        key = "ev1-p%d" % self.part
        got = self.run_task("timeline", {"part": self.part})
        self.assertEqual(got["lists"], [])
        self.run_task("commands", {"part": self.part})
        since = self.call("timeline/summary?key=" + key)[1]
        self.assertEqual(len(since["lists_since"]), 1, since)
        before = got["count"]
        got = self.run_task("timeline", {"part": self.part})
        self.assertEqual(got["count"], before + 2)
        self.assertEqual((got["lists"][0]["events"],
                          got["lists"][0]["untimed"]), (2, 1))
        self.assertEqual(self.call("timeline/summary?key=" + key)[1][
            "lists_since"], [])
        page = self.call("timeline/page?key=%s&only=commands" % key)[1]
        self.assertEqual([(r["time"], r["name"], r["detail"])
                          for r in page["rows"]],
                         [("2023-11-14T22:13:20Z", "id", "line 2"),
                          ("2023-11-14T22:15:00Z", "curl <b>x</b>",
                           "line 4")])
        files = self.call("timeline/page?key=%s&only=files" % key)[1]
        self.assertEqual(files["matched"], before)
        for only, n in (("files", before), ("commands", 2), ("", before + 2)):
            hist = self.call("timeline/histogram?key=%s&only=%s"
                             % (key, only))[1]
            self.assertEqual(sum(hist["bins"]), n, only)
        got = self.run_task("timeline", {"part": self.part, "lists": False})
        self.assertEqual((got["count"], got["lists"]), (before, []))


if __name__ == "__main__":
    unittest.main()
