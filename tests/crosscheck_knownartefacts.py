"""Check what Strata reads from Windows' own records of what was done on a
machine against what was in fact done: the sample made by
tests/knownstate/artefacts.ps1 on a throwaway Windows 11 machine, with the
files taken off its disk by collect_artefacts.py (see
tests/knownstate/README.md).

The reference is the script's record of what it did and when, each program's
own note of its start time, the web server's log of what it was asked for,
and what Windows itself says of its registry, shortcuts, accounts, devices
and events.

Checked, each through the same server the browser talks to:

- prefetch: how often each program ran and when, and the files it read;
- event logs: every event Windows could read is in Strata's result, with
  every field the same as in Windows' own XML;
- registry report: the Run dialog, typed folders, recent documents,
  UserAssist counts and times, start-up and installed programs, accounts,
  USB devices, drive letters, networks, the system; and the values of the
  keys concerned one by one, transaction logs replayed;
- shortcuts and jump lists: targets, arguments, times, volumes;
- shellbags: the folders opened, and the dates kept with them;
- ShimCache and Amcache: the programs, their times and SHA-1;
- Edge: pages, titles, how each was reached, the download, the cookie, the
  cache.

    python tests/crosscheck_knownartefacts.py --sample DIR \\
        [--results docs/CROSSCHECK-KNOWNARTEFACTS-RESULTS.md]
"""

import argparse
import collections
import datetime
import http.client
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import evtx, reglog, registry, server  # noqa: E402
from crosscheck_knownstate import Check  # noqa: E402

EPOCH = datetime.datetime(1601, 1, 1)
CONFIG = "disk/Windows/System32/config/"
EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"


class Strata:
    """Strata's own server, asked over HTTP as the browser does."""

    def __init__(self, folder):
        self.tmp = tempfile.mkdtemp(prefix="strata-known-")
        os.environ["STRATA_CONFIG_DIR"] = os.path.join(self.tmp, "cfg")
        # Another server of this process is to answer again after this one.
        self.before = (server._BOUND["host"], server._BOUND["port"])
        self.httpd = server._Server(("127.0.0.1", 0), server.Handler)
        server.set_bound_address("127.0.0.1", self.httpd.server_port)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.cookie = None
        self.call("GET", "whoami")
        self.call("POST", "open", {
            "path": os.path.abspath(folder), "kind": "folder",
            "case": os.path.join(self.tmp, "check.strata")})

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        server.set_bound_address(*self.before)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, method, route, body=None, **query):
        conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port,
                                          timeout=600)
        headers = {"Content-Type": "application/json"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        path = "/api/" + route + ("?" + urllib.parse.urlencode(query)
                                  if query else "")
        conn.request(method, path,
                     None if body is None else json.dumps(body), headers)
        resp = conn.getresponse()
        got = resp.getheader("Set-Cookie")
        if got:
            self.cookie = got.split(";")[0]
        data = json.loads(resp.read() or b"{}")
        conn.close()
        if resp.status != 200:
            raise RuntimeError("%s: %s" % (route, data))
        return data

    def task(self, route, **body):
        """Starts one of the artefact readers and waits for its result."""
        t = self.call("POST", route, dict(body, part=0))
        while t.get("state") == "running" or "state" not in t:
            time.sleep(0.2)
            t = self.call("GET", "task", id=t["id"])
        if t["state"] != "done":
            raise RuntimeError("%s: %s" % (route, t.get("error")))
        return t["result"]


def when(ticks):
    """A FILETIME as Strata writes it, or None."""
    if not isinstance(ticks, int) or not ticks:
        return None
    return EPOCH + datetime.timedelta(microseconds=ticks // 10)


def read_time(text):
    if not text:
        return None
    return datetime.datetime.fromisoformat(text.rstrip("Z"))


def near(text, ticks, before=0.0, after=2.0):
    """Whether Strata's time is that one, give or take some seconds."""
    got, want = read_time(text), when(ticks)
    return bool(got and want) and -before <= (
        got - want).total_seconds() <= after


def same_time(c, area, item, got, ticks):
    c(area, item, read_time(got) == when(ticks),
      "Strata %s, Windows %s" % (got, when(ticks)))


def leaf(path):
    return path.rsplit("\\", 1)[-1]


class Truth(dict):
    def did(self, *what):
        return [a for a in self["actions"] if a["what"] in what and a["ok"]]

    def runs(self):
        """Program path -> its start times, oldest first."""
        out = collections.defaultdict(list)
        for line in self["runs"]:
            ticks, _pid, exe, _cmd = line.lstrip("\ufeff").split("\t", 3)
            out[exe].append(int(ticks))
        return {k: sorted(v) for k, v in out.items()}


def values(key):
    return {v["name"]: v for v in (key or {}).get("values", [])}


def rot13(s):
    import codecs
    return codecs.encode(s, "rot13")


# ---- prefetch --------------------------------------------------------------

def check_prefetch(c, t, sample, got):
    a = "prefetch"
    with open(os.path.join(sample, "files.json"), encoding="utf-8") as f:
        written = {x["path"]: read_time(x["modified"]) for x in json.load(f)}
    c(a, "every file read", not got["failed"] and not got["undecoded"],
      "failed %s, undecoded %s" % (got["failed"], got["undecoded"]))
    items = collections.defaultdict(list)
    for i in got["items"]:
        items[i["name"]].append(i)
    # The programs an Explorer window, the Run dialog or the desktop started.
    # The scheduled task ran one as well, which Windows does not count.
    from_task = [x for x in t.did("task-run")]
    for exe, times in sorted(t.runs().items()):
        times = [x for x in times
                 if not any(f["path"] == exe and f["from"] <= x <= f["to"]
                            for f in from_task)]
        name = leaf(exe)
        hits = items.get(name.upper()[:29], [])
        if not hits:
            c(a, name, False, "no prefetch file in Strata's result")
            continue
        i = hits[0]
        # Windows writes the file some seconds into each run, and once in a
        # while does not: a run after the last writing cannot be in it.
        late = [x for x in times if when(x) > written[i["source"]]]
        if late:
            c.note(a, name, "%d of its %d runs came after Windows last wrote "
                   "the file" % (len(late), len(times)))
            times = [x for x in times if x not in late]
        c(a, name + " is there once", len(hits) == 1, "%d times" % len(hits))
        c(a, name + " run count", i["run_count"] == len(times),
          "Strata %s, it ran %d times" % (i["run_count"], len(times)))
        want = times[::-1][:8]
        c(a, name + " number of run times", len(i["run_times"]) == len(want),
          "Strata %d, expected %d" % (len(i["run_times"]), len(want)))
        for n, (g, w) in enumerate(zip(i["run_times"], want)):
            c(a, "%s run %d" % (name, n + 1), near(g, w, 0.5, 1.0),
              "Strata %s, it started %s" % (g, when(w)))
        files = [f.upper().split("}", 1)[-1] for f in i["files"]]
        for f in (exe, exe.rsplit("\\", 1)[0] + "\\read-by-"
                  + name[:-4] + ".dat"):
            if leaf(f).startswith("read-by") and (
                    "viewer" in f or "on-usb" in f):
                continue        # those two had none beside them
            c(a, name + " read " + leaf(f), f[2:].upper() in files,
              "not among the %d files listed" % len(files))


# ---- event logs ------------------------------------------------------------

def _norm(x):
    x = (x or "").replace("\r\n", "\n")
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.(\d{1,7})Z", x)
    if m:           # Windows gives 100 ns, Strata the microsecond
        part = m[2][:6].rstrip("0")
        x = m[1] + ("." + part if part else "") + "Z"
    if x == "1601-01-01T00:00:00Z":
        return ""   # a time of zero, which Strata leaves blank
    if re.fullmatch(r"\{[0-9a-fA-F-]{36}\}", x):
        return x[1:-1].lower()
    return x


def _flat(v):
    if isinstance(v, list):
        return [z for y in v for z in _flat(y)] or [""]
    if isinstance(v, bool):
        return [str(v).lower()]
    return [_norm("" if v is None else str(v))]


def _xml_fields(el, out, path=""):
    name = el.tag.rsplit("}", 1)[-1]
    here = path + "/" + name if path else name
    if name == "Data" and el.get("Name"):
        out.setdefault(path + "/" + el.get("Name"), []).append(_norm(el.text))
        return
    for k, v in el.attrib.items():
        out.setdefault(here + "@" + k.rsplit("}", 1)[-1], []).append(_norm(v))
    if el.text is not None and (el.text.strip() or not len(el)):
        out.setdefault(here, []).append(_norm(el.text))
    for x in el:
        _xml_fields(x, out, here)


def _alike(a, b):
    while a and not a[-1]:
        a = a[:-1]
    while b and not b[-1]:
        b = b[:-1]
    if a == b:
        return True
    low = [x.lower() for x in a], [x.lower() for x in b]
    if low[0] != low[1]:
        return False
    # letter case differs only in hexadecimal and in true/false
    return all(re.fullmatch("(0x)?[0-9a-f]*|true|false", x) for x in low[0])


def check_events(c, t, sample, got):
    a = "event logs"
    fields = events = 0
    listed = collections.Counter(got["logs"][x["log"]]["name"]
                                 for x in got["events"])
    c(a, "none left out", not got["truncated"], "the result was cut")
    for f in sorted(os.listdir(os.path.join(sample, "events"))):
        path = os.path.join(sample, "disk/Windows/System32/winevt/Logs",
                            f[:-4])
        with open(path, "rb") as fh:
            recs = {r["record_id"]: r for r in evtx.parse(fh.read())["records"]}
        c(a, f[:-4] + " all listed", listed[f[:-4]] == len(recs),
          "%d listed, %d in the file" % (listed[f[:-4]], len(recs)))
        first = min(recs) if recs else 0
        with open(os.path.join(sample, "events", f), encoding="utf-8") as fh:
            lines = list(fh)
        wrapped = 0
        for line in lines:
            want = {}
            _xml_fields(ET.fromstring(line), want)
            rid = int(want["Event/System/EventRecordID"][0])
            r = recs.get(rid)
            if r is None and rid < first:
                wrapped += 1
                continue
            events += 1
            if r is None:
                c(a, "%s %d" % (f[:-4], rid), False, "not in Strata's result")
                continue
            have = collections.defaultdict(list)
            for k, v in (r.get("fields") or {}).items():
                have[k.split("#")[0]] += _flat(v)
            bad = []
            for k in set(want) | set(have):
                # Windows adds RenderingInfo itself; it is not in the record.
                if k.endswith("xmlns") or "RenderingInfo" in k:
                    continue
                fields += 1
                a1, b1 = want.get(k, []), have.get(k, [])
                if k.endswith("/Data"):
                    # Windows leaves the empty strings of a list out
                    a1, b1 = [x for x in a1 if x], [x for x in b1 if x]
                if not _alike(a1, b1):
                    bad.append("%s: Strata %r, Windows %r" % (
                        k, have.get(k), want.get(k)))
            c(a, "%s %d" % (f[:-4], rid), not bad, "; ".join(bad[:3]))
        if wrapped:
            c.note(a, f[:-4], "%d events had been overwritten by the time the "
                   "disk was taken" % wrapped)
    t["fields"] = fields
    mine = [x for x in got["events"] if "known-src-" + t["marker"]
            in str(x.get("provider"))]
    c(a, "the script's own entries", len(mine) == len(t.did("event")),
      "%d, it wrote %d" % (len(mine), len(t.did("event"))))


# ---- registry --------------------------------------------------------------

def open_hive(sample, path):
    path = os.path.join(sample, path)
    logs = []
    for ext in (".LOG1", ".LOG2"):
        if os.path.exists(path + ext):
            with open(path + ext, "rb") as f:
                logs.append(f.read())
    with open(path, "rb") as f:
        data = f.read()
    new, _report = reglog.recover(data, logs)
    return registry.open_hive(new or data)


def check_values(c, sample, t, a="registry values", only=None):
    """Every value under the keys Windows was asked for."""
    user = "disk/Users/%s/NTUSER.DAT" % t["system"]["user"]
    hives = {}
    after = ("usbstor", "recentdocs", "userassist")

    def walk(label, hive, key, path):
        k = hive.open_path(path)
        if not k:
            c(a, path, False, "key not found")
            return
        c(a, path + " written", read_time(k.get("modified"))
          == when(key["written"]) or label in after,
          "Strata %s, Windows %s" % (k.get("modified"), when(key["written"])))
        have = {v["name"]: v for v in hive.values(k)}
        for v in key["values"]:
            name = v["name"] or "(Default)"
            g = have.get(name)
            if g is None:
                c(a, path + "\\" + name, False, "value not found")
                continue
            if v["type"] in ("Binary", "None", "Unknown"):
                got = hive.value_bytes(g["offset"]).hex().upper()
            else:
                got = g.get("value")
            want = v["data"]
            if v["type"] in ("DWord", "QWord"):
                want &= 0xFFFFFFFF if v["type"] == "DWord" else (1 << 64) - 1
            if isinstance(want, list):
                got = got if isinstance(got, list) else [got]
            c(a, path + "\\" + name, got == want or (not got and not want),
              "Strata %r, Windows %r" % (got, want))
        subs = {s["name"] for s in hive.subkeys(k)}
        for s in key["subkeys"]:
            n = leaf(s["key"])
            if n not in subs:
                c(a, s["key"], False, "key not found")
            else:
                walk(label, hive, s, path + "\\" + n)

    for label, key in t["registry"].items():
        if not key or only and label not in only:
            continue
        top, rest = key["key"].split("\\", 1)
        if top == "SOFTWARE" and label not in (
                "runmru", "typedpaths"):
            where, path = CONFIG + "SOFTWARE", rest
        elif top == "SYSTEM":
            where, path = CONFIG + "SYSTEM", rest
        else:
            where, path = user, key["key"]
        if where not in hives:
            hives[where] = open_hive(sample, where)
        walk(label, hives[where], key, path)


def section(report, hive, title_id):
    for h in report["hives"]:
        if h["hive"].lower().endswith(hive.lower()):
            for s in h["sections"]:
                if s["id"] == title_id:
                    return s["rows"]
    return []


def mru(key, spell):
    """The key's entries, most recent first."""
    vals = values(key)
    if "MRUList" in vals:
        order = list(vals["MRUList"]["data"])
    else:
        raw = bytes.fromhex(vals["MRUListEx"]["data"])
        order = [str(n) for n, in struct.iter_unpack("<i", raw) if n >= 0]
    return [spell(vals[n]["data"]) for n in order if n in vals]


def check_user(c, t, report):
    who = "/Users/%s/NTUSER.DAT" % t["system"]["user"]
    reg = t["registry"]
    act = section(report, who, "activity")
    by = collections.defaultdict(list)
    for r in act:
        by[r["kind"]].append(r)

    a = "Run dialog"
    want = mru(reg["runmru"], lambda s: s[:-2])
    c(a, "entries, latest first", [r["entry"] for r in by[a]] == want,
      "Strata %r, Windows %r" % ([r["entry"] for r in by[a]], want))
    typed = [x["command"] for x in t.did("run-dialog")]
    for cmd in typed:
        c(a, leaf(cmd)[:60], cmd in [r["entry"] for r in by[a]],
          "typed, but not in Strata's result")
    if by[a]:
        same_time(c, a, "time of the latest", by[a][0]["last_time"],
                  reg["runmru"]["written"])

    a = "typed folders"
    got = [r["entry"] for r in by["Typed into Explorer"]]
    for x in t.did("explorer-typed"):
        c(a, leaf(x["path"]), x["path"] in got, "Strata %r" % got)

    a = "recent documents"
    rows = section(report, who, "recent")

    def name(blob):
        raw = bytes.fromhex(blob)
        return raw.decode("utf-16-le", "ignore").split("\0", 1)[0]
    keys = [reg["recentdocs"]] + reg["recentdocs"]["subkeys"]
    for k in keys:
        kind = "(all)" if k is keys[0] else leaf(k["key"])
        got = [r for r in rows if r["type"] == kind]
        want = mru(k, name)
        c(a, kind + ", latest first", [r["document"] for r in got] == want,
          "Strata %r, Windows %r" % ([r["document"] for r in got], want))
        if got:
            same_time(c, a, kind + " time of the latest",
                      got[0]["last_time"], k["written"])
    every = [r["document"] for r in rows if r["type"] == "(all)"]
    for x in t.did("explorer-open"):
        c(a, leaf(x["path"]), leaf(x["path"]) in every, "not listed")

    a = "UserAssist"
    got = {r["entry"]: r for r in by["Program run (UserAssist)"]}
    want = {}
    for g in reg["userassist"]["subkeys"]:
        for k in g["subkeys"]:
            for v in k["values"]:
                n = rot13(v["name"])
                if not n.startswith("UEME_"):
                    want[n] = bytes.fromhex(v["data"])
    c(a, "the programs listed", set(got) == set(want),
      "only one has %r" % (set(got) ^ set(want)))
    for n, raw in want.items():
        g = got.get(n)
        if g and len(raw) == 72:
            c(a, leaf(n) + " count", g["runs"]
              == struct.unpack_from("<I", raw, 4)[0], "%r" % g)
            same_time(c, a, leaf(n) + " last run", g["last_time"],
                      struct.unpack_from("<Q", raw, 60)[0])
    # and against what was done: what Explorer started on a double-click or
    # from the Run dialog
    m = t["marker"]
    ran = collections.defaultdict(list)
    for x in t.did("explorer-run"):
        ran[x["path"]].append(x)
    for x in t.did("explorer-open"):
        ran[[p["path"] for p in t["programs"]
             if "\\viewer-" in p["path"]][0]].append(x)
    for x in t.did("run-dialog"):
        if m in x["command"].split(" ")[0]:
            ran[x["command"].split(" ")[0]].append(x)
    for exe, acts in ran.items():
        g = got.get(exe)
        if not c(a, leaf(exe) + " is listed", g is not None, "it is not"):
            continue
        c(a, leaf(exe) + " runs as done", g["runs"] == len(acts),
          "Strata %s, it was started %d times" % (g["runs"], len(acts)))
        last = max(acts, key=lambda x: x["from"])
        c(a, leaf(exe) + " last run as done",
          when(last["from"]) <= (read_time(g["last_time"]) or EPOCH)
          <= when(last["to"]), "Strata %s, done from %s" % (
              g["last_time"], when(last["from"])))


def check_machine(c, t, report):
    who = "/Users/%s/NTUSER.DAT" % t["system"]["user"]
    reg, sysm = t["registry"], t["system"]

    a = "start-up programs"
    auto = [(r["where"], r["name"], r["command"])
            for r in section(report, "/SOFTWARE", "autoruns")]
    mine = [(r["where"], r["name"], r["command"])
            for r in section(report, who, "user_autoruns")]
    for label, where, rows in (("run", "Run", auto),
                               ("run32", "Run (32-bit)", auto),
                               ("runonce", "RunOnce", auto),
                               ("user_run", "Run", mine)):
        want = sorted((where, n, v["data"])
                      for n, v in values(reg[label]).items() if n)
        got = sorted(r for r in rows if r[0] == where)
        c(a, label, got == want, "Strata %r, Windows %r" % (got, want))
    for x in t.did("autorun"):
        rows = mine if x["hive"] == "user" else auto
        c(a, "%s, %s" % (x["name"], x["hive"]),
          (x["name"], x["command"]) in [r[1:] for r in rows], "not listed")

    a = "installed programs"
    got = section(report, "/SOFTWARE", "installed")
    ours = section(report, who, "user_installed")
    for labels, rows in ((("uninstall", "uninstall32"), got),
                         (("user_uninstall",), ours)):
        want = []
        for l in labels:
            for k in (reg[l] or {}).get("subkeys", []):
                v = values(k)
                if v.get("DisplayName", {}).get("data"):
                    want.append((v["DisplayName"]["data"],
                                 v.get("DisplayVersion", {}).get("data"),
                                 v.get("Publisher", {}).get("data")))
        have = [(r["program"], r["version"], r["publisher"]) for r in rows]
        c(a, labels[0], sorted(have, key=str) == sorted(want, key=str),
          "Strata %r, Windows %r" % (have, want))
    for x in t.did("installed"):
        c(a, x["name"], x["name"] in [r["program"] for r in (
            ours if x["hive"] == "user" else got)], "not listed")

    a = "accounts"
    rows = {r["user"]: r for r in section(report, "/SAM", "accounts")}
    c(a, "names", set(rows) == {x["user"] for x in t["accounts"]},
      "%r" % sorted(rows))
    for x in t["accounts"]:
        r = rows.get(x["user"])
        if not r:
            continue
        c(a, x["user"] + " number", r["rid"] == int(x["sid"].rsplit("-")[-1]),
          "%r" % r)
        c(a, x["user"] + " disabled", r["disabled"] == (not x["enabled"]),
          "%r" % r)
        same_time(c, a, x["user"] + " password set", r["password_set"],
                  x["password_set"])
        if (read_time(r["last_logon"]) or EPOCH) > when(t["recorded"]):
            c.note(a, x["user"] + " last logon", "%s, after the record was "
                   "made: the logon that fetched it" % r["last_logon"])
        else:
            same_time(c, a, x["user"] + " last logon", r["last_logon"],
                      x["last_logon"])
    for what, field in (("logon-failed", "last_failed_logon"),
                        ("logon", "last_logon"),
                        ("account", "password_set")):
        for x in t.did(what):
            g = rows.get(x["user"], {}).get(field)
            c(a, "%s %s as done" % (x["user"], field.replace("_", " ")),
              when(x["from"]) <= (read_time(g) or EPOCH) <= when(x["to"]),
              "Strata %s, done %s" % (g, when(x["from"])))
    for x in t.did("logon"):
        g = rows.get(x["user"], {}).get("logon_count")
        c(a, x["user"] + " logons", g == 1, "Strata %s, it was 1" % g)

    a = "USB devices"
    rows = {r["instance_id"].upper(): r
            for r in section(report, "/SYSTEM", "usb")}
    c(a, "devices listed", len(rows) == len(t["devices"]),
      "Strata %d, Windows %d" % (len(rows), len(t["devices"])))
    for d in t["devices"]:
        _bus, model, ident = d["id"].split("\\")
        r = rows.get(ident.upper())
        if not c(a, ident, r is not None, "not listed"):
            continue
        c(a, ident + " name", r["device"] == d["name"]
          and r["vendor_id"].upper() == model.upper(), "%r" % r)
        c(a, ident + " serial number", r["serial"] == (
            None if ident[1] == "&" else ident.rsplit("&", 1)[0]), "%r" % r)
        for f, p in (("first_seen", "FirstInstallDate"),
                     ("last_connected", "LastArrivalDate"),
                     ("last_removed", "LastRemovalDate")):
            same_time(c, a, ident + " " + f.replace("_", " "), r[f], d[p])
        ins, outs = t.did("usb-in"), t.did("usb-out")
        if ins and outs:
            c(a, ident + " first seen as done",
              near(r["first_seen"], ins[0]["to"], 10, 5), r["first_seen"])
            c(a, ident + " last connected as done",
              near(r["last_connected"], ins[-1]["to"], 10, 5),
              r["last_connected"])
            c(a, ident + " last removed as done",
              near(r["last_removed"], outs[-1]["to"], 10, 5),
              r["last_removed"])

    a = "drive letters"
    rows = {r["mount"]: r["target"]
            for r in section(report, "/SYSTEM", "mounted")}
    for n, v in values(reg["mounted"]).items():
        raw = bytes.fromhex(v["data"])
        if len(raw) == 12:
            want = "disk signature %08X at offset %d" % struct.unpack(
                "<IQ", raw)
        elif raw[:8] == b"DMIO:ID:":
            want = "GPT partition {%s}" % uuid.UUID(bytes_le=raw[8:])
        else:
            want = raw.decode("utf-16-le")
        c(a, n, rows.get(n) == want,
          "Strata %r, Windows %r" % (rows.get(n), want))
    if t["usb"] and t["usb"][-1]["signature"]:
        u = t["usb"][-1]
        c(a, u["letter"] + " is the last USB disk", ("%08X" % u["signature"])
          in str(rows.get("\\DosDevices\\" + u["letter"])),
          "%r" % rows.get("\\DosDevices\\" + u["letter"]))

    a = "networks"
    rows = section(report, "/SOFTWARE", "networks")
    for k in reg["networks"]["subkeys"]:
        v = values(k)
        y, mo, _d, d, h, mi, s, _ms = struct.unpack(
            "<8H", bytes.fromhex(v["DateCreated"]["data"]))
        want = "%04d-%02d-%02dT%02d:%02d:%02d" % (y, mo, d, h, mi, s)
        c(a, v["ProfileName"]["data"], any(
            r["network"] == v["ProfileName"]["data"]
            and str(r["created"])[:19] == want for r in rows), "%r" % rows)

    a = "system"
    rows = {r["item"]: r["value"] for r in section(report, "/SOFTWARE", "os")}
    rows.update({r["item"]: r["value"]
                 for r in section(report, "/SYSTEM", "identity")})
    for item, want in (
            ("Product", sysm["caption"].replace("Microsoft ", "")),
            ("Build", sysm["version"].split(".")[-1]),
            ("UBR", sysm["ubr"]), ("Computer name", sysm["computer"]),
            ("Time zone", sysm["zone"])):
        c(a, item, str(rows.get(item)) == str(want),
          "Strata %r, Windows %r" % (rows.get(item), want))
    c(a, "installed", near(rows.get("Installed"), sysm["installed"], 1, 1),
      "%r" % rows.get("Installed"))


# ---- shortcuts, jump lists, shellbags --------------------------------------

def target_of(i):
    if i.get("target_path"):
        return i["target_path"]
    if i.get("network_path"):
        return i["network_path"].rstrip("\\") + "\\" + (
            i.get("common_path_suffix") or "")
    return i.get("local_base_path") or ""


def on_disk(path):
    return path.split(":", 1)[-1].replace("\\", "/")


def check_shortcuts(c, t, got):
    a = "shortcuts"
    c(a, "every file read", not got["stat"]["unparsed"]
      and not got["stat"]["empty"], "%r" % got["stat"])
    items = {i["source"]: i for i in got["items"]}
    usb = {u["letter"]: u for u in t["usb"]}
    for w in t["links"]:
        n = leaf(w["path"])
        i = items.get(on_disk(w["path"]))
        if not c(a, n, i is not None, "not in Strata's result"):
            continue
        if not w["target"]:
            c.note(a, n, "Windows itself gives no path for it now")
            continue
        c(a, n + " target", target_of(i).lower() == w["target"].lower(),
          "Strata %r, Windows %r" % (target_of(i), w["target"]))
        for f, k in (("arguments", "arguments"), ("folder", "working_dir"),
                     ("about", "description")):
            c(a, "%s %s" % (n, k.replace("_", " ")),
              (i.get(k) or "") == w[f],
              "Strata %r, Windows %r" % (i.get(k), w[f]))
        c(a, n + " window", i["show_command"] == {
            1: "normal", 3: "maximised", 7: "minimised"}[w["show"]],
          "Strata %r, Windows %d" % (i["show_command"], w["show"]))
        c(a, n + " shortcut key", (i.get("hotkey") or 0) == w["hotkey"],
          "Strata %r, Windows %r" % (i.get("hotkey"), w["hotkey"]))
        where, index = w["icon"].rsplit(",", 1)
        c(a, n + " icon", (i.get("icon_location") or "") == where
          and i["icon_index"] == int(index),
          "Strata %r %r, Windows %r" % (i.get("icon_location"),
                                        i["icon_index"], w["icon"]))
        made = when(w["written"])
        if when(w["created"]) and when(w["created"]) <= made:
            c(a, n + " folder or file", ("directory" in
              i["target_attributes"]) == w["is_dir"], "%r" % i)
            same_time(c, a, n + " target created", i["target_created"],
                      w["created"])
            if when(w["modified"]) <= made and not w["is_dir"]:
                same_time(c, a, n + " target modified", i["target_modified"],
                          w["modified"])
                c(a, n + " target size", i["target_size"] == w["size"],
                  "%r" % i["target_size"])
        letter = w["target"][:2]
        if i.get("volume_serial") and (letter == "C:" or letter in usb):
            # the disk plugged in second has the same letter as the first
            known = ([(t["system"]["c_serial"], t["system"]["c_label"])]
                     if letter == "C:" else
                     [(u["volume_serial"], u["label"]) for u in t["usb"]])
            c(a, n + " volume",
              (i["volume_serial"], i["volume_label"] or "") in
              [(s, l or "") for s, l in known], "%r, %r" % (i, known))
            if letter == "C:":
                c(a, n + " computer", (i.get("machine_id") or "").upper()
                  == t["system"]["computer"].upper(),
                  "%r" % i.get("machine_id"))


def check_jumplists(c, t, got):
    a = "jump lists"
    c(a, "every file read", not got["stat"]["jumplists_unparsed"],
      "%r" % got["stat"])
    entries = [e for j in got["jumplists"] if j["kind"] == "automatic"
               for e in j["entries"]]
    for j in got["jumplists"]:
        d = j.get("destlist") or {}
        if d.get("entries_declared") is not None:
            c(a, j["source_name"] + " entries",
              d["entries_declared"] == d["entries_read"], "%r" % d)
    for x in t.did("explorer-open"):
        hits = [e for e in entries if e["path"].lower() == x["path"].lower()]
        c(a, leaf(x["path"]) + " when opened", bool(hits) and all(
            when(x["from"]) <= read_time(e["accessed"]) <= when(x["to"])
            for e in hits), "Strata %r, done from %s" % (
                [e["accessed"] for e in hits], when(x["from"])))
        c(a, leaf(x["path"]) + " times opened", bool(hits) and all(
            e["access_count"] == 1 for e in hits),
          "%r" % [e["access_count"] for e in hits])
        f = [f for f in t["files"] if f["path"] == x["path"]]
        for e in hits[:1] if f else []:
            c(a, leaf(x["path"]) + " size", e["target"]["size"]
              == f[0]["size"], "%r" % e["target"])
            same_time(c, a, leaf(x["path"]) + " created",
                      e["target"]["created"], f[0]["created"])


def check_shellbags(c, t, got, a="opened folders"):
    entries = {}
    for u in got["users"]:
        for e in u["entries"]:
            entries.setdefault(e["path"].lower().replace("this pc\\", ""), e)
    files = {f["path"].lower(): f for f in t["files"]}
    base = "C:\\StrataKnown\\" + t["marker"]
    want = [(base + "\\bin", None), (base + "\\docs", None)]
    want += [(x["path"], x) for x in t.did("explorer-folder", "explorer-typed")]
    want += [(x["path"].rsplit("\\", 1)[0], None)
             for x in t.did("explorer-open") if x.get("usb")]
    # Windows keeps a time for the latest folder in each folder only. "docs"
    # was opened after the last program was started from "bin" and before the
    # first document was opened from it, and "bin" and "inner" were not the
    # latest where they are.
    m = t["marker"]
    runs = [x for x in t.did("explorer-run") if not x.get("usb")]
    e = entries.get((base + "\\docs").lower(), {})
    c(a, "docs when", when(runs[-1]["to"]) <= (
        read_time(e.get("last_opened")) or EPOCH) <= when(
            t.did("explorer-open")[0]["from"]),
      "Strata %s" % e.get("last_opened"))
    for name in ("bin", "docs\\inner-" + m):
        e = entries.get((base + "\\" + name).lower(), {})
        c(a, name + " has no time of its own", e.get("last_opened", 0) is None,
          "Strata %s" % e.get("last_opened"))
    for path, x in want:
        share = (x or {}).get("share")
        if share:
            hits = [e for p, e in entries.items()
                    if p.endswith(leaf(path).lower()) and share in p]
            e = hits[0] if hits else None
        else:
            e = entries.get(path.lower())
        if not c(a, path, e is not None, "not in Strata's result"):
            continue
        if x and leaf(path) != "inner-" + m or share:
            # Its other hive keeps the share as well, written a little later.
            opened = read_time(e["last_opened"]) or EPOCH
            c(a, leaf(path) + " when", when(x["from"]) <= opened
              <= when(x["to"]) + datetime.timedelta(seconds=1),
              "Strata %s, opened from %s to %s"
              % (opened, when(x["from"]), when(x["to"])))
        f = files.get(path.lower())
        if share:
            f = files.get((base + "\\docs\\" + leaf(path)).lower())
        if f:
            # Kept to two seconds, in UTC.
            c(a, path + " created", near(e["shell_created"], f["created"],
                                         2, 2),
              "Strata %s, Windows %s" % (e["shell_created"],
                                         when(f["created"])))
            if x:
                c(a, path + " modified",
                  near(e["shell_modified"], f["modified"], 2, 2),
                  "Strata %s, Windows %s" % (e["shell_modified"],
                                             when(f["modified"])))


def check_compat(c, t, got):
    a = "ShimCache"
    seen = {}
    for s in got["shimcache"]:
        for e in s["entries"]:
            seen.setdefault(e["path"].lower(), e)
    ran = t.runs()
    for p in t["programs"]:
        if p["path"] not in ran:
            continue
        e = seen.get(p["path"].lower())
        if c(a, leaf(p["path"]), e is not None, "not in Strata's result"):
            same_time(c, a, leaf(p["path"]) + " modified", e["modified"],
                      p["modified"])
    a = "Amcache"
    files = (got["amcache"] or {}).get("files", [])
    by_hash = {f["sha1"]: f for f in files}
    c(a, "every entry has a name", bool(files)
      and all(f["name"] for f in files),
      "%d of %d have none" % (sum(not f["name"] for f in files), len(files)))
    for p in t["programs"]:
        f = by_hash.get(p["sha1"])
        n = leaf(p["path"])
        if f is None:
            c.note(a, n, "Windows has no entry with its SHA-1")
            continue
        c(a, n + " by its SHA-1", (f["name"] or "").lower().rstrip("\u2026")
          == n.lower()[:len((f["name"] or "").rstrip("\u2026"))]
          and bool(f["name"]), "Strata %r" % f["name"])


# ---- Edge ------------------------------------------------------------------

def check_browser(c, t, got):
    a, m = "Edge history", t["marker"]
    asked = collections.defaultdict(list)
    for s in t["served"]:
        asked[s["url"]].append(s["time"])
    web = [h for h in got["history"] if m in h["url"]
           and h["url"].startswith("http")]
    want = []
    titles = {"start": "Start %s", "linked": "Linked %s \u65e5\u672c",
              "typed": "Typed %s", "arrived": "Arrived %s"}
    for x in t["actions"]:
        # what the server was asked for was done, whatever else went wrong
        if x["what"] != "browse" or x["url"] not in asked:
            continue
        want.append((x["url"], x))
        if x["url"].endswith("/moved.html"):    # which the server moves on
            want.append((x["url"].replace("/moved.", "/arrived."), x))
    c(a, "visits", sorted(h["url"] for h in web)
      == sorted(u for u, _x in want), "Strata %r" % [h["url"] for h in web])
    for url in sorted({u for u, _x in want}):
        hits = sorted((h for h in web if h["url"] == url),
                      key=lambda h: h["visited_at"])
        short = url.rsplit("/", 1)[-1][:40]
        for h, at in zip(hits, sorted(asked[url])):
            c(a, short + " when", near(h["visited_at"], at, 2, 3),
              "Strata %s, asked for %s" % (h["visited_at"], when(at)))
            c(a, short + " visits counted", h["visit_count"] == len(hits),
              "%r" % h["visit_count"])
            title = titles.get(short.split(".")[0])
            if title:
                c(a, short + " title", h["title"] == title % m,
                  "%r" % h["title"])
        how = {x["how"] for u, x in want if u == url}
        c(a, short + " how", all((h["transition"] == "link")
                                 == (how == {"link"}) for h in hits),
          "Strata %r, done by %r" % ([h["transition"] for h in hits], how))
    a = "Edge download"
    for x in t.did("download"):
        hits = [d for d in got["downloads"] if d["url"] == x["url"]]
        if c(a, "listed once", len(hits) == 1, "%d times" % len(hits)):
            d = hits[0]
            c(a, "size", d["bytes"] == d["total_bytes"] == x["bytes"],
              "%r" % d)
            c(a, "saved to", d["target"] == "C:\\Users\\%s\\Downloads\\%s" % (
                t["system"]["user"], x["url"].rsplit("/", 1)[-1]), "%r" % d)
            c(a, "when", near(d["started_at"], asked[x["url"]][0], 2, 3),
              "Strata %s, asked for %s" % (d["started_at"],
                                           when(asked[x["url"]][0])))
    a = "Edge cookie"
    hits = [k for k in got["cookies"] if k["name"] == "known-" + m]
    if c(a, "listed once", len(hits) == 1, "%d times" % len(hits)):
        k = hits[0]
        start = [v for u, v in asked.items() if "/start.html" in u][0][0]
        c(a, "host and path", (k["host"], k["path"]) == ("localhost", "/"),
          "%r" % k)
        c(a, "set", near(k["created_at"], start, 2, 3), k["created_at"])
        life = read_time(k["expires_at"]) - read_time(k["created_at"])
        c(a, "expires", abs(life.total_seconds() - 8640000) < 2, "%s" % life)
    a = "Edge cache"
    for url, times in asked.items():
        if m not in url or url.endswith(".zip"):
            continue
        hits = [k for k in got["cache"] if k["url"] == url]
        short = url.rsplit("/", 1)[-1][:40]
        if c(a, short, bool(hits), "not in Strata's result"):
            c(a, short + " answer", hits[0]["status"] == (
                302 if "/moved.html" in url else 200), "%r" % hits[0])
            c(a, short + " when", near(hits[0]["last_fetched"], times[-1],
                                       2, 3), "%r" % hits[0]["last_fetched"])


# ----------------------------------------------------------------------------

def check_sample(sample):
    with open(os.path.join(sample, "ground-truth.json"),
              encoding="utf-8") as f:
        t = Truth(json.load(f))
    c = Check()
    for x in t["actions"]:
        if not x["ok"]:
            c.note("the run itself", x["what"], x.get("error", ""))
    s = Strata(os.path.join(sample, "disk"))
    try:
        def part(area, get, *checks):
            try:
                got = get()
                for f in checks:
                    f(got)
            except Exception as e:
                c(area, "read", False, "%s: %s" % (type(e).__name__, e))
        part("prefetch", lambda: s.task("prefetch"),
             lambda g: check_prefetch(c, t, sample, g))
        part("event logs", lambda: s.task("evtx"),
             lambda g: check_events(c, t, sample, g))
        part("registry report", lambda: s.task("registry/report"),
             lambda g: check_user(c, t, g), lambda g: check_machine(c, t, g))
        part("registry values", lambda: None,
             lambda g: check_values(c, sample, t))
        part("shortcuts", lambda: s.call("GET", "lnk", part=0),
             lambda g: check_shortcuts(c, t, g),
             lambda g: check_jumplists(c, t, g))
        part("opened folders", lambda: s.task("shellbags"),
             lambda g: check_shellbags(c, t, g))
        part("ShimCache", lambda: s.task("appcompat"),
             lambda g: check_compat(c, t, g))
        part("Edge history", lambda: s.task("browser"),
             lambda g: check_browser(c, t, g))
    finally:
        s.close()
    # The registry as it was on the disk a minute after the script ended, the
    # machine still running: much of it only in the transaction logs. What
    # the script did last had not been written at all.
    running = os.path.join(sample, "running")
    if os.path.isdir(running):
        a = "machine still running: "
        s = Strata(os.path.join(running, "disk"))
        try:
            check_values(c, running, t, a + "registry values", (
                "runmru", "typedpaths", "recentdocs", "mounted", "usbstor"))
            check_shellbags(c, t, s.task("shellbags"), a + "opened folders")
        finally:
            s.close()
    return t, c


def write_results(path, t, c):
    areas = {}
    for area, _item, good, _detail in c.rows:
        n = areas.setdefault(area, [0, 0, 0])
        n[0 if good else 1 if good is False else 2] += 1
    lines = [
        "# Known-state Windows records check results", "",
        "Generated by `tests/crosscheck_knownartefacts.py`: what Strata reads "
        "from Windows' own records of what was done on a machine against what "
        "was done, and what Windows says of it "
        "(`tests/knownstate/artefacts.ps1`).", "",
        "Sample: %s, version %s.%s, Edge %s, marker `%s`, made %sZ." % (
            t["system"]["caption"], t["system"]["version"],
            t["system"]["ubr"], t["system"]["edge"], t["marker"],
            when(t["recorded"]).isoformat()), "",
        "| Area | Agree | Differ | Noted, not counted |", "|---|---|---|---|"]
    lines += ["| %s | %d | %d | %d |" % ((k,) + tuple(v))
              for k, v in areas.items()]
    lines += ["", "In the event logs that is one check an event, %d fields "
              "in all." % t.get("fields", 0)]
    odd = [r for r in c.rows if not r[2]]
    if odd:
        lines += ["", "## Differences, and what is noted but not counted", ""]
        lines += ["- %s: %s %s: %s" % (
            "noted" if g is None else "**differs**", a, i,
            str(d)[:300].replace("\n", " ")) for a, i, g, d in odd]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sample", required=True)
    ap.add_argument("--results")
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    t, c = check_sample(args.sample)
    print("%s (marker %s): %d checks agree, %d differ, %d noted" % (
        t["system"]["caption"], t["marker"],
        sum(1 for r in c.rows if r[2]), len(c.failed),
        sum(1 for r in c.rows if r[2] is None)))
    for area, item, good, detail in c.rows:
        if not good:
            print("  %s %s: %s %s" % ("NOTED" if good is None else "DIFF",
                                      area, item, str(detail)[:400]))
    if args.results:
        write_results(args.results, t, c)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
