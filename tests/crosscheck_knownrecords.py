#!/usr/bin/env python3
"""Scheduled tasks, SRUM and Windows Search: what Strata reads from a Windows
11 disk, against what was done on the machine and what Windows says of it.

  python tests/crosscheck_knownrecords.py --sample DIR

DIR holds what tests/knownstate/records.ps1 wrote (facts, tasks, search, the
SRUM export) and `disk`, the files tests/knownstate/collect_records.py took
from the disk afterwards. Strata is asked over HTTP, as its screen does.

Exits 1 if anything differs.
"""
import argparse
import collections
import csv
import datetime
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from crosscheck_knownartefacts import Strata, leaf                # noqa: E402
from engine import esedb, srum                                    # noqa: E402

ENERGY = "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}"

DAY1 = datetime.datetime(1970, 1, 1)


def seconds(text):
    """A UTC time as seconds, from either side's spelling."""
    if not text:
        return None
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(\.\d+)?",
                 text)
    return (datetime.datetime(*map(int, m.groups()[:6])) - DAY1
            ).total_seconds() + float(m.group(7) or 0)


class Checks:
    def __init__(self):
        self.rows = []

    def same(self, area, item, got, want):
        self.rows.append((area, item, got == want,
                          "Strata has %r, Windows %r" % (got, want)))

    def true(self, area, item, good, detail=""):
        self.rows.append((area, item, bool(good), detail))

    def near(self, area, item, got, want, within=1.0):
        a, b = seconds(got), seconds(want)
        self.rows.append((area, item, a == b if None in (a, b)
                          else abs(a - b) <= within,
                          "Strata has %s, Windows %s" % (got, want)))


def load(sample, name):
    with open(os.path.join(sample, name + ".json"), encoding="utf-8") as f:
        return json.load(f)


# What Task Scheduler calls each kind of trigger, and a word Strata uses.
TRIGGERS = {0: "event", 1: "once", 2: "day", 3: "week", 4: "on day",
            5: "month", 6: "idle", 7: "registered", 8: "starts",
            9: "logs on"}


RUNNING, NEVER = 0x41301, 0x41303     # results Windows makes up when asked


def check_tasks(c, sample, facts, got):
    a = "tasks"
    mine = {t["path"].lower(): t for t in got["items"]
            if not t.get("old_format")}
    theirs = load(sample, "tasks")
    where = "\\stratarecords\\%s\\" % facts["marker"]
    changed = {where + "no descriptor", where + "changed file",
               where + "no file"}
    for w in theirs:
        # Windows gives a task that never ran a date in 1999.
        if w["result"] == NEVER and (w["last_run"] or "").startswith("1999"):
            w["last_run"], w["result"] = None, 0
        low = w["path"].lower()
        g = mine.get(low)
        c.true(a, w["path"] + " found", g is not None)
        if g is None:
            continue
        if low == where + "no file":
            c.true(a, "a file that was deleted is said to be gone",
                   any("file is gone" in f for f in g["findings"]),
                   g["findings"])
            continue
        c.same(a, w["path"] + " enabled", g.get("enabled"), w["enabled"])
        c.same(a, w["path"] + " hidden", bool(g.get("hidden")), w["hidden"])
        want = [x.get("command") or (x.get("clsid") or "").upper()
                for x in w["actions"]]
        have = [x.get("command") or (x.get("clsid") or "").upper()
                for x in g["actions"]]
        c.same(a, w["path"] + " actions", have, want)
        if low != where + "changed file":
            c.same(a, w["path"] + " arguments",
                   [x.get("arguments") or "" for x in g["actions"]
                    if x["kind"] == "program"],
                   [x.get("arguments") or "" for x in w["actions"]
                    if "command" in x])
        c.same(a, w["path"] + " number of triggers", len(g["triggers"]),
               len(w["triggers"]))
        for text, kind in zip(g["triggers"], w["triggers"]):
            if kind in TRIGGERS and "\\stratarecords" in low:
                c.true(a, w["path"] + " trigger", TRIGGERS[kind] in text,
                       "%s is type %d" % (text, kind))
        # Some of Windows' own ran again after the list was made.
        if seconds(g.get("last_run")) is None or not w["last_run"] or \
                seconds(g["last_run"]) <= seconds(facts["exported"]):
            c.near(a, w["path"] + " last run", g.get("last_run"),
                   w["last_run"])
            if w["last_run"] and w["result"] != RUNNING:
                c.same(a, w["path"] + " result",
                       (g.get("last_result") or 0) & 0xFFFFFFFF,
                       w["result"] & 0xFFFFFFFF)
        if low not in changed:
            c.true(a, w["path"] + " nothing odd said", not g["findings"],
                   g["findings"])
    c.true(a, "a task that was unregistered is not listed",
           where + "removed" not in mine)
    for name, words in (("no descriptor", "no security descriptor"),
                        ("changed file", "not the one Windows registered")):
        g = mine.get(where + name) or {"findings": []}
        c.true(a, name + " is said", any(words in f for f in g["findings"]),
               g["findings"])
    g = mine.get(where + "changed file") or {"findings": []}
    c.true(a, "the action it had is said", any(
        "exit 7" in f for f in g["findings"]), g["findings"])


def check_srum(c, sample, facts, got):
    a = "SRUM"
    user = leaf(facts["user"])
    for p in facts["programs"]:
        name = "rec-%s.exe" % p["what"]
        have = [r for r in got["programs"] if r["program"].lower() == name]
        c.same(a, name + " is one row", len(have), 1)
        if not have:
            continue
        r = have[0]
        c.same(a, name + " user", r["user"], user)
        c.same(a, name + " folder", (r.get("path") or "").lower().endswith(
            facts["bin"].lower()[2:] + "\\" + name), True)
        gap = seconds(r.get("ran_last")) - seconds(p["ended"])
        c.true(a, name + " last ran, within a minute", 0 <= gap <= 60,
               "%s, it ended %s" % (r.get("ran_last"), p["ended"]))
        if p["what"] == "front":
            c.true(a, "time in focus", abs(
                r["focus_seconds"] - p["amount"] / 1000) <= 5,
                "SRUM %s s, the program %s ms" % (r["focus_seconds"],
                                                  p["amount"]))
        else:
            c.same(a, name + " time in focus", r["focus_seconds"], 0)
        if p["what"] == "send":
            # 1,400 bytes at a time, with Ethernet, IP and UDP headers.
            c.same(a, "what it sent", r["sent"],
                   p["amount"] + p["amount"] // 1400 * 42)
        if r.get("cycles_front"):
            n = r["cycles_front"] + r["cycles_back"]
            c.true(a, name + " processor cycles",
                   0.8 <= n / p["cycles"] <= 1.01,
                   "SRUM %d, the program %d" % (n, p["cycles"]))
    total = [r for r in got["network"] if r.get("total") and r["interface"]]
    for t in total:
        n = sum(r["sent"] for r in got["network"] if not r.get("total")
                and (r["time"], r["interface"]) == (t["time"],
                                                    t["interface"]))
        c.true(a, "the card's total %s covers its programs" % t["time"],
               n <= t["sent"], (n, t["sent"]))
    check_export(c, sample)


def check_export(c, sample):
    """The program, user and time of every row in Windows' own export of
    SRUM (powercfg /srumutil), which is of its energy table. Its last rows
    are left out: Windows had not written those to the file yet."""
    a = "SRUM export"
    with open(os.path.join(sample, "srum.csv"), encoding="utf-8-sig",
              newline="") as f:
        theirs = [(r["AppId"].strip().lower(), r["UserId"].strip(),
                   r["TimeStamp"][:19])
                  for r in csv.DictReader(f, skipinitialspace=True)]
    last = max(t for _a, _u, t in theirs)
    with open(os.path.join(sample, "disk", "Windows", "System32", "sru",
                           "SRUDB.dat"), "rb") as f:
        db = esedb.open_db(f.read())
    programs, users = srum.ids(db)
    mine = collections.Counter()
    for r in db.rows(db.table(ENERGY), limit=1 << 20)["rows"]:
        p = programs.get(r["AppId"], {})
        mine[((p.get("path") or p.get("program") or "").lower(),
              users.get(r["UserId"]) or "", str(r["TimeStamp"])[:19])] += 1
    want = collections.Counter(t for t in theirs if t[2] < last)
    for k in want | collections.Counter(
            {k: n for k, n in mine.items() if k[2] < last}):
        c.same(a, " ".join(k), mine[k], want[k])


FIELDS = {"System.Size": "size", "System.ItemNameDisplay": "name",
          "System.ItemPathDisplay": "shown_as", "System.Title": "title",
          "System.FileOwner": "owner", "System.Kind": "kind"}
# Not System.ItemTypeText: asked for it, Windows gave "txtfilelegacy" for
# files the index itself has as "TXT File".
TIMES = {"System.DateModified": "modified", "System.DateCreated": "created",
         "System.Search.GatherTime": "indexed"}


def check_search(c, sample, facts, got):
    a = "search index"
    mine = {(x.get("url") or "").lower(): x for x in got["items"]}
    theirs = load(sample, "search")
    count = collections.Counter()
    for w in theirs:
        url = w["System.ItemUrl"]
        g = mine.get(url.lower())
        c.true(a, url + " found", g is not None)
        if g is None:
            continue
        for k, name in FIELDS.items():
            if k in w:
                c.same(a, "%s %s" % (url, k), g.get(name), w[k])
                count[k] += 1
        for k, name in TIMES.items():
            if k in w:
                c.near(a, "%s %s" % (url, k), g.get(name), w[k])        # it gives whole seconds
        if "System.Search.AutoSummary" in w:
            c.true(a, url + " summary", (g.get("summary") or "")[:200]
                   == w["System.Search.AutoSummary"][:200],
                   (g.get("summary"), w["System.Search.AutoSummary"]))
    docs = facts["docs"].lower() + "\\"
    own = {(x.get("path") or "").lower()[len(docs):]: x for x in got["items"]
           if (x.get("path") or "").lower().startswith(docs)}
    c.true(a, "the deleted document is said to be gone",
           own.get("gone.txt", {}).get("gone"), own.get("gone.txt"))
    c.true(a, "its text is still there", "kingfishers" in (
        own.get("gone.txt", {}).get("summary") or ""), own.get("gone.txt"))
    for name, x in own.items():
        if name != "gone.txt":
            c.true(a, name + " is said to be here",
                   not x.get("gone") and x.get("entry"), x)


def check_sample(sample):
    c = Checks()
    facts = load(sample, "facts")
    s = Strata(os.path.join(sample, "disk"))
    try:
        check_tasks(c, sample, facts, s.task("tasks"))
        check_srum(c, sample, facts, s.task("srum"))
        check_search(c, sample, facts, s.task("winsearch"))
    finally:
        s.close()
    return facts, c


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--sample", required=True)
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    facts, c = check_sample(args.sample)
    failed = [r for r in c.rows if r[2] is False]
    for area in dict.fromkeys(r[0] for r in c.rows):
        rows = [r for r in c.rows if r[0] == area]
        print("%s: %d checks agree, %d differ" % (
            area, sum(1 for r in rows if r[2]),
            sum(1 for r in rows if r[2] is False)))
    for area, item, good, detail in c.rows:
        if not good:
            print("  %s %s %s: %s" % ("NOTED" if good is None else "DIFF",
                                      area, item, str(detail)[:400]))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
