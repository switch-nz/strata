#!/usr/bin/env python3
"""A Linux computer's journal and sign-in records, against its own tools.

Takes a folder that holds a Linux system, or / for the computer this runs on,
and compares what Strata reads of

    /var/log/journal, /run/log/journal   with journalctl
    /var/log/wtmp, btmp                  with utmpdump, record by record
    /var/log/wtmp                        with last, session by session

The files are copied first: those of a running computer change. Any
difference fails it. Newer systems come without utmpdump and last: what cannot
be compared is said, and does not fail it.

    python3 tests/crosscheck_linuxlogs.py [folder]
"""

import argparse
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import journal, logins                              # noqa: E402

FIELDS = ("MESSAGE", "PRIORITY", "SYSLOG_IDENTIFIER", "_COMM", "_EXE",
          "_PID", "_UID", "_SYSTEMD_UNIT", "_HOSTNAME")
ENV = {"TZ": "UTC", "PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL": "C"}


def run(*command):
    return subprocess.run(command, stdout=subprocess.PIPE, env=ENV,
                          stderr=subprocess.PIPE).stdout


def text_of(value):
    """A field as journalctl gives it: bytes that are not text are numbers."""
    if isinstance(value, list) and value and isinstance(value[0], int):
        return bytes(value).decode("utf-8", "backslashreplace")
    return value


def check_journal(path):
    """(entries, differences) of one journal file."""
    with open(path, "rb") as f:
        ours = {(e["seqnum"], e["boot"]): e
                for e in journal.Journal(f.read()).entries()}
    wrong, count = [], 0
    for line in run("journalctl", "--file", path, "-o", "json", "--all",
                    "--no-pager").splitlines():
        ref = json.loads(line)
        count += 1
        seqnum = int(re.search(r"i=([0-9a-f]+)", ref["__CURSOR"]).group(1), 16)
        e = ours.pop((seqnum, ref["_BOOT_ID"]), None)
        if e is None:
            wrong.append("entry %d is missing" % seqnum)
            continue
        if str(e["realtime"]) != ref["__REALTIME_TIMESTAMP"]:
            wrong.append("entry %d: time" % seqnum)
        for name in FIELDS:
            want = text_of(ref.get(name))
            if isinstance(want, list):      # the field is there twice
                want = e.get(name) if e.get(name) in map(
                    text_of, want) else want
            if want != e.get(name):
                wrong.append("entry %d: %s is %r, not %r" % (
                    seqnum, name, e.get(name), want))
    wrong += ["entry %d is not in journalctl's list" % n for n, _ in ours]
    return count, wrong


def check_records(path):
    with open(path, "rb") as f:
        rows, _left, _odd = logins.records(f.read())
    # utmpdump lists empty records as well.
    ref = [[x.strip() for x in re.findall(r"\[([^\]]*)\]", line)]
           for line in run("utmpdump", path).decode(
               "utf-8", "backslashreplace").splitlines()
           if not line.startswith("[0]")]
    got = [[str(r["type"]), "%05d" % r["pid"], r["user"], r["line"],
            r["host"], r["address"] or "0.0.0.0", (r["time"] or "")[:19]]
           for r in rows]
    want = [[r[0], r[1], r[3], r[4], r[5], r[6], r[7][:19]] for r in ref]
    wrong = ["record %d: %s, not %s" % (i, a, b)
             for i, (a, b) in enumerate(zip(got, want)) if a != b]
    if len(got) != len(want):
        wrong.append("%d records, not %d" % (len(got), len(want)))
    return len(want), wrong


DATE = r"\w{3} \w{3} +\d+ [\d:]{8} \d{4}"


def when(text):
    return datetime.datetime.strptime(
        text, "%a %b %d %H:%M:%S %Y").isoformat()


def check_sessions(path):
    with open(path, "rb") as f:
        made = logins.sessions(logins.records(f.read())[0])
    got = []
    for x in made:
        if x["kind"] == "session":
            end = {"stop": "down", "crash": "crash"}.get(
                x["ended_by"], (x["end"] or "")[:19])
            got.append((x["user"], x["line"], x["time"][:19], end))
    want = []
    for line in run("last", "-F", "-w", "-f", path).decode(
            "utf-8", "backslashreplace").splitlines():
        m = re.match(r"(\S+)\s+(\S+)\s+.*?(%s)(?:\s+-\s+(%s|\w+))?"
                     % (DATE, DATE), line)
        if not m or m.group(1) in ("reboot", "shutdown", "runlevel", "wtmp"):
            continue
        end = m.group(4) or ""
        want.append((m.group(1), m.group(2), when(m.group(3)),
                     when(end) if " " in end else end))
    got.sort()
    want.sort()
    return len(want), (
        ["session %s is not in last's list" % (x,) for x in got
         if x not in want]
        + ["session %s of last's list is missing" % (x,) for x in want
           if x not in got])


TOOLS = {check_journal: "journalctl", check_records: "utmpdump",
         check_sessions: "last"}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("folder", nargs="?", default="/")
    root = ap.parse_args().folder
    work = tempfile.mkdtemp()
    bad = entries = 0
    try:
        for pattern, checks in (
                ("var/log/journal/*/*.journal*", (check_journal,)),
                ("run/log/journal/*/*.journal*", (check_journal,)),
                ("var/log/wtmp*", (check_records, check_sessions)),
                ("var/log/btmp*", (check_records,))):
            for path in sorted(glob.glob(os.path.join(root, pattern))):
                if path.endswith(".gz") or not os.path.getsize(path):
                    continue
                copy = shutil.copy(path, work)
                for check in checks:
                    tool = TOOLS[check]
                    if not shutil.which(tool, path=ENV["PATH"]):
                        print("%-16s not compared, there is no %s here  %s"
                              % (check.__name__[6:], tool, path))
                        continue
                    count, wrong = check(copy)
                    entries += count if check is check_journal else 0
                    bad += len(wrong)
                    print("%-16s %7d compared, %d differ  %s" % (
                        check.__name__[6:], count, len(wrong), path))
                    for line in wrong[:5]:
                        print("    " + line[:300])
                os.remove(copy)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if not entries:
        print("No journal was found, so nothing was compared.")
    return 1 if bad or not entries else 0


if __name__ == "__main__":
    sys.exit(main())
