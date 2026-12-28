"""What people did on a Mac or an iPhone, cross-checked: Strata's lists
against tools other people wrote.

  * Safari's History.db: DLEAPP and mac_apt.
  * Safari's History.plist and Downloads.plist: mac_apt.
  * App usage, from KnowledgeC and Biome: DLEAPP, and iLEAPP for iPhones.
  * Messages: iLEAPP, and DLEAPP and mac_apt for Macs.
  * Startup programs: DLEAPP.

The evidence is public. Only the files needed are copied out of it, by
tests/crosscheck_macrecords_fetch.py, into a folder for each sample.

    python tests/crosscheck_macrecords.py --samples DIR \\
        --dleapp PYTHON dleapp.py --mac-apt PYTHON mac_apt_artifact_only.py \\
        [--ileapp PYTHON ileapp.py] [--results FILE]

Every difference must have its reason in EXPLAINED, or the check fails. Some
of the records are real people's: a difference is printed, but the results
file has numbers only."""

import argparse
import collections
import csv
import datetime
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from crosscheck_knownartefacts import Strata                   # noqa: E402

SAMPLES = {
    "lion2012": "a Mac of 2012 (Mac OS X 10.6 and 10.7)",
    "plaso": "the test files of Plaso (macOS 10.13)",
    "bigsur2021": "a Mac of 2021 (macOS 11.2)",
}
# Checked by hand when their folders are there: too large to fetch each time,
# or made by hand on a machine of GitHub's.
MORE = {
    "mac2012": "a Mac of 2012 (Mac OS X 10.7)",
    "mac154": "a test MacBook Pro in use (macOS 15.4)",
    "mac15": "a test Mac (macOS 15.8)",
    "mac26": "a test Mac (macOS 26.7)",
    "ios13": "a test iPhone (iOS 13.4)",
    "ios16": "a test iPhone (iOS 16)",
    "ios17": "a test iPhone (iOS 17)",
}
# (what is compared, the sample, a test of the row, the side it is on): why
EXPLAINED = [
    ("Safari, addresses, before 2014, against mac_apt", "*",
     lambda r: r[2].startswith(("file://", "/")), "both",
     "mac_apt gives the address of a file on the Mac as its path."),
    ("launchd's own settings, against DLEAPP", "lion2012", lambda r: True,
     "Strata",
     "DLEAPP does not read launchd's lists of macOS up to 10.9."),
    ("launch agents and daemons, against DLEAPP", "mac154",
     lambda r: r[0].startswith("Library/Apple/System/"), "Strata",
     "DLEAPP does not look in /Library/Apple/System."),
    ("launch agents and daemons, against DLEAPP", "mac154",
     lambda r: not any(r[1:2] + r[2]), "the other",
     "The file is empty, so it starts nothing; Strata lists no program."),
]


class Check:

    def __init__(self):
        self.same = collections.Counter()
        self.explained = collections.Counter()
        self.failed = []

    def compare(self, what, where, ours, theirs):
        a, b = collections.Counter(ours), collections.Counter(theirs)
        self.same[what] += sum((a & b).values())
        for side, rows in (("Strata", a - b), ("the other", b - a)):
            for row, n in rows.items():
                reason = next((e[4] for e in EXPLAINED if e[0] == what
                               and e[1] in ("*", where)
                               and e[3] in ("both", side) and e[2](row)),
                              None)
                if reason:
                    self.explained[what, reason] += n
                else:
                    self.failed.append((what, where, side, row, n))


# -- the shape both sides are put in ------------------------------------------

def when(text):
    """A time to the microsecond, as both write it."""
    if not text or text == "None":
        return None
    text = text.replace("+00:00", "").rstrip("Z").replace(" ", "T")[:26]
    return (text if "." in text else text + ".").ljust(26, "0")


def tsv(path, encoding="utf-8-sig"):
    csv.field_size_limit(1 << 28)
    with open(path, encoding=encoding, newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def flat(text):
    """Text as a table's cell has it: without line ends and end spaces.
    mac_apt writes None for a title that is not there."""
    return " ".join(("" if text in (None, "None") else text).split())


# -- the other tools ----------------------------------------------------------

def leapp(tool, sample, out):
    """Runs DLEAPP or iLEAPP over a sample: {name of the table: rows}."""
    python, script = map(os.path.abspath, tool)
    subprocess.run([python, script, "-t", "fs", "-i", sample, "-o", out,
                    "--custom_output_folder", "leapp"],
                   check=True, stdout=subprocess.DEVNULL, timeout=900,
                   cwd=os.path.dirname(script))
    return {os.path.basename(p)[:-4]: tsv(p) for p in glob.glob(
        os.path.join(glob.escape(out), "leapp", "_TSV Exports", "*.tsv"))}


def mac_apt(tool, plugin, files, out):
    """Runs one plug-in of mac_apt on some files: its rows."""
    rows = []
    for i, path in enumerate(files):
        to = os.path.join(out, "%s-%d" % (plugin, i))
        os.makedirs(to)
        subprocess.run([tool[0], tool[1], "-i", path, "-o", to, "-t", plugin],
                       check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=900)
        for p in glob.glob(os.path.join(glob.escape(to), "**", "*.tsv"),
                           recursive=True):
            rows += [dict(r, file=path) for r in tsv(p, "utf-16")]
    return rows


def files_of(sample, *names):
    return sorted(os.path.join(d, n) for d, _, ns in os.walk(sample)
                  for n in ns if n in names)


# -- Safari -------------------------------------------------------------------

def check_safari(c, name, strata, sample, tables, args, tmp):
    got = strata.task("browser")
    assert not got.get("error"), got
    ours = [r for r in got["history"] if r["product"].startswith("Safari")]
    rel = lambda p: os.path.relpath(p, sample).replace(os.sep, "/")
    for r in ours:
        r["db"] = r["db"].strip("/")

    visits = [r for r in ours if r["db"].endswith(".db") and r["visited_at"]]
    c.compare("Safari, visits, against DLEAPP", name,
              [(r["db"], when(r["visited_at"]), flat(r["url"]),
                flat(r["title"]), str(r["visit_count"]), str(r["origin"]))
               for r in visits],
              [(r["Source File"], when(r["Visit Time"]), flat(r["URL"]),
                flat(r["Visit Title"]), r["Item Visit Count (lifetime)"],
                r["Origin (raw)"]) for r in tables.get("Safari History", [])])

    theirs = mac_apt(args.mac_apt, "SAFARI", files_of(
        sample, "History.db", "History.plist", "Downloads.plist"), tmp)
    for what, ending in (("visits", ".db"),
                         ("addresses, before 2014", ".plist")):
        c.compare("Safari, %s, against mac_apt" % what, name,
                  [(r["db"], when(r["visited_at"]), flat(r["url"]),
                    flat(r["title"])) for r in ours
                   if r["db"].endswith(ending)
                   and (r["visited_at"] or ending == ".plist")],
                  [(rel(r["file"]), when(r["Date"]), flat(r["URL"]),
                    flat(r["Name_or_Title"])) for r in theirs
                   if r["Type"] == "HISTORY" and r["file"].endswith(ending)])
    c.compare("Safari, downloads, against mac_apt", name,
              [(d["db"].strip("/"), d["target"] or "", d["url"])
               for d in got["downloads"] if d["product"].startswith("Safari")],
              [(rel(r["file"]), r["Other_Info"], r["URL"]) for r in theirs
               if r["Type"] == "DOWNLOAD"])


# -- Messages -----------------------------------------------------------------

def check_messages(c, name, strata, tables):
    got = strata.task("messages")
    assert not got.get("error"), got
    ours = {m["id"]: m for m in got["messages"] if not m.get("deleted")}
    rows = collections.defaultdict(list)
    for r in tables.get("SMS", []):
        rows[int(r["Message Row ID"])].append(r)
    second = lambda text: (text or "")[:19].replace(" ", "T")
    # What a reaction or an event says is in Strata's words, and iLEAPP has
    # tables of its own for reactions.
    plain = lambda n: ours.get(n, {}).get("kind", "message") == "message"
    c.compare("Messages, against iLEAPP", name,
              [(n, second(m["at"]), second(m["read_at"]),
                second(m["delivered_at"]), m["from_me"], m["sender"] or "",
                m["chat"] or "", m["chat_name"] or "", m["service"] or "",
                m["own"] or "", ", ".join(sorted(m["people"])),
                flat(m["text"]) if plain(n) else "") for n, m in ours.items()],
              [(n, second(r["Message Timestamp"]), second(r["Read Timestamp"]),
                second(r["Delivered Timestamp"]) if r["From Me"] == "1"
                else "", r["From Me"] == "1", r["Sender"],
                r["Chat Contact ID"], r["Chat Name"], r["Service"],
                r["Destination Caller ID"], ", ".join(sorted(
                    r["Chat Participants"].split(", "))),
                flat(r["Message"]) if plain(n) else "")
               for n, (r, *_) in rows.items()])
    c.compare("Messages, files sent with them, against iLEAPP", name,
              [(n, a["name"], a["path"], a["type"] or "", str(a["bytes"] or 0))
               for n, m in ours.items() for a in m["attachments"]],
              [(n, r["Attachment Name"], r["Attachment Stored Path"],
                r["Attachment Mimetype"], r["Attachment Size (Bytes)"] or "0")
               for n, rs in rows.items() for r in rs if r["Attachment Name"]])


def check_mac_messages(c, name, strata, sample, tables, args, tmp):
    """The same for a Mac's chat.db: DLEAPP, which leaves out texts that are
    only in the styled copy, and mac_apt, which reads those."""
    got = strata.task("messages")
    assert not got.get("error"), got
    ours = [m for m in got["messages"] if not m.get("deleted")]
    second = lambda text: (text or "")[:19].replace(" ", "T")
    dated = lambda m: (second(m["at"]), second(m["read_at"]),
                       second(m["delivered_at"]))
    c.compare("Messages, against DLEAPP", name,
              [dated(m) + (m["from_me"], m["sender"] or "", m["chat"] or "",
                           m["chat_name"] or "", m["service"] or "")
               for m in ours],
              [(second(r["Date"]), second(r["Date Read"]),
                second(r["Date Delivered"]), r["Direction"] == "Outgoing",
                "" if r["Sender"] == "Local User" else r["Sender"],
                r["Chat Identifier"], r["Chat Display Name"], r["Service"])
               for r in tables.get("iMessage Messages", [])])
    rows = collections.defaultdict(list)
    for r in mac_apt(args.mac_apt, "IMESSAGE",
                     files_of(sample, "chat.db"), tmp):
        rows[int(r["MsgID"])].append(r)
    kinds = {m["id"]: m["kind"] for m in ours}
    said = lambda n, text: flat(text) if kinds.get(n) == "message" else ""
    c.compare("Messages, texts, against mac_apt", name,
              [(m["id"], second(m["at"]), m["from_me"],
                said(m["id"], m["text"])) for m in ours],
              [(n, second(r["Date"]), r["Direction"] == "\u27f5",
                said(n, r["Text"])) for n, (r, *_) in rows.items()])
    c.compare("Messages, files sent with them, against mac_apt", name,
              [(m["id"], a["name"] or "", str(a["bytes"] or 0))
               for m in ours for a in m["attachments"]],
              [(n, flat(r["AttachmentName"]), r["AttachmentSize"] or "0")
               for n, rs in rows.items() for r in rs
               if flat(r["AttachmentName"])])


# -- app usage ----------------------------------------------------------------

def seconds(text):
    """A time as seconds, or None."""
    return datetime.datetime.fromisoformat(
        text.rstrip("Z").replace("+00:00", "")).timestamp() if text else None


def nearest(ours, theirs, within):
    """Both lists of (what, start, end) with each of ours written as the one
    of theirs that it is within some seconds of, one for one."""
    left, out = collections.defaultdict(list), []
    for t in theirs:
        left[t[0]].append(t)
    for o in ours:
        same = [t for t in left[o[0]] if all(
            a == b if None in (a, b) else abs(a - b) <= within
            for a, b in zip(o[1:], t[1:]))]
        best = min(same, key=lambda t: sum(
            abs(a - b) for a, b in zip(o[1:], t[1:]) if None not in (a, b)),
            default=None)
        if best:
            left[o[0]].remove(best)
        out.append(best or o)
    return out, theirs


def check_usage(c, name, strata, tables, tool):
    got = strata.task("appusage")
    assert not got.get("error"), got

    def ours(record, *more):
        return [((r["app"] or "", r["device"] or "") + tuple(
            r[k] or "" for k in more), seconds(r["start"]), seconds(r["end"]))
            for r in got["items"] if record in r["records"]]

    # Rows the other tool lists once although a database holds them twice
    # are not told apart by either.
    for what, record, tabs, more in (
            ("in focus", "/app/inFocus", ("KnowledgeC - App In Focus",
                                          "KnowledgeC - Application In Focus",
                                          "knowledgeC - Application In Focus"),
             ()),
            ("app usage", "/app/usage", ("KnowledgeC - App Usage",
                                         "knowledgeC - App Usage"), ()),
            ("web usage", "/app/webUsage", ("KnowledgeC - Web Usage",
                                            "knowledgeC - App Web Usage"),
             ("site", "url"))):
        rows = [r for t in tabs for r in tables.get(t, [])]
        theirs = [((r.get("Bundle ID") or r.get("Application") or "",
                    r.get("Source Device ID") or "") + tuple(
                        r.get({"site": "Web Domain", "url": "Webpage URL"}[k])
                        or r.get({"site": "Web Domain", "url": "Web Page URL"}[k]) or ""
                        for k in more),
                   seconds(r["Start Time"]), seconds(r["End Time"]))
                  for r in rows]
        c.compare("KnowledgeC, %s, against %s" % (what, tool), name,
                  *nearest(ours("KnowledgeC " + record, *more), theirs, 2))

    rows = tables.get("Biome App In Focus") or \
        tables.get("Biome - App In Focus") or \
        tables.get("Biome - In Focus") or []
    theirs = collections.Counter()
    for r in rows:
        if r.get("SEGB State") == "Deleted":
            continue
        theirs[r["Bundle ID"], when(r.get("Record Time (UTC)")
                                    or r["Absolute Timestamp"])[:23],
               r["Starting"]] += 1
    mine = collections.Counter()
    for r in got["items"]:
        if "Biome App.InFocus" in r["records"]:
            for k, said in (("start", "True"), ("end", "False")):
                if r[k]:
                    mine[r["app"], when(r[k])[:23], said] += 1
    if rows or mine:
        c.compare("Biome, app in focus, against %s" % tool, name,
                  mine.elements(), theirs.elements())


def check_autostart(c, name, strata, tables):
    got = strata.task("autostart")
    assert not got.get("error"), got

    def yes(v):
        return {"true": "Yes", "false": "No"}.get(str(v).lower(), v or "")

    def launched(v, program):
        return tuple(json.loads(v)) if v else (program,)
    starts = {"load": "Yes"}
    # DLEAPP leaves out what is part of macOS.
    mine = [r for r in got["items"] if r["kind"] in ("agent", "daemon")
            and not r["source"].startswith("/System/")
            and not r["deleted"] and not r.get("missing")]
    c.compare("launch agents and daemons, against DLEAPP", name, [
        (r["source"].strip("/"), r["label"] or "",
         tuple(r["arguments"]) or (r["program"] or "",), r["runs_as"] or "",
         "Yes" if any(w["at"] == "load" for w in r["when"]) else "",
         str(next((w["seconds"] for w in r["when"]
                   if w["at"] == "interval"), "")),
         yes(r["off"]) if r["off"] is not None else "")
        for r in mine], [
        (r["Source File"].replace("\\", "/"), r["Label"],
         launched(r["Program Arguments"], r["Program"]), r["User Name"],
         starts.get({"Yes": "load"}.get(yes(r["Run At Load"])), ""),
         r["Start Interval"], yes(r["Disabled"]))
        for r in tables.get("Launch Agents and Daemons", [])])
    c.compare("launchd's own settings, against DLEAPP", name, [
        (r["label"], s["off"], s["user"] or "") for r in got["items"]
        for s in r["states"] if s["by"] == "launchd"], [
        (r["Label"], r["Value"] == "true", r["User ID"])
        for r in tables.get("launchd Disabled Overrides", [])])
    c.compare("background items, against DLEAPP", name, [
        ((r.get("file") or r["source"]).rstrip("/"), s["enabled"],
         s["allowed"], s["notified"], r.get("developer") or "")
        for r in got["items"] for s in r["states"] if s["by"] == "macos"], [
        (urllib.parse.unquote(r["URL"]).replace("file://", "").rstrip("/"),
         "enabled" in r["Disposition"].split(", "),
         "allowed" in r["Disposition"].split(", "),
         "notified" in r["Disposition"].split(", "), r["Developer Name"])
        for r in tables.get("Login and Background Items (BTM)", [])
        if not r["Type"].startswith("developer")])


# -- all of them --------------------------------------------------------------

def check(args):
    c = Check()
    c.names = names = [n for n in dict(SAMPLES, **MORE)
             if os.path.isdir(os.path.join(args.samples, n))]
    missing = sorted(set(SAMPLES) - set(names))
    if missing and len(missing) < len(SAMPLES):
        raise SystemExit("no folder for: %s" % ", ".join(missing))
    for name in names:
        tmp = tempfile.mkdtemp(prefix="strata-mac-")
        # The other tools open the databases for writing: they get a copy.
        sample = os.path.join(tmp, "copy")
        shutil.copytree(os.path.join(args.samples, name), sample)
        strata = Strata(os.path.join(args.samples, name))
        try:
            phone = name.startswith("ios")
            if phone and not args.ileapp:
                raise SystemExit("--ileapp is needed for %s" % name)
            tables = leapp(args.ileapp if phone else args.dleapp, sample, tmp)
            if not phone:
                check_safari(c, name, strata, sample, tables, args, tmp)
                check_autostart(c, name, strata, tables)
                check_mac_messages(c, name, strata, sample, tables, args, tmp)
            else:
                check_messages(c, name, strata, tables)
            check_usage(c, name, strata, tables,
                        "iLEAPP" if phone else "DLEAPP")
        finally:
            strata.close()
            shutil.rmtree(tmp, ignore_errors=True)
    return c


def write_results(path, c):
    lines = [
        "# What people did on a Mac: results", "",
        "Generated by `tests/crosscheck_macrecords.py`: the records of %s, "
        "read by Strata, %sDLEAPP and mac_apt." % ("; ".join(
            dict(SAMPLES, **MORE)[n] for n in c.names),
            "iLEAPP, " if any(n.startswith("ios") for n in c.names) else ""),
        "", "| Compared | The same | Differ, explained | Differ |",
        "|---|---|---|---|"]
    explained = collections.Counter()
    for (what, _), n in c.explained.items():
        explained[what] += n
    failed = collections.Counter()
    for what, _, _, _, n in c.failed:
        failed[what] += n
    for what in dict.fromkeys(list(c.same) + list(explained) + list(failed)):
        if not c.same[what] + explained[what] + failed[what]:
            continue
        lines.append("| %s | %d | %d | %d |" % (
            what, c.same[what], explained[what], failed[what]))
    lines += ["", "A row that differs counts once for each side."]
    if c.explained:
        lines += ["", "## The explained differences", ""]
        for (what, why), n in sorted(c.explained.items()):
            lines.append("- **%s** (%d): %s" % (what, n, why))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--samples", required=True)
    ap.add_argument("--dleapp", nargs=2, required=True)
    ap.add_argument("--ileapp", nargs=2)
    ap.add_argument("--mac-apt", nargs=2, required=True)
    ap.add_argument("--results")
    ap.add_argument("--show", type=int, default=40, help="differences to "
                    "print")
    args = ap.parse_args(argv)
    c = check(args)
    print("%d the same, %d explained, %d differ" % (
        sum(c.same.values()), sum(c.explained.values()), len(c.failed)))
    for what, where, side, row, n in c.failed[:args.show]:
        print("  DIFF %s, %s, %s: %s" % (what, where, side, str(row)[:300]))
    if args.results:
        write_results(args.results, c)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
