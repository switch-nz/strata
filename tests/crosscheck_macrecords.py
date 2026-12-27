"""What people did on a Mac, cross-checked: Safari's history and downloads as
Strata reads them, against tools other people wrote.

  * Safari's History.db: DLEAPP and mac_apt.
  * Safari's History.plist and Downloads.plist: mac_apt.

The evidence is public. Only the files needed are copied out of it, by
tests/crosscheck_macrecords_fetch.py, into a folder for each sample.

    python tests/crosscheck_macrecords.py --samples DIR \\
        --dleapp PYTHON dleapp.py --mac-apt PYTHON mac_apt_artifact_only.py \\
        [--results FILE]

Every difference must have its reason in EXPLAINED, or the check fails. Some
of the records are real people's: a difference is printed, but the results
file has numbers only."""

import argparse
import collections
import csv
import glob
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from crosscheck_knownartefacts import Strata                   # noqa: E402

SAMPLES = {
    "lion2012": "a Mac of 2012 (Mac OS X 10.6 and 10.7)",
    "plaso": "the test files of Plaso (macOS 10.13)",
    "bigsur2021": "a Mac of 2021 (macOS 11.2)",
}
# (what is compared, the sample, a test of the row, the side it is on): why
EXPLAINED = [
    ("Safari, addresses, before 2014, against mac_apt", "lion2012",
     lambda r: r[2].startswith(("file://", "/")), "both",
     "mac_apt gives the address of a file on the Mac as its path."),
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

def dleapp(tool, sample, out):
    """Runs DLEAPP over a sample: {name of the table: rows}."""
    python, script = map(os.path.abspath, tool)
    subprocess.run([python, script, "-t", "fs", "-i", sample, "-o", out,
                    "--custom_output_folder", "dleapp"],
                   check=True, stdout=subprocess.DEVNULL, timeout=900,
                   cwd=os.path.dirname(script))
    return {os.path.basename(p)[:-4]: tsv(p) for p in glob.glob(
        os.path.join(glob.escape(out), "dleapp", "_TSV Exports", "*.tsv"))}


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
              [(d["db"].strip("/"), d["target"], d["url"])
               for d in got["downloads"] if d["product"].startswith("Safari")],
              [(rel(r["file"]), r["Other_Info"], r["URL"]) for r in theirs
               if r["Type"] == "DOWNLOAD"])


# -- all of them --------------------------------------------------------------

def check(args):
    c = Check()
    names = [n for n in SAMPLES if os.path.isdir(os.path.join(
        args.samples, n))]
    missing = sorted(set(SAMPLES) - set(names))
    if missing:
        raise SystemExit("no folder for: %s" % ", ".join(missing))
    for name in names:
        tmp = tempfile.mkdtemp(prefix="strata-mac-")
        # The other tools open the databases for writing: they get a copy.
        sample = os.path.join(tmp, "copy")
        shutil.copytree(os.path.join(args.samples, name), sample)
        strata = Strata(os.path.join(args.samples, name))
        try:
            tables = dleapp(args.dleapp, sample, tmp)
            check_safari(c, name, strata, sample, tables, args, tmp)
        finally:
            strata.close()
            shutil.rmtree(tmp, ignore_errors=True)
    return c


def write_results(path, c):
    lines = [
        "# What people did on a Mac: results", "",
        "Generated by `tests/crosscheck_macrecords.py`: the records of %s, "
        "read by Strata, DLEAPP and mac_apt." % "; ".join(SAMPLES.values()),
        "", "| Compared | The same | Differ, explained | Differ |",
        "|---|---|---|---|"]
    explained = collections.Counter()
    for (what, _), n in c.explained.items():
        explained[what] += n
    failed = collections.Counter()
    for what, _, _, _, n in c.failed:
        failed[what] += n
    for what in dict.fromkeys(list(c.same) + list(explained) + list(failed)):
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
