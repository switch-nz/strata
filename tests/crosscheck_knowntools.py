"""Compares what Strata reads from the Windows 11 sample of known content
with what other tools read from the same files.

crosscheck_knownartefacts.py compares these files with a record of what was
done on the machine. This compares them with independent readers: event logs
with libevtx, python-evtx, Dissect and EvtxECmd; prefetch files with libscca
and PECmd; shortcuts with liblnk and LECmd; jump lists with JLECmd; Amcache
and ShimCache with AmcacheParser and AppCompatCacheParser; and registry
hives with libregf, python-registry, regipy and dissect.regf. The readers
and the fields compared are those of crosscheck.py --artefacts.

    python tests/crosscheck_knowntools.py --sample DIR

DIR is the unpacked known-artefacts-win11-26300.zip. The sample is not
public, so only counts, kinds of difference and the names of fields are
printed. A difference is explained only by a rule below, and one that no
rule explains fails the run.
"""

import argparse
import collections
import multiprocessing
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import crosscheck                                                # noqa: E402
import crosscheck_artefacts as artefacts                         # noqa: E402

HIVES = ("sam", "software", "system", "ntuser.dat", "usrclass.dat",
         "amcache.hve")


NO_ENTRIES = "no entries"


def kinds(name):
    """The kinds of artefact a file is read as."""
    low = name.lower()
    out = [kind for end, kind in ((".evtx", "evtx"), (".pf", "prefetch"),
                                  (".lnk", "lnk"),
                                  ("destinations-ms", "jumplist"))
           if low.endswith(end)]
    if low in HIVES:
        out.append("regf")
    if low == "amcache.hve":
        out.append("amcache")
    if low == "system":
        out.append("shimcache")
    return out


def compare(job):
    kind, path = job
    run = crosscheck.Run(types.SimpleNamespace(trace=False))
    crosscheck.check_artefact(
        run, types.SimpleNamespace(id=path, kind=kind), path)
    left = set()
    if kind == "evtx":
        from engine import evtx
        with open(path, "rb") as fh:
            left = {"record %d" % r["record_id"]
                    for r in evtx.parse(fh.read())["records"]
                    if r.get("leftover")}
    if kind == "jumplist" and not artefacts.STRATA[kind](path):
        left = {NO_ENTRIES}
    return kind, path, run.coverage, run.diffs, left


def field_of(diff):
    return str(diff.get("detail") or "").split(":", 1)[0]


def explain(kind, diff, against, readers, left):
    """Why a difference is not Strata's, or None. `against` is, for this
    file, the readers that differ on (item, field); `readers` those that
    read the file; `left` what compare() noted about it."""
    ref, key, field = diff.get("reference"), diff["key"], field_of(diff)
    if diff["kind"] == "only_strata" and key in left:
        return "left out by it: a record of a log since cleared, marked so"
    if ref == "JLECmd" and diff["kind"] == "error" and NO_ENTRIES in left:
        return "it writes nothing for a list Strata reads as empty"
    if ref == "PECmd" and diff["kind"] == "only_strata" \
            and key.startswith("volume "):
        return "it lists the first volume only of this file (libscca agrees)"
    if diff["kind"] == "differs" and diff["detail"].endswith(
            ("Strata None, reference 0",
             "Strata None, reference '1601-01-01T00:00:00Z'")):
        return "it writes 0 where nothing is recorded"
    agreeing = {r for r in readers if r != ref
                and r not in against.get((key, field), ())
                and (r, kind) not in PARTIAL}
    if diff["kind"] == "differs" and agreeing:
        return "another reader of the same field agrees with Strata"
    return None


# readers that do not report every field, so that their silence on one is
# not agreement
PARTIAL = {("dissect.eventlog", "evtx")}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--sample", required=True)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    opts = ap.parse_args()

    root = os.path.join(opts.sample, "disk")
    jobs = sorted((kind, os.path.join(where, name))
                  for where, _, names in os.walk(root) for name in names
                  for kind in kinds(name))
    if not jobs:
        sys.exit("no artefact files under %s" % root)

    files, items = collections.Counter(), collections.Counter()
    explained, unexplained = collections.Counter(), []
    status = collections.Counter()
    with multiprocessing.Pool(opts.jobs) as pool:
        for kind, path, coverage, diffs, left in pool.imap_unordered(
                compare, jobs):
            files[kind] += 1
            readers = {c[2] for c in coverage
                       if c[3] in (crosscheck.AGREE, crosscheck.DIFFER)}
            for _, _, ref, how, note in coverage:
                status[(kind, ref, how)] += 1
                if note and " items / " in note:
                    items[(kind, ref)] += int(note.split()[0])
            against = collections.defaultdict(set)
            for d in diffs:
                against[(d["key"], field_of(d))].add(d.get("reference"))
            for d in diffs:
                why = explain(kind, d, against, readers, left)
                if why:
                    explained[(kind, d.get("reference"), why)] += 1
                else:
                    unexplained.append((kind, d))

    for kind in sorted(files):
        print("%s: %d files" % (kind, files[kind]))
        for ref in sorted({r for k, r, _ in status if k == kind}):
            print("  %s: %d items; files %s" % (
                ref, items[(kind, ref)], ", ".join(
                    "%s %d" % (how, n) for (k, r, how), n
                    in sorted(status.items()) if (k, r) == (kind, ref))))
            for (k, r, why), n in sorted(explained.items()):
                if (k, r) == (kind, ref):
                    print("    %d x %s" % (n, why))
    print("\n%d differences nothing explains" % len(unexplained))
    for (kind, ref, how, field), n in sorted(collections.Counter(
            (kind, str(d.get("reference")), d["kind"], field_of(d)[:60])
            for kind, d in unexplained).items()):
        print("  %d x %s, %s: %s %s" % (n, kind, ref, how, field))
    missing = [k for k in status if k[2] in (crosscheck.MISSING,
                                             crosscheck.NO_REF)]
    for kind, ref, how in sorted(missing):
        print("  not compared: %s with %s (%s)" % (kind, ref, how))
    return 1 if unexplained or missing else 0


if __name__ == "__main__":
    sys.exit(main())
