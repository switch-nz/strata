#!/usr/bin/env python3
"""Compare what Strata reads with what established readers read.

  python3 tests/crosscheck.py                  the synthetic corpus, against
                                               every reference that is installed
  python3 tests/crosscheck.py --list           what is installed, and the cases
  python3 tests/crosscheck.py --case 'hfs*'    only cases matching a pattern
  python3 tests/crosscheck.py --images PATH... real images (names withheld)
  python3 tests/crosscheck.py --public         published test images (fetched
                                               once, checked by sha256)
  python3 tests/crosscheck.py --public --quick the same, less the slow ones
  python3 tests/crosscheck.py --carve          Strata's carver against PhotoRec,
                                               Foremost and Scalpel

A run reads each image with Strata and with each reference reader that
handles its format, layer by layer (the disk container, the partition table,
each filesystem), always giving both the same input, and reports every
difference. A difference is not a verdict: either reader may be the one that
is wrong. The ones that are understood are listed, with their reasons, in
tests/crosscheck_baseline.json; a run fails on any that are not, and (with
--strict) on baseline entries that no longer match anything.

Real images. Names of files and folders are evidence. For --images they are
withheld from everything printed and saved unless --names is given, nothing
about such an image is ever written to the baseline, and results are saved
only under --out (default: crosscheck-out/, which is ignored by git).

Needs nothing but the standard library to run; each reference reader is used
only if its package (or program) is installed, and is reported as missing
otherwise. See the output of --list, and docs/CROSSCHECK.md."""

import argparse
import fnmatch
import json
import os
import sys
import tempfile
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import crosscheck_artefacts as artefacts                      # noqa: E402
import crosscheck_carve as carving                            # noqa: E402
import crosscheck_corpus as corpus                            # noqa: E402
import crosscheck_lib as lib                                  # noqa: E402
import crosscheck_public as public                            # noqa: E402
import crosscheck_refs as refs                                # noqa: E402
import crosscheck_strata as ours                              # noqa: E402

BASELINE = os.path.join(HERE, "crosscheck_baseline.json")
PUBLIC_BASELINE = os.path.join(HERE, "crosscheck_public_baseline.json")
ARTEFACT_BASELINE = os.path.join(HERE, "crosscheck_artefacts_baseline.json")
CARVE_BASELINE = os.path.join(HERE, "crosscheck_carve_baseline.json")

# coverage statuses
AGREE, DIFFER, NO_REF, MISSING = "agree", "differ", "no reference", "missing"
SKIPPED = "skipped"


class Run(object):
    """Everything one invocation found."""

    def __init__(self, opts):
        self.opts = opts
        self.diffs = []
        self.coverage = []          # (case, layer, reference, status, note)
        self.unlocks = {}           # case -> [how to unlock its volumes]

    def cover(self, case, layer, reference, status, note=""):
        self.coverage.append((case, layer, reference, status, note))

    def add(self, found, reference=None):
        """Record differences; `reference` names the reader they were
        found against, when there was one."""
        for d in found:
            if reference and "reference" not in d:
                d["reference"] = reference
        self.diffs.extend(found)


def guarded(run, case, facet, label, fn):
    """fn() -> result, or None after recording the exception as a
    difference: an error on either side is a finding, not a crash."""
    try:
        return fn()
    except refs.Rejected as exc:
        run.add([lib.difference(facet, case, lib.ERROR, label + ":refused",
                                str(exc))])
    except Exception as exc:                                   # noqa: BLE001
        if run.opts.trace:
            traceback.print_exc()
        run.add([lib.difference(
            facet, case, lib.ERROR, label + ":" + type(exc).__name__,
            str(exc)[:240])])
    return None


def check_container(run, case, path, img):
    key = ours.image_format(img)
    plan = lib.chunk_plan(img.size, run.opts.chunks, run.opts.seed)
    mine = guarded(run, case, "container", "strata",
                   lambda: ours.container(img, plan))
    candidates = refs.references_for("container", key)
    if not candidates:
        run.cover(case, "container", "-", NO_REF, "format %s" % key)
        return
    for ref in candidates:
        ok, why = ref.available()
        if not ok:
            run.cover(case, "container", ref.name, MISSING, why)
            continue
        theirs = guarded(run, case, "container", ref.name,
                         lambda: ref.run(path, plan, lib.CHUNK, key))
        if mine is None or theirs is None:
            run.cover(case, "container", ref.name, DIFFER, "one side failed")
            continue
        found = lib.compare_disks(case, mine, theirs)
        run.add(found, ref.name)
        run.cover(case, "container", ref.name, DIFFER if found else AGREE)


def check_volumes(run, case, img):
    scheme, layout, mine = ours.partitions(img)
    if scheme not in ("GPT", "MBR", "APM"):
        return layout, mine
    for ref in refs.references_for("volumes", scheme.lower()):
        ok, why = ref.available()
        if not ok:
            run.cover(case, "volumes " + scheme, ref.name, MISSING, why)
            continue
        theirs = guarded(run, case, "volumes", ref.name,
                         lambda: ref.run(lib.SliceIO(img)))
        if theirs is None:
            run.cover(case, "volumes " + scheme, ref.name, DIFFER,
                      "reference failed")
            continue
        # compare what this reference reports and nothing more; one that
        # does not number partitions the way Strata does is matched by offset
        fields = set().union(*[set(t) for t in theirs]) if theirs else \
            {"offset", "size"}
        if "index" in fields:
            label = lambda p: "partition %s" % p["index"]     # noqa: E731
        else:
            label = lambda p: "partition at %d" % p["offset"]  # noqa: E731
        projected = [{k: v for k, v in p.items() if k in fields}
                     for p in mine]
        found = lib.compare_lists(case, "volumes", projected, theirs, label)
        run.add(found, ref.name)
        run.cover(case, "volumes " + scheme, ref.name,
                  DIFFER if found else AGREE,
                  "%d partitions / %d" % (len(mine), len(theirs)))
    return layout, mine


def check_filesystems(run, case, img, prefix=""):
    layout = ours.volume.scan(img)
    for p in layout["partitions"]:
        if p.get("allocated") is False or not p.get("detected"):
            continue
        enc = ours.encryption_kind(p["detected"])
        if enc and not prefix:
            check_encrypted(run, case, img, p, enc)
            continue
        # APFS encrypts inside the filesystem: the keys go to the filesystem
        # readers, Strata's and the references', and the trees are compared.
        keys = [u for u in run.unlocks.get(case, [])
                if u.get("offset", p["offset"]) == p["offset"]] \
            if (p["detected"] or "").upper() == "APFS" else []
        # The volumes of an APFS container after its first are listed at
        # places where no container starts: they are opened as the
        # application opens them, and the references are given the container
        # and the volume's number.
        volume = None
        if p.get("apfs"):
            reader = ours.volume.region(img, layout, p)
            others = [q["offset"] for q in layout["partitions"]
                      if q.get("apfs") and ours.volume.region(
                          img, layout, q).offset == reader.offset]
            volume = (reader, others.index(p["offset"]) + 1)
        for how in keys or [None]:
            check_fs(run, case, img, p["offset"], p["size"], p["detected"],
                     prefix, unlock=how, volume=volume)
        if ours.detected_kind(p["detected"]) == "ntfs":
            check_snapshots(run, case, img, p["offset"], p["size"], prefix)


def check_fs(run, case, img, offset, size, detected, prefix="",
             unlock=None, volume=None):
    """`volume` is (Strata's reader, number in the container) for a volume
    that shares its container with others and is not the first."""
    label = "%sfs %s@%d" % (prefix, detected, offset)
    if unlock is not None:
        label += "/" + (unlock.get("name") or unlock.get("kind"))
    try:
        fs = ours.open_fs(volume[0]) if volume else \
            ours.open_partition(img, offset, size)
        if unlock is not None:
            ours.unlock_fs(fs, unlock)
        kind, mine = ours.fs_kind(fs), None
    except Exception as exc:                                   # noqa: BLE001
        # Strata recognised the filesystem but cannot open it: still ask
        # the references, so it is known whether they can.
        fs, kind = None, ours.detected_kind(detected)
        run.add([lib.difference(
            "fs", case, lib.ERROR, "strata:%s%s@%d" % (
                prefix, type(exc).__name__, offset), str(exc)[:240])])
    candidates = refs.references_for("fs", kind)
    if not candidates:
        run.cover(case, label, "-", NO_REF, "filesystem %s%s" % (
            kind, "" if fs else "; Strata cannot open it"))
        return
    if fs is not None:
        mine = guarded(run, case, "fs", "strata",
                       lambda: ours.tree(fs, run.opts.hash_bytes))
    extra = {"unlock": unlock} if unlock else {}
    start = offset
    if volume:
        start, extra["volume"] = volume[0].offset, volume[1]
    for ref in candidates:
        ok, why = ref.available()
        if not ok:
            run.cover(case, label, ref.name, MISSING, why)
            continue
        found_before = len(run.diffs)
        theirs = guarded(
            run, case, "fs", ref.name,
            lambda: ref.run(lib.SliceIO(img, start, size),
                            run.opts.hash_bytes, **extra))
        if prefix:
            for d in run.diffs[found_before:]:
                d["key"] = prefix + d["key"]
        if fs is None:
            run.cover(case, label, ref.name, DIFFER,
                      "Strata cannot open it; the reference %s" % (
                          "failed too" if theirs is None else
                          "read %d entries" % len(theirs)))
            continue
        if mine is None or theirs is None:
            run.cover(case, label, ref.name, DIFFER, "one side failed")
            continue
        found = lib.compare_trees(case, mine, theirs)
        if prefix:
            for d in found:
                d["key"] = prefix + d["key"]
        run.add(found, ref.name)
        run.cover(case, label, ref.name,
                  DIFFER if found else AGREE,
                  "%d entries / %d" % (len(mine), len(theirs)))


def check_snapshots(run, case, img, offset, size, prefix=""):
    """The shadow copies of an NTFS volume: which there are and what the
    record says of each, then every snapshot as a volume chunk by chunk, then
    the files in it like any other filesystem."""
    label = "%sshadow copies@%d" % (prefix, offset)
    mine = guarded(run, case, "snapshots", "strata",
                   lambda: ours.snapshots(img, offset, size))
    for ref in refs.references_for("snapshots", "ntfs"):
        ok, why = ref.available()
        if not ok:
            run.cover(case, label, ref.name, MISSING, why)
            continue
        found_before = len(run.diffs)
        theirs = guarded(run, case, "snapshots", ref.name,
                         lambda: ref.run(lib.SliceIO(img, offset, size)))
        if mine is None or theirs is None:
            run.cover(case, label, ref.name, DIFFER, "one side failed")
            continue
        run.add(lib.compare_lists(case, "snapshots",
                                  [s.record for s in mine],
                                  [s.record for s in theirs],
                                  lambda s: "snapshot " + s["id"]), ref.name)
        by_id = {s.record["id"]: s for s in theirs}
        for s in mine:
            other = by_id.get(s.record["id"])
            if other is None:
                continue
            tag = "snapshot " + s.record["id"]
            plan = lib.chunk_plan(s.size, run.opts.chunks, run.opts.seed)
            a, b = (guarded(run, case, "snapshots", "%s:%s" % (who, tag),
                            lambda v=v: lib.disk_observation(
                                v.read_at, v.size, plan))
                    for who, v in (("strata", s), (ref.name, other)))
            if a is None or b is None:
                continue
            found = lib.compare_disks(case, a, b, facet="snapshots")
            for d in found:
                d["key"] = tag + ":" + d["key"]
            run.add(found, ref.name)
        differ = len(run.diffs) > found_before
        if mine or theirs or differ:
            run.cover(case, label, ref.name, DIFFER if differ else AGREE,
                      "%d snapshots / %d" % (len(mine), len(theirs)))
        else:
            run.cover(case, label, ref.name, AGREE, "none on either side")
    for s in mine or ():
        check_fs(run, case, s, 0, s.size, "NTFS",
                 "%s%s:" % (prefix, "snapshot " + s.record["id"]))


def check_encrypted(run, case, img, p, kind):
    """An encrypted partition: unlocked by Strata and by every reference
    that reads the format, given the same secret; the decrypted volumes are
    compared chunk by chunk, then the filesystem in Strata's decrypted
    volume is compared like any other."""
    label = "%s@%d" % (kind, p["offset"])
    keys = [u for u in run.unlocks.get(case, [])
            if u.get("offset", p["offset"]) == p["offset"]]
    if not keys:
        run.cover(case, label, "-", SKIPPED, "encrypted; no key given")
        return
    for n, how in enumerate(keys):
        how = dict(how, format=kind)
        tag = "%s/%s" % (label, how.get("name") or how.get("kind"))
        if len(keys) > 1:
            tag += "#%d" % (n + 1)
        prefix = tag + ":"
        plain = guarded(run, case, "decrypt", "strata:" + tag,
                        lambda: ours.unlock(img, p["offset"], p["size"],
                                            kind, how))
        plan = lib.chunk_plan(plain.size if plain else p["size"],
                              run.opts.chunks, run.opts.seed)
        mine = guarded(run, case, "decrypt", "strata:" + tag,
                       lambda: lib.disk_observation(
                           plain.read_at, plain.size, plan)) \
            if plain else None
        for ref in refs.references_for("decrypt", kind):
            ok, why = ref.available()
            if not ok:
                run.cover(case, tag, ref.name, MISSING, why)
                continue
            try:
                theirs = ref.run(lib.SliceIO(img, p["offset"], p["size"]),
                                 how, plan, lib.CHUNK)
            except refs.Rejected as exc:
                theirs = None
                run.add([lib.difference("decrypt", case, lib.ERROR,
                                        "%s:refused" % tag, str(exc))],
                        ref.name)
            except Exception as exc:                           # noqa: BLE001
                theirs = None
                if run.opts.trace:
                    traceback.print_exc()
                run.add([lib.difference(
                    "decrypt", case, lib.ERROR,
                    "%s:%s" % (tag, type(exc).__name__), str(exc)[:240])],
                    ref.name)
            if mine is None or theirs is None:
                run.cover(case, tag, ref.name, DIFFER, "%s failed" % (
                    "both" if mine is None and theirs is None else
                    "Strata" if mine is None else "the reference"))
                continue
            found = lib.compare_disks(case, mine, theirs, facet="decrypt")
            for d in found:
                d["key"] = prefix + d["key"]
            run.add(found, ref.name)
            run.cover(case, tag, ref.name, DIFFER if found else AGREE,
                      "%d bytes" % plain.size)
        if plain is not None:
            check_filesystems(run, case, plain, prefix)


def run_case(run, case_id, path):
    try:
        img = ours.open_image(path)
    except Exception as exc:                                   # noqa: BLE001
        run.add([lib.difference("container", case_id, lib.ERROR,
                                "strata:open", "%s: %s" % (
                                    type(exc).__name__, str(exc)[:200]))])
        return
    try:
        check_container(run, case_id, path, img)
        check_volumes(run, case_id, img)
        check_filesystems(run, case_id, img)
    finally:
        img.close()


def check_artefact(run, sample, path):
    """One artefact file, read by Strata and by every reference for its kind,
    compared item by item on the fields each reference reports."""
    case, kind = sample.id, sample.kind
    label = "artefact " + kind
    mine = guarded(run, case, "artefact", "strata",
                   lambda: artefacts.STRATA[kind](path))
    candidates = artefacts.references_for(kind)
    if not candidates:
        run.cover(case, label, "-", NO_REF, "")
        return
    for ref in candidates:
        ok, why = ref.available()
        if not ok:
            run.cover(case, label, ref.name, MISSING, why)
            continue
        limit = getattr(ref.run, "max_bytes", None)
        if limit and os.path.getsize(path) > limit:
            run.cover(case, label, ref.name, SKIPPED,
                      "larger than the %d MB this reader is given" % (
                          limit >> 20))
            continue
        found_before = len(run.diffs)
        theirs = guarded(run, case, "artefact", ref.name,
                         lambda: ref.run(path))
        for d in run.diffs[found_before:]:
            d["reference"] = ref.name
        if mine is None or theirs is None:
            run.cover(case, label, ref.name, DIFFER, "%s refused it" % (
                "both" if mine is None and theirs is None else
                "Strata" if mine is None else "the reference"))
            continue
        tolerance = getattr(ref.run, "time_tolerance_us", None)
        if tolerance:
            theirs = artefacts.align_times(mine, theirs, tolerance)
        # a reference that writes values its own way may say how Strata's
        # are to be put for it
        adapt = getattr(ref.run, "adapt_strata", None)
        ours_here = adapt(mine) if adapt else mine
        # compared on what the reference reports about each item; an item
        # it does not have at all is compared on what it reports about any
        fields = set().union(*[set(t) for t in theirs]) if theirs else set()
        by_path = {t["path"]: set(t) for t in theirs}
        projected = [{k: v for k, v in m.items()
                      if k in by_path.get(m["path"], fields) or k == "path"}
                     for m in ours_here]
        found = lib.compare_lists(case, "artefact", projected, theirs,
                                  lambda e: e["path"])
        run.add(found, ref.name)
        run.cover(case, label, ref.name, DIFFER if found else AGREE,
                  "%d items / %d" % (len(mine), len(theirs)))


def check_carve(run, case, path):
    """Strata's carver and each installed carver over one image: the files
    of the published answer key Strata does not recover exactly, and the
    files another carver recovers from where Strata has nothing."""
    label = "carve"
    mine = guarded(run, case.id, label, "strata",
                   lambda: carving.run_carver(carving.strata, path))
    results = {"Strata": mine}
    for carver in carving.CARVERS:
        ok, why = carver.available()
        if not ok:
            run.cover(case.id, label, carver.name, MISSING, why)
            continue
        theirs = guarded(run, case.id, label, carver.name,
                         lambda: carving.run_carver(carver.run, path))
        results[carver.name] = theirs
        if mine is None or theirs is None:
            run.cover(case.id, label, carver.name, DIFFER, "%s failed" % (
                "Strata" if mine is None else "the reference"))
            continue
        missed = carving.missed_by(mine, theirs)
        run.add([lib.difference(
            label, case.id, lib.ONLY_REF, "@%d %s" % (h["offset"], h["ext"]),
            "%d bytes" % h["length"]) for h in missed], carver.name)
        partial = sum(1 for h in mine if h.get("partial"))
        run.cover(case.id, label, carver.name, DIFFER if missed else AGREE,
                  "%d files / Strata %d%s; %d from where Strata has none"
                  % (len(theirs), len(mine),
                     " (%d partial)" % partial if partial else "",
                     len(missed)))
    if not case.key or mine is None:
        return
    rows = carving.answer_key(case, results)
    found = []
    for row in rows:
        f = row["file"]
        if "Strata" in row["exact"]:
            continue
        others = ", ".join(row["exact"]) or "no carver"
        if row["strata_at"]:
            h = row["strata_at"][0]
            found.append(lib.difference(
                label, case.id, lib.DIFFERS, "file " + f["name"],
                "Strata carved %d bytes%s (published %d); exact from %s"
                % (h["length"], ", partial: %s" % h["partial"]
                   if h.get("partial") else "", f["size"], others)))
        else:
            found.append(lib.difference(
                label, case.id, lib.ONLY_REF, "file " + f["name"],
                "Strata has nothing at byte %d; exact from %s"
                % (f["offset"], others)))
    run.add(found, "answer key")
    tally = "; ".join("%s %d" % (name, sum(1 for r in rows
                                            if name in r["exact"]))
                      for name in results if results[name] is not None)
    run.cover(case.id, "carve answer key", "answer key",
              DIFFER if found else AGREE,
              "exact, of %d: %s" % (len(rows), tally))


def _secret(text):
    kind, _, value = text.partition(":")
    if kind == "bek":
        return {"kind": "bek", "bek_path": value}
    if kind == "hex":
        return {"kind": "password", "secret_hex": value}
    if kind not in ("password", "recovery"):
        raise SystemExit("--secret takes password:, recovery:, bek: or hex:")
    return {"kind": kind, "secret": value}


def synthetic_cases(opts):
    wanted = opts.case or ["*"]
    return [c for c in corpus.synthetic()
            if any(fnmatch.fnmatchcase(c.id, "synthetic:" + w)
                   or fnmatch.fnmatchcase(c.id, w) for w in wanted)]


def real_case_id(path):
    return "image:" + lib.sha(os.path.abspath(path).encode())[:8]


def print_list():
    print("Reference readers:")
    for r in refs.REFERENCES:
        ok, why = r.available()
        print("  %-10s %-12s %-22s %s" % (
            r.facet, r.name, ",".join(r.keys), "ok" if ok else why))
    print("\nSynthetic cases:")
    for c in corpus.synthetic():
        print("  " + c.id)
    print("\nPublic images (--public):")
    for i in public.images():
        print("  %-30s %s" % (i.id, i.exercises))
    print("\nPublic artefact files (--artefacts):")
    for s in artefacts.samples():
        print("  %s" % s.id)
    print("\nCarving images (--carve):")
    for c in carving.cases():
        print("  %-30s %s" % (c.id, c.exercises))
    print("\nCarvers (--carve):")
    for c in carving.CARVERS:
        ok, why = c.available()
        print("  %-10s %s" % (c.name, "ok" if ok else why))


def report(run, baseline, redact):
    explained, unexplained, stale = lib.classify(run.diffs, baseline)
    # An entry about a case or reference this run did not compare (a run
    # over some kinds or some files only) is not stale, just not tested.
    ran = set((c[0], c[2]) for c in run.coverage
              if c[3] not in (MISSING, NO_REF, SKIPPED))
    stale = [e for e in stale if any(
        fnmatch.fnmatchcase(case, e["case"])
        and (not e.get("reference") or e["reference"] == ref)
        for case, ref in ran)]
    print("\nCoverage")
    width = max([len(c[0]) for c in run.coverage] + [10])
    for case, layer, ref, status, note in run.coverage:
        print("  %-*s  %-22s %-12s %-12s %s" % (
            width, case, layer, ref, status, note))
    print("\n%d difference(s): %d explained by the baseline, %d not"
          % (len(run.diffs), len(explained), len(unexplained)))
    for line in lib.summarise(unexplained, redact):
        print(line)
    if stale:
        print("\n%d baseline entr%s match nothing now:" % (
            len(stale), "y" if len(stale) == 1 else "ies"))
        for e in stale:
            print("    %s %s %s %s" % (e["case"], e["facet"], e["kind"],
                                       e["key"]))
    return explained, unexplained, stale


def save(run, out_dir, explained, unexplained, stale, redact):
    os.makedirs(out_dir, exist_ok=True)

    def shown(d):
        d = dict(d)
        if d["facet"] == "fs":
            d["key"] = redact.path(d["key"])
            d["detail"] = redact.text(d["detail"]) if (
                redact.enabled and d["detail"]) else d["detail"]
        return d
    name = os.path.join(out_dir, "crosscheck-%d.json" % int(time.time()))
    with open(name, "w", encoding="utf-8") as fh:
        json.dump({
            "coverage": [list(c) for c in run.coverage],
            "unexplained": [shown(d) for d in unexplained],
            "explained": [shown(d) for d in explained],
            "stale_baseline": stale,
            "names_withheld": redact.enabled}, fh, indent=2)
    print("\nSaved %s" % name)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--case", action="append", metavar="PATTERN")
    ap.add_argument("--images", nargs="+", metavar="PATH")
    ap.add_argument("--public", nargs="*", metavar="PATTERN",
                    help="the published test images of "
                    "tests/crosscheck_public.json (all, or those matching)")
    ap.add_argument("--quick", action="store_true",
                    help="with --public, leave out the images marked slow "
                    "unless a pattern names them")
    ap.add_argument("--artefacts", nargs="*", metavar="PATTERN",
                    help="the published artefact files of "
                    "tests/crosscheck_artefacts.json (all, or those whose "
                    "name or kind matches: regf, evtx, pst, prefetch, lnk, "
                    "ole2)")
    ap.add_argument("--artefact-baseline", default=ARTEFACT_BASELINE)
    ap.add_argument("--carve", nargs="*", metavar="PATTERN",
                    help="the carving images of tests/crosscheck_carve.json "
                    "(all, or those matching), carved by Strata and by "
                    "PhotoRec, Foremost and Scalpel")
    ap.add_argument("--carve-baseline", default=CARVE_BASELINE)
    ap.add_argument("--cache", default=os.path.join(
        os.path.dirname(HERE), "crosscheck-cache"),
        help="where --public keeps its downloads")
    ap.add_argument("--public-baseline", default=PUBLIC_BASELINE)
    ap.add_argument("--secret", action="append", metavar="KIND:SECRET",
                    help="for --images: unlock encrypted volumes with this "
                    "(password:..., recovery:..., bek:PATH, hex:... for a "
                    "LUKS passphrase given as bytes); may be repeated")
    ap.add_argument("--names", action="store_true",
                    help="show file and folder names of real images")
    ap.add_argument("--baseline", default=BASELINE)
    ap.add_argument("--strict", action="store_true",
                    help="also fail on baseline entries that match nothing")
    ap.add_argument("--chunks", type=int, default=None,
                    help="read at most this many 1 MiB chunks of each disk")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--hash-bytes", type=int, default=1 << 20,
                    help="content digested per file (the first N bytes)")
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(HERE), "crosscheck-out"))
    ap.add_argument("--no-save", action="store_true")
    ap.add_argument("--trace", action="store_true")
    opts = ap.parse_args(argv)

    if opts.list:
        print_list()
        return 0

    run = Run(opts)
    real = bool(opts.images)
    if sum([real, opts.public is not None, opts.artefacts is not None,
            opts.carve is not None]) > 1:
        print("--images, --public, --artefacts and --carve cannot be "
              "combined", file=sys.stderr)
        return 2
    redact = lib.Redactor(real and not opts.names)
    with tempfile.TemporaryDirectory(prefix="crosscheck-") as tmp:
        if real:
            for p in opts.images:
                if not os.path.isfile(p):
                    print("not a file: %s" % ("(withheld)" if redact.enabled
                                              else p), file=sys.stderr)
                    return 2
                cid = real_case_id(p)
                run.unlocks[cid] = [_secret(x) for x in opts.secret or ()]
                print("running %s" % cid)
                run_case(run, cid, p)
        elif opts.artefacts is not None:
            chosen = artefacts.samples(opts.artefacts)
            if not chosen:
                print("no artefact file matches", file=sys.stderr)
                return 2
            for sample in chosen:
                path = artefacts.fetch(sample, opts.cache)
                print("running %s" % sample.id)
                check_artefact(run, sample, path)
        elif opts.carve is not None:
            chosen = carving.cases(opts.carve)
            if not chosen:
                print("no carving image matches", file=sys.stderr)
                return 2
            for case in chosen:
                path = carving.raw_path(case, opts.cache)
                print("running %s" % case.id)
                check_carve(run, case, path)
        elif opts.public is not None:
            chosen = public.images(opts.public, quick=opts.quick)
            if not chosen:
                print("no public image matches", file=sys.stderr)
                return 2
            # Which Argon2 (and AES-XTS) Strata used: the sidecar, or the
            # pure-Python fallback, which the weekly run checks on purpose.
            from engine import native
            print("Strata crypto: %s" % ("native sidecar" if native.available()
                                         else "pure Python"))
            for image in chosen:
                path = public.fetch(image, opts.cache)
                run.unlocks[image.id] = public.unlocks(image, opts.cache)
                print("running %s" % image.id)
                budget = opts.chunks
                if image.chunks and (opts.chunks is None
                                     or image.chunks < opts.chunks):
                    opts.chunks = image.chunks
                try:
                    run_case(run, image.id, path)
                finally:
                    opts.chunks = budget
        else:
            for case in synthetic_cases(opts):
                print("running %s" % case.id)
                folder = os.path.join(tmp, case.id.split(":")[1])
                os.makedirs(folder)
                path = os.path.join(folder, "image" + case.suffix)
                with open(path, "wb") as fh:
                    fh.write(case.build())
                for name, data in case.companions().items():
                    with open(os.path.join(folder, name), "wb") as fh:
                        fh.write(data)
                run.unlocks[case.id] = case.unlock(folder)
                run_case(run, case.id, path)

    if real:
        baseline = []
    elif opts.artefacts is not None:
        baseline = lib.load_baseline(opts.artefact_baseline)
    elif opts.carve is not None:
        baseline = lib.load_baseline(opts.carve_baseline)
    elif opts.public is not None:
        baseline = lib.load_baseline(opts.public_baseline)
    else:
        baseline = lib.load_baseline(opts.baseline)
    explained, unexplained, stale = report(run, baseline, redact)
    if not opts.no_save:
        save(run, opts.out, explained, unexplained, stale, redact)
    failed = bool(unexplained) or (opts.strict and bool(stale))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
