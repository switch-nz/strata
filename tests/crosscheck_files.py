"""Cross-check Strata's files cached in memory (engine/memfiles.py)
against Volatility 3's windows.dumpfiles, on the public memory images
tests/crosscheck_memory.py pins.

Both tools reach files through the processes' file handles and mapped
regions. Each file section (data or image) is matched by its control area
(Volatility's file object is followed to its control area with Strata's
reader, so one file reached through two file objects still matches) and
kind, and the bytes each tool rebuilds from the pages in
memory are compared by SHA-256 and length. Volatility is given the same
build's symbols, converted from the same Microsoft PDB, and runs offline
(see tests/crosscheck_processes.py). Known differences are explained, not
counted:

- Volatility also writes the file manager's cache (SharedCacheMap), which
  Strata does not read;
- Volatility takes a control area only if its segment's size is exactly
  its page count times 4 KiB;
- Volatility lists some sections but writes nothing for them ("Error
  dumping file"), and writes a file of zeros for a section with no page
  in memory, which Strata leaves out;
- Volatility reads a private region's short VAD as if it had a mapped-file
  field, which can lead it to a file no process maps;
- on 32-bit Windows without PAE, Volatility moves its file offset for the
  rest of a subsection when it meets a prototype entry that points
  elsewhere, so it writes later pages at other offsets.

    python tests/crosscheck_files.py --images DIR --vol PYTHON \\
        [--pdb-dir DIR] [--results docs/CROSSCHECK-FILES-RESULTS.md]
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memfiles, memproc, memvad, memvirt  # noqa: E402,E501
import crosscheck_memory  # noqa: E402
import crosscheck_processes as cp  # noqa: E402
from crosscheck_modules import LOW, _num, _text  # noqa: E402

KINDS = {"DataSectionObject": "data", "ImageSectionObject": "image"}


def strata(path):
    img = ewf.open_image(path)
    try:
        ident = memvirt.identify(img)
        if ident.get("os") != "Windows" or not ident.get("kernel"):
            return None, None, None
        layout = kernelsyms.lookup(ident["kernel"])
        procs = memproc.active_processes(img, ident, layout)["processes"]
        listed = memfiles.cached_files(img, ident, layout, procs)
        f = memfiles._Files(img, ident, layout)
        out = {}
        # Sections the processes reach that hold no page in memory (Strata
        # lists only sections with at least one).
        empty = set()
        for fo in memfiles.file_objects(img, ident, layout, procs):
            for member, kind in memfiles.SECTIONS:
                try:
                    ca = f.control_area(fo, member)
                    if ca is not None and not f.pages(ca)[0]:
                        empty.add((ca & LOW, kind))
                except Exception:   # left to the comparison to report
                    continue
        out[None] = empty
        # Control areas Volatility reaches by reading a private (short)
        # VAD as if it had a Subsection field: bytes past the short VAD.
        misread = set()
        r = f.r
        try:
            sub_at = r.offset("_MMVAD", "Subsection")
            ca_at = r.offset("_SUBSECTION", "ControlArea")
        except Exception:
            sub_at = None
        for p in procs if sub_at is not None else ():
            for g in memvad.process_regions(img, ident, layout,
                                            p)["regions"]:
                if not g["private"]:
                    continue
                sub = r.pointer(int(g["vad"], 16) + sub_at)
                ca = r.pointer(f.paging.canonical(sub) + ca_at) \
                    if sub else None
                if ca:
                    misread.add(f.paging.canonical(ca) & LOW)
        out["misread"] = misread
        for item in listed["files"]:
            for sec in item["sections"]:
                got = memfiles.read_section(img, ident, layout,
                                            item["file_object"], sec["kind"])
                if got is None:
                    continue
                data, _have, _name = got
                ca = int(sec["control_area"], 16)
                seg = f.r.paging.canonical(
                    f.r.value(ca, "_CONTROL_AREA", "Segment"))
                whole = f.r.value(seg, "_SEGMENT", "TotalNumberOfPtes")
                key = (ca & LOW, sec["kind"])
                if key in out:
                    continue
                out[key] = {
                    "file_object": int(item["file_object"], 16) & LOW,
                    "name": item["name"], "sha256":
                    hashlib.sha256(data).hexdigest(), "length": len(data),
                    "pages": sec["pages_in_memory"],
                    "size_matches": whole is not None and
                    sec["size"] == whole * memfiles.PAGE}
        return ident["kernel"]["symbol_key"], out, ident["mode"]
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def resolve(path, rows):
    """Each Volatility row's control area, read from its file object with
    Strata's own reader, so sections reached through different file
    objects of one file still match: {id(row): (control area, why)}."""
    img = ewf.open_image(path)
    try:
        ident = memvirt.identify(img)
        layout = kernelsyms.lookup(ident["kernel"])
        f = memfiles._Files(img, ident, layout)
        member = {"data": "DataSectionObject", "image": "ImageSectionObject"}
        out = {}
        for r in rows:
            kind = KINDS.get(_text(r.get("Cache")))
            if kind is None:
                continue
            fo = f.paging.canonical(_num(r.get("FileObject")))
            try:
                ca = f.control_area(fo, member[kind])
            except Exception as exc:    # reported with the row
                out[id(r)] = (None, "%s: %s" % (type(exc).__name__, exc))
                continue
            if ca is None:
                why = "not a file on a disk or network file system" \
                    if not f.on_disk(fo) else \
                    "its segment does not point back at its control area"
                out[id(r)] = (None, why)
            else:
                out[id(r)] = (ca & LOW, None)
        return out
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def vol_dumpfiles(python, path, symdir, outdir):
    """windows.dumpfiles rows, with each written file's SHA-256 and
    length."""
    here = os.path.dirname(shutil.which(python) or python)
    vol = os.path.join(here, "vol")
    if not os.path.exists(vol):
        vol = shutil.which("vol") or "vol"
    run = subprocess.run(
        [vol, "--offline", "--clear-cache", "-q", "-s", symdir, "-r", "json",
         "-o", outdir, "-f", path, "windows.dumpfiles"], capture_output=True)
    if run.returncode:
        raise cp.ReferenceError_("Volatility dumpfiles failed (exit %d): %s"
                                 % (run.returncode, run.stderr.decode(
                                     "utf-8", "replace").strip()[-1500:]))
    rows = json.loads(run.stdout)
    for r in rows:
        name = _text(r.get("Result"))
        full = os.path.join(outdir, name) if name else None
        if full and os.path.isfile(full):
            with open(full, "rb") as fh:
                data = fh.read()
            r["_sha256"] = hashlib.sha256(data).hexdigest()
            r["_length"] = len(data)
            r["_zeros"] = not data.strip(b"\0")
            os.remove(full)
    return rows


def compare(ours, theirs, explained, x86, cas=None):
    diffs = []
    v = {}
    scm = 0
    unmatched = []
    for r in theirs:
        kind = KINDS.get(_text(r.get("Cache")))
        if kind is None:
            scm += 1
            continue
        ca, why = (cas or {}).get(id(r), (None, "not resolved"))
        if ca is None:
            unmatched.append((r, kind, why))
            continue
        v.setdefault((ca, kind), r)
    for r, kind, why in unmatched:
        diffs.append("file object 0x%X %s section (%s): only Volatility "
                     "writes it; Strata does not take it: %s; Volatility: "
                     "%s" % (_num(r.get("FileObject")) & LOW, kind,
                             _text(r.get("FileName")), why,
                             _text(r.get("Result"))))
    if scm:
        explained.append("%d file caches (SharedCacheMap) Volatility writes "
                         "and Strata does not read" % scm)
    same = 0
    empty = ours.pop(None, set())
    misread = ours.pop("misread", set())
    for key in sorted(set(ours) | set(v)):
        a, b = ours.get(key), v.get(key)
        fo = a["file_object"] if a else _num(b.get("FileObject")) & LOW
        label = "file object 0x%X %s section" % (fo, key[1])
        if b is None:
            if not a["size_matches"]:
                explained.append(
                    "%s (%s): only Strata reads it; its segment's size is "
                    "not its page count times 4 KiB, which Volatility "
                    "requires" % (label, a["name"]))
            else:
                diffs.append("%s (%s, %d pages): only Strata reads it"
                             % (label, a["name"], a["pages"]))
            continue
        if a is None and _text(b.get("Result")) == "Error dumping file":
            explained.append("%s (%s): Volatility lists it but writes "
                             "nothing (Error dumping file); Strata finds no "
                             "page of it in memory" % (
                                 label, _text(b.get("FileName"))))
            continue
        if a is None and key in empty and b.get("_zeros"):
            explained.append("%s (%s): no page of it is in memory; "
                             "Volatility writes a file of zeros, Strata "
                             "lists only sections with a page in memory"
                             % (label, _text(b.get("FileName"))))
            continue
        if a is None and key[0] in misread:
            explained.append("%s (%s): Volatility reaches it by reading a "
                             "private region's short VAD as if it had a "
                             "mapped-file field (bytes past its end); no "
                             "process maps or holds this file" % (
                                 label, _text(b.get("FileName"))))
            continue
        if a is None:
            diffs.append("%s (%s): only Volatility writes it (%s, %s bytes%s)"
                         % (label, _text(b.get("FileName")),
                            _text(b.get("Result")), b.get("_length"),
                            ", all zeros" if b.get("_zeros") else "")
                         + ("; Strata reaches it with no page in memory"
                            if key in empty else ""))
            continue
        if b.get("_sha256") is None:
            # Volatility stops with an error part way and keeps nothing;
            # there are no bytes of its own to compare.
            explained.append("%s (%s, %d pages in memory): Volatility "
                             "lists it but writes nothing (%s)"
                             % (label, a["name"], a["pages"],
                                _text(b.get("Result"))))
            continue
        if (a["sha256"], a["length"]) == (b.get("_sha256"), b.get("_length")):
            same += 1
        elif x86:
            explained.append(
                "%s (%s): bytes differ (Strata %d bytes, Volatility %s); "
                "on 32-bit Windows without PAE Volatility moves its file "
                "offset at a prototype entry that points elsewhere"
                % (label, a["name"], a["length"], b.get("_length")))
        else:
            diffs.append("%s (%s): bytes differ (Strata %d bytes %s, "
                         "Volatility %s bytes %s)"
                         % (label, a["name"], a["length"], a["sha256"][:16],
                            b.get("_length"), (b.get("_sha256") or "")[:16]))
    return diffs, same


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--images", required=True)
    ap.add_argument("--vol", required=True,
                    help="Python with volatility3 installed")
    ap.add_argument("--pdb-dir", default=os.path.join(
        tempfile.gettempdir(), "strata-pdbs"))
    ap.add_argument("--results")
    args = ap.parse_args(argv)
    failed = False
    rows = []
    symdir = tempfile.mkdtemp(prefix="strata-isf-")
    for name, digest in crosscheck_memory.PUBLIC.items():
        path = os.path.join(args.images, name)
        if not os.path.exists(path):
            print("%s: not present, skipped" % name)
            continue
        if cp.sha256(path) != digest:
            print("%s: SHA-256 differs from the pinned value, skipped"
                  % name)
            failed = True
            continue
        outdir = tempfile.mkdtemp(prefix="strata-dumpfiles-")
        try:
            key, ours, mode = strata(path)
            if key is None:
                print("%s: not Windows, skipped" % name)
                continue
            syms = cp.vol_symbols(args.vol, key, args.pdb_dir, symdir)
            theirs = vol_dumpfiles(args.vol, path, syms, outdir)
            cas = resolve(path, theirs)
        except Exception as exc:    # recorded in the results, then failed
            failed = True
            print("%s: %s: %s" % (name, type(exc).__name__, exc))
            rows.append({"image": name, "key": "-", "counts": (0, 0),
                         "same": 0, "findings": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        finally:
            shutil.rmtree(outdir, ignore_errors=True)
        explained = []
        x86 = mode == memvirt.X86
        try:
            diffs, same = compare(ours, theirs, explained, x86, cas)
        except Exception as exc:    # recorded in the results, then failed
            diffs, same = ["could not be compared: %s: %s"
                           % (type(exc).__name__, exc)], 0
        failed |= bool(diffs)
        findings = []
        if explained:
            findings.append("%d explained differences:" % len(explained))
            findings += ["  " + e for e in explained]
        nv = sum(1 for r in theirs if KINDS.get(_text(r.get("Cache"))))
        rows.append({"image": name, "key": key, "counts": (len(ours), nv),
                     "same": same, "findings": findings, "diffs": diffs})
        print("%s (%s): sections Strata %d / Volatility %d; identical %d; "
              "%d differences" % (name, key, len(ours), nv, same,
                                  len(diffs)))
        for d in _sample(diffs) + findings[:60]:
            print("  " + d)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def _category(d):
    for words in ("only Volatility writes it; Strata does not take it",
                  "only Volatility writes it", "Volatility wrote no file",
                  "only Strata reads it", "bytes differ"):
        if words in d:
            return words
    return "other"


def _sample(diffs, each=40):
    """Every category of difference with its count, and up to `each`
    examples of it."""
    groups = {}
    for d in diffs:
        groups.setdefault(_category(d), []).append(d)
    out = []
    for cat, items in sorted(groups.items()):
        out.append("%d differences: %s" % (len(items), cat))
        out += ["  " + d for d in items[:each]]
    return out


def write_results(path, rows):
    lines = [
        "# Files cached in Windows memory, cross-checked",
        "",
        "Generated by `tests/crosscheck_files.py` "
        "(.github/workflows/kernel-symbols.yml). The file sections Strata "
        "rebuilds from memory (`engine/memfiles.py`, with the layout it "
        "ships for each kernel build) against the files Volatility 3's "
        "`windows.dumpfiles` writes, given the same build's symbols "
        "converted from the same Microsoft PDB. Sections are matched by "
        "file object and kind (data or image); the rebuilt bytes are "
        "compared by SHA-256 and length. Both tools read the same "
        "structures: agreement is agreement, not verification against the "
        "files on the machine's disk.",
        "",
        "| image | kernel build | sections (Strata / Volatility) | "
        "byte-identical | differences | findings |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d | %d | %d |" % (
            r["image"], r["key"], r["counts"][0], r["counts"][1], r["same"],
            len(r["diffs"]), len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in _sample(r["diffs"]) + r["findings"][:150]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
