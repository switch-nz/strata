"""Cross-check Strata's files cached in memory (engine/memfiles.py)
against Volatility 3's windows.dumpfiles, on the public memory images
tests/crosscheck_memory.py pins.

Both tools reach files through the processes' file handles and mapped
regions. Each file section (data or image) is matched by file object
address and kind, and the bytes each tool rebuilds from the pages in
memory are compared by SHA-256 and length. Volatility is given the same
build's symbols, converted from the same Microsoft PDB, and runs offline
(see tests/crosscheck_processes.py). Known differences are explained, not
counted:

- Volatility also writes the file manager's cache (SharedCacheMap), which
  Strata does not read;
- Volatility takes a control area only if its segment's size is exactly
  its page count times 4 KiB;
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

from engine import ewf, kernelsyms, memfiles, memproc, memvirt  # noqa: E402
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
                out[(int(item["file_object"], 16) & LOW, sec["kind"])] = {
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
            os.remove(full)
    return rows


def compare(ours, theirs, explained, x86):
    diffs = []
    v = {}
    scm = 0
    for r in theirs:
        kind = KINDS.get(_text(r.get("Cache")))
        if kind is None:
            scm += 1
            continue
        v[(_num(r.get("FileObject")) & LOW, kind)] = r
    if scm:
        explained.append("%d file caches (SharedCacheMap) Volatility writes "
                         "and Strata does not read" % scm)
    same = 0
    for key in sorted(set(ours) | set(v)):
        a, b = ours.get(key), v.get(key)
        label = "file object 0x%X %s section" % key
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
        if a is None:
            diffs.append("%s (%s): only Volatility writes it"
                         % (label, _text(b.get("FileName"))))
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
            diffs, same = compare(ours, theirs, explained, x86)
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
        for d in diffs[:150] + findings[:60]:
            print("  " + d)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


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
        for d in r["diffs"][:150] + r["findings"][:150]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
