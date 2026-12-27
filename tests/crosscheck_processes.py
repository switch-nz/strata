"""Strata's Windows process list and pool scan (engine/memproc.py) against
Volatility 3's windows.pslist and windows.psscan, on the public memory
images.

    python tests/crosscheck_processes.py --images DIR --vol PYTHON
                                         [--pdb-dir DIR] [--results FILE]

The images are the public Windows ones in tests/crosscheck_memory.py
(PUBLIC, with their SHA-256; download locations in that script). Strata
reads each with the layout it ships for that kernel build. Volatility is
given the same build's symbols, converted from the same Microsoft PDB by
its own pdbconv (fetched as tests/kernel_table.py does), and runs offline.

Processes are matched by the address of their EPROCESS. For each, the PID,
parent PID, name, thread count and creation and exit times are compared;
a process only one tool lists fails the run (exit 1). Both tools walk the
same kernel list, so this checks Strata's reading of it, not whether the
list is complete: agreement is agreement, not verification against the
machine.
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

from engine import ewf, kernelsyms, memproc, memvirt  # noqa: E402
import crosscheck_memory  # noqa: E402
import kernel_table  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(8 << 20), b""):
            h.update(block)
    return h.hexdigest()


def strata(path):
    img = ewf.open_image(path)
    try:
        ident = memvirt.identify(img)
        if ident.get("os") != "Windows" or not ident.get("kernel"):
            return None, None
        layout = kernelsyms.lookup(ident["kernel"])
        r = memproc.processes(img, ident, layout)
        return ident["kernel"]["symbol_key"], r
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def vol_symbols(python, key, pdb_dir, symdir):
    """Volatility's own symbol file for this build, from Microsoft's PDB,
    where its offline lookup finds it."""
    name, ident = key.split("/")
    target = os.path.join(symdir, "windows", name, ident + ".json")
    if not os.path.exists(target):
        os.makedirs(os.path.dirname(target), exist_ok=True)
        pdb = kernel_table.fetch(key, pdb_dir)
        # -p names the database: older PDBs (XP, Vista) carry no IPI
        # stream, so pdbconv would otherwise record "unknown.pdb" and
        # Volatility's offline lookup by name, GUID and age misses it.
        subprocess.run([python, "-m", "volatility3.framework.symbols."
                        "windows.pdbconv", "-f", pdb, "-p", name,
                        "-o", target],
                       check=True, stdout=subprocess.DEVNULL)
        with open(target) as f:
            pdb_meta = json.load(f)["metadata"]["windows"]["pdb"]
        got = "%s/%s%X" % (pdb_meta["database"].lower(),
                           pdb_meta["GUID"].replace("-", "").upper(),
                           pdb_meta["age"])
        if got != key.lower().split("/")[0] + "/" + ident.upper():
            raise ReferenceError_("converted symbols are for %s, not %s"
                                  % (got, key))
    return symdir


class ReferenceError_(Exception):
    pass


def vol_run(python, path, symdir, plugin, *extra):
    # Volatility's own command line script, beside that Python (run
    # through "python -c" its option parser misreads the arguments).
    here = os.path.dirname(shutil.which(python) or python)
    vol = os.path.join(here, "vol")
    if not os.path.exists(vol):
        vol = shutil.which("vol") or "vol"
    out = subprocess.run(
        # --clear-cache: Volatility indexes the symbol folder once and
        # keeps the index, which would miss builds converted after it.
        [vol, "--offline", "--clear-cache", "-q", "-s", symdir, "-r",
         "json", "-f", crosscheck_memory.for_reference(path), plugin]
        + list(extra), capture_output=True)
    if out.returncode:
        raise ReferenceError_("Volatility %s failed (exit %d): %s" % (
            plugin, out.returncode,
            out.stderr.decode("utf-8", "replace").strip()[-1500:]))
    return json.loads(out.stdout)


def vol_scan(python, path, symdir):
    """windows.psscan rows keyed by physical offset (Offset(P)).

    Before Windows 10 Volatility scans the physical layer itself, so its
    objects already carry physical offsets; there its --physical option
    looks that physical offset up again as a kernel address and stops at
    a page fault. When that happens, the plain run's offsets are the
    physical ones."""
    try:
        return vol_run(python, path, symdir, "windows.psscan", "--physical")
    except ReferenceError_ as exc:
        if "unable to read a requested page" not in str(exc):
            raise
    rows = vol_run(python, path, symdir, "windows.psscan")
    for row in rows:
        row["Offset(P)"] = row.pop("Offset(V)", None)
    return rows


def compare_scan(ours, theirs, notes):
    """Pool scan results by the physical address of the object (psscan
    run with --physical names its column Offset(P))."""
    s = {int(p["physical"], 16): p for p in ours if p.get("in_scan")}
    v = {int(row["Offset(P)"]): row for row in theirs
         if row.get("Offset(P)") is not None}
    diffs = []
    for pa in sorted(set(s) | set(v)):
        if pa not in v:
            if s[pa].get("freed") and s[pa].get("exited"):
                # Explained: in a freed pool block the allocator's free
                # list overwrites the start of the block, where the object
                # header sits; Volatility checks that header (its
                # PointerCount) and drops the object, Strata checks the
                # process body only. Reported, not counted.
                notes.append("scan 0x%X %s (PID %s): only Strata finds it, "
                             "an exited process in a freed pool block "
                             "whose object header the free list has "
                             "overwritten" % (pa, s[pa]["name"],
                                              s[pa]["pid"]))
                continue
            if s[pa].get("copy_of_listed"):
                # Explained: a page the kernel's address space no longer
                # has. Since Windows 10 Volatility scans only that.
                notes.append("scan 0x%X %s (PID %s): only Strata finds it, a "
                             "copy of a process on the list" % (
                                 pa, s[pa]["name"], s[pa]["pid"]))
                continue
            diffs.append("scan 0x%X %s (PID %s): only Strata finds it" % (
                pa, s[pa]["name"], s[pa]["pid"]))
        elif pa not in s:
            diffs.append("scan 0x%X %s (PID %s): only Volatility finds it"
                         % (pa, v[pa].get("ImageFileName"),
                            v[pa].get("PID")))
        elif s[pa]["pid"] != v[pa].get("PID") or \
                s[pa]["name"] != v[pa].get("ImageFileName"):
            diffs.append("scan 0x%X: %s %s vs %s %s" % (
                pa, s[pa]["pid"], s[pa]["name"], v[pa].get("PID"),
                v[pa].get("ImageFileName")))
    return diffs


def seconds(t):
    """A time to the second, as text both tools can be brought to: Strata
    writes ISO 8601 with Z, Volatility its own ISO form with an offset."""
    if not t or t in ("N/A", "-"):
        return None
    return str(t).replace(" ", "T")[:19]


def compare(ours, theirs):
    diffs = []
    # Volatility gives a 64-bit kernel address without its sign extension
    # (0x840F65D02080 for 0xFFFF840F65D02080): compare the low 48 bits.
    low = (1 << 48) - 1
    s = {int(p["eprocess"], 16) & low: p for p in ours}
    v = {}
    for row in theirs:
        off = row.get("Offset(V)")
        if off is not None:
            v[int(off) & low] = row
    for va in sorted(set(s) | set(v)):
        if va not in v:
            diffs.append("0x%X %s: only Strata lists it" % (va,
                                                              s[va]["name"]))
            continue
        if va not in s:
            diffs.append("0x%X %s: only Volatility lists it" % (
                va, v[va].get("ImageFileName")))
            continue
        a, b = s[va], v[va]
        for ours_key, vol_key, norm in (
                ("pid", "PID", int), ("ppid", "PPID", int),
                ("name", "ImageFileName", str),
                ("threads", "Threads", int),
                ("created", "CreateTime", seconds),
                ("exited", "ExitTime", seconds)):
            x, y = a.get(ours_key), b.get(vol_key)
            if norm is seconds:
                x, y = seconds(x), seconds(y)
            elif y is not None:
                try:
                    y = norm(y)
                except (TypeError, ValueError):
                    pass
            if x != y:
                diffs.append("0x%X %s: %s %r vs %r" % (
                    va, a["name"], ours_key, x, y))
    return diffs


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
        if sha256(path) != digest:
            print("%s: SHA-256 differs from the pinned value, skipped"
                  % name)
            failed = True
            continue
        try:
            key, r = strata(path)
            if key is None:
                print("%s: not Windows, skipped" % name)
                continue
            syms = vol_symbols(args.vol, key, args.pdb_dir, symdir)
            vol = vol_run(args.vol, path, syms, "windows.pslist")
            vscan = vol_scan(args.vol, path, syms)
        except Exception as exc:    # recorded in the results, then failed
            failed = True
            print("%s: %s: %s" % (name, type(exc).__name__, exc))
            rows.append({"image": name, "key": "-", "strata": 0,
                         "volatility": 0, "strata_scan": 0,
                         "volatility_scan": 0, "findings": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        listed = [p for p in r["processes"] if p["on_list"]]
        diffs = compare(listed, vol)
        notes = []
        sdiffs = compare_scan(r["processes"], vscan, notes)
        failed |= bool(diffs) or bool(sdiffs)
        rows.append({"image": name, "key": key,
                     "strata": len(listed), "volatility": len(vol),
                     "strata_scan": r["scanned"],
                     "volatility_scan": len(vscan),
                     "findings": notes + r["findings"],
                     "diffs": diffs + sdiffs})
        print("%s (%s): list Strata %d / Volatility %d, scan Strata %d / "
              "Volatility %d; %d differences" % (
                  name, key, len(listed), len(vol), r["scanned"],
                  len(vscan), len(diffs) + len(sdiffs)))
        for d in (diffs + sdiffs)[:80] + r["findings"]:
            print("  " + d)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def write_results(path, rows):
    lines = [
        "# Windows process list, cross-checked",
        "",
        "Generated by `tests/crosscheck_processes.py` "
        "(.github/workflows/kernel-symbols.yml). Strata's active process "
        "list (`engine/memproc.py`, with the layout it ships for each "
        "kernel build) against Volatility 3's `windows.pslist`, given the "
        "same build's symbols converted from the same Microsoft PDB. "
        "Processes are matched by the address of their EPROCESS; PID, "
        "parent PID, name, thread count and creation and exit times (to "
        "the second) are compared. Both tools walk the same kernel list: "
        "agreement is agreement, not verification against the machine.",
        "",
        "| image | kernel build | active list (Strata / Volatility) | "
        "pool scan (Strata / Volatility) | differences | findings |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d / %d | %d | %d |" % (
            r["image"], r["key"], r["strata"], r["volatility"],
            r["strata_scan"], r["volatility_scan"],
            len(r["diffs"]), len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in r["diffs"][:100] + r["findings"]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
