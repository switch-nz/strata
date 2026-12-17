"""Cross-check Strata's list of registry hives in memory (engine/memreg.py)
against Volatility 3's windows.registry.hivelist, on the public memory
images tests/crosscheck_memory.py pins.

Hives are matched by the address of their _CMHIVE; the name (the first of
the file path, user path and root path that is set, as both tools pick it)
is compared. Volatility is given the same build's symbols, converted from
the same Microsoft PDB, and runs offline (see
tests/crosscheck_processes.py).

    python tests/crosscheck_hives.py --images DIR --vol PYTHON \\
        [--pdb-dir DIR] [--results docs/CROSSCHECK-HIVES-RESULTS.md]
"""

import argparse
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memreg, memvirt  # noqa: E402
import crosscheck_memory  # noqa: E402
import crosscheck_processes as cp  # noqa: E402
from crosscheck_modules import LOW, _num, _text  # noqa: E402


def strata(path):
    img = ewf.open_image(path)
    try:
        ident = memvirt.identify(img)
        if ident.get("os") != "Windows" or not ident.get("kernel"):
            return None, None
        layout = kernelsyms.lookup(ident["kernel"])
        return ident["kernel"]["symbol_key"], memreg.hive_list(
            img, ident, layout)
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def compare_hives(ours, theirs, explained):
    diffs = []
    s = {int(h["cmhive"], 16) & LOW: h for h in ours}
    v = {_num(row.get("Offset")) & LOW: row for row in theirs
         if _num(row.get("Offset")) is not None}
    for key in sorted(set(s) | set(v)):
        a, b = s.get(key), v.get(key)
        label = "hive 0x%X" % key
        if b is None:
            diffs.append("%s (%r): only Strata lists it" % (label, a["name"]))
            continue
        if a is None:
            diffs.append("%s (%r): only Volatility lists it"
                         % (label, b.get("FileFullPath")))
            continue
        theirs_name = _text(b.get("FileFullPath")) or None
        if (a["name"] or None) != theirs_name:
            diffs.append("%s: name Strata %r / Volatility %r"
                         % (label, a["name"], b.get("FileFullPath")))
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
        if cp.sha256(path) != digest:
            print("%s: SHA-256 differs from the pinned value, skipped"
                  % name)
            failed = True
            continue
        try:
            key, ours = strata(path)
            if key is None:
                print("%s: not Windows, skipped" % name)
                continue
            syms = cp.vol_symbols(args.vol, key, args.pdb_dir, symdir)
            theirs = cp.vol_run(args.vol, path, syms,
                                "windows.registry.hivelist")
        except Exception as exc:    # recorded in the results, then failed
            failed = True
            print("%s: %s: %s" % (name, type(exc).__name__, exc))
            rows.append({"image": name, "key": "-", "counts": (0, 0),
                         "findings": [], "hives": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        explained = []
        diffs = compare_hives(ours["hives"], theirs, explained)
        failed |= bool(diffs)
        findings = list(ours["findings"])
        if explained:
            findings.append("%d explained differences:" % len(explained))
            findings += ["  " + e for e in explained]
        rows.append({"image": name, "key": key,
                     "counts": (len(ours["hives"]), len(theirs)),
                     "findings": findings, "diffs": diffs,
                     "hives": ours["hives"]})
        print("%s (%s): hives Strata %d / Volatility %d; %d differences"
              % (name, key, len(ours["hives"]), len(theirs), len(diffs)))
        for d in diffs + findings:
            print("  " + d)
        for h in ours["hives"]:
            print("    %s %s %s/%s pages" % (
                h["cmhive"], h["name"], h.get("pages_present"),
                h.get("pages_total")))
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def write_results(path, rows):
    lines = [
        "# Registry hives in Windows memory, cross-checked",
        "",
        "Generated by `tests/crosscheck_hives.py` "
        "(.github/workflows/kernel-symbols.yml). Strata's list of loaded "
        "registry hives (`engine/memreg.py`, with the layout it ships for "
        "each kernel build) against Volatility 3's "
        "`windows.registry.hivelist`, given the same build's symbols "
        "converted from the same Microsoft PDB. Hives are matched by the "
        "address of their hive object; the name is compared. The pages "
        "column is how much of each hive's stable storage Strata found in "
        "the captured memory (Strata's own count). Both tools walk the "
        "same list: agreement is agreement, not verification against the "
        "machine.",
        "",
        "| image | kernel build | hives (Strata / Volatility) | "
        "differences | findings |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d | %d |" % (
            r["image"], r["key"], r["counts"][0], r["counts"][1],
            len(r["diffs"]), len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in r["diffs"][:100] + r["findings"][:100]:
            lines.append("- `%s`: %s" % (r["image"], d))
    for r in rows:
        if not r["hives"]:
            continue
        lines += ["", "## `%s`" % r["image"], "",
                  "| hive | name | 4 KB pages in memory |", "|---|---|---|"]
        for h in r["hives"]:
            lines.append("| `%s` | %s | %s / %s |" % (
                h["cmhive"], (h["name"] or "").replace("|", "\\|"),
                h.get("pages_present", "-"), h.get("pages_total", "-")))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
