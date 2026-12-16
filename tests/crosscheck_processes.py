"""Strata's Windows process list (engine/memproc.py) against Volatility 3's
windows.pslist, on the public memory images.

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
        r = memproc.active_processes(img, ident, layout)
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
        subprocess.run([python, "-m", "volatility3.framework.symbols."
                        "windows.pdbconv", "-f", pdb, "-o", target],
                       check=True, stdout=subprocess.DEVNULL)
    return symdir


def vol_pslist(python, path, symdir):
    out = subprocess.run(
        [python, "-c", "from volatility3.cli import main; main()",
         "--offline", "-q", "-s", symdir, "-r", "json", "-f", path,
         "windows.pslist"], check=True, capture_output=True)
    return json.loads(out.stdout)


def seconds(t):
    """A time to the second, as text both tools can be brought to: Strata
    writes ISO 8601 with Z, Volatility its own ISO form with an offset."""
    if not t or t in ("N/A", "-"):
        return None
    return str(t).replace(" ", "T")[:19]


def compare(ours, theirs):
    diffs = []
    s = {int(p["eprocess"], 16): p for p in ours}
    v = {}
    for row in theirs:
        off = row.get("Offset(V)")
        if off is not None:
            v[int(off)] = row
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
        key, r = strata(path)
        if key is None:
            print("%s: not Windows, skipped" % name)
            continue
        vol = vol_pslist(args.vol, path,
                         vol_symbols(args.vol, key, args.pdb_dir, symdir))
        diffs = compare(r["processes"], vol)
        failed |= bool(diffs) or bool(r["findings"])
        rows.append({"image": name, "key": key,
                     "strata": len(r["processes"]), "volatility": len(vol),
                     "findings": r["findings"], "diffs": diffs})
        print("%s (%s): Strata %d, Volatility %d processes; %d differences"
              % (name, key, len(r["processes"]), len(vol), len(diffs)))
        for d in diffs[:50] + r["findings"]:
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
        "| image | kernel build | Strata | Volatility | differences | "
        "list findings |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d | %d | %d | %d |" % (
            r["image"], r["key"], r["strata"], r["volatility"],
            len(r["diffs"]), len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in r["diffs"][:100] + r["findings"]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
