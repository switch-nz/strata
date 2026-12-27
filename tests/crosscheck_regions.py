"""Cross-check Strata's per-process memory regions and possible injected
code (engine/memvad.py) against Volatility 3's windows.vadinfo and
windows.malfind, on the public memory images tests/crosscheck_memory.py
pins.

Regions are matched by process (PID) and start address; the end, the
pool tag, the protection, the commit charge, whether the region is
private and the mapped file's name are compared. The regions each tool
calls possible injected code are compared as sets. Volatility is given
the same build's symbols, converted from the same Microsoft PDB, and runs
offline (see tests/crosscheck_processes.py). Known differences are
explained, not counted:

- Volatility writes "N/A" where there is no file, "" where there is no
  protection;
- Volatility takes a private region for injected code only if its pool
  tag is "VadS" (Strata does not use the tag for that);
- Volatility reads the mapped-file fields of private regions too, past
  the end of their short VAD;
- for an executable, not writable region, Volatility takes bit 6 of a page
  entry as the dirty bit even when the entry is not valid (Windows keeps
  the page's protection there); Strata reads it only in valid entries.

    python tests/crosscheck_regions.py --images DIR --vol PYTHON \\
        [--pdb-dir DIR] [--results docs/CROSSCHECK-REGIONS-RESULTS.md]
"""

import argparse
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memproc, memvad, memvirt  # noqa: E402
import crosscheck_memory  # noqa: E402
import crosscheck_processes as cp  # noqa: E402
from crosscheck_modules import _num, _text  # noqa: E402


def strata(path):
    img = ewf.open_image(path)
    try:
        return _strata(img)
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def _vol_dirty(paging, start, end):
    """Whether Volatility's dirty-page test finds a "dirty" page in an
    executable, not writable region: it takes bit 6 of the last entry
    whether or not that entry is valid, and stops at the first page a
    table on the way to is not valid."""
    for va in range(start, end, memvad.PAGE):
        entry = paging.leaf_entry(va)
        if entry is None:
            return False
        if entry & 0x40:
            return True
    return False


def _strata(img):
    ident = memvirt.identify(img)
    if ident.get("os") != "Windows" or not ident.get("kernel"):
        return None, None
    layout = kernelsyms.lookup(ident["kernel"])
    procs = memproc.active_processes(img, ident, layout)["processes"]
    out = {}
    for p in procs:
        out[p["pid"]] = dict(
            memvad.process_regions(img, ident, layout, p),
            name=p["name"])
        if not p.get("dtb"):
            continue
        paging = memvirt.Paging(img, int(p["dtb"], 16), ident["mode"])
        # Executable, not writable regions Volatility's own test calls
        # written (to explain them).
        out[p["pid"]]["_vol_dirty"] = {
            int(g["start"], 16) for g in out[p["pid"]]["regions"]
            if g["protection"] in ("PAGE_EXECUTE", "PAGE_EXECUTE_READ")
            and _vol_dirty(paging, int(g["start"], 16),
                           int(g["end"], 16))}
    return ident["kernel"]["symbol_key"], out


def flat(rows):
    for r in rows:
        yield r
        for c in flat(r.get("__children") or []):
            yield c


def _file(v):
    v = _text(v)
    return None if v in (None, "", "N/A") else v


def compare_regions(ours, theirs, explained):
    """ours: {pid: process_regions() + name}; theirs: windows.vadinfo
    rows. Returns the unexplained differences."""
    diffs = []
    v = {(r.get("PID"), _num(r.get("Start VPN"))): r for r in flat(theirs)}
    s = {}
    for pid, r in ours.items():
        for g in r.get("regions", []):
            s[(pid, int(g["start"], 16))] = g
    private_files = []
    marks = 0
    for key in sorted(set(s) | set(v), key=lambda k: (k[0] or 0, k[1] or 0)):
        pid, start = key
        a, b = s.get(key), v.get(key)
        label = "PID %s region 0x%X" % (pid, start or 0)
        if b is None:
            diffs.append("%s: only Strata lists it" % label)
            continue
        if a and a["private"] and _file(b.get("File")):
            # Volatility reads the mapped-file fields of every region; a
            # private region's VAD is the short form, so what it reads is
            # whatever memory follows it.
            private_files.append(label)
        if a is None:
            why = ours.get(pid, {}).get("unavailable") or (
                "; ".join(f for f in ours.get(pid, {}).get("findings", [])
                          if "not in the captured" in f or
                          "is one of another process" in f))
            if why:
                explained.append("%s: only Volatility lists it; Strata "
                                 "says why it does not: %s" % (label, why))
            else:
                diffs.append("%s: only Volatility lists it" % label)
            continue
        checks = (
            ("end", int(a["end"], 16), _num(b.get("End VPN"))),
            ("tag", a["tag"], _text(b.get("Tag"))),
            ("protection", a["protection"] or "",
             _text(b.get("Protection")) or ""),
            ("commit charge", a["commit"], _num(b.get("CommitCharge"))),
            ("private", a["private"],
             None if b.get("PrivateMemory") is None
             else bool(_num(b.get("PrivateMemory")))),
            # A file object without a name: "" here, nothing there.
            ("file", a["file"] or None, None if a["private"]
             else _file(b.get("File"))),
        )
        for what, mine, its in checks:
            if what == "commit charge" and mine is None and its and \
                    its > (int(a["end"], 16) + 1 - start) >> 12:
                marks += 1
            elif mine != its:
                diffs.append("%s: %s Strata %r / Volatility %r"
                             % (label, what, mine, its))
    if marks:
        explained.append(
            "%d regions whose commit charge is more than all their pages, a "
            "mark of the kernel's own: Volatility gives the number, Strata "
            "gives none" % marks)
    if private_files:
        explained.append(
            "%d private regions where Volatility shows a file name (%s): "
            "a private region maps no file; Volatility reads the file "
            "fields of the longer VAD form past the end of the short one"
            % (len(private_files), ", ".join(private_files[:20])))
    return diffs


def compare_injected(ours, theirs, explained):
    """The regions each tool calls possible injected code."""
    diffs = []
    v = {(r.get("PID"), _num(r.get("Start VPN"))): r for r in flat(theirs)}
    s = {}
    for pid, r in ours.items():
        for g in r.get("suspicious", []):
            s[(pid, int(g["start"], 16))] = g
    for key in sorted(set(s) | set(v), key=lambda k: (k[0] or 0, k[1] or 0)):
        pid, start = key
        a, b = s.get(key), v.get(key)
        label = "PID %s region 0x%X" % (pid, start or 0)
        if b is None:
            if a["private"] and a["tag"] != "VadS":
                explained.append(
                    "%s (%s, private, tag %r): Strata lists it as possible "
                    "injected code; Volatility only takes private regions "
                    "tagged 'VadS'" % (label, a["protection"], a["tag"]))
            else:
                diffs.append("%s (%s): only Strata calls it possible "
                             "injected code" % (label, a["protection"]))
            continue
        if a is None:
            if start in ours.get(pid, {}).get("_vol_dirty", ()):
                explained.append(
                    "%s (%s): only Volatility calls it possible injected "
                    "code; it takes bit 6 of a page entry that is not "
                    "valid as the dirty bit, where Windows keeps the page's "
                    "protection; no valid page of it is dirty"
                    % (label, b.get("Protection")))
            else:
                diffs.append("%s (%s): only Volatility calls it possible "
                             "injected code" % (label, b.get("Protection")))
            continue
        if int(a["end"], 16) != _num(b.get("End VPN")):
            diffs.append("%s: end Strata %s / Volatility %s"
                         % (label, a["end"], b.get("End VPN")))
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
            vads = cp.vol_run(args.vol, path, syms, "windows.vadinfo")
            mal = cp.vol_run(args.vol, path, syms, "windows.malfind")
        except Exception as exc:    # recorded in the results, then failed
            failed = True
            print("%s: %s: %s" % (name, type(exc).__name__, exc))
            rows.append({"image": name, "key": "-", "counts": (0, 0),
                         "injected": (0, 0), "findings": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        explained = []
        try:
            diffs = compare_regions(ours, vads, explained)
            diffs += compare_injected(ours, mal, explained)
        except Exception as exc:    # recorded in the results, then failed
            diffs = ["could not be compared: %s: %s"
                     % (type(exc).__name__, exc)]
        failed |= bool(diffs)
        findings = []
        for pid, r in sorted(ours.items(), key=lambda kv: kv[0] or 0):
            for f in r.get("findings", []):
                findings.append("PID %s (%s): %s" % (pid, r["name"], f))
        if explained:
            findings.append("%d explained differences:" % len(explained))
            findings += ["  " + e for e in explained]
        count = sum(len(r.get("regions", [])) for r in ours.values())
        injected = sum(len(r.get("suspicious", [])) for r in ours.values())
        nvads = sum(1 for _r in flat(vads))
        nmal = sum(1 for _r in flat(mal))
        rows.append({"image": name, "key": key,
                     "counts": (count, nvads), "injected": (injected, nmal),
                     "findings": findings, "diffs": diffs})
        print("%s (%s): regions Strata %d / Volatility %d; possible "
              "injected code Strata %d / Volatility %d; %d differences"
              % (name, key, count, nvads, injected, nmal, len(diffs)))
        if vads:
            print("  first Volatility vadinfo row: %r" % (vads[0],))
        for d in diffs[:150] + findings[:80]:
            print("  " + d)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def write_results(path, rows):
    lines = [
        "# Windows process memory regions and possible injected code, "
        "cross-checked",
        "",
        "Generated by `tests/crosscheck_regions.py` "
        "(.github/workflows/kernel-symbols.yml). Strata's per-process "
        "memory regions (`engine/memvad.py`, with the layout it ships for "
        "each kernel build) against Volatility 3's `windows.vadinfo`, and "
        "the regions Strata lists as possible injected code against "
        "`windows.malfind`, given the same build's symbols converted from "
        "the same Microsoft PDB. Regions are matched by process and start "
        "address; end, pool tag, protection, commit charge, private or "
        "not and the mapped file are compared. Both tools read the same "
        "trees: agreement is agreement, not verification against the "
        "machine.",
        "",
        "| image | kernel build | regions (Strata / Volatility) | "
        "possible injected code (Strata / Volatility) | differences | "
        "findings |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d / %d | %d | %d |" % (
            r["image"], r["key"], r["counts"][0], r["counts"][1],
            r["injected"][0], r["injected"][1], len(r["diffs"]),
            len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in r["diffs"][:150] + r["findings"][:150]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
