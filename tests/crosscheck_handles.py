"""Cross-check Strata's per-process handle lists (engine/memhandle.py)
against Volatility 3's windows.handles, on the public memory images
tests/crosscheck_memory.py pins.

Handles are matched by process (PID) and handle value; the object's
address, type, granted access and name are compared. Volatility is given
the same build's symbols, converted from the same Microsoft PDB, and runs
offline (see tests/crosscheck_processes.py). Known differences are
explained, not counted:

- a process is "name (PID n)" in Strata, "name Pid n" in Volatility; a
  thread "TID t in PID p" and "Tid t Pid p";
- a registry key is its whole path in Strata (\\REGISTRY\\MACHINE\\...);
  Volatility leaves out the root's own name and the leading backslash;
- a name with more after a NUL inside its recorded length: Volatility
  stops at the NUL;
- Windows 10 scrambles an object's type byte; Volatility skips a handle
  whose byte is 0 as stored, before the scrambling is undone;
- entries Strata lists with a note (object not captured, or not an object
  of any of the kernel's types) that Volatility leaves out.

    python tests/crosscheck_handles.py --images DIR --vol PYTHON \\
        [--pdb-dir DIR] [--results docs/CROSSCHECK-HANDLES-RESULTS.md]
"""

import argparse
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memhandle, memproc, memvirt  # noqa: E402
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
        procs = memproc.active_processes(img, ident, layout)["processes"]
        paging = memvirt.Paging(img, int(ident["dtb"], 16), ident["mode"])
        r = memproc._Reader(paging, layout)
        out = {}
        for p in procs:
            out[p["pid"]] = dict(
                memhandle.process_handles(img, ident, layout, p),
                name=p["name"])
            # The type byte as stored, before Windows 10's scrambling is
            # undone (Volatility skips a handle whose stored byte is 0).
            for h in out[p["pid"]]["handles"]:
                h["_stored_index"] = r.value(
                    int(h["header"], 16), "_OBJECT_HEADER", "TypeIndex")
        return ident["kernel"]["symbol_key"], out
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def vol_name(kind, name):
    """Strata's name as Volatility writes it, for the explained forms."""
    if name is None:
        return None
    if kind == "Process":
        m = re.fullmatch(r"(.*) \(PID (\d+)\)", name, re.S)
        if m:
            return "%s Pid %s" % m.groups()
    if kind == "Thread":
        m = re.fullmatch(r"TID (\d+) in PID (\d+)", name)
        if m:
            return "Tid %s Pid %s" % m.groups()
    if kind == "Key" and name.startswith("\\"):
        parts = name[1:].split("\\")
        return "\\".join(parts[1:])
    return name


def compare_handles(ours, theirs, explained):
    """ours: {pid: process_handles() + name}; theirs: windows.handles
    rows. Returns the unexplained differences."""
    diffs = []
    v = {}
    for row in theirs:
        v[(row.get("PID"), _num(row.get("HandleValue")))] = row
    s = {}
    for pid, r in ours.items():
        for h in r.get("handles", []):
            s[(pid, h["handle"])] = h
    renamed = 0
    for key in sorted(set(s) | set(v), key=lambda k: (k[0] or 0, k[1])):
        pid, value = key
        a, b = s.get(key), v.get(key)
        label = "PID %s handle 0x%X" % (pid, value)
        if b is None:
            if a.get("note"):
                explained.append("%s: only Strata lists it (%s)"
                                 % (label, a["note"]))
            elif a.get("_stored_index") == 0 and a.get("type"):
                explained.append(
                    "%s (%s %r): only Strata lists it; its type byte is "
                    "stored as 0 before Windows 10's scrambling is undone, "
                    "and Volatility skips a handle whose stored byte is 0"
                    % (label, a["type"], a.get("name")))
            elif a.get("type") == "Key" and a.get("name") is None:
                explained.append("%s: only Strata lists it, as a registry "
                                 "key whose name cannot be read; Volatility "
                                 "leaves such a handle out" % label)
            else:
                diffs.append("%s (%s %r): only Strata lists it"
                             % (label, a.get("type"), a.get("name")))
            continue
        if a is None:
            if ours.get(pid, {}).get("unavailable") or any(
                    "not in the captured" in f
                    for f in ours.get(pid, {}).get("findings", [])):
                explained.append(
                    "%s (%s): only Volatility lists it; Strata does not "
                    "read that part of the table and says why: %s"
                    % (label, b.get("Type"),
                       ours[pid].get("unavailable") or "a table page is "
                       "not in the captured memory"))
            else:
                diffs.append("%s (%s %r): only Volatility lists it"
                             % (label, b.get("Type"), b.get("Name")))
            continue
        if a.get("object") and _num(b.get("Offset")) is not None and \
                int(a["object"], 16) & LOW != _num(b.get("Offset")) & LOW:
            diffs.append("%s: object Strata %s / Volatility %s"
                         % (label, a["object"], b.get("Offset")))
        if a.get("type") != _text(b.get("Type")):
            diffs.append("%s: type Strata %r / Volatility %r"
                         % (label, a.get("type"), b.get("Type")))
        if a.get("access") != _num(b.get("GrantedAccess")):
            diffs.append("%s: access Strata %s / Volatility %s"
                         % (label, a.get("access"), b.get("GrantedAccess")))
        theirs_name = _text(b.get("Name")) or None
        ours_name = vol_name(a.get("type"), a.get("name")) or None
        if ours_name != theirs_name and ours_name and theirs_name and \
                "\0" in ours_name and \
                ours_name.split("\0", 1)[0] == theirs_name:
            explained.append(
                "%s (%s): name %r carries more after a NUL inside its "
                "recorded length; Volatility stops at the NUL"
                % (label, a.get("type"), a.get("name")))
        elif ours_name is None and a.get("note"):
            explained.append("%s (%s): name Volatility %r; Strata: %s" % (
                label, a.get("type"), b.get("Name"), a["note"]))
        elif ours_name != theirs_name:
            diffs.append("%s (%s): name Strata %r / Volatility %r"
                         % (label, a.get("type"), a.get("name"),
                            b.get("Name")))
        elif a.get("name") != theirs_name:
            renamed += 1
    if renamed:
        explained.append(
            "%d process, thread or registry key names written in each "
            "tool's own form (same name)" % renamed)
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
            theirs = cp.vol_run(args.vol, path, syms, "windows.handles")
        except Exception as exc:    # recorded in the results, then failed
            failed = True
            print("%s: %s: %s" % (name, type(exc).__name__, exc))
            rows.append({"image": name, "key": "-", "counts": (0, 0),
                         "unavailable": 0, "findings": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        explained = []
        diffs = compare_handles(ours, theirs, explained)
        failed |= bool(diffs)
        findings = []
        for pid, r in sorted(ours.items(), key=lambda kv: kv[0] or 0):
            for f in r.get("findings", []):
                findings.append("PID %s (%s): %s" % (pid, r["name"], f))
        if explained:
            findings.append("%d explained differences:" % len(explained))
            findings += ["  " + e for e in explained]
        unavailable = sum(1 for r in ours.values() if r.get("unavailable"))
        count = sum(len(r.get("handles", [])) for r in ours.values())
        rows.append({"image": name, "key": key,
                     "counts": (count, len(theirs)),
                     "unavailable": unavailable,
                     "findings": findings, "diffs": diffs})
        print("%s (%s): handles Strata %d / Volatility %d; %d differences"
              % (name, key, count, len(theirs), len(diffs)))
        for d in diffs[:80] + findings[:80]:
            print("  " + d)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def write_results(path, rows):
    lines = [
        "# Windows process handles, cross-checked",
        "",
        "Generated by `tests/crosscheck_handles.py` "
        "(.github/workflows/kernel-symbols.yml). Strata's per-process "
        "handle lists (`engine/memhandle.py`, with the layout it ships for "
        "each kernel build) against Volatility 3's `windows.handles`, "
        "given the same build's symbols converted from the same Microsoft "
        "PDB. Handles are matched by process and handle value; the "
        "object's address, type, granted access and name are compared. "
        "Both tools read the same tables: agreement is agreement, not "
        "verification against the machine.",
        "",
        "| image | kernel build | handles (Strata / Volatility) | "
        "processes with no handle table in memory | differences | "
        "findings |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d | %d | %d |" % (
            r["image"], r["key"], r["counts"][0], r["counts"][1],
            r["unavailable"], len(r["diffs"]), len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in r["diffs"][:100] + r["findings"][:200]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
