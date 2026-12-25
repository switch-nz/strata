"""Cross-check Strata's Windows module lists (engine/memmod.py) against
Volatility 3's windows.modules and windows.dlllist, on the public memory
images tests/crosscheck_memory.py pins.

Kernel modules are matched by the address of their loader entry; base,
size, name and path are compared. DLLs are matched by process (PID) and
base address; size, name and path are compared. Volatility is given the
same build's symbols, converted from the same Microsoft PDB, and runs
offline (see tests/crosscheck_processes.py).

    python tests/crosscheck_modules.py --images DIR --vol PYTHON \\
        [--pdb-dir DIR] [--results docs/CROSSCHECK-MODULES-RESULTS.md]
"""

import argparse
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memmod, memproc, memvirt  # noqa: E402
import crosscheck_memory  # noqa: E402
import crosscheck_processes as cp  # noqa: E402

# Volatility gives 64-bit kernel addresses without their sign extension:
# compare the low 48 bits.
LOW = (1 << 48) - 1


def strata(path):
    img = ewf.open_image(path)
    try:
        ident = memvirt.identify(img)
        if ident.get("os") != "Windows" or not ident.get("kernel"):
            return None, None, None
        layout = kernelsyms.lookup(ident["kernel"])
        mods = memmod.kernel_modules(img, ident, layout)
        procs = memproc.active_processes(img, ident, layout)["processes"]
        dlls = {}
        for p in procs:
            dlls[p["pid"]] = dict(memmod.process_dlls(img, ident, layout, p),
                                  name=p["name"], wow64=p.get("wow64"),
                                  parameters=memmod.process_parameters(
                                      img, ident, layout, p),
                                  environment=memmod.process_environment(
                                      img, ident, layout, p))
        return ident["kernel"]["symbol_key"], mods, dlls
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def _num(v):
    if v is None:
        return None
    if isinstance(v, str):
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    return int(v)


def _text(v):
    # Volatility writes a value it could not read as null (or a marker).
    if v is None or not isinstance(v, str) or v in ("N/A", "-"):
        return None
    return v


def compare_fields(label, ours, theirs, diffs):
    for key, vol_key, norm in (("base", "Base", _num),
                               ("size", "Size", _num),
                               ("name", "Name", _text),
                               ("path", "Path", _text)):
        x, y = ours.get(key), theirs.get(vol_key)
        x, y = norm(x), norm(y)
        if key == "base" and x is not None and y is not None:
            x, y = x & LOW, y & LOW
        if x != y:
            diffs.append("%s: %s %r vs %r" % (label, key, x, y))


def compare_modules(ours, theirs):
    diffs = []
    s = {int(m["entry"], 16) & LOW: m for m in ours}
    v = {_num(row["Offset"]) & LOW: row for row in theirs
         if row.get("Offset") is not None}
    for at in sorted(set(s) | set(v)):
        if at not in v:
            diffs.append("module 0x%X %s: only Strata lists it"
                         % (at, s[at]["name"]))
        elif at not in s:
            diffs.append("module 0x%X %s: only Volatility lists it"
                         % (at, v[at].get("Name")))
        else:
            compare_fields("module 0x%X %s" % (at, s[at]["name"]),
                           s[at], v[at], diffs)
    return diffs


def compare_dlls(ours, theirs, explained):
    """ours: {pid: process_dlls() result}; theirs: dlllist rows. Explained
    differences go to `explained`, the rest are returned."""
    diffs = []
    v = {}
    for row in theirs:
        if row.get("Base") is None:
            continue
        v.setdefault(row.get("PID"), {})[_num(row["Base"]) & LOW] = row
    for pid in sorted(set(ours) | set(v), key=lambda x: x or 0):
        mine = {_num(d["base"]) & LOW: d
                for d in (ours.get(pid) or {}).get("dlls", [])
                if d.get("base")}
        vol = v.get(pid, {})
        name = (ours.get(pid) or {}).get("name")
        for base in sorted(set(mine) | set(vol)):
            label = "PID %s %s DLL at 0x%X" % (pid, name, base)
            if base not in vol:
                if mine[base].get("reached") == "backward":
                    # Explained: where a loader list breaks (a page not
                    # captured), Strata walks the rest backward from the
                    # head; Volatility stops at the break.
                    explained.append(
                        "%s %s: only Strata lists it, reached walking "
                        "backward past a break in the list" % (
                            label, mine[base]["name"]))
                    continue
                diffs.append("%s %s: only Strata lists it"
                             % (label, mine[base]["name"]))
            elif base not in mine:
                if (ours.get(pid) or {}).get("wow64") and base < 1 << 32:
                    # Known limit: a WOW64 process's 32-bit loader list,
                    # which Volatility reads with its own generic 32-bit
                    # structures; Strata says it does not list it.
                    explained.append(
                        "%s %s: only Volatility lists it, from the 32-bit "
                        "loader list of a WOW64 process (not read by "
                        "Strata, which says so)" % (
                            label, vol[base].get("Name")))
                    continue
                diffs.append("%s %s: only Volatility lists it"
                             % (label, vol[base].get("Name")))
            else:
                before = len(diffs)
                compare_fields(label, mine[base], vol[base], diffs)
                if mine[base].get("other_data") and all(
                        " name None vs " in d or " path None vs " in d
                        for d in diffs[before:]):
                    explained.append("%s: Volatility shows as its name what "
                                     "the memory holds now, which is no "
                                     "name; Strata says so" % label)
                    del diffs[before:]
                elif _text(vol[base].get("Name")) is None and \
                        _text(vol[base].get("Path")) is None and \
                        mine[base].get("name") and mine[base].get("path") \
                        and mine[base]["path"].lower().endswith(
                            "\\" + mine[base]["name"].lower()) and \
                        len(diffs) == before + 2:
                    explained.append("%s: only Strata could read its name "
                                     "and path, which agree" % label)
                    del diffs[before:]
                if mine[base].get("name") is None and \
                        _text(vol[base].get("Name")) is None and \
                        _text(vol[base].get("Path")) is None and \
                        len(diffs) == before + 1 and " path " in diffs[-1]:
                    # Explained: when a DLL's short name cannot be read,
                    # Volatility does not read its full path either (it
                    # assumes both are unreadable); Strata reads each.
                    explained.append(diffs.pop() + " (Volatility leaves "
                                     "the path out when the name is "
                                     "unreadable)")
    return diffs


def _vol_args(v):
    # Volatility writes why it could not read a command line in its place.
    v = _text(v)
    if v is None or v.startswith(("Required memory at ", "Process ")):
        return None
    return v


def _refused(process, what):
    return "holds other data" in (((process or {}).get(what) or {})
                                  .get("unavailable") or "")


def compare_cmdlines(ours, theirs, explained):
    """Command lines by PID: ours from process_parameters(), theirs from
    windows.cmdline. Where only one tool could read it, that is noted, not
    counted: which pages each reaches is compared by the DLL lists."""
    diffs = []
    v = {row.get("PID"): _vol_args(row.get("Args")) for row in theirs}
    for pid in sorted(set(ours) | set(v), key=lambda x: x or 0):
        mine = ((ours.get(pid) or {}).get("parameters") or {}).get(
            "command_line")
        vol = v.get(pid)
        if mine == vol:
            continue
        label = "PID %s %s command line" % (pid, (ours.get(pid) or {})
                                            .get("name"))
        if mine and vol and mine.split("\0", 1)[0] == vol:
            # Explained: the string's recorded length runs past a NUL (as
            # with taskeng.exe or audiodg.exe arguments); Volatility stops
            # at the NUL, Strata keeps all the recorded length holds.
            explained.append("%s: Volatility stops at a NUL inside the "
                             "recorded length; Strata keeps the rest (%r)"
                             % (label, mine))
            continue
        if vol and mine is None and _refused(ours.get(pid), "parameters"):
            # Not a page only one tool reaches: Strata had it and took it
            # for something else.
            diffs.append("%s: Strata says it is other data, Volatility "
                         "reads %r" % (label, vol))
            continue
        if mine is None or vol is None:
            explained.append("%s: only %s could read it" % (
                label, "Strata" if vol is None else "Volatility"))
            continue
        diffs.append("%s: %r vs %r" % (label, mine, vol))
    return diffs


def compare_environments(ours, theirs, explained):
    """Environment variables by PID, as (name, value) lists: ours from
    process_environment(), theirs from windows.envars."""
    diffs = []
    v = {}
    for row in theirs:
        v.setdefault(row.get("PID"), []).append(
            (row.get("Variable"), row.get("Value")))
    for pid in sorted(set(ours) | set(v), key=lambda x: x or 0):
        env = (ours.get(pid) or {}).get("environment") or {}
        mine = [tuple(x) for x in env.get("variables") or []]
        vol = v.get(pid, [])
        if mine == vol:
            continue
        label = "PID %s %s environment" % (pid, (ours.get(pid) or {})
                                           .get("name"))
        if vol and _refused(ours.get(pid), "environment"):
            diffs.append("%s: Strata says it is other data, Volatility "
                         "reads %d variables" % (label, len(vol)))
            continue
        notes = []
        # Volatility leaves out a variable whose name starts with "=" (the
        # per-drive current directories) and one with an empty value.
        shown = [x for x in mine if not x[0].startswith("=") and x[1]]
        if len(shown) != len(mine):
            notes.append("leaves out %d variables named with a leading "
                         "\"=\" or with no value" % (len(mine) - len(shown)))
        # An entry with no "=" (text past the block's end, or a damaged
        # entry) Volatility reports as its text less the last character
        # "=" the whole text; Strata lists it with no value.
        odd = [x for x in vol if x[0] and x[1] and x[1][:-1] == x[0] and
               "=" not in x[1]]
        if odd:
            vol = [x for x in vol if x not in odd]
            notes.append("reports %d entries with no \"=\" as name/value "
                         "pairs made from the same text" % len(odd))
        if not env.get("size_recorded") and len(vol) < len(shown) and \
                shown[:len(vol)] == vol:
            # XP records no block size; Volatility reads only as many bytes
            # as the process parameters' own length.
            notes.append("reads only the first %d of %d variables (XP "
                         "records no block size; it reads the parameters' "
                         "length)" % (len(vol), len(shown)))
            vol = shown
        if len(vol) > len(shown) and vol[:len(shown)] == shown:
            # Volatility splits a fixed number of bytes (EnvironmentSize, or
            # on XP the parameters' length); the block ends earlier, at its
            # empty string, and what follows is stale.
            notes.append("reads past the block's end (its empty string) "
                         "and lists %d stale fragments from the bytes "
                         "after it" % (len(vol) - len(shown)))
            vol = shown
        if shown == vol:
            explained.append("%s: Volatility %s" % (label, "; ".join(notes)))
            continue
        if not mine or not vol:
            explained.append("%s: only %s could read it (%d variables)" % (
                label, "Strata" if mine else "Volatility",
                len(mine or vol)))
            continue
        a, b = set(shown), set(vol)
        at = next((i for i, (x, y) in enumerate(zip(shown, vol)) if x != y),
                  min(len(shown), len(vol)))
        diffs.append("%s: %d only Strata %s, %d only Volatility %s; lists "
                     "differ from entry %d (%r vs %r)" % (
                         label, len(a - b), sorted(a - b)[:3], len(b - a),
                         sorted(b - a)[:3], at,
                         shown[at] if at < len(shown) else None,
                         vol[at] if at < len(vol) else None))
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
            key, mods, dlls = strata(path)
            if key is None:
                print("%s: not Windows, skipped" % name)
                continue
            syms = cp.vol_symbols(args.vol, key, args.pdb_dir, symdir)
            vmods = cp.vol_run(args.vol, path, syms, "windows.modules")
            vdlls = cp.vol_run(args.vol, path, syms, "windows.dlllist")
            vcmd = cp.vol_run(args.vol, path, syms, "windows.cmdline")
            venv = cp.vol_run(args.vol, path, syms, "windows.envars")
        except Exception as exc:    # recorded in the results, then failed
            failed = True
            print("%s: %s: %s" % (name, type(exc).__name__, exc))
            rows.append({"image": name, "key": "-", "mods": (0, 0),
                         "dlls": (0, 0), "unavailable": 0, "findings": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        diffs = compare_modules(mods["modules"], vmods)
        explained = []
        diffs += compare_dlls(dlls, vdlls, explained)
        diffs += compare_cmdlines(dlls, vcmd, explained)
        diffs += compare_environments(dlls, venv, explained)
        failed |= bool(diffs)
        findings = ["kernel modules: " + f for f in mods["findings"]]
        if explained:
            findings.append("%d explained differences:" % len(explained))
            findings += ["  " + e for e in explained]
        partial = sum(1 for d in dlls.values()
                      if any("not in the captured" in f
                             for f in d.get("findings", [])))
        unavailable = sum(1 for d in dlls.values() if d.get("unavailable"))
        if partial:
            findings.append(
                "%d processes have a DLL list that is cut short where its "
                "pages are not in the captured memory." % partial)
        ours_dlls = sum(len(d["dlls"]) for d in dlls.values())
        rows.append({"image": name, "key": key,
                     "mods": (len(mods["modules"]), len(vmods)),
                     "dlls": (ours_dlls, len(vdlls)),
                     "unavailable": unavailable,
                     "findings": findings, "diffs": diffs})
        print("%s (%s): modules Strata %d / Volatility %d, DLLs Strata %d "
              "/ Volatility %d; %d differences" % (
                  name, key, len(mods["modules"]), len(vmods), ours_dlls,
                  len(vdlls), len(diffs)))
        for d in diffs[:80] + findings:
            print("  " + d)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def write_results(path, rows):
    lines = [
        "# Windows modules and DLLs, cross-checked",
        "",
        "Generated by `tests/crosscheck_modules.py` "
        "(.github/workflows/kernel-symbols.yml). Strata's kernel module "
        "list and per-process DLL lists (`engine/memmod.py`, with the "
        "layout it ships for each kernel build) against Volatility 3's "
        "`windows.modules` and `windows.dlllist`, given the same build's "
        "symbols converted from the same Microsoft PDB. Kernel modules are "
        "matched by the address of their loader entry, DLLs by process and "
        "base address; base, size, name and path are compared; command "
        "lines by process with `windows.cmdline`, environment variables "
        "with `windows.envars`. Both tools "
        "walk the same lists: agreement is agreement, not verification "
        "against the machine.",
        "",
        "| image | kernel build | kernel modules (Strata / Volatility) | "
        "DLLs (Strata / Volatility) | processes with no loader data in "
        "memory | differences | findings |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d / %d | %d | %d | %d |" % (
            r["image"], r["key"], r["mods"][0], r["mods"][1], r["dlls"][0],
            r["dlls"][1], r["unavailable"], len(r["diffs"]),
            len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in r["diffs"][:100] + r["findings"]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
