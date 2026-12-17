"""Cross-check Strata's list of registry hives in memory (engine/memreg.py)
against Volatility 3's windows.registry.hivelist, on the public memory
images tests/crosscheck_memory.py pins.

Hives are matched by the address of their _CMHIVE; the name (the first of
the file path, user path and root path that is set, as both tools pick it)
is compared. Keys and values are compared as each tool reads them from the
hive in memory (windows.registry.printkey): every hive's root level, and
the whole of a few small hives. Volatility is given the same build's symbols, converted from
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

from engine import ewf, kernelsyms, memreg, memvirt, registry  # noqa: E402
import crosscheck_memory  # noqa: E402
import crosscheck_processes as cp  # noqa: E402
from crosscheck_modules import LOW, _num, _text  # noqa: E402


# Hives read key by key in both tools: every hive's root level, and the
# whole of each small hive (Volatility is slow on a whole SOFTWARE hive).
WHOLE_HIVE_LIMIT = 1 << 20
WHOLE_HIVES = 4


def strata(path):
    img = ewf.open_image(path)
    try:
        ident = memvirt.identify(img)
        if ident.get("os") != "Windows" or not ident.get("kernel"):
            return None, None, None
        layout = kernelsyms.lookup(ident["kernel"])
        hl = memreg.hive_list(img, ident, layout)
        keys = {}
        # Read whole: SAM and SECURITY first, then the smallest others.
        small = sorted(
            (h for h in hl["hives"] if h.get("signature_ok") and
             h.get("name") and
             0 < (h.get("stable_size") or 0) <= WHOLE_HIVE_LIMIT),
            key=lambda h: (h["name"].upper().rsplit("\\", 1)[-1] not in
                           ("SAM", "SECURITY"), h["stable_size"]))
        whole = {h["cmhive"] for h in small[:WHOLE_HIVES]}
        for h in hl["hives"]:
            if not h.get("signature_ok"):
                continue
            recurse = h["cmhive"] in whole
            keys[h["cmhive"]] = (recurse, strata_keys(
                img, ident, layout, h["cmhive"], recurse))
        return ident["kernel"]["symbol_key"], hl, keys
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def strata_keys(img, ident, layout, cmhive, recurse):
    """{(path, "key"|"value", name): detail} for one hive, as the
    registry viewer reads it (engine/registry.py over memreg.read_hive)."""
    out = memreg.read_hive(img, ident, layout, cmhive)
    hive = registry.Hive(out["data"], cmhive, root_offset=out["root_cell"],
                         missing=out["missing"], volatile=out["volatile"],
                         volatile_missing=out["volatile_missing"])
    rows = {}
    if not hive.valid:
        return rows
    seen = set()

    def walk(key, path):
        if key["offset"] in seen or len(seen) > 200000:
            return
        seen.add(key["offset"])
        for k in hive.subkeys(key):
            rows[(path, "key", k["name"])] = k["modified"]
            if recurse:
                walk(k, path + "\\" + k["name"] if path else k["name"])
        for v in hive.values(key):
            rows[(path, "value", v["name"])] = (v["type"], v.get("value"),
                                                v.get("unread"))

    root = hive.root()
    if root:
        walk(root, "")
    return rows


def vol_keys(rows, hive_names):
    """Volatility's printkey rows as {(hive, path, kind, name): detail},
    paths relative to the hive's root."""
    out = {}

    def flat(rs):
        for r in rs:
            yield r
            for c in flat(r.get("__children") or []):
                yield c

    for r in flat(rows):
        at = _int(r.get("Hive Offset")) or 0
        hive = "0x%X" % at
        full = hive_names.get(at & LOW)
        path = r.get("Key") or ""
        if full is not None and path.startswith(full):
            path = path[len(full):].lstrip("\\")
        name = r.get("Name")
        kind = "key" if r.get("Type") == "Key" else "value"
        out[(hive, path, kind, name)] = (r.get("Type"), r.get("Data"),
                                         r.get("Last Write Time"))
    return out


def _int(v):
    """A number as Volatility writes it, or None if it is not one."""
    try:
        return _num(v)
    except (TypeError, ValueError):
        return None


def compare_keys(ours, theirs, explained):
    """ours: {cmhive: (whole, rows)}; theirs: vol_keys(). Key names,
    value names and value types are compared, and simple value data."""
    diffs = []
    mine = {}
    for cm, (whole, rows) in ours.items():
        low = "0x%X" % (int(cm, 16) & LOW)
        for (path, kind, name), detail in rows.items():
            if not whole and path:
                continue
            mine[(low, path, kind, name)] = detail
    theirs = {("0x%X" % (int(k[0], 16) & LOW),) + k[1:]: v
              for k, v in theirs.items()}
    only_s = only_v = 0
    for key in sorted(set(mine) | set(theirs), key=str):
        a, b = mine.get(key), theirs.get(key)
        hive, path, kind, name = key
        label = "hive %s %s %s\\%s" % (hive, kind, path, name)
        if b is None:
            only_s += 1
            diffs.append("%s: only Strata lists it" % label)
            continue
        if a is None:
            only_v += 1
            diffs.append("%s: only Volatility lists it" % label)
            continue
        if kind == "key":
            ours_t, theirs_t = (a or "")[:19], str(b[2] or "")[:19]
            if ours_t and theirs_t and ours_t != theirs_t:
                diffs.append("%s: last written Strata %s / Volatility %s"
                             % (label, a, b[2]))
        if kind == "value":
            vtype, data, unread = a
            if vtype != b[0]:
                diffs.append("%s: type Strata %s / Volatility %s"
                             % (label, vtype, b[0]))
            elif vtype in ("REG_DWORD", "REG_QWORD") and not unread and \
                    _int(b[1]) is not None and data != _int(b[1]):
                diffs.append("%s: data Strata %r / Volatility %r"
                             % (label, data, b[1]))
            elif vtype in ("REG_SZ", "REG_EXPAND_SZ") and not unread and \
                    isinstance(b[1], str) and \
                    data != b[1].split("\0", 1)[0]:
                diffs.append("%s: data Strata %r / Volatility %r"
                             % (label, data, b[1]))
    return diffs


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
            key, ours, our_keys = strata(path)
            if key is None:
                print("%s: not Windows, skipped" % name)
                continue
            syms = cp.vol_symbols(args.vol, key, args.pdb_dir, symdir)
            theirs = cp.vol_run(args.vol, path, syms,
                                "windows.registry.hivelist")
            names = {(_int(r.get("Offset")) or 0) & LOW:
                     r.get("FileFullPath") for r in theirs}
            vrows = cp.vol_run(args.vol, path, syms,
                               "windows.registry.printkey")
            for cm, (whole, _rows) in our_keys.items():
                if whole:
                    vrows += cp.vol_run(args.vol, path, syms,
                                        "windows.registry.printkey",
                                        "--offset", cm, "--recurse")
            their_keys = vol_keys(vrows, names)
        except Exception as exc:    # recorded in the results, then failed
            failed = True
            print("%s: %s: %s" % (name, type(exc).__name__, exc))
            rows.append({"image": name, "key": "-", "counts": (0, 0),
                         "entries": (0, 0), "whole": [],
                         "findings": [], "hives": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        explained = []
        diffs = compare_hives(ours["hives"], theirs, explained)
        try:
            diffs += compare_keys(our_keys, their_keys, explained)
        except Exception as exc:    # recorded in the results, then failed
            diffs.append("keys could not be compared: %s: %s"
                         % (type(exc).__name__, exc))
        nkeys = sum(len(r) for _w, r in our_keys.values())
        failed |= bool(diffs)
        findings = list(ours["findings"])
        if explained:
            findings.append("%d explained differences:" % len(explained))
            findings += ["  " + e for e in explained]
        rows.append({"image": name, "key": key,
                     "counts": (len(ours["hives"]), len(theirs)),
                     "entries": (nkeys, len(their_keys)),
                     "whole": [cm for cm, (w, _r) in our_keys.items() if w],
                     "findings": findings, "diffs": diffs,
                     "hives": ours["hives"]})
        print("%s (%s): hives Strata %d / Volatility %d; keys and values "
              "Strata %d / Volatility %d; %d differences"
              % (name, key, len(ours["hives"]), len(theirs), nkeys,
                 len(their_keys), len(diffs)))
        if vrows:
            print("  first Volatility printkey row: %r" % (vrows[0],))
        for d in diffs[:200] + findings:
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
        "Keys and values are compared too, as each tool reads the hive "
        "from memory: every hive's root level, and the whole of up to %d "
        "hives of at most %d KB each; key names, value names and types, "
        "and the data of string and number values." % (
            WHOLE_HIVES, WHOLE_HIVE_LIMIT // 1024),
        "",
        "| image | kernel build | hives (Strata / Volatility) | "
        "keys and values (Strata / Volatility) | hives read whole | "
        "differences | findings |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d / %d | %d | %d | %d |" % (
            r["image"], r["key"], r["counts"][0], r["counts"][1],
            r["entries"][0], r["entries"][1], len(r["whole"]),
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
