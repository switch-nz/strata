"""Build Strata's kernel layout table (engine/kernels/) from Microsoft's
public symbols, and check it against Volatility 3's own PDB converter.

    python tests/kernel_table.py [--write] [--vol PYTHON] [--results FILE]
                                 [--pdb-dir DIR] [KEY ...]

KEY is a kernel build as engine/memvirt.py names it, e.g.
ntkrnlmp.pdb/167FE94B5641C005AC3036212A01F8DC1; with none, every build in
KERNELS. For each build the PDB is fetched from Microsoft's symbol server
(or read from --pdb-dir if it is there), its GUID and age checked against
the key, and the layout built with engine/kernelsyms.py.

Without --write the layouts must equal the files committed in
engine/kernels/ byte for byte (exit 1 if not): the committed table is
exactly what this script makes from Microsoft's files. With --write the
files are (re)written.

With --vol (a Python that has volatility3 installed) each PDB is also
converted by Volatility's pdbconv, and every structure, union, field
offset, bitfield and field size Strata's reader finds in the whole PDB,
not only the fields the table keeps, and every public symbol's address,
is compared with Volatility's. Any difference fails the run.

The cloud sandbox Strata is developed in cannot reach the symbol server's
storage, so this runs in GitHub Actions (.github/workflows/kernel-symbols.yml).
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from engine import kernelsyms, pdbread  # noqa: E402

SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"

# The kernel builds in the public memory images tests/crosscheck_memory.py
# uses (docs/CROSSCHECK-MEMORY-RESULTS.md); each is the build memvirt
# identifies in that image.
KERNELS = {
    "ntkrnlmp.pdb/167FE94B5641C005AC3036212A01F8DC1":
        "win-10_19041-2025_03.dmp (Windows 10 x64)",
    "ntoskrnl.pdb/32962337F0F646388B39535CD8DD70E82":
        "win-xp-laptop-2005-06-25.img (Windows XP x86)",
    "ntoskrnl.pdb/1B2D0DFE2FB942758D615C901BE046922":
        "jo-2009-12-11.winddramimage (Windows XP x86)",
    "ntkrnlmp.pdb/79682A989AB049B491E4E18B258C7A1C2":
        "terry-2009-12-07.winddramimage (Windows Vista x86)",
    "ntkrnlmp.pdb/C29EBFB06B78B3C020DCA66D99713F9E1":
        "known-state-win11-26300 memory.mem (Windows 11 x64, build 26300; "
        "tests/knownstate)",
    "ntkrnlmp.pdb/69247313056076BBCB3411FD964287141":
        "narcos-1-2019-02-17.raw (Windows 10 x64, build 17763)",
    "ntkrnlmp.pdb/70E00AFDD91A4141A2EBD2A459533D651":
        "narcos-2-2019-02-17.raw (Windows 10 x64, build 17134)",
    "ntkrnlmp.pdb/83DB42404EFD4AB6AFB6FA864B700CB31":
        "narcos-3-2019-02-17.raw (Windows 10 x64, build 16299)",
}


def fetch(key, pdb_dir):
    name, ident = key.split("/")
    path = os.path.join(pdb_dir, ident, name)
    if os.path.exists(path):
        return path
    os.makedirs(os.path.dirname(path), exist_ok=True)
    url = "%s/%s/%s/%s" % (SYMBOL_SERVER, name, ident, name)
    req = urllib.request.Request(url, headers={
        "User-Agent": "Microsoft-Symbol-Server/10.0.0.0"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        data = resp.read()
    if data[:4] == b"MSCF":
        raise SystemExit("%s: the server sent a compressed .pd_ file; this "
                         "script reads plain PDBs only." % key)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def render(layout):
    return json.dumps(layout, indent=1, sort_keys=True) + "\n"


# --- comparison with Volatility -------------------------------------------

def vol_isf(python, pdb_path, tmp):
    out = os.path.join(tmp, os.path.basename(os.path.dirname(pdb_path)) +
                       ".json")
    subprocess.run([python, "-m", "volatility3.framework.symbols.windows."
                    "pdbconv", "-f", pdb_path, "-o", out], check=True,
                   stdout=subprocess.DEVNULL)
    with open(out, encoding="utf-8") as fh:
        return json.load(fh)


def vol_size(isf, t, depth=0):
    kind = t.get("kind")
    if depth > 32:
        return None
    if kind == "base":
        return isf["base_types"].get(t["name"], {}).get("size")
    if kind == "pointer":
        return isf["base_types"]["pointer"]["size"]
    if kind in ("struct", "union", "class"):
        return isf["user_types"].get(t["name"], {}).get("size")
    if kind == "enum":
        return isf["enums"].get(t["name"], {}).get("size")
    if kind == "array":
        sub = vol_size(isf, t["subtype"], depth + 1)
        return None if sub is None else sub * t["count"]
    if kind == "bitfield":
        return vol_size(isf, t["type"], depth + 1)
    return None


def anonymous(name):
    """A structure or union without a tag. The PDB names them all alike
    (<anonymous-tag>, <unnamed-tag>, __unnamed); Volatility gives each a
    made-up name from its type index (__anonymous_2b64). Their sizes and
    fields are still compared."""
    return name.startswith(("<anonymous-", "<unnamed-", "__unnamed",
                            "__anonymous"))


def compare(pdb, isf):
    """Differences between Strata's reading of the whole PDB and
    Volatility's, plus counts of what was compared."""
    diffs = []
    counts = {"types": 0, "fields": 0, "symbols": 0,
              "types_only_volatility": 0, "types_only_strata": 0}
    ours = set(pdb.type_names())
    only_vol = []
    for name, vt in sorted(isf["user_types"].items()):
        if name not in ours:
            if not anonymous(name):
                only_vol.append(name)
            counts["types_only_volatility"] += 1
            continue
        st = pdb.struct(name)
        counts["types"] += 1
        if st["definitions"] > 1:
            # The PDB gives this name more than one layout. Strata's table
            # leaves such a structure out; Volatility keeps one of them,
            # which must at least be one the PDB holds.
            counts.setdefault("ambiguous", []).append(
                "%s (%s bytes; Volatility kept %d)" % (
                    name, " or ".join(str(d["size"]) for d in
                                      pdb.definitions(name)), vt["size"]))
            if vt["size"] not in [d["size"] for d in pdb.definitions(name)]:
                diffs.append("%s: Volatility's size %d is none of the PDB's"
                             % (name, vt["size"]))
            continue
        if st["size"] != vt["size"]:
            diffs.append("%s: size %d vs %d" % (name, st["size"],
                                                vt["size"]))
        if st["union"] != (vt.get("kind") == "union"):
            diffs.append("%s: union %s vs kind %s" % (name, st["union"],
                                                      vt.get("kind")))
        vf = vt.get("fields", {})
        for fname in sorted(set(vf) | set(st["fields"])):
            if fname not in vf or fname not in st["fields"]:
                diffs.append("%s.%s: only in %s" % (
                    name, fname, "Volatility" if fname in vf else "Strata"))
                continue
            counts["fields"] += 1
            a, b = st["fields"][fname], vf[fname]
            if a["offset"] != b["offset"]:
                diffs.append("%s.%s: offset 0x%X vs 0x%X" % (
                    name, fname, a["offset"], b["offset"]))
            vtype = b["type"]
            if vtype.get("kind") == "bitfield":
                want = [vtype["bit_position"], vtype["bit_length"]]
                if a.get("bits") != want:
                    diffs.append("%s.%s: bits %s vs %s" % (
                        name, fname, a.get("bits"), want))
            elif "bits" in a:
                diffs.append("%s.%s: bitfield only in Strata" % (name,
                                                                 fname))
            size = vol_size(isf, vtype)
            if size is not None and size != a["size"]:
                diffs.append("%s.%s: size %d vs %d" % (name, fname,
                                                       a["size"], size))
            if vtype.get("kind") in ("struct", "union", "class") and \
                    vtype["name"] != a["type"] and not (
                        anonymous(a["type"]) and anonymous(vtype["name"])):
                diffs.append("%s.%s: type %s vs %s" % (
                    name, fname, a["type"], vtype["name"]))
    only_strata = sorted(n for n in ours - set(isf["user_types"])
                         if not anonymous(n))
    counts["types_only_strata"] = len(ours - set(isf["user_types"]))
    counts["named_types_only"] = {"Volatility": only_vol[:40],
                                  "Strata": only_strata[:40]}
    raw = pdb.symbols()
    publics = kernelsyms.undecorated(raw)
    # Every address a plain name could stand for: several stored names can
    # reduce to one (setjmp and _setjmp), and the two tools pick
    # differently among them.
    alts = {}
    for stored, rva in raw.items():
        for plain in (kernelsyms.undecorated({stored: rva}),
                      {stored.lstrip("_@\x7f"): rva}, {stored[1:]: rva}):
            for n in plain:
                alts.setdefault(n, set()).add(rva)
    vsyms = {n: s.get("address") for n, s in isf.get("symbols", {}).items()}
    collisions = []
    for name in sorted(set(publics) & set(vsyms)):
        counts["symbols"] += 1
        if publics[name] != vsyms[name]:
            if vsyms[name] in alts.get(name, ()):
                collisions.append(name)
                continue
            diffs.append("symbol %s: 0x%X vs 0x%X" % (
                name, publics[name], vsyms[name] or 0))
    only_vol = set(vsyms) - set(publics)
    # A symbol of a kernel rearranged after linking whose code was left out
    # of the image has no address; Strata drops it, Volatility lists it at
    # 0.
    at_zero = sorted(n for n in only_vol if not vsyms[n])
    counts["symbol_collisions"] = collisions
    counts["symbols_only_strata"] = len(set(publics) - set(vsyms))
    counts["symbols_only_volatility"] = len(only_vol)
    counts["symbols_volatility_at_zero"] = len(at_zero)
    counts["symbol_names_only"] = {
        "Volatility": sorted(n for n in only_vol if vsyms[n])[:40],
        "Strata": sorted(set(publics) - set(vsyms))[:40]}
    return diffs, counts


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("keys", nargs="*")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--vol", help="Python with volatility3 installed")
    ap.add_argument("--pdb-dir", default=os.path.join(
        tempfile.gettempdir(), "strata-pdbs"))
    ap.add_argument("--results", help="write a Markdown summary here")
    args = ap.parse_args(argv)
    keys = args.keys or sorted(KERNELS)
    failed = False
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for key in keys:
            path = fetch(key, args.pdb_dir)
            pdb = pdbread.read(path)
            name = key.split("/")[0]
            if pdb.key(name) != key:
                print("%s: the server's file is %s" % (key, pdb.key(name)))
                failed = True
                continue
            layout = kernelsyms.layout_from_pdb(pdb, name)
            text = render(layout)
            target = os.path.join(kernelsyms.TABLE_DIR,
                                  kernelsyms.file_name(key))
            missing = [s for s in kernelsyms.FIELDS
                       if s not in layout["types"]]
            msyms = [s for s in kernelsyms.SYMBOLS
                     if s not in layout["symbols"]]
            row = {"key": key, "image": KERNELS.get(key, ""),
                   "structs": len(layout["types"]),
                   "fields": sum(len(t["fields"])
                                 for t in layout["types"].values()),
                   "symbols": len(layout["symbols"]),
                   "absent": missing, "absent_symbols": msyms}
            if args.write:
                os.makedirs(kernelsyms.TABLE_DIR, exist_ok=True)
                with open(target, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)
                row["table"] = "written"
            else:
                try:
                    with open(target, encoding="utf-8") as fh:
                        same = fh.read() == text
                except OSError:
                    same = False
                row["table"] = "matches" if same else "DIFFERS"
                failed |= not same
            if args.vol:
                diffs, counts = compare(pdb, vol_isf(args.vol, path, tmp))
                row["vol"] = counts
                row["diffs"] = diffs
                failed |= bool(diffs)
            print("%s (%s): %d structures, %d fields, %d symbols; table %s"
                  % (key, row["image"], row["structs"], row["fields"],
                     row["symbols"], row["table"]))
            if missing or msyms:
                print("  not in this build: %s" % ", ".join(missing + msyms))
            if "vol" in row:
                c = row["vol"]
                print("  whole PDB vs Volatility: %d structures, %d fields, "
                      "%d symbols compared; %d differences" % (
                          c["types"], c["fields"], c["symbols"],
                          len(row["diffs"])))
                for d in row["diffs"][:50]:
                    print("    " + d)
            rows.append(row)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def write_results(path, rows):
    lines = [
        "# Kernel layout table, cross-checked",
        "",
        "Generated by `tests/kernel_table.py --vol` "
        "(.github/workflows/kernel-symbols.yml). For each kernel build, "
        "the PDB from Microsoft's public symbol server is read by Strata "
        "(`engine/pdbread.py`) and by Volatility 3's `pdbconv`; every "
        "structure and union both find, every field's offset, size and bit "
        "position, and every public symbol's address are compared. The "
        "table Strata ships keeps the fields listed in "
        "`engine/kernelsyms.py` only. Agreement with Volatility is "
        "agreement, not verification against the machine.",
        "",
        "| kernel build | public image | table | structures / fields / "
        "symbols compared | differences |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        c = r.get("vol")
        compared = ("%d / %d / %d" % (c["types"], c["fields"],
                                      c["symbols"])) if c else "not run"
        lines.append("| `%s` | %s | %d structures, %d fields, %d symbols "
                     "| %s | %s |" % (
                         r["key"], r["image"], r["structs"], r["fields"],
                         r["symbols"], compared,
                         len(r.get("diffs", [])) if c else "-"))
    lines.append("")
    for r in rows:
        if r["absent"] or r["absent_symbols"]:
            lines.append("- `%s` has no %s (not in that Windows release)." %
                         (r["key"], ", ".join(r["absent"] +
                                               r["absent_symbols"])))
        c = r.get("vol")
        if c:
            lines.append(
                "- `%s`: types only Volatility names %d, only Strata %d; "
                "symbols only Volatility %d, only Strata %d." % (
                    r["key"], c["types_only_volatility"],
                    c["types_only_strata"], c["symbols_only_volatility"],
                    c["symbols_only_strata"]))
            if c.get("ambiguous"):
                lines.append("  - names the PDB defines more than once "
                             "(left out of Strata's table): %s" %
                             ", ".join(c["ambiguous"]))
            for side, names in sorted(c["named_types_only"].items()):
                if names:
                    lines.append("  - named types only %s finds (first "
                                 "40): %s" % (side, ", ".join(names)))
            if c.get("symbol_collisions"):
                lines.append("  - names more than one stored symbol reduces "
                             "to, where the tools picked different ones of "
                             "them: %s" % ", ".join(c["symbol_collisions"]))
            if c.get("symbols_volatility_at_zero"):
                lines.append("  - %d symbols Volatility lists at address 0: "
                             "left out of the rearranged image, so Strata "
                             "gives them no address" %
                             c["symbols_volatility_at_zero"])
            for side, names in sorted(c["symbol_names_only"].items()):
                if names:
                    lines.append("  - other symbols only %s names (first "
                                 "40): %s" % (side, ", ".join(names)))
        for d in r.get("diffs", [])[:200]:
            lines.append("  - %s" % d)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
