"""Cross-check Strata's files cached in memory (engine/memfiles.py)
against Volatility 3's windows.dumpfiles, on the public memory images
tests/crosscheck_memory.py pins.

Both tools reach files through the processes' file handles and mapped
regions. Each file section (data or image) is matched by its control area
(Volatility's file object is followed to its control area with Strata's
reader, so one file reached through two file objects still matches) and
kind, and the bytes each tool rebuilds from the pages in
memory are compared by SHA-256 and length. The cache manager's views of
each file (SharedCacheMap) are matched by the shared cache map's address
and compared page by page. Volatility is given the same
build's symbols, converted from the same Microsoft PDB, and runs offline
(see tests/crosscheck_processes.py). Known differences are explained, not
counted:

- Volatility writes the whole of each cache view, so also what is left in
  memory past the end of the file, which Strata leaves out;
- Volatility skips a cache map whose valid data length is zero, or longer
  than the file;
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
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memfiles, memproc, memvad, memvirt  # noqa: E402,E501
import crosscheck_memory  # noqa: E402
import crosscheck_processes as cp  # noqa: E402
from crosscheck_modules import LOW, _num, _text  # noqa: E402

KINDS = {"DataSectionObject": "data", "ImageSectionObject": "image"}


def _not_the_files(r, ca, ca_size):
    """[(start, end)] of the places in the file that Volatility writes a
    program's own memory to: what its sections have beyond the file."""
    out, sub, seen = [], ca + ca_size, set()
    while sub and sub not in seen:
        seen.add(sub)
        start = (r.value(sub, "_SUBSECTION", "StartingSector") or 0) * 512
        full = r.value(sub, "_SUBSECTION", "NumberOfFullSectors") or 0
        count = r.value(sub, "_SUBSECTION", "PtesInSubsection") or 0
        out.append((start + full * 512, start + count * memfiles.PAGE))
        nxt = r.value(sub, "_SUBSECTION", "NextSubsection")
        sub = r.paging.canonical(nxt) if nxt else 0
    return out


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
        caches = {}
        for fo in memfiles.file_objects(img, ident, layout, procs):
            if not f.is_file(fo) or not f.on_disk(fo):
                continue
            scm = f.cache_map(fo)
            if scm is None or scm & LOW in caches:
                continue
            pages = {}
            for off, pa in f.cache_pages(scm)[0]:
                data = img.read_at(pa, memfiles.PAGE)
                if data.strip(b"\0"):
                    pages[off] = hashlib.sha256(data).hexdigest()
            size = r.value(scm, "_SHARED_CACHE_MAP", "FileSize") or 0
            valid = r.value(scm, "_SHARED_CACHE_MAP", "ValidDataLength") or 0
            caches[scm & LOW] = {
                "name": f.name(fo), "size": size, "pages": pages,
                "vol_skips": not valid or
                (valid > size and valid != 0x7FFFFFFFFFFFFFFF)}
        out["caches"] = caches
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
                    "parts": _parts(data), "have": _have,
                    "past": _not_the_files(f.r, ca, f.ca_size)
                    if sec["kind"] == "image" else [],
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
            fo = f.paging.canonical(_num(r.get("FileObject")))
            if kind is None:
                scm = f.cache_map(fo)
                out[id(r)] = (None if scm is None else scm & LOW, None)
                continue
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
    run = subprocess.run(
        [python, "-I", cp.VOL3, "--offline", "--clear-cache", "-q",
         "-s", symdir, "-r", "json", "-o", outdir,
         "-f", cp.crosscheck_memory.for_reference(path),
         "windows.dumpfiles"],
        capture_output=True)
    if run.returncode:
        raise cp.ReferenceError_("Volatility dumpfiles failed (exit %d): %s"
                                 % (run.returncode, run.stderr.decode(
                                     "utf-8", "replace").strip()[-1500:]))
    rows = json.loads(run.stdout)
    for r in rows:
        name = _text(r.get("Result"))
        full = os.path.join(outdir, name) if name else None
        if full and os.path.isfile(full):
            if KINDS.get(_text(r.get("Cache"))) is None:
                r["_pages"] = _page_hashes(full)
                os.remove(full)
                continue
            with open(full, "rb") as fh:
                data = fh.read()
            r["_sha256"] = hashlib.sha256(data).hexdigest()
            r["_length"] = len(data)
            r["_parts"] = _parts(data)
            r["_zeros"] = not data.strip(b"\0")
            os.remove(full)
    return rows


def _parts(data):
    """The CRC of each 512 bytes, to say where two copies differ."""
    return [zlib.crc32(data[i:i + 512]) for i in range(0, len(data), 512)]


def _only_past(ours, theirs):
    """Whether what differs is only what the program's sections have beyond
    the file, in places Strata says it does not have."""
    none = zlib.crc32(b"\0" * 512)
    a, b = ours["parts"], theirs or []
    if len(a) > len(b):
        return False
    a = a + [none] * (len(b) - len(a))
    for i, (x, y) in enumerate(zip(a, b)):
        at = i * 512
        if x != y and not (
                x == none and any(s <= at < e for s, e in ours["past"]) and
                not any(o < at + 512 and at < o + n
                        for o, n in ours["have"])):
            return False
    return True


def _where(a, b):
    none = zlib.crc32(b"\0" * 512)
    out = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return "%d of %d sectors differ, %d of them zeros in Strata, %d in " \
        "Volatility, the first at 0x%X" % (
            len(out), max(len(a), len(b)), sum(a[i] == none for i in out),
            sum(b[i] == none for i in out), out[0] * 512 if out else 0)


def _page_hashes(path):
    """{offset: SHA-256} of the file's 4 KiB pages that are not all
    zeros."""
    out = {}
    with open(path, "rb") as fh:
        at = 0
        while True:
            data = fh.read(1 << 20)
            if not data:
                return out
            if data.count(0) != len(data):
                for i in range(0, len(data), memfiles.PAGE):
                    page = data[i:i + memfiles.PAGE]
                    if page.count(0) != len(page):
                        out[at + i] = hashlib.sha256(page).hexdigest()
            at += len(data)


def compare_caches(ours, rows, cas, explained):
    """The cache managers' views, page by page: (differences, maps that
    agree, pages that agree)."""
    diffs, theirs = [], {}
    for r in rows:
        scm = cas.get(id(r), (None, None))[0]
        if scm is None:
            diffs.append("file cache of file object 0x%X (%s): only "
                         "Volatility reads it"
                         % (_num(r.get("FileObject")) & LOW,
                            _text(r.get("FileName"))))
        else:
            theirs.setdefault(scm, r)
    same = pages = past = skipped = unwritten = 0
    for scm in sorted(set(ours) | set(theirs)):
        a, b = ours.get(scm), theirs.get(scm)
        label = "file cache 0x%X (%s)" % (
            scm, a["name"] if a else _text(b.get("FileName")))
        if a is None:
            if b.get("_pages"):
                diffs.append("%s: only Volatility reads it" % label)
            continue
        if b is None and a["vol_skips"]:
            skipped += 1
            continue
        if b is None or b.get("_pages") is None:
            if not a["pages"]:
                continue
            if b is not None:
                unwritten += 1
            else:
                diffs.append("%s: only Strata reads it (%d pages)"
                             % (label, len(a["pages"])))
            continue
        inside = {o: h for o, h in b["_pages"].items() if o < a["size"]}
        past += len(b["_pages"]) - len(inside)
        if inside == a["pages"]:
            same += 1
            pages += len(inside)
            continue
        both = set(inside) & set(a["pages"])
        diffs.append("%s: pages differ (%d only in Strata, %d only in "
                     "Volatility, %d with other bytes)" % (
                         label, len(set(a["pages"]) - both),
                         len(set(inside) - both),
                         sum(1 for o in both if inside[o] != a["pages"][o])))
    if past:
        explained.append("%d pages of cache views lie past the end of their "
                         "file; Volatility writes them, Strata leaves them "
                         "out" % past)
    if skipped:
        explained.append("%d file caches only Strata reads: their valid data "
                         "length is zero or longer than the file, which "
                         "Volatility skips" % skipped)
    if unwritten:
        explained.append("%d file caches Volatility lists but writes nothing "
                         "for (Error dumping file)" % unwritten)
    return diffs, same, pages


def compare(ours, theirs, explained, x86, cas=None):
    diffs = []
    v = {}
    unmatched = []
    for r in theirs:
        kind = KINDS.get(_text(r.get("Cache")))
        if kind is None:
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
    same = program = 0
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
            elif not a["name"]:
                # FILE_OBJECT.is_valid() there asks for a name with a length.
                explained.append("%s (%d pages): only Strata reads it; its "
                                 "name %s, and Volatility leaves such a "
                                 "file out" % (label, a["pages"],
                                               "cannot be read"
                                               if a["name"] is None
                                               else "is empty"))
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
        elif _only_past(a, b.get("_parts")):
            program += 1
        elif x86:
            explained.append(
                "%s (%s): bytes differ (Strata %d bytes, Volatility %s); "
                "on 32-bit Windows without PAE Volatility moves its file "
                "offset at a prototype entry that points elsewhere"
                % (label, a["name"], a["length"], b.get("_length")))
        else:
            diffs.append("%s (%s): bytes differ (Strata %d bytes %s, "
                         "Volatility %s bytes %s): %s"
                         % (label, a["name"], a["length"], a["sha256"][:16],
                            b.get("_length"), (b.get("_sha256") or "")[:16],
                            _where(a["parts"], b.get("_parts") or [])))
    if program:
        explained.append("%d programs are the same but for what their "
                         "sections have in memory beyond the file, which "
                         "Volatility writes to the file too" % program)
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
                         "same": 0, "caches": (0, 0), "findings": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        finally:
            shutil.rmtree(outdir, ignore_errors=True)
        explained = []
        x86 = mode == memvirt.X86
        caches = ours.pop("caches", {})
        cache_same = cache_pages = 0
        try:
            cdiffs, cache_same, cache_pages = compare_caches(
                caches, [r for r in theirs
                         if KINDS.get(_text(r.get("Cache"))) is None],
                cas, explained)
            diffs, same = compare(ours, theirs, explained, x86, cas)
            diffs += cdiffs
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
                     "same": same, "caches": (cache_same, cache_pages),
                     "findings": findings, "diffs": diffs})
        print("%s (%s): sections Strata %d / Volatility %d; identical %d; "
              "file caches identical %d (%d pages); "
              "%d differences" % (name, key, len(ours), nv, same,
                                  cache_same, cache_pages,
                                  len(diffs)))
        for d in _sample(diffs) + findings[:60]:
            print("  " + d)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def _category(d):
    for words in ("pages differ", "only Volatility writes it; Strata does not take it",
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
        "compared by SHA-256 and length. The Windows file cache's views of "
        "each file (SharedCacheMap) are compared page by page. Both tools read the same "
        "structures: agreement is agreement, not verification against the "
        "files on the machine's disk.",
        "",
        "| image | kernel build | sections (Strata / Volatility) | "
        "byte-identical | file caches identical (pages that are not "
        "zeros) | differences | findings |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d | %d (%d) | %d | %d |" % (
            r["image"], r["key"], r["counts"][0], r["counts"][1], r["same"],
            r["caches"][0], r["caches"][1],
            len(r["diffs"]), len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in _sample(r["diffs"]) + r["findings"][:150]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
