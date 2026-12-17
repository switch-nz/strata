"""Cross-check Strata's page file reading (engine/memvirt.py, PageFiles)
against Volatility 3 given the same page file as its swap layer.

The sample is a real pair from the M57 Patents scenario (Digital Corpora):
Pat's Windows XP memory image of 2009-12-11 and pagefile.sys from Pat's
disk image of the same day, read off the disk with Strata's own NTFS
reader. For every process on the kernel's list, the user-space pages each
tool reads from the page file are compared as (virtual address, page file
offset) pairs. Volatility runs offline with the build's symbols converted
from Microsoft's PDB (see tests/crosscheck_processes.py).

Known differences are explained, not counted:

- Volatility reads a page file entry only when bit 7 is set. In a page
  file entry that bit is part of the page's protection, so pages whose
  protection leaves it clear (read-only, execute-read) are left out.
- Volatility takes a page table that is in transition (on the standby
  list, still in memory) as a large page when its entry keeps bit 7 set,
  as it does for transition tables in general.
- Volatility takes a page table that is itself in the page file as one
  large page at an offset of its own making (the entry's page number
  shifted as for a large page); Strata reads the table from the page file
  and the page entries in it, as Windows does.

The disk image was taken after the memory capture, so a page may have
been reused in between: both tools read the same bytes either way, and
what is compared is where each tool reads them from.

    python tests/crosscheck_pagefile.py --memory PAT.winddramimage \\
        --pagefile pagefile.sys --vol PYTHON [--pdb-dir DIR] \\
        [--results docs/CROSSCHECK-PAGEFILE-RESULTS.md]

    python tests/crosscheck_pagefile.py --extract DISK.E01 --out FILE
        (pagefile.sys from the root of the disk's NTFS volume)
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

from engine import ewf, kernelsyms, memproc, memvirt, volume  # noqa: E402

PAGE = 0x1000
SAME = "same page file offset from both tools"
# The pinned sample (SHA-256 of the files as compared).
MEMORY_SHA256 = \
    "bcb4ae2ae0541de8622ebb9ff04b5d5774d137d7c621cdabe477cc8aabced185"
MEMORY_URL = ("https://digitalcorpora.s3.amazonaws.com/corpora/scenarios/"
              "2009-m57-patents/ram/pat-2009-12-11.winddramimage.zip")
DISK_URL = ("https://digitalcorpora.s3.amazonaws.com/corpora/scenarios/"
            "2009-m57-patents/drives-redacted/pat-2009-12-11.E01")


class FileReader:
    def __init__(self, path):
        self.fh = open(path, "rb")
        self.size = os.path.getsize(path)

    def read_at(self, offset, n):
        self.fh.seek(offset)
        return self.fh.read(n)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 22), b""):
            h.update(block)
    return h.hexdigest()


def extract(disk, out):
    """pagefile.sys from the root of the disk's NTFS volume(s), with
    Strata's own readers."""
    from engine.fs import ntfs
    img = ewf.open_image(disk)
    for p in volume.scan(img)["partitions"]:
        if p.get("detected") != "NTFS":
            continue

        class Sub:
            size = p["size"]

            def read_at(self, o, n, _p=p):
                return img.read_at(_p["offset"] + o,
                                   max(0, min(n, _p["size"] - o)))
        fs = ntfs.NtfsFS(Sub())
        for e in fs.listdir():
            if e["name"].lower() != "pagefile.sys" or e.get("is_dir"):
                continue
            h = hashlib.sha256()
            with open(out, "wb") as fh:
                pos = 0
                while pos < e["size"]:
                    d = fs.read_range(e, pos, min(1 << 24, e["size"] - pos))
                    if not d:
                        raise IOError("short read at %d" % pos)
                    fh.write(d)
                    h.update(d)
                    pos += len(d)
            return e["size"], h.hexdigest()
    raise IOError("no pagefile.sys in an NTFS root on " + disk)


def entries(paging, va):
    """The table entries Strata reads on the way to `va`, top first."""
    out = []
    base = paging.top
    for depth, (shift, bits, _large) in enumerate(paging.levels):
        table = paging._table(base)
        if table is None:
            break
        index = (va >> shift) & ((1 << bits) - 1)
        e = int.from_bytes(table[index * paging.width:
                                 (index + 1) * paging.width], "little")
        out.append(e)
        nxt = paging._next(e)
        if nxt is None:
            where = paging.pagefiles.locate(e) if paging.pagefiles else None
            if where is None:
                break
            base = ("pagefile", where[0], where[1])
        else:
            base = nxt[0]
    return out


def strata(memory, pagefile):
    img = ewf.open_image(memory)
    ident = memvirt.identify(img)
    layout = kernelsyms.lookup(ident["kernel"])
    pf = memvirt.PageFiles({0: FileReader(pagefile)}, layout)
    if pf.why_not:
        raise RuntimeError(pf.why_not)
    hi = 0x80000000 if ident["mode"] != "x64" else 0x800000000000
    procs = {}
    pagings = {}
    for p in memproc.processes(img, ident, layout)["processes"]:
        if not p["on_list"]:
            continue
        dtb = int(p["dtb"], 16) if isinstance(p["dtb"], str) else p["dtb"]
        paging = memvirt.Paging(img, dtb, ident["mode"], pagefiles=pf)
        pages = {}
        for va, pa, size, state in paging.walk(0, hi):
            if state != "pagefile":
                continue
            for off in range(0, size, PAGE):
                pages[va + off] = pa[2] + off
        procs[p["pid"]] = (p["name"], pages)
        pagings[p["pid"]] = paging
    stale = sum(pg.stale_pagefile_entries for pg in pagings.values())
    if stale:
        print("%d entries in page tables read from the page file name a "
              "page in memory: those tables are no longer in the page "
              "file (it is from later), and nothing under them is read"
              % stale)
    return ident["kernel"]["symbol_key"], procs, pagings


def vol(python, memory, pagefile, symdir):
    out = subprocess.run(
        [python, os.path.join(HERE, "crosscheck_pagefile_vol.py"), memory,
         pagefile, symdir], capture_output=True)
    if out.returncode:
        raise RuntimeError("Volatility helper failed: %s" % out.stderr.decode(
            "utf-8", "replace")[-1500:])
    return json.loads(out.stdout)


def compare(ours, theirs, pagings):
    diffs, explained = [], {}

    def note(kind):
        explained[kind] = explained.get(kind, 0) + 1

    for pid, (name, pages) in sorted(ours.items()):
        rows = theirs["processes"].get(str(pid))
        if rows is None:
            diffs.append("PID %d %s: not in Volatility's list" % (pid, name))
            continue
        vpages = {}
        for va, off, size in rows:
            for k in range(0, size, PAGE):
                vpages[va + k] = off + k
        paging = pagings[pid]
        for va in sorted(set(pages) | set(vpages)):
            a, b = pages.get(va), vpages.get(va)
            if a == b:
                note(SAME)
                continue
            chain = entries(paging, va)
            table_out = any(paging.pagefiles.locate(e)
                            for e in chain[:-1]) if chain else False
            if table_out:
                note("page table in the page file (Volatility reads the "
                     "table's entry as a large page)")
                continue
            # A page table in transition (on the standby list) whose
            # entry keeps bit 7 set: Volatility takes bit 7 as the
            # large-page bit there and maps a large page from the
            # table's frame (see docs/CROSSCHECK-MEMORY-RESULTS.md).
            if any(e & 1 == 0 and e & 0x800 and not e & 0x400 and e & 0x80
                   for e in chain[:-1]):
                note("page table in transition with bit 7 set (Volatility "
                     "reads it as a large page)")
                continue
            leaf = chain[-1] if chain else 0
            if a is not None and b is None and not leaf & 0x80:
                note("bit 7 clear in the page file entry (Volatility needs "
                     "it set)")
                continue
            diffs.append("PID %d %s va 0x%X: Strata %s, Volatility %s "
                         "(entries %s)" % (
                             pid, name, va,
                             "-" if a is None else "0x%X" % a,
                             "-" if b is None else "0x%X" % b,
                             " ".join("0x%X" % e for e in chain)))
    for pid in theirs["processes"]:
        if int(pid) not in ours:
            diffs.append("PID %s %s: only in Volatility's list"
                         % (pid, theirs["names"].get(pid, "")))
    return diffs, explained


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--extract")
    ap.add_argument("--out")
    ap.add_argument("--memory")
    ap.add_argument("--pagefile")
    ap.add_argument("--vol")
    ap.add_argument("--pdb-dir", default=os.path.join(
        tempfile.gettempdir(), "strata-pdbs"))
    ap.add_argument("--results")
    args = ap.parse_args(argv)
    if args.extract:
        size, digest = extract(args.extract, args.out)
        print("pagefile.sys: %d bytes, SHA-256 %s" % (size, digest))
        return 0
    if sha256(args.memory) != MEMORY_SHA256:
        print("memory image SHA-256 differs from the pinned value")
        return 1
    pf_digest = sha256(args.pagefile)
    key, ours, pagings = strata(args.memory, args.pagefile)
    theirs = None
    if args.vol:
        import crosscheck_processes as cp
        symdir = tempfile.mkdtemp(prefix="strata-isf-")
        cp.vol_symbols(args.vol, key, args.pdb_dir, symdir)
        theirs = vol(args.vol, args.memory, args.pagefile, symdir)
        diffs, explained = compare(ours, theirs, pagings)
    else:
        diffs, explained = [], {}
    total = sum(len(p) for _, p in ours.values())
    vtotal = sum(sum(r[2] for r in rows) // PAGE for rows in
                 theirs["processes"].values() if rows) if theirs else None
    print("%s: %d processes; pages read from the page file: Strata %d, "
          "Volatility %s; %d differences" % (
              key, len(ours), total, vtotal, len(diffs)))
    for k, n in sorted(explained.items()):
        print("  explained: %d x %s" % (n, k))
    for d in diffs[:80]:
        print("  " + d)
    if args.results:
        write_results(args.results, key, ours, theirs, total, vtotal,
                      explained, diffs, pf_digest)
    # A reference that read nothing from the page file was not given it.
    return 1 if diffs or theirs is None or not vtotal else 0


def write_results(path, key, ours, theirs, total, vtotal, explained, diffs,
                  pf_digest):
    lines = [
        "# Page file cross-check results",
        "",
        "Generated by `tests/crosscheck_pagefile.py`: the user-space pages "
        "of every listed process that Strata reads from the page file, "
        "against Volatility 3 (%s) given the same page file as its swap "
        "layer." % (theirs or {}).get("volatility", "?"),
        "",
        "Sample: M57 Patents (Digital Corpora), Pat's memory image of "
        "2009-12-11 (Windows XP, x86, `%s`, SHA-256 `%s`) and pagefile.sys "
        "read off Pat's disk image of the same day (SHA-256 `%s`)."
        % (key, MEMORY_SHA256, pf_digest),
        "",
        "| Processes | Pages from the page file (Strata) | Pages (Volatility) "
        "| Unexplained differences |",
        "|---|---|---|---|",
        "| %d | %d | %s | %d |" % (len(ours), total, vtotal, len(diffs)),
        "",
        "## Explained differences",
        "",
    ]
    same = explained.get(SAME, 0)
    lines[lines.index("## Explained differences")] = (
        "Pages both tools read from the same page file offset: %d.\n\n"
        "## Explained differences" % same)
    lines += ["- %d x %s" % (n, k) for k, n in sorted(explained.items())
              if k != SAME] or ["- none"]
    lines += ["", "## Per process", "",
              "| PID | Name | Strata pages |", "|---|---|---|"]
    lines += ["| %d | %s | %d |" % (pid, name, len(pages))
              for pid, (name, pages) in sorted(ours.items())]
    if diffs:
        lines += ["", "## Unexplained differences", ""]
        lines += ["- " + d for d in diffs[:200]]
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
