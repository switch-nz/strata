"""Windows 11 memory, read by Strata and by MemProcFS and its LeechCore
(github.com/ufrisk, AGPL; used here only as tools): the hibernation file page
by page, and the processes and compressed memory of a memory image.

    PYTHON tests/crosscheck_memprocfs.py hiberfil hiberfil.sys
    PYTHON tests/crosscheck_memprocfs.py image memory.mem

PYTHON has memprocfs and leechcorepyc. The samples are the ones
tests/crosscheck_knownstate.py checks, from a throwaway virtual machine; they
are not public, so only numbers are printed.

hiberfil: LeechCore knows the header by its length, and not the one of build
26300, which is 24 bytes longer than 26100's with nothing else changed. So it
is given a copy whose header is laid out as 26100's, with the numbers taken
from the places Microsoft's symbols give. Finding, placing and unpacking the
pages is all its own. The copy also gives the highest page as one higher:
LeechCore leaves out the run of pages that ends with it.

image: MemProcFS gets the kernel's symbols from Microsoft's server. Every
process Strata finds on the kernel's list must be there with the same name,
parent and address space, or have ended; and every page Strata reads from the
compressed store must be the same, and those it says it cannot read must not
be readable there."""

import collections
import os
import shutil
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memproc, memstore, memvirt  # noqa: E402

PAGE = 0x1000
KNOWN = 0x4D8                   # the length of build 26100's header
# Where that one has what the newer one has at the place given by symbols.
PAGES_DONE, HIGHEST = 0x238, 0x498


def hiberfil(path):
    import leechcorepyc

    img = ewf.open_image(path)
    ours = set()
    for at, n in img.runs_present():
        ours.update(range(at // PAGE, (at + n) // PAGE))
    with tempfile.TemporaryDirectory(dir=os.path.dirname(path)) as tmp:
        copy = shutil.copy(path, os.path.join(tmp, "hiberfil.sys"))
        with open(copy, "r+b") as fh:
            head = fh.read(PAGE)
            length = struct.unpack_from("<I", head, 12)[0]
            grown = length - KNOWN
            done = struct.unpack_from("<Q", head, PAGES_DONE + grown)[0]
            highest = struct.unpack_from("<Q", head, HIGHEST + grown)[0]
            if grown != 24 or done != img.details["kernel_section_pages"]:
                raise SystemExit("not the header this is made for: %d" % length)
            for at, form, value in ((12, "<I", KNOWN),
                                    (PAGES_DONE, "<Q", done),
                                    (HIGHEST, "<Q", highest + 1)):
                fh.seek(at)
                fh.write(struct.pack(form, value))
        lc = leechcorepyc.LeechCore(copy)
        c = collections.Counter()
        for first in range(0, highest + 1, 256):
            pages = range(first, min(first + 256, highest + 1))
            for n, r in zip(pages, lc.read_scatter([x * PAGE for x in pages])):
                theirs = bytes(r["data"]) if r["data"] else b""
                if n in ours:
                    c["same" if img.read_at(n * PAGE, PAGE) == theirs
                      else "DIFFERENT"] += 1
                else:           # LeechCore gives zeros for what is not there
                    c["ONLY THERE" if any(theirs) else "in neither"] += 1
        lc.close()
    print("hibernation file: %d pages in Strata; %s" % (
        len(ours), ", ".join("%s: %d" % x for x in sorted(c.items()))))
    return c["same"] == len(ours) and not c["ONLY THERE"]


def image(path):
    import memprocfs

    vmm = memprocfs.Vmm(["-device", path, "-norefresh", "-disable-python",
                         "-disable-yara"])
    try:
        at = None
        kernel = vmm.process(4).module("ntoskrnl.exe").pdb
        for name in ("SmGlobals", "?SmGlobals@@3U_SM_GLOBALS@@A"):
            try:
                at = at or kernel.symbol_address(name)
            except RuntimeError:
                continue
    except RuntimeError:
        raise SystemExit("MemProcFS has no symbols for this kernel")
    print("kernel build %d, the compressed store's symbol: %s" % (
        vmm.kernel.build, "found" if at else "not found"))
    img = ewf.open_image(path)
    ident = memvirt.identify(img)
    layout = kernelsyms.lookup(ident["kernel"])
    procs = memproc.active_processes(img, ident, layout)["processes"]
    store = memstore.Store(img, ident, layout, procs)
    if store.why_not:
        raise SystemExit(store.why_not)
    memstore.attach(img, store)
    there = {p.pid: p for p in vmm.process_list()}
    good = True
    c = collections.Counter()
    for p in procs:
        q = there.get(p["pid"])
        if q is None:
            c["ended, left out by MemProcFS" if p.get("exited")
              else "MISSING"] += 1
            continue
        c["same" if (q.name[:14], q.ppid, q.dtb) == (
            p["name"][:14], p["ppid"], int(p["dtb"], 16))
          else "DIFFERENT"] += 1
    c["ONLY THERE"] = len(set(there) - {p["pid"] for p in procs})
    print("processes: " + ", ".join("%s: %d" % x for x in sorted(c.items())))
    good &= not (c["MISSING"] or c["DIFFERENT"] or c["ONLY THERE"])
    pages = collections.Counter()
    for p in procs:
        q = there.get(p["pid"])
        if q is None:
            continue
        paging = memvirt.Paging(img, int(p["dtb"], 16), ident["mode"])
        for va, where, _, state in paging.walk(0, 1 << 47):
            if state != "compressed":
                continue
            reason, data = store._read(where[1])
            try:
                theirs = bytes(q.memory.read(va, PAGE, 0))
            except Exception:                      # noqa: BLE001
                theirs = b"\0" * PAGE
            if reason:
                kind = "READ THERE" if any(theirs) else "read by neither"
                pages["%s (%s)" % (kind, memstore.REASONS[reason])] += 1
            elif theirs == bytes(data):
                pages["same"] += 1
            else:
                pages["DIFFERENT" if any(theirs) else "NOT READ THERE"] += 1
    print("compressed memory:")
    for what, n in sorted(pages.items()):
        print("  %s: %d" % (what, n))
    return good and pages["same"] and not any(
        w[:4].isupper() for w in pages)


if __name__ == "__main__":
    sys.exit(0 if {"hiberfil": hiberfil, "image": image}[
        sys.argv[1]](os.path.abspath(sys.argv[2])) else 1)
