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
parent and address space, or have ended. Every network endpoint, handle, DLL
and memory region of theirs is compared as well; and every page Strata reads
from the compressed store must be the same, and those it says it cannot read
must not be readable there."""

import collections
import os
import shutil
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import (ewf, kernelsyms, memhandle, memmod,  # noqa: E402
                    memnet, memproc, memstore, memvad, memvirt)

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


LOW48 = (1 << 48) - 1


def number(text):
    return int(text or "0", 16) & LOW48


def tally(what, ours, theirs, why):
    """Prints how two tables {key: value} compare. why(key, ours, theirs)
    says why one difference is not Strata's, or gives None."""
    c, bad = collections.Counter(), 0
    for key in set(ours) | set(theirs):
        a, b = ours.get(key), theirs.get(key)
        if a == b:
            c["same"] += 1
            continue
        reason = why(key, a, b)
        bad += reason is None
        c[reason or ("DIFFERENT" if a and b else "ONLY THERE" if b
                     else "ONLY IN STRATA")] += 1
    print(what + ":")
    for name, n in sorted(c.items()):
        print("  %s: %d" % (name, n))
    return not bad and c["same"] > 0


def network(img, ident, layout, vmm):
    ours = {(c["pid"], c["protocol"][:3], c["local_address"], c["local_port"],
             c["remote_port"] or 0): (c["created"] or "")[:19]
            for c in memnet.connections(img, ident, layout)["connections"]}
    theirs = {}
    for c in vmm.maps.net():
        # TcpL, TcpE and UdpA: the kind is in the mark Windows gives it. It
        # gives a UDP endpoint a remote port of its own making.
        kind = c["pooltag"].to_bytes(4, "big")[:3].decode().upper()
        theirs[c["pid"], kind, c["src-ip"], c["src-port"],
               c["dst-port"] if kind == "TCP" else 0] = \
            c["time-str"][:19].replace(" ", "T")
    return tally("network endpoints", ours, theirs, lambda *_: None)


def of_each_process(img, ident, layout, procs, vmm):
    """Handles, DLLs and memory regions."""
    handles, dlls, regions = ({}, {}), ({}, {}), ({}, {})
    wow, lost, silent, foreign = set(), set(), set(), set()
    there = {p.pid: p for p in vmm.process_list()}
    for p in procs:
        pid = p["pid"]
        q = there.get(pid)
        if q is None:
            continue
        for h in memhandle.process_handles(img, ident, layout, p)["handles"]:
            # The object is after its header, which is 0x30 long.
            handles[0][pid, h["handle"]] = (number(h["header"]) + 0x30,
                                            h["type"] or "", h["access"])
        for h in q.maps.handle():
            handles[1][pid, h["handle"]] = (h["va-object"] & LOW48, h["type"],
                                            h["access"])
        got = memmod.process_dlls(img, ident, layout, p)
        wow |= {pid} if p.get("wow64") else set()
        lost |= {pid} if got.get("unavailable") else set()
        for d in got["dlls"]:
            dlls[0][pid, number(d["base"])] = (
                d["size"], d["name"] and d["name"].lower()[:24])
        for d in q.module_list():
            try:
                name = d.name.lower()[:24]
            except UnicodeDecodeError:          # overwritten there as well
                name = ""
            dlls[1][pid, d.base & LOW48] = (
                d.image_size & 0xFFFFFFFF, name)
        got = memvad.process_regions(img, ident, layout, p)
        if any("of another process" in f for f in got["findings"]):
            foreign.add(pid)
        for g in got["regions"]:
            regions[0][pid, int(g["start"], 16)] = (
                int(g["end"], 16), bool(g["private"]), g["commit"] or 0)
        try:
            for g in q.maps.vad():
                regions[1][pid, g["start"]] = (
                    g["end"], g["protection"][:1] == "p", g["commit_charge"])
        except RuntimeError:
            silent.add(pid)

    def why_handle(key, a, b):
        if a and b and a[::2] == b[::2] and not (a[1] and b[1]):
            return "same, and only one of the two could read its type"
        if a and b and not (a[1] or b[1]) and not (a[2] ^ b[2]) & 0xFFFFFF:
            # Leftover data: Strata takes an object to be on 16 bytes, as
            # Windows does, and gives bit 24 of the access, as it is there.
            return "neither could read what it is"
        if a and b and a[::2] == b[::2] and a[1:] == ("Key", 0x20019):
            return "a key by its access (KEY_READ), another type there"
        if b is None and a[1] and a[2]:
            return "an object Strata could read, left out by MemProcFS"

    def why_dll(key, a, b):
        if b is None:
            return "not on the list MemProcFS made" if key[0] in cut else None
        if a is None:
            if key[0] in lost:
                return "its process's list was not captured, as Strata says"
            if key[0] in wow and key[1] < 1 << 32:
                return "32-bit ones, which Strata says it does not list"
            if key[1] >= 1 << 47:
                return "drivers, which MemProcFS gives some processes too"
            # Not from the loader's list: images and data files mapped.
            return "found by MemProcFS among the mapped files" \
                if b[1].startswith("_") or key[0] in broken else None
        if a[0] == b[0] and a[1] and (not b[1] or b[1].startswith("_na-")):
            return "its name not read by MemProcFS"
        if a[0] == b[0] and a[1] is None:
            return "name overwritten, as Strata says"

    def why_region(key, a, b):
        if key[0] in silent:
            return "MemProcFS gives none for this process"
        if b is None:
            return "left out by MemProcFS (Volatility is asked too)"
        if a is None and key[0] in foreign:
            return "hanging from another process's tree, as Strata says"

    broken = {k[0] for k, d in dlls[1].items() if d[1].startswith("_")}
    cut = {pid for pid in there if sum(k[0] == pid for k in dlls[1]) == 0}
    good = tally("handles", *handles, why=why_handle)
    good &= tally("DLLs", *dlls, why=why_dll)
    return tally("memory regions", *regions, why=why_region) and good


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
            elif not any(data):
                pages["zeros in Strata" + ("" if any(theirs) else
                                           ", nothing there")] += 1
            elif theirs == bytes(data):
                pages["same"] += 1
            else:
                pages["DIFFERENT" if any(theirs) else "not read there"] += 1
    print("compressed memory:")
    for what, n in sorted(pages.items()):
        print("  %s: %d" % (what, n))
    # After the pages: once MemProcFS has a process's regions it reads a page
    # it cannot find from the file that is mapped there.
    good &= network(img, ident, layout, vmm)
    good &= of_each_process(img, ident, layout, procs, vmm)
    return good and pages["same"] > 100 * pages["not read there"] and not any(
        w[:4].isupper() for w in pages)


if __name__ == "__main__":
    sys.exit(0 if {"hiberfil": hiberfil, "image": image}[
        sys.argv[1]](os.path.abspath(sys.argv[2])) else 1)
