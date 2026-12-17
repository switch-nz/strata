"""Files cached in a Windows memory image: which pages of each open or
mapped file were in memory, read through the kernel's own structures with
the exact build's layout (engine/kernelsyms.py).

A file object (_FILE_OBJECT) points at its section object pointers: a
data section (the file mapped as data, which is also what the cache
manager reads through) and an image section (the file mapped as a
program). Each section is a control area followed by its subsections;
each subsection holds an array of prototype page entries, one per page of
its part of the file, starting at the file offset its StartingSector
gives (in pages for a data section, in 512-byte sectors for an image
section, whose pages follow the program's layout in memory rather than
the file's). A prototype entry that is valid or in transition names the
physical page holding that part of the file; any other entry means the
page was not in memory.

Files are found the way the processes reach them: through each process's
open file handles and its mapped regions. Only files on a disk or network
file system are read (other file objects are pipes, sockets and devices).
A control area is used only if its segment points back at it. The file
manager's own cache (the shared cache map) is not read here. Pages not in
memory are left as zeros in an exported copy and listed, never filled in
from anywhere else.
"""

from . import memhandle, memproc, memvad, memvirt
from .memmod import _check, _string

PAGE = 0x1000
FILE_DEVICE_DISK = 0x07
FILE_DEVICE_NETWORK_FILE_SYSTEM = 0x14
MAX_PAGES = 1 << 20           # 4 GiB of one section
MAX_SUBSECTIONS = 1 << 16
SECTIONS = (("DataSectionObject", "data"), ("ImageSectionObject", "image"))


class _Files:
    """File objects' sections, read in kernel memory."""

    def __init__(self, phys, ident, layout):
        self.kernel = _check(ident, layout)
        self.layout = layout
        self.paging = memvirt.Paging(phys, int(ident["dtb"], 16),
                                     ident["mode"])
        self.r = memproc._Reader(self.paging, layout)
        self.objects = memhandle._Objects(self.r, self.kernel, layout)
        t = layout["types"]
        self.ca_size = t.get("_CONTROL_AREA", {}).get("size")
        self.pte_size = 4 if ident["mode"] == memvirt.X86 else 8
        ref = t.get("_EX_FAST_REF", {}).get("fields", {}).get("RefCnt")
        self.ref_mask = ~((1 << ref["bits"][1]) - 1) if ref and \
            "bits" in ref else ~0

    def name(self, fo):
        r = self.r
        name = _string(r, fo + r.offset("_FILE_OBJECT", "FileName"))
        return name

    def on_disk(self, fo):
        """True if the file object's device is a disk or network file
        system (not a pipe, socket or other device)."""
        r = self.r
        dev = r.value(fo, "_FILE_OBJECT", "DeviceObject")
        if not dev:
            return False
        kind = r.value(r.paging.canonical(dev), "_DEVICE_OBJECT",
                       "DeviceType")
        return kind in (FILE_DEVICE_DISK, FILE_DEVICE_NETWORK_FILE_SYSTEM)

    def is_file(self, fo):
        return self.objects.type_name(self.objects.header_of(fo)) == "File"

    def control_area(self, fo, member):
        """The section's control area if it checks out, else None."""
        r = self.r
        sop = r.value(fo, "_FILE_OBJECT", "SectionObjectPointer")
        if not sop:
            return None
        ca = r.value(r.paging.canonical(sop), "_SECTION_OBJECT_POINTERS",
                     member)
        if not ca:
            return None
        ca = r.paging.canonical(ca)
        seg = r.value(ca, "_CONTROL_AREA", "Segment")
        if not seg:
            return None
        seg = r.paging.canonical(seg)
        if r.value(seg, "_SEGMENT", "ControlArea") != ca and \
                r.paging.canonical(
                    r.value(seg, "_SEGMENT", "ControlArea") or 0) != ca:
            return None
        return ca

    def is_image(self, ca):
        r = self.r
        return bool(r.value(ca + r.offset("_CONTROL_AREA", "u"),
                            "_MMSECTION_FLAGS", "Image"))

    def segment_size(self, ca):
        r = self.r
        seg = r.paging.canonical(r.value(ca, "_CONTROL_AREA", "Segment"))
        return r.value(seg, "_SEGMENT", "SizeOfSegment")

    def pages(self, ca):
        """[(file offset, physical address)] of the section's pages in
        memory, and the number of its pages that were not."""
        r, p = self.r, self.paging
        unit = 0x200 if self.is_image(ca) else PAGE
        out, missing = [], 0
        sub = ca + self.ca_size
        seen = set()
        while sub and sub not in seen and len(seen) < MAX_SUBSECTIONS:
            seen.add(sub)
            owner = r.value(sub, "_SUBSECTION", "ControlArea")
            if owner is None or p.canonical(owner) != ca:
                break
            base = r.value(sub, "_SUBSECTION", "SubsectionBase")
            count = r.value(sub, "_SUBSECTION", "PtesInSubsection") or 0
            start = (r.value(sub, "_SUBSECTION", "StartingSector") or 0) \
                * unit
            if base and count <= MAX_PAGES:
                base = p.canonical(base)
                for i in range(count):
                    pa = self._prototype(base + i * self.pte_size)
                    if pa is None:
                        missing += 1
                    else:
                        out.append((start + i * PAGE, pa))
                    if len(out) >= MAX_PAGES:
                        return out, missing
            nxt = r.value(sub, "_SUBSECTION", "NextSubsection")
            sub = p.canonical(nxt) if nxt else 0
        return out, missing

    def _prototype(self, at):
        """The physical page a prototype entry names (valid, or in
        transition and so still in memory), else None."""
        p = self.paging
        pte = self.r.unsigned(at, self.pte_size)
        if pte is None:
            return None
        if pte & memvirt.VALID:
            return pte & p.valid_mask
        if pte & memvirt.TRANS and not pte & memvirt.PROTO:
            return pte & p.trans_mask
        return None


def file_objects(phys, ident, layout, procs, progress=None):
    """{file object address: [how it was reached]} for the files the
    processes hold open (handles) or have mapped (regions)."""
    out = {}
    for i, proc in enumerate(procs):
        if progress:
            progress(i / max(1, len(procs)))
        label = "%s (PID %s)" % (proc.get("name"), proc.get("pid"))
        h = memhandle.process_handles(phys, ident, layout, proc)
        for x in h.get("handles", []):
            if x.get("type") == "File" and x.get("object"):
                fo = int(x["object"], 16)
                out.setdefault(fo, set()).add("handle in " + label)
        v = memvad.process_regions(phys, ident, layout, proc)
        for g in v.get("regions", []):
            if g.get("file_object"):
                fo = int(g["file_object"], 16)
                out.setdefault(fo, set()).add("mapped in " + label)
    return {fo: sorted(how) for fo, how in out.items()}


def cached_files(phys, ident, layout, procs, progress=None):
    """The files in memory: [{"file_object", "name", "reached",
    "sections": [{"kind": "data" | "image", "control_area", "size",
    "pages_in_memory", "pages_not"}]}], files with no section in memory
    left out; and findings."""
    f = _Files(phys, ident, layout)
    found = file_objects(phys, ident, layout, procs, progress)
    out, findings = [], []
    skipped = 0
    done_ca = set()
    for fo, how in sorted(found.items()):
        if not f.is_file(fo) or not f.on_disk(fo):
            skipped += 1
            continue
        sections = []
        for member, kind in SECTIONS:
            ca = f.control_area(fo, member)
            if ca is None:
                continue
            pages, missing = f.pages(ca)
            if not pages:
                continue
            sections.append({
                "kind": kind, "control_area": "0x%X" % ca,
                "size": f.segment_size(ca),
                "pages_in_memory": len(pages), "pages_not": missing,
                "shared": ca in done_ca})
            done_ca.add(ca)
        if sections:
            out.append({"file_object": "0x%X" % fo, "name": f.name(fo),
                        "reached": how, "sections": sections})
    if skipped:
        findings.append(
            "%d file objects were left out: not readable as a file object, "
            "or not on a disk or network file system (pipes, sockets and "
            "devices)." % skipped)
    findings.append(
        "Only pages the file's sections held in memory are listed. The "
        "file manager's own cache (its shared cache map) is not read, so a "
        "file read only through the cache may show fewer pages here than "
        "were in memory.")
    return {"files": out, "findings": findings}


def read_section(phys, ident, layout, file_object, kind):
    """One file section's bytes as far as its last page in memory, with
    zeros for pages not in memory: (bytes, [(file offset, length) in
    memory], file name) or None if the section is not there."""
    f = _Files(phys, ident, layout)
    fo = int(file_object, 16)
    member = dict((k, m) for m, k in SECTIONS).get(kind)
    if member is None or not f.is_file(fo):
        return None
    ca = f.control_area(fo, member)
    if ca is None:
        return None
    pages, _missing = f.pages(ca)
    if not pages:
        return None
    end = max(off for off, _ in pages) + PAGE
    data = bytearray(end)
    have = []
    for off, pa in sorted(pages):
        chunk = phys.read_at(pa, PAGE)
        if len(chunk) != PAGE or phys.present(pa, PAGE) != [(pa, PAGE)]:
            continue
        data[off:off + PAGE] = chunk
        if have and have[-1][0] + have[-1][1] == off:
            have[-1] = (have[-1][0], have[-1][1] + PAGE)
        else:
            have.append((off, PAGE))
    return bytes(data), have, f.name(fo)


def export_name(name, file_object, kind):
    """A file name for an exported section: the file's own last name part,
    the file object and the section kind, nothing from the path."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join(c if c.isalnum() or c in "._- " else "_" for c in base)
    base = base.strip(" .")[:120] or "file"
    return "%s.%s.%s" % (base, file_object.lower(), kind)


def coverage_note(name, file_object, kind, size, have, source):
    """The text written beside an exported section: which byte ranges came
    from memory; everything else in the file is zeros."""
    lines = [
        "File cached in memory, exported by Strata",
        "Memory image: %s" % source,
        "File name (from the file object): %s" % name,
        "File object: %s" % file_object,
        "Section: %s%s" % (kind, " (pages laid out as the program is "
                                "in memory, not as the file is on disk)"
                           if kind == "image" else ""),
        "Exported size: %d bytes (up to the last page in memory)" % size,
        "Bytes from memory: %d; every other byte is zero because that "
        "page was not in memory." % sum(n for _, n in have),
        "",
        "Ranges from memory (offset, length, hexadecimal):"]
    lines += ["0x%X 0x%X" % (o, n) for o, n in have]
    return "\n".join(lines) + "\n"
