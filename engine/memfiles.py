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
A control area is used only if its segment points back at it.

The cache manager reads a file through 256 KB views of its data section,
which the file's shared cache map (_SHARED_CACHE_MAP) lists. A view is
used only if it points back at the map and its file offset is the one its
place in the map's index stands for. Its pages are normally the data
section's own, so they are listed (as section kind "cache") only for a
file with a page the data section does not show, or shows somewhere else;
the two are never joined into one copy. Pages not in memory are left as
zeros in an exported copy and listed, never filled in from anywhere else.
"""

import bisect
import struct

from . import memhandle, memproc, memvad, memvirt
from .memmod import _check, _string, not_a_name

PAGE = 0x1000
FILE_DEVICE_DISK = 0x07
FILE_DEVICE_NETWORK_FILE_SYSTEM = 0x14
MAX_PAGES = 1 << 20           # 4 GiB of one section in memory
MAX_ENTRIES = 1 << 26         # page entries of one section: 256 GiB of file
# The most of one section written to an exported copy: enough for any file
# whose pages are in memory near each other; past it, a damaged offset
# could ask for terabytes of zeros.
MAX_EXPORT = 16 << 30
MAX_SUBSECTIONS = 1 << 16
SECTIONS = (("DataSectionObject", "data"), ("ImageSectionObject", "image"))
CACHE = "cache"
EXPORTABLE = tuple(k for _m, k in SECTIONS) + (CACHE,)
VIEW_SHIFT = 18               # a cache view covers 256 KB of the file
INDEX_SHIFT = 7               # 128 entries in one table of a view index
MAX_INDEX_TABLES = 1 << 12    # tables of one file's view index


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
        self.cut = set()        # sections and maps not read to their end
        self.ends = {}          # (file offset, page): where the file's part
                                # of the page ends, if before the page does
        self.bad_views = 0      # cache views that did not check out
        self.has_cache_map = all(
            self.r.field(*x) for x in (
                ("_SHARED_CACHE_MAP", "FileSize"),
                ("_SHARED_CACHE_MAP", "SectionSize"),
                ("_SHARED_CACHE_MAP", "Vacbs"),
                ("_VACB", "BaseAddress"), ("_VACB", "SharedCacheMap"),
                ("_VACB", "Overlay")))

    def name(self, fo):
        r = self.r
        name = _string(r, fo + r.offset("_FILE_OBJECT", "FileName"))
        return None if not_a_name(name) else name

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
        memory, and the number of its pages that were not.

        A program's sections can be bigger in memory than in the file, for
        what the program fills in itself. That part is not the file's: its
        place in the file is where the next section is. Pages of it are left
        out, and what a page has of it is noted in self.ends."""
        r, p = self.r, self.paging
        image = self.is_image(ca)
        unit = 0x200 if image else PAGE
        subs = []
        sub = ca + self.ca_size
        seen = set()
        entries = 0
        while sub and sub not in seen and len(seen) < MAX_SUBSECTIONS:
            seen.add(sub)
            owner = r.value(sub, "_SUBSECTION", "ControlArea")
            if owner is None or p.canonical(owner) != ca:
                break
            base = r.value(sub, "_SUBSECTION", "SubsectionBase")
            count = r.value(sub, "_SUBSECTION", "PtesInSubsection") or 0
            start = (r.value(sub, "_SUBSECTION", "StartingSector") or 0) \
                * unit
            entries += count
            if entries > MAX_ENTRIES:
                self.cut.add(ca)
                break
            if image and r.field("_SUBSECTION", "NumberOfFullSectors"):
                full = r.value(sub, "_SUBSECTION", "NumberOfFullSectors")
                if full is not None:
                    # One more, as the last sector can be a part of one.
                    held = full + 1 if full or not subs else 0
                    count = min(count, -(-held * unit // PAGE))
            subs.append((start, base, count))
            nxt = r.value(sub, "_SUBSECTION", "NextSubsection")
            sub = p.canonical(nxt) if nxt else 0
        starts = sorted({start for start, _base, count in subs if count})
        out, missing = [], 0
        for start, base, count in subs:
            end = None
            if image:
                at = bisect.bisect_right(starts, start)
                end = starts[at] if at < len(starts) else None
                if end is not None:
                    count = min(count, -(-(end - start) // PAGE))
            here = 0
            for i, pa in self._prototypes(p.canonical(base), count) \
                    if base else ():
                off = start + i * PAGE
                if end is not None and off + PAGE > end:
                    self.ends[off, pa] = end
                out.append((off, pa))
                if len(out) >= MAX_PAGES:
                    self.cut.add(ca)
                    return out, missing
                here += 1
            missing += count - here
        return out, missing

    def cache_map(self, fo):
        """The address of the file's shared cache map, or None."""
        r = self.r
        sop = r.value(fo, "_FILE_OBJECT", "SectionObjectPointer")
        if not sop or not self.has_cache_map:
            return None
        scm = r.value(r.paging.canonical(sop), "_SECTION_OBJECT_POINTERS",
                      "SharedCacheMap")
        return r.paging.canonical(scm) if scm else None

    def views(self, scm):
        """[(file offset, address)] of the cache's views of the file."""
        r = self.r
        size = r.value(scm, "_SHARED_CACHE_MAP", "SectionSize")
        index = r.value(scm, "_SHARED_CACHE_MAP", "Vacbs")
        if not size or size >> 63 or not index:
            return []
        # Up to 32 MB the index is one table with an entry for each view;
        # past that it is a tree of tables of 128 entries.
        shift = VIEW_SHIFT
        while size > 1 << (shift + INDEX_SHIFT):
            shift += INDEX_SHIFT
        out = []
        tables = 0
        todo = [(r.paging.canonical(index), 0, shift)]
        while todo:
            table, start, shift = todo.pop()
            tables += 1
            if tables > MAX_INDEX_TABLES:
                self.cut.add(scm)
                break
            count = min(1 << INDEX_SHIFT,
                        (size - start + (1 << shift) - 1) >> shift)
            for i in range(count):
                entry = r.pointer(table + i * r.ptr)
                if not entry:
                    continue
                off = start + (i << shift)
                if shift > VIEW_SHIFT:
                    todo.append((entry, off, shift - INDEX_SHIFT))
                    continue
                back = r.value(entry, "_VACB", "SharedCacheMap")
                base = r.value(entry, "_VACB", "BaseAddress")
                # The low 16 bits count the view's users.
                at = r.unsigned(entry + r.offset("_VACB", "Overlay"), 8)
                if not back or not base or at is None or \
                        r.paging.canonical(back) != scm or \
                        at & ~0xFFFF != off:
                    self.bad_views += 1
                    continue
                out.append((off, r.paging.canonical(base)))
        return sorted(out)

    def cache_pages(self, scm):
        """[(file offset, physical address)] of the file's pages in memory
        through the cache's views, and the number of its pages that were
        not. A view's pages past the end of the file are not the file's
        and are left out."""
        size = self.r.value(scm, "_SHARED_CACHE_MAP", "FileSize")
        if not size or size >> 63:
            return [], 0
        out = []
        for off, base in self.views(scm):
            for k in range(0, min(1 << VIEW_SHIFT, size - off), PAGE):
                try:
                    pa, _size, state = self.paging.translate(base + k)
                except memvirt.Unavailable:
                    continue
                if state in ("valid", "transition") and \
                        not isinstance(pa, tuple):
                    out.append((off + k, pa))
        return out, (size + PAGE - 1) // PAGE - len(out)

    def section(self, fo, kind):
        """(address of the control area or cache map, pages, number of
        pages not in memory) of one section of the file, or None."""
        if kind == CACHE:
            at = self.cache_map(fo)
            return None if at is None else (at,) + self.cache_pages(at)
        at = self.control_area(fo, {k: m for m, k in SECTIONS}[kind])
        return None if at is None else (at,) + self.pages(at)

    def _prototypes(self, base, count):
        """(index, physical page) for each of `count` prototype entries at
        `base` that names a page still in memory (valid, or in
        transition). Entries are read a page of them at a time, so the
        parts of a big file's array that are not in memory cost one look
        each."""
        fmt = "<I" if self.pte_size == 4 else "<Q"
        i = 0
        while i < count:
            at = base + i * self.pte_size
            n = min(count - i, max(1, (PAGE - at % PAGE) // self.pte_size))
            raw = self.r.raw(at, n * self.pte_size)
            if raw is not None and raw.count(0) != len(raw):
                for k, (pte,) in enumerate(struct.iter_unpack(fmt, raw)):
                    pa = self.paging.page_of(pte) if pte else None
                    if pa is not None:
                        yield i + k, pa
            i += n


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
    "sections": [{"kind": "data" | "image" | "cache", "control_area" (the
    shared cache map's address for "cache"), "size", "pages_in_memory",
    "pages_not"}]}], files with no section in memory left out; and
    findings. A "cache" section also has "pages_only_here", its pages the
    data section does not hold at the same place in memory."""
    f = _Files(phys, ident, layout)
    found = file_objects(phys, ident, layout, procs, progress)
    out, findings = [], []
    skipped = uncaptured = cached = only_files = only_pages = 0
    done_ca = set()

    def not_held(pages):
        return sum(1 for _off, pa in pages
                   if phys.present(pa, PAGE) != [(pa, PAGE)])
    for fo, how in sorted(found.items()):
        if not f.is_file(fo) or not f.on_disk(fo):
            skipped += 1
            continue
        sections = []
        data = {}
        for member, kind in SECTIONS:
            ca = f.control_area(fo, member)
            if ca is None:
                continue
            pages, missing = f.pages(ca)
            if kind == "data":
                data = dict(pages)
            if not pages:
                continue
            if ca not in done_ca:
                uncaptured += not_held(pages)
            sections.append({
                "kind": kind, "control_area": "0x%X" % ca,
                "size": f.segment_size(ca),
                "pages_in_memory": len(pages), "pages_not": missing,
                "shared": ca in done_ca})
            done_ca.add(ca)
        scm = f.cache_map(fo)
        if scm is not None:
            pages, missing = f.cache_pages(scm)
            extra = [x for x in pages if data.get(x[0]) != x[1]]
            if scm not in done_ca:
                cached += bool(pages)
                only_files += bool(extra)
                only_pages += len(extra)
                uncaptured += not_held(extra)
            if extra:
                sections.append({
                    "kind": CACHE, "control_area": "0x%X" % scm,
                    "size": f.r.value(scm, "_SHARED_CACHE_MAP", "FileSize"),
                    "pages_in_memory": len(pages), "pages_not": missing,
                    "pages_only_here": len(extra),
                    "shared": scm in done_ca})
            done_ca.add(scm)
        if sections:
            out.append({"file_object": "0x%X" % fo, "name": f.name(fo),
                        "reached": how, "sections": sections})
    if skipped:
        findings.append(
            "%d file objects were left out: not readable as a file object, "
            "or not on a disk or network file system (pipes, sockets and "
            "devices)." % skipped)
    if uncaptured:
        findings.append(
            "%d pages counted as in memory were at physical addresses this "
            "image does not hold. An exported copy has zeros there, and its "
            "note does not list them." % uncaptured)
    if f.cut:
        findings.append(
            "%d section(s) are bigger than Strata follows (%d page entries, "
            "or %d pages in memory); their counts here stop there."
            % (len(f.cut), MAX_ENTRIES, MAX_PAGES))
    if f.bad_views:
        findings.append(
            "%d view(s) of the Windows file cache were left out: they do not "
            "point back at their file, or give another place in it."
            % f.bad_views)
    if f.has_cache_map:
        findings.append(
            "The Windows file cache was read too, for %d file(s). Its pages "
            "are normally the same ones as the file's data section. %s"
            % (cached, "All of them were, so it adds no rows here."
               if not only_files else
               "For %d file(s) it holds %d page(s) the data section does not "
               "show, and those files have a file cache row of their own. "
               "The two can be from slightly different moments of the "
               "capture, so they are not joined into one copy."
               % (only_files, only_pages)))
    else:
        findings.append(
            "This kernel's layout does not describe the Windows file cache "
            "(its shared cache maps), so it was not read. A file read only "
            "through the cache may show fewer pages here than were in "
            "memory.")
    return {"files": out, "findings": findings}


def find_section(phys, ident, layout, file_object, kind):
    """One file section's pages in memory, or None if the section is not
    there: {"name", "size" (as far as its last page in memory), "pages"
    [(file offset, physical address, length)], "have" [(file offset, length) in
    memory], "left_out" [the offsets of pages too far into the file to
    export (MAX_EXPORT)]}. section_bytes() gives its contents."""
    f = _Files(phys, ident, layout)
    fo = int(file_object, 16)
    if kind not in EXPORTABLE or not f.is_file(fo):
        return None
    section = f.section(fo, kind)
    if section is None or not section[1]:
        return None
    found = section[1]
    found.sort()
    pages, have = [], []
    left_out = [off for off, _ in found if off + PAGE > MAX_EXPORT]
    found = found[:len(found) - len(left_out)]
    size = f.ends.get(found[-1], found[-1][0] + PAGE) if found else 0
    # A page can have been in memory at a physical address the image does
    # not hold: it counts towards the size, and reads as zeros.
    found = [(off, pa) for off, pa in found
             if phys.present(pa, PAGE) == [(pa, PAGE)]]
    for i, (off, pa) in enumerate(found):
        # A program's sections are packed closer in the file than in
        # memory, so a section's last page can run past the start of the
        # next one, whose own page holds the file's bytes from there on. If
        # that one was not in memory, they are not known (f.ends).
        n = PAGE if i + 1 == len(found) else min(PAGE, found[i + 1][0] - off)
        n = min(n, f.ends.get((off, pa), off + PAGE) - off)
        if not n:
            continue
        pages.append((off, pa, n))
        if have and sum(have[-1]) == off:
            have[-1] = (have[-1][0], have[-1][1] + n)
        else:
            have.append((off, n))
    return {"name": f.name(fo), "pages": pages, "have": have,
            "size": size, "left_out": left_out}


def section_bytes(phys, section):
    """The section's contents in pieces, in order, with zeros for the pages
    not in memory: a file of gigabytes is never held whole."""
    pos = 0
    for off, pa, length in section["pages"]:
        while pos < off:
            n = min(off - pos, 1 << 20)
            yield bytes(n)
            pos += n
        yield phys.read_at(pa, length)
        pos = off + length
    while pos < section["size"]:
        n = min(section["size"] - pos, 1 << 20)
        yield bytes(n)
        pos += n


def read_section(phys, ident, layout, file_object, kind):
    """(bytes, [(file offset, length) in memory], file name) of one file
    section held whole, or None if it is not there."""
    s = find_section(phys, ident, layout, file_object, kind)
    if s is None:
        return None
    return b"".join(section_bytes(phys, s)), s["have"], s["name"]


def export_name(name, file_object, kind):
    """A file name for an exported section: the file's own last name part,
    the file object and the section kind, nothing from the path."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join(c if c.isalnum() or c in "._- " else "_" for c in base)
    base = base.strip(" .")[:120] or "file"
    return "%s.%s.%s" % (base, file_object.lower(), kind)


def coverage_note(name, file_object, kind, size, have, source,
                  left_out=()):
    """The text written beside an exported section: which byte ranges came
    from memory; everything else in the file is zeros."""
    lines = [
        "File cached in memory, exported by Strata",
        "Memory image: %s" % source,
        "File name (from the file object): %s" % name,
        "File object: %s" % file_object,
        "Section: %s%s" % (kind, {
            "image": " (pages laid out as the program is in memory, not as "
                     "the file is on disk)",
            CACHE: " (the Windows file cache's views of the file)"}.get(
                kind, "")),
        "Exported size: %d bytes (up to the last page in memory)" % size,
        "Bytes from memory: %d; every other byte is zero because that "
        "page was not in memory." % sum(n for _, n in have),
        "",
        "Ranges from memory (offset, length, hexadecimal):"]
    lines += ["0x%X 0x%X" % (o, n) for o, n in have]
    if left_out:
        lines += ["", "In memory but not exported, because they lie more "
                  "than %d bytes into the file (4 KB pages, offsets in "
                  "hexadecimal):" % MAX_EXPORT]
        lines += ["0x%X" % o for o in left_out]
    return "\n".join(lines) + "\n"
