"""Memory image builders for tests: LiME and Microsoft crash dumps written
from a physical address space the caller supplies, so what each address
holds is known before any reader sees the file.

`memory` is a callable read(address, length) -> bytes (or a bytes object);
`ranges` are (physical address, length) pairs, page aligned for crash dumps.
Only the fields the container needs are filled; everything else in a crash
dump header is the "PAGE" fill Windows itself writes.
"""

import struct

PAGE = 0x1000


def _reader(memory):
    if callable(memory):
        return memory
    return lambda at, n: bytes(memory[at:at + n]).ljust(n, b"\0")


def _copy(out, read, at, n):
    while n:
        k = min(n, 1 << 22)
        out.write(read(at, k))
        at += k
        n -= k


def write_lime(path, memory, ranges, version=1, trailing=b""):
    read = _reader(memory)
    with open(path, "wb") as out:
        for at, n in ranges:
            out.write(struct.pack("<IIQQ8s", 0x4C694D45, version, at,
                                  at + n - 1, b"\0" * 8))
            _copy(out, read, at, n)
        out.write(trailing)


def _header(wide, dump_type, build=19041, machine=None, dtb=0x1AD000,
            systime=0x01DB8EB6F7A2C000):
    size = 0x2000 if wide else 0x1000
    h = bytearray(b"PAGE" * (size // 4))
    h[0:8] = b"PAGEDU64" if wide else b"PAGEDUMP"
    struct.pack_into("<II", h, 8, 0xF, build)
    if wide:
        struct.pack_into("<Q", h, 0x10, dtb)
        struct.pack_into("<II", h, 0x30, machine or 0x8664, 2)
        struct.pack_into("<I", h, 0x38, 0xE2)
        struct.pack_into("<I", h, 0xF98, dump_type)
        struct.pack_into("<Q", h, 0xFA8, systime)
    else:
        struct.pack_into("<I", h, 0x10, dtb)
        struct.pack_into("<II", h, 0x20, machine or 0x14C, 1)
        struct.pack_into("<I", h, 0x28, 0xE2)
        h[0x5C] = 0
        struct.pack_into("<I", h, 0xF88, dump_type)
        struct.pack_into("<Q", h, 0xFC0, systime)
    return h


def write_complete_dump(path, memory, ranges, wide=True, pages=None,
                        truncate=None, trailing=b"", **kw):
    """A complete memory dump (type 1): runs listed in the header, pages
    stored after it in run order. `pages` overrides the header's total."""
    read = _reader(memory)
    h = _header(wide, 1, **kw)
    at = 0x88 if wide else 0x64
    total = sum(n for _, n in ranges) // PAGE
    struct.pack_into("<II", h, at, len(ranges),
                     total if pages is None else pages)
    for i, (base, n) in enumerate(ranges):
        if wide:
            struct.pack_into("<QQ", h, at + 16 + 16 * i, base // PAGE,
                             n // PAGE)
        else:
            struct.pack_into("<II", h, at + 8 + 8 * i, base // PAGE,
                             n // PAGE)
    with open(path, "wb") as out:
        out.write(h)
        for base, n in ranges:
            _copy(out, read, base, n)
        out.write(trailing)
        if truncate is not None:
            out.truncate(truncate)


def write_bitmap_dump(path, memory, ranges, bits, wide=True, kernel=False,
                      pages=None, truncate=None, trailing=b"", **kw):
    """A bitmap dump (type 5): one bit per physical page up to `bits`,
    pages stored in address order after the bitmap."""
    read = _reader(memory)
    h = _header(wide, 5, **kw)
    bitmap = bytearray((bits + 7) // 8)
    count = 0
    for base, n in ranges:
        for p in range(base // PAGE, (base + n) // PAGE):
            bitmap[p // 8] |= 1 << (p % 8)
            count += 1
    first = len(h) + 0x38 + len(bitmap)
    first = (first + PAGE - 1) // PAGE * PAGE
    summary = bytearray(0x38)
    summary[0:8] = (b"SDMP" if kernel else b"FDMP") + b"DUMP"
    struct.pack_into("<QQQ", summary, 0x20, first,
                     count if pages is None else pages, bits)
    with open(path, "wb") as out:
        out.write(h)
        out.write(summary)
        out.write(bitmap)
        out.write(b"\0" * (first - out.tell()))
        for base, n in sorted(ranges):
            _copy(out, read, base, n)
        out.write(trailing)
        if truncate is not None:
            out.truncate(truncate)


# --- page tables ----------------------------------------------------------------

class PagedMemory:
    """A physical memory image holding Windows-style page tables built
    here, entry by entry, with a record of what every mapped virtual page
    should translate to, so a reader is checked against the builder's own
    bookkeeping and not against itself.

    mode is "x64", "pae", "x86" or "arm64". Pages are allocated from 1 MiB
    up. ARM64 descriptors follow the VMSAv8-64 4 KiB-granule formats:
    table and page descriptors with bits 1:0 = 11, blocks with 01, the
    access flag (bit 10) and inner-shareable bits set on pages; entries
    that are not valid keep Windows' x64 software forms, which an ARM64
    reader does not read."""

    # ARM64 descriptors: table, page, block.
    ARM_TABLE, ARM_PAGE, ARM_BLOCK = 0x3, 0x743, 0x741

    LEVELS = {"x64": ((39, 9), (30, 9), (21, 9), (12, 9)),
              "arm64": ((39, 9), (30, 9), (21, 9), (12, 9)),
              "pae": ((30, 2), (21, 9), (12, 9)),
              "x86": ((22, 10), (12, 10))}

    def __init__(self, mode, size=32 << 20, self_index=None):
        self.mode = mode
        self.mem = bytearray(size)
        self.next = 0x100000
        self.width = 4 if mode == "x86" else 8
        self.fmt = "<I" if mode == "x86" else "<Q"
        self.expect = {}        # va page -> (pa page or None, state)
        if mode == "pae":
            # Windows' PAE layout: the page-directory-pointer table, then
            # its four page directories, the last mapping itself at index 3.
            self.dtb = self.alloc(5)
            for i in range(4):
                self._set(self.dtb + 8 * i, self.dtb + (i + 1) * PAGE | 1)
            pd3 = self.dtb + 4 * PAGE
            for i in range(4):
                self._set(pd3 + 8 * i, self.dtb + (i + 1) * PAGE | 0x63)
        else:
            self.dtb = self.alloc()
            index = self_index if self_index is not None else (
                0x1ED if mode in ("x64", "arm64") else 0x300)
            self._set(self.dtb + index * self.width, self.dtb | (
                self.ARM_TABLE if mode == "arm64" else 0x63))
        self.tables = {}

    def alloc(self, n=1):
        at = self.next
        self.next += n * PAGE
        return at

    def _get(self, at):
        return struct.unpack_from(self.fmt, self.mem, at)[0]

    def _set(self, at, value):
        struct.pack_into(self.fmt, self.mem, at, value)

    def _slot(self, va, depth_stop):
        """Physical address of the entry for `va` at level `depth_stop`,
        creating valid tables above it as needed."""
        levels = self.LEVELS[self.mode]
        base = self.dtb
        for depth, (shift, bits) in enumerate(levels):
            index = (va >> shift) & ((1 << bits) - 1)
            slot = base + index * self.width
            if self.mode == "pae" and depth == 0:
                slot = self.dtb + index * 8
            if depth == depth_stop:
                return slot
            e = self._get(slot)
            if not e & 1:
                t = self.alloc()
                e = t | (1 if self.mode == "pae" and depth == 0 else
                         self.ARM_TABLE if self.mode == "arm64" else 0x63)
                self._set(slot, e)
            base = e & (0xFFFFF000 if self.mode == "x86"
                        else 0x000FFFFFFFFFF000)
        raise ValueError(depth_stop)

    def map(self, va, pa=None, state="valid", flags=None):
        """Map one 4 KiB page; returns its physical address. On ARM64 a
        page in transition is not read, so it is expected absent."""
        pa = self.alloc() if pa is None else pa
        if flags is None:
            flags = self.ARM_PAGE if self.mode == "arm64" else 0x63
        last = len(self.LEVELS[self.mode]) - 1
        entry = pa | flags if state == "valid" else \
            pa | 0x800 | 0x80 | 0x20     # transition; protection bits set
        self._set(self._slot(va, last), entry)
        self.expect[va & ~0xFFF] = (pa, state) if state == "valid" or \
            self.mode != "arm64" else (None, None)
        return pa

    def map_large(self, va, pa):
        """A 2 MiB page (x64, PAE) or 4 MiB page (x86) at the level above."""
        last = len(self.LEVELS[self.mode]) - 1
        size = 1 << self.LEVELS[self.mode][last - 1][0]
        self._set(self._slot(va, last - 1), pa | (
            self.ARM_BLOCK if self.mode == "arm64" else 0xE3))
        for off in range(0, size, PAGE):
            self.expect[(va & ~(size - 1)) + off] = (pa + off, "valid")

    def unmapped(self, va, entry):
        """A leaf entry that is not valid (page file, prototype, demand
        zero, zero)."""
        last = len(self.LEVELS[self.mode]) - 1
        self._set(self._slot(va, last), entry)
        self.expect[va & ~0xFFF] = (None, None)

    def write(self, pa, data):
        self.mem[pa:pa + len(data)] = data

    def write_virtual(self, va, data):
        for off in range(0, len(data), PAGE):
            pa = self.expect[(va + off) & ~0xFFF][0]
            self.write(pa + ((va + off) & 0xFFF),
                       data[off:off + PAGE - ((va + off) & 0xFFF)])


def kernel_pe(pdb=b"ntkrnlmp.pdb", guid=bytes(range(16)), age=3, x64=True,
              size=0x6000, stamp=0x5F5E1000, machine=None):
    """A minimal PE image whose debug directory names `pdb`: what Strata's
    kernel identification needs and nothing more."""
    img = bytearray(size)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x80)
    img[0x80:0x84] = b"PE\0\0"
    if machine is None:
        machine = 0x8664 if x64 else 0x14C
    struct.pack_into("<HHI", img, 0x84, machine, 1, stamp)
    opt = 0x98
    struct.pack_into("<H", img, opt, 0x20B if x64 else 0x10B)
    struct.pack_into("<I", img, opt + 56, size)
    dirs = opt + (112 if x64 else 96)
    debug_rva, cv_rva = 0x2000, 0x3010
    struct.pack_into("<II", img, dirs + 6 * 8, debug_rva, 28)
    struct.pack_into("<IIHHIIII", img, debug_rva, 0, stamp, 0, 0, 2,
                     24 + len(pdb) + 1, cv_rva, cv_rva)
    rec = b"RSDS" + guid + struct.pack("<I", age) + pdb + b"\0"
    img[cv_rva:cv_rva + len(rec)] = rec
    return bytes(img)


def transition_table(paged, va):
    """Put the entry above `va`'s page table into transition, with bit 7
    (a protection bit in that format, the large-page bit only in a valid
    entry) set, as Windows does when a page table page leaves the working
    set but stays in memory."""
    last = len(paged.LEVELS[paged.mode]) - 1
    slot = paged._slot(va, last - 1)
    e = paged._get(slot)
    frame = e & (0xFFFFF000 if paged.mode == "x86" else 0x000FFFFFFFFFF000)
    paged._set(slot, frame | 0x800 | 0x80 | 0x20)
    size = 1 << paged.LEVELS[paged.mode][last - 1][0]
    lo = va & ~(size - 1)
    for page, (pa, state) in list(paged.expect.items()):
        if lo <= page < lo + size and pa is not None:
            # ARM64 reads no entry that is not valid, tables included.
            paged.expect[page] = (pa, "transition") \
                if paged.mode != "arm64" else (None, None)


def windows_like(mode):
    """A PagedMemory with a kernel image, KUSER_SHARED_DATA, every kind of
    entry, and a loose copy of a kernel debug record that nothing maps.
    Returns (paged, kernel base, facts)."""
    x64 = mode in ("x64", "arm64")
    p = PagedMemory(mode)
    kbase = 0xFFFFF80012340000 if x64 else 0x804D7000
    guid = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    pe = kernel_pe(b"ntkrnlmp.pdb" if x64 else b"ntkrnlpa.pdb"
                   if mode == "pae" else b"ntoskrnl.pdb", guid, 7, x64,
                   machine=0xAA64 if mode == "arm64" else None)
    # The kernel's pages deliberately out of order in physical memory.
    pages = [p.alloc() for _ in range(len(pe) // PAGE)]
    for i, pa in enumerate(reversed(pages)):
        p.map(kbase + i * PAGE, pa)
    p.write_virtual(kbase, pe)
    kuser = 0xFFFFF78000000000 if x64 else 0xFFDF0000
    pa = p.map(kuser)
    shared = bytearray(PAGE)
    struct.pack_into("<I", shared, 0x260, 19045 if x64 else 0)
    struct.pack_into("<II", shared, 0x26C, 10 if x64 else 5, 0 if x64 else 1)
    p.write(pa, bytes(shared))
    # A loose copy of a different kernel's record, mapped by nothing.
    loose = p.alloc()
    p.write(loose + 0x100, b"RSDS" + bytes(16) + struct.pack("<I", 1) +
            b"ntkrnlmp.pdb\0")
    user = 0x10000
    p.map(user, state="valid", flags=None if mode == "arm64" else 0x67)
    p.map(user + PAGE, state="transition")
    p.unmapped(user + 2 * PAGE, 0x00000123_00000080 if mode != "x86"
               else 0x12300080)                         # page file
    p.unmapped(user + 3 * PAGE, 0x400 | 0x80)          # prototype
    p.unmapped(user + 4 * PAGE, 0x80)                   # demand zero
    big = 0x40000000 if mode != "x86" else 0x40000000
    p.map_large(big, 0x1000000 if mode != "x86" else 0x1400000)
    # A page table in transition, whose entry has bit 7 set.
    tva = (0x7FF000000000 if x64 else 0x60000000)
    p.map(tva, state="valid")
    p.map(tva + PAGE, state="valid")
    transition_table(p, tva)
    # The GUID as the symbol server spells it: the first three fields are
    # little-endian in the record.
    return p, kbase, {"guid": "33221100554477668899AABBCCDDEEFF", "age": 7}


# --- Windows XP hibernation files --------------------------------------------

def xpress_plain(data):
    """Plain LZ77 Xpress ([MS-XCA] 2.4), greedy matches through a 3-byte
    hash: enough for tests to give the reader real matches, long lengths
    and shared length nibbles."""
    out = bytearray()
    flag_at, count, flags = None, 0, 0
    half = None
    heads = {}
    i, n = 0, len(data)

    def item(bit):
        nonlocal flag_at, count, flags
        if count == 0:
            if flag_at is not None:
                struct.pack_into("<I", out, flag_at, flags)
            flag_at = len(out)
            out.extend(b"\0\0\0\0")
            count, flags = 32, 0
        count -= 1
        if bit:
            flags |= 1 << count

    while i < n:
        best = 0
        cand = heads.get(data[i:i + 3]) if i + 3 <= n else None
        if cand is not None and i - cand <= 8192:
            k = 0
            while i + k < n and k < 0xFFFF and data[cand + k] == data[i + k]:
                k += 1
            best = k
        if i + 3 <= n:
            heads[data[i:i + 3]] = i
        if best < 3:
            item(0)
            out.append(data[i])
            i += 1
            continue
        item(1)
        length = best - 3
        word = (i - cand - 1) << 3
        if length < 7:
            out += struct.pack("<H", word | length)
        else:
            out += struct.pack("<H", word | 7)
            rest = length - 7
            nib = min(rest, 15)
            if half is None:
                half = len(out)
                out.append(nib)
            else:
                out[half] |= nib << 4
                half = None
            if rest >= 15:
                rest -= 15
                if rest < 255:
                    out.append(rest)
                else:
                    out.append(255)
                    out += struct.pack("<H", length)
        for j in range(i + 1, min(i + best, n - 2)):
            heads[data[j:j + 3]] = j
        i += best
    if flag_at is not None:
        flags |= (1 << count) - 1       # unused bits set, as Windows does
        struct.pack_into("<I", out, flag_at, flags)
    return bytes(out)


def write_hiberfil(path, memory, ranges, zero_header=False,
                   ranges_per_table=2, raw_blocks=(), first_table=1):
    """A Windows XP x86 hibernation file: header page (or zeros, as after
    resume), then tables of page ranges each followed by its pages in
    Xpress blocks of up to 16 pages. Blocks numbered in `raw_blocks` are
    stored uncompressed, as Windows does when compression gains nothing."""
    read = _reader(memory)
    pages = [[(at // PAGE, (at + n) // PAGE)] for at, n in ranges]
    groups = [sum(pages[k:k + ranges_per_table], [])
              for k in range(0, len(pages), ranges_per_table)]
    out = bytearray(PAGE * first_table)
    if not zero_header:
        out[0:4] = b"hibr"
        struct.pack_into("<I", out, 0x14, PAGE)
        struct.pack_into("<Q", out, 0x20, 128930000000000000)
        struct.pack_into("<I", out, 0x54, sum(n for _, n in ranges) // PAGE)
        struct.pack_into("<I", out, 0x58, first_table)
    block_no = 0
    for g, group in enumerate(groups):
        table_at = len(out)
        table = bytearray(PAGE)
        struct.pack_into("<I", table, 0xC, len(group))
        for k, (s, e) in enumerate(group, 1):
            struct.pack_into("<II", table, k * 20 + 8, s, e)
        out += table
        pns = [p for s, e in group for p in range(s, e)]
        for b in range(0, len(pns), 16):
            chunk = b"".join(read(p * PAGE, PAGE) for p in pns[b:b + 16])
            body = chunk if block_no in raw_blocks else xpress_plain(chunk)
            hdr = bytearray(0x20)
            hdr[:8] = b"\x81\x81xpress"
            hdr[8] = len(chunk) // PAGE - 1
            struct.pack_into("<I", hdr, 9, (len(body) - 1) << 2)
            out += hdr + body + b"\0" * (-len(body) % 8)
            block_no += 1
        out += b"\0" * (-len(out) % PAGE)
        if g + 1 < len(groups):
            struct.pack_into("<I", out, table_at + 4, len(out) // PAGE)
    with open(path, "wb") as fh:
        fh.write(out)
