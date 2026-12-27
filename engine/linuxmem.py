"""Which Linux kernel a memory image holds, and what it needs to be read:
its page tables, its symbols and its structure layout, all from the image.

Everything comes from the running kernel itself, so nothing is guessed from
a version number and nothing has to be supplied:

- The kernel keeps a page of facts for crash dump tools (vmcoreinfo,
  documented in Documentation/admin-guide/kdump/vmcoreinfo.rst): its
  release, its build ID, where it was loaded (phys_base, KERNELOFFSET) and
  the address of its own page table.
- Its symbol table (kallsyms) is in its read-only data. Kernels from 6.0 on
  give its address in vmcoreinfo; older ones are searched for it. Either
  way it is used only when the addresses it gives for symbols that
  vmcoreinfo names too are the same.
- Its structure layout is the type information the kernel carries (BTF,
  engine/btf.py). A kernel built without it, as most were before 2020, is
  identified and not read further.

A vmcoreinfo page counts only when the page table it names maps the
kernel's own code to where it says that code is: leftovers of an earlier
boot, or a copy in a file, do not.

x86-64 only, with four- or five-level page tables.
"""

import re
import struct

from . import btf as btf_mod
from . import memvirt

KERNEL_MAP = 0xFFFFFFFF80000000         # __START_KERNEL_map
KERNEL_MAP_SIZE = 1 << 30
PAGE = memvirt.PAGE
MAX_SYMBOLS = 1 << 21
# Of the kernel in memory, looked at for its symbols at a time, and kept from one
# part to the next: more than a symbol table can take.
PART, KEEP_PART = 80 << 20, 44 << 20
MAX_BTF = 64 << 20

NOTE = re.compile(rb"OSRELEASE=([^\s\x00%]{1,64})\n")
LINE = re.compile(r"(?:(\w+)\(([\w.]+)\)|([\w-]+))=(\S*)$")


class LinuxError(Exception):

    def __init__(self, message):
        super().__init__(message)
        self.message = message


class LinuxPaging(memvirt.Paging):
    """x86-64 translation as Linux uses it. Of the entries that are not
    present only one kind still names a page in memory: a page whose
    access was taken away (PROT_NONE, or for NUMA balancing), which keeps
    bit 8 and stores its frame number inverted. Any other has been swapped
    out or never read in."""

    def __init__(self, phys, dtb, five=False, sme_mask=0):
        super().__init__(phys, dtb, memvirt.X64, pagefiles=(), pfn=False)
        self.pagefiles = self.store = self.converted = None
        self.five = five
        if five:
            self.levels = ((48, 9, False),) + self.levels
            self.va_bits = 57
        # AMD memory encryption marks encrypted pages in the entry.
        self.valid_mask &= ~sme_mask

    def _next(self, entry, depth=None):
        if entry & memvirt.VALID:
            return entry & self.valid_mask, "valid"
        if entry & 0x100 and depth == len(self.levels) - 1:
            return ~entry & self.valid_mask, "valid"
        return None

    def _why(self, entry):
        if not entry:
            return "not mapped, or not read in from its file"
        return "swapped out, or being moved"

    def canonical(self, va):
        top = self.va_bits - 1
        return va | (1 << 64) - (1 << top) if va & (1 << top) else va


def parse_note(raw):
    """vmcoreinfo text as {"OSRELEASE": ..., ("SYMBOL", name): number...}."""
    out = {}
    for line in raw.split(b"\0", 1)[0].decode("latin-1").split("\n"):
        m = LINE.match(line)
        if not m:
            continue
        kind, name, key, value = m.groups()
        if not kind:
            out[key] = value
            continue
        try:
            out[kind, name] = int(value, 16 if kind == "SYMBOL" else 0)
        except ValueError:
            pass
    return out


def find_notes(phys):
    """Candidate vmcoreinfo texts: [(physical address, parsed)]."""
    out = []
    for start, length in phys.runs_present():
        pos = start
        while pos < start + length:
            n = min(1 << 24, start + length - pos)
            data = phys.read_at(pos, n + PAGE)
            for m in NOTE.finditer(data):
                if m.start() < n:
                    d = parse_note(data[m.start():m.start() + PAGE])
                    if ("SYMBOL", "swapper_pg_dir") in d or \
                            ("SYMBOL", "init_top_pgt") in d:
                        out.append((pos + m.start(), d))
            pos += n
    return out


def _paging_of(phys, d):
    """The kernel's page tables as one vmcoreinfo describes them, or None
    when they are not there."""
    top = d.get(("SYMBOL", "init_top_pgt"),
                d.get(("SYMBOL", "swapper_pg_dir")))
    base, text = d.get(("NUMBER", "phys_base")), d.get(("SYMBOL", "_stext"))
    if None in (top, base, text) or not all(
            KERNEL_MAP <= v < KERNEL_MAP + KERNEL_MAP_SIZE
            for v in (top, text)):
        return None
    dtb = top - KERNEL_MAP + base
    if dtb < 0 or dtb % PAGE:
        return None
    paging = LinuxPaging(phys, dtb, bool(d.get(
        ("NUMBER", "pgtable_l5_enabled"))), d.get(("NUMBER", "sme_mask"), 0))
    try:
        for va in (text, top):
            if paging.translate(va)[0] != va - KERNEL_MAP + base:
                return None
    except memvirt.Unavailable:
        return None
    return paging


# --- the symbol table -----------------------------------------------------------

def _align8(v):
    return v + 7 & ~7


def _tokens(table, index):
    """The 256 pieces names are built from, or None when the table and its
    index do not agree."""
    out, pos = [], 0
    for i in range(256):
        if struct.unpack_from("<H", index, i * 2)[0] != pos:
            return None
        end = table.find(b"\0", pos)
        if end < 0:
            return None
        out.append(table[pos:end])
        pos = end + 1
    return out


def _names(data, count, long_form):
    """(each name's (start, length) in `data`, where the last one ends).
    From 6.1 on a length above 127 takes two bytes."""
    out, pos = [], 0
    for _ in range(count):
        n = data[pos]
        pos += 1
        if long_form and n & 0x80:
            n = n & 0x7F | data[pos] << 7
            pos += 1
        out.append((pos, n))
        pos += n
    if pos > len(data):
        raise IndexError
    return out, pos


def _decode(data, spans, tokens):
    out = []
    for start, n in spans:
        s = b"".join([tokens[c] for c in data[start:start + n]])
        out.append((s[:1].decode("latin-1"), s[1:].decode("utf-8",
                                                          "replace")))
    return out


def _addresses(raw, count, base, table_va):
    """The ways kernels have stored symbol addresses, newest last: relative
    to the lowest one with CPU-local symbols kept apart, plainly relative
    to it, and each relative to its own place in the table."""
    signed = struct.unpack("<%di" % count, raw)
    mask = (1 << 64) - 1
    if base is not None:
        yield [v if v >= 0 else (base - 1 - v) & mask for v in signed]
        yield [base + (v & 0xFFFFFFFF) & mask for v in signed]
    yield [table_va + 4 * i + v & mask for i, v in enumerate(signed)]


class Symbols:

    def __init__(self, entries):
        self.count = len(entries)
        self._by_name = {}
        for (_kind, name), va in entries:
            self._by_name.setdefault(name, []).append(va)

    def get(self, name):
        """The address of `name`; None when there is no such symbol or more
        than one address goes by it."""
        got = set(self._by_name.get(name, ()))
        return got.pop() if len(got) == 1 else None


def _checked(d, names, choices):
    """Symbols from the first way of storing addresses that agrees with
    every symbol vmcoreinfo names too (two of them at least)."""
    known = [(k[1], v) for k, v in d.items() if k[0] == "SYMBOL"
             and k[1] in ("init_uts_ns", "swapper_pg_dir", "init_top_pgt",
                          "_stext", "node_online_map", "node_data",
                          "kallsyms_names", "clear_seq", "prb")]
    for addresses in choices:
        s = Symbols(list(zip(names, addresses)))
        there = [(s.get(n), v) for n, v in known if s.get(n) is not None]
        if len(there) >= 2 and all(a == b for a, b in there):
            return s
    return None


def _named_symbols(paging, d):
    """The symbol table where vmcoreinfo says it is (6.0 and later)."""
    at = {n: d.get(("SYMBOL", "kallsyms_" + n)) for n in (
        "names", "num_syms", "token_table", "token_index", "offsets",
        "relative_base")}
    if any(v is None for n, v in at.items() if n != "relative_base"):
        return None
    read = paging.read_present
    raw = read(at["num_syms"], 4)
    count = struct.unpack("<I", raw)[0] if raw else 0
    if not 0 < count <= MAX_SYMBOLS:
        return None
    index, table = read(at["token_index"], 512), \
        read(at["token_table"], at["token_index"] - at["token_table"]) \
        if 0 < at["token_index"] - at["token_table"] < 1 << 16 else None
    after = min((v for v in at.values() if v and v > at["names"]),
                default=0) - at["names"]
    offsets = read(at["offsets"], count * 4)
    if not index or not table or not offsets or not 0 < after < 64 << 20:
        return None
    names, tokens = read(at["names"], after), _tokens(table, index)
    base = read(at["relative_base"], 8) if at["relative_base"] else None
    if not names or not tokens:
        return None
    for long_form in (True, False):
        try:
            spans, _ = _names(names, count, long_form)
        except IndexError:
            continue
        s = _checked(d, _decode(names, spans, tokens), _addresses(
            offsets, count, struct.unpack("<Q", base)[0] if base else None,
            at["offsets"]))
        if s:
            return s
    return None


def _found_symbols(paging, d):
    """The symbol table of a kernel before 6.0, whose vmcoreinfo does not
    say where it is: found by its own shape. It holds, in this order and
    each aligned to 8 bytes, the offsets, the base they count from, the
    number of names, the names, the place of every 256th name, and the
    token table and its index."""
    text = d["SYMBOL", "_stext"]
    for va, pa, length, _state in paging.walk(text & ~(PAGE - 1),
                                              KERNEL_MAP + KERNEL_MAP_SIZE):
        # A damaged page table can give a range far longer than a kernel, so
        # it is gone through in parts, each with the end of the one before.
        data, at = b"", 0
        while at < length:
            take = min(length - at, PART - len(data))
            if not paging.phys.present(pa + at, take):
                data, at = b"", at + take       # none of it was captured
                continue
            data += paging.read(va + at, take)[0]
            at += take
            for base in dict.fromkeys((text, text & ~0x1FFFFF)):
                s = _symbols_with(d, data, base)
                if s:
                    return s
            data = data[PART - KEEP_PART:]
    return None


def _symbols_with(d, data, base):
    needle, i = struct.pack("<Q", base), -1
    while True:
        i = data.find(needle, i + 1)
        if i < 0:
            return None
        if i % 8 or i + 16 > len(data):
            continue
        count, zero = struct.unpack_from("<II", data, i + 8)
        if zero or not 1000 < count <= MAX_SYMBOLS or i < _align8(count * 4):
            continue
        s = _symbols_at(d, data, i, count, base)
        if s:
            return s


def _symbols_at(d, data, i, count, base):
    names_at = i + 16
    names = data[names_at:names_at + (32 << 20)]
    try:
        spans, end = _names(names, count, False)
    except IndexError:
        return None
    marks_at, marks = _align8(end), (count + 255) >> 8
    # Each place is that of a name's length byte.
    want = [spans[k * 256][0] - 1 for k in range(marks)]
    if names[marks_at:marks_at + marks * 4] != struct.pack(
            "<%dI" % marks, *want):
        return None
    table_at = _align8(marks_at + marks * 4)
    table = names[table_at:table_at + (1 << 15)]
    end = -1
    for _ in range(256):
        end = table.find(b"\0", end + 1)
        if end < 0:
            return None
    index_at = _align8(end + 1)
    if index_at + 512 > len(table):
        return None
    tokens = _tokens(table, table[index_at:index_at + 512])
    if tokens is None:
        return None
    off_at = i - _align8(count * 4)
    return _checked(d, _decode(names, spans, tokens), _addresses(
        data[off_at:off_at + count * 4], count, base, 0))


# --- putting it together ----------------------------------------------------------

class Kernel:
    """One identified kernel: `paging` (its own page tables), `symbols` and
    `types` (None, with the reason in `why_not`, when they are not in the
    image), and typed reads of its memory."""

    def __init__(self, phys, note_pa, d, paging):
        self.phys, self.note, self.note_pa = phys, d, note_pa
        self.paging = paging
        self.release = d.get("OSRELEASE", "")
        self.build_id = d.get("BUILD-ID")
        self.key = self.release + (
            " build ID " + self.build_id if self.build_id else "")
        self.symbols = self.types = self.why_not = None

    def load(self):
        """Read the symbols and types, once."""
        if self.symbols is not None or self.why_not is not None:
            return self
        s = _named_symbols(self.paging, self.note) or \
            _found_symbols(self.paging, self.note)
        if s is None:
            self.why_not = (
                "The kernel's symbol table was not found complete in the "
                "captured memory, so its processes can't be read.")
            return self
        self.symbols = s
        lo, hi = s.get("__start_BTF"), s.get("__stop_BTF")
        if lo is None or hi is None or not 0 < hi - lo <= MAX_BTF:
            self.why_not = (
                "This kernel was built without type information (BTF), so "
                "the layout of its structures is not in the image and its "
                "processes can't be read.")
            return self
        raw = self.paging.read_present(lo, hi - lo)
        if raw is None:
            self.why_not = (
                "Part of the kernel's type information (BTF) is not in the "
                "captured memory, so its processes can't be read.")
            return self
        try:
            self.types = btf_mod.Btf(raw)
        except btf_mod.BtfError as exc:
            self.why_not = "The kernel's type information can't be read: " \
                + exc.message
        return self

    def symbol(self, name):
        va = self.symbols.get(name)
        if va is None:
            raise LinuxError("This kernel has no symbol %s, or more than "
                             "one." % name)
        return va

    def unsigned(self, va, size):
        raw = self.paging.read_present(va, size)
        return None if raw is None else int.from_bytes(raw, "little")

    def text(self, va, limit):
        """The NUL-terminated text at `va`, or None if its end is not
        within `limit` bytes or part of it is not in memory."""
        out = b""
        while len(out) < limit:
            n = min(limit - len(out), PAGE - (va + len(out)) % PAGE)
            raw = self.paging.read_present(va + len(out), n)
            if raw is None:
                return None
            out += raw
            if b"\0" in raw:
                return out.split(b"\0", 1)[0].decode("utf-8",
                                                     "backslashreplace")
        return None

    def pointer(self, va):
        return self.unsigned(va, 8)

    def value(self, va, name, path):
        """A member of the `struct name` at `va`, as an unsigned number."""
        off, size, _t = self.types.field(name, path)
        if size not in (1, 2, 4, 8):
            raise LinuxError("%s.%s is not a number." % (name, path))
        return self.unsigned(va + off, size)

    def ring(self, head, limit=1 << 16):
        """([the entries of the kernel's circular list headed at `head`],
        whether it was walked whole). Each entry's link back is checked;
        where one does not agree the rest is walked from the other end."""
        nxt = self.types.offset("list_head", "next")
        prv = self.types.offset("list_head", "prev")
        out, seen = [], {head}
        for ahead, back in ((nxt, prv), (prv, nxt)):
            part, last, cur = [], head, self.pointer(head + ahead)
            while cur and cur not in seen and len(seen) < limit and \
                    self.pointer(cur + back) == last:
                seen.add(cur)
                part.append(cur)
                last, cur = cur, self.pointer(cur + ahead)
            if ahead == nxt:
                out = part
                if cur == head and self.pointer(head + prv) == last:
                    return out, True
            else:
                out += reversed(part)
        return out, False

    def chain(self, node, limit=1 << 16):
        """([the entries of a hash bucket's list that starts at `node`],
        whether its end was reached). It ends with 0, or, in lists read
        without a lock, with an odd number."""
        nxt = self.types.offset("hlist_node", "next")
        out, seen = [], set()
        while node and not node & 1:
            if node in seen or len(out) >= limit:
                return out, False
            seen.add(node)
            after = self.pointer(node + nxt)
            if after is None:
                return out, False
            out.append(node)
            node = after
        return out, node is not None

    def user(self, pgd_va):
        """The address space whose top page table is at `pgd_va`, or
        None."""
        try:
            pa = self.paging.translate(pgd_va)[0]
        except memvirt.Unavailable:
            return None
        p = LinuxPaging(self.phys, pa, self.paging.five)
        p.valid_mask = self.paging.valid_mask
        return p


def usable(kernel):
    """`kernel` with its symbols and types read, or the reason why not."""
    if kernel is None or kernel.load().why_not:
        raise LinuxError(
            kernel.why_not if kernel else
            "No Linux kernel that Strata can read was found in this memory "
            "image. It looks for the record a running 64-bit PC kernel keeps "
            "for crash dumps (vmcoreinfo). A kernel without one that can be "
            "used, as on many older systems, is not recognised, so this does "
            "not mean that the image holds no Linux system.")
    return kernel


def find_kernels(phys):
    """Every kernel the image holds whose vmcoreinfo checks out, one each
    (the kernel keeps its vmcoreinfo in more than one place)."""
    out = {}
    for pa, d in find_notes(phys):
        paging = _paging_of(phys, d)
        if paging is not None:
            k = Kernel(phys, pa, d, paging)
            old = out.get((k.key, paging.dtb))
            if old is None or len(d) > len(old.note):
                out[k.key, paging.dtb] = k
    return list(out.values())


def attach(phys):
    """The image's kernel (see find_kernels), found once and kept with the
    image; None when there is none or more than one."""
    if not hasattr(phys, "strata_linux"):
        found = find_kernels(phys)
        phys.strata_linux_found = found
        phys.strata_linux = found[0] if len(found) == 1 else None
    return phys.strata_linux
