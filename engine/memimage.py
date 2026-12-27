"""Memory images: the containers a capture of physical memory arrives in.

A memory image is not a disk. What the file holds is a machine's physical
address space, and the container says which physical page each stored page
belongs to. This module reads that mapping and nothing above it: no page
tables, no operating system structures (docs/ROADMAP.md, Memory).

The containers, each read from its own published layout:

  * Raw: the file is the address space, byte for byte from address 0
    (dd of /dev/mem or /dev/fmem, WinPmem raw, VMware .vmem, windd and mdd
    without a header). Recognised by content (the real-mode interrupt vector
    table at address 0) or by a .vmem/.mem extension, never by .raw/.img/.bin
    alone, which disks use too.
  * Microsoft crash dumps, "PAGEDUMP" (32-bit) and "PAGEDU64" (64-bit):
    complete dumps, which list physical runs in the header; bitmap dumps
    (full "FDMP" or kernel "SDMP", live kernel dumps included), which mark
    each stored page in a bitmap; and the 64-bit dumps newer debuggers
    write (kernel, kernel and user, complete), which list the stored pages
    as ranges after the header.
  * LiME (Linux Memory Extractor) in its lime format: a header per range,
    each giving the first and last physical address stored after it.
  * AFF4 volumes from the pmem imagers: a Map with category memory/physical
    over the stored data (engine/aff4.py reads the volume; Aff4Memory
    gives its runs).

Physical addresses the container holds no page for read as zeros, as every
memory tool shows them; `runs` and info()["memory"] say what is present, so a
zero is never mistaken for captured data. The acquisition hash an examiner
compares against is a hash of the file, so verify() hashes the file, not the
address space.
"""

import bisect
import hashlib
import io
import os
import re
import struct
import threading

from . import memvirt
from . import verdict as verdict_mod

PAGE = 0x1000
LIME_MAGIC = 0x4C694D45
LIME_HEADER = struct.Struct("<IIQQ8s")

# A physical address space larger than this is a damaged header, not a
# machine: 4 PiB, the limit of 52-bit physical addressing.
MAX_PHYSICAL = 1 << 52
MAX_LIME_RANGES = 1 << 16

RAW_EXTENSIONS = (".vmem", ".mem")

MACHINES = {0x14C: "x86 (32-bit)", 0x8664: "x64", 0xAA64: "ARM64",
            0x1C4: "ARM (32-bit)"}

DUMP_TYPES = {1: "complete memory dump", 2: "kernel memory dump",
              3: "small memory dump (minidump)", 4: "triage dump",
              5: "bitmap dump", 6: "live kernel dump (bitmap)",
              7: "automatic memory dump",
              8: "kernel memory dump (page ranges)",
              9: "kernel and user memory dump (page ranges)",
              10: "complete memory dump (page ranges)"}
BITMAP_DUMPS = (5, 6)
RANGE_DUMPS = (8, 9, 10)


class MemImageError(Exception):

    def __init__(self, message, advice=""):
        super().__init__(message)
        self.message = message
        self.advice = advice


def _filetime(value):
    """A FILETIME as an ISO UTC string, or None when it is unset or absurd."""
    if not value or value >= 0x7FFF_FFFF_FFFF_FFFF:
        return None
    seconds = value / 10_000_000 - 11644473600
    if seconds < 0 or seconds > 32503680000:
        return None
    import datetime
    t = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=seconds)
    return t.strftime("%Y-%m-%d %H:%M:%S UTC")


def _merge(runs):
    """Join runs that are adjacent both in memory and in the file."""
    out = []
    for phys, off, length in runs:
        if out:
            p0, o0, l0 = out[-1]
            if p0 + l0 == phys and o0 + l0 == off:
                out[-1] = (p0, o0, l0 + length)
                continue
        out.append((phys, off, length))
    return out


class _FileBacked:
    """Physical address space over one container file: `runs` are
    (physical address, file offset, length), sorted and not overlapping."""

    memory = True
    bytes_per_sector = 512

    def __init__(self, path, fh):
        # The handle comes from open_image(), as for the VDI, QCOW2 and DMG
        # readers: this module never opens a path itself, so the file read is
        # the one open_image() already identified.
        self.path = path
        self._fh = fh
        self._io_lock = threading.Lock()
        self.file_size = os.fstat(self._fh.fileno()).st_size
        self.findings = []
        self.header = {}
        self.stored_md5 = None
        self.stored_sha1 = None
        self.segment_paths = [path]
        self._pos = 0
        self.runs = []
        self.details = {}

    def _finish(self, runs, size=None):
        runs = _merge(sorted(runs))
        # A run that reaches past the end of the file was cut short when the
        # file was copied or written: the part that is missing is reported
        # and reads as absent, never as a page that happened to be zero.
        kept, missing = [], 0
        for phys, off, length in runs:
            have = max(0, min(length, self.file_size - off))
            if have < length:
                missing += length - have
            if have:
                kept.append((phys, off, have))
        if missing:
            self.findings.append(
                "The file is shorter than its header says: %d bytes (%d "
                "pages) of captured memory are missing from the end, so "
                "those addresses read as absent. The file was most likely "
                "truncated in copying; obtain a complete copy."
                % (missing, missing // PAGE))
        self.runs = kept
        self._starts = [r[0] for r in kept]
        top = max((p + n for p, _, n in runs), default=0)
        self.size = max(size or 0, top)
        if self.size > MAX_PHYSICAL:
            raise MemImageError(
                "The header describes %d bytes of physical memory, more than "
                "any machine can address." % self.size,
                "The header is damaged; this file cannot be read as memory.")
        self.mapped = sum(n for _, _, n in kept)

    # --- reading ---------------------------------------------------------

    def present(self, offset, length):
        """The parts of [offset, offset + length) the container holds, as
        (physical address, length) pairs."""
        out = []
        end = offset + length
        i = max(0, bisect.bisect_right(self._starts, offset) - 1)
        while i < len(self.runs) and self.runs[i][0] < end:
            phys, _, n = self.runs[i]
            lo, hi = max(offset, phys), min(end, phys + n)
            if lo < hi:
                out.append((lo, hi - lo))
            i += 1
        return out

    def runs_present(self):
        """(physical address, length) of every captured run."""
        return [(p, n) for p, _, n in self.runs]

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = bytearray(length)
        i = max(0, bisect.bisect_right(self._starts, offset) - 1)
        end = offset + length
        with self._io_lock:
            while i < len(self.runs) and self.runs[i][0] < end:
                phys, off, n = self.runs[i]
                lo, hi = max(offset, phys), min(end, phys + n)
                if lo < hi:
                    self._fh.seek(off + (lo - phys))
                    got = self._fh.read(hi - lo)
                    out[lo - offset:lo - offset + len(got)] = got
                i += 1
        return bytes(out)

    def read(self, n=-1):
        d = self.read_at(self._pos, self.size - self._pos if n < 0 else n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = off
        elif whence == io.SEEK_CUR:
            self._pos += off
        else:
            self._pos = self.size + off
        return self._pos

    def close(self):
        self._fh.close()

    def verify(self, progress=None):
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        pos = 0
        with self._io_lock:
            self._fh.seek(0)
            while True:
                d = self._fh.read(1 << 20)
                if not d:
                    break
                md5.update(d)
                sha1.update(d)
                pos += len(d)
                if progress and self.file_size:
                    progress(pos / self.file_size)
        return verdict_mod.attach(
            {"computed_md5": md5.hexdigest(), "computed_sha1": sha1.hexdigest(),
             "stored_md5": None, "stored_sha1": None,
             "md5_match": None, "sha1_match": None,
             "hashed": "the image file as stored (%d bytes)" % pos},
            self.findings)

    def memory_info(self):
        return memory_summary(self)

    def info(self):
        return {"format": self.FORMAT,
                "segments": [os.path.basename(self.path)],
                "size": self.size, "bytes_per_sector": 512,
                "acquisition": acquisition(self),
                "memory": self.memory_info(),
                "findings": list(self.findings)}


LABELS = (
    ("dump_type", "Dump type"), ("bitmap", "Bitmap"),
    ("windows_build", "Windows build (header)"),
    ("machine", "Architecture (header)"), ("processors", "Processors (header)"),
    ("system_time", "Written (header)"), ("bugcheck_code", "Bug check"),
    ("directory_table_base", "DTB (header)"), ("pae", "PAE (header)"),
    ("ranges", "LiME ranges"), ("recognised_by", "Recognised by"),
    ("aff4_stream", "AFF4 memory stream"),
    ("unreadable", "Marked unreadable by the imager (bytes)"),
    ("pagefiles", "Page files in the image"),
)


def acquisition(img):
    """What the container records, for the inspector: the capture's shape
    first, then the header's own claims, labelled as the header's."""
    out = {"container size on disk": img.file_size,
           "captured memory": img.mapped,
           "physical runs": len(img.runs),
           "address space": img.size}
    for key, label in LABELS:
        if key in img.details:
            out[label] = img.details[key]
    return out


def memory_summary(img):
    runs = img.runs
    return {
        "container": img.FORMAT,
        "address_space": img.size,
        "captured_bytes": img.mapped,
        "runs": [{"start": p, "length": n} for p, _, n in runs],
        "details": dict(img.details),
    }


# --- Microsoft crash dumps ---------------------------------------------------

class CrashDump(_FileBacked):
    """A complete or bitmap crash dump, 32-bit (PAGEDUMP) or 64-bit
    (PAGEDU64). Offsets are those of _DUMP_HEADER / _DUMP_HEADER64 and
    _SUMMARY_DUMP as published with the Windows debugging tools."""

    FORMAT = "Windows crash dump"

    def __init__(self, path, fh):
        super().__init__(path, fh)
        self._fh.seek(0)
        head = self._fh.read(0x2000)
        if head[:4] != b"PAGE" or head[4:8] not in (b"DUMP", b"DU64"):
            raise MemImageError("Not a Windows crash dump.")
        wide = head[4:8] == b"DU64"
        self.header_size = 0x2000 if wide else 0x1000
        if len(head) < self.header_size:
            raise MemImageError(
                "The file ends inside the crash dump header.",
                "The file is truncated; obtain a complete copy.")
        u32 = lambda o: struct.unpack_from("<I", head, o)[0]
        u64 = lambda o: struct.unpack_from("<Q", head, o)[0]
        ptr = u64 if wide else u32
        if wide:
            fields = dict(dtb=0x10, pslm=0x20, psap=0x28, machine=0x30,
                          cpus=0x34, bugcheck=0x38, kdbg=0x80, pmb=0x88,
                          dumptype=0xF98, systime=0xFA8, uptime=0x1030)
        else:
            fields = dict(dtb=0x10, pslm=0x18, psap=0x1C, machine=0x20,
                          cpus=0x24, bugcheck=0x28, kdbg=0x60, pmb=0x64,
                          dumptype=0xF88, systime=0xFC0, uptime=0xFB8)
        dump_type = u32(fields["dumptype"])
        machine = u32(fields["machine"])
        major, build = u32(8), u32(12)
        d = self.details
        d["bits"] = 64 if wide else 32
        d["dump_type"] = DUMP_TYPES.get(dump_type, "type %d" % dump_type)
        d["machine"] = MACHINES.get(machine, "0x%X" % machine)
        d["windows_build"] = build
        d["build_kind"] = {0xF: "free (retail)", 0xC: "checked"}.get(
            major, "0x%X" % major)
        d["processors"] = u32(fields["cpus"])
        d["bugcheck_code"] = "0x%08X" % u32(fields["bugcheck"])
        d["directory_table_base"] = "0x%X" % ptr(fields["dtb"])
        d["kd_debugger_data_block"] = "0x%X" % ptr(fields["kdbg"])
        d["ps_active_process_head"] = "0x%X" % ptr(fields["psap"])
        d["ps_loaded_module_list"] = "0x%X" % ptr(fields["pslm"])
        if not wide:
            d["pae"] = bool(head[0x5C])
        st = _filetime(u64(fields["systime"]))
        if st:
            d["system_time"] = st

        if dump_type == 1:
            runs = self._run_list(head, fields["pmb"], wide)
            self._finish(runs)
        elif dump_type == 5 or (wide and dump_type == 6):
            runs, size = self._bitmap()
            self._finish(runs, size)
        elif wide and dump_type in RANGE_DUMPS:
            self._finish(self._page_ranges())
        else:
            raise MemImageError(
                "A Windows %s (dump type %d), which Strata does not read."
                % (d["dump_type"], dump_type),
                "Small and triage dumps hold selected data, not pages of "
                "physical memory. Kernel dumps from Windows 7 and earlier "
                "keep an index Strata has had no sample of. If the machine "
                "is still available, acquire a complete memory dump or a "
                "raw image.")
        if dump_type == 6:
            self.findings.append(
                "A live kernel dump: Windows took it while the machine kept "
                "running, so parts of memory can be from slightly different "
                "moments.")
        if dump_type == 8 or (dump_type in BITMAP_DUMPS and
                              d.get("bitmap") == "kernel (SDMP)"):
            self.findings.append(
                "A kernel memory dump: it holds only the pages Windows "
                "classed as kernel memory, so user processes' memory is "
                "largely absent. Absence of user data here is not evidence "
                "that it did not exist.")
        if machine not in MACHINES:
            self.findings.append(
                "The header names machine type 0x%X, which is not a known "
                "Windows architecture; the header may be damaged." % machine)

    def _run_list(self, head, at, wide):
        # 64-bit headers count the pages in 8 bytes, aligned after 4 unused.
        count, pages = struct.unpack_from("<I4xQ" if wide else "<II", head,
                                          at)
        width = 16 if wide else 8
        first = at + (16 if wide else 8)
        limit = ((0x348 if wide else 0x320) - first) // width
        if count == 0 or count > limit:
            raise MemImageError(
                "The crash dump header lists %d physical memory runs, which "
                "its run table cannot hold (at most %d)." % (count, limit),
                "The header is damaged; this file cannot be read as memory.")
        runs, offset, total, previous_end = [], self.header_size, 0, 0
        for i in range(count):
            if wide:
                base, n = struct.unpack_from("<QQ", head, first + i * 16)
            else:
                base, n = struct.unpack_from("<II", head, first + i * 8)
            if base * PAGE < previous_end:
                raise MemImageError(
                    "Physical memory run %d starts at 0x%X, inside or before "
                    "the run before it." % (i + 1, base * PAGE),
                    "The header is damaged; this file cannot be read as "
                    "memory.")
            if n:
                runs.append((base * PAGE, offset, n * PAGE))
            previous_end = (base + n) * PAGE
            offset += n * PAGE
            total += n
        if total != pages:
            self.findings.append(
                "The header says %d pages in all, but its runs add up to %d; "
                "the runs were followed." % (pages, total))
        self.details["page_runs"] = count
        self._trailing(offset)
        return runs

    def _page_ranges(self):
        """The runs of a dump that lists its pages as ranges: a header of
        0x30 bytes (marker 0x40, "RDMP", "DUMP", the size of what follows
        the first 0x20 bytes, the first page's offset, the number of ranges
        and of pages), then (first page, number of pages) pairs. The pages
        follow in the same order."""
        self._fh.seek(self.header_size)
        head = self._fh.read(0x30)
        if len(head) < 0x30:
            raise MemImageError("The file ends inside the page range header.",
                                "The file is truncated; obtain a complete "
                                "copy.")
        marker, sig, valid, _pad, size, first, count = struct.unpack_from(
            "<I4s4sIQQI", head)
        pages, = struct.unpack_from("<Q", head, 0x28)
        if (marker, sig, valid) != (0x40, b"RDMP", b"DUMP"):
            raise MemImageError(
                "A crash dump whose page range header is missing or damaged "
                "(%r)." % sig,
                "Without its ranges no page can be placed; this file cannot "
                "be read as memory.")
        if not count or size != 0x10 + count * 16 or \
                first != self.header_size + 0x20 + size:
            raise MemImageError(
                "The page range header is not plausible (%d ranges in %d "
                "bytes, data at 0x%X)." % (count, size, first),
                "The header is damaged; this file cannot be read as memory.")
        if first > self.file_size:
            raise MemImageError("The file ends inside the page range list.",
                                "The file is truncated; obtain a complete "
                                "copy.")
        table = self._fh.read(count * 16)
        runs, offset = [], first
        for page, n in struct.iter_unpack("<QQ", table):
            if (page + n) * PAGE > MAX_PHYSICAL:
                raise MemImageError(
                    "A page range (%d pages from page 0x%X) lies past the "
                    "end of any machine's memory." % (n, page),
                    "The range list is damaged; this file cannot be read as "
                    "memory.")
            if n:
                runs.append((page * PAGE, offset, n * PAGE))
                offset += n * PAGE
        runs.sort()
        for a, b in zip(runs, runs[1:]):
            if a[0] + a[2] > b[0]:
                raise MemImageError(
                    "Two page ranges both hold physical address 0x%X."
                    % b[0],
                    "The range list is damaged; this file cannot be read as "
                    "memory.")
        total = (offset - first) // PAGE
        if total != pages:
            self.findings.append(
                "The header says %d pages in all, but its ranges add up to "
                "%d; the ranges were followed." % (pages, total))
        self.details["page_runs"] = len(runs)
        self._trailing(offset)
        return runs

    def _bitmap(self):
        self._fh.seek(self.header_size)
        summary = self._fh.read(0x38)
        if len(summary) < 0x38:
            raise MemImageError("The file ends inside the bitmap header.",
                                "The file is truncated; obtain a complete "
                                "copy.")
        sig, valid = summary[:4], summary[4:8]
        if sig not in (b"FDMP", b"SDMP") or valid != b"DUMP":
            raise MemImageError(
                "A bitmap crash dump whose bitmap header is missing or "
                "damaged (%r)." % sig,
                "Without the bitmap no page can be placed; this file cannot "
                "be read as memory.")
        self.details["bitmap"] = ("full (FDMP)" if sig == b"FDMP"
                                  else "kernel (SDMP)")
        first, pages, bits = struct.unpack_from("<QQQ", summary, 0x20)
        if bits * PAGE > MAX_PHYSICAL or first < self.header_size + 0x38:
            raise MemImageError(
                "The bitmap header is not plausible (%d bits, data at 0x%X)."
                % (bits, first),
                "The header is damaged; this file cannot be read as memory.")
        nbytes = (bits + 7) // 8
        if self.header_size + 0x38 + nbytes > self.file_size:
            raise MemImageError("The file ends inside the page bitmap.",
                                "The file is truncated; obtain a complete "
                                "copy.")
        if self.header_size + 0x38 + nbytes > first:
            raise MemImageError(
                "The bitmap (%d bytes) runs into the page data at 0x%X."
                % (nbytes, first),
                "The header is damaged; this file cannot be read as memory.")
        bitmap = self._fh.read(nbytes)
        # Only the first `bits` bits are pages; anything after them in the
        # last byte is padding and places nothing.
        if bits % 8:
            bitmap = bitmap[:-1] + bytes([bitmap[-1] & ((1 << (bits % 8)) - 1)])
        # Whole bytes of set bits are taken as spans and only mixed bytes
        # bit by bit, so a fragmented bitmap of a large machine (16 million
        # pages for 64 GiB) is still one pass.
        spans = []

        def add(page, count):
            if spans and spans[-1][0] + spans[-1][1] == page:
                spans[-1][1] += count
            else:
                spans.append([page, count])

        for m in re.finditer(rb"\xff+|[^\x00\xff]", bitmap):
            lo, hi = m.span()
            if bitmap[lo] == 0xFF:
                add(lo * 8, (hi - lo) * 8)
                continue
            byte = bitmap[lo]
            for bit in range(8):
                if byte >> bit & 1:
                    add(lo * 8 + bit, 1)
        runs, offset, set_bits = [], first, 0
        for page, count in spans:
            runs.append((page * PAGE, offset, count * PAGE))
            offset += count * PAGE
            set_bits += count
        if set_bits != pages:
            self.findings.append(
                "The bitmap marks %d pages as present but the header says "
                "%d; the bitmap was followed." % (set_bits, pages))
        self.details["bitmap_pages"] = set_bits
        self._trailing(offset)
        return runs, bits * PAGE

    def _trailing(self, data_end):
        extra = self.file_size - data_end
        if extra > 0:
            self.findings.append(
                "%d bytes follow the last page of memory in the file. They "
                "are not physical memory (Windows can append secondary dump "
                "data there) and are not shown in the address space."
                % extra)


# --- LiME ------------------------------------------------------------------

class LimeImage(_FileBacked):

    FORMAT = "LiME memory image"

    def __init__(self, path, fh):
        super().__init__(path, fh)
        runs, pos, previous_end = [], 0, 0
        while pos + LIME_HEADER.size <= self.file_size:
            self._fh.seek(pos)
            magic, version, start, end, _ = LIME_HEADER.unpack(
                self._fh.read(LIME_HEADER.size))
            if magic != LIME_MAGIC:
                if not runs:
                    raise MemImageError("Not a LiME memory image.")
                self.findings.append(
                    "%d bytes after the last range at file offset 0x%X do not "
                    "start with a LiME header and are not shown in the "
                    "address space." % (self.file_size - pos, pos))
                break
            if version != 1:
                raise MemImageError(
                    "LiME range header %d at file offset 0x%X has version %d; "
                    "only version 1 is defined." % (len(runs) + 1, pos,
                                                    version),
                    "The file is damaged or from an unknown LiME release.")
            if end < start or end >= MAX_PHYSICAL:
                raise MemImageError(
                    "LiME range %d at file offset 0x%X runs from 0x%X to "
                    "0x%X, which is not a range." % (len(runs) + 1, pos,
                                                     start, end),
                    "The file is damaged; this range cannot be placed.")
            if start < previous_end:
                raise MemImageError(
                    "LiME range %d starts at 0x%X, inside or before the "
                    "range before it, so two captures of the same address "
                    "would disagree about which is shown."
                    % (len(runs) + 1, start),
                    "The file is damaged or was assembled from more than "
                    "one capture.")
            length = end - start + 1
            runs.append((start, pos + LIME_HEADER.size, length))
            previous_end = end + 1
            pos += LIME_HEADER.size + length
            if len(runs) > MAX_LIME_RANGES:
                raise MemImageError("More than %d LiME ranges."
                                    % MAX_LIME_RANGES,
                                    "The file is damaged.")
        else:
            if 0 < self.file_size - pos < LIME_HEADER.size and runs:
                self.findings.append(
                    "%d bytes at the end of the file are too short to be a "
                    "LiME header and are not shown." % (self.file_size - pos))
        if not runs:
            raise MemImageError("Not a LiME memory image.")
        self.details["ranges"] = len(runs)
        self._finish(runs)


# --- raw ---------------------------------------------------------------------

class RawMemory:
    """A raw memory image: the file is the address space, but for a range
    the capture tool may have left out (memvirt.raw_gap). Wraps the raw
    reader (which already handles split pieces) so hashing and reads stay
    exactly as for any raw file."""

    memory = True
    FORMAT = "Raw memory image"

    def __init__(self, raw, reason):
        self._raw = raw
        self.path = raw.path
        self.size = raw.size
        self.file_size = raw.size
        self.findings = list(raw.findings)
        self.runs = [(0, 0, raw.size)] if raw.size else []
        self.mapped = raw.size
        self.details = {"recognised_by": reason}
        self._pos = 0
        gap = memvirt.raw_gap(raw, raw.size)
        if gap and gap[1]:
            at, length = gap
            self.runs = [(0, 0, at), (at + length, at, raw.size - at)]
            self.size = raw.size + length
            self.details["left_out"] = {"start": at, "length": length}
            self.findings.append(
                "Read as a raw memory image (%s). The capture tool left out "
                "the addresses 0x%X to 0x%X, which belong to devices, and "
                "wrote what comes after them straight on: the page tables of "
                "the processes say so. Strata puts it back at its own "
                "addresses, so from 0x%X on an address here is 0x%X more "
                "than the offset in the file." % (
                    reason, at, at + length - 1, at + length, length))
        else:
            self.findings.append(
                "Read as a raw memory image (%s): file offset is physical "
                "address. Nothing in a raw image records which addresses the "
                "capture tool skipped, so device memory the tool wrote as "
                "zeros cannot be told apart from memory that held zeros."
                % reason)
        if gap and not gap[1]:
            self.findings.append(
                "Windows' page tables lead to addresses past the end of this "
                "file. The capture is cut short, or the tool left out "
                "addresses in a way Strata cannot work out. What is read "
                "from this image is incomplete, and a process that is not on "
                "the active list here is no sign that it was hidden.")
        self.bytes_per_sector = 512
        self.header = {}
        self.stored_md5 = None
        self.stored_sha1 = None
        self.segment_paths = raw.segment_paths

    def present(self, offset, length):
        out = []
        for phys, _, n in self.runs:
            lo, hi = max(offset, phys), min(offset + length, phys + n)
            if lo < hi:
                out.append((lo, hi - lo))
        return out

    def runs_present(self):
        return [(p, n) for p, _, n in self.runs]

    def read_at(self, offset, length):
        if len(self.runs) < 2:
            return self._raw.read_at(offset, length)
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = bytearray(length)
        for phys, at, n in self.runs:
            lo, hi = max(offset, phys), min(offset + length, phys + n)
            if lo < hi:
                got = self._raw.read_at(at + (lo - phys), hi - lo)
                out[lo - offset:lo - offset + len(got)] = got
        return bytes(out)

    def read(self, n=-1):
        d = self.read_at(self._pos, self.size - self._pos if n < 0 else n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos,
                io.SEEK_END: self.size}[whence]
        self._pos = max(0, base + off)
        return self._pos

    def close(self):
        self._raw.close()

    def verify(self, progress=None):
        return self._raw.verify(progress)

    def memory_info(self):
        return memory_summary(self)

    def info(self):
        out = self._raw.info()
        out["format"] = self.FORMAT
        out["acquisition"] = acquisition(self)
        out["memory"] = self.memory_info()
        out["findings"] = list(self.findings)
        return out


class Aff4Memory:
    """Physical memory held in an AFF4 volume, as the pmem imagers
    (WinPmem, linpmem, osxpmem) write it: a Map from physical address to
    the stored data. Addresses the map does not cover were not captured,
    and pages the imager marked unreadable are absent too: they read as
    zeros like any absent page, not as the filler text AFF4 gives them. Page files captured into the same
    volume are offered as page files."""

    memory = True
    FORMAT = "AFF4 memory image"
    bytes_per_sector = 512

    def __init__(self, aff4):
        self._aff4 = aff4
        self.path = aff4.path
        self.segment_paths = aff4.segment_paths
        self.size = aff4.size
        self.file_size = aff4._file_size
        self.pagefiles = aff4.memory_pagefiles()
        self.findings = list(aff4.findings)
        self.header = {}
        self.stored_md5 = aff4.stored_md5
        self.stored_sha1 = aff4.stored_sha1
        kept, unreadable = aff4.memory_runs()
        self.runs = [(p, p, n) for p, n in kept]
        self._starts = [p for p, _, _ in self.runs]
        self.mapped = sum(n for _, _, n in self.runs)
        self.details = {"recognised_by": "AFF4 memory stream",
                        "aff4_stream": aff4.image_urn}
        self._unreadable = unreadable
        bad = sum(n for _, n in unreadable)
        if bad:
            self.details["unreadable"] = bad
            self.findings.append(
                "The imager could not read %d bytes (%d pages) of physical "
                "memory in %d run(s) and marked them unreadable in the "
                "image; those addresses read as absent. On Windows with "
                "virtualisation-based security some pages are kept from "
                "the imager." % (bad, bad // PAGE, len(unreadable)))
        if self.pagefiles:
            self.details["pagefiles"] = ", ".join(
                "%s (%s)" % (p["name"],
                             "number %d" % p["number"]
                             if p["number"] is not None else "no number")
                for p in self.pagefiles)

    present = _FileBacked.present
    runs_present = _FileBacked.runs_present

    def read_at(self, offset, length):
        data = self._aff4.read_at(offset, length)
        end = offset + len(data)
        hit = [(max(p, offset), min(p + n, end)) for p, n in self._unreadable
               if p < end and p + n > offset]
        if not hit:
            return data
        out = bytearray(data)
        for lo, hi in hit:
            out[lo - offset:hi - offset] = bytes(hi - lo)
        return bytes(out)

    def read(self, n=-1):
        d = self.read_at(self._aff4._pos,
                         self.size - self._aff4._pos if n < 0 else n)
        self._aff4._pos += len(d)
        return d

    def seek(self, off, whence=io.SEEK_SET):
        return self._aff4.seek(off, whence)

    def close(self):
        self._aff4.close()

    def verify(self, progress=None):
        if self.stored_md5 or self.stored_sha1:
            # The volume carries the imager's own hash of the memory; that is
            # what is checked, as for an AFF4 disk image.
            out = self._aff4.verify(progress)
            out["hashed"] = "the memory stream, against the hash stored in " \
                "the image"
            return out
        md5, sha1, n = self._aff4.hash_file(progress)
        return verdict_mod.attach(
            {"computed_md5": md5, "computed_sha1": sha1,
             "stored_md5": None, "stored_sha1": None,
             "md5_match": None, "sha1_match": None,
             "hashed": "the image file as stored (%d bytes)" % n},
            self.findings)

    def memory_info(self):
        return memory_summary(self)

    def info(self):
        out = self._aff4.info()
        out["format"] = self.FORMAT
        out["acquisition"] = dict(out.get("acquisition") or {},
                                  **acquisition(self))
        out["memory"] = self.memory_info()
        out["findings"] = list(self.findings)
        return out


# --- recognition -------------------------------------------------------------

# --- Windows hibernation files ----------------------------------------------

XPRESS_MAGIC = b"\x81\x81xpress"
HIBER_SIGNATURES = (b"hibr", b"HIBR", b"wake", b"WAKE", b"RSTR", b"rstr")


class HiberFile(_FileBacked):
    """A Windows XP hibernation file (hiberfil.sys): the machine's physical
    memory as Windows wrote it to disk when it hibernated, in tables of
    page ranges, each followed by the ranges' pages in Xpress-compressed
    blocks of up to 16 pages ("\\x81\\x81xpress" headers).

    Layout of the XP x86 header (PO_MEMORY_IMAGE) and range tables
    (PO_MEMORY_RANGE_ARRAY) as published by Suiche (Black Hat USA 2008) and
    read by Volatility 2. Windows zeroes the header page when it resumes;
    the tables and pages stay until the file is overwritten, and are then
    found from the first compressed block. Vista and later write another
    layout, which is refused here rather than guessed.

    Pages decompress on demand, a block at a time; a block that does not
    decompress is reported and its pages read as absent."""

    FORMAT = "Windows hibernation file"
    PAGES_PER_BLOCK = 16
    MAX_TABLES = 1 << 20

    def __init__(self, path, fh):
        super().__init__(path, fh)
        self._fh.seek(0)
        head = self._fh.read(PAGE)
        if len(head) < PAGE:
            raise MemImageError(
                "The file ends inside the hibernation file's header page.",
                "The file is truncated; obtain a complete copy.")
        u32 = lambda d, o: struct.unpack_from("<I", d, o)[0]  # noqa: E731
        d = self.details
        sig = head[:4]
        d["signature"] = sig.decode("latin-1") if sig.strip(b"\0") \
            else "(zeroed: the machine resumed after hibernating)"
        first = None
        if sig in HIBER_SIGNATURES:
            if u32(head, 0x14) != PAGE:
                raise MemImageError(
                    "This hibernation file's header gives a page size of "
                    "%d; only the Windows XP layout is read." % u32(head, 0x14),
                    "Vista and later hibernation files are not read yet.")
            first = u32(head, 0x58)
            st = _filetime(struct.unpack_from("<Q", head, 0x20)[0])
            if st:
                d["system_time"] = st
            d["header_total_pages"] = u32(head, 0x54)
        if not first:
            first = self._find_first_table()
        if not first:
            raise MemImageError(
                "No page table of this hibernation file was found.",
                "The file may be from Windows Vista or later, whose layout "
                "Strata does not read yet, or it was cleared.")
        self._blocks = {}       # file offset -> (page count, compressed size)
        self._pages = {}        # physical page number -> (block, index)
        self._cache = {}
        self._cache_order = []
        self.bad_blocks = 0
        self._bad = set()
        self._bad_pages = 0
        self._first_bad = None
        self._read_tables(first)
        pages = sorted(self._pages)
        runs = []
        for pn in pages:
            if runs and runs[-1][0] + runs[-1][2] == pn * PAGE:
                runs[-1][2] += PAGE
            else:
                runs.append([pn * PAGE, 0, PAGE])
        self.runs = [tuple(r) for r in runs]
        self._starts = [r[0] for r in self.runs]
        self.size = (pages[-1] + 1) * PAGE if pages else 0
        self.mapped = len(pages) * PAGE
        d["pages"] = len(pages)
        d["first_table_page"] = first

    def _find_first_table(self):
        """The table page just before the first compressed block."""
        self._fh.seek(0)
        data = self._fh.read(64 << 20)
        at = data.find(XPRESS_MAGIC)
        while at >= 0:
            if at % PAGE == 0 and at >= PAGE:
                return at // PAGE - 1
            at = data.find(XPRESS_MAGIC, at + 1)
        return None

    def _block(self, off):
        """(page count, compressed size) of the block at `off`, or None."""
        got = self._blocks.get(off)
        if got is not None:
            return got
        self._fh.seek(off)
        h = self._fh.read(0x20)
        if len(h) < 0x20 or h[:8] != XPRESS_MAGIC:
            return None
        info = struct.unpack_from("<I", h, 9)[0]
        got = (h[8] + 1, (info >> 2) + 1)
        self._blocks[off] = got
        return got

    def _next_block(self, off):
        n = self._block(off)
        nxt = off + 0x20 + ((n[1] + 7) & ~7)
        return nxt if self._block(nxt) else None

    def _read_tables(self, table):
        seen = set()
        while table and table not in seen and len(seen) < self.MAX_TABLES:
            seen.add(table)
            self._fh.seek(table * PAGE)
            t = self._fh.read(PAGE)
            if len(t) < PAGE:
                self.findings.append(
                    "The file ends inside a page table at page %d; the "
                    "pages after it are missing." % table)
                break
            next_table, count = struct.unpack_from("<II", t, 4)[0], \
                struct.unpack_from("<I", t, 0xC)[0]
            if count > (PAGE - 20) // 20:
                self.findings.append(
                    "The page table at file page %d lists %d ranges, more "
                    "than a page holds; it is damaged and the pages it "
                    "lists are not read." % (table, count))
                break
            block = (table + 1) * PAGE
            if not self._block(block):
                self.findings.append(
                    "No compressed block follows the page table at file "
                    "page %d; its pages are not read." % table)
                break
            index = 0
            ok = True
            for i in range(1, count + 1):
                start, end = struct.unpack_from("<II", t, i * 20 + 8)
                if end < start or end - start > 1 << 24:
                    ok = False
                    break
                for pn in range(start, end):
                    if index == self.PAGES_PER_BLOCK:
                        block = self._next_block(block)
                        index = 0
                        if block is None:
                            ok = False
                            break
                    self._pages[pn] = (block, index)
                    index += 1
                if not ok:
                    break
            if not ok:
                self.findings.append(
                    "The page table at file page %d does not match the "
                    "compressed blocks after it; reading stopped there."
                    % table)
                break
            table = next_table

    def _note_bad_block(self, off, count):
        """Report a block that does not decompress, once however often it
        is read. Blocks are only decompressed when their pages are read, so
        the finding counts those met so far."""
        if off in self._bad:
            return
        self._bad.add(off)
        self.bad_blocks = len(self._bad)
        self._bad_pages += count
        text = ("%d compressed block(s) read so far do not decompress (the "
                "first at file offset 0x%X); their %d pages read as absent. "
                "The file is damaged there." % (
                    self.bad_blocks, self._first_bad or off,
                    self._bad_pages))
        if self._first_bad is None:
            self._first_bad = off
            self._bad_at = len(self.findings)
            self.findings.append(text)
        else:
            self.findings[self._bad_at] = text

    def _page(self, pn):
        """The 4 KiB page, or None if its block does not decompress."""
        where = self._pages.get(pn)
        if where is None:
            return None
        off, index = where
        pages = self._cache.get(off)
        if pages is None:
            count, size = self._block(off)
            want = count * PAGE
            # Windows stores a block that does not shrink as it is, so one
            # recorded as bigger than its pages is damaged.
            raw = b""
            if size <= want:
                with self._io_lock:
                    self._fh.seek(off + 0x20)
                    raw = self._fh.read(size)
            try:
                if size == want:
                    data = raw
                else:
                    from . import lzxpress
                    data = lzxpress.decompress_plain(raw, want)
            except ValueError:
                data = b""
            if len(data) < want:
                self._note_bad_block(off, count)
                pages = b""
            else:
                pages = data
            self._cache[off] = pages
            self._cache_order.append(off)
            if len(self._cache_order) > 256:
                self._cache.pop(self._cache_order.pop(0), None)
        chunk = pages[index * PAGE:(index + 1) * PAGE]
        return chunk if len(chunk) == PAGE else None

    def present(self, offset, length):
        out = []
        pos, end = offset, offset + length
        while pos < end:
            pn = pos // PAGE
            take = min(end, (pn + 1) * PAGE) - pos
            if pn in self._pages and self._page(pn) is not None:
                if out and out[-1][0] + out[-1][1] == pos:
                    out[-1] = (out[-1][0], out[-1][1] + take)
                else:
                    out.append((pos, take))
            pos += take
        return out

    def runs_present(self):
        return [(p, n) for p, _, n in self.runs]

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = bytearray(length)
        pos, end = offset, offset + length
        while pos < end:
            pn = pos // PAGE
            take = min(end, (pn + 1) * PAGE) - pos
            page = self._page(pn)
            if page is not None:
                lo = pos - pn * PAGE
                out[pos - offset:pos - offset + take] = page[lo:lo + take]
            pos += take
        return bytes(out)


def is_crash_dump(head):
    return head[:4] == b"PAGE" and head[4:8] in (b"DUMP", b"DU64")


def is_lime(head):
    # The magic alone: a damaged version field is refused by LimeImage with
    # a reason, rather than the file passing as a raw disk.
    return len(head) >= 4 and struct.unpack_from("<I", head)[0] == LIME_MAGIC


def looks_like_ivt(head):
    """True when the first 128 bytes read as a PC's real-mode interrupt
    vector table: 32 far pointers, nearly all into the BIOS segments
    (0xC000 and above), as physical address 0 holds on any machine that
    booted through a BIOS or a UEFI compatibility module. A disk's first
    sector holds boot code or zeros there instead."""
    if len(head) < 128:
        return False
    segs = [struct.unpack_from("<H", head, i * 4 + 2)[0] for i in range(32)]
    return sum(1 for s in segs if s >= 0xC000) >= 28 and len(set(segs)) <= 6


def windows_start_block(raw):
    """Whether the first megabyte holds the block from which 64-bit Windows
    starts a computer's other processors: a jump, a mark, the address of
    kernel code to go to and the page tables to use. Windows writes it below
    one megabyte on every start, and on a computer without a BIOS nothing
    else there says that this is memory."""
    low = raw.read_at(0, 1 << 20)
    for at in range(0, len(low) - PAGE + 1, PAGE):
        if struct.unpack_from("<Q", low, at)[0] & 0xFFFFFFFFFFFF00FF \
                != 0x00000001000600E9:
            continue
        target = struct.unpack_from("<Q", low, at + 0x70)[0]
        tables = struct.unpack_from("<Q", low, at + 0xA0)[0]
        if target >= 0xFFFFF80000000000 \
                and tables and not tables & 0xFFF and tables < 1 << 52:
            return True
    return False


def raw_memory_reason(path, head, raw=None):
    if looks_like_ivt(head):
        return "the file starts with a PC interrupt vector table, as " \
               "physical address 0 does"
    if os.path.splitext(path)[1].lower() in RAW_EXTENSIONS:
        return "the %s extension, which memory capture tools use" % \
               os.path.splitext(path)[1].lower()
    if raw is not None and windows_start_block(raw):
        return "the first megabyte holds the block from which Windows " \
               "starts the other processors, as memory does while it runs"
    return None


def is_hiberfil(path, head):
    """A hibernation file by its header signature, or by its name with a
    compressed block where the second page starts (the header page of a
    file whose machine resumed is zeroed)."""
    if head[:4] in HIBER_SIGNATURES:
        return True
    return os.path.basename(path).lower() == "hiberfil.sys" and \
        not head[:4].strip(b"\0")


def open_container(path, fh, head):
    """CrashDump, LimeImage or HiberFile over `fh`, which it takes over
    (and closes when it refuses the file); None when `head` is neither."""
    try:
        if is_crash_dump(head):
            return CrashDump(path, fh)
        if is_lime(head):
            return LimeImage(path, fh)
        if is_hiberfil(path, head):
            from . import hiberfile
            if hiberfile.is_modern(head):
                return hiberfile.ModernHiberFile(path, fh)
            return HiberFile(path, fh)
    except Exception:
        fh.close()
        raise
    fh.close()
    return None


def scan(img):
    """The volume layout for a memory image: one region, the physical
    address space, with what the container recorded about it."""
    d = img.details
    findings = list(img.findings)
    note = ("Physical memory: %d bytes captured in %d run(s) across an "
            "address space of %d bytes. A memory image has no partitions or "
            "filesystems; the hex view and carving read physical addresses "
            "here, and addresses outside the runs read as zeros."
            % (img.mapped, len(img.runs), img.size))
    if "windows_build" in d:
        findings.insert(0, (
            "Windows crash dump header (as Windows recorded it, not yet "
            "checked against the memory itself): %s, build %d, %s, "
            "%d processor(s)%s." % (
                d["dump_type"], d["windows_build"], d["machine"],
                d["processors"],
                ", written %s" % d["system_time"] if d.get("system_time")
                else "")))
    return {
        "scheme": "None (memory image)",
        "findings": findings,
        "memory": img.memory_info(),
        "partitions": [{
            "scheme": "-", "slot": "Physical memory",
            "type": "Physical memory (%s)" % img.FORMAT,
            "detected": None, "type_id": "-", "label": None,
            "start_sector": 0, "sector_count": img.size // 512,
            "offset": 0, "size": img.size, "allocated": True,
            "memory": True, "note": note,
        }],
    }
