"""The NTFS transaction log, $LogFile: what its restart areas and log records
say, reported as they are found.

$LogFile is Microsoft's crash-recovery log and is not officially documented.
The layout here follows the third-party descriptions (ntfs-3g's logfile.h and
the parsers built on it), and the operation names are those the same sources
give. What is found has been compared with what ntfsrecover lists for logs
that Windows wrote (docs/CROSSCHECK.md). Nothing is inferred: a record is shown
with the numbers it holds, a name or timestamp is shown only where the payload
is an index entry that passes sanity checks, and no sequence of events is
reconstructed.
The log is a ring, so what survives is whatever was written most recently
plus older records not yet overwritten; it is not a complete history.

Layout: two restart pages ("RSTR") at the start, then log pages ("RCRD") of
the same size. The first of those (2 in version 1.1 of the log, 32 in version
2.0, which Windows 8 and later use while a volume is mounted) are copies of
pages that were not full yet, and can be newer than the page itself. A log
record has a 48-byte header (LSN, transaction, client) followed by the client's
data; a record can run on into the next page. Every page carries an update
sequence array that is checked and removed."""

import struct

from .text import t as _t

PAGE = 4096
SECTOR = 512
HEADER = 48
RCRD_FIRST = 2                     # pages 0 and 1 are the restart pages
MAX_CLIENT_DATA = 1 << 20
MAX_RECORDS = 2000000              # the newest are kept
MAX_LCNS = 16

STANDARD, CHECKPOINT = 1, 2
_TYPES = {STANDARD: "standard", CHECKPOINT: "checkpoint"}

# Operation codes for the redo and undo halves of a record, as the
# third-party documentation names them. The code is always reported too.
OPERATIONS = {
    0x00: "Noop", 0x01: "CompensationLogRecord",
    0x02: "InitializeFileRecordSegment", 0x03: "DeallocateFileRecordSegment",
    0x04: "WriteEndOfFileRecordSegment", 0x05: "CreateAttribute",
    0x06: "DeleteAttribute", 0x07: "UpdateResidentValue",
    0x08: "UpdateNonresidentValue", 0x09: "UpdateMappingPairs",
    0x0A: "DeleteDirtyClusters", 0x0B: "SetNewAttributeSizes",
    0x0C: "AddIndexEntryRoot", 0x0D: "DeleteIndexEntryRoot",
    0x0E: "AddIndexEntryAllocation", 0x0F: "DeleteIndexEntryAllocation",
    0x10: "WriteEndOfIndexBuffer", 0x11: "SetIndexEntryVcnRoot",
    0x12: "SetIndexEntryVcnAllocation", 0x13: "UpdateFileNameRoot",
    0x14: "UpdateFileNameAllocation", 0x15: "SetBitsInNonresidentBitMap",
    0x16: "ClearBitsInNonresidentBitMap", 0x17: "HotFix",
    0x18: "EndTopLevelAction", 0x19: "PrepareTransaction",
    0x1A: "CommitTransaction", 0x1B: "ForgetTransaction",
    0x1C: "OpenNonresidentAttribute", 0x1D: "OpenAttributeTableDump",
    0x1E: "AttributeNamesDump", 0x1F: "DirtyPageTableDump",
    0x20: "TransactionTableDump", 0x21: "UpdateRecordDataRoot",
    0x22: "UpdateRecordDataAllocation", 0x23: "UpdateRelativeDataInIndex",
    0x24: "UpdateRelativeDataInIndex2", 0x25: "ZeroEndOfFileRecord",
}

_INDEX_ENTRY_OPS = (0x0C, 0x0D, 0x0E, 0x0F)

_FILETIME_MIN = 116444736000000000 + 20 * 365 * 86400 * 10 ** 7   # ~1990
_FILETIME_MAX = 116444736000000000 + 130 * 365 * 86400 * 10 ** 7  # ~2100


class LogFileError(ValueError):
    pass


def operation_name(code):
    return OPERATIONS.get(code, "unknown")


def _align8(n):
    return (n + 7) & ~7


def apply_fixups(page):
    """The page with its update sequence array removed, or None if any
    sector's last two bytes do not match the sequence number (a torn write:
    the page is not trusted)."""
    if len(page) < SECTOR:
        return None
    usa_off, usa_count = struct.unpack_from("<HH", page, 4)
    if usa_count < 2 or usa_off < 8 or usa_off + 2 * usa_count > len(page) \
            or (usa_count - 1) * SECTOR > len(page):
        return None
    usn = page[usa_off:usa_off + 2]
    out = bytearray(page)
    for i in range(1, usa_count):
        end = i * SECTOR
        if out[end - 2:end] != usn:
            return None
        out[end - 2:end] = page[usa_off + 2 * i:usa_off + 2 * i + 2]
    return bytes(out)


def filetime(v):
    """ISO time for a FILETIME that falls between 1990 and 2100, else None."""
    if not _FILETIME_MIN <= v <= _FILETIME_MAX:
        return None
    import datetime
    epoch = datetime.datetime(1601, 1, 1)
    return (epoch + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"


# -- restart areas ----------------------------------------------------------------

def parse_restart(page):
    """The fields of a restart page (dict) or None if it is not usable."""
    if page[:4] != b"RSTR":
        return None
    fixed = apply_fixups(page)
    if fixed is None:
        return {"valid": False, "reason": _t("logfile.torn_page")}
    (chkdsk_lsn, sys_page, log_page, area_off, minor, major) = \
        struct.unpack_from("<QIIHhh", fixed, 8)
    if area_off < 0x20 or area_off + 48 > len(fixed):
        return {"valid": False, "reason": _t("logfile.restart_bad_area")}
    a = area_off
    (current_lsn, clients, free_list, in_use, flags, seq_bits, area_len,
     client_off, file_size, last_len, rec_hdr_len, data_off,
     open_count) = struct.unpack_from("<QHhhHIHHqIHHI", fixed, a)
    if not 0 < seq_bits < 64:
        return {"valid": False, "reason": _t("logfile.restart_bad_area")}
    out = {
        "valid": True, "chkdsk_lsn": chkdsk_lsn, "system_page_size": sys_page,
        "log_page_size": log_page, "version": "%d.%d" % (major, minor),
        "current_lsn": current_lsn, "clients": clients,
        # Closed: marked so, or with no client that still has it open.
        "clean_shutdown": bool(flags & 0x0002) or in_use == -1,
        "flags": flags,
        "seq_number_bits": seq_bits, "log_size": file_size,
        "last_lsn_data_length": last_len, "record_header_length": rec_hdr_len,
        "page_data_offset": data_off, "open_count": open_count,
        "client_names": [],
    }
    at = a + client_off
    for _ in range(min(clients, 8)):
        if at + 0xA0 > len(fixed):
            break
        oldest, restart_lsn = struct.unpack_from("<QQ", fixed, at)
        name_len = struct.unpack_from("<I", fixed, at + 28)[0]
        name = fixed[at + 32:at + 32 + min(name_len, 128)].decode(
            "utf-16-le", "replace")
        out["client_names"].append(name)
        out.setdefault("client_oldest_lsn", oldest)
        out.setdefault("client_restart_lsn", restart_lsn)
        at += 0xA0
    return out


# -- log records -------------------------------------------------------------------

def _index_entry(buf):
    """What the index entry at the start of `buf` says of the file it names,
    or None unless every length and time is plausible."""
    if len(buf) < 16:
        return None
    ref, entry_len, key_len = struct.unpack_from("<QHH", buf, 0)
    if entry_len < 16 + key_len or entry_len > len(buf) or key_len < 66:
        return None
    key = 16
    parent, c, m, mm, a = struct.unpack_from("<QQQQQ", buf, key)
    name_len = buf[key + 64]
    end = key + 66 + 2 * name_len
    if not name_len or end > key + key_len:
        return None
    if not all(v == 0 or _FILETIME_MIN <= v <= _FILETIME_MAX
               for v in (c, m, mm, a)):
        return None
    name = buf[key + 66:end].decode("utf-16-le", "replace")
    if any(ord(ch) < 32 for ch in name) or "�" in name:
        return None
    return {"name": name, "namespace": buf[key + 65],
            "source": "index entry",
            "file_reference": ref & 0xFFFFFFFFFFFF,
            "file_sequence": ref >> 48,
            "parent_reference": parent & 0xFFFFFFFFFFFF,
            "parent_sequence": parent >> 48,
            "times": {"created": filetime(c), "modified": filetime(m),
                      "mft_modified": filetime(mm), "accessed": filetime(a)}}


def _names(data):
    """The file names in a standard record's client data."""
    if len(data) < 32:
        return
    redo_op, undo_op, redo_off, redo_len, undo_off, undo_len = \
        struct.unpack_from("<6H", data, 0)
    for which, op, off, length in (("redo", redo_op, redo_off, redo_len),
                                   ("undo", undo_op, undo_off, undo_len)):
        if op in _INDEX_ENTRY_OPS and off + length <= len(data):
            got = _index_entry(data[off:off + length])
            if got:
                got["from"] = which
                yield got


def parse_record(buf, offset, copied=False):
    """One log record from its full bytes (header and client data), as a
    dict."""
    (lsn, prev_lsn, undo_next, data_len, client_seq, client_idx, rtype, tx,
     flags) = struct.unpack_from("<QQQIHHIIH", buf, 0)
    rec = {
        "lsn": lsn, "offset": offset,
        "client_previous_lsn": prev_lsn, "client_undo_next_lsn": undo_next,
        "client": [client_seq, client_idx],
        "type": _TYPES.get(rtype, "unknown"), "transaction": tx,
        "flags": flags, "data_length": data_len,
    }
    if copied:
        rec["copy"] = True
    data = buf[HEADER:HEADER + data_len]
    if rtype != STANDARD or len(data) < 32:
        return rec
    (redo_op, undo_op, redo_off, redo_len, undo_off, undo_len, attr, lcns,
     rec_off, attr_off, cluster_index) = struct.unpack_from("<11H", data, 0)
    vcn = struct.unpack_from("<Q", data, 24)[0]
    rec.update({
        "redo_op": redo_op, "redo_name": operation_name(redo_op),
        "undo_op": undo_op, "undo_name": operation_name(undo_op),
        "redo_length": redo_len, "undo_length": undo_len,
        "target_attribute": attr, "record_offset": rec_off,
        "attribute_offset": attr_off, "cluster_index": cluster_index,
        "target_vcn": vcn,
    })
    if 0 < lcns <= MAX_LCNS and 32 + 8 * lcns <= len(data):
        rec["lcns"] = list(struct.unpack_from("<%dQ" % lcns, data, 32))
    names = list(_names(data))
    if names:
        rec["names"] = names
    return rec


class Records:
    """The records of a log in LSN order. A log of the usual 64 MB can hold
    more than 400,000, so they are kept as they are in the log, and each is
    made into a dict when it is asked for."""

    def __init__(self, found):
        self._found = found             # [(LSN, offset, is a copy, bytes)]

    def __len__(self):
        return len(self._found)

    def __getitem__(self, i):
        if isinstance(i, slice):
            return [parse_record(raw, at, copied)
                    for _lsn, at, copied, raw in self._found[i]]
        _lsn, at, copied, raw = self._found[i]
        return parse_record(raw, at, copied)

    def operations(self):
        """The names of the operations that occur."""
        codes = set()
        for *_, raw in self._found:
            codes.update(self._codes(raw))
        return sorted({operation_name(c) for c in codes})

    @staticmethod
    def _codes(raw):
        """The redo and undo operation, or nothing for a record without."""
        if struct.unpack_from("<I", raw, 32)[0] != STANDARD \
                or len(raw) < HEADER + 32:
            return ()
        return struct.unpack_from("<HH", raw, HEADER)

    def search(self, text="", operation=""):
        """The records with `text` in a file name or the name of an operation,
        and with the operation `operation`."""
        text = text.lower()
        out = []
        for one in self._found:
            ops = [operation_name(c) for c in self._codes(one[3])]
            if operation and operation not in ops:
                continue
            if text and not any(text in x.lower() for x in ops) and not (
                    ops and any(text in n["name"].lower()
                                for n in _names(one[3][HEADER:]))):
                continue
            out.append(one)
        return Records(out)


class _Page:
    """One log page as it was found: where it is in the file (`at`), and where
    in the log its content belongs (`home`), which is not the same for the
    copies of the newest pages that are kept at the front of the log."""

    __slots__ = ("at", "home", "data", "last", "ended", "starts", "end")

    def __init__(self, at, data, last, ended):
        self.at, self.data, self.last, self.ended = at, data, last, ended
        self.home, self.starts, self.end = None, [], PAGE


class _Log:
    """The records of a set of log pages.

    The low bits of a record's LSN are its place in the log, so a record is
    known by standing where its own LSN says. That is what finds the first
    record of a page whose beginning continues one from a page that has been
    written over since. A header is never split: with less room than one takes
    up left in a page, the next record starts on the next page."""

    def __init__(self, seq_bits, data_off, stats):
        self.bits = 64 - seq_bits
        self.data_off, self.stats = data_off, stats
        self.pages = {}                 # home: [_Page], the newest first

    def _place(self, lsn):
        """The file offset an LSN encodes (its low bits, in 8-byte units)."""
        return (lsn & ((1 << self.bits) - 1)) * 8

    def _header(self, page, at, home=None):
        """(LSN, whole length) if a record starts at `at` in the page. With no
        `home`, only the place inside the page is compared."""
        if at + HEADER > PAGE:
            return None
        lsn, = struct.unpack_from("<Q", page.data, at)
        size, _seq, _idx, rtype = struct.unpack_from("<IHHI", page.data,
                                                     at + 24)
        if not lsn or rtype not in (STANDARD, CHECKPOINT) \
                or not size or size > MAX_CLIENT_DATA or lsn > page.last:
            return None
        place = self._place(lsn)
        if place % PAGE != at or home is not None and place != home + at:
            return None
        return lsn, HEADER + size

    def add(self, at, data):
        """Take in a page. False if it cannot be told where it belongs."""
        head, _flags = struct.unpack_from("<QI", data, 8)
        ended, = struct.unpack_from("<Q", data, 32)
        # The header names the last record that starts in the page and the last
        # that ends there. In an old log's copies the first is a file offset.
        page = _Page(at, data, max(head, ended), ended)
        for i in range(self.data_off, PAGE - HEADER + 1, 8):
            got = self._header(page, i)
            if got:
                page.home = self._place(got[0]) - i
                break
        else:
            # Only the middle of a long record, or nothing that can be read.
            page.home = at
            self.pages.setdefault(at, []).append(page)
            return False
        self._find_starts(page)
        self.pages.setdefault(page.home, []).append(page)
        return True

    def _find_starts(self, page):
        # Past the end of what was last written, a page can still hold
        # records of the time before.
        written, = struct.unpack_from("<H", page.data, 24)
        i = self.data_off
        while i + HEADER <= PAGE:
            got = self._header(page, i, page.home)
            if got is None:
                i += 8
                continue
            if page.starts and i != page.end != written:
                self.stats["gaps"] += 1
            page.starts.append((i,) + got)
            page.end = i = _align8(i + got[1])

    def records(self):
        """(offset in the file, whether that is a copy, bytes) of each
        record, once."""
        homes = sorted(self.pages)
        after = dict(zip(homes, homes[1:] + homes[:1]))
        ring = 1 << self.bits
        for pages in self.pages.values():
            pages.sort(key=lambda p: (-p.ended, p.at != p.home))
        seen, cut = set(), set()
        for home in homes:
            for page in self.pages[home]:
                for at, lsn, size in page.starts:
                    if lsn in seen:
                        continue
                    raw = page.data[at:at + size]
                    here = home
                    while len(raw) < size:
                        # The page after it has to be from the same time.
                        then = after[here]
                        if then == home or then != here + PAGE and \
                                then != homes[0] and here != homes[-1]:
                            break
                        more = self._goes_on(then, lsn, size - len(raw), ring)
                        if more is None:
                            break
                        raw += more
                        here = then
                    if len(raw) < size:
                        cut.add(lsn)
                        continue
                    seen.add(lsn)
                    yield page.at + at, page.at != home, raw
        self.stats["incomplete"] = len(cut - seen)

    def _goes_on(self, home, lsn, left, ring):
        """What a page holds of a record that began before it."""
        room = PAGE - self.data_off
        for page in reversed(self.pages[home]):
            if not lsn <= page.last < lsn + ring:
                continue
            first = page.starts[0] if page.starts else None
            if first and (first[1] < lsn or
                          first[0] < self.data_off + min(left, room)):
                continue
            return page.data[self.data_off:self.data_off + min(left, room)]
        return None


def parse(read, size, progress=None):
    """Read a $LogFile through read(offset, length) over `size` bytes.
    Returns (report, records): the report holds the restart areas, the
    page tally and the record counts; records are ordered by LSN."""
    stats = {"pages": 0, "restart_pages": 0, "log_pages": 0,
             "unused_pages": 0, "torn_pages": 0, "unrecognised_pages": 0,
             "records": 0, "names": 0, "incomplete": 0, "gaps": 0,
             "copied_pages": 0, "pages_without_records": 0,
             "truncated": False}
    findings = []
    restarts = []
    page_size = PAGE
    for n in range(2):
        raw = read(n * page_size, page_size)
        if len(raw) < page_size:
            continue
        got = parse_restart(raw)
        if got is None:
            continue
        got["page"] = n
        restarts.append(got)
    usable = [r for r in restarts if r.get("valid")]
    if not usable:
        raise LogFileError(_t("logfile.no_restart"))
    stats["restart_pages"] = len(usable)
    newest = max(usable, key=lambda r: r["current_lsn"])
    if newest["log_page_size"] != PAGE or newest["system_page_size"] != PAGE:
        findings.append(_t("logfile.page_size") % (
            newest["system_page_size"], newest["log_page_size"]))
    data_off = newest["page_data_offset"]
    if not 0x28 <= data_off < PAGE or data_off % 8:
        data_off = 0x40
        findings.append(_t("logfile.data_offset_default"))
    if len(usable) == 2 and usable[0]["current_lsn"] != usable[1]["current_lsn"]:
        findings.append(_t("logfile.restarts_differ"))
    if not newest["clean_shutdown"]:
        findings.append(_t("logfile.not_clean"))

    log = _Log(newest["seq_number_bits"], data_off, stats)
    total_pages = size // PAGE
    for n in range(RCRD_FIRST, total_pages):
        if progress and n % 256 == 0:
            progress(n / total_pages)
        at = n * PAGE
        raw = read(at, PAGE)
        if len(raw) < PAGE:
            break
        stats["pages"] += 1
        magic = raw[:4]
        if magic == b"\xff\xff\xff\xff" or not any(raw[:64]):
            stats["unused_pages"] += 1
            continue
        if magic != b"RCRD":
            stats["unrecognised_pages"] += 1
            continue
        page = apply_fixups(raw)
        if page is None:
            stats["torn_pages"] += 1
            continue
        stats["log_pages"] += 1
        if not log.add(at, page):
            stats["pages_without_records"] += 1
    found, busy = [], set()
    for at, copied, raw in log.records():
        lsn, = struct.unpack_from("<Q", raw)
        rtype, tx = struct.unpack_from("<II", raw, 32)
        stats["records"] += 1
        if rtype == STANDARD:
            stats["names"] += sum(1 for _ in _names(raw[HEADER:]))
        if tx:
            busy.add(tx)
        found.append((lsn, at, copied, raw))
    found.sort(key=lambda r: r[:2])
    if len(found) > MAX_RECORDS:
        stats["truncated"] = True
        del found[:-MAX_RECORDS]
    stats["copied_pages"] = sum(p.at != p.home for ps in log.pages.values()
                                for p in ps)
    if found:
        stats["first_lsn"] = found[0][0]
        stats["last_lsn"] = found[-1][0]
    stats["transactions"] = len(busy)
    if stats["torn_pages"]:
        findings.append(_t("logfile.torn_pages") % stats["torn_pages"])
    if stats["unrecognised_pages"]:
        findings.append(_t("logfile.unrecognised_pages")
                        % stats["unrecognised_pages"])
    if stats["truncated"]:
        findings.append(_t("logfile.truncated") % MAX_RECORDS)
    report = {"restart": [{k: v for k, v in r.items()} for r in restarts],
              "newest_restart": newest["page"], "stats": stats,
              "findings": findings, "size": size}
    return report, Records(found)


def find(fs):
    """The $LogFile's unnamed data attribute on an NTFS volume, or None."""
    try:
        rec = fs.record(2)
    except Exception:
        return None
    if not rec:
        return None
    for a in rec.data_attrs():
        if not a.name:
            return a
    return None


def closed(fs):
    """Whether the log says that NTFS closed the volume: True, False, or None
    where the log cannot say. An empty log, as a volume has before it is first
    mounted, and one that chkdsk has emptied have nothing left to do."""
    attr = find(fs)
    if attr is None:
        return None
    raw = attr.body or b"" if attr.resident else \
        fs.read_attr_range(attr, 0, RCRD_FIRST * PAGE)
    pages = [raw[i:i + PAGE] for i in range(0, len(raw), PAGE)]
    if not raw.strip(b"\xff") or not raw.strip(b"\0") or \
            any(p[:4] == b"CHKD" for p in pages):
        return True
    usable = [r for r in map(parse_restart, pages) if r and r["valid"]]
    if not usable:
        return None
    return max(usable, key=lambda r: r["current_lsn"])["clean_shutdown"]


def read_volume(fs, attr, progress=None):
    size = attr.real_size if not attr.resident else len(attr.body or b"")
    return parse(lambda off, n: fs.read_attr_range(attr, off, n), size,
                 progress=progress)
