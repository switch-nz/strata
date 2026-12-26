"""Build synthetic NTFS $LogFile images.

A $LogFile is two restart pages ("RSTR") then log pages ("RCRD"), 4096 bytes
each, every one protected by an update sequence array. The layout follows
ntfs-3g's logfile.h and what logs written by Windows look like: records follow
one another through the pages from page 4 (34 in version 2.0), a record's data
can run on into the next page but its header is never split, the pages before
are copies of pages that were not full yet, and the LSN of a record encodes
its file offset."""

import struct

import imagebuild_ntfs as ntfs

PAGE = 4096
SECTOR = 512
DATA_OFF = 0x40
SEQ_BITS = 40
HEADER = 48
FIRST = 4                   # the first log page that is not a copy


def filetime(dt):
    return ntfs.filetime(dt)


def lsn_for(seq, offset):
    return (seq << (64 - SEQ_BITS)) | (offset // 8)


def with_usa(page, usn=b"\x5a\x5a", usa_off=0x28):
    """Protect `page`: the last two bytes of each sector go into the array
    and are replaced by the sequence number."""
    page = bytearray(page)
    count = len(page) // SECTOR + 1
    page[usa_off:usa_off + 2] = usn
    for i in range(1, count):
        end = i * SECTOR
        page[usa_off + 2 * i:usa_off + 2 * i + 2] = page[end - 2:end]
        page[end - 2:end] = usn
    struct.pack_into("<HH", page, 4, usa_off, count)
    return bytes(page)


def restart_page(current_lsn, clean=True, minor=1, major=1, name="NTFS",
                 chkdsk_lsn=0, page_size=PAGE, log_size=None,
                 data_off=DATA_OFF, open_count=1, tear=False):
    page = bytearray(PAGE)
    page[0:4] = b"RSTR"
    struct.pack_into("<QIIHhh", page, 8, chkdsk_lsn, page_size, page_size,
                     0x30, minor, major)
    area = 0x30
    # restart area: 0x30 bytes, then one 0xA0-byte client record
    struct.pack_into("<QHhhHIHHqIHHI", page, area, current_lsn, 1, -1, 0,
                     0x0002 if clean else 0, SEQ_BITS, 0x30 + 0xA0, 0x30,
                     log_size or PAGE * 8, 0x58, HEADER, data_off, open_count)
    client = area + 0x30
    struct.pack_into("<QQhhH", page, client, current_lsn, current_lsn, -1, -1,
                     0)
    raw = name.encode("utf-16-le")
    struct.pack_into("<I", page, client + 28, len(raw))
    page[client + 32:client + 32 + len(raw)] = raw
    out = with_usa(page, usa_off=0x1E)
    if tear:
        out = bytearray(out)
        out[SECTOR - 2:SECTOR] = b"\x00\x00"
        out = bytes(out)
    return out


def file_name(name, parent=5, times=None, namespace=1, size=0):
    t = filetime(times or ntfs.FN_TIMES["created"])
    raw = name.encode("utf-16-le")
    return (struct.pack("<QQQQQ", parent | (1 << 48), t, t, t, t)
            + struct.pack("<QQII", size, size, 0x20, 0)
            + bytes([len(name), namespace]) + raw)


def index_entry(ref, name, **kw):
    key = file_name(name, **kw)
    length = (16 + len(key) + 7) & ~7
    return (struct.pack("<QHHH", ref | (3 << 48), length, len(key), 0)
            + b"\x00\x00" + key).ljust(length, b"\x00")


def client_data(redo_op, undo_op, redo=b"", undo=b"", attr=0, lcns=(),
                rec_off=0, attr_off=0, cluster_index=0, vcn=0):
    head_len = 32 + 8 * len(lcns)
    redo_at = head_len
    undo_at = redo_at + ((len(redo) + 7) & ~7)
    head = struct.pack("<11H", redo_op, undo_op, redo_at if redo else 0,
                       len(redo), undo_at if undo else 0, len(undo), attr,
                       len(lcns), rec_off, attr_off, cluster_index)
    head += struct.pack("<H", 0) + struct.pack("<Q", vcn)
    head += b"".join(struct.pack("<Q", x) for x in lcns)
    return head + redo + bytes(undo_at - redo_at - len(redo)) + undo


def record(lsn, data, tx=0, prev=0, undo_next=0, rtype=1, flags=0,
           client=(0, 0)):
    head = struct.pack("<QQQIHHIIH", lsn, prev, undo_next, len(data),
                       client[0], client[1], rtype, tx, flags)
    return head.ljust(HEADER, b"\x00") + data


def log_page(body, records, tear=False):
    """A log page from its 4096 bytes without the header. `records` are the
    (LSN, place, whole length) of what is in it; a record that began in an
    earlier page has its place before this one."""
    page = bytearray(body)
    page[0:4] = b"RCRD"
    began = [lsn for lsn, at, _n in records if at > 0]
    ended = [(lsn, at + n) for lsn, at, n in records if at + n <= PAGE]
    struct.pack_into("<QIHH", page, 8, max(began or [0]), 1 if ended else 0,
                     1, 1)
    struct.pack_into("<H", page, 24, max([e for _, e in ended] or [PAGE]))
    struct.pack_into("<Q", page, 32, max([x for x, _ in ended] or [0]))
    out = with_usa(page)
    if tear:
        out = out[:SECTOR - 2] + b"\x00\x00" + out[SECTOR:]
    return out


def logfile(specs, log_pages=6, seq=7, clean=True, tear_page=None,
            restarts_lsn=None, blank=True, first=FIRST, copies=(),
            version=(1, 1), under=None):
    """The $LogFile bytes and where each record is. `specs` are dicts for
    client_data() plus optional tx, type ("standard"/"checkpoint"), raw (data
    bytes for a checkpoint) and lsn_shift (added to the LSN, so that it no
    longer says where the record is). Records fill the pages in order from
    page `first`.

    `copies` are (slot, page): that page is only in the slot, at the front of
    the log, and its own place has what `under`, the bytes of an earlier log,
    has there."""
    log, inside, starts = bytearray((first + log_pages) * PAGE), {}, []
    page, at = first, DATA_OFF
    for spec in specs:
        if at + HEADER > PAGE:
            page, at = page + 1, DATA_OFF
        offset = page * PAGE + at
        starts.append(offset)
        kind = spec.get("type", "standard")
        if kind == "checkpoint":
            data = spec.get("raw", bytes(48))
        else:
            data = client_data(**{k: v for k, v in spec.items() if k in (
                "redo_op", "undo_op", "redo", "undo", "attr", "lcns",
                "rec_off", "attr_off", "cluster_index", "vcn")})
        lsn = lsn_for(seq, offset) + spec.get("lsn_shift", 0)
        raw = record(lsn, data, tx=spec.get("tx", 0),
                     rtype=2 if kind == "checkpoint" else 1,
                     prev=spec.get("prev", 0),
                     undo_next=spec.get("undo_next", 0))
        while True:
            if page >= first + log_pages:
                raise ValueError("records do not fit in %d pages" % log_pages)
            # Its end in this page, counted from where it begins or goes on.
            here, raw = raw[:PAGE - at], raw[PAGE - at:]
            log[page * PAGE + at:page * PAGE + at + len(here)] = here
            going_on = offset < page * PAGE
            inside.setdefault(page, []).append(
                (lsn, 0 if going_on else at,
                 (at if going_on else 0) + len(here) + len(raw)))
            at += len(here)
            if not raw:
                break
            page, at = page + 1, DATA_OFF
        at = (at + 7) & ~7
    empty = b"\xff" * PAGE if blank else bytes(PAGE)
    for n in range(2, first + log_pages):
        log[n * PAGE:(n + 1) * PAGE] = log_page(
            log[n * PAGE:(n + 1) * PAGE], inside[n], tear_page == n - first) \
            if n in inside else empty
    for slot, n in copies:
        log[slot * PAGE:(slot + 1) * PAGE] = log[n * PAGE:(n + 1) * PAGE]
        log[n * PAGE:(n + 1) * PAGE] = (under or empty * (n + 1))[
            n * PAGE:(n + 1) * PAGE]
    if restarts_lsn is None:
        restarts_lsn = lsn_for(seq, starts[-1] if starts else 0)
    log[:2 * PAGE] = restart_page(restarts_lsn, clean=clean, major=version[0],
                                  minor=version[1],
                                  log_size=max(8 * PAGE, len(log))) * 2
    return bytes(log), starts


def ntfs_with_logfile(log):
    """A synthetic NTFS volume whose $LogFile (record 2) holds `log`, in
    free clusters 101 onward. The volume is longer if the log needs it."""
    img = bytearray(ntfs.build_ntfs())
    clusters = -(-len(log) // ntfs.CLUSTER)
    first = 101
    longer = first + clusters + 2 - ntfs.TOTAL_CLUSTERS
    if longer > 0:
        img += bytes(longer * ntfs.CLUSTER)
        struct.pack_into("<Q", img, 40, len(img) // SECTOR - 1)
        img[-SECTOR:] = img[:SECTOR]
    img[first * ntfs.CLUSTER:first * ntfs.CLUSTER + len(log)] = log
    rec, _fn = ntfs._named_file(2, "$LogFile", 5, [ntfs.nonresident_attr(
        0x80, [(first, clusters)], len(log))])
    for base in (ntfs.MFT_LCN * ntfs.CLUSTER,
                 ntfs.MFTMIRR_LCN * ntfs.CLUSTER):
        at = base + 2 * ntfs.RECORD
        img[at:at + ntfs.RECORD] = rec
    return bytes(img)
