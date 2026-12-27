import datetime
import struct
import uuid

from . import eventids
from . import native

FILE_MAGIC = b"ElfFile\x00"
CHUNK_MAGIC = b"ElfChnk\x00"
RECORD_MAGIC = b"\x2a\x2a\x00\x00"

HEADER_SIZE = 4096
CHUNK_SIZE = 65536
CHUNK_DATA_START = 0x200
NO_RECORD = (1 << 64) - 1    # a chunk's first and last record, when it has none

TOK_EOF = 0x00
TOK_OPEN_START = 0x01
TOK_CLOSE_START = 0x02
TOK_CLOSE_EMPTY = 0x03
TOK_END_ELEMENT = 0x04
TOK_VALUE = 0x05
TOK_ATTRIBUTE = 0x06
TOK_CDATA = 0x07
TOK_CHARREF = 0x08
TOK_ENTITYREF = 0x09
TOK_TEMPLATE = 0x0C
TOK_NORMAL_SUB = 0x0D
TOK_OPTIONAL_SUB = 0x0E
TOK_FRAGMENT = 0x0F

LEVELS = {0: "LogAlways", 1: "Critical", 2: "Error", 3: "Warning",
          4: "Information", 5: "Verbose"}

def filetime(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def _sid(raw):
    if len(raw) < 8:
        return None
    rev = raw[0]
    count = raw[1]
    if len(raw) < 8 + count * 4:
        return None
    auth = int.from_bytes(raw[2:8], "big")
    subs = struct.unpack_from("<%dI" % count, raw, 8)
    return "S-%d-%d-%s" % (rev, auth, "-".join(str(s) for s in subs))

class _Chunk:

    def __init__(self, data, base):
        self.data = data
        self.base = base
        self.names = {}
        self.templates = {}

    def name_at(self, offset):
        if offset in self.names:
            return self.names[offset]
        d = self.data
        if offset + 8 > len(d):
            return ""
        n_chars = struct.unpack_from("<H", d, offset + 6)[0]
        raw = d[offset + 8: offset + 8 + n_chars * 2]
        name = raw.decode("utf-16-le", "replace")
        self.names[offset] = name
        return name

def _value(vtype, raw, chunk=None, offset=None, depth=0):
    """One substitution value. `offset` is where `raw` sits in the chunk,
    needed for embedded binary XML (0x21): a template it instantiates may be
    defined right there, inline, and has to be stepped over to reach the
    values that follow the definition."""
    if vtype & 0x80:
        base = vtype & 0x7F
        return _array(base, raw, chunk)
    try:
        if vtype == 0x00:
            return None
        if vtype == 0x01:
            return raw.decode("utf-16-le", "replace").rstrip("\x00")
        if vtype == 0x02:
            return raw.decode("latin-1", "replace").rstrip("\x00")
        if vtype == 0x03:
            return struct.unpack_from("<b", raw, 0)[0]
        if vtype == 0x04:
            return raw[0]
        if vtype == 0x05:
            return struct.unpack_from("<h", raw, 0)[0]
        if vtype == 0x06:
            return struct.unpack_from("<H", raw, 0)[0]
        if vtype == 0x07:
            return struct.unpack_from("<i", raw, 0)[0]
        if vtype == 0x08:
            return struct.unpack_from("<I", raw, 0)[0]
        if vtype == 0x09:
            return struct.unpack_from("<q", raw, 0)[0]
        if vtype == 0x0A:
            return struct.unpack_from("<Q", raw, 0)[0]
        if vtype == 0x0B:
            return struct.unpack_from("<f", raw, 0)[0]
        if vtype == 0x0C:
            return struct.unpack_from("<d", raw, 0)[0]
        if vtype == 0x0D:
            return bool(struct.unpack_from("<I", raw, 0)[0])
        if vtype == 0x0E:
            return raw.hex()
        if vtype == 0x0F:
            return str(uuid.UUID(bytes_le=raw[:16]))
        if vtype == 0x10:
            # SizeT: written in hex, as Windows writes it
            return "0x%x" % int.from_bytes(raw, "little")
        if vtype == 0x11:
            v = struct.unpack_from("<Q", raw, 0)[0]
            # A number too large for a date is shown, not left out.
            return filetime(v) or ("0x%x" % v if v else None)
        if vtype == 0x12:
            y, mo, _, d, h, mi, s, ms = struct.unpack_from("<8H", raw, 0)
            return "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % (y, mo, d, h, mi, s, ms)
        if vtype == 0x13:
            return _sid(raw)
        if vtype == 0x14:
            return "0x%x" % struct.unpack_from("<I", raw, 0)[0]
        if vtype == 0x15:
            return "0x%x" % struct.unpack_from("<Q", raw, 0)[0]
        if vtype == 0x21 and chunk is not None:
            return _parse_fragment(chunk, raw, 0, [], depth=depth + 1,
                                   data_offset=offset)[0]
    except (struct.error, ValueError, IndexError):
        return None
    return raw.hex() if raw else None

def _array(base, raw, chunk):
    """An array value. Strings are each terminated by a NUL, so an empty
    string in the array is kept, in its place; SIDs are of varying length,
    each saying how long it is."""
    out = []
    if base in (0x01, 0x02):
        if base == 0x01:
            text = raw[:len(raw) & ~1].decode("utf-16-le", "replace")
        else:
            text = raw.decode("latin-1")
        if text.endswith("\x00"):
            text = text[:-1]
        return text.split("\x00") if text else []
    if base == 0x13:
        pos = 0
        while pos + 8 <= len(raw):
            size = 8 + raw[pos + 1] * 4
            if pos + size > len(raw):
                break
            out.append(_sid(raw[pos:pos + size]))
            pos += size
        if pos < len(raw):
            out.append(raw[pos:].hex())
        return out
    widths = {0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 4, 0x08: 4,
              0x09: 8, 0x0A: 8, 0x0B: 4, 0x0C: 8, 0x0D: 4, 0x0F: 16,
              0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8}
    w = widths.get(base)
    if not w:
        return raw.hex()
    for i in range(0, len(raw) - w + 1, w):
        out.append(_value(base, raw[i:i + w], chunk))
    return out

ENTITIES = {"quot": '"', "amp": "&", "lt": "<", "gt": ">", "apos": "'"}

def _text_token(chunk, data, pos, data_offset=None):
    """A piece of literal text: a string value, a character reference, an
    entity reference (&quot; and the like, whose name may be written inline
    right after it) or CDATA. (text, new pos); text is None for a value of
    a type other than a string, which is not read."""
    base = data[pos] & 0x0F
    if base == TOK_VALUE:
        vtype = data[pos + 1]
        if vtype != 0x01:
            return None, pos
        n = struct.unpack_from("<H", data, pos + 2)[0]
        start = pos + 4
        return data[start:start + n * 2].decode("utf-16-le", "replace"), \
            start + n * 2
    if base == TOK_CHARREF:
        code = struct.unpack_from("<H", data, pos + 1)[0]
        return chr(code), pos + 3
    if base == TOK_ENTITYREF:
        name_off = struct.unpack_from("<I", data, pos + 1)[0]
        pos += 5
        name = chunk.name_at(name_off) if name_off + 8 <= len(chunk.data) \
            else ""
        if data_offset is not None and name_off == data_offset + pos:
            n_chars = struct.unpack_from("<H", chunk.data, name_off + 6)[0]
            pos += 10 + n_chars * 2
        return ENTITIES.get(name, "&%s;" % name), pos
    if base == TOK_CDATA:
        n = struct.unpack_from("<H", data, pos + 1)[0]
        start = pos + 3
        return data[start:start + n * 2].decode("utf-16-le", "replace"), \
            start + n * 2
    return None, pos

def _parse_fragment(chunk, data, pos, subs, depth=0, data_offset=None,
                    has_dep=False):
    """Binary XML from `pos`. `has_dep`: element starts carry a 2-byte
    dependency identifier, which they do only inside a template definition;
    elements written directly in a record (forwarded and exported events
    often are) or in a nested BinXml value have none."""
    if depth > 24:
        return None, pos
    root = None
    stack = []
    unsupported = set()

    while pos < len(data):
        token = data[pos]
        base = token & 0x0F
        more = bool(token & 0x40)

        if base == TOK_EOF:
            pos += 1
            break

        if base == TOK_FRAGMENT:
            pos += 4
            continue

        if base == TOK_OPEN_START:
            pos += 1
            if has_dep:
                pos += 2
            pos += 4
            if pos + 4 > len(data):
                break
            name_off = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if name_off + 8 > len(chunk.data):
                unsupported.add("name offset outside chunk")
                break
            name = chunk.name_at(name_off)
            if data_offset is not None and name_off == data_offset + pos:
                n_chars = struct.unpack_from("<H", chunk.data, name_off + 6)[0]
                pos += 10 + n_chars * 2
            if more:
                pos += 4
            el = {"name": name, "attrs": {}, "children": [], "text": None}
            if stack:
                stack[-1]["children"].append(el)
            elif root is None:
                root = el
            stack.append(el)
            continue

        if base == TOK_ATTRIBUTE:
            pos += 1
            if pos + 4 > len(data):
                break
            name_off = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if name_off + 8 > len(chunk.data):
                unsupported.add("attribute name outside chunk")
                break
            aname = chunk.name_at(name_off)
            if data_offset is not None and name_off == data_offset + pos:
                n_chars = struct.unpack_from("<H", chunk.data, name_off + 6)[0]
                pos += 10 + n_chars * 2
            val, pos = _attr_value(chunk, data, pos, subs, depth, data_offset)
            if stack:
                stack[-1]["attrs"][aname] = val
            continue

        if base == TOK_CLOSE_START:
            pos += 1
            continue

        if base == TOK_CLOSE_EMPTY:
            pos += 1
            if stack:
                stack.pop()
            continue

        if base == TOK_END_ELEMENT:
            pos += 1
            if stack:
                stack.pop()
            continue

        if base in (TOK_VALUE, TOK_CHARREF, TOK_ENTITYREF, TOK_CDATA):
            try:
                text, after = _text_token(chunk, data, pos, data_offset)
            except struct.error:
                unsupported.add("truncated text")
                break
            if text is None:
                unsupported.add("value type 0x%02X" % data[pos + 1])
                break
            pos = after
            if stack:
                stack[-1]["text"] = ((stack[-1]["text"] or "") + text)
            continue

        if base in (TOK_NORMAL_SUB, TOK_OPTIONAL_SUB):
            pos += 1
            index, vtype = struct.unpack_from("<HB", data, pos)
            pos += 3
            val = subs[index] if index < len(subs) else None
            if stack:
                if isinstance(val, dict):
                    stack[-1]["children"].append(val)
                else:
                    prev = stack[-1]["text"]
                    stack[-1]["text"] = val if prev is None else \
                        "%s%s" % (prev, val if val is not None else "")
            continue

        if base == TOK_TEMPLATE:
            el, pos = _template_instance(chunk, data, pos, depth, data_offset)
            if el is not None:
                if stack:
                    stack[-1]["children"].append(el)
                elif root is None:
                    root = el
            continue

        unsupported.add("token 0x%02X" % token)
        break

    if root is not None and unsupported:
        root.setdefault("_unsupported", sorted(unsupported))
    return root, pos

def _attr_value(chunk, data, pos, subs, depth, data_offset=None):
    """An attribute's value: one substitution, or literal text, which may
    run over several tokens (a string, then &quot;, then a string)."""
    if pos >= len(data):
        return None, pos
    token = data[pos] & 0x0F
    if token in (TOK_NORMAL_SUB, TOK_OPTIONAL_SUB):
        pos += 1
        index, _vtype = struct.unpack_from("<HB", data, pos)
        pos += 3
        return (subs[index] if index < len(subs) else None), pos
    out = None
    # what follows a value is the next attribute or the end of the start
    # tag, never more text, so every text token here is part of it
    while pos < len(data) and data[pos] & 0x0F in (
            TOK_VALUE, TOK_CHARREF, TOK_ENTITYREF, TOK_CDATA):
        try:
            text, after = _text_token(chunk, data, pos, data_offset)
        except struct.error:
            break
        if text is None:
            # a value of another type: stepped over, not shown
            pos += 2
            break
        pos = after
        out = (out or "") + text
    return out, pos

def _template_instance(chunk, data, pos, depth, data_offset=None):
    pos += 1
    pos += 1
    _tid = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    def_off = struct.unpack_from("<I", data, pos)[0]
    pos += 4

    cd = chunk.data
    if def_off + 24 > len(cd):
        return None, pos
    data_size = struct.unpack_from("<I", cd, def_off + 20)[0]
    tdata = chunk.templates.get(def_off)
    if tdata is None:
        tdata = cd[def_off + 24: def_off + 24 + data_size]
        chunk.templates[def_off] = tdata

    if data_offset is not None and def_off == data_offset + pos:
        pos += 24 + data_size

    if not tdata:
        return None, pos

    if pos + 4 > len(data):
        return None, pos
    count = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    if count > 4096:
        return None, pos
    descriptors = []
    for _ in range(count):
        if pos + 4 > len(data):
            return None, pos
        size, vtype = struct.unpack_from("<HB", data, pos)
        pos += 4
        descriptors.append((size, vtype))
    subs = []
    for size, vtype in descriptors:
        raw = data[pos:pos + size]
        at = None if data_offset is None else data_offset + pos
        pos += size
        subs.append(_value(vtype, raw, chunk, at, depth + 1))

    el, _ = _parse_fragment(chunk, tdata, 0, subs, depth + 1,
                            data_offset=def_off + 24, has_dep=True)
    return el, pos

def _flatten(el, out=None, path=""):
    if out is None:
        out = {}
    if not isinstance(el, dict):
        return out
    name = el.get("name") or ""
    here = "%s/%s" % (path, name) if path else name
    attrs = el.get("attrs") or {}

    if name == "Data" and attrs.get("Name"):
        # a name used twice keeps both values (#2), unless they are equal
        _put(out, "%s/%s" % (path, attrs["Name"]), el.get("text"))
        return out

    for k, v in attrs.items():
        _put(out, "%s@%s" % (here, k), v)
    if el.get("text") is not None:
        _put(out, here, el["text"])
    for child in el.get("children") or []:
        _flatten(child, out, here)
    return out

def _put(out, key, value):
    if key not in out:
        out[key] = value
        return
    if out[key] == value:
        return
    i = 2
    while "%s#%d" % (key, i) in out:
        i += 1
    out["%s#%d" % (key, i)] = value

# The summary fields, each the first flattened field whose name ends so.
# native/src/evtx.rs picks the same ones (SUMMARY_SUFFIXES); keep in step.
SUMMARY_KEYS = (
    ("event_id", "System/EventID"),
    ("level", "System/Level"),
    ("provider", "Provider@Name"),
    ("channel", "System/Channel"),
    ("computer", "System/Computer"),
    ("security_sid", "Security@UserID"),
    ("created", "TimeCreated@SystemTime"),
    ("task", "System/Task"),
    ("opcode", "System/Opcode"),
    ("process_id", "Execution@ProcessID"),
)

def _summarise(flat, picked=None):
    """The record's summary fields. `picked` is the value for each of
    SUMMARY_KEYS when the native sidecar has already found them."""
    if picked is None:
        def pick(k):
            for f, v in flat.items():
                if f.endswith(k):
                    return v
            return None
        picked = [pick(suffix) for _name, suffix in SUMMARY_KEYS]
    out = dict(zip([name for name, _suffix in SUMMARY_KEYS], picked))
    if str(out["created"]).startswith("0x"):
        out["created"] = None       # not a date; its field shows the number
    level = out["level"]
    if isinstance(level, str):
        try:
            level = int(level.strip())
        except ValueError:
            pass            # not a number: shown as written
    out["level"] = LEVELS.get(level, level) if isinstance(level, int) \
        else level
    return out

def count_records(data):
    if len(data) < HEADER_SIZE or data[:8] != FILE_MAGIC:
        return 0
    total = 0
    pos = HEADER_SIZE
    while pos + CHUNK_SIZE <= len(data):
        cdata = data[pos:pos + CHUNK_SIZE]
        if cdata[:8] != CHUNK_MAGIC:
            pos += CHUNK_SIZE       # zeroed or damaged: later chunks still count
            continue
        free_offset, = struct.unpack_from("<I", cdata, 0x30)
        limit = min(free_offset if free_offset > CHUNK_DATA_START else CHUNK_SIZE,
                    CHUNK_SIZE)
        rp = CHUNK_DATA_START
        while rp + 24 <= limit:
            if cdata[rp:rp + 4] != RECORD_MAGIC:
                break
            size, = struct.unpack_from("<I", cdata, rp + 4)
            if size < 24 or rp + size > CHUNK_SIZE:
                break
            total += 1
            rp += size
        pos += CHUNK_SIZE
    return total

def _header_info(head):
    """The file header's fields and the findings it implies."""
    (first_chunk, last_chunk, next_record) = struct.unpack_from("<QQQ", head, 8)
    header_size, minor, major = struct.unpack_from("<IHH", head, 32)
    chunk_count, = struct.unpack_from("<H", head, 42)
    flags, = struct.unpack_from("<I", head, 120)
    info = {
        "version": "%d.%d" % (major, minor),
        "chunk_count": chunk_count,
        "next_record_id": next_record,
        "dirty": bool(flags & 0x01),
        "full": bool(flags & 0x02),
    }
    findings = []
    if flags & 0x01:
        findings.append(
            "The log was not closed cleanly (dirty flag set); the last chunk "
            "may hold records the header does not count.")
    return info, findings

def _gap_finding(gap):
    """The finding for a run of chunks without a chunk signature that is
    followed by a chunk with one. `gap` is the file offsets of the run. A
    run at the end of the log is not reported: a log grows into space
    Windows has already set aside, so unused chunks at its end are
    normal."""
    if len(gap) == 1:
        where, it = "The chunk at offset 0x%X has" % gap[0], "it"
    else:
        where, it = ("%d chunks from offset 0x%X have" % (len(gap), gap[0]),
                     "them")
    return ("%s no chunk signature (zeroed or damaged); the chunks after "
            "%s were still read." % (where, it))

def _emptied(cdata, dirty):
    """What to say of the records found in a chunk whose own header says
    it holds none, or None for any other chunk. Windows empties a chunk by
    writing its header anew and leaves the records after it: a log that was
    cleared still holds the start of what it held, and Windows shows none
    of it."""
    ids = struct.unpack_from("<QQ", cdata, 0x18)
    free_offset, = struct.unpack_from("<I", cdata, 0x30)
    if ids != (NO_RECORD, NO_RECORD) or free_offset != CHUNK_DATA_START:
        return None
    if dirty:
        return ("The log's own header says this part of it is empty, so "
                "Windows would not show this record. The log was not closed "
                "cleanly, so the record may have been written just before "
                "that, or be left from before the log was cleared.")
    return ("Left over: the log's own header says this part of it is empty, "
            "so Windows does not show this record. It is from before the "
            "log was cleared or this part of it was made ready to be used "
            "again.")

def _emptied_finding(pos, count):
    return ("The chunk at offset 0x%X is marked empty (the log was cleared, "
            "or this part of it was made ready to be used again) but still "
            "holds %d record%s, listed here and marked as left over. "
            "Windows does not show %s."
            % (pos, count, "" if count == 1 else "s",
               "it" if count == 1 else "them"))

def _next_record(cdata, start, limit):
    """The offset of the next plausible record from `start`: its signature,
    a size that fits the chunk, and the copy of that size at its end
    agreeing. None if there is none."""
    pos = start
    while True:
        pos = cdata.find(RECORD_MAGIC, pos, limit)
        if pos < 0 or pos + 24 > limit:
            return None
        size, = struct.unpack_from("<I", cdata, pos + 4)
        if 24 <= size and pos + size <= CHUNK_SIZE and struct.unpack_from(
                "<I", cdata, pos + size - 4)[0] == size:
            return pos
        pos += 1

def _record_spans(cdata, findings):
    """(offset, size) of each whole record in one chunk, in order. Past a
    record that cannot be read (an impossible size, or something other than
    a record where one should start), reading resumes at the next record
    that can, and a finding says what was stepped over."""
    free_offset, = struct.unpack_from("<I", cdata, 0x30)
    limit = min(free_offset if free_offset > CHUNK_DATA_START else CHUNK_SIZE,
                CHUNK_SIZE)
    rp = CHUNK_DATA_START
    while rp + 24 <= limit:
        size, = struct.unpack_from("<I", cdata, rp + 4)
        good = cdata[rp:rp + 4] == RECORD_MAGIC
        if good and 24 <= size and rp + size <= CHUNK_SIZE:
            yield rp, size
            rp += size
            continue
        if not good and free_offset <= CHUNK_DATA_START:
            # without a trustworthy end of the used part, what follows may
            # be slack: not read as live records
            break
        nxt = _next_record(cdata, rp + 8, limit)
        if good:
            findings.append(
                "A record at chunk offset 0x%X declares an impossible size%s."
                % (rp, "" if nxt is None else
                   "; reading resumed at the next record, at 0x%X" % nxt))
        elif nxt is not None:
            findings.append(
                "Chunk offset 0x%X holds no record where one should start; "
                "%d bytes were stepped over to the next record, at 0x%X."
                % (rp, nxt - rp, nxt))
        if nxt is None:
            break
        rp = nxt

def _spans(cdata, findings):
    """(offset, size, decoded) for each record of a chunk, as
    _record_spans finds them. With the native sidecar loaded, `decoded` is
    its decoding of the record ((flattened fields, unsupported) or None
    for a record it leaves to Python, see native/src/evtx.rs); without it,
    None. The findings _record_spans makes land in `findings` in the same
    order, between the same records, as when it runs alongside decoding."""
    if not native.available():
        for rp, size in _record_spans(cdata, findings):
            yield rp, size, None
        return
    held, spans = [], []
    for rp, size in _record_spans(cdata, held):
        spans.append((rp, size, len(held)))
    try:
        decoded = native.evtx_decode_chunk(
            cdata, [(rp, size) for rp, size, _ in spans])
    except native.NativeError:
        decoded = [None] * len(spans)
    flushed = 0
    for (rp, size, mark), pre in zip(spans, decoded):
        findings.extend(held[flushed:mark])
        flushed = mark
        yield rp, size, pre
    findings.extend(held[flushed:])

def _decode_record(chunk, cdata, rp, size, findings, keep_fields=True,
                   pre=None):
    """One record as a dict. `keep_fields` keeps every flattened field, a
    few KB a record; a summary of a whole log has no use for them. `pre`
    is the native sidecar's decoding of the record (see _spans), used in
    place of _parse_fragment and _flatten when given."""
    rec_id, = struct.unpack_from("<Q", cdata, rp + 8)
    written, = struct.unpack_from("<Q", cdata, rp + 16)
    picked = None
    if pre is not None:
        flat, unsupported, picked = pre
    else:
        payload = cdata[rp + 24: rp + size - 4]
        try:
            el, _ = _parse_fragment(chunk, payload, 0, [],
                                    data_offset=rp + 24)
        except Exception as exc:
            el = None
            findings.append("Record %d: %s" % (rec_id, exc))
        flat = None if el is None else _flatten(el)
        unsupported = None if el is None else el.get("_unsupported")
    rec = {"record_id": rec_id, "written_at": filetime(written)}
    copy, = struct.unpack_from("<I", cdata, rp + size - 4)
    if copy != size:
        # Windows writes a record's size at both ends. When they differ the
        # record was cut short or partly overwritten (often in a log
        # recovered from a shadow copy or unallocated space), and what it
        # decodes to may mix in another record's bytes. It is kept, marked.
        rec["damaged"] = (
            "Potentially damaged: the size at the end of the record (%d) "
            "does not match the size at its start (%d), so it may have "
            "been partly overwritten and its fields may be wrong."
            % (copy, size))
        findings.append("Record %d is potentially damaged: its two size "
                        "fields differ (%d and %d)." % (rec_id, size, copy))
    if flat is None:
        rec["unsupported"] = "binary XML could not be decoded"
    else:
        rec.update(_summarise(flat, picked))
        rec["description"] = eventids.describe(
            rec.get("provider"), rec.get("event_id"), flat)
        if keep_fields:
            rec["fields"] = flat
        if unsupported:
            rec["unsupported"] = ", ".join(unsupported)
    return rec

def parse(data, max_records=None, progress=None, offset=0):
    out = {"records": [], "findings": [], "chunks": 0}
    if len(data) < HEADER_SIZE or data[:8] != FILE_MAGIC:
        return None

    out["header"], notes = _header_info(data)
    out["findings"].extend(notes)

    pos = HEADER_SIZE
    seen_records = 0
    skipped = 0
    gap = []
    span = max(1, len(data) - HEADER_SIZE)
    while pos + CHUNK_SIZE <= len(data):
        if progress:
            progress((pos - HEADER_SIZE) / span)
        cdata = data[pos:pos + CHUNK_SIZE]
        if cdata[:8] != CHUNK_MAGIC:
            gap.append(pos)
            pos += CHUNK_SIZE
            continue
        if gap:
            out["findings"].append(_gap_finding(gap))
            gap = []
        out["chunks"] += 1
        chunk = _Chunk(cdata, pos)
        spans = _spans(cdata, out["findings"])
        leftover = _emptied(cdata, out["header"]["dirty"])
        if leftover:
            spans = list(spans)
            if spans:
                out["findings"].append(_emptied_finding(pos, len(spans)))
        for rp, size, pre in spans:
            if skipped < offset:
                skipped += 1
                continue
            rec = _decode_record(chunk, cdata, rp, size, out["findings"],
                                 pre=pre)
            if leftover:
                rec["leftover"] = leftover
            out["records"].append(rec)
            seen_records += 1
            if max_records and seen_records >= max_records:
                out["more"] = True
                out["offset"] = offset
                if progress:
                    progress(1.0)
                return out
        pos += CHUNK_SIZE

    out["offset"] = offset
    out["more"] = False
    if progress:
        progress(1.0)
    return out

class LogScan:
    """An event log read one 64 KiB chunk at a time, so what is held is a
    chunk and not the file. `read_at(offset, length)` reads the log and
    `size` is its length. `valid` says whether it has an event-log header;
    records() yields the log's records without their flattened fields, and
    fills in `header`, `findings` and `chunks` as it goes."""

    def __init__(self, read_at, size):
        self.read_at = read_at
        self.size = size
        self.header = None
        self.findings = []
        self.chunks = 0
        head = read_at(0, HEADER_SIZE) if size >= HEADER_SIZE else b""
        self.valid = len(head) >= HEADER_SIZE and head[:8] == FILE_MAGIC
        if self.valid:
            self.header, notes = _header_info(head)
            self.findings.extend(notes)
        self.position = HEADER_SIZE

    def records(self):
        if not self.valid:
            return
        gap = []
        while self.position + CHUNK_SIZE <= self.size:
            cdata = self.read_at(self.position, CHUNK_SIZE)
            if len(cdata) < CHUNK_SIZE:
                break
            if cdata[:8] != CHUNK_MAGIC:
                gap.append(self.position)
                self.position += CHUNK_SIZE
                continue
            if gap:
                self.findings.append(_gap_finding(gap))
                gap = []
            self.chunks += 1
            chunk = _Chunk(cdata, self.position)
            spans = _spans(cdata, self.findings)
            leftover = _emptied(cdata, self.header["dirty"])
            if leftover:
                spans = list(spans)
                if spans:
                    self.findings.append(
                        _emptied_finding(self.position, len(spans)))
            for rp, size, pre in spans:
                rec = _decode_record(chunk, cdata, rp, size, self.findings,
                                     keep_fields=False, pre=pre)
                if leftover:
                    rec["leftover"] = leftover
                yield rec
            self.position += CHUNK_SIZE

class _Bytes:
    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read_at(self, offset, length):
        return self.data[offset:offset + length]

SWEEP_MAX_EVENTS = 100000
LOG_READ_MAX = 256 << 20

def sweep(logs, progress=None, max_events=SWEEP_MAX_EVENTS):
    """Every record in several event logs from one volume, merged into one
    timeline. `logs` is [(name, source path, reader, size, deleted)], the
    last two optional. `reader` is an object with `size` and
    `read_at(offset, length)`, read a chunk at a time, or a callable that
    returns the log's bytes. A log that is a deleted file is marked so, and
    so is every event read from it: its clusters may have been reused since.

    Memory does not grow with the logs: each is read a chunk at a time, and
    only the `max_events` newest events overall are kept, so past that the
    oldest are dropped as the sweep goes. `progress` is called between
    chunks, so a cancellation it raises takes effect within one chunk.
    Returns per-log summaries and the events, oldest first."""
    import heapq
    summaries, kept = [], []
    found = 0
    seq = 0
    total = max(1, len(logs))
    for i, item in enumerate(logs):
        name, source, reader = item[:3]
        size = item[3] if len(item) > 3 else None
        deleted = bool(item[4]) if len(item) > 4 else False
        if progress:
            progress(i / total)
        row = {"name": name, "source": source, "records": 0,
               "deleted": deleted}
        summaries.append(row)
        try:
            if not hasattr(reader, "read_at"):
                reader = _Bytes(reader())
            scan = LogScan(reader.read_at, min(reader.size, LOG_READ_MAX))
        except Exception as exc:
            row["error"] = str(exc) or type(exc).__name__
            continue
        if not scan.valid:
            row["error"] = "not an event log (no ElfFile header)"
            continue
        row["findings"] = scan.findings
        row["dirty"] = bool(scan.header.get("dirty"))
        if size and size > LOG_READ_MAX:
            row["partial"] = True
            scan.findings.append(
                "This log is %d bytes; only the first %d were read, so "
                "records after that point are not in the timeline."
                % (size, LOG_READ_MAX))
        records = scan.records()
        chunks_seen = 0
        while True:
            # Reading and decoding may fail on a damaged log; a cancellation
            # raised by `progress` below is not caught here.
            try:
                x = next(records)
            except StopIteration:
                break
            except Exception as exc:
                row["error"] = str(exc) or type(exc).__name__
                break
            if progress and scan.chunks != chunks_seen:
                chunks_seen = scan.chunks
                span = max(1, scan.size - HEADER_SIZE)
                progress((i + min(1.0, (scan.position - HEADER_SIZE) / span))
                         / total)
            row["records"] += 1
            # A time is text. One that a substitution decoded to something
            # else falls back to the record's own write time, so a single
            # odd record cannot stop the logs being merged and sorted.
            when = x.get("created")
            if not isinstance(when, str) or not when:
                when = x.get("written_at")
            if when:
                if "first" not in row or when < row["first"]:
                    row["first"] = when
                if "last" not in row or when > row["last"]:
                    row["last"] = when
            if not row.get("channel") and x.get("channel"):
                row["channel"] = x["channel"]
            event = {
                "time": when, "log": len(summaries) - 1,
                "record_id": x.get("record_id"),
                "event_id": x.get("event_id"), "provider": x.get("provider"),
                "level": x.get("level"), "channel": x.get("channel"),
                "computer": x.get("computer"),
                "description": x.get("description"),
                "undecoded": bool(x.get("unsupported")),
                "damaged": bool(x.get("damaged")),
                "leftover": bool(x.get("leftover")),
                "deleted": deleted,
            }
            found += 1
            seq += 1
            key = (event["time"] or "", event["log"],
                   event["record_id"] or 0, seq)
            if len(kept) < max_events:
                heapq.heappush(kept, (key, event))
            else:
                heapq.heappushpop(kept, (key, event))
    if progress:
        progress(1.0)
    events = [event for _, event in sorted(kept, key=lambda k: k[0])]
    return {"logs": summaries, "events": events, "total_events": found,
            "truncated": found > max_events,
            "note": eventids.NOTE}
