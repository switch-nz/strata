"""Gap resolution for carved PDFs (the counterpart of carve._zip_split).

A PDF with a classic cross-reference table says where every object starts
and where every cross-reference section starts, so the total size of the
foreign gaps in a carved span is known (the sections turn up that much
later than recorded) and each gap can be placed where the object it breaks
checks out: a FlateDecode stream inflates completely, to its recorded
/Length, and is followed by endstream and endobj. A split is accepted only
when exactly one placement is confirmed that way at every step, and the
whole file is verified again once the gaps are out. Anything that cannot be
confirmed returns None: a wrong rejoin is worse than none.

Only classic tables are handled. Cross-reference streams (PDF 1.5) and
hybrid files (/XRefStm) return None.
"""

import re
import zlib

MAX_GAPS = 7                      # most gaps removed from one PDF
MAX_CHAIN = 16                    # most cross-reference sections followed
MAX_CHAIN_TRIES = 256             # sections tried while following them
MAX_ENTRIES = 1 << 20             # most cross-reference entries read
MAX_DICT = 1 << 18                # longest dictionary scanned
INFLATE_BUDGET = 256 << 20        # compressed bytes inflated per call
INFLATE_LIMIT = 64 << 20          # most one stream may inflate to

_WS = b" \t\r\n\x0c\x00"
_W = rb"[ \t\r\n\x0c\x00]"
_HEADER = re.compile(rb"(\d{1,10})" + _W + rb"+(\d{1,5})" + _W
                     + rb"+obj(?![A-Za-z])")
_SUBSECTION = re.compile(rb"(\d{1,10})" + _W + rb"+(\d{1,10})" + _W + rb"*")
_ENTRY = re.compile(rb"(\d{10}) (\d{5}) ([nf])[ \r\n]{1,2}")
_TAIL = re.compile(_W + rb"*(startxref)" + _W + rb"+(\d+)" + _W
                   + rb"*%%EOF")
_ENDOBJ = re.compile(_W + rb"*endobj(?![A-Za-z])")
_ENDSTREAM = re.compile(rb"[\r\n ]{0,2}endstream" + _W + rb"*endobj"
                        rb"(?![A-Za-z])")
_LENGTH = re.compile(rb"/Length" + _W + rb"+(\d+)(?:(" + _W + rb"+\d+" + _W
                     + rb"+R))?")
_INDIRECT = re.compile(rb"/Length" + _W + rb"+(\d+)" + _W + rb"+(\d+)" + _W
                       + rb"+R")
_NUMBER = re.compile(_W + rb"*(\d{1,9})" + _W + rb"*endobj(?![A-Za-z])")
_FLATE = re.compile(rb"/Filter" + _W + rb"*(?:/FlateDecode|\[" + _W
                    + rb"*/FlateDecode" + _W + rb"*\])(?![A-Za-z0-9])")
_DICT_TOKEN = re.compile(rb"<<|>>|<[^<>]*>|\(")
_VERSION = re.compile(rb"%PDF-\d\.\d")


class _Unconfirmable(Exception):
    """A break that cannot be checked against the file's own data."""


def _skip(buf, i):
    n = len(buf)
    while i < n and buf[i] in _WS:
        i += 1
    return i


def _dict_end(buf, i):
    """Offset just past the dictionary that starts at buf[i:i + 2] == '<<',
    or None if it does not close. Literal strings and hex strings are
    skipped, so a '>>' inside one does not end it."""
    depth, limit = 0, min(len(buf), i + MAX_DICT)
    while i < limit:
        m = _DICT_TOKEN.search(buf, i, limit)
        if m is None:
            return None
        tok = m.group()
        i = m.end()
        if tok == b"<<":
            depth += 1
        elif tok == b">>":
            depth -= 1
            if depth == 0:
                return i
            if depth < 0:
                return None
        elif tok == b"(":
            level = 1
            while level and i < limit:
                c = buf[i]
                if c == 0x5C:             # backslash escapes the next byte
                    i += 1
                elif c == 0x28:
                    level += 1
                elif c == 0x29:
                    level -= 1
                i += 1
            if level:
                return None
    return None


def _parse_object(buf, pos):
    """The object whose header is at buf[pos], or None unless it is
    well formed to its endobj: {"num", "gen", "stream", "start", "length",
    "flate"} (stream: whether it has one; start: where its data begins;
    length: the direct /Length or None; flate: whether FlateDecode is its
    only filter)."""
    m = _HEADER.match(buf, pos)
    if m is None:
        return None
    info = {"num": int(m.group(1)), "gen": int(m.group(2)), "stream": False,
            "start": None, "length": None, "flate": False, "ref": None,
            "end": None}
    p = _skip(buf, m.end())
    if buf[p:p + 2] != b"<<":
        # A number, array or string: no stream is possible.
        e = buf.find(b"endobj", p)
        if e < 0 or b"stream" in buf[p:e]:
            return None
        info["end"] = e + 6
        return info
    e = _dict_end(buf, p)
    if e is None:
        return None
    d = buf[p:e]
    q = _skip(buf, e)
    if buf[q:q + 6] != b"stream":
        m = _ENDOBJ.match(buf, e)
        info["end"] = m.end() if m else None
        return info if m else None
    q += 6
    if buf[q:q + 2] == b"\r\n":
        start = q + 2
    elif buf[q:q + 1] == b"\n":
        start = q + 1
    else:
        return None
    info["stream"], info["start"] = True, start
    lengths = _LENGTH.findall(d)
    if len(lengths) == 1 and not lengths[0][1]:
        info["length"] = int(lengths[0][0])
    elif len(lengths) == 1:
        ref = _INDIRECT.search(d)
        info["ref"] = (int(ref.group(1)), int(ref.group(2)))
    info["flate"] = d.count(b"/Filter") == 1 and _FLATE.search(d) is not None
    if info["length"] is not None:
        m = _ENDSTREAM.match(buf, start + info["length"])
        info["end"] = m.end() if m else None
        return info if m else None
    # An indirect /Length: the first endstream has to do.
    i = buf.find(b"endstream", start)
    m = _ENDOBJ.match(buf, i + 9) if i >= 0 else None
    info["end"] = m.end() if m else None
    return info if m else None


def _flate_ok(buf, start, length, budget):
    """True if buf[start:start + length] is a complete zlib stream that
    ends exactly at its last byte (zlib checks the Adler-32 on the way)."""
    end = start + length
    if end > len(buf) or length < 6:
        return False
    budget[0] -= length
    if budget[0] < 0:
        raise _Unconfirmable()
    d = zlib.decompressobj()
    try:
        out = d.decompress(buf[start:end], INFLATE_LIMIT)
    except zlib.error:
        return False
    # Some writers count the end-of-line before endstream in /Length, so
    # an end-of-line may be left over; anything else may not.
    return (d.eof and len(out) < INFLATE_LIMIT and len(d.unused_data) <= 2
            and not d.unused_data.strip(b"\r\n "))


def _parse_section(data, p):
    """The cross-reference section whose 'xref' keyword is at data[p], or
    None unless table, trailer, startxref and %%EOF all parse."""
    pos, rows_total, entries = _skip(data, p + 4), 0, []
    while not data.startswith(b"trailer", pos):
        m = _SUBSECTION.match(data, pos)
        if m is None:
            return None
        start, count = int(m.group(1)), int(m.group(2))
        rows_total += count
        if rows_total > MAX_ENTRIES:
            return None
        pos, rows = m.end(), []
        for _ in range(count):
            e = _ENTRY.match(data, pos)
            if e is None:
                return None
            rows.append((int(e.group(1)), int(e.group(2)),
                         e.group(3) == b"n"))
            pos = e.end()
        entries.append((start, rows))
        pos = _skip(data, pos)
    pos = _skip(data, pos + 7)
    if data[pos:pos + 2] != b"<<":
        return None
    e = _dict_end(data, pos)
    if e is None:
        return None
    d = data[pos:e]
    prev = re.findall(rb"/Prev" + _W + rb"+(\d+)", d)
    if b"/XRefStm" in d or len(prev) > 1:
        return None
    t = _TAIL.match(data, e)
    if t is None:
        return None
    return {"entries": entries, "prev": int(prev[0]) if prev else None,
            "sx": t.start(1), "end": t.end(), "pos": p,
            "len": t.end() - p}


def _chain(data, start, sector):
    """The cross-reference sections startxref leads to, newest first, as
    [(recorded offset, actual offset, section)], or None unless exactly
    one chain resolves. A section turns up where it is recorded plus a
    whole number of sectors (the gaps before it)."""
    found, parsed, tries = [], {}, [MAX_CHAIN_TRIES]

    def follow(rec, chain, seen):
        if len(chain) >= MAX_CHAIN or rec in seen:
            return
        p = data.find(b"xref", rec)
        while p >= 0 and len(found) < 2:
            if (p - rec) % sector == 0 and p > 0 and data[p - 1] in _WS:
                # Sections that each point on to several candidates make
                # the chains to try grow exponentially: past a fixed
                # number of tries the answer is taken as ambiguous.
                tries[0] -= 1
                if tries[0] < 0:
                    found.extend([None, None])
                    return
                if p not in parsed:
                    parsed[p] = _parse_section(data, p)
                sec = parsed[p]
                if sec is not None:
                    nxt = chain + [(rec, p, sec)]
                    if sec["prev"] is None:
                        found.append(nxt)
                    else:
                        follow(sec["prev"], nxt, seen | {rec})
            p = data.find(b"xref", p + 1)

    follow(start, [], frozenset())
    return found[0] if len(found) == 1 else None


def _items(chain, length):
    """Everything the cross-reference sections place, as (recorded offset,
    kind, info) sorted by offset: the header, the sections themselves, and
    the in-use objects (the newest entry of each object number wins).
    None if two are recorded at one offset or an offset is absurd."""
    items = [(0, "head", None)]
    seen, objs = set(), []
    for rec, p, sec in chain:
        items.append((rec, "xref", {"delta": p - rec, "len": sec["len"]}))
        for first, rows in sec["entries"]:
            for i, (off, gen, inuse) in enumerate(rows):
                if first + i in seen:
                    continue
                seen.add(first + i)
                if inuse:
                    if off <= 0 or off >= length:
                        return None
                    objs.append((off, "obj", (first + i, gen)))
    items = sorted(items + objs)
    if any(a[0] == b[0] for a, b in zip(items, items[1:])):
        return None
    return items


def _here(buf, item, pos):
    """Whether the item's header is at buf[pos]."""
    kind, info = item[1], item[2]
    if kind == "obj":
        m = _HEADER.match(buf, pos)
        return (m is not None and
                (int(m.group(1)), int(m.group(2))) == info)
    if kind == "xref":
        return buf[pos:pos + 4] == b"xref" and pos > 0 and \
            buf[pos - 1] in _WS
    return pos == 0 and buf.startswith(b"%PDF-")


def _break_ok(cur, prev, lo, hi, e1, gap, ncand, budget, lookup):
    """Whether removing cur[e1:e1 + gap] leaves the item at cur[lo]
    (which precedes the displaced one, whose header is at hi + gap)
    intact. True or False; _Unconfirmable if the item cannot tell. lookup
    finds an indirect /Length: lookup(num, gen) is (buffer, offset) of that
    object's header, in the data as it is with this gap removed, or None."""
    kind, info = prev[1], prev[2]
    if kind != "obj":
        # Nothing in a header or a cross-reference section to check, so
        # the only boundary left between it and the next item is it.
        return ncand == 1
    seg = cur[lo:e1] + cur[e1 + gap:hi + gap + 64]
    obj = _parse_object(seg, 0)
    if obj is None or (obj["num"], obj["gen"]) != info or \
            obj["end"] > hi - lo:
        return False
    if not obj["stream"]:
        return ncand == 1
    length = obj["length"]
    if length is None and obj["ref"] is not None:
        length = _indirect_length(seg, hi - lo, obj["ref"], lookup)
    if not obj["flate"] or length is None:
        raise _Unconfirmable()
    return _flate_ok(seg, obj["start"], length, budget)


def _indirect_length(seg, next_at, ref, lookup):
    """The integer object ref names, if it is one of the objects already
    in place (or the very next one, at seg[next_at]) and is a bare
    number; None otherwise."""
    where = lookup(*ref)
    if where is None:
        return None
    buf, at = where
    if buf is None:
        buf, at = seg, next_at
    m = _HEADER.match(buf, at)
    n = _NUMBER.match(buf, m.end()) if m else None
    if m is None or n is None or (int(m.group(1)), int(m.group(2))) != ref:
        return None
    return int(n.group(1))


def _walk(data, items, total, phase, sector, budget):
    """Places the gaps one at a time from the front. At the first item not
    where it is recorded the gap before it is sized by how much later its
    header turns up, and placed where the item before it checks out; there
    must be exactly one such place. Returns ([(e1, gap), ...], the data
    with them removed) or None."""
    cur, shift, cuts, k = data, 0, [], 1
    while k < len(items):
        item = items[k]
        pos = item[0]                 # gaps already removed are gone
        if _here(cur, item, pos):
            if item[1] == "xref" and shift != item[2]["delta"]:
                return None
            k += 1
            continue
        if len(cuts) >= MAX_GAPS:
            return None
        sizes = [g for g in range(sector, total - shift + 1, sector)
                 if _here(cur, item, pos + g)]
        if item[1] == "xref":
            sizes = [g for g in sizes if shift + g == item[2]["delta"]]
        prev = items[k - 1]
        lo, hi = prev[0], pos
        floor = lo + 1
        if prev[1] == "xref":
            floor = lo + prev[2]["len"]   # a section is not broken up
        elif prev[1] == "head":
            m = _VERSION.match(cur)
            floor = m.end() if m else hi + 1
        first = floor + (-(phase + floor)) % sector
        cands = range(first, hi + 1, sector)
        index = {it[2]: j for j, it in enumerate(items) if it[1] == "obj"}

        def lookup(num, gen, k=k, cur=cur):
            j = index.get((num, gen))
            if j == k:
                return None, 0            # in the data being tried
            if j is not None and j < k - 1:
                return cur, items[j][0]
            return None
        confirmed = [(e1, g) for g in sizes for e1 in cands
                     if _break_ok(cur, prev, lo, hi, e1, g, len(cands),
                                  budget, lookup)]
        if len(confirmed) != 1:
            return None
        e1, g = confirmed[0]
        cur = cur[:e1] + cur[e1 + g:]
        shift += g
        cuts.append((e1, g))
    if shift != total:
        return None
    return cuts, cur


def _verify(final, items, chain, start, cuts, sector, budget):
    """The whole file, gaps out: every object where it is recorded and
    well formed, the sections where they are recorded and chained as they
    were, and every FlateDecode stream a break touched inflating."""
    if not final.startswith(b"%PDF-"):
        return False
    again = _chain(final, start, sector)
    if again is None or [(r, r) for r, _, _ in chain] != \
            [(r, p) for r, p, _ in again]:
        return False
    for k, (off, kind, info) in enumerate(items):
        if kind != "obj":
            continue
        obj = _parse_object(final, off)
        if obj is None or (obj["num"], obj["gen"]) != info:
            return False
        nxt = items[k + 1][0] if k + 1 < len(items) else len(final)
        touched = any(off < e1 <= nxt for e1, _ in cuts)
        if touched and obj["stream"] and obj["flate"] and \
                obj["length"] is not None and \
                not _flate_ok(final, obj["start"], obj["length"], budget):
            return False
    return True


def pdf_split(data, phase, sector, confirm=False):
    """The gaps whose removal puts every object and cross-reference section
    of a classic-xref PDF where its table records it and makes the
    streams the breaks touch inflate: [] if data needs no gap removed
    (and, with confirm, every offset checks out as it is), a list of
    (e1, gap) to remove in turn (each in the coordinates left by the ones
    before it), or None if no reassembly is confirmed. data runs from the
    %PDF- header to the end of the last %%EOF line; phase is the offset of
    data[0] in its sector."""
    try:
        return _pdf_split(data, phase, sector, confirm)
    except (_Unconfirmable, ValueError, IndexError, MemoryError,
            OverflowError, RecursionError, zlib.error):
        return None


def _xref_streams(data):
    """Whether a PDF uses cross-reference streams, which are not handled."""
    return b"/XRefStm" in data or \
        re.search(rb"/Type" + _W + rb"*/XRef\b", data) is not None


def _pdf_split(data, phase, sector, confirm):
    if sector <= 0 or not data.startswith(b"%PDF-"):
        return None
    sx = data.rfind(b"startxref")
    t = _TAIL.match(data, sx) if sx >= 0 else None
    if t is None or data[t.end():].strip(_WS):
        return None
    start = int(t.group(2))
    chain = _chain(data, start, sector)
    if chain is None:
        return None
    # The newest section is wherever startxref says (plus the gaps before
    # it); the one that ends the data is the highest, and the gaps before
    # it are all there are, since none can lie inside it.
    last = max(chain, key=lambda c: c[1])
    if last[2]["sx"] != sx:
        return None
    chain_by_pos = sorted(chain, key=lambda c: c[1])
    deltas = [p - r for r, p, _ in chain_by_pos]
    if any(a > b for a, b in zip(deltas, deltas[1:])):
        return None
    total = deltas[-1]
    if total % sector:
        return None
    if total == 0 and not confirm:
        return None if _xref_streams(data) else []
    items = _items(chain, len(data) - total)
    if items is None:
        return None
    budget = [INFLATE_BUDGET]
    walked = _walk(data, items, total, phase, sector, budget)
    if walked is None:
        return None
    cuts, final = walked
    # Looked for in what is left: a gap may hold another PDF that has them.
    if _xref_streams(final) or not _verify(final, items, chain, start, cuts, sector, budget):
        return None
    return cuts
