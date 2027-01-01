import itertools
import re
import struct

MAGIC = b"SQLite format 3\x00"

PAGE_INTERIOR_INDEX = 0x02
PAGE_INTERIOR_TABLE = 0x05
PAGE_LEAF_INDEX = 0x0A
PAGE_LEAF_TABLE = 0x0D

TEXT_ENCODINGS = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}

def varint(data, pos):
    val = 0
    for i in range(9):
        if pos >= len(data):
            return val, pos
        b = data[pos]
        pos += 1
        if i == 8:
            val = (val << 8) | b
        else:
            val = (val << 7) | (b & 0x7F)
            if not b & 0x80:
                break
    if val >= 1 << 63:
        val -= 1 << 64
    return val, pos

TOKEN = re.compile(
    r"""\s+|--[^\n]*|/\*.*?\*/                       # nothing
      |"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[[^\]]*\]     # a quoted name
      |'(?:[^']|\'\')*'                              # text
      |\w+|.""", re.S | re.X)


def _tokens(sql):
    return [t for t in TOKEN.findall(sql)
            if not (t.isspace() or t.startswith(("--", "/*")))]


def _unquoted(t):
    if len(t) > 1 and t[0] in "\"`'":
        return t[1:-1].replace(t[0] * 2, t[0])
    return t[1:-1] if t[0] == "[" else t


DECIMAL = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:e[+-]?[0-9]+)?",
                     re.I)
HEX = re.compile(r"([+-]?)0x([0-9a-f]{1,16})", re.I)


def _number(text):
    """A decimal number as SQLite takes it: what does not fit in 64 bits, or
    has a point or an exponent, is a real."""
    if not re.search("[.e]", text, re.I) and len(text) < 21:
        v = int(text)
        if -(1 << 63) <= v < 1 << 63:
            return v
    return float(text)


def _default(words, affinity):
    """The value after DEFAULT as a column with that affinity keeps it, for
    the rows written before the column was added. None if it is not a plain
    value: SQLite does not take any other for a column added later."""
    if not words or words[0] == "(":
        return None
    w = words[0]
    low = w.lower()
    if w[0] in "'\"":
        v = _unquoted(w)
    elif low in ("true", "false"):
        v = int(low == "true")
    elif low == "x" and len(words) > 1:
        try:
            return bytes.fromhex(words[1].strip("'"))
        except ValueError:
            return None
    else:
        text = "".join(words[:8])
        m = HEX.match(text)
        if m:
            v = int(m.group(2), 16)
            v -= (v >> 63) << 64
            v = -v if m.group(1) == "-" else v
        else:
            m = DECIMAL.match(text)
            if not m:       # a bare word is text
                return w if re.fullmatch(r"\w+", w) and low != "null" and \
                    not low.startswith("current_") else None
            if affinity == "text":
                return m.group().lstrip("+")        # as it was typed
            v = _number(m.group())
    return _as_kept(v, affinity)


def _affinity(kind):
    """How SQLite treats values in a column of this type."""
    for name, marks in (("integer", ("INT",)),
                        ("text", ("CHAR", "CLOB", "TEXT")),
                        ("blob", ("BLOB",)),
                        ("real", ("REAL", "FLOA", "DOUB"))):
        if any(m in kind for m in marks):
            return name
    return "numeric" if kind else "blob"


def _as_kept(v, affinity):
    """A default as a column with that affinity keeps it."""
    if isinstance(v, str) and affinity in ("integer", "real", "numeric"):
        text = v.strip(" \t\n\v\f\r")
        if not DECIMAL.fullmatch(text):     # float() takes "nan" and "1_000"
            return v
        v = _number(text)
    if isinstance(v, (int, float)):
        if affinity == "text":
            return str(v)
        if affinity == "real":
            return float(v)
        if affinity != "blob" and isinstance(v, float) and \
                abs(v) < 1 << 63 and v == int(v):
            return int(v)
    return v


def table_layout(sql):
    """What CREATE TABLE says of how rows are stored: the columns in the
    order they were named, in the order they are kept, the one that is the
    row's number, and the values of those added later."""
    out = {"columns": [], "stored": [], "alias": None, "defaults": {},
           "real": set(), "kinds": {}, "rowid": True}
    words = _tokens(sql or "")
    if "(" not in words:
        return out
    at = words.index("(")
    parts, depth, cur = [], 0, []
    end = len(words)
    for i in range(at + 1, len(words)):
        w = words[i]
        if w == ")" and not depth:
            end = i
            break
        depth += (w == "(") - (w == ")")
        if w == "," and not depth:
            parts.append(cur)
            cur = []
        else:
            cur.append(w)
    parts.append(cur)
    tail = " ".join(words[end + 1:]).upper()
    out["rowid"] = "WITHOUT ROWID" not in tail
    key, kinds, virtual = [], {}, set()
    for part in parts:
        if not part:
            continue
        up = [w.upper() for w in part]
        if up[0] in ("PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT"):
            if "PRIMARY" in up and up[up.index("PRIMARY") + 1:][:1] == ["KEY"]:
                depth, want = 0, False
                for w in part[up.index("PRIMARY") + 2:]:
                    if w == "(":
                        depth += 1
                        want = depth == 1
                    elif w == ")":
                        depth -= 1
                        if not depth:
                            break
                    elif w == "," and depth == 1:
                        want = True
                    elif want:
                        key.append(_unquoted(w))
                        want = False
            continue
        name = _unquoted(part[0])
        out["columns"].append(name)
        kind = []
        for w in up[1:]:
            if w in ("CONSTRAINT", "PRIMARY", "NOT", "NULL", "UNIQUE",
                     "CHECK", "DEFAULT", "COLLATE", "REFERENCES",
                     "GENERATED", "AS", "("):
                break
            kind.append(_unquoted(w))
        kinds[name] = kind = " ".join(kind)
        out["kinds"][name] = affinity = _affinity(kind)
        if affinity == "real":
            out["real"].add(name)
        depth = 0
        for i, w in enumerate(up[1:], 1):
            depth += (w == "(") - (w == ")")
            if depth:
                continue
            if w == "PRIMARY":
                key = [name]
                if up[i + 2:i + 3] == ["DESC"]:
                    kinds[name] = "DESC"        # not the row's number, then
            elif w == "DEFAULT":
                out["defaults"][name] = _default(part[i + 1:], affinity)
            elif w == "AS" and "STORED" not in up[i:]:
                virtual.add(name)               # worked out, not stored
    if out["rowid"]:
        if len(key) == 1:
            out["alias"] = next((c for c in out["columns"]
                                 if c.lower() == key[0].lower()
                                 and kinds.get(c) == "INTEGER"), None)
        out["stored"] = [c for c in out["columns"] if c not in virtual]
    else:
        low = [k.lower() for k in key]
        first = []
        for k in low:
            first += [c for c in out["columns"]
                      if c.lower() == k and c not in first]
        out["stored"] = first + [c for c in out["columns"]
                                 if c not in first and c not in virtual]
    return out


def _wal_sum(data, s1, s2, order):
    for a, b in struct.iter_unpack(order + "II", data):
        s1 = (s1 + a + s2) & 0xFFFFFFFF
        s2 = (s2 + b + s1) & 0xFFFFFFFF
    return s1, s2


NO_WAL = ("This database keeps recent changes in a -wal file beside it. "
          "There is none here, as after it was closed normally.")
WAL_EMPTY = "The -wal file beside it holds nothing newer."
NOTHING_NEWER = (NO_WAL, WAL_EMPTY)


def read_wal(wal, page_size):
    """What a -wal file adds: ({page: its bytes}, pages in the database, notes).
    As SQLite does, it stops at the first frame that does not carry on from
    the ones before, and leaves out what was not committed."""
    if not wal:
        return {}, None, []
    if len(wal) < 32:
        return {}, None, ["The -wal file is cut short and was not used."]
    magic, _version, size = struct.unpack_from(">III", wal, 0)
    if magic not in (0x377F0682, 0x377F0683):
        return {}, None, ["The -wal file does not start as one, and was not "
                          "used."]
    size = 65536 if size == 1 else size
    order = ">" if magic & 1 else "<"
    s1, s2 = _wal_sum(wal[:24], 0, 0, order)
    if size != page_size or (s1, s2) != struct.unpack_from(">II", wal, 24):
        return {}, None, ["The start of the -wal file is damaged or is for "
                          "another database, and it was not used."]
    salts = wal[16:24]
    pages, waiting, count = {}, {}, None
    at, frames, used = 32, 0, 0
    while at + 24 + size <= len(wal):
        number, commit = struct.unpack_from(">II", wal, at)
        if wal[at + 8:at + 16] != salts or not number:
            break
        s1, s2 = _wal_sum(wal[at:at + 8], s1, s2, order)
        s1, s2 = _wal_sum(memoryview(wal)[at + 24:at + 24 + size], s1, s2,
                          order)
        if (s1, s2) != struct.unpack_from(">II", wal, at + 16):
            break
        waiting[number] = at + 24
        frames += 1
        if commit:
            pages.update(waiting)
            waiting, count, used = {}, commit, frames
        at += 24 + size
    notes = []
    if used:
        notes.append("%d newer page%s from the -wal file beside it %s used."
                     % (len(pages), "" if len(pages) == 1 else "s",
                        "was" if len(pages) == 1 else "were"))
    else:
        notes.append(WAL_EMPTY)
    if frames > used:
        notes.append("%d page%s at the end of the -wal file %s never "
                     "committed and %s left out." % (
                         frames - used, "" if frames - used == 1 else "s",
                         *(("was", "was") if frames - used == 1
                           else ("were", "were"))))
    return ({n: bytes(wal[o:o + size]) for n, o in pages.items()}, count,
            notes)


def _shown(values):
    """Whether there is something in a row to know it by."""
    return any(isinstance(v, (str, bytes)) and len(v) >= 4 for v in values)


def _is_text(v):
    """Whether a value that should be text is, and not what was written over
    it."""
    return not isinstance(v, str) or not _NOT_TEXT.search(v)


# Every control character but tab, line feed and carriage return, and what a
# byte that is no text is read as.
_NOT_TEXT = re.compile("[%s]" % re.escape("".join(
    c for c in map(chr, list(range(32)) + [0x7f, 0xfffd])
    if c not in "\t\n\r")))


def _texts(values):
    return [v for v in values if isinstance(v, str) and v]


def _key(values):
    return tuple((type(v), v) for v in values)


class Database:
    def __init__(self, data, wal=None):
        self.data = data
        self.wal = wal
        self.valid = data[:16] == MAGIC
        self.findings = []
        self.unreadable = set()
        self.newer = {}
        if not self.valid:
            return
        self.page_size = struct.unpack_from(">H", data, 16)[0]
        if self.page_size == 1:
            self.page_size = 65536
        if self.page_size < 512 or self.page_size & (self.page_size - 1):
            self.valid = False
            return
        self.reserved = data[20]
        self.page_count = len(data) // self.page_size
        counter, valid_for = (struct.unpack_from(">I", data, 24)[0],
                              struct.unpack_from(">I", data, 92)[0])
        if counter == valid_for and struct.unpack_from(">I", data, 28)[0]:
            self.page_count = struct.unpack_from(">I", data, 28)[0]
        self.newer, count, notes = read_wal(wal, self.page_size)
        first = self.newer.get(1) or data
        self.encoding = TEXT_ENCODINGS.get(
            struct.unpack_from(">I", first, 56)[0], "utf-8")
        self.write_version = first[18]
        self.findings += notes
        if self.write_version == 2 and not wal:
            self.findings.append(NO_WAL)
        actual = len(data) // self.page_size
        if actual < self.page_count:
            self.findings.append(
                "Header declares %d pages but the file holds %d — it is "
                "truncated." % (self.page_count, actual))
            self.page_count = actual
        if count is not None:
            self.page_count = count
        self.freelist_head, self.freelist_count = struct.unpack_from(
            ">II", first, 32)

    def page(self, n):
        if n < 1 or n > self.page_count:
            return None
        if n in self.newer:
            return self.newer[n]
        off = (n - 1) * self.page_size
        return self.data[off:off + self.page_size]

    def _page_header(self, buf, page_no):
        base = 100 if page_no == 1 else 0
        if base + 8 > len(buf):
            return None
        ptype = buf[base]
        if ptype not in (PAGE_INTERIOR_INDEX, PAGE_INTERIOR_TABLE,
                         PAGE_LEAF_INDEX, PAGE_LEAF_TABLE):
            return None
        first_free, ncells, content_start = struct.unpack_from(">HHH", buf,
                                                               base + 1)
        if content_start == 0:
            content_start = 65536
        hdr_len = 12 if ptype in (PAGE_INTERIOR_INDEX, PAGE_INTERIOR_TABLE) else 8
        right = None
        if hdr_len == 12:
            right = struct.unpack_from(">I", buf, base + 8)[0]
        return {"type": ptype, "first_free": first_free, "cells": ncells,
                "content_start": content_start, "right": right,
                "cell_array": base + hdr_len}

    def decode_record(self, payload):
        hdr_size, pos = varint(payload, 0)
        if hdr_size <= 0 or hdr_size > len(payload):
            return None
        types = []
        p = pos
        while p < hdr_size:
            t, p = varint(payload, p)
            types.append(t)
        vals = []
        p = hdr_size
        for t in types:
            if t == 0:
                vals.append(None)
            elif t in (1, 2, 3, 4, 5, 6):
                width = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}[t]
                raw = payload[p:p + width]
                if len(raw) < width:
                    return vals
                v = int.from_bytes(raw, "big", signed=True)
                vals.append(v)
                p += width
            elif t == 7:
                raw = payload[p:p + 8]
                vals.append(struct.unpack(">d", raw)[0] if len(raw) == 8 else None)
                p += 8
            elif t == 8:
                vals.append(0)
            elif t == 9:
                vals.append(1)
            elif t >= 12 and t % 2 == 0:
                n = (t - 12) // 2
                vals.append(payload[p:p + n])
                p += n
            elif t >= 13:
                n = (t - 13) // 2
                raw = payload[p:p + n]
                vals.append(raw.decode(self.encoding, "replace"))
                p += n
            else:
                vals.append(None)
        return vals

    def _local(self, payload_size, index):
        """How much of a row is in its own page: (bytes, the same with the
        number of the page where it goes on)."""
        usable = self.page_size - self.reserved
        max_local = (usable - 12) * 64 // 255 - 23 if index else usable - 35
        if payload_size <= max_local:
            return payload_size, payload_size
        min_local = ((usable - 12) * 32 // 255) - 23
        local = min_local + (payload_size - min_local) % (usable - 4)
        if local > max_local:
            local = min_local
        return local, local + 4

    def _payload(self, buf, pos, payload_size, index=False):
        usable = self.page_size - self.reserved
        local, _ = self._local(payload_size, index)
        if local == payload_size:
            return buf[pos:pos + payload_size], pos + payload_size
        out = bytearray(buf[pos:pos + local])
        pos += local
        nxt = struct.unpack_from(">I", buf, pos)[0] if pos + 4 <= len(buf) else 0
        pos += 4
        seen = set()
        while nxt and nxt not in seen and len(out) < payload_size:
            seen.add(nxt)
            pg = self.page(nxt)
            if not pg:
                break
            nxt = struct.unpack_from(">I", pg, 0)[0]
            out += pg[4:usable]
        return bytes(out[:payload_size]), pos

    def table_rows(self, root, limit=100000):
        return list(itertools.islice(self.iter_rows(root), limit))

    def iter_rows(self, root):
        """(row number, values) of each row of a table, in order. The number
        is None in a table without them."""
        stack, seen = [root], set()
        while stack:
            n = stack.pop()
            if isinstance(n, tuple):
                yield n
                continue
            if not isinstance(n, int) or n in seen or n < 1:
                continue
            seen.add(n)
            buf = self.page(n)
            h = self._page_header(buf, n) if buf else None
            if not h:
                self.unreadable.add(n)
                continue
            inner = h["type"] in (PAGE_INTERIOR_TABLE, PAGE_INTERIOR_INDEX)
            index = h["type"] in (PAGE_LEAF_INDEX, PAGE_INTERIOR_INDEX)
            below = []
            for i in range(h["cells"]):
                o = h["cell_array"] + i * 2
                if o + 2 > len(buf):
                    break
                p = struct.unpack_from(">H", buf, o)[0]
                if p + 4 > len(buf):
                    continue
                if inner:
                    below.append(struct.unpack_from(">I", buf, p)[0])
                    p += 4
                    if not index:
                        continue
                size, p = varint(buf, p)
                rowid = None
                if not index:
                    rowid, p = varint(buf, p)
                if size < 0:
                    continue
                payload, _ = self._payload(buf, p, size, index)
                vals = self.decode_record(payload)
                if vals is None:
                    continue
                if inner:
                    below.append((rowid, vals))
                else:
                    yield rowid, vals
            if inner:
                if h["right"]:
                    below.append(h["right"])
                stack.extend(reversed(below))

    def schema(self):
        tables = []
        for rowid, vals in self.table_rows(1):
            if len(vals) < 5:
                continue
            typ, name, tbl, root, sql = vals[0], vals[1], vals[2], vals[3], vals[4]
            layout = table_layout(sql if isinstance(sql, str) else "")
            tables.append({
                "type": typ, "name": name, "table": tbl, "root": root,
                "sql": sql,
                "columns": layout["columns"],
                "rowid_alias": layout["alias"], "layout": layout,
            })
        return tables

    def tables(self):
        return [t for t in self.schema() if t["type"] == "table" and t["root"]]

    def read_table(self, name, limit=100000):
        """{columns, rows, truncated...}, or None if there is no such table.
        `limit` None reads every row."""
        t = next((x for x in self.tables() if x["name"] == name), None)
        if not t:
            return None
        rows = self.iter_rows(t["root"])
        if limit is not None:
            rows = itertools.islice(rows, limit + 1)
        layout = t["layout"]
        stored, alias, real = layout["stored"], t["rowid_alias"], \
            layout["real"]
        later = {c: layout["defaults"].get(c) for c in stored}
        out = []
        before = set(self.unreadable)
        for rowid, vals in rows:
            d = {}
            for c, v in zip(stored, vals):
                d[c] = float(v) if c in real and isinstance(v, int) else v
            if len(vals) < len(stored):     # written before a column was added
                for c in stored[len(vals):]:
                    d[c] = later[c]
            for i in range(len(stored), len(vals)):
                d["col%d" % i] = vals[i]
            if alias and rowid is not None and d.get(alias) is None:
                d[alias] = rowid
            d["_rowid"] = rowid
            out.append(d)
        got = {"name": name, "columns": t["columns"], "rows": out,
               "sql": t.get("sql")}
        if limit is not None and len(out) > limit:
            del out[limit:]
            got["truncated"] = True
        bad = len(self.unreadable - before)
        if bad:
            got["note"] = ("%d page%s of this table could not be read, so "
                           "rows are missing." % (bad, "" if bad == 1
                                                  else "s"))
        return got

    def rows_before_wal(self):
        """Rows the file itself still has that the -wal file has deleted, as
        {table, row}."""
        out = []
        if not self.newer:
            return out
        before = Database(self.data)
        if not before.valid:
            return out
        now = {t["name"]: t for t in self.tables()}
        for t in before.tables():
            if not t["layout"]["rowid"] or t["name"] not in now:
                continue
            left = {n for n, _v in self.iter_rows(now[t["name"]]["root"])}
            for n, vals in before.iter_rows(t["root"]):
                if n not in left:
                    out.append({"table": t["name"], "rowid": n,
                                "values": vals})
        return out

    def _free_pages(self):
        """The pages given back to the database, each with where the rows
        it had can start. Some of these name the next of them and list
        others, which keep all they had."""
        out, seen, nxt = [], set(), self.freelist_head
        while nxt and nxt not in seen:
            seen.add(nxt)
            trunk = self.page(nxt)
            if not trunk:
                break
            above, count = struct.unpack_from(">II", trunk, 0)
            count = min(count, len(trunk) // 4 - 2)
            out.append((nxt, 8 + 4 * count))
            for n in struct.unpack_from(">%dI" % count, trunk, 8):
                buf = self.page(n) if n not in seen else None
                if buf:
                    seen.add(n)
                    h = self._page_header(buf, n)
                    out.append((n, h["cell_array"] + h["cells"] * 2
                                if h else 0))
            nxt = above
        return out

    def _cells(self, buf, n, start):
        """Where the rows of a page begin, counted from `start`."""
        h = self._page_header(buf, n)
        if not h or h["cell_array"] + h["cells"] * 2 != start or \
                start > len(buf):
            return ()
        return {p - start for p in struct.unpack_from(
            ">%dH" % h["cells"], buf, h["cell_array"])}

    def recover(self, limit=20000):
        found = []
        counts = {"freeblock": 0, "freelist": 0, "unallocated": 0, "wal": 0}

        for rec in self.rows_before_wal()[:limit]:
            found.append({"values": rec["values"], "deleted": True,
                          "table": rec["table"], "page": None,
                          "source": "deleted in the -wal file"})
            counts["wal"] += 1

        layouts = self._layouts()
        free = self._free_pages()
        given_back = {n for n, _start in free}
        for n in range(1, self.page_count + 1):
            if len(found) >= limit:
                break
            buf = None if n in given_back else self.page(n)
            if not buf:
                continue
            h = self._page_header(buf, n)
            if not h:
                continue
            inner = h["type"] == PAGE_INTERIOR_INDEX
            index = inner or h["type"] == PAGE_LEAF_INDEX

            fb = h["first_free"]
            guard = 0
            while fb and fb + 4 <= len(buf) and guard < 512:
                guard += 1
                nxt, size = struct.unpack_from(">HH", buf, fb)
                blob = buf[fb + 4: fb + max(4, size)]
                for rec in self._carve_records(blob, layouts=layouts,
                                               index=index, freed=True,
                                               page=buf, base=fb + 4,
                                               inner=inner):
                    rec.update({"page": n, "source": "freeblock"})
                    found.append(rec)
                fb = nxt if nxt > fb else 0

            gap_start = h["cell_array"] + h["cells"] * 2
            gap_end = h["content_start"]
            if gap_end > gap_start and gap_end <= len(buf):
                for rec in self._carve_records(buf[gap_start:gap_end],
                                               layouts=layouts, index=index,
                                               page=buf, base=gap_start,
                                               inner=inner):
                    rec.update({"page": n, "source": "unallocated"})
                    found.append(rec)

        for n, start in free:
            if len(found) >= limit:
                break
            buf = self.page(n)
            h = self._page_header(buf, n)
            for rec in self._carve_records(
                    buf[start:], layouts=layouts,
                    starts=self._cells(buf, n, start),
                    index=bool(h) and h["type"] in (
                        PAGE_LEAF_INDEX, PAGE_INTERIOR_INDEX),
                    page=buf, base=start,
                    inner=bool(h) and h["type"] == PAGE_INTERIOR_INDEX):
                rec.update({"page": n, "source": "freelist"})
                found.append(rec)

        found = self._drop_live(found, given_back)
        for rec in found:
            if rec["source"] in counts:
                counts[rec["source"]] += 1
        return {"records": found, "counts": counts,
                "freelist_pages": len(free)}

    def _sizes(self, blob, at, most):
        """(length of the header at `at`, of the values after it, how many
        there are, where they start), or None when there is no header or
        the values are longer than `most`."""
        head, q = varint(blob, at)
        if head < 2 or at + head > len(blob):
            return None
        total, columns, end = 0, 0, at + head
        while q < end:
            t, q = varint(blob, q)
            if t < 0 or t in (10, 11):
                return None
            total += ((t - 12) // 2 if t >= 12
                      else (0, 1, 2, 3, 4, 6, 8, 8, 0, 0)[t])
            if total > most:
                return None
            columns += 1
        return (head, total, columns, end) if q == end else None

    def _whole_row(self, blob, at, min_cols, index=False, starts=()):
        """The row at `at` as it stands in a page, its length first, then its
        number unless the page is an index's: (its record, where it ends).
        None when there is no such row, or only numbers in it."""
        # Less than the smallest row, as in long runs of zeros, or the end.
        if at >= len(blob) or blob[at] <= min_cols:
            return None
        size, first = varint(blob, at)
        if size < min_cols + 1 or size > 1 << 31:
            return None
        number, start = (None, first) if index else varint(blob, first)
        if start >= len(blob) or blob[start] <= min_cols or \
                varint(blob, start)[0] > size:
            return None
        got = self._sizes(blob, start, size)
        if not got or got[0] + got[1] != size or got[2] < min_cols:
            return None
        kept, end = self._local(size, index)
        if start + kept > len(blob):
            return None
        values = self.decode_record(blob[start:start + kept])
        if not values or not _shown(values):
            return None
        if bytes(12) in blob[start:start + kept] and at not in starts:
            return None                 # wiped in part, or cannot be told
        rec = {"values": values, "deleted": True, "offset": start,
               "rowid": number}
        if kept < size:
            # The rest was on other pages, which may hold something else by
            # now.
            rec["cut"] = True
            rec["note"] = "only its start was found"
            if isinstance(values[-1], str):
                values[-1] = values[-1].rstrip("\ufffd")
        return (rec, start + end) if all(map(_is_text, values)) else None

    def _begins(self, blob, at, layouts, index):
        """Whether a row was put here, going by its lengths alone: what it
        held may be written over as well."""
        size, p = varint(blob, at)
        if size < 4:
            return False
        if not index:
            p = varint(blob, p)[1]
        got = p < len(blob) and self._sizes(blob, p, size)
        # One of next to nothing but its header is what a row of empty columns
        # and small numbers looks like from within, too.
        return bool(got) and got[1] > 3 and got[0] + got[1] == size and (
            got[2] > 1 if index
            else any(got[2] == len(k) for k in layouts))

    def _least(self, blob, at, values):
        """Whether the numbers of the row whose header is at `at` are kept in
        as few bytes as SQLite keeps them in; else something was written over
        them."""
        head, q = varint(blob, at)
        for v in values:
            if q >= at + head:
                break
            t, q = varint(blob, q)
            if 2 <= t <= 6 and type(v) is int:
                less = 8 * (0, 0, 1, 2, 3, 4, 6)[t] - 1
                if -1 << less <= v < 1 << less:
                    return False
        return True

    def _end_gone(self, page, end, inner):
        """Whether the last bytes before `end` in a page are the start of
        something put there later: of a free space (where the next one is and
        how long this one is), or on an `inner` page the number of the page
        below."""
        for k in range(max(0, end - 3), end):
            if k + 4 > len(page):
                break
            if inner and struct.unpack_from(">I", page, k)[0] <= \
                    self.page_count:
                return True
            nxt, size = struct.unpack_from(">HH", page, k)
            if size >= 4 and k + size <= self.page_size and (
                    not nxt or k + size < nxt < self.page_size):
                return True
        return False

    def _freed_row(self, blob, layouts, loose=False):
        """The row that was freed here, when the 4 bytes SQLite wrote over
        held the length of its header too: (its record, where it ends). Taken
        only if it fits one of the tables and ends where the space does, or
        where another row begins; `loose`: wherever it ends."""
        for kinds in layouts:
            for lost in (0, 1):         # the kind of the first column, too
                head = bytes([len(kinds) + 1]) + bytes(lost)
                if lost and kinds[0] is str:
                    # Text: as long as what the other columns leave of the
                    # space, if the row had all of it to itself.
                    rest = next((got for got in (
                        self._sizes(bytes([head[0] + more, 0]) + blob, 0,
                                    len(blob))
                        for more in range(9) if head[0] + more < 128)
                        if got and got[2] == len(kinds)), None)
                    if not rest:
                        continue
                    text = len(head + blob) - rest[0] - rest[1]
                    if not 0 < text < 58:       # its kind is one byte
                        continue
                    head = head[:1] + bytes([13 + 2 * text])
                elif lost and kinds[0] is not type(None):
                    continue            # what it was is not known
                # Longer texts have kinds of more than one byte.
                for more in range(9):
                    if head[0] + more > 127:
                        break
                    row = bytes([head[0] + more]) + head[1:] + blob
                    got = self._sizes(row, 0, len(blob))
                    if got and got[2] == len(kinds):
                        break
                else:
                    continue
                if not got or got[2] != len(kinds):
                    continue
                size = got[0] + got[1]
                gone = 4 - len(head)    # what the length and number took
                if not (1 if size < 128 else 2) < gone or \
                        self._local(size, False)[0] != size:
                    continue
                end = size - len(head)
                if end > len(blob) or bytes(12) in blob[:end] or (
                        end != len(blob) and not loose
                        and not self._whole_row(blob, end, 2)):
                    continue
                values = self.decode_record(row[:size])
                if (values and _shown([v for v in values
                                       if isinstance(v, str)])
                        and all(map(_is_text, values))
                        and (loose or self._least(row, 0, values))
                        and self._fits(values, [kinds])):
                    return {"values": values, "deleted": True, "offset": 0,
                            "rowid": None, "freed": True}, end
        return None

    def _freed_at(self, blob, at, layouts, loose=False):
        """The same for a row freed at `at`, where SQLite left the place of
        the next free space and the length of this one, or None."""
        if at + 8 > len(blob):
            return None
        nxt, size = struct.unpack_from(">HH", blob, at)
        if size < 8 or at + size > len(blob) or nxt >= self.page_size:
            return None
        got = self._freed_row(blob[at + 4:at + size], layouts, loose)
        return got and (dict(got[0], offset=at + 4), at + 4 + got[1])

    def _fits(self, values, layouts):
        """Whether these can be a row of one of the tables or indexes."""
        return any(len(values) == len(kinds) and all(
            v is None or k is None or isinstance(v, k)
            for v, k in zip(values, kinds)) for kinds in layouts)

    def _fits_index(self, values, layouts):
        """Whether these can be in an index: text and the number of the row
        it is in, or else a row of a table that is kept as one."""
        return (type(values[-1]) is int
                and any(isinstance(v, str) and len(v) > 3 for v in values)
                or self._fits(values, layouts))

    def _layouts(self):
        """What each table keeps in its columns, as Python types; None where
        any kind is possible."""
        kinds = {"integer": int, "real": (int, float), "text": str}
        out = []
        for t in self.tables():
            layout = t["layout"]
            # The column that is the row's number is kept empty.
            out.append([type(None) if c == layout["alias"]
                        else kinds.get(layout["kinds"].get(c))
                        for c in layout["stored"]])
        return [k for k in out if len(k) > 1]

    def _carve_records(self, blob, min_cols=2, layouts=(), starts=(),
                       index=False, freed=False, page=b"", base=0,
                       inner=False):
        """The rows in a stretch of a page, an index's or a table's. `starts`
        are places where the page itself says that one begins. `freed`: this
        is what is left of a row SQLite freed, after the 4 bytes it wrote
        over. `page` is the whole page and `base` where the stretch begins in
        it; `inner` as in _end_gone."""
        out = []
        i = 0
        n = len(blob)

        def inside(start, end):
            """Where the first row begins that was put over the one here."""
            return next((k for k in range(start + 1, min(end, start + 4096))
                         if self._whole_row(blob, k, min_cols, index)
                         or self._begins(blob, k, layouts, index)
                         or not index and self._freed_at(
                             blob, k, layouts, True)), None)

        first = self._freed_row(blob, layouts) if freed and not index else None
        if first and inside(0, first[1]) is None:
            out.append(first[0])
            i = first[1]
        while i < n - 4:
            # A row that is still whole says how long it is, which chance
            # hardly ever gets right.
            whole = self._whole_row(blob, i, min_cols, index, starts)
            if whole and i not in starts:
                values = whole[0]["values"]
                if (not self._fits_index(values, layouts) if index
                        else "cut" not in whole[0]
                        and any(len(k) == len(values) for k in layouts)
                        and not self._fits(values, layouts)):
                    whole = None
            if whole:
                rec, end = whole
                over = None if i in starts else inside(i, end)
                if over is None:
                    if i in starts or "cut" in rec or (
                            self._least(blob, rec["offset"], rec["values"])
                            and not self._end_gone(page, base + end, inner)):
                        out.append(rec)
                    i = end
                else:           # written over by that one
                    i = over
                continue
            row = None if index else self._freed_at(blob, i, layouts)
            if row and inside(i + 3, row[1]) is None:
                out.append(row[0])
                i = row[1]
                continue
            # The length and number were in those 4 bytes, or the number went
            # on a little after them. What follows must look like a row of
            # one of the tables, and have some text to know it by.
            got = self._sizes(blob, i, n - i) if (
                freed and i < 7 and not index) else None
            if (not got or got[2] < 3 or got[3] + got[1] > n
                    or not any(got[2] == len(k) for k in layouts)):
                i += 1
                continue
            end = got[3] + got[1]
            vals = self.decode_record(blob[i:end])
            if (not vals or bytes(12) in blob[i:end] or not _shown([v for v in vals
                                        if isinstance(v, str)])
                    or not all(map(_is_text, vals))
                    or not self._fits(vals, layouts)
                    or not self._least(blob, i, vals)
                    or self._end_gone(page, base + end, inner)
                    or inside(i, end) is not None):
                i += 1
                continue
            out.append({"values": vals, "deleted": True, "offset": i,
                        "rowid": None, "freed": True})
            i = end
        return out

    def _drop_live(self, found, free):
        """Takes out of `found` the rows that are still in the database.
        SQLite leaves copies behind when it moves or changes a row; one with
        the number and the texts of a row that is there was not deleted."""
        rows, bare, alike = {}, {}, {}
        for at, r in enumerate(found):
            if r["source"] == "deleted in the -wal file" or r.get("cut"):
                continue
            if r["rowid"] is None:
                bare.setdefault(_key(r["values"]), []).append(at)
                if r.get("freed"):
                    alike.setdefault(tuple(_texts(r["values"])), []).append(r)
            else:
                rows.setdefault(r["rowid"], []).append(
                    (at, _texts(r["values"])))
        if not rows and not bare:
            return found
        gone = set()
        for n in range(1, self.page_count + 1):
            buf = None if n in free else self.page(n)
            h = self._page_header(buf, n) if buf else None
            if not h or h["type"] == PAGE_INTERIOR_TABLE:
                continue
            index = h["type"] in (PAGE_LEAF_INDEX, PAGE_INTERIOR_INDEX)
            for i in range(h["cells"]):
                o = h["cell_array"] + i * 2
                if o + 2 > len(buf):
                    break
                p = struct.unpack_from(">H", buf, o)[0]
                if h["type"] == PAGE_INTERIOR_INDEX:
                    p += 4
                size, p = varint(buf, p)
                rowid = None
                if not index:
                    rowid, p = varint(buf, p)
                if size <= 0 or not bare and rowid not in rows:
                    continue
                payload, _ = self._payload(buf, p, size, index)
                values = self.decode_record(payload)
                if not values:
                    continue
                gone.update(bare.get(_key(values), ()))
                for r in alike.get(tuple(_texts(values)), ()):
                    r["note"] = ("a row with the same text is still there, so "
                                 "this may be an earlier copy of it")
                if rowid in rows:
                    texts = _texts(values)
                    gone.update(at for at, had in rows[rowid]
                                if had == texts)
        return [r for at, r in enumerate(found) if at not in gone]

    def info(self):
        return {
            "type": "sqlite", "page_size": self.page_size,
            "pages": self.page_count, "encoding": self.encoding,
            "wal_mode": self.write_version == 2,
            "freelist_pages": self.freelist_count,
            "findings": self.findings,
        }

def open_db(data, wal=None):
    db = Database(data, wal)
    return db if db.valid else None

def looks_like_sqlite(head):
    return head[:16] == MAGIC
