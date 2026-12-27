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
           "real": set(), "rowid": True}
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
        affinity = _affinity(kind)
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

    def _payload(self, buf, pos, payload_size, index=False):
        usable = self.page_size - self.reserved
        max_local = (usable - 12) * 64 // 255 - 23 if index else usable - 35
        if payload_size <= max_local:
            return buf[pos:pos + payload_size], pos + payload_size

        min_local = ((usable - 12) * 32 // 255) - 23
        local = min_local + (payload_size - min_local) % (usable - 4)
        if local > max_local:
            local = min_local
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
            if n in seen or n < 1:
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

    def recover(self, limit=20000):
        found = []
        counts = {"freeblock": 0, "freelist": 0, "unallocated": 0, "wal": 0}

        for rec in self.rows_before_wal()[:limit]:
            found.append({"values": rec["values"], "deleted": True,
                          "table": rec["table"], "page": None,
                          "source": "deleted in the -wal file"})
            counts["wal"] += 1

        for n in range(1, self.page_count + 1):
            if len(found) >= limit:
                break
            buf = self.page(n)
            if not buf:
                continue
            h = self._page_header(buf, n)
            if not h:
                continue

            fb = h["first_free"]
            guard = 0
            while fb and fb + 4 <= len(buf) and guard < 512:
                guard += 1
                nxt, size = struct.unpack_from(">HH", buf, fb)
                blob = buf[fb + 4: fb + max(4, size)]
                for rec in self._carve_records(blob):
                    rec.update({"page": n, "source": "freeblock"})
                    found.append(rec)
                    counts["freeblock"] += 1
                fb = nxt if nxt > fb else 0

            gap_start = h["cell_array"] + h["cells"] * 2
            gap_end = h["content_start"]
            if gap_end > gap_start and gap_end <= len(buf):
                for rec in self._carve_records(buf[gap_start:gap_end]):
                    rec.update({"page": n, "source": "unallocated"})
                    found.append(rec)
                    counts["unallocated"] += 1

        # Pages given back: some name the next of them and list others, which
        # keep the rows they had.
        nxt, seen = self.freelist_head, set()
        while nxt and nxt not in seen and len(found) < limit:
            seen.add(nxt)
            trunk = self.page(nxt)
            if not trunk:
                break
            above, count = struct.unpack_from(">II", trunk, 0)
            count = min(count, len(trunk) // 4 - 2)
            leaves = struct.unpack_from(">%dI" % count, trunk, 8)
            blobs = [(nxt, trunk[8 + 4 * count:])]
            for n in leaves:
                if n not in seen and 0 < n <= self.page_count:
                    seen.add(n)
                    blobs.append((n, None))
            for n, blob in blobs:
                if len(found) >= limit:
                    break
                if blob is None:
                    blob = self.page(n) or b""
                    h = self._page_header(blob, n)
                    if h:
                        blob = blob[h["cell_array"] + h["cells"] * 2:]
                for rec in self._carve_records(blob):
                    rec.update({"page": n, "source": "freelist"})
                    found.append(rec)
                    counts["freelist"] += 1
            nxt = above

        return {"records": found, "counts": counts,
                "freelist_pages": len(seen)}

    def _whole_row(self, blob, at, min_cols):
        """The row at `at` as it stands in a table's page, its length and
        number first: (its record, where it ends). None when there is no such
        row, or only numbers in it."""
        size, p = varint(blob, at)
        if size < min_cols + 1 or at + size > len(blob):
            return None
        _, p = varint(blob, p)
        head, q = varint(blob, p)
        if head < min_cols + 1 or head > size or p + size > len(blob):
            return None
        total, columns = head, 0
        while q < p + head:
            t, q = varint(blob, q)
            if t < 0 or t in (10, 11):
                return None
            total += ((t - 12) // 2 if t >= 12
                      else (0, 1, 2, 3, 4, 6, 8, 8, 0, 0)[t])
            columns += 1
        if q != p + head or total != size or columns < min_cols:
            return None
        values = self.decode_record(blob[p:p + size])
        if not values:
            return None
        if not any(isinstance(v, (str, bytes)) and len(v) >= 4
                   for v in values):
            return None
        return {"values": values, "deleted": True, "offset": p}, p + size

    def _carve_records(self, blob, min_cols=2):
        out = []
        i = 0
        n = len(blob)
        while i < n - 4:
            # A row that is still whole says how long it is, which chance
            # hardly ever gets right. Without this, a number before the row
            # could pass for the start of a shorter one and hide it.
            whole = self._whole_row(blob, i, min_cols)
            if whole:
                out.append(whole[0])
                i = whole[1]
                continue
            hdr_size, p = varint(blob, i)
            if hdr_size < 2 or hdr_size > 0x7FFF or i + hdr_size > n:
                i += 1
                continue
            types = []
            q = p
            ok = True
            while q < i + hdr_size:
                t, q = varint(blob, q)
                if t < 0 or t > 0x7FFFFF:
                    ok = False
                    break
                types.append(t)
            if not ok or len(types) < min_cols or q != i + hdr_size:
                i += 1
                continue
            vals = self.decode_record(blob[i:])
            if not vals or len(vals) < min_cols:
                i += 1
                continue
            useful = [v for v in vals
                      if isinstance(v, (str, bytes)) and len(v) >= 4]
            if not useful or any(self._whole_row(blob, k, min_cols)
                                 for k in range(i + 1, i + min(hdr_size, 64))):
                i += 1
                continue
            out.append({"values": vals, "deleted": True, "offset": i})
            i += max(1, hdr_size)
        return out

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
