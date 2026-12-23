#!/usr/bin/env python3
"""ESE databases: what Strata reads against what Windows' own engine reads.

Windows only (it uses the ESENT engine that comes with it). It makes databases
that hold every kind of column, null, empty, packed, very long and multiple
values, and rows deleted and changed, at each page size, then reads each with
both and compares every value of every row. Databases named on the command
line (a copy of SRUDB.dat, say) are compared as well; Windows opens a copy, so
the file itself is not touched.

  python tests/crosscheck_ese.py [--keep DIR] [SRUDB.dat ...]

Exits 1 if anything differs.
"""
import argparse
import ctypes as C
import os
import shutil
import struct
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from engine import esedb                                          # noqa: E402

PTR = C.c_size_t
U32 = C.c_uint32

BIT, UBYTE, SHORT, LONG, CURRENCY, SINGLE, DOUBLE, DATETIME, BINARY, TEXT, \
    LONGBINARY, LONGTEXT = range(1, 13)
ULONG, LONGLONG, GUID, USHORT = 14, 15, 16, 17
FIXED, TAGGED, AUTOINC, MULTI, COMPRESSED = 0x1, 0x2, 0x10, 0x400, 0x80000
NO_MORE = -1603
NULL_WARNING = 1004


class ColumnDef(C.Structure):
    _fields_ = [("cbStruct", U32), ("columnid", U32), ("coltyp", U32),
                ("wCountry", C.c_ushort), ("langid", C.c_ushort),
                ("cp", C.c_ushort), ("wCollate", C.c_ushort),
                ("cbMax", U32), ("grbit", U32)]


class RetInfo(C.Structure):
    _fields_ = [("cbStruct", U32), ("ibLongValue", U32),
                ("itagSequence", U32), ("columnidNextTagged", U32)]


class SetInfo(C.Structure):
    _fields_ = [("cbStruct", U32), ("ibLongValue", U32),
                ("itagSequence", U32)]


class Esent:
    """One database through Windows' engine, in a folder of its own."""

    def __init__(self, folder, page_size):
        self.dll = C.WinDLL("esent.dll")
        self.inst, self.ses, self.db = PTR(), PTR(), U32()
        where = os.path.join(folder, "")
        self("JetSetSystemParameterW", None, PTR(0), U32(64), PTR(page_size),
             None)
        self("JetCreateInstanceW", C.byref(self.inst), "strata")
        for param, text in ((0, where), (1, where), (2, where)):
            self("JetSetSystemParameterW", C.byref(self.inst), PTR(0),
                 U32(param), PTR(0), text)
        for param, number in ((8, 0), (9, 0), (163, 0x40)):
            # circular logging as it comes; no events; nothing deferred
            if param == 9:
                self("JetSetSystemParameterW", C.byref(self.inst), PTR(0),
                     U32(34), PTR(0), "off")     # JET_paramRecovery
        self("JetInit", C.byref(self.inst))
        self("JetBeginSessionW", self.inst, C.byref(self.ses), None, None)

    def __call__(self, name, *args, ok=()):
        fn = getattr(self.dll, name)
        fn.restype = C.c_int32
        err = fn(*args)
        if err < 0 and err not in ok:
            raise OSError("%s failed: %d" % (name, err))
        return err

    def create(self, path):
        self("JetCreateDatabaseW", self.ses, path, None, C.byref(self.db),
             U32(0))

    def open(self, path):
        self("JetAttachDatabaseW", self.ses, path, U32(1))
        self("JetOpenDatabaseW", self.ses, path, None, C.byref(self.db),
             U32(1))

    def close(self):
        self("JetEndSession", self.ses, U32(0))
        self("JetTerm2", self.inst, U32(1))

    # writing
    def table(self, name, columns):
        t, ids = PTR(), {}
        self("JetCreateTableW", self.ses, self.db, name, U32(0), U32(100),
             C.byref(t))
        for col, kind, flags, cp, size in columns:
            d = ColumnDef(C.sizeof(ColumnDef), 0, kind, 0, 0, cp, 0, size,
                          flags)
            cid = U32()
            self("JetAddColumnW", self.ses, t, col, C.byref(d), None, U32(0),
                 C.byref(cid))
            ids[col] = cid.value
        return t, ids

    def write(self, t, ids, row, prep=0):
        self("JetBeginTransaction", self.ses)
        self("JetPrepareUpdate", self.ses, t, U32(prep))
        for col, v in row.items():
            for i, one in enumerate(v if isinstance(v, list) else [v]):
                info = SetInfo(C.sizeof(SetInfo), 0, i + 1)
                if one is None:
                    self("JetSetColumn", self.ses, t, U32(ids[col]), None,
                         U32(0), U32(0), C.byref(info))
                else:
                    self("JetSetColumn", self.ses, t, U32(ids[col]),
                         C.c_char_p(one), U32(len(one)),
                         U32(0x20 if not one else 0), C.byref(info))
        self("JetUpdate", self.ses, t, None, U32(0), None)
        self("JetCommitTransaction", self.ses, U32(0))

    # reading
    def read(self, name, columns):
        """Each row as {column: raw bytes, or a list of them}."""
        t = PTR()
        self("JetOpenTableW", self.ses, self.db, name, None, U32(0), U32(4),
             C.byref(t))
        ids = []
        for col in columns:
            d = ColumnDef(C.sizeof(ColumnDef))
            self("JetGetTableColumnInfoW", self.ses, t, col, C.byref(d),
                 U32(C.sizeof(d)), U32(0))
            ids.append((col, d.columnid))
        err = self("JetMove", self.ses, t, C.c_int32(-2147483648), U32(0),
                   ok=(NO_MORE,))
        rows = []
        while err != NO_MORE:
            row = {}
            for col, cid in ids:
                got = []
                while True:
                    v = self._value(t, cid, len(got) + 1)
                    if v is None:
                        break
                    got.append(v)
                    if cid & 0xFFFF < 256:
                        break
                if got:
                    row[col] = got if len(got) > 1 else got[0]
            rows.append(row)
            err = self("JetMove", self.ses, t, C.c_int32(1), U32(0),
                       ok=(NO_MORE,))
        self("JetCloseTable", self.ses, t)
        return rows

    def _value(self, t, cid, seq):
        info, size = RetInfo(C.sizeof(RetInfo), 0, seq), U32()
        buf = C.create_string_buffer(4096)
        err = self("JetRetrieveColumn", self.ses, t, U32(cid), buf,
                   U32(len(buf)), C.byref(size), U32(0), C.byref(info))
        if err == NULL_WARNING:
            return None
        if size.value > len(buf):
            buf = C.create_string_buffer(size.value)
            self("JetRetrieveColumn", self.ses, t, U32(cid), buf,
                 U32(len(buf)), C.byref(size), U32(0), C.byref(info))
        return buf.raw[:size.value]


def wide(s):
    return s.encode("utf-16-le")


COLUMNS = [
    ("n", LONG, FIXED, 0, 0), ("bit", BIT, FIXED, 0, 0),
    ("byte", UBYTE, FIXED, 0, 0), ("short", SHORT, FIXED, 0, 0),
    ("money", CURRENCY, FIXED, 0, 0), ("single", SINGLE, FIXED, 0, 0),
    ("double", DOUBLE, FIXED, 0, 0), ("date", DATETIME, FIXED, 0, 0),
    ("ulong", ULONG, FIXED, 0, 0), ("longlong", LONGLONG, FIXED, 0, 0),
    ("guid", GUID, FIXED, 0, 0), ("ushort", USHORT, FIXED, 0, 0),
    ("fixedbin", BINARY, FIXED, 0, 5),
    ("varbin", BINARY, 0, 0, 200), ("vartext", TEXT, 0, 1200, 200),
    ("ansi", TEXT, 0, 1252, 200),
    ("tagnum", LONG, TAGGED, 0, 0), ("multi", LONG, TAGGED | MULTI, 0, 0),
    ("multitext", LONGTEXT, TAGGED | MULTI, 1200, 0),
    ("blob", LONGBINARY, TAGGED, 0, 0),
    ("packedblob", LONGBINARY, TAGGED | COMPRESSED, 0, 0),
    ("memo", LONGTEXT, TAGGED, 1200, 0),
    ("packedmemo", LONGTEXT, TAGGED | COMPRESSED, 1200, 0),
    ("packedansi", LONGTEXT, TAGGED | COMPRESSED, 1252, 0),
]


def noise(i, n):
    x, out = i * 7919 + 1, bytearray()
    while len(out) < n:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out.append(x >> 16 & 0xFF)
    return bytes(out)


def made_row(i, long=70000):
    text = "Row %d says caf\u00e9 \u4e2d\u6587 " % i
    plain = "The quick brown fox %d. " % i
    r = {
        "n": struct.pack("<i", i), "bit": b"\xff" if i % 2 else b"\0",
        "byte": bytes([i % 256]), "short": struct.pack("<h", -i % 30000 - 9),
        "money": struct.pack("<q", -i * 10 ** 12),
        "single": struct.pack("<f", i / 3), "double": struct.pack("<d", -i / 7),
        "date": struct.pack("<d", (45000.123456 if i % 3 else -3.75) + i),
        "ulong": struct.pack("<I", 0xFFFFFFFF - i),
        "longlong": struct.pack("<q", -(1 << 62) + i),
        "guid": noise(i, 16), "ushort": struct.pack("<H", 65535 - i),
        "fixedbin": noise(i, 5), "varbin": noise(i, i % 200),
        "vartext": wide(text), "ansi": ("caf\u00e9 %d" % i).encode("cp1252"),
        "tagnum": struct.pack("<i", -i),
        "multi": [struct.pack("<i", i + k) for k in range(i % 5)],
        "multitext": [wide(plain * (k + 1)) for k in range(i % 4)],
        "blob": noise(i, (i * 37) % 900), "packedblob": noise(i % 5, 60) * 9,
        "memo": wide(text * (i % 9)), "packedmemo": wide(plain * (i % 30)),
        "packedansi": (plain * (i % 40)).encode(),
    }
    if i % 50 == 0:         # long enough for pages of their own
        r["blob"] = noise(i, long + i)
        r["packedblob"] = plain.encode() * (long // 14)
        r["packedmemo"] = wide(text * (long // 23))
        r["multitext"] = [wide(plain * (long // 35)), wide(text),
                          wide(text * (long // 47))]
    if i % 11 == 0:         # nulls, here and there and then all of them
        for k in list(r)[1 + i % 7::3]:
            r[k] = None
    if i % 97 == 0:
        r = {"n": r["n"]}
    if i % 13 == 0:
        r["varbin"] = r["memo"] = r["blob"] = b""
    return r


def changed(i):
    return {"memo": wide("changed " * (i % 400)),
            "short": struct.pack("<h", 77)}


def left(rows, long):
    """The rows `make` leaves, in order, as they were written."""
    out = []
    for i in range(rows + 20):
        row = made_row(i, long)
        row.pop("single", None)
        if i >= rows:
            row["later"] = struct.pack("<i", i)
        elif i % 7 == 3:
            continue
        elif i % 17 == 5:
            row.update(changed(i))
        out.append(row)
    return out


def make(path, page_size, folder, rows=600, long=70000):
    e = Esent(folder, page_size)
    try:
        e.create(path)
        t, ids = e.table("Everything", COLUMNS)
        for i in range(rows):
            e.write(t, ids, made_row(i, long))
        e.table("Nothing", COLUMNS[:3])
        # change some, delete others
        e("JetMove", e.ses, t, C.c_int32(-2147483648), U32(0))
        for i in range(rows):
            if i % 7 == 3:
                e("JetDelete", e.ses, t)
            elif i % 17 == 5:
                e.write(t, ids, changed(i), prep=2)
            if i + 1 < rows:
                e("JetMove", e.ses, t, C.c_int32(1), U32(0))
        # a column dropped and another added after the rows were written
        e("JetDeleteColumnW", e.ses, t, "single")
        d = ColumnDef(C.sizeof(ColumnDef), 0, LONG, 0, 0, 0, 0, 0, FIXED)
        cid = U32()
        e("JetAddColumnW", e.ses, t, "later", C.byref(d), None, U32(0),
          C.byref(cid))
        ids["later"] = cid.value
        for i in range(rows, rows + 20):
            row = made_row(i, long)
            row.pop("single", None)
            row["later"] = struct.pack("<i", i)
            e.write(t, ids, row)
        e("JetCloseTable", e.ses, t)
    finally:
        e.close()


def compare(path, work, show=8):
    """(values compared, differences) for one database."""
    with open(path, "rb") as f:
        data = f.read()
    db = esedb.open_db(data)
    if db is None:
        return 0, ["%s is not an ESE database" % path]
    copy = os.path.join(work, "copy.edb")
    shutil.copyfile(path, copy)
    e = Esent(work, db.page_size)
    count, wrong = 0, []
    try:
        e.open(copy)
        for t in db.catalog()["tables"]:
            if t["name"].startswith("MSys"):
                continue
            cols = {c["name"]: c for c in t["columns"]}
            # The engine's own word on which columns there are is the check
            # here: asking it for one it does not have fails.
            want = e.read(t["name"], list(cols))
            got = db.rows(t)
            if len(want) != len(got["rows"]) or got["skipped"]:
                wrong.append("%s: %d rows, Windows has %d (%d skipped)" % (
                    t["name"], len(got["rows"]), len(want), got["skipped"]))
            for i, (w, g) in enumerate(zip(want, got["rows"])):
                for name, c in cols.items():
                    raw = w.get(name)
                    exp = [esedb.decode_value(v, c["type"], c["codepage"])
                           for v in raw] if isinstance(raw, list) else \
                        esedb.decode_value(raw, c["type"], c["codepage"])
                    have = g.get(name)
                    if isinstance(have, list) and len(have) == 1:
                        have = have[0]
                    count += 1
                    if exp != have or name + " (truncated)" in g:
                        wrong.append("%s row %d %s: %.90r, Windows has %.90r"
                                     % (t["name"], i, name, have, exp))
    finally:
        e.close()
    return count, wrong


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--keep", help="leave the databases made here")
    ap.add_argument("--one", help=argparse.SUPPRESS, nargs=2)
    ap.add_argument("files", nargs="*")
    args = ap.parse_args()
    if args.one:            # the engine takes one page size a process
        size, path = int(args.one[0]), args.one[1]
        with tempfile.TemporaryDirectory() as work:
            if size:
                make(path, size, work)
        with tempfile.TemporaryDirectory() as work:
            count, wrong = compare(path, work)
        print("%s: %d values compared, %d differ" % (
            os.path.basename(path), count, len(wrong)))
        for w in wrong[:20]:
            print("  " + w)
        return 1 if wrong or not count else 0
    import subprocess
    out = args.keep or tempfile.mkdtemp()
    os.makedirs(out, exist_ok=True)
    jobs = [(str(n), os.path.join(out, "made-%d.edb" % n))
            for n in (4096, 8192, 16384, 32768)]
    jobs += [("0", os.path.abspath(f)) for f in args.files]
    procs = [subprocess.Popen([sys.executable, os.path.abspath(__file__),
                               "--one", n, p]) for n, p in jobs]
    bad = sum(1 for p in procs if p.wait())
    if not args.keep:
        shutil.rmtree(out, ignore_errors=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
