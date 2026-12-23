#!/usr/bin/env python3
"""SQLite databases: what Strata reads against what SQLite itself reads.

Makes databases of random shape with Python's sqlite3 (every page size and
text encoding, long values, tables without row numbers, columns added,
dropped and worked out, and changes still in the -wal file: committed, not
committed, and left over from before a checkpoint), copies them as they stand
while they are still open, and compares every value of every row. Databases
named on the command line are compared as well, from a copy.

  python tests/crosscheck_sqlite.py [--seconds 20] [--seed 1] [FILE ...]

Exits 1 if anything differs.
"""
import argparse
import os
import random
import shutil
import sqlite3
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                ".."))
from engine import sqlitedb                                       # noqa: E402

NAMES = ["id", "url", "a b", 'q"t', "select", "caf\u00e9", "x1", "WHEN",
         "last,visit", "(odd)", "title", "n2", "z"]
TYPES = ["INTEGER", "TEXT", "BLOB", "REAL", "LONGVARCHAR", "", "DECIMAL(10,2)",
         "DOUBLE PRECISION", "INT", "VARCHAR(20)", "NUMERIC", "FLOATING POINT"]

# In a column of these types SQLite's versions differ on a default written
# with an exponent. For 1e3, a BLOB or untyped column has the integer 1000 in
# 3.45.1 and 1000.0 in 3.53.1 and 3.55.0; a text one has "1e3" in 3.45.1 and
# 3.53.1 and "1000.0" in 3.55.0. So it is not tried there.
UNCONVERTED = ("TEXT", "LONGVARCHAR", "VARCHAR(20)", "BLOB", "")


def quoted(name):
    return '"%s"' % name.replace('"', '""')


def value(rng, page):
    k = rng.randrange(9)
    if k == 0:
        return None
    if k == 1:
        return rng.choice((0, 1, -1, 127, 128, -32768, 1 << 23, 1 << 40,
                           (1 << 63) - 1, -(1 << 63)))
    if k == 2:
        return rng.random() * 10 ** rng.randrange(-5, 9)
    if k == 3:
        return float(rng.randrange(1000))
    if k in (4, 5, 6):
        return "".join(rng.choice("abc \u00e9\u4e2d\U0001f600")
                       for _ in range(rng.randrange(40)))
    n = rng.choice((0, 5, page // 5, page - 40, page * 3, 9000)) \
        if rng.random() < .3 else rng.randrange(30)
    return bytes(rng.getrandbits(8) for _ in range(n)) if k == 7 else "w" * n


def table_sql(rng, name):
    cols = rng.sample(NAMES, rng.randrange(2, 7))
    parts, key = [], rng.randrange(6)
    without = key in (3, 4)
    for i, c in enumerate(cols):
        t = quoted(c) + " " + rng.choice(TYPES)
        if i == 0 and key == 0:
            t = quoted(c) + " INTEGER PRIMARY KEY" + rng.choice(
                ("", " AUTOINCREMENT", " NOT NULL"))
        elif i == 0 and key == 1:
            t = quoted(c) + " INTEGER PRIMARY KEY DESC"
        elif i == 0 and key == 3:
            t += " PRIMARY KEY"
        elif rng.random() < .2:
            t += " DEFAULT (1 + 2) /* a, comment ( */"
        parts.append(t)
    if sqlite3.sqlite_version_info >= (3, 31) and rng.random() < .3:
        parts.insert(rng.randrange(1, len(parts) + 1),
                     "made TEXT GENERATED ALWAYS AS (typeof(%s) || 'x') %s" % (
                         quoted(cols[1]), rng.choice(("VIRTUAL", "STORED"))))
    if key == 4:
        parts.append("PRIMARY KEY (%s COLLATE NOCASE DESC, %s)" % (
            quoted(cols[1]), quoted(cols[0])))
    if key == 5:
        parts.append("CONSTRAINT pk PRIMARY KEY (%s ASC)" % quoted(cols[0]))
    return "CREATE TABLE %s (%s)%s" % (
        quoted(name), rng.choice((", ", ",\n  -- it's a note, (really)\n  "))
        .join(parts), " WITHOUT ROWID" if without else ""), cols


def fill(rng, con, tables, page, n):
    for name, cols in tables:
        for _ in range(rng.randrange(n)):
            try:
                con.execute("INSERT OR REPLACE INTO %s (%s) VALUES (%s)" % (
                    quoted(name), ", ".join(map(quoted, cols)),
                    ", ".join("?" * len(cols))),
                    [value(rng, page) for _ in cols])
            except sqlite3.OperationalError as exc:
                if "full" not in str(exc):      # no row number left to give
                    raise
            except sqlite3.IntegrityError:
                pass
        if rng.random() < .4:
            con.execute("DELETE FROM %s WHERE abs(random()) %% 4 = 0"
                        % quoted(name))


def one(seed, folder):
    """Makes a database, and gives (path of the copy, what it was)."""
    rng = random.Random(seed)
    path = os.path.join(folder, "live.db")
    page = rng.choice((512, 1024, 4096, 4096, 8192, 65536))
    con = sqlite3.connect(path, isolation_level=None)
    con.execute("PRAGMA page_size = %d" % page)
    con.execute("PRAGMA encoding = '%s'" % rng.choice(
        ("UTF-8", "UTF-8", "UTF-16le", "UTF-16be")))
    con.execute("PRAGMA auto_vacuum = %d" % rng.randrange(3))
    con.execute("PRAGMA cache_size = 5")
    wal = rng.random() < .7
    if wal:
        con.execute("PRAGMA journal_mode = wal")
        con.execute("PRAGMA wal_autocheckpoint = %d" % rng.choice((0, 0, 20)))
    tables = []
    for i in range(rng.randrange(1, 4)):
        sql, cols = table_sql(rng, "t %d" % i)
        con.execute(sql)
        tables.append(("t %d" % i, cols))
    fill(rng, con, tables, page, 60)
    for i, (name, cols) in enumerate(tables):
        if rng.random() < .5:       # rows above do not have this column
            kind = rng.choice(TYPES)
            default = rng.choice(("NULL", "7", "-3", "2.5", "'it''s, (so)'",
                                  "x'00ff'", "0x10", "1e3", "'12'"))
            if default == "1e3" and kind in UNCONVERTED:
                default = "2.5"
            con.execute("ALTER TABLE %s ADD COLUMN later%d %s DEFAULT %s" % (
                quoted(name), i, kind, default))
            cols.append("later%d" % i)
        if sqlite3.sqlite_version_info >= (3, 25) and rng.random() < .2:
            con.execute("ALTER TABLE %s RENAME COLUMN %s TO \"new, name\"" % (
                quoted(name), quoted(cols[0])))
            cols[0] = "new, name"
    fill(rng, con, tables, page, 30)
    if wal and rng.random() < .4:   # start the -wal again over the old one
        con.execute("PRAGMA wal_checkpoint(RESTART)")
        fill(rng, con, tables, page, 4)
    other = None
    if wal and rng.random() < .4:   # not committed, but some of it written
        other = sqlite3.connect(path, isolation_level=None)
        other.execute("PRAGMA cache_size = 1")
        other.execute("BEGIN IMMEDIATE")
        fill(rng, other, tables, page, 60)
    copy = os.path.join(folder, "copy.db")
    shutil.copyfile(path, copy)
    if os.path.exists(path + "-wal"):
        shutil.copyfile(path + "-wal", copy + "-wal")
    for c in (other, con):
        if c is not None:
            c.close()
    return copy


def compare(path):
    """(values compared, differences). `path` is a copy: SQLite changes it."""
    with open(path, "rb") as f:
        data = f.read()
    wal = None
    if os.path.exists(path + "-wal"):
        with open(path + "-wal", "rb") as f:
            wal = f.read()
    db = sqlitedb.open_db(data, wal)
    con = sqlite3.connect(path)
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    count, wrong = 0, []
    names = [n for n, sql in con.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table'")
        if not (sql or "").upper().startswith("CREATE VIRTUAL")]
    if db is None:
        con.close()
        return 0, ["not opened"] if names else []
    mine = [t["name"] for t in db.tables()]
    if sorted(mine) != sorted(names):
        wrong.append("tables %s, SQLite has %s" % (mine, names))
    for name in names:
        got = db.read_table(name, None)
        if got is None:
            continue
        try:
            cur = con.execute("SELECT * FROM %s" % quoted(name))
        except sqlite3.OperationalError as exc:     # a collation of its own
            print("  %s: SQLite cannot read it here (%s)" % (name, exc))
            continue
        cols = [d[0] for d in cur.description]
        have = [c for c in cols if c in got["columns"]]
        if [c for c in got["columns"]] != cols:
            wrong.append("%s: columns %s, SQLite has %s"
                         % (name, got["columns"], cols))
        want = cur.fetchall()
        if len(want) != len(got["rows"]) or got.get("note"):
            wrong.append("%s: %d rows, SQLite has %d; %s" % (
                name, len(got["rows"]), len(want), got.get("note")))
        for i, (w, g) in enumerate(zip(want, got["rows"])):
            for c in have:
                exp = w[cols.index(c)]
                if c == "made" and c not in g:
                    continue            # worked out by SQLite, not stored
                count += 1
                if type(exp) is not type(g.get(c)) or exp != g[c]:
                    wrong.append("%s row %d %s: %.80r, SQLite has %.80r" % (
                        name, i, c, g.get(c), exp))
    con.close()
    return count, wrong


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--seconds", type=float, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--count", type=int)
    ap.add_argument("files", nargs="*")
    args = ap.parse_args()
    bad = values = made = 0
    began, seed = time.time(), args.seed
    while (made < args.count if args.count
           else time.time() - began < args.seconds):
        folder = tempfile.mkdtemp()
        try:
            count, wrong = compare(one(seed, folder))
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        values += count
        made += 1
        if wrong:
            bad += 1
            if bad <= 5:
                print("seed %d: %d differ" % (seed, len(wrong)))
                for w in wrong[:5]:
                    print("  " + w)
        seed += 1
    print("%d databases made, %d values compared, %d databases differ"
          % (made, values, bad))
    for path in args.files:
        folder = tempfile.mkdtemp()
        try:
            copy = os.path.join(folder, "copy.db")
            for end in ("", "-wal"):
                if os.path.exists(path + end):
                    shutil.copyfile(path + end, copy + end)
            count, wrong = compare(copy)
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        print("%s: %d values compared, %d differ" % (
            os.path.basename(path), count, len(wrong)))
        for w in wrong[:10]:
            print("  " + w)
        bad += bool(wrong)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
