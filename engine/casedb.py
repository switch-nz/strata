import contextlib
import functools
import hashlib
import heapq
import itertools
import json
import os
import shutil
import sqlite3
import threading
import time
import zlib
from urllib.request import pathname2url

from . import casepref
from . import fuzzyhash
from . import verdict as verdict_mod
from . import version as version_mod
from .text import t as _t
from .nodes import handle_of, kept_for, node_key

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY, value TEXT);

-- `parents` is the other disks an exhibit reads through (a differencing
-- VHD's parents, nearest first, or a RAID set's members) as a JSON list of
-- paths. What the exhibit shows is only meaningful with them, so the case
-- records which files they were; NULL where there are none, or before this
-- was recorded. `definition` is what a RAID set is made of (level, chunk,
-- layout, members in slot order) as JSON; NULL for every other exhibit.
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    label TEXT,
    format TEXT,
    size INTEGER,
    stored_md5 TEXT,
    stored_sha1 TEXT,
    verified_md5 TEXT,
    verified_sha1 TEXT,
    verified_at TEXT,
    kind TEXT,
    added_at TEXT NOT NULL,
    parents TEXT,
    definition TEXT,
    -- What the last verification said (engine.verdict), as JSON: a matching
    -- MD5 alone says nothing of the other hashes or of what was damaged.
    verification TEXT);

CREATE TABLE IF NOT EXISTS bookmarks (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    length INTEGER NOT NULL DEFAULT 1,
    label TEXT,
    note TEXT,
    tags TEXT,
    source TEXT,
    -- A category groups marks by what they are *for* ("Boot record",
    -- "Deleted file header", "Timestamp anomaly"); the colour is how it reads
    -- on the map and in the hex view. `in_report` is separate from both,
    -- because an examiner marks far more than they will produce — working
    -- marks and exhibit marks are different things, and a report that
    -- includes every byte anyone ever looked at is not a report.
    category TEXT,
    colour TEXT,
    in_report INTEGER NOT NULL DEFAULT 1,
    -- What `offset` counts from. 'media' is a place in the image, which is
    -- what every mark was before a file could be scoped to; 'file' is a
    -- file's own byte zero, and then `part` and `node` say which file, so the
    -- mark can be reopened where it was made; 'volume' is the byte zero of the
    -- volume `part`, one whose bytes are not in the image where it starts plus
    -- their offset (unlocked LUKS, a logical volume in pieces). Without this the number in the
    -- report names a place on the disk that the examiner never looked at.
    frame TEXT NOT NULL DEFAULT 'media',
    part INTEGER,
    node TEXT,
    stream TEXT,
    -- The file's name as it read when the mark was made. `node` is what
    -- reopens it; this is what the report prints, and it is stored rather
    -- than looked up later so the report quotes the record instead of
    -- re-deriving it from evidence that may since have been removed.
    mark_in TEXT,
    snap TEXT,
    snap_name TEXT,
    created_at TEXT NOT NULL,
    examiner TEXT);

-- A tagged item is a *file*, not a byte range — that is what separates it
-- from a bookmark. It is identified by the filesystem's own handle (MFT
-- record, inode, object id, start cluster) so it survives reopening the case,
-- and it carries a copy of the metadata so a report can be written without
-- re-reading the evidence. `contiguous` is exFAT-specific: a NoFatChain
-- stream is read by extent rather than by walking the FAT, and getting that
-- wrong on a deleted item silently returns the wrong content (#94).
CREATE TABLE IF NOT EXISTS tagged_items (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL DEFAULT 0,
    node TEXT,
    path TEXT,
    name TEXT,
    size INTEGER,
    is_dir INTEGER DEFAULT 0,
    deleted INTEGER DEFAULT 0,
    tag TEXT NOT NULL,
    note TEXT,
    created_at TEXT NOT NULL,
    examiner TEXT,
    modified TEXT,
    accessed TEXT,
    file_created TEXT,
    contiguous INTEGER,
    snap TEXT,
    snap_name TEXT,
    UNIQUE (evidence_id, part, node, tag));

-- Where a volume's tags came from. One row per detected filesystem per
-- evidence item, so tags can follow a volume when it is re-acquired into
-- another image (#82): the key is the filesystem's own identifier -- an NTFS
-- or exFAT serial, an ext4 or APFS UUID, an AD1 source volume serial -- the
-- same value the volume reports wherever it is re-imaged.
CREATE TABLE IF NOT EXISTS volume_identity (
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL,
    key TEXT NOT NULL,
    UNIQUE (evidence_id, part));

-- Case notes: what an examiner wants on the record that is not a mark on
-- bytes or a tag on a file. Each note names who wrote it and when. A note is
-- never changed in place: an edit is a new row that `replaces` the old one,
-- and withdrawing a note sets `retracted_*` on it, so what was written, by
-- whom and when stays in the record alongside what it says now.
CREATE TABLE IF NOT EXISTS case_notes (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    examiner TEXT,
    body TEXT NOT NULL,
    replaces INTEGER,
    retracted_at TEXT,
    retracted_by TEXT);

-- Structure templates an examiner defined (engine.structure): the template
-- itself as validated JSON, who last wrote it, and a revision that counts
-- its saves so two examiners editing one template cannot overwrite each
-- other unseen. Names are unique without regard to case.
CREATE TABLE IF NOT EXISTS structure_templates (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    body TEXT NOT NULL,
    examiner TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1);
CREATE UNIQUE INDEX IF NOT EXISTS structure_templates_name
    ON structure_templates (name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    examiner TEXT,
    action TEXT NOT NULL,
    detail TEXT,
    prev_hash TEXT,
    hash TEXT NOT NULL);

-- A saved search is the query *and* the hits it produced. Keeping the hits
-- matters: re-running a search later can return something different once the
-- examiner has learned more, and a report has to cite what was actually seen.
CREATE TABLE IF NOT EXISTS saved_searches (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER,
    name TEXT NOT NULL,
    query TEXT,
    part INTEGER,
    hit_count INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    examiner TEXT,
    -- What the list said of itself when it was kept: how much was searched
    -- and whether it stopped early.
    summary TEXT);

CREATE TABLE IF NOT EXISTS search_hits (
    id INTEGER PRIMARY KEY,
    search_id INTEGER NOT NULL,
    name TEXT, path TEXT, node TEXT, size INTEGER,
    is_dir INTEGER DEFAULT 0, deleted INTEGER DEFAULT 0,
    where_found TEXT, term TEXT, context TEXT,
    file_offset INTEGER, encoding TEXT, modified TEXT,
    -- Where the hit is. A search can cover several volumes and exhibits, and
    -- a raw hit is a place, not a file.
    evidence_id INTEGER, part INTEGER, snap TEXT, snap_name TEXT,
    kind TEXT, raw INTEGER, offset INTEGER, more_in_file INTEGER);

-- Hashes are cached because computing them costs a full read of every file,
-- and because a hash-set match is only meaningful against a recorded digest.
CREATE TABLE IF NOT EXISTS file_hashes (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL DEFAULT 0,
    node TEXT, path TEXT, name TEXT, size INTEGER,
    deleted INTEGER DEFAULT 0,
    md5 TEXT, sha1 TEXT, sha256 TEXT,
    -- ssdeep-style context-triggered piecewise hash (engine/fuzzyhash.py):
    -- unlike the three above, a partial match here means the files are
    -- alike, not identical.
    fuzzy TEXT,
    -- How many bytes the digests were actually taken over. Equal to `size`
    -- for a file that read whole. Stored because a digest over a short read
    -- is not the file's digest, and sixty-four hex characters say nothing
    -- about which of the two they are -- that has to travel with them or it
    -- is lost the moment the case is closed.
    read_bytes INTEGER,
    computed_at TEXT NOT NULL,
    UNIQUE (evidence_id, part, node));

-- A parsed artefact, kept so that reading one is something an examiner does
-- once rather than once per session. Reading a change journal is half a minute
-- on a real volume and a browser sweep is longer; losing that on closing the
-- case is the difference between a tool you explore with and one you plan
-- around.
--
-- The payload is the parser's own output as JSON rather than a table per
-- artefact. That is a deliberate limit: this is a *cache of a parse*, not a
-- second copy of the evidence, and it is not queryable. Anything that needs to
-- be searched across cases — hashes, tags, search hits — has its own table
-- above and keeps it.
--
-- `parser_version` is what makes the cache safe. A stored payload was produced
-- by the code of the day, and presenting an old parse as a current one is
-- exactly the quiet wrongness this tool exists to avoid. A mismatch discards
-- the row rather than trusting it, the same way the content index is dropped
-- when its schema moves.
CREATE TABLE IF NOT EXISTS artefacts (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL,
    parser_version INTEGER NOT NULL DEFAULT 1,
    ran_at TEXT NOT NULL,
    examiner TEXT,
    bytes INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL,
    UNIQUE (evidence_id, part, kind));

-- Plugins (engine/plugins.py): the code itself, by the SHA-256 that was
-- approved, and every run of it. Kept apart from `artefacts` on purpose:
-- those are Strata's own results and a re-run replaces them, while these come
-- from somebody else's parser and each run stays as it was. `in_report` is
-- off until an examiner ticks a row.
CREATE TABLE IF NOT EXISTS plugin_code (
    sha256 TEXT PRIMARY KEY,
    plugin TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    author TEXT NOT NULL,
    columns TEXT NOT NULL,
    manifest BLOB NOT NULL,
    parser BLOB NOT NULL,
    stored_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS plugin_runs (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    examiner TEXT,
    complete INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    file_count INTEGER NOT NULL,
    detail TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS plugin_rows (
    run_id INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    file INTEGER NOT NULL,
    offset INTEGER,
    cut INTEGER NOT NULL DEFAULT 0,
    in_report INTEGER NOT NULL DEFAULT 0,
    body TEXT NOT NULL,
    PRIMARY KEY (run_id, seq));

-- Rows of the lists under Triage that an examiner put in the report. Each is
-- kept as it was read, because reading a list again replaces it. `list_reads`
-- has what applied to that reading as a whole: when it was, how many rows it
-- had and what it did not hold.
CREATE TABLE IF NOT EXISTS list_reads (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL,
    read_at TEXT NOT NULL,
    read_by TEXT,
    rows INTEGER NOT NULL,
    notes TEXT NOT NULL,
    UNIQUE (evidence_id, part, kind, read_at));

CREATE TABLE IF NOT EXISTS report_rows (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL,
    section TEXT NOT NULL,
    key TEXT NOT NULL,
    read_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    source TEXT,
    record TEXT,
    cells TEXT NOT NULL,
    examiner TEXT,
    chosen_at TEXT NOT NULL,
    UNIQUE (evidence_id, part, kind, section, key));

-- An ATT&CK attribution: this finding evidences that behaviour.
--
-- Deliberately its own table rather than a column on tagged_items. A technique
-- can be attached to a file, a bookmarked byte range, or a row in an artefact,
-- and one finding can evidence several — none of which a column on the file
-- table could express.
--
-- `target_kind` and `target_ref` say what is being attributed. A file is
-- ("file", node); a bookmark is ("bookmark", its id); an artefact row is
-- ("artefact", "kind:index"). Keeping the reference opaque means a new kind of
-- finding becomes attributable without another migration.
--
-- `asserted` is the field that matters. An examiner saying a Run key is
-- persistence is a judgement they are answerable for; the tool proposing it is
-- not the same statement, and a report that presented the two identically
-- would read as though the software had concluded an intrusion. Suggestions
-- are stored only once accepted, and what accepted them is recorded.
CREATE TABLE IF NOT EXISTS attack_tags (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL DEFAULT 0,
    target_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    technique TEXT NOT NULL,
    technique_name TEXT,
    tactic TEXT,
    note TEXT,
    asserted INTEGER NOT NULL DEFAULT 1,
    catalogue TEXT,
    created_at TEXT NOT NULL,
    examiner TEXT,
    target_label TEXT,
    UNIQUE (evidence_id, part, target_kind, target_ref, technique));

CREATE TABLE IF NOT EXISTS hash_sets (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL DEFAULT 'known_bad',   -- known_good | known_bad | notable
    source TEXT,
    imported_at TEXT NOT NULL,
    examiner TEXT,
    entries INTEGER DEFAULT 0);

CREATE TABLE IF NOT EXISTS hash_entries (
    set_id INTEGER NOT NULL,
    algo TEXT NOT NULL,        -- md5 | sha1 | sha256
    digest TEXT NOT NULL,      -- lowercase hex
    label TEXT);

-- File-type verification results. Only mismatches are stored: the census is
-- a handful of numbers and the matches are the overwhelming majority, so
-- keeping every row would bloat the case for no benefit. Re-running replaces
-- the rows for that partition, because the answer is about the evidence as it
-- is now, not a history of scans.
CREATE TABLE IF NOT EXISTS type_mismatches (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    part INTEGER NOT NULL DEFAULT 0,
    node TEXT, path TEXT, name TEXT, size INTEGER,
    deleted INTEGER DEFAULT 0,
    modified TEXT,
    extension TEXT,
    extension_says TEXT,
    detected TEXT,
    content_is TEXT,
    severity TEXT,
    why TEXT,
    found_at TEXT NOT NULL,
    UNIQUE (evidence_id, part, node, name));

CREATE INDEX IF NOT EXISTS idx_tm ON type_mismatches(evidence_id, part);

CREATE INDEX IF NOT EXISTS idx_bm_ev ON bookmarks(evidence_id, offset);
CREATE INDEX IF NOT EXISTS idx_tag_ev ON tagged_items(evidence_id, tag);
CREATE INDEX IF NOT EXISTS idx_hits ON search_hits(search_id);
CREATE INDEX IF NOT EXISTS idx_fh ON file_hashes(evidence_id, part);
CREATE INDEX IF NOT EXISTS idx_fh_md5 ON file_hashes(md5);
CREATE INDEX IF NOT EXISTS idx_fh_sha1 ON file_hashes(sha1);
CREATE INDEX IF NOT EXISTS idx_he ON hash_entries(digest, algo);
"""

INDEX_META_SCHEMA = """
CREATE TABLE IF NOT EXISTS index_meta (key TEXT PRIMARY KEY, value TEXT);
"""

# The layout every index had before it was compressed: FTS5 keeping its own
# copy of each document. Still read, so an index built that way stays
# searchable until it is converted (Case.relocate_index).
FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS content_index USING fts5(
    name, path, body,
    node UNINDEXED, part UNINDEXED, size UNINDEXED,
    deleted UNINDEXED, modified UNINDEXED,
    abs_offset UNINDEXED, kind UNINDEXED, evidence UNINDEXED,
    tokenize = 'unicode61');
"""

INDEX_SCHEMA = """
CREATE TABLE IF NOT EXISTS content_docs (
    id INTEGER PRIMARY KEY,
    name, path, body BLOB,
    node, part, size, deleted, modified, abs_offset, kind, evidence);
CREATE INDEX IF NOT EXISTS content_docs_scope
    ON content_docs(part, evidence, kind);
CREATE INDEX IF NOT EXISTS content_docs_evidence
    ON content_docs(evidence, kind);
CREATE VIEW IF NOT EXISTS content_text AS
    SELECT id, name, path, inflate(body) AS body, node, part, size, deleted,
           modified, abs_offset, kind, evidence
    FROM content_docs;
CREATE VIRTUAL TABLE IF NOT EXISTS content_index USING fts5(
    name, path, body,
    node UNINDEXED, part UNINDEXED, size UNINDEXED,
    deleted UNINDEXED, modified UNINDEXED,
    abs_offset UNINDEXED, kind UNINDEXED, evidence UNINDEXED,
    content = 'content_text', content_rowid = 'id',
    tokenize = 'unicode61');
"""

FTS_COLUMNS = {"name", "path", "body", "node", "part", "size", "deleted",
               "modified", "abs_offset", "kind", "evidence"}

DOC_COLUMNS = ("name", "path", "body", "node", "part", "size", "deleted",
               "modified", "abs_offset", "kind", "evidence")

PLAIN, COMPRESSED = "plain", "compressed"

def deflate_text(text):
    return zlib.compress(text.encode("utf-8"), 6) if text else None

def inflate_text(blob):
    return zlib.decompress(blob).decode("utf-8") if blob else ""

def add_index_functions(conn):
    # content_text calls inflate(), so every connection that reads or writes
    # a compressed index needs it -- FTS5 reads through that view for
    # snippet(), 'delete' and 'rebuild'.
    conn.create_function("inflate", 1, inflate_text, deterministic=True)
    conn.create_function("deflate", 1, deflate_text, deterministic=True)

def index_layout(conn, schema="main"):
    names = {r[0] for r in conn.execute(
        "SELECT name FROM %s.sqlite_master WHERE type IN ('table','view')"
        % schema)}
    if "content_docs" in names and "content_index" in names:
        return COMPRESSED
    if "content_index" in names:
        return PLAIN
    return None

ARTEFACT_VERSION = {
    "browser": 10, "recyclebin": 1, "lnk": 3, "appcompat": 2, "prefetch": 1,
    "shellbags": 4, "mail": 2, "leveldb": 1, "vss": 2, "usn": 1,
    "carve": 1, "timeline": 1, "evtx": 1, "wallets": 1,
    "tasks": 1, "srum": 1, "winsearch": 1,
    "bam": 1, "access": 1, "powershell": 1, "defender": 1,
    "messages": 1, "appusage": 1, "autostart": 1,
}

ARTEFACT_MAX_BYTES = 64 << 20

DEFAULT_TAGS = [
    "Evidence", "Relevant", "For review", "Contraband", "Exculpatory",
    "Encrypted", "Export",
]

MARK_CATEGORIES = [
    {"name": "Evidence",       "colour": "#c4614c"},
    {"name": "Structure",      "colour": "#4e7c9b"},
    {"name": "Deleted",        "colour": "#b98a4e"},
    {"name": "Timestamp",      "colour": "#6fa8a0"},
    {"name": "Encrypted",      "colour": "#8f6bb0"},
    {"name": "Anomaly",        "colour": "#d08a2f"},
    {"name": "Working note",   "colour": "#6e8290"},
]

_CASE_LOCKS = {}
_LOCKS_GUARD = threading.Lock()

def _case_lock(path):
    key = os.path.abspath(path)
    with _LOCKS_GUARD:
        lock = _CASE_LOCKS.get(key)
        if lock is None:
            lock = _CASE_LOCKS[key] = threading.RLock()
        return lock

def _one_at_a_time(name, of):
    """`of`'s method `name`, one thread at a time for each connection."""
    call = getattr(of, name)

    @functools.wraps(call)
    def guarded(self, *a, **kw):
        with self.guard:
            return call(self, *a, **kw)
    return guarded


class _Cursor(sqlite3.Cursor):
    def __init__(self, conn):
        self.guard = conn.guard
        super().__init__(conn)


class _Connection(sqlite3.Connection):
    """A connection that is not closed in the middle of a call.

    Python lets go of the database while another thread is still asking it
    something, and the whole program then goes down (Close case, while a
    list was being kept). Here the close waits for the call, and whoever
    asks after it gets sqlite3.ProgrammingError."""

    def __init__(self, *a, **kw):
        self.guard = threading.RLock()
        super().__init__(*a, **kw)

    def cursor(self, factory=_Cursor):
        return super().cursor(factory)

    # sqlite3's own three make a plain cursor, which would not wait.
    def execute(self, *a):
        return self.cursor().execute(*a)

    def executemany(self, *a):
        return self.cursor().executemany(*a)

    def executescript(self, *a):
        return self.cursor().executescript(*a)


for _name in ("commit", "rollback", "close"):
    setattr(_Connection, _name, _one_at_a_time(_name, sqlite3.Connection))
for _name in ("execute", "executemany", "executescript", "fetchone",
              "fetchmany", "fetchall", "__next__", "close"):
    setattr(_Cursor, _name, _one_at_a_time(_name, sqlite3.Cursor))


def _connect_shared(path, **kw):
    """A connection that every thread of the server uses.

    Python keeps the statements it has prepared and gives them out again by
    their text. From Python 3.12 on, two threads asking the same question at
    the same moment can get the same one, and each then takes rows from the
    other: a list comes back short, or with rows twice, and nothing says so.
    With none kept, every question has a statement of its own."""
    return sqlite3.connect(path, check_same_thread=False, timeout=30.0,
                           cached_statements=0, factory=_Connection, **kw)


def _writes(fn):
    @functools.wraps(fn)
    def wrapper(self, *a, **kw):
        with _case_lock(self.path):
            return fn(self, *a, **kw)
    return wrapper

def utcnow():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

DB_NAME = "case.sqlite"
INDEX_NAME = "content-index.sqlite"
CACHE_DIR = "cache"

def infer_kind(path, fmt):
    if path and os.path.isdir(path):
        return "folder"
    known = {_t("logical.format_folder"): "folder",
             _t("logical.format_zip"): "zip",
             _t("logical.format_file"): "file"}
    return known.get(fmt, "image")

_SQLITE_MAGIC = b"SQLite format 3\x00"
_CASE_TABLES = ("meta", "evidence", "audit")

class NotACase(ValueError):
    pass

def _looks_like_case_db(db_file):
    # Decides from the header and a read-only open, so a file that is not a
    # case is never written, locked for writing, or given -journal/-wal/-shm
    # siblings: what gets pointed at here is often evidence.
    try:
        with open(db_file, "rb") as fh:
            header = fh.read(100)
    except OSError:
        return False
    if len(header) < 100 or not header.startswith(_SQLITE_MAGIC):
        return False
    if header[18] != 1 or header[19] != 1:
        # WAL mode. Strata never puts a case in WAL, and reading one would
        # need a -shm file beside it.
        return False
    uri = "file:%s?mode=ro" % pathname2url(os.path.abspath(db_file))
    try:
        conn = sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        return False
    try:
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if not all(t in tables for t in _CASE_TABLES):
            return False
        audit_cols = {r[1] for r in conn.execute("PRAGMA table_info(audit)")}
        return {"prev_hash", "hash"} <= audit_cols
    except sqlite3.Error:
        return False
    finally:
        conn.close()

def is_case(path):
    if not path or not os.path.isdir(path):
        return False
    return _looks_like_case_db(os.path.join(path, DB_NAME))

def _refuse_if_not_case(path):
    # A case is a folder. Nothing that already exists at the path is written
    # to unless it is one — a new case may only go where nothing is, or into
    # a folder that does not yet hold a case record.
    if not os.path.exists(path):
        return
    if not os.path.isdir(path):
        raise NotACase(_t("casedb.not_a_case") % path)
    record = os.path.join(path, DB_NAME)
    if os.path.lexists(record) and not _looks_like_case_db(record):
        raise NotACase(_t("casedb.not_a_case") % path)

SPACE_HEADROOM = 64 << 20

def _file_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0

def _remove_quietly(path):
    try:
        os.remove(path)
    except OSError:
        pass

def _uri(path, ro=False):
    return "file:%s%s" % (pathname2url(os.path.abspath(path)),
                          "?mode=ro" if ro else "")

def _free_space(path):
    try:
        return shutil.disk_usage(os.path.dirname(os.path.abspath(path))).free
    except OSError:
        return None

def db_path(case_path):
    return os.path.join(case_path, DB_NAME)

def cache_dir(case_path, create=False):
    d = os.path.join(case_path, CACHE_DIR)
    if create:
        os.makedirs(d, exist_ok=True)
    return d


def _run_schema(conn, script):
    """Run a schema script as ONE transaction.

    executescript() on its own runs every CREATE in autocommit, so a new
    case paid one journal write and fsync per table and index: well over a
    hundred. On Windows, where each flush can take a large fraction of a
    second, creating a case took tens of seconds and the API tests timed
    out. One transaction is also all-or-nothing: a schema that fails part
    way leaves nothing half-created.
    """
    try:
        conn.executescript("BEGIN;\n" + script + "\nCOMMIT;")
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise


class Case:
    def __init__(self, path, name=None, examiner=None, read_only=False):
        _refuse_if_not_case(path)
        self.path = path
        self.db_path = db_path(path)
        self.examiner = examiner or os.environ.get("STRATA_EXAMINER",
                                                   "unattributed")
        if read_only:
            # A preview must not write at all: no folder creation, no schema
            # upgrade, no migrations, no cache/ index. Open the record
            # through a mode=ro URI — same pattern _looks_like_case_db uses —
            # so SQLite itself refuses every write and no -journal/-wal/-shm
            # sibling can appear.
            uri = "file:%s?mode=ro" % pathname2url(os.path.abspath(self.db_path))
            self.db = _connect_shared(uri, uri=True)
            self.db.row_factory = sqlite3.Row
            add_index_functions(self.db)
            self.index_reset = False
            self.index_db = None
            self.index_pending = 0
            self.index = self.db
            self.index_layout = index_layout(self.db)
            self.fts = False
            return
        fresh = not os.path.isfile(self.db_path)
        os.makedirs(path, exist_ok=True)
        self.db = _connect_shared(self.db_path)
        self.db.row_factory = sqlite3.Row
        _run_schema(self.db, SCHEMA)
        # Older cases kept unlocked volume keys here. A key decrypts the
        # volume, so it is never stored in the case; drop what is left.
        # secure_delete zeroes the freed pages and VACUUM rewrites the file,
        # so the key bytes do not survive in free pages or the journal.
        if self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table'"
                           " AND name='volume_keys'").fetchone():
            self.db.execute("PRAGMA secure_delete=ON")
            self.db.execute("DROP TABLE volume_keys")
            self.db.commit()
            self.db.execute("VACUUM")
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self._migrate_bookmarks()
        self._migrate_file_hashes()
        self._migrate_fuzzy_hash()
        self._migrate_bookmark_frame()
        self._migrate_evidence_kind()
        self._migrate_evidence_parents()
        self._migrate_evidence_definition()
        self._migrate_tagged_items()
        self._add_columns("evidence", ("verification", "TEXT"))
        # Where a file is from (engine/origin.py). Empty in what an older
        # version kept.
        self._add_columns("tagged_items", ("came_from", "TEXT"))
        self._add_columns("file_hashes", ("came_from", "TEXT"))
        self._add_columns("report_rows", ("deleted", "INTEGER"))
        self._add_columns("saved_searches", ("summary", "TEXT"))
        self._add_columns("attack_tags", ("target_label", "TEXT"))
        self._add_columns(
            "search_hits", ("evidence_id", "INTEGER"), ("part", "INTEGER"),
            ("snap", "TEXT"), ("snap_name", "TEXT"), ("kind", "TEXT"),
            ("raw", "INTEGER"), ("offset", "INTEGER"),
            ("more_in_file", "INTEGER"), ("came_from", "TEXT"))
        self.index_reset = False
        self.index_db = None
        self.index_pending = 0
        self.index = self.db
        self.index_layout = None
        try:
            self._open_index()
            self.fts = True
            self.index_reset = self._migrate_fts() or self.index_reset
        except sqlite3.OperationalError:
            self.fts = False
        if fresh:
            self._set("name", name or os.path.splitext(os.path.basename(path))[0])
            self._set("created_at", utcnow())
            self._set("created_by", self.examiner)
            self.log("case.create", {"name": self.get("name"),
                                     "tool": version_mod.label()})
        self.db.commit()

    def close(self):
        for conn in (getattr(self, "index_db", None), getattr(self, "db", None)):
            if conn is None:
                continue
            try:
                conn.close()
            except Exception:
                pass
        self.index_db = None
        self.index = None

    def cache_dir(self, create=False):
        return cache_dir(self.path, create=create)

    def _verification(self, row):
        """What the last verification of an exhibit said. Versions before
        0.26.0 kept only the hashes with it, and the whole result, with the
        damage found, in the audit log."""
        if row["verified_at"] and not row["verification"]:
            for entry in self.db.execute(
                    "SELECT detail FROM audit WHERE action='evidence.verify' "
                    "ORDER BY seq DESC"):
                try:
                    said = json.loads(entry["detail"])
                except ValueError:
                    continue
                if isinstance(said, dict) \
                        and said.get("evidence_id") == row["id"]:
                    return verdict_mod.to_keep(said)
        return verdict_mod.of_case_row(row)

    def _add_columns(self, table, *columns):
        cols = {r[1] for r in self.db.execute(
            "PRAGMA table_info(%s)" % table)}
        for name, kind in columns:
            if name not in cols:
                self.db.execute("ALTER TABLE %s ADD COLUMN %s %s"
                                % (table, name, kind))
        self.db.commit()

    def _migrate_evidence_kind(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(evidence)")}
        if "kind" in cols:
            return
        self.db.execute("ALTER TABLE evidence ADD COLUMN kind TEXT")
        for row in self.db.execute(
                "SELECT id, path, format FROM evidence").fetchall():
            self.db.execute("UPDATE evidence SET kind=? WHERE id=?",
                            (infer_kind(row["path"], row["format"]),
                             row["id"]))
        self.db.commit()

    def _migrate_evidence_definition(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(evidence)")}
        if "definition" not in cols:
            self.db.execute("ALTER TABLE evidence ADD COLUMN definition TEXT")
            self.db.commit()

    def _migrate_evidence_parents(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(evidence)")}
        if "parents" not in cols:
            self.db.execute("ALTER TABLE evidence ADD COLUMN parents TEXT")
            self.db.commit()

    def _migrate_tagged_items(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(tagged_items)")}
        for name, kind in (("contiguous", "INTEGER"), ("snap", "TEXT"),
                           ("snap_name", "TEXT")):
            if name not in cols:
                self.db.execute("ALTER TABLE tagged_items ADD COLUMN %s %s"
                                % (name, kind))
        self.db.commit()

    def _migrate_bookmarks(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(bookmarks)")}
        for name, decl in (("category", "TEXT"), ("colour", "TEXT"),
                           ("in_report", "INTEGER NOT NULL DEFAULT 1")):
            if name not in cols:
                self.db.execute("ALTER TABLE bookmarks ADD COLUMN %s %s"
                                % (name, decl))
        self.db.commit()

    def _migrate_file_hashes(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(file_hashes)")}
        if "read_bytes" not in cols:
            self.db.execute("ALTER TABLE file_hashes ADD COLUMN "
                            "read_bytes INTEGER")
        self.db.commit()

    def _migrate_fuzzy_hash(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(file_hashes)")}
        if "fuzzy" not in cols:
            self.db.execute("ALTER TABLE file_hashes ADD COLUMN fuzzy TEXT")
        self.db.commit()

    def _migrate_bookmark_frame(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(bookmarks)")}
        if "frame" not in cols:
            self.db.execute("ALTER TABLE bookmarks ADD COLUMN "
                            "frame TEXT NOT NULL DEFAULT 'media'")
        for name, kind in (("part", "INTEGER"), ("node", "TEXT"),
                           ("stream", "TEXT"), ("mark_in", "TEXT"),
                           ("snap", "TEXT"), ("snap_name", "TEXT")):
            if name not in cols:
                self.db.execute("ALTER TABLE bookmarks ADD COLUMN %s %s"
                                % (name, kind))
        self.db.commit()

    def set_index_meta(self, key, value):
        if self.index is self.db:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)",
                            (key, value))
        else:
            self.index.execute(
                "INSERT OR REPLACE INTO index_meta VALUES (?,?)", (key, value))
        self.index.commit()

    def index_meta(self, prefix):
        """{key: value} of what set_index_meta() kept under a prefix."""
        table = "meta" if self.index is self.db else "index_meta"
        return {r[0]: r[1] for r in self.index.execute(
            "SELECT key, value FROM %s WHERE substr(key, 1, ?) = ?" % table,
            (len(prefix), prefix))}

    def forget_index_meta(self, key):
        table = "meta" if self.index is self.db else "index_meta"
        self.index.execute("DELETE FROM %s WHERE key = ?" % table, (key,))
        self.index.commit()

    def _forget_coverage(self):
        if self.index is self.db:
            self.db.execute("DELETE FROM meta WHERE key LIKE 'index_part_%'")
        else:
            try:
                self.index.execute("DELETE FROM index_meta")
            except sqlite3.Error:
                pass

    def _index_path(self):
        return os.path.join(self.cache_dir(create=True), INDEX_NAME)

    def _connect_index(self):
        conn = _connect_shared(self._index_path())
        conn.row_factory = sqlite3.Row
        add_index_functions(conn)
        return conn

    def _open_index(self):
        add_index_functions(self.db)
        try:
            n = self.db.execute(
                "SELECT COUNT(*) c FROM content_index").fetchone()["c"]
        except sqlite3.Error:
            n = 0
        self.index_db = self._connect_index()
        _run_schema(self.index_db, INDEX_META_SCHEMA)
        cached = index_layout(self.index_db)
        cached_n = 0
        if cached == PLAIN:
            cached_n = self.index_db.execute(
                "SELECT COUNT(*) c FROM content_index").fetchone()["c"]
            if not cached_n:
                # Nothing in it worth converting: start over in the new
                # layout rather than carrying an empty old one forward.
                self.index_db.execute("DROP TABLE content_index")
                cached = None
        if cached is None:
            _run_schema(self.index_db, INDEX_SCHEMA)
            cached = COMPRESSED
        self.index_db.commit()
        self.index = self.index_db
        self.index_layout = cached
        if cached == PLAIN:
            # Built before the text was compressed. It stays searchable as it
            # is until relocate_index() converts it.
            self.index_pending = cached_n
        if n:
            cols = {r[1] for r in self.db.execute(
                "PRAGMA table_info(content_index)")}
            if FTS_COLUMNS <= cols:
                self.index_pending = n
                self.index = self.db
                self.index_layout = PLAIN
            else:
                self.db.execute("DROP TABLE IF EXISTS content_index")
                self.db.execute(
                    "DELETE FROM meta WHERE key LIKE 'index_part_%'")
                self.db.commit()
                self.index_reset = True
                self.log("index.reset", {
                    "documents": n,
                    "reason": _t("casedb.index_reset_reason")})
                self.db.commit()

    def relocate_index(self, progress=None):
        # Two kinds of index are brought into the current layout here: one
        # still inside the case record, from before the index lived in
        # cache/, and one in cache/ built before its text was compressed.
        # Either way a new index file is written beside the old one and only
        # swapped in once it holds every document, so a failure part way
        # leaves the old index exactly as it was, and still searchable.
        if not self.index_pending or self.index_db is None:
            return {"moved": 0}
        want = self.index_pending
        in_record = self.index is self.db
        cache_path = self._index_path()
        source = self.db_path if in_record else cache_path
        # The new file is smaller than the index it is made from, so that
        # index's size bounds the room it needs. Starting without the room
        # ends in "disk full" halfway through a multi-gigabyte copy -- which,
        # before this check, rolled back without a word and was retried on
        # every open.
        need = _file_size(source) + SPACE_HEADROOM
        free = _free_space(cache_path)
        if free is not None and free < need:
            self.log("index.relocate.deferred", {
                "documents": want, "need_bytes": need, "free_bytes": free,
                "note": _t("casedb.index_relocate_deferred")})
            self.db.commit()
            return {"moved": 0, "deferred": True, "need": need, "free": free}
        before = _file_size(source)
        building = cache_path + ".part"
        try:
            got = self._build_index_file(source, in_record, building,
                                         progress)
        except (sqlite3.Error, OSError) as exc:
            _remove_quietly(building)
            self.log("index.relocate.failed", {
                "expected": want, "error": str(exc),
                "note": _t("casedb.index_relocate_failed")})
            self.db.commit()
            return {"moved": 0, "expected": want, "error": str(exc)}
        if got != want:
            _remove_quietly(building)
            self.log("index.relocate.failed", {
                "expected": want, "copied": got,
                "note": _t("casedb.index_relocate_failed")})
            self.db.commit()
            return {"moved": 0, "expected": want, "copied": got}

        with _case_lock(self.path):
            self.index_db.close()
            try:
                os.replace(building, cache_path)
            except OSError as exc:
                # Windows will not replace a file another connection still
                # has open -- a second session on this case, say. The old
                # index is untouched, so reopen it and say why.
                self.index_db = self._connect_index()
                if not in_record:
                    self.index = self.index_db
                _remove_quietly(building)
                self.log("index.relocate.failed", {
                    "expected": want, "error": str(exc),
                    "note": _t("casedb.index_relocate_failed")})
                self.db.commit()
                return {"moved": 0, "expected": want, "error": str(exc)}
            self.index_db = self._connect_index()
            self.index = self.index_db
            self.index_layout = COMPRESSED
            self.index_pending = 0
        after = _file_size(cache_path)
        if in_record:
            self.db.execute("DROP TABLE IF EXISTS content_index")
            self.db.execute("DELETE FROM meta WHERE key LIKE 'index_part_%'")
            self.db.commit()
            if progress:
                progress(0.95)
            self.db.execute("VACUUM")
            self.db.commit()
            self.log("index.relocated", {
                "documents": got, "to": os.path.join(CACHE_DIR, INDEX_NAME),
                "note": _t("casedb.index_relocated")})
        else:
            self.log("index.converted", {
                "documents": got, "before_bytes": before,
                "after_bytes": after,
                "note": _t("casedb.index_converted")})
        self.db.commit()
        if progress:
            progress(1.0)
        return {"moved": got, "converted": not in_record,
                "before": before, "after": after}

    def _build_index_file(self, source, in_record, dest, progress=None):
        _remove_quietly(dest)
        conn = sqlite3.connect(_uri(dest), uri=True)
        try:
            add_index_functions(conn)
            # A file nothing else can see yet: if this stops part way it is
            # deleted, not recovered, so a journal would only cost time.
            conn.execute("PRAGMA journal_mode=OFF")
            conn.execute("PRAGMA synchronous=OFF")
            _run_schema(conn, INDEX_SCHEMA + INDEX_META_SCHEMA)
            conn.execute("ATTACH DATABASE ? AS src", (_uri(source, ro=True),))
            if progress:
                progress(0.05)
            conn.execute(
                "INSERT INTO content_docs (id, %s) "
                "SELECT rowid, name, path, deflate(body), node, part, size, "
                "deleted, modified, abs_offset, kind, evidence "
                "FROM src.content_index" % ", ".join(DOC_COLUMNS))
            if in_record:
                conn.execute(
                    "INSERT OR REPLACE INTO index_meta SELECT key, value "
                    "FROM src.meta WHERE key LIKE 'index_part_%'")
            else:
                conn.execute("INSERT OR REPLACE INTO index_meta "
                             "SELECT key, value FROM src.index_meta")
            conn.commit()
            conn.execute("DETACH DATABASE src")
            if progress:
                progress(0.5)
            # Tokenised afresh from the compressed text rather than copied
            # across, so the index is known to agree with what it indexes.
            conn.execute("INSERT INTO content_index(content_index) "
                         "VALUES('rebuild')")
            conn.commit()
            if progress:
                progress(0.9)
            return conn.execute(
                "SELECT COUNT(*) FROM content_docs").fetchone()[0]
        finally:
            conn.close()

    def index_add(self, rows):
        # rows are (name, path, body, node, part, size, deleted, modified,
        # abs_offset, kind, evidence), body as text.
        if not rows:
            return
        with _case_lock(self.path):
            if self.index_layout != COMPRESSED:
                self.index.executemany(
                    "INSERT INTO content_index (%s) VALUES (%s)"
                    % (",".join(DOC_COLUMNS), ",".join("?" * 11)), rows)
                self.index.commit()
                return
            start = self.index.execute(
                "SELECT COALESCE(MAX(id), 0) FROM content_docs").fetchone()[0]
            ids = range(start + 1, start + 1 + len(rows))
            self.index.executemany(
                "INSERT INTO content_docs (id, %s) VALUES (%s)"
                % (",".join(DOC_COLUMNS), ",".join("?" * 12)),
                [(i, r[0], r[1], deflate_text(r[2])) + tuple(r[3:])
                 for i, r in zip(ids, rows)])
            self.index.executemany(
                "INSERT INTO content_index (rowid, name, path, body) "
                "VALUES (?,?,?,?)",
                [(i, r[0], r[1], r[2]) for i, r in zip(ids, rows)])
            self.index.commit()

    def index_remove(self, where="", args=()):
        # where is over the document columns, e.g. "part=? AND evidence=?".
        clause = (" WHERE " + where) if where else ""
        with _case_lock(self.path):
            if self.index_layout != COMPRESSED:
                self.index.execute("DELETE FROM content_index" + clause, args)
                self.index.commit()
                return
            n = self.index.execute(
                "SELECT COUNT(*) FROM content_docs" + clause,
                args).fetchone()[0]
            if not n:
                return
            total = self.index.execute(
                "SELECT COUNT(*) FROM content_docs").fetchone()[0]
            if n == total:
                self.index.execute("INSERT INTO content_index(content_index) "
                                   "VALUES('delete-all')")
            else:
                # FTS5 removes a document by being handed the words it
                # indexed, so each one is read back once on the way out.
                self.index.execute(
                    "INSERT INTO content_index(content_index, rowid, name, "
                    "path, body) SELECT 'delete', id, name, path, "
                    "inflate(body) FROM content_docs" + clause, args)
            self.index.execute("DELETE FROM content_docs" + clause, args)
            self.index.commit()

    def index_documents(self):
        return "content_docs" if self.index_layout == COMPRESSED \
            else "content_index"

    def storage(self):
        files = {DB_NAME: _file_size(self.db_path)}
        cache = self.cache_dir()
        try:
            names = sorted(os.listdir(cache))
        except OSError:
            names = []
        for name in names:
            files[CACHE_DIR + "/" + name] = _file_size(os.path.join(cache,
                                                                    name))
        return {"files": files, "total": sum(files.values())}

    def compact(self, progress=None):
        # Everything here is lossless. Merging the index's segments and
        # rewriting both databases changes how the pages are laid out, not a
        # row of what they hold -- the audit entry records the sizes either
        # side so the change in the record is accounted for.
        if self.index_pending:
            return {"compacted": False,
                    "error": _t("casedb.compact_index_pending")}
        before = self.storage()
        # VACUUM writes a fresh copy of a database before replacing it, so
        # the largest file bounds the room it needs.
        need = max([_file_size(self.db_path)] +
                   ([_file_size(os.path.join(self.cache_dir(), INDEX_NAME))]
                    if self.index is not self.db else [])) + SPACE_HEADROOM
        free = _free_space(self.db_path)
        if free is not None and free < need:
            return {"compacted": False, "need": need, "free": free,
                    "error": _t("casedb.compact_no_room")}
        with _case_lock(self.path):
            if progress:
                progress(0.05)
            if self.fts:
                self.index.execute(
                    "INSERT INTO content_index(content_index) "
                    "VALUES('optimize')")
                self.index.commit()
            if progress:
                progress(0.5)
            if self.index is not self.db:
                self.index.execute("VACUUM")
            if progress:
                progress(0.75)
            self.db.commit()
            self.db.execute("VACUUM")
            after = self.storage()
            self.log("case.compact", {
                "before_bytes": before["total"], "after_bytes": after["total"],
                "record_before": before["files"][DB_NAME],
                "record_after": after["files"][DB_NAME]})
            self.db.commit()
        if progress:
            progress(1.0)
        return {"compacted": True, "before": before["total"],
                "after": after["total"]}

    def _migrate_fts(self):
        cols = {r[1] for r in self.index.execute(
            "PRAGMA table_info(content_index)")}
        if FTS_COLUMNS <= cols:
            return False
        try:
            n = self.index.execute(
                "SELECT COUNT(*) c FROM content_index").fetchone()["c"]
        except sqlite3.OperationalError:
            n = 0
        self.index.execute("DROP TABLE IF EXISTS content_index")
        if self.index is self.db:
            _run_schema(self.index, FTS_SCHEMA)
        else:
            self.index.execute("DROP TABLE IF EXISTS content_docs")
            _run_schema(self.index, INDEX_SCHEMA)
            self.index_layout = COMPRESSED
            self.index_pending = 0
        self._forget_coverage()
        self.index.commit()
        if n:
            self.log("index.reset", {
                "documents": n,
                "reason": _t("casedb.index_reset_reason")})
            self.db.commit()
        return bool(n)

    @_writes
    def _set(self, k, v):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (k, str(v)))

    def keep(self, k, v):
        """Keep a value under a key of the case's own."""
        self._set(k, v)

    def starting(self, prefix):
        """[(key, value)] of what is kept under keys that start so."""
        return [(r["key"], r["value"]) for r in self.db.execute(
            "SELECT key, value FROM meta WHERE substr(key, 1, ?) = ?",
            (len(prefix), prefix))]

    def get(self, k, default=None):
        r = self.db.execute("SELECT value FROM meta WHERE key=?", (k,)).fetchone()
        return r["value"] if r else default

    # --- structure layouts from the examiner's own PDBs -------------------

    _LAYOUT_KEY = "memory_layout:"

    def memory_layout(self, symbol_key):
        """The structure layout built earlier in this case from the
        examiner's PDB for this exact kernel build, or None. Kept as the
        layout itself (with the PDB's name and SHA-256), so reopening the
        case needs neither the PDB nor the path it was read from."""
        raw = self.get(self._LAYOUT_KEY + symbol_key)
        if not raw:
            return None
        try:
            kept = json.loads(raw)
            layout = kept["layout"]
            if layout.get("key") != symbol_key or \
                    not isinstance(layout.get("types"), dict):
                return None
        except (ValueError, TypeError, KeyError, AttributeError):
            return None
        return dict(layout, source="examiner-supplied PDB",
                    file=kept.get("file"), sha256=kept.get("sha256"))

    @_writes
    def keep_memory_layout(self, layout, file, sha256):
        kept = {k: v for k, v in layout.items()
                if k not in ("source", "file", "sha256")}
        self._set(self._LAYOUT_KEY + layout["key"], json.dumps(
            {"layout": kept, "file": file, "sha256": sha256},
            sort_keys=True))
        self.log("memory.pdb", {"file": file, "key": layout["key"],
                                "sha256": sha256})

    def folder_columns(self):
        """The folder-listing columns this case shows, in order, or None for
        the default set. A display preference shared by everyone who opens
        the case; it changes nothing that was found, so it is not an entry
        in the audit log."""
        return casepref.load_folder_columns(
            self.get(casepref.meta_key("folder_columns")))

    @_writes
    def set_folder_columns(self, columns):
        columns = casepref.clean_folder_columns(columns)
        key = casepref.meta_key("folder_columns")
        if columns is None:
            self.db.execute("DELETE FROM meta WHERE key=?", (key,))
        else:
            self._set(key, json.dumps(columns))
        self.db.commit()
        return columns

    def pulse(self):
        row = self.db.execute(
            "SELECT examiner FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        return {
            "bookmarks": self.db.execute(
                "SELECT COUNT(*) c FROM bookmarks").fetchone()["c"],
            "tags": self.db.execute(
                "SELECT COUNT(*) c FROM tagged_items").fetchone()["c"],
            # New notes only: an edit is a new version, not a new item.
            "notes": self.db.execute(
                "SELECT COUNT(*) c FROM case_notes WHERE replaces IS NULL")
                .fetchone()["c"],
            # Changes with every add, edit and withdrawal, so another
            # examiner's view refreshes for all three.
            "notes_rev": "%d:%d:%d" % tuple(self.db.execute(
                "SELECT COUNT(*), COUNT(retracted_at), COALESCE(MAX(id), 0) "
                "FROM case_notes").fetchone()),
            "audit": self.db.execute(
                "SELECT COUNT(*) c FROM audit").fetchone()["c"],
            "latest": row["examiner"] if row else None,
        }

    def summary(self):
        return {"name": self.get("name"), "created_at": self.get("created_at"),
                "created_by": self.get("created_by"), "path": self.path,
                "examiner": self.examiner,
                "evidence": [dict(r, verification=self._verification(r))
                             for r in self.db.execute(
                                 "SELECT * FROM evidence ORDER BY id")],
                "bookmark_count": self.db.execute(
                    "SELECT COUNT(*) c FROM bookmarks").fetchone()["c"],
                "tagged_count": self.db.execute(
                    "SELECT COUNT(*) c FROM tagged_items").fetchone()["c"],
                "audit_entries": self.db.execute(
                    "SELECT COUNT(*) c FROM audit").fetchone()["c"]}

    EVIDENCE_TABLES = ("bookmarks", "tagged_items", "saved_searches",
                       "file_hashes", "artefacts", "attack_tags",
                       "type_mismatches", "report_rows")

    def evidence_holdings(self, evidence_id):
        out = {}
        for table in self.EVIDENCE_TABLES:
            try:
                n = self.db.execute(
                    "SELECT COUNT(*) c FROM %s WHERE evidence_id=?" % table,
                    (evidence_id,)).fetchone()["c"]
            except sqlite3.Error:
                continue
            if n:
                out[table] = n
        try:
            n = self.index.execute(
                "SELECT COUNT(*) c FROM %s WHERE evidence=?"
                % self.index_documents(), (str(evidence_id),)).fetchone()["c"]
            if n:
                out["content_index"] = n
        except sqlite3.Error:
            pass
        return out

    @_writes
    def remove_evidence(self, evidence_id):
        row = self.db.execute("SELECT * FROM evidence WHERE id=?",
                              (evidence_id,)).fetchone()
        if row is None:
            return None
        holdings = self.evidence_holdings(evidence_id)
        self.log("evidence.remove", {
            "evidence_id": int(evidence_id), "path": row["path"],
            "label": row["label"], "removed": holdings,
            "note": _t("casedb.evidence_removed_note"),
        })
        for table in self.EVIDENCE_TABLES:
            try:
                self.db.execute("DELETE FROM %s WHERE evidence_id=?" % table,
                                (evidence_id,))
            except sqlite3.Error:
                continue
        self.db.execute("DELETE FROM list_reads WHERE evidence_id=?",
                        (evidence_id,))
        try:
            self.index_remove("evidence=?", (str(evidence_id),))
        except sqlite3.Error:
            pass
        for kind in ("damage", "failed"):
            prefix = "%s:%d:" % (kind, int(evidence_id))
            self.db.execute("DELETE FROM meta WHERE substr(key, 1, ?) = ?",
                            (len(prefix), prefix))
        self.db.execute("DELETE FROM evidence WHERE id=?", (evidence_id,))
        self.db.commit()
        return {"path": row["path"], "label": row["label"],
                "removed": holdings}

    # The chain's last entry, "<seq>:<hash>", kept in meta and written in
    # the same transaction as the entry. Each new entry chains from it, not
    # from whatever row happens to be last, so entries cut from the end of
    # the log still show as a break once more are written after them.
    AUDIT_HEAD = "audit_head"

    # Which exhibit is being worked on, asked for by log(). Set by whoever
    # holds the exhibits; a case on its own has none.
    exhibit = None

    # What is done to one exhibit. Its entry says which: the places in it
    # mean nothing without that once a case has two.
    _OF_AN_EXHIBIT = ("export.", "search.run", "search.files", "hash.run",
                      "hash.failed", "carve.", "usn.", "logfile.", "volume.",
                      "index.build", "index.clear", "wallets.", "plugin.", "preview.",
                      "journal.", "deleted.")
    _NAMES_ONE = ("evidence_id", "evidence", "from_evidence", "all_evidence")

    def _with_exhibit(self, action, detail):
        if self.exhibit is None or not action.startswith(self._OF_AN_EXHIBIT) \
                or not isinstance(detail, dict) \
                or any(k in detail for k in self._NAMES_ONE) \
                or action in ("export.manifest", "plugin.export"):
            return detail
        found = self.exhibit()
        return detail if found is None else dict(detail, evidence_id=found)

    def log(self, action, detail=None):
        detail = self._with_exhibit(action, detail)
        with _case_lock(self.path):
            # The in-process lock does not reach another Strata on the same
            # case folder; SQLite's write lock does. Taking it before reading
            # the head means two processes cannot both chain from one entry.
            if self.db.in_transaction:
                self.db.commit()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                head = self.get(self.AUDIT_HEAD)
                if head:
                    prev = head.partition(":")[2]
                else:
                    row = self.db.execute("SELECT hash FROM audit ORDER BY "
                                          "seq DESC LIMIT 1").fetchone()
                    prev = row["hash"] if row else ""
                at = utcnow()
                payload = json.dumps(detail or {}, sort_keys=True, default=str)
                h = hashlib.sha256(
                    ("%s|%s|%s|%s|%s" % (prev, at, self.examiner, action,
                                         payload)).encode("utf-8")).hexdigest()
                cur = self.db.execute(
                    "INSERT INTO audit (at, examiner, action, detail, "
                    "prev_hash, hash) VALUES (?,?,?,?,?,?)",
                    (at, self.examiner, action, payload, prev, h))
                self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)",
                                (self.AUDIT_HEAD,
                                 "%d:%s" % (cur.lastrowid, h)))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
            return h

    def audit(self, limit=500):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,))]

    def audit_count(self):
        return self.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]

    def verify_audit(self):
        """Whether every entry hashes to what it records and chains from the
        one before, and the log still ends at the entry the case last wrote.
        The chain is not keyed: it shows alteration, deletion and truncation
        by anyone who does not also recompute every later hash and the
        recorded head; it cannot rule that out."""
        prev = ""
        last = None
        for r in self.db.execute("SELECT * FROM audit ORDER BY seq"):
            h = hashlib.sha256(
                ("%s|%s|%s|%s|%s" % (prev, r["at"], r["examiner"], r["action"],
                                     r["detail"])).encode("utf-8")).hexdigest()
            if h != r["hash"] or r["prev_hash"] != prev:
                return {"intact": False, "broken_at": r["seq"]}
            prev = r["hash"]
            last = r["seq"]
        head = self.get(self.AUDIT_HEAD)
        if head:
            seq, _, want = head.partition(":")
            try:
                seq = int(seq)
            except ValueError:
                seq = None
            if seq is None or last is None or last < seq or \
                    (last == seq and want != prev):
                return {"intact": False,
                        "broken_at": (last or 0) + 1,
                        "detail": ("The log ends at entry %s, but the last "
                                   "entry the case recorded writing is %s: "
                                   "entries have been removed from the end."
                                   % (last if last is not None else "none",
                                      seq))}
            if last > seq:
                return {"intact": False, "broken_at": seq + 1,
                        "detail": ("Entries after %d were not written by "
                                   "Strata: the case records %d as its last."
                                   % (seq, seq))}
        return {"intact": True, "broken_at": None}

    @_writes
    def add_evidence(self, path, info, label=None, parents=None,
                     definition=None):
        parents = [str(p) for p in (parents or [])]
        blob = json.dumps(parents) if parents else None
        row = self.db.execute("SELECT id, parents, label FROM evidence "
                              "WHERE path=?", (path,)).fetchone()
        if row:
            apart = self._label_apart(path, row["label"], row["id"])
            if apart != row["label"]:
                self.db.execute("UPDATE evidence SET label=? WHERE id=?",
                                (apart, row["id"]))
                self.db.commit()
                self.log("evidence.label", {"evidence_id": row["id"],
                                            "was": row["label"],
                                            "label": apart})
            if blob and not row["parents"]:
                # Added before the chain was recorded.
                self.db.execute("UPDATE evidence SET parents=? WHERE id=?",
                                (blob, row["id"]))
                self.db.commit()
                self.log("evidence.parents", {"evidence_id": row["id"],
                                              "parents": parents})
            return row["id"]
        kind = (info.get("kind") or "file") if info.get("logical") else "image"
        if definition is not None:
            kind = "raid"
        cur = self.db.execute(
            "INSERT INTO evidence (path,label,format,size,stored_md5,stored_sha1,"
            "kind,added_at,parents,definition) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (path, self._label_apart(path, label or os.path.basename(path)),
             info.get("format"),
             info.get("size"), info.get("stored_md5"), info.get("stored_sha1"),
             kind, utcnow(), blob,
             json.dumps(definition, sort_keys=True)
             if definition is not None else None))
        self.db.commit()
        self.log("evidence.add", {"path": path, "size": info.get("size"),
                                  "stored_md5": info.get("stored_md5"),
                                  "parents": parents or None,
                                  "raid": definition})
        return cur.lastrowid

    def _label_apart(self, path, label, evidence_id=None):
        """The label to show for an exhibit: its own, or with the folders it
        lies in where an exhibit added earlier has that label. Two disks that
        are both called image.E01 could not be told apart in any list."""
        q, args = "SELECT label FROM evidence", ()
        if evidence_id is not None:
            q, args = q + " WHERE id<?", (evidence_id,)
        taken = {r["label"] for r in self.db.execute(q, args)}
        out, folder = label, os.path.dirname(str(path))
        while out in taken:
            up, name = os.path.split(folder)
            if not name:
                n = 2
                while "%s (%d)" % (label, n) in taken:
                    n += 1
                return "%s (%d)" % (label, n)
            out, folder = name + "/" + out, up
        return out

    def evidence_label(self, evidence_id):
        row = self.db.execute("SELECT label FROM evidence WHERE id=?",
                              (evidence_id,)).fetchone()
        return row["label"] if row else None

    @staticmethod
    def _chain_of(path, parents_blob):
        chain = {os.path.realpath(path)}
        try:
            chain.update(os.path.realpath(p)
                         for p in json.loads(parents_blob or "[]"))
        except (TypeError, ValueError):
            pass
        return chain

    def related_evidence(self, path, parents=()):
        """Ids of exhibits that share a disk with this one: its parents, its
        children, and its siblings (other children of the same parent).
        They are different states of one volume, not re-acquisitions of it."""
        mine = self._chain_of(path, json.dumps(list(parents)))
        related = set()
        for row in self.db.execute("SELECT id, path, parents FROM evidence"):
            if os.path.realpath(row["path"]) == os.path.realpath(path):
                continue
            if mine & self._chain_of(row["path"], row["parents"]):
                related.add(row["id"])
        return related

    def evidence_definition(self, path):
        """The RAID definition stored for an exhibit, or None."""
        row = self.db.execute("SELECT definition FROM evidence WHERE path=?",
                              (path,)).fetchone()
        try:
            got = json.loads(row["definition"]) if row and row["definition"] \
                else None
        except ValueError:
            return None
        return got if isinstance(got, dict) else None

    def evidence_kind(self, path):
        row = self.db.execute("SELECT * FROM evidence WHERE path=?",
                              (path,)).fetchone()
        if row is None:
            return None
        kind = row["kind"] if "kind" in row.keys() else None
        return kind or infer_kind(row["path"], row["format"])

    @_writes
    def save_type_scan(self, evidence_id, part, result):
        self.db.execute(
            "DELETE FROM type_mismatches WHERE evidence_id=? AND part=?",
            (evidence_id, part))
        rows = [(evidence_id, part, str(m.get("node")), m.get("path"),
                 m.get("name"), m.get("size"), int(bool(m.get("deleted"))),
                 m.get("modified"), m.get("extension"),
                 m.get("extension_says"), m.get("detected"),
                 m.get("content_is"), m.get("severity"), m.get("why"),
                 utcnow())
                for m in result.get("mismatches") or []]
        self.db.executemany(
            "INSERT OR REPLACE INTO type_mismatches (evidence_id,part,node,"
            "path,name,size,deleted,modified,extension,extension_says,"
            "detected,content_is,severity,why,found_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        self._set("typescan_%d_%d" % (evidence_id, part),
                  json.dumps({"checked": result.get("checked"),
                              "census": result.get("census"),
                              "at": utcnow()}))
        self.db.commit()
        self.log("filetype.scan", {"evidence_id": evidence_id, "part": part,
                                   "checked": result.get("checked"),
                                   "mismatches": len(rows)})
        return len(rows)

    def type_mismatches(self, evidence_id=None):
        sql = "SELECT * FROM type_mismatches"
        args = ()
        if evidence_id is not None:
            sql += " WHERE evidence_id=?"
            args = (evidence_id,)
        sql += " ORDER BY CASE severity WHEN 'high' THEN 0 ELSE 1 END, path"
        return [dict(r) for r in self.db.execute(sql, args)]

    def type_scan_summary(self):
        out = {}
        for r in self.db.execute(
                "SELECT key, value FROM meta WHERE key LIKE 'typescan_%'"):
            try:
                _, ev, part = r["key"].split("_")
                out["%s:%s" % (ev, part)] = json.loads(r["value"])
            except (ValueError, TypeError):
                continue
        return out

    @_writes
    def record_verification(self, evidence_id, result):
        self.db.execute(
            "UPDATE evidence SET verified_md5=?, verified_sha1=?, "
            "verified_at=?, verification=? WHERE id=?",
            (result.get("computed_md5"), result.get("computed_sha1"),
             utcnow(), json.dumps(verdict_mod.to_keep(result), default=str),
             evidence_id))
        self.db.commit()
        self.log("evidence.verify", {"evidence_id": evidence_id, **result})

    NOTE_MAX = 20000

    def _note_body(self, body):
        body = (body or "").strip()
        if not body:
            raise ValueError(_t("casedb.note_empty"))
        if len(body) > self.NOTE_MAX:
            # Refused rather than cut: a note that silently lost its end
            # would be on the record as something its writer never wrote.
            raise ValueError(_t("casedb.note_too_long") % self.NOTE_MAX)
        return body

    @contextlib.contextmanager
    def _write_lock(self):
        """SQLite's write lock for a check-then-write: the in-process lock
        does not reach another Strata on the same case folder."""
        if self.db.in_transaction:
            self.db.commit()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.rollback()
            raise
        self.db.commit()

    # -- structure templates ------------------------------------------------

    def _template_row(self, r):
        out = {"id": r["id"], "name": r["name"], "examiner": r["examiner"],
               "created_at": r["created_at"], "updated_at": r["updated_at"],
               "revision": r["revision"]}
        try:
            from . import structure
            body = structure.validate_template(json.loads(r["body"]))
            out["description"] = body["description"]
            out["fields"] = body["fields"]
        except (ValueError, TypeError) as exc:
            # Kept and listed so it can be seen and deleted, but never applied.
            out.update(description="", fields=[], damaged=str(exc))
        return out

    def templates(self):
        return [self._template_row(r) for r in self.db.execute(
            "SELECT * FROM structure_templates ORDER BY name COLLATE NOCASE")]

    def template(self, tid):
        r = self.db.execute("SELECT * FROM structure_templates WHERE id=?",
                            (tid,)).fetchone()
        return self._template_row(r) if r else None

    @_writes
    def save_template(self, template, tid=None, revision=None):
        """A new template (tid None) or a new save of an existing one.
        Returns the stored template, or None if `tid` is gone or has been
        saved by someone else since `revision` was read -- checked under the
        database's write lock, so that holds across processes too. Raises
        ValueError for a template that does not validate or a name already
        in use."""
        from . import structure
        body = structure.validate_template(template)
        blob = json.dumps(body, sort_keys=True)
        now = utcnow()
        try:
            with self._write_lock():
                if tid is None:
                    cur = self.db.execute(
                        "INSERT INTO structure_templates (name, body, "
                        "examiner, created_at, updated_at) VALUES (?,?,?,?,?)",
                        (body["name"], blob, self.examiner, now, now))
                    tid, action = cur.lastrowid, "template.add"
                else:
                    cur = self.db.execute(
                        "UPDATE structure_templates SET name=?, body=?, "
                        "examiner=?, updated_at=?, revision=revision+1 "
                        "WHERE id=? AND revision=?",
                        (body["name"], blob, self.examiner, now, tid,
                         revision))
                    if cur.rowcount != 1:
                        return None
                    action = "template.edit"
        except sqlite3.IntegrityError:
            raise ValueError(_t("template.name_in_use") % body["name"])
        saved = self.template(tid)
        self.log(action, {"id": tid, "name": body["name"],
                          "revision": saved["revision"], "template": body})
        return saved

    @_writes
    def delete_template(self, tid, revision):
        """Deletes a template if it is still at `revision`; False otherwise.
        What was deleted is kept whole in the audit log."""
        with self._write_lock():
            row = self.db.execute(
                "SELECT * FROM structure_templates WHERE id=? AND revision=?",
                (tid, revision)).fetchone()
            if row is None:
                return False
            self.db.execute("DELETE FROM structure_templates WHERE id=?",
                            (tid,))
        try:
            kept = json.loads(row["body"])
        except ValueError:
            # A damaged row is still recorded whole, as the text it held.
            kept = row["body"]
        self.log("template.delete", {"id": tid, "name": row["name"],
                                     "revision": row["revision"],
                                     "template": kept})
        return True

    @_writes
    def add_note(self, body):
        body = self._note_body(body)
        cur = self.db.execute(
            "INSERT INTO case_notes (at, examiner, body) VALUES (?,?,?)",
            (utcnow(), self.examiner, body))
        self.db.commit()
        self.log("note.add", {"id": cur.lastrowid, "body": body})
        return cur.lastrowid

    def _current_note(self, nid):
        row = self.db.execute("SELECT * FROM case_notes WHERE id=?",
                              (nid,)).fetchone()
        if not row or row["retracted_at"]:
            return None
        newer = self.db.execute("SELECT 1 FROM case_notes WHERE replaces=?",
                                (nid,)).fetchone()
        return None if newer else row

    @_writes
    def edit_note(self, nid, body):
        """A new version of a note, by whoever is editing it; the version it
        replaces is kept. Only the current version of a live note can be
        edited, so two examiners editing at once cannot both win -- checked
        and written under the database's write lock, so that holds across
        processes too."""
        body = self._note_body(body)
        with self._write_lock():
            old = self._current_note(nid)
            if old is None:
                return None
            if old["body"] == body:
                return nid
            cur = self.db.execute(
                "INSERT INTO case_notes (at, examiner, body, replaces) "
                "VALUES (?,?,?,?)", (utcnow(), self.examiner, body, nid))
        self.log("note.edit", {"id": cur.lastrowid, "replaces": nid,
                               "body": body})
        return cur.lastrowid

    @_writes
    def retract_note(self, nid):
        with self._write_lock():
            if self._current_note(nid) is None:
                return False
            self.db.execute(
                "UPDATE case_notes SET retracted_at=?, retracted_by=? "
                "WHERE id=?", (utcnow(), self.examiner, nid))
        self.log("note.retract", {"id": nid})
        return True

    def notes(self, include_retracted=False):
        """Current notes, newest first, each with its earlier versions
        (oldest first) under "history". The first version's writer is the
        note's author; each version names who wrote it."""
        rows = [dict(r) for r in self.db.execute(
            "SELECT * FROM case_notes ORDER BY id")]
        by_id = {r["id"]: r for r in rows}
        replaced = {r["replaces"] for r in rows if r["replaces"]}
        out = []
        for r in rows:
            if r["id"] in replaced:
                continue
            if r["retracted_at"] and not include_retracted:
                continue
            chain = []
            prev = r["replaces"]
            while prev and prev in by_id and len(chain) < 1000:
                chain.append(by_id[prev])
                prev = by_id[prev]["replaces"]
            chain.reverse()
            note = dict(r)
            note["history"] = chain
            note["author"] = (chain[0] if chain else r)["examiner"]
            note["created_at"] = (chain[0] if chain else r)["at"]
            out.append(note)
        out.sort(key=lambda n: n["created_at"], reverse=True)
        return out

    @_writes
    def add_bookmark(self, evidence_id, offset, length=1, label="", note="",
                     tags=None, source="", category="", colour="",
                     in_report=True, frame="media", part=None, node=None,
                     stream=None, mark_in=None, snap=None, snap_name=None):
        frame = frame if frame in ("file", "volume") else "media"
        cur = self.db.execute(
            "INSERT INTO bookmarks (evidence_id,offset,length,label,note,tags,"
            "source,category,colour,in_report,frame,part,node,stream,"
            "mark_in,created_at,examiner,snap,snap_name) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (evidence_id, offset, length, label, note,
             ",".join(tags or []), source, category or "", colour or "",
             int(bool(in_report)), frame, part,
             None if node is None else str(node), stream or None,
             mark_in or None, utcnow(), self.examiner,
             None if snap is None else str(snap), snap_name))
        self.db.commit()
        self.log("bookmark.add", {"evidence_id": evidence_id, "offset": offset,
                                  "length": length, "label": label,
                                  "category": category or None,
                                  "frame": frame, "part": part,
                                  "node": None if node is None else str(node),
                                  "in_file": mark_in or None,
                                  "snap": snap_name,
                                  "in_report": bool(in_report)})
        return cur.lastrowid

    @_writes
    def update_bookmark(self, bid, **fields):
        allowed = ("label", "note", "category", "colour", "in_report")
        sets, vals = [], []
        for k in allowed:
            if k in fields:
                sets.append("%s=?" % k)
                vals.append(int(bool(fields[k])) if k == "in_report"
                            else (fields[k] or ""))
        if not sets:
            return False
        row = self.db.execute("SELECT * FROM bookmarks WHERE id=?",
                              (bid,)).fetchone()
        if not row:
            return False
        vals.append(bid)
        self.db.execute("UPDATE bookmarks SET %s WHERE id=?" % ",".join(sets),
                        vals)
        self.db.commit()
        self.log("bookmark.update", {
            "id": bid, "evidence_id": row["evidence_id"],
            "offset": row["offset"],
            "changed": {k: fields[k] for k in allowed if k in fields}})
        return True

    def bookmarks(self, evidence_id=None):
        if evidence_id is None:
            rows = self.db.execute("SELECT * FROM bookmarks ORDER BY offset")
        else:
            rows = self.db.execute(
                "SELECT * FROM bookmarks WHERE evidence_id=? ORDER BY offset",
                (evidence_id,))
        out = []
        for r in rows:
            d = dict(r)
            d["tags"] = [t for t in (d["tags"] or "").split(",") if t]
            d["in_report"] = bool(d.get("in_report", 1))
            out.append(d)
        return out

    @_writes
    def remove_bookmark(self, bid):
        r = self.db.execute("SELECT * FROM bookmarks WHERE id=?", (bid,)).fetchone()
        if not r:
            return False
        self.db.execute("DELETE FROM bookmarks WHERE id=?", (bid,))
        self.db.commit()
        self.log("bookmark.remove", {"id": bid,
                                     "evidence_id": r["evidence_id"],
                                     "offset": r["offset"],
                                     "label": r["label"]})
        return True

    @_writes
    def tag_item(self, evidence_id, item, tag, note="", part=0, snap=None,
                 snap_name=None, came_from=None):
        node = str(node_key(item))
        if snap is not None:
            # The same file in a snapshot is an item of its own.
            node = "%s@snapshot:%s" % (node, snap)
        cur = self.db.execute(
            "INSERT INTO tagged_items (evidence_id,part,node,path,name,size,"
            "is_dir,deleted,tag,note,created_at,examiner,modified,accessed,"
            "file_created,contiguous,snap,snap_name,came_from) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(evidence_id,part,node,tag) DO UPDATE SET note=excluded.note",
            (evidence_id, part, node, item.get("path"), item.get("name"),
             item.get("size"), int(bool(item.get("is_dir"))),
             int(bool(item.get("deleted"))), tag, note, utcnow(), self.examiner,
             item.get("modified"), item.get("accessed"), item.get("created"),
             int(bool(item.get("contiguous")))
             if item.get("contiguous") is not None else None,
             None if snap is None else str(snap), snap_name, came_from))
        self.db.commit()
        self.log("item.tag", {"evidence_id": evidence_id, "part": part,
                              "path": item.get("path"), "name": item.get("name"),
                              "tag": tag, "node": node, "snap": snap_name})
        return cur.lastrowid

    @_writes
    def untag_item(self, item_id):
        r = self.db.execute("SELECT * FROM tagged_items WHERE id=?",
                            (item_id,)).fetchone()
        if not r:
            return False
        self.db.execute("DELETE FROM tagged_items WHERE id=?", (item_id,))
        self.db.commit()
        self.log("item.untag", {"id": item_id,
                                "evidence_id": r["evidence_id"], "path": r["path"], "tag": r["tag"]})
        return True

    def tagged(self, evidence_id=None, tag=None):
        q = "SELECT * FROM tagged_items"
        where, args = [], []
        if evidence_id is not None:
            where.append("evidence_id=?")
            args.append(evidence_id)
        if tag:
            where.append("tag=?")
            args.append(tag)
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY tag, name"
        return [dict(r) for r in self.db.execute(q, args)]

    def tag_counts(self, evidence_id=None):
        where, args = ("", ()) if evidence_id is None else (
            " WHERE evidence_id=?", (evidence_id,))
        return {r["tag"]: r["n"] for r in self.db.execute(
            "SELECT tag, COUNT(*) n FROM tagged_items%s "
            "GROUP BY tag ORDER BY tag" % where, args)}

    def elsewhere(self, table, evidence_id):
        """How many rows of `table` are about other exhibits than this one, as
        {evidence id: count}, for a list of one exhibit to say so."""
        assert table in ("bookmarks", "tagged_items", "attack_tags")
        return {r["evidence_id"]: r["n"] for r in self.db.execute(
            "SELECT evidence_id, COUNT(*) n FROM %s WHERE evidence_id<>? "
            "GROUP BY evidence_id ORDER BY evidence_id" % table,
            (evidence_id,))}

    @_writes
    def register_volumes(self, evidence_id, identities):
        """Record the volume identities of one evidence item, replacing any
        earlier record for it (an image may be re-opened after re-imaging)."""
        self.db.execute("DELETE FROM volume_identity WHERE evidence_id=?",
                        (evidence_id,))
        for ident in identities:
            self.db.execute(
                "INSERT INTO volume_identity (evidence_id, part, key) "
                "VALUES (?,?,?)",
                (evidence_id, ident["part"], ident["key"]))
        self.db.commit()

    @_writes
    def reassociate_tags(self, evidence_id, identities, skip=()):
        """Move tags of previously seen volumes onto this acquisition.

        For each identity key of the incoming evidence, if exactly one other
        evidence item held that key, its tagged rows move here (same volume
        means same filesystem layout, so node values travel as-is).  Zero or
        several candidates is reported, never guessed.  Returns the counts
        and logs audit action "tags.reassociated". Exhibits in `skip` (a
        disk's parents and siblings) are never a source: they share the
        volume because they are states of it, not earlier copies.
        """
        counts = {"remapped": 0, "duplicates_dropped": 0, "ambiguous": 0,
                  "unchanged": 0}
        ambiguous_details = []
        for ident in identities:
            part = ident["part"]
            key = ident["key"]
            moved_from = self.db.execute(
                "SELECT DISTINCT evidence_id, part FROM volume_identity "
                "WHERE key=? AND NOT (evidence_id=? AND part=?)",
                (key, evidence_id, part)).fetchall()
            moved_from = [r for r in moved_from if r[0] not in skip]
            if len(moved_from) == 1:
                src_ev, src_part = moved_from[0]
                rows = self.db.execute(
                    "SELECT id, node, tag FROM tagged_items "
                    "WHERE evidence_id=? AND part=?",
                    (src_ev, src_part)).fetchall()
                if not rows:
                    # The volume's tags were already moved or never existed;
                    # fold the identity silently and count nothing.
                    self.db.execute(
                        "DELETE FROM volume_identity "
                        "WHERE evidence_id=? AND part=?",
                        (src_ev, src_part))
                    continue
                for row in rows:
                    clash = self.db.execute(
                        "SELECT id FROM tagged_items "
                        "WHERE evidence_id=? AND part=? AND node=? AND tag=?",
                        (evidence_id, part, row["node"],
                         row["tag"])).fetchone()
                    if clash:
                        # Both copies were tagged before identity tracking
                        # existed; the target's row is what the examiner
                        # currently sees, so it stands.
                        self.db.execute("DELETE FROM tagged_items WHERE id=?",
                                        (row["id"],))
                        counts["duplicates_dropped"] += 1
                    else:
                        self.db.execute(
                            "UPDATE tagged_items SET evidence_id=?, part=? "
                            "WHERE id=?",
                            (evidence_id, part, row["id"]))
                        counts["remapped"] += 1
                # The source's identity has been subsumed; leaving it would
                # make a later third acquisition ambiguous between the empty
                # source and the real target.
                self.db.execute(
                    "DELETE FROM volume_identity "
                    "WHERE evidence_id=? AND part=?", (src_ev, src_part))
            elif not moved_from:
                counts["unchanged"] += 1
            else:
                counts["ambiguous"] += 1
                ambiguous_details.append(
                    {"key": key, "candidates": [list(r) for r in moved_from]})
        self.db.commit()
        detail = dict(evidence_id=evidence_id, **counts)
        detail["ambiguous_details"] = ambiguous_details or None
        self.log("tags.reassociated", detail)
        return dict(counts, ambiguous_details=ambiguous_details)

    @_writes
    def save_search(self, evidence_id, name, query, hits, part=None,
                    summary=None):
        cur = self.db.execute(
            "INSERT INTO saved_searches (evidence_id,name,query,part,hit_count,"
            "created_at,examiner,summary) VALUES (?,?,?,?,?,?,?,?)",
            (evidence_id, name, json.dumps(query, default=str), part,
             len(hits), utcnow(), self.examiner, summary))
        sid = cur.lastrowid
        self.db.executemany(
            "INSERT INTO search_hits (search_id,name,path,node,size,is_dir,"
            "deleted,where_found,term,context,file_offset,encoding,modified,"
            "evidence_id,part,snap,snap_name,kind,raw,offset,more_in_file,"
            "came_from) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(sid, h.get("name"), h.get("path"),
              str(node_key(h.get("entry") or h)),
              h.get("size"), int(bool(h.get("is_dir"))),
              int(bool(h.get("deleted"))), h.get("where"), h.get("term"),
              h.get("context"), h.get("file_offset"), h.get("encoding"),
              h.get("modified"),
              h.get("evidence") if h.get("evidence") is not None
              else evidence_id,
              h.get("part") if h.get("part") is not None else part,
              None if h.get("snap") is None else str(h["snap"]),
              h.get("snap_name"), h.get("kind"),
              int(bool(h.get("raw"))), h.get("offset"),
              h.get("more_in_file"), h.get("came_from")) for h in hits])
        self.db.commit()
        self.log("search.save", {"evidence_id": evidence_id, "part": part,
                                 "name": name, "hits": len(hits),
                                 "query": query})
        return sid

    def searches(self):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM saved_searches ORDER BY created_at DESC")]

    def search_hits(self, search_id):
        row = self.db.execute("SELECT * FROM saved_searches WHERE id=?",
                              (search_id,)).fetchone()
        if not row:
            return None
        out = dict(row)
        out["query"] = json.loads(out["query"] or "{}")
        out["hits"] = [dict(r) for r in self.db.execute(
            "SELECT * FROM search_hits WHERE search_id=? ORDER BY id",
            (search_id,))]
        return out

    @_writes
    def delete_search(self, search_id):
        row = self.db.execute("SELECT name FROM saved_searches WHERE id=?",
                              (search_id,)).fetchone()
        if not row:
            return False
        self.db.execute("DELETE FROM search_hits WHERE search_id=?", (search_id,))
        self.db.execute("DELETE FROM saved_searches WHERE id=?", (search_id,))
        self.db.commit()
        self.log("search.delete", {"id": search_id, "name": row["name"]})
        return True

    @_writes
    def record_hashes(self, evidence_id, rows, part=0):
        # What an older version kept by the first cluster alone can be a mix
        # of two files (FAT, exFAT).
        self.db.executemany(
            "DELETE FROM file_hashes WHERE evidence_id=? AND part=? AND node=?",
            {(evidence_id, part, handle_of(r["node"])) for r in rows
             if "@" in (r["node"] or "")})
        self.db.executemany(
            "INSERT INTO file_hashes (evidence_id,part,node,path,name,size,"
            "deleted,md5,sha1,sha256,fuzzy,read_bytes,came_from,"
            "computed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(evidence_id,part,node) DO UPDATE SET "
            "size=excluded.size, md5=excluded.md5, sha1=excluded.sha1, sha256=excluded.sha256, "
            "fuzzy=excluded.fuzzy, "
            "read_bytes=excluded.read_bytes, came_from=excluded.came_from, "
            "computed_at=excluded.computed_at",
            [(evidence_id, part, r["node"], r.get("path"), r.get("name"),
              r.get("size"), int(bool(r.get("deleted"))), r.get("md5"),
              r.get("sha1"), r.get("sha256"), r.get("fuzzy"), r.get("read"),
              r.get("came_from"), utcnow())
             for r in rows])
        self.db.commit()
        return len(rows)

    @_writes
    def save_artefact(self, evidence_id, part, kind, payload, ran_at=None):
        blob = json.dumps(payload, separators=(",", ":"), default=str)
        if len(blob) > ARTEFACT_MAX_BYTES:
            self.log("artefact.too_large", {
                "evidence_id": evidence_id,
                "kind": kind, "part": part, "bytes": len(blob),
                "limit": ARTEFACT_MAX_BYTES,
                "reason": _t("casedb.artefact_too_large_reason")})
            self.db.commit()
            return 0
        self.db.execute(
            "INSERT INTO artefacts (evidence_id,part,kind,parser_version,"
            "ran_at,examiner,bytes,payload) VALUES (?,?,?,?,?,?,?,?) "
            "ON CONFLICT(evidence_id,part,kind) DO UPDATE SET "
            "parser_version=excluded.parser_version, ran_at=excluded.ran_at, "
            "examiner=excluded.examiner, bytes=excluded.bytes, "
            "payload=excluded.payload",
            (evidence_id, part, kind, ARTEFACT_VERSION.get(kind, 1),
             ran_at or utcnow(), self.examiner, len(blob), blob))
        self.log("artefact.saved", {"evidence_id": evidence_id,
                                    "kind": kind, "part": part,
                                    "bytes": len(blob)})
        self.db.commit()
        return len(blob)

    @_writes
    def artefacts(self, evidence_id):
        out, stale = {}, []
        for r in self.db.execute(
                "SELECT * FROM artefacts WHERE evidence_id=?", (evidence_id,)):
            want = ARTEFACT_VERSION.get(r["kind"], 1)
            if r["parser_version"] != want:
                stale.append({"kind": r["kind"], "part": r["part"],
                              "was": r["parser_version"], "now": want})
                continue
            try:
                payload = json.loads(r["payload"])
            except ValueError:
                stale.append({"kind": r["kind"], "part": r["part"],
                              "was": "unreadable", "now": want})
                continue
            out["%s:%s" % (r["kind"], r["part"])] = {
                "kind": r["kind"], "part": r["part"], "ran_at": r["ran_at"],
                "examiner": r["examiner"], "bytes": r["bytes"],
                "payload": payload}
        if stale:
            self.db.executemany(
                "DELETE FROM artefacts WHERE evidence_id=? AND part=? AND kind=?",
                [(evidence_id, x["part"], x["kind"]) for x in stale])
            self.log("artefact.reset", {
                "dropped": stale,
                "reason": _t("casedb.artefact_reset_reason")})
            self.db.commit()
        return {"items": out, "dropped": stale}

    def artefact(self, evidence_id, part, kind):
        """One result kept by this version of its reader, or None."""
        r = self.db.execute(
            "SELECT * FROM artefacts WHERE evidence_id=? AND part=? AND "
            "kind=? AND parser_version=?",
            (evidence_id, part, kind,
             ARTEFACT_VERSION.get(kind, 1))).fetchone()
        try:
            return dict(r, payload=json.loads(r["payload"])) if r else None
        except ValueError:
            return None

    def artefacts_kept(self, evidence_id, part):
        """[(kind, when it was read)] of one volume, without the results."""
        return [(r["kind"], r["ran_at"]) for r in self.db.execute(
                "SELECT kind, ran_at, parser_version FROM artefacts "
                "WHERE evidence_id=? AND part=?", (evidence_id, part))
                if r["parser_version"] == ARTEFACT_VERSION.get(r["kind"], 1)]

    @_writes
    def choose_rows(self, evidence_id, part, kind, read, rows):
        """Put rows of a list in the report. `read` has read_at, read_by,
        rows and notes; `rows` are {section, key, title, source, record,
        cells}. Returns how many were not in it yet."""
        with self.db:
            where = (evidence_id, part, kind, read["read_at"])
            self.db.execute(
                "INSERT OR IGNORE INTO list_reads (evidence_id, part, kind, "
                "read_at, read_by, rows, notes) VALUES (?,?,?,?,?,?,?)",
                where + (read["read_by"], read["rows"],
                         json.dumps(read["notes"])))
            rid = self.db.execute(
                "SELECT id FROM list_reads WHERE evidence_id=? AND part=? "
                "AND kind=? AND read_at=?", where).fetchone()["id"]
            n = 0
            for r in rows:
                n += self.db.execute(
                    "INSERT OR IGNORE INTO report_rows (evidence_id, part, "
                    "kind, section, key, read_id, title, source, record, "
                    "cells, deleted, examiner, chosen_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (evidence_id, part, kind, r["section"], r["key"], rid,
                     r["title"], r["source"], r["record"],
                     json.dumps(r["cells"]),
                     int(bool(r.get("deleted"))), self.examiner,
                     utcnow())).rowcount
        if n:
            self.log("report.rows", {
                "evidence_id": evidence_id, "part": part, "kind": kind,
                "added": n, "records": [
                    [r["source"], r["record"]] for r in rows[:20]]})
        return n

    @_writes
    def drop_rows(self, evidence_id, part, kind, keys=None):
        """Take rows of a list out of the report, or all of them."""
        q = ("DELETE FROM report_rows WHERE evidence_id=? AND part=? "
             "AND kind=?")
        args = (evidence_id, part, kind)
        with self.db:
            if keys is None:
                n = self.db.execute(q, args).rowcount
            else:
                n = sum(self.db.execute(q + " AND key=?",
                                        args + (str(k),)).rowcount
                        for k in keys)
        if n:
            self.log("report.rows", {
                "evidence_id": evidence_id, "part": part, "kind": kind,
                "removed": n})
        return n

    def chosen_rows(self, evidence_id=None, part=None, kind=None):
        """What is in the report from the lists, in the order it is shown."""
        q, args = [], []
        for name, v in (("evidence_id", evidence_id), ("part", part),
                        ("kind", kind)):
            if v is not None:
                q.append("r.%s=?" % name)
                args.append(v)
        return [dict(r, cells=json.loads(r["cells"]),
                     notes=json.loads(r["notes"]))
                for r in self.db.execute(
                    "SELECT r.*, l.read_at, l.read_by, l.rows, l.notes "
                    "FROM report_rows r JOIN list_reads l ON l.id=r.read_id "
                    + ("WHERE " + " AND ".join(q) if q else "")
                    + " ORDER BY r.evidence_id, r.part, r.kind, r.section, "
                    "r.read_id, r.id", args)]

    @_writes
    def save_plugin_run(self, evidence_id, part, plugin, result, started_at):
        """Keep one run, whole, beside the exact code that produced it."""
        detail = {k: v for k, v in result.items() if k != "rows"}
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO plugin_code VALUES (?,?,?,?,?,?,?,?,?)",
                (plugin["sha256"], plugin["id"], plugin["name"],
                 plugin["version"], plugin["author"],
                 json.dumps(plugin["columns"]), plugin["manifest_bytes"],
                 plugin["parser_bytes"], utcnow()))
            run = self.db.execute(
                "INSERT INTO plugin_runs (evidence_id, part, sha256, "
                "started_at, finished_at, examiner, complete, row_count, "
                "file_count, detail) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (evidence_id, part, plugin["sha256"], started_at, utcnow(),
                 self.examiner, 1 if result["complete"] else 0,
                 len(result["rows"]), len(result["files"]),
                 json.dumps(detail))).lastrowid
            self.db.executemany(
                "INSERT INTO plugin_rows (run_id, seq, file, offset, cut, "
                "body) VALUES (?,?,?,?,?,?)",
                ((run, i, r["file"], r.get("offset"), 1 if r.get("cut")
                  else 0, json.dumps(r["values"]))
                 for i, r in enumerate(result["rows"])))
        return run

    _RUN = ("SELECT r.*, c.plugin, c.name, c.version, c.author, c.columns, "
            "(SELECT COUNT(*) FROM plugin_rows w WHERE w.run_id = r.id AND "
            "w.in_report) ticked, e.label evidence FROM plugin_runs r "
            "JOIN plugin_code c ON c.sha256 = r.sha256 "
            "LEFT JOIN evidence e ON e.id = r.evidence_id ")

    @staticmethod
    def _plugin_run(row):
        out = dict(row)
        out["complete"] = bool(out["complete"])
        out["columns"] = json.loads(out["columns"])
        out["detail"] = json.loads(out["detail"])
        return out

    def plugin_runs(self, evidence_id=None):
        """Every run, newest first, without its rows or its list of files."""
        q, args = self._RUN, ()
        if evidence_id is not None:
            q, args = q + "WHERE r.evidence_id=? ", (evidence_id,)
        out = [self._plugin_run(r)
               for r in self.db.execute(q + "ORDER BY r.id DESC", args)]
        for r in out:
            d = r.pop("detail")
            r["problems"] = sum(1 for f in d.get("files") or ()
                                if f.get("error") or "short" in f or any(
                                    "short" in c for c in
                                    f.get("companions") or ()))
        return out

    def plugin_run(self, run_id):
        row = self.db.execute(self._RUN + "WHERE r.id=?",
                              (run_id,)).fetchone()
        return self._plugin_run(row) if row else None

    def plugin_rows(self, run_id, start=0, limit=None, ticked=False):
        out = []
        for r in self.db.execute(
                "SELECT * FROM plugin_rows WHERE run_id=? AND seq>=? "
                + ("AND in_report " if ticked else "")
                + "ORDER BY seq LIMIT ?",
                (run_id, start, -1 if limit is None else limit)):
            out.append({"seq": r["seq"], "file": r["file"],
                        "offset": r["offset"], "cut": bool(r["cut"]),
                        "in_report": bool(r["in_report"]),
                        "values": json.loads(r["body"])})
        return out

    @_writes
    def tick_plugin_rows(self, run_id, seqs, on):
        """Put rows of a run in the report, or take them out. `seqs` is a
        list of row numbers, or None for every row. Returns how many
        changed."""
        on = 1 if on else 0
        q = ("UPDATE plugin_rows SET in_report=? WHERE run_id=? "
             "AND in_report<>?")
        with self.db:
            if seqs is None:
                n = self.db.execute(q, (on, run_id, on)).rowcount
            else:
                n = sum(self.db.execute(q + " AND seq=?",
                                        (on, run_id, on, int(x))).rowcount
                        for x in seqs)
        if n:
            self.log("plugin.report", {"run": run_id, "rows": n,
                                       "in_report": bool(on)})
        return n

    def hashes(self, evidence_id=None, limit=5000):
        q = "SELECT * FROM file_hashes"
        args = []
        if evidence_id is not None:
            q += " WHERE evidence_id=?"
            args.append(evidence_id)
        q += " ORDER BY name LIMIT ?"
        args.append(limit)
        return [dict(r) for r in self.db.execute(q, args)]

    @_writes
    def attack_tag(self, evidence_id, part, target_kind, target_ref, technique,
                   technique_name=None, tactic=None, note="", asserted=True,
                   catalogue=None, target_label=None):
        cur = self.db.execute(
            "INSERT INTO attack_tags (evidence_id,part,target_kind,target_ref,"
            "technique,technique_name,tactic,note,asserted,catalogue,"
            "created_at,examiner,target_label) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(evidence_id,part,target_kind,target_ref,technique) "
            "DO UPDATE SET note=excluded.note, asserted=excluded.asserted, "
            "technique_name=excluded.technique_name, tactic=excluded.tactic",
            (evidence_id, part, target_kind, str(target_ref), technique,
             technique_name, tactic, note, int(bool(asserted)), catalogue,
             utcnow(), self.examiner, target_label))
        self.log("attack.tag", {"evidence_id": evidence_id, "part": part,
                                "technique": technique, "target": target_kind,
                                "ref": str(target_label or target_ref),
                                "asserted": bool(asserted)})
        self.db.commit()
        return cur.lastrowid

    @_writes
    def attack_untag(self, tag_id):
        row = self.db.execute("SELECT * FROM attack_tags WHERE id=?",
                              (tag_id,)).fetchone()
        if not row:
            return False
        self.db.execute("DELETE FROM attack_tags WHERE id=?", (tag_id,))
        self.log("attack.untag", {"technique": row["technique"],
                                  "target": row["target_kind"],
                                  "ref": row["target_label"]
                                  or row["target_ref"]})
        self.db.commit()
        return True

    def attack_tags(self, evidence_id=None, technique=None):
        q = "SELECT * FROM attack_tags"
        where, args = [], []
        if evidence_id is not None:
            where.append("evidence_id=?")
            args.append(evidence_id)
        if technique:
            where.append("technique=?")
            args.append(technique)
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY tactic, technique, created_at"
        return [dict(r) for r in self.db.execute(q, args)]

    def attack_summary(self, evidence_id=None):
        out = {}
        for r in self.attack_tags(evidence_id):
            key = r["technique"]
            e = out.setdefault(key, {
                "technique": key, "technique_name": r["technique_name"],
                "tactic": r["tactic"], "asserted": 0, "proposed": 0})
            e["asserted" if r["asserted"] else "proposed"] += 1
        return sorted(out.values(), key=lambda x: (x["tactic"] or "",
                                                   x["technique"]))

    @_writes
    def set_attack_catalogue(self, techniques, version=None):
        self._set("attack_catalogue", json.dumps(
            {"version": version, "techniques": techniques},
            separators=(",", ":")))
        self.log("attack.catalogue", {"techniques": len(techniques),
                                      "version": version})
        self.db.commit()
        return len(techniques)

    def attack_catalogue(self):
        raw = self.get("attack_catalogue")
        if not raw:
            return None
        try:
            d = json.loads(raw)
        except ValueError:
            return None
        return d.get("techniques") or None, d.get("version")

    def hash_map(self, evidence_id, part):
        return {r["node"]: {"md5": r["md5"], "sha1": r["sha1"],
                            "sha256": r["sha256"], "fuzzy": r["fuzzy"],
                            "path": r["path"], "deleted": bool(r["deleted"])}
                for r in self.db.execute(
                    "SELECT node,path,deleted,md5,sha1,sha256,fuzzy "
                    "FROM file_hashes "
                    "WHERE evidence_id=? AND part=?", (evidence_id, part))
                if r["node"] is not None}

    def hash_for(self, evidence_id, part, entry):
        key = node_key(entry)
        if key is None:
            return None
        rows = [dict(r) for r in self.db.execute(
            "SELECT * FROM file_hashes WHERE evidence_id=? AND part=? "
            "AND (node IN (?,?) OR node GLOB ?)",
            (evidence_id, part, key, handle_of(key),
             handle_of(key) + "@*" if "@" not in key else key))]
        rows.sort(key=lambda r: r["node"] != key)
        return next((r for r in rows if kept_for(r, entry)), None)

    def duplicate_files(self):
        """Files whose SHA-256 was seen under more than one evidence item
        -- only among files a hash run has actually covered, since a
        digest is never computed implicitly here. Largest group first."""
        rows = self.db.execute(
            "SELECT h.* FROM file_hashes h JOIN ("
            " SELECT sha256 FROM file_hashes"
            " WHERE sha256 IS NOT NULL AND sha256 != ''"
            " GROUP BY sha256 HAVING COUNT(DISTINCT evidence_id) > 1"
            ") dup ON h.sha256 = dup.sha256 "
            "ORDER BY h.sha256, h.evidence_id, h.part").fetchall()
        groups = {}
        for r in rows:
            groups.setdefault(r["sha256"], []).append(dict(r))
        out = [{"sha256": k, "items": v} for k, v in groups.items()]
        out.sort(key=lambda g: len(g["items"]), reverse=True)
        return out

    def similar_files(self, threshold=60, limit=500):
        return self.similar_pairs(threshold, limit)[1]

    def similar_pairs(self, threshold=60, limit=500, progress=None):
        """Pairs of files whose fuzzy hashes are alike (score >= threshold),
        across all evidence -- like duplicate_files, this only compares what
        a hash run has already fuzzy-hashed, never hashes anything itself.
        Unlike an exact digest, ssdeep similarity isn't transitive, so
        results are scored pairs rather than groups, and exact duplicates
        (same SHA-256) are left to Find Duplicates rather than repeated here.

        Two hashes only score when they have a piece in common, so only those
        that do are compared: every file against every other would not finish
        on a case of any size. Files with the same hash are compared once.

        Returns how many pairs there are and the best `limit` of them."""
        alike = {}
        for r in self.db.execute("SELECT * FROM file_hashes "
                                 "WHERE fuzzy IS NOT NULL AND fuzzy != ''"):
            alike.setdefault(r["fuzzy"], []).append(dict(r))
        hashes = list(alike)
        holders, parsed = {}, []
        for n, text in enumerate(hashes):
            parsed.append(fuzzyhash.Parsed(text))
            for key in parsed[n].keys:
                holders.setdefault(key, []).append(n)

        best, total = [], 0

        def pair(score, a, b):
            nonlocal total
            if a["sha256"] and a["sha256"] == b["sha256"]:
                return
            total += 1
            if a["id"] > b["id"]:
                a, b = b, a
            one = (score, -a["id"], -b["id"], a, b)
            if limit is None or len(best) < limit:
                heapq.heappush(best, one)
            else:
                heapq.heappushpop(best, one)

        for n, text in enumerate(hashes):
            if progress and not n % 20:
                progress(n / len(hashes))
            others = {x for key in parsed[n].keys
                      for x in holders[key] if x >= n}
            for x in others:
                score = parsed[n].score(parsed[x])
                if score < threshold:
                    continue
                if x == n:
                    for a, b in itertools.combinations(alike[text], 2):
                        pair(score, a, b)
                    continue
                for a in alike[text]:
                    for b in alike[hashes[x]]:
                        pair(score, a, b)
        best.sort(reverse=True)
        return total, [{"score": p[0], "a": p[3], "b": p[4]} for p in best]

    @_writes
    def add_hash_set(self, name, kind, source, digests):
        self.db.execute(
            "INSERT INTO hash_sets (name,kind,source,imported_at,examiner,entries)"
            " VALUES (?,?,?,?,?,0) ON CONFLICT(name) DO UPDATE SET "
            "kind=excluded.kind, source=excluded.source, "
            "imported_at=excluded.imported_at", (name, kind, source, utcnow(),
                                                 self.examiner))
        sid = self.db.execute("SELECT id FROM hash_sets WHERE name=?",
                              (name,)).fetchone()["id"]
        self.db.execute("DELETE FROM hash_entries WHERE set_id=?", (sid,))
        self.db.executemany(
            "INSERT INTO hash_entries (set_id,algo,digest,label) VALUES (?,?,?,?)",
            [(sid, a, d.lower(), lab) for a, d, lab in digests])
        n = self.db.execute("SELECT COUNT(*) c FROM hash_entries WHERE set_id=?",
                            (sid,)).fetchone()["c"]
        self.db.execute("UPDATE hash_sets SET entries=? WHERE id=?", (n, sid))
        self.db.commit()
        self.log("hashset.import", {"name": name, "kind": kind,
                                    "entries": n, "source": source})
        return {"id": sid, "entries": n}

    def hash_sets(self):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM hash_sets ORDER BY name")]

    @_writes
    def delete_hash_set(self, set_id):
        row = self.db.execute("SELECT name FROM hash_sets WHERE id=?",
                              (set_id,)).fetchone()
        if not row:
            return False
        self.db.execute("DELETE FROM hash_entries WHERE set_id=?", (set_id,))
        self.db.execute("DELETE FROM hash_sets WHERE id=?", (set_id,))
        self.db.commit()
        self.log("hashset.delete", {"id": set_id, "name": row["name"]})
        return True

    def match_hashes(self, digests):
        out = {}
        if not digests:
            return out
        vals = [d.lower() for d in digests if d]
        for i in range(0, len(vals), 500):
            chunk = vals[i:i + 500]
            marks = ",".join("?" * len(chunk))
            for r in self.db.execute(
                    "SELECT e.digest, e.algo, e.label, s.name, s.kind "
                    "FROM hash_entries e JOIN hash_sets s ON s.id = e.set_id "
                    "WHERE e.digest IN (%s)" % marks, chunk):
                out.setdefault(r["digest"], []).append(
                    {"set": r["name"], "kind": r["kind"], "algo": r["algo"],
                     "label": r["label"]})
        return out

    def report(self):
        s = self.summary()
        s["bookmarks"] = self.bookmarks()
        s["tagged"] = self.tagged()
        s["tag_counts"] = self.tag_counts()
        s["notes"] = self.notes(include_retracted=True)
        s["plugins"] = [dict(self.plugin_run(r["id"]),
                             rows=self.plugin_rows(r["id"], ticked=True))
                        for r in self.plugin_runs()[::-1] if r["ticked"]]
        s["lists"] = self.chosen_rows()
        s["attack"] = self.attack_tags()
        s["attack_summary"] = self.attack_summary()
        cat = self.attack_catalogue()
        s["attack_catalogue"] = {"source": "imported", "version": cat[1]} if cat \
            else {"source": "built-in", "version": None}
        s["audit"] = self.audit(limit=-1)[::-1]
        s["audit_integrity"] = self.verify_audit()
        s["generated_at"] = utcnow()
        return s
