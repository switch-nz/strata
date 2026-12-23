"""The Windows Search index on Windows 11: what was indexed about each file,
e-mail and web page, which can outlive the item itself.

ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.db is a SQLite
database that keeps one row for each property of each item. Before Windows 11
the index is Windows.edb, an ESE database laid out another way; it is not
read here.
"""
import struct
from urllib.parse import unquote

from . import registry, sqlitedb

STORE = "SystemIndex_1_PropertyStore"
FIELDS = STORE + "_Metadata"
MAX_ITEMS = 20000

WANTED = {
    "System.ItemUrl": "url",
    "System.ItemPathDisplay": "shown_as",
    "System.ItemNameDisplay": "name",
    "System.ItemTypeText": "type",
    "System.Kind": "kind",
    "System.Size": "size",
    "System.DateCreated": "created",
    "System.DateModified": "modified",
    "System.DateAccessed": "accessed",
    "System.Search.GatherTime": "indexed",
    "System.FileOwner": "owner",
    "System.ComputerName": "computer",
    "System.Title": "title",
    "System.Author": "author",
    "System.Search.AutoSummary": "summary",
    "System.Message.FromName": "from",
    "System.Message.FromAddress": "from_address",
    "System.Message.ToAddress": "to_address",
    "System.Message.DateReceived": "received",
    "System.Link.TargetParsingPath": "target",
    "System.Link.TargetUrl": "target_url",
    "System.IsFolder": "folder",
}
TIMES = {"created", "modified", "accessed", "indexed", "received"}
SUMMARY = 2000


def _value(name, v):
    if name in TIMES:
        if isinstance(v, bytes) and len(v) == 8:
            return registry.filetime(struct.unpack("<Q", v)[0])
        return None
    if name == "size":
        if isinstance(v, bytes) and len(v) == 8:
            return struct.unpack("<Q", v)[0]
        return v if isinstance(v, int) else None
    if name == "folder":
        return bool(v)
    if isinstance(v, bytes):            # one or more texts, each ended by a 0
        return "; ".join(x for x in v.decode("utf-16-le", "replace")
                         .split("\0") if x)
    if name == "summary" and isinstance(v, str) and len(v) > SUMMARY:
        return v[:SUMMARY] + "\u2026"
    return v


def path_of(url):
    """C:\\folder\\file from the address of an item that is a file."""
    if not isinstance(url, str) or not url.lower().startswith("file:"):
        return None
    at = url[5:].lstrip("/") if url[5:8] != "///" else url[8:]
    return at.replace("/", "\\")


def read(db):
    """{items, findings} from an open `sqlitedb` database, or None if it is
    not a search index."""
    tables = {t["name"]: t for t in db.tables()}
    if STORE not in tables or FIELDS not in tables:
        return None
    fields = {}
    for r in db.read_table(FIELDS, None)["rows"]:
        if r.get("Name") in WANTED:
            fields[r["Id"]] = WANTED[r["Name"]]
    items = {}
    before = len(db.unreadable)
    for _n, vals in db.iter_rows(tables[STORE]["root"]):
        if len(vals) < 3 or vals[1] not in fields:
            continue
        name = fields[vals[1]]
        got = _value(name, vals[2])
        if got not in (None, ""):
            items.setdefault(vals[0], {"id": vals[0]})[name] = got
    out = list(items.values())
    for it in out:
        it["path"] = path_of(it.get("url"))
    findings = [f for f in db.findings if f not in sqlitedb.NOTHING_NEWER]
    if len(db.unreadable) > before:
        findings.append("%d pages of the index could not be read, so items "
                        "are missing." % (len(db.unreadable) - before))
    return {"items": out, "findings": findings}


def mark_gone(items, paths):
    """Sets `gone` on files that are not on this volume any more. `paths` has
    every path on it, in lower case with /. A file is only judged when its
    first folder is here: the index covers other drives as well."""
    tops = {p.split("/")[1] for p in paths if p.count("/") >= 1}
    n = 0
    for it in items:
        path = it.get("path")
        if not path or path[1:2] != ":":
            continue
        low = path[2:].replace("\\", "/").lower().rstrip("/")
        if not low.startswith("/") or low.split("/")[1] not in tops:
            continue
        if low not in paths and unquote(low) not in paths:
            it["gone"] = True
            n += 1
    return n
