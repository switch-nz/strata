"""Which apps were in use on a Mac or an iPhone, and when.

KnowledgeC (macOS 10.13, iOS 11 and later) is a database whose rows have a
start and an end. Biome (macOS 12, iOS 15 and later) keeps streams of single
records: that an app came to the front, that it left it. Both may record one
stay in front; it is then listed once, with each record that has it.

Times are seconds since 2001 in UTC. KnowledgeC and the older kind of Biome
stream round them down to a whole second."""
import datetime
import re

from . import segb

EPOCH = datetime.datetime(2001, 1, 1)

_KNOWLEDGE = re.compile(r"[\\/]Knowledge[\\/]knowledgeC\.db$", re.I)
_STREAM = re.compile(
    r"^(?P<folder>.*[\\/]biome[\\/]streams[\\/][^\\/]+[\\/]"
    r"(?P<stream>[^\\/]+)[\\/](?:local|remote[\\/](?P<device>[^\\/]+)))"
    r"[\\/][^\\/.][^\\/]*$", re.I)

IN_FRONT, WEB, OLD = "App.InFocus", "App.WebUsage", "_DKEvent.App.InFocus"
READ = (IN_FRONT, WEB, OLD)

# KnowledgeC's streams that are read: what a row of each is.
STREAMS = {"/app/inFocus": "front", "/app/usage": "used",
           "/app/webUsage": "web", "/app/mediaUsage": "media",
           "/app/install": "install"}
_META = "Z_DKDIGITALHEALTHMETADATAKEY__"


def is_knowledge(path):
    return bool(_KNOWLEDGE.search(path or ""))


def stream_of(path):
    """(the stream's folder, its name, the other device it is from or None)
    of a file of Biome's, or None for any other file."""
    m = _STREAM.match(path or "")
    return (m.group("folder"), m.group("stream"), m.group("device")) \
        if m else None


def when(v):
    """Seconds since 2001 as text in UTC, or None. The far future stands for
    an end that is not known."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not v:
        return None
    try:
        got = EPOCH + datetime.timedelta(seconds=v)
    except (OverflowError, ValueError):
        return None
    return got.isoformat() + "Z" if got.year < 4000 else None


def _rows(db, table):
    got = db.read_table(table, None)
    return got["rows"] if got else []


def _text(v):
    return v if isinstance(v, str) and v else None


def _row(kind, app, start, end, record, **more):
    row = {"kind": kind, "app": app, "start": start, "end": end,
           "record": record, "url": None, "site": None, "version": None,
           "device": None, "title": None, "deleted": False, "row": None}
    row.update(more)
    return row


def knowledge(db):
    """{"rows", "other": {stream: how many}} of a KnowledgeC database, or None
    when it is not one."""
    if "ZOBJECT" not in {t["name"] for t in db.tables()}:
        return None
    meta = {m.get("Z_PK"): m for m in _rows(db, "ZSTRUCTUREDMETADATA")}
    sources = {s.get("Z_PK"): _text(s.get("ZDEVICEID"))
               for s in _rows(db, "ZSOURCE")}
    rows, other = [], {}
    for o in _rows(db, "ZOBJECT"):
        stream = _text(o.get("ZSTREAMNAME"))
        kind = STREAMS.get(stream)
        if not kind:
            if stream:
                # Some end with the number of a device.
                name = re.sub(r"/[0-9A-F-]{36}$", "", stream)
                other[name] = other.get(name, 0) + 1
            continue
        m = meta.get(o.get("ZSTRUCTUREDMETADATA")) or {}
        if kind == "install" and \
                m.get("Z_DKAPPINSTALLMETADATAKEY__ISINSTALL") == 0:
            kind = "remove"
        rows.append(_row(
            kind, _text(o.get("ZVALUESTRING")), o.get("ZSTARTDATE"),
            None if stream == "/app/install" else o.get("ZENDDATE"),
            "KnowledgeC " + stream, row=o.get("Z_PK"), device=sources.get(o.get("ZSOURCE")),
            url=_text(m.get(_META + "WEBPAGEURL")),
            site=_text(m.get(_META + "WEBDOMAIN")),
            title=_text(m.get("Z_DKAPPINSTALLMETADATAKEY__TITLE"))))
    return {"rows": rows, "other": other}


def stream(name, files, device=None):
    """{"rows", "wiped", "damaged"} of the files of one of the streams that
    are read, or of none of it when no file is of the kind."""
    records, wiped, damaged, known = [], 0, 0, False
    for data in files:
        got = segb.records(data)
        if got is None:
            damaged += 1
            continue
        known = True
        listed, whole = got
        damaged += not whole
        for state, at, blob in listed:
            if state == segb.DELETED:
                wiped += 1
                continue
            said = segb.fields(blob) if blob else None
            if state != segb.WRITTEN:
                continue
            if not said:
                damaged += 1
                continue
            records.append((at, said))
    records.sort(key=lambda r: r[0])
    make = {IN_FRONT: _in_front, WEB: _web, OLD: _old}[name]
    rows = make([s for _, s in records])
    for r in rows:
        r["device"] = device
    return {"rows": rows, "wiped": wiped, "damaged": damaged, "known": known}


def _in_front(records):
    """Pairs each app that came to the front with its leaving it."""
    out, open_ = [], {}
    for r in records:
        app, at = segb.text(r, 6), segb.real(r, 4)
        if segb.whole(r, 3):
            row = _row("front", app, at, None, "Biome " + IN_FRONT,
                       version=segb.text(r, 9))
            out.append(row)
            open_[app] = row
        elif app in open_:
            open_.pop(app)["end"] = at
        else:
            out.append(_row("front", app, None, at, "Biome " + IN_FRONT,
                            version=segb.text(r, 9)))
    return out


def _web(records):
    """A page's records share an identifier: in front, in use, no longer."""
    out, open_ = [], {}
    for r in records:
        key, at = segb.text(r, 1), segb.real(r, 2)
        state = segb.whole(r, 3)
        row = open_.get(key) if key else None
        if row is None:
            row = _row("web", segb.text(r, 6), at, None, "Biome " + WEB,
                       url=segb.text(r, 4), site=segb.text(r, 5))
            if state == 1:
                row["start"], row["end"] = None, at
            out.append(row)
            if key and state != 1:
                open_[key] = row
        elif state == 1:
            open_.pop(key)["end"] = at
    return out


def _old(records):
    """The stream made of KnowledgeC's own events."""
    out = []
    for r in records:
        value = segb.fields((r.get(4) or [b""])[0]) \
            if isinstance((r.get(4) or [b""])[0], bytes) else None
        out.append(_row("front", segb.text(value or {}, 3),
                        segb.real(r, 2), segb.real(r, 3), "Biome " + OLD))
    return out


def together(rows, within=2.0):
    """The rows with those that are one stay in front, or one page, made one:
    the same app and address from different records of the same device, with
    starts and ends no more than `within` seconds apart. The times kept are
    those of the most exact record."""
    exact = {"Biome " + IN_FRONT: 0, "Biome " + WEB: 0}
    out, near = [], {}
    for r in sorted(rows, key=lambda r: exact.get(r["record"], 1)):
        r["records"] = [r.pop("record")]
        start, end = r["start"], r["end"]
        key = ("web" if r["kind"] == "web" else "front", r["app"], r["url"],
               r["device"])
        if r["kind"] in ("front", "used", "web") and \
                type(start) in (int, float) and type(end) in (int, float):
            match = next((m for at in range(int(start) // 4 - 1,
                                            int(start) // 4 + 2)
                          for m in near.get((key, at), ())
                          if abs(m["start"] - start) <= within
                          and abs(m["end"] - end) <= within
                          and r["records"][0] not in m["records"]), None)
            if match:
                match["records"] += r["records"]
                continue
            near.setdefault((key, int(start) // 4), []).append(r)
        out.append(r)
    for r in out:
        start, end = r["start"], r["end"]
        r["start"], r["end"] = when(start), when(end)
        r["seconds"] = round(end - start, 3) \
            if r["start"] and r["end"] and end >= start else None
    return out
