"""Safari's history and its list of downloads, on macOS and iOS.

History.db (Safari 8, 2014, and later) has one row for each visit, with the
address in another table. History.plist, before that, has one entry for each
address, with only the last visit's time. Downloads.plist is the list behind
the downloads button: Safari takes entries out of it after a day unless it is
set otherwise, so an empty list says nothing about what was downloaded.

Times are seconds since 2001 in UTC, except in Downloads.plist, whose dates
are those of the property list format, in UTC too."""
import datetime
import math
import plistlib
import re

COCOA_EPOCH = datetime.datetime(2001, 1, 1)

_FOLDER = r"[\\/]Safari[\\/](?:Profiles[\\/](?P<profile>[^\\/]+)[\\/])?"
_FILE = re.compile(_FOLDER + r"(?P<name>History\.db|History\.plist|"
                   r"Downloads\.plist)$", re.I)
_IOS_DOWNLOADS = re.compile(r"[\\/]Safari[\\/]Downloads[\\/]Downloads\.plist$",
                            re.I)

# What else holds addresses, and is not read.
_OTHERS = re.compile(
    _FOLDER + r"(?:Bookmarks\.plist|CloudTabs\.db|SafariTabs\.db|"
    r"RecentlyClosedTabs\.plist|LastSession\.plist|TopSites\.plist)$"
    r"|[\\/]Cookies[\\/](?:com\.apple\.Safari\.)?Cookies\.binarycookies$"
    r"|[\\/]Caches[\\/]com\.apple\.Safari[\\/](?:.*[\\/])?Cache\.db$", re.I)

def classify(path):
    """What a file of Safari's is, by its place: history_db, history_plist,
    downloads, or None for a file that is not read."""
    m = _FILE.search(path or "")
    if m:
        return {"history.db": "history_db", "history.plist": "history_plist",
                "downloads.plist": "downloads"}[m.group("name").lower()]
    return "downloads" if _IOS_DOWNLOADS.search(path or "") else None

def is_other(path):
    return bool(_OTHERS.search(path or ""))

def profile_folder(path):
    """The name of the profile's folder, or None for the default profile."""
    m = _FILE.search(path or "")
    return m.group("profile") if m else None

def cocoa_time(v):
    """Seconds since 2001 as text in UTC, or None."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not v:
        return None
    try:
        when = COCOA_EPOCH + datetime.timedelta(seconds=v)
    except (OverflowError, ValueError):
        return None
    return when.isoformat() + "Z"

def _date(v):
    if not isinstance(v, datetime.datetime):
        return None
    if v.tzinfo is not None:
        v = v.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return v.isoformat() + "Z"

def _rows(db, table):
    got = db.read_table(table, None)
    return got["rows"] if got else []

def _whole(v):
    return v if type(v) is int else None

def _text(v):
    return v if isinstance(v, str) else None

def is_history(db):
    names = {t["name"] for t in db.tables()}
    return {"history_items", "history_visits"} <= names

def history(db):
    """Each visit in a History.db, each address that has none, and what it
    says of deleted history."""
    items = {r.get("id"): r for r in _rows(db, "history_items")}
    visits = _rows(db, "history_visits")
    address = {v.get("id"): (items.get(v.get("history_item")) or {}).get("url")
               for v in visits}
    out, seen = [], set()
    for v in visits:
        at = v.get("history_item")
        seen.add(at)
        item = items.get(at) or {}
        notes = []
        if not item:
            notes.append("the address of this visit (item %s) is not in the "
                         "database" % at)
        if v.get("load_successful") == 0:
            notes.append("the page did not load")
        came, went = v.get("redirect_source"), v.get("redirect_destination")
        if came is not None:
            notes.append("redirected from %s"
                         % (address.get(came) or "visit %s" % came))
        if went is not None:
            notes.append("redirected to %s"
                         % (address.get(went) or "visit %s" % went))
        if v.get("http_non_get"):
            notes.append("the page was sent a form or other data")
        if v.get("origin"):
            notes.append("origin %s: not 0, as for visits on this device, so "
                         "it may have come from another device through iCloud"
                         % v.get("origin"))
        out.append({
            "visit": v.get("id"),
            "url": _text(item.get("url")), "title": _text(v.get("title")),
            "visited_at": cocoa_time(v.get("visit_time")),
            "visit_count": _whole(item.get("visit_count")),
            "transition": "redirect" if came is not None else None,
            "origin": _whole(v.get("origin")),
            "source": "safari", "note": "; ".join(notes) or None,
        })
    for at, item in items.items():
        if at not in seen:
            out.append({
                "row": at, "url": _text(item.get("url")), "title": None,
                "visited_at": None,
                "visit_count": _whole(item.get("visit_count")),
                "transition": None, "source": "safari",
                "note": "no visit to this address is recorded",
            })
    return out

def cleared(db):
    """What the database says of history that was deleted, as sentences."""
    out = []
    for t in _rows(db, "history_tombstones"):
        start, end = cocoa_time(t.get("start_time")), \
            cocoa_time(t.get("end_time"))
        url = _text(t.get("url"))
        what = "of %s" % url if url else (
            "of an address it does not name"
            if t.get("url") is not None or t.get("url_hash") is not None
            else "of all addresses")
        # Distant past, in Apple's terms: year 1.
        start_known = start and start[:4] >= "1990"
        out.append("Safari notes that the history %s was deleted, %s." % (
            what, "from %s to %s" % (start, end or "a time it does not give")
            if start_known else "up to %s" % (end or "a time it does not give")))
    return out

def _plausible(v):
    # SQLite stores a time without a fraction as a whole number.
    return type(v) in (int, float) and math.isfinite(v) and 1e8 < v < 2e9

def recovered(db, limit=5000):
    """Visits and addresses left in the file that its tables no longer have.

    A visit that was found gives its time and title, and its address when
    that is still known; an address that was found gives no time, since Safari
    keeps that with the visits."""
    live = {r.get("id"): r.get("url") for r in _rows(db, "history_items")}
    known = {(v.get("history_item"), v.get("visit_time"))
             for v in _rows(db, "history_visits")}
    urls = {u for u in live.values() if u}
    before = db.rows_before_wal()
    gone = {r["rowid"]: r["values"][1] for r in before
            if r["table"] == "history_items" and len(r["values"]) > 1
            and isinstance(r["values"][1], str)}
    records = [(r["values"], None, "deleted in the -wal file", r["table"])
               for r in before
               if r["table"] in ("history_items", "history_visits")]
    records += [(r["values"], r.get("page"), r.get("source"), None)
                for r in db.recover(limit=limit)["records"]
                if not r.get("table")]
    visits, addresses, told = [], [], set()
    for vals, page, source, table in records:
        if (table in (None, "history_visits") and len(vals) >= 5
                and (vals[0] is None or type(vals[0]) is int)
                and type(vals[1]) is int and _plausible(vals[2])
                and (vals[3] is None or isinstance(vals[3], str))):
            key = (vals[1], vals[2])
            if key in known:
                continue
            known.add(key)
            url = live.get(vals[1]) or gone.get(vals[1])
            told.add(url)
            visits.append({
                "url": url, "title": vals[3] or None,
                "visited_at": cocoa_time(vals[2]), "page": page,
                "from": source, "deleted": True, "source": "safari",
                "note": None if url else "the address of this visit (item %d)"
                        " is gone" % vals[1]})
            continue
        if table == "history_visits":
            continue
        url = next((v for v in vals[:3] if isinstance(v, str)
                    and re.match(r"(?:https?|ftp|file)://", v)), None)
        if url and url not in urls:
            urls.add(url)
            addresses.append({
                "url": url, "title": None, "visited_at": None, "page": page,
                "from": source, "deleted": True, "source": "safari",
                "note": "when it was visited is not in this record"})
    return visits + [a for a in addresses if a["url"] not in told]

def _plist(data):
    """A property list's top, or None when it cannot be read as one."""
    try:
        got = plistlib.loads(data)
    except Exception:       # a damaged one raises many kinds of error
        return None
    return got if isinstance(got, dict) else None

def history_plist(data):
    """Each address in a History.plist, or None when it cannot be read."""
    top = _plist(data)
    if top is None or not isinstance(top.get("WebHistoryDates"), list):
        return None
    out = []
    for place, e in enumerate(top["WebHistoryDates"], 1):
        if not isinstance(e, dict):
            continue
        when = e.get("lastVisitedDate")
        try:
            when = float(when)
        except (TypeError, ValueError):
            when = None
        notes = []
        count = _whole(e.get("visitCount"))
        if count and count > 1:
            notes.append("the time is that of the last visit; earlier ones "
                         "are not recorded")
        if e.get("lastVisitWasFailure"):
            notes.append("the page did not load")
        if e.get("lastVisitWasHTTPNonGet"):
            notes.append("the page was sent a form or other data")
        for u in e.get("redirectURLs") or []:
            if isinstance(u, str):
                notes.append("redirected to %s" % u)
        out.append({
            "place": place,
            # Without a title, displayTitle is only the address, shortened.
            "url": _text(e.get("")), "title": _text(e.get("title")),
            "visited_at": cocoa_time(when), "visit_count": count,
            "transition": None, "source": "safari",
            "note": "; ".join(notes) or None})
    return out

def downloads(data):
    """Each entry of a Downloads.plist, or None when it cannot be read."""
    top = _plist(data)
    if top is None or not isinstance(top.get("DownloadHistory"), list):
        return None
    out = []
    for place, d in enumerate(top["DownloadHistory"], 1):
        if not isinstance(d, dict):
            continue
        got = _whole(d.get("DownloadEntryProgressBytesSoFar"))
        total = _whole(d.get("DownloadEntryProgressTotalToLoad"))
        if total is not None and total < 0:         # not known
            total = None
        done = _date(d.get("DownloadEntryDateFinishedKey"))
        state = None
        if total and got is not None:
            state = "finished" if got >= total else \
                "not finished: %s of %s bytes" % (format(got, ","),
                                                  format(total, ","))
        elif done:
            state = "finished"
        out.append({
            "place": place, "target": _text(d.get("DownloadEntryPath")),
            "url": _text(d.get("DownloadEntryURL")),
            "started_at": _date(d.get("DownloadEntryDateAddedKey")),
            "finished_at": done, "bytes": got, "total_bytes": total,
            "state": state, "source": "safari"})
    return out

def profile_names(db):
    """{name of a profile's folder: what its user called it}, from
    SafariTabs.db."""
    out = {}
    for b in _rows(db, "bookmarks"):
        title = _text(b.get("title"))
        if title and b.get("type") == 1 and b.get("subtype") == 2:
            for k in ("external_uuid", "server_id"):
                if _text(b.get(k)):
                    out[b[k].upper()] = title
    return out
