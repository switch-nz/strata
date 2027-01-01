import datetime
import json
import re
from urllib.parse import unquote

CHROMIUM_EPOCH = datetime.datetime(1601, 1, 1)
UNIX_EPOCH = datetime.datetime(1970, 1, 1)

TRANSITIONS = {
    0: "link", 1: "typed", 2: "auto bookmark", 3: "auto subframe",
    4: "manual subframe", 5: "generated", 6: "start page", 7: "form submit",
    8: "reload", 9: "keyword", 10: "keyword generated",
}

# nsINavHistoryService.idl
FIREFOX_VISITS = {
    1: "link", 2: "typed", 3: "bookmark", 4: "embedded",
    5: "redirect (permanent)", 6: "redirect (temporary)", 7: "download",
    8: "framed link", 9: "reload",
}

# components/history/core/browser/download_constants.h
CHROMIUM_DOWNLOADS = {0: "in progress", 1: "finished", 2: "cancelled",
                      4: "interrupted"}

# toolkit/components/downloads/DownloadHistory.sys.mjs
FIREFOX_DOWNLOADS = {1: "finished", 2: "failed", 3: "cancelled", 4: "paused",
                     6: "blocked", 8: "blocked", 9: "blocked"}

# ui/base/page_transition_types.h. Chrome also says "typed" of pages opened
# otherwise on purpose, such as the first one of a new profile given on the
# command line; those lack this.
FROM_ADDRESS_BAR = 0x02000000

def chromium_time(v):
    if not v:
        return None
    try:
        return (CHROMIUM_EPOCH + datetime.timedelta(microseconds=int(v))
                ).isoformat() + "Z"
    except (OverflowError, ValueError, TypeError):
        return None

def unix_micros(v):
    if not v:
        return None
    try:
        return (UNIX_EPOCH + datetime.timedelta(microseconds=int(v))
                ).isoformat() + "Z"
    except (OverflowError, ValueError, TypeError):
        return None

def unix_millis(v):
    if not v:
        return None
    try:
        return (UNIX_EPOCH + datetime.timedelta(milliseconds=int(v))
                ).isoformat() + "Z"
    except (OverflowError, ValueError, TypeError):
        return None

def _firefox_expiry(v):
    """In seconds, and since 2025 in milliseconds."""
    return unix_millis(v if v and v > 1 << 36 else (v or 0) * 1000)

def identify(db):
    names = {t["name"] for t in db.tables()}
    if {"urls", "visits"} <= names:
        return "chromium_history"
    if {"moz_places", "moz_historyvisits"} <= names:
        return "firefox_places"
    if "cookies" in names:
        return "chromium_cookies"
    if "moz_cookies" in names:
        return "firefox_cookies"
    if "logins" in names:
        return "chromium_logins"
    if {"autofill"} & names:
        return "chromium_webdata"
    if "moz_formhistory" in names:
        return "firefox_formhistory"
    if "downloads" in names:
        return "chromium_downloads"
    return None

def _name(names, v):
    """What a number stands for; the number itself when it is not known."""
    if v is None:
        return None
    return names.get(v, str(v)) if isinstance(v, int) else str(v)

def _json_object(text):
    try:
        got = json.loads(text)
    except (TypeError, ValueError, RecursionError):
        return {}
    return got if isinstance(got, dict) else {}

def by_app(rows, path):
    """Say of the visits in an app's own web pages that nobody typed them:
    such a page has no address bar, and the app opens it as "typed"."""
    if "/ebwebview/" in (path or "").lower():
        for r in rows:
            if (r.get("transition") or "").startswith("typed"):
                r["transition"] = "typed (opened by an app, not by a person)"
    return rows

def _file_path(uri):
    """The path in a file: address, written as its own system writes it."""
    if not isinstance(uri, str) or not uri.startswith("file://"):
        return uri
    path = unquote(uri[7:])
    if re.match(r"/[A-Za-z]:", path):
        return path[1:].replace("/", "\\")
    if not path.startswith("/"):                        # file://server/share
        return "\\\\" + path.replace("/", "\\")
    return path

def _rows(db, table, limit):
    got = db.read_table(table, limit)
    return got["rows"] if got else []

def history(db, limit=None):
    kind = identify(db)
    if kind == "chromium_history":
        return _chromium_history(db, limit)
    if kind == "firefox_places":
        return _firefox_history(db, limit)
    return None

def _chromium_history(db, limit):
    urls = {}
    for r in _rows(db, "urls", limit):
        urls[r.get("id")] = r
    out = []
    for v in _rows(db, "visits", limit):
        u = urls.get(v.get("url")) or {}
        trans = v.get("transition")
        trans = trans if isinstance(trans, int) else 0
        how = TRANSITIONS.get(trans & 0xFF, str(trans & 0xFF))
        if how == "typed" and not trans & FROM_ADDRESS_BAR:
            how = "typed (not from the address bar)"
        out.append({
            "url": u.get("url"), "title": u.get("title"),
            "visited_at": chromium_time(v.get("visit_time")),
            "visit_count": u.get("visit_count"),
            "typed_count": u.get("typed_count"),
            "transition": how,
            "duration_us": v.get("visit_duration"),
            "from_visit": v.get("from_visit"),
            "source": "chromium", "visit": v.get("id"),
        })
    seen = {o["url"] for o in out}
    for u in urls.values():
        if u.get("url") not in seen:
            out.append({
                "url": u.get("url"), "title": u.get("title"),
                "visited_at": chromium_time(u.get("last_visit_time")),
                "visit_count": u.get("visit_count"),
                "typed_count": u.get("typed_count"),
                "transition": None, "source": "chromium",
                "row": u.get("id"),
                "note": _no_visit(u.get("last_visit_time"),
                                  "last_visit_time from urls"),
            })
    out.sort(key=lambda r: r.get("visited_at") or "", reverse=True)
    return out

def _no_visit(time, column):
    """What to say of an address that has no visit of its own."""
    if time:
        return "no visit row; time is %s" % column
    return ("no visit is recorded: the address is in the database for another "
            "reason, such as a bookmark")

def _firefox_history(db, limit):
    places = {}
    for r in _rows(db, "moz_places", limit):
        places[r.get("id")] = r
    out = []
    for v in _rows(db, "moz_historyvisits", limit):
        p = places.get(v.get("place_id")) or {}
        out.append({
            "url": p.get("url"), "title": p.get("title"),
            "visited_at": unix_micros(v.get("visit_date")),
            "visit_count": p.get("visit_count"),
            "typed_count": p.get("typed"),
            "transition": _name(FIREFOX_VISITS, v.get("visit_type")),
            "from_visit": v.get("from_visit"),
            "source": "firefox", "visit": v.get("id"),
        })
    seen = {o["url"] for o in out}
    for p in places.values():
        if p.get("url") not in seen:
            out.append({
                "url": p.get("url"), "title": p.get("title"),
                "visited_at": unix_micros(p.get("last_visit_date")),
                "visit_count": p.get("visit_count"),
                "transition": None, "source": "firefox",
                "row": p.get("id"),
                "note": _no_visit(p.get("last_visit_date"),
                                  "last_visit_date from moz_places"),
            })
    out.sort(key=lambda r: r.get("visited_at") or "", reverse=True)
    return out

def downloads(db, limit=None):
    kind = identify(db)
    names = {t["name"] for t in db.tables()}
    out = []
    if "downloads" in names:
        chains = {}
        for c in _rows(db, "downloads_url_chains", limit):
            chains.setdefault(c.get("id"), []).append(c.get("url"))
        for d in _rows(db, "downloads", limit):
            out.append({
                "target": d.get("target_path"),
                "url": (chains.get(d.get("id")) or [None])[-1],
                "started_at": chromium_time(d.get("start_time")),
                "finished_at": chromium_time(d.get("end_time")),
                "bytes": d.get("received_bytes"),
                "total_bytes": d.get("total_bytes"),
                "opened": bool(d.get("opened")),
                "state": _name(CHROMIUM_DOWNLOADS, d.get("state")),
                "source": "chromium", "row": d.get("id"),
            })
    elif kind == "firefox_places":
        attrs = {a.get("id"): a.get("name")
                 for a in _rows(db, "moz_anno_attributes", limit)}
        places = {p.get("id"): p for p in _rows(db, "moz_places", limit)}
        files, about = [], {}
        for a in _rows(db, "moz_annos", limit):
            what = attrs.get(a.get("anno_attribute_id"))
            if what == "downloads/destinationFileURI":
                files.append(a)
            elif what == "downloads/metaData":
                about[a.get("place_id")] = _json_object(a.get("content"))
        for a in files:
            p = places.get(a.get("place_id")) or {}
            meta = about.get(a.get("place_id"), {})
            size = meta.get("fileSize")
            if type(size) is not int:           # it could be any JSON
                size = None
            out.append({
                "target": _file_path(a.get("content")), "url": p.get("url"),
                # Firefox keeps one download for each address, the latest,
                # and writes this down when it starts.
                "started_at": unix_micros(a.get("lastModified")
                                          or a.get("dateAdded")
                                          or p.get("last_visit_date")),
                "finished_at": unix_millis(meta.get("endTime")),
                "bytes": size, "total_bytes": size,
                "state": _name(FIREFOX_DOWNLOADS, meta.get("state")),
                "source": "firefox", "row": a.get("id"),
            })
    out.sort(key=lambda r: r.get("started_at") or "", reverse=True)
    return out

def cookies(db, limit=None):
    kind = identify(db)
    if kind == "chromium_cookies" or "cookies" in {t["name"] for t in db.tables()}:
        return [{
            "host": c.get("host_key"), "name": c.get("name"),
            "path": c.get("path"),
            "created_at": chromium_time(c.get("creation_utc")),
            "expires_at": chromium_time(c.get("expires_utc")),
            "last_access": chromium_time(c.get("last_access_utc")),
            "secure": bool(c.get("is_secure")),
            "http_only": bool(c.get("is_httponly")),
            "encrypted": bool(c.get("encrypted_value")),
            "source": "chromium",
        } for c in _rows(db, "cookies", limit)]
    if "moz_cookies" in {t["name"] for t in db.tables()}:
        return [{
            "host": c.get("host"), "name": c.get("name"), "path": c.get("path"),
            "created_at": unix_micros(c.get("creationTime")),
            "expires_at": _firefox_expiry(c.get("expiry")),
            "last_access": unix_micros(c.get("lastAccessed")),
            "secure": bool(c.get("isSecure")),
            "http_only": bool(c.get("isHttpOnly")),
            "value": c.get("value"),
            "source": "firefox",
        } for c in _rows(db, "moz_cookies", limit)]
    return []

def recovered_urls(db, limit=5000):
    rec = db.recover(limit=limit)
    out = []
    for r in rec["records"]:
        text = [v for v in r["values"] if isinstance(v, str)]
        url = next((t for t in text
                    if t.startswith(("http://", "https://", "ftp://", "file://"))),
                   None)
        if not url:
            continue
        title = next((t for t in text if t is not url and len(t) > 3), None)
        stamp = None
        for v in r["values"]:
            if isinstance(v, int) and 1e16 < v < 1.4e17:
                stamp = chromium_time(v)
                break
            if isinstance(v, int) and 1e15 < v < 2e15:
                stamp = unix_micros(v)
                break
        out.append({"url": url, "title": title, "visited_at": stamp,
                    "deleted": True, "page": r.get("page"),
                    "source": r.get("source"), "note": r.get("note")})
    return out

# Of the folder a program keeps its profiles in, on Windows, macOS and Linux.
PROFILE_HINTS = [
    ("\\google\\chrome", "Chrome"), ("\\google-chrome", "Chrome"),
    ("\\microsoft\\edge", "Edge"), ("\\microsoft edge", "Edge"),
    ("\\microsoft-edge", "Edge"),
    ("\\brave", "Brave"), ("\\opera", "Opera"),
    ("\\com.operasoftware.", "Opera"), ("\\vivaldi", "Vivaldi"),
    ("\\firefox\\", "Firefox"), ("\\thunderbird\\", "Thunderbird"),
    ("\\.thunderbird\\", "Thunderbird"), ("\\chromium\\", "Chromium"),
    ("\\discord\\", "Discord"), ("\\spotify\\", "Spotify"),
    ("\\microsoft\\olk\\", "Outlook web view"),
    ("microsoftteams", "Teams"), ("\\dropbox\\", "Dropbox"),
]

def is_internet_explorer(path):
    """Whether this is a history database of Internet Explorer (index.dat up
    to version 9, WebCacheV*.dat after) or of Edge before 2020."""
    return bool(re.search(r"[\\/]History\.IE5[\\/](.*[\\/])?index\.dat$"
                          r"|[\\/]WebCacheV\d+\.dat$", path or "", re.I))

def product_from_path(path):
    low = (path or "").lower().replace("/", "\\")
    for needle, name in PROFILE_HINTS:
        if needle in low:
            return name
    return None
