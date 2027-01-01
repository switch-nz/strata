"""Programs that start by themselves on a Mac.

launchd starts what a property list in LaunchDaemons (for the whole computer)
or LaunchAgents (for each user) tells it to. Whether one is off is in the
list itself, or in a list of launchd's own, which wins. Login items are what
a user has opened at login: a property list up to macOS 10.12, an archive for
each user up to macOS 12, and from macOS 13 one archive for the computer. The
last also has the launch agents and daemons that others than Apple brought,
and whether the user allows them."""
import datetime
import plistlib
import re
import struct
from urllib.parse import unquote, urlsplit

_LAUNCH = re.compile(
    r"^(?P<root>.*?)/(?:(?P<system>System/Library|Library/Apple/System/Library)"
    r"|(?:Users/(?P<user>[^/]+)/|private/var/(?P<admin>root)/)?Library)"
    r"/Launch(?P<what>Agent|Daemon)s/(?!\._)[^/]+\.plist$", re.I)
# Such folders in an app, a package or a simulator are not launchd's own.
_ELSEWHERE = re.compile(
    r"/(?:[^/]+\.(?:app|framework|bundle|pkg|xpc|simruntime)|RuntimeRoot)/",
    re.I)
_OVERRIDES = re.compile(
    r"^(?P<root>.*?)/(?:private/)?var/db/(?:com\.apple\.xpc\.launchd/disabled"
    r"(?:\.(?P<uid>\d+))?\.plist|launchd\.db/com\.apple\.launchd"
    r"(?:\.peruser\.(?P<old>\d+))?/overrides\.plist)$", re.I)
_BTM = re.compile(
    r"^(?P<root>.*?)/(?:private/)?var/db/com\.apple\.backgroundtaskmanagement/"
    r"BackgroundItems-v(?P<version>\d+)\.btm$", re.I)
_HOME = r"^(?P<root>.*?)/(?:Users/(?P<user>[^/]+)|private/var/(?P<admin>root))"
_AGENT = re.compile(
    _HOME + r"/Library/Application Support/"
    r"com\.apple\.backgroundtaskmanagementagent/backgrounditems\.btm$", re.I)
_LOGIN = re.compile(
    _HOME + r"/Library/Preferences/com\.apple\.loginitems\.plist$", re.I)
_ACCOUNT = re.compile(
    r"^(?P<root>.*?)/(?:private/)?var/db/dslocal/nodes/Default/users/"
    r"[^/]+\.plist$", re.I)
_OTHER = re.compile(
    r"^.*?/(?:Library/StartupItems/[^/]+/StartupParameters\.plist"
    r"|(?:private/)?etc/(?:emond\.d/rules/[^/]+\.plist|launchd\.conf|rc\.local"
    r"|crontab|anacrontab|cron\.(?:d|hourly|daily|weekly|monthly)/"
    r"(?!\.placeholder)[^/]+|init\.d/[^/]+|xdg/autostart/[^/]+"
    r"|systemd/(?:system|user)/.+\.(?:service|timer))"
    r"|(?:usr/)?lib/systemd/(?:system|user)/[^/]+\.(?:service|timer)"
    r"|(?:home/[^/]+|root)/\.config/(?:autostart/[^/]+"
    r"|systemd/user/.+\.(?:service|timer))"
    r"|var/spool/cron/(?:crontabs/)?[^/]+|(?:private/)?var/at/tabs/[^/]+"
    r"|(?:private/)?var/db/com\.apple\.xpc\.launchd/loginitems\.\d+\.plist)$",
    re.I)

KINDS = (("launch", _LAUNCH), ("overrides", _OVERRIDES), ("btm", _BTM),
         ("agent", _AGENT), ("login", _LOGIN), ("account", _ACCOUNT),
         ("other", _OTHER))

# The versions of macOS 13's archive that were compared with Apple's own
# listing of it.
CHECKED = (13, 16)

_TYPES = ((0x2, "app"), (0x4, "login"), (0x8, "agent"), (0x10, "daemon"))
_DEVELOPER = 0x20


def classify(path):
    """(what a file is, the match) for one that is about starting programs,
    or None."""
    path = (path or "").replace("\\", "/")
    for kind, pattern in KINDS:
        m = pattern.match(path)
        if m:
            if kind == "launch" and (
                    _ELSEWHERE.search(path)
                    or ((m.group("user") or m.group("admin"))
                        and m.group("what").lower() == "daemon")):
                return None
            return kind, m
    return None


def plist(data):
    """A property list's top, or None. Apple reads XML that is not quite
    right, such as a comment with "--" in it, and so must this."""
    for again in (False, True):
        if again:
            data = re.sub(rb"<!--.*?-->|<!DOCTYPE[^>]*>", b"", data or b"",
                          flags=re.S)
        try:
            got = plistlib.loads(data)
        except Exception:       # a damaged one raises many kinds of error
            continue
        return got if isinstance(got, dict) else None
    return None


def _text(v):
    return v if isinstance(v, str) and v and v != "$null" else None


def _texts(v):
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _number(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _calendar(v):
    """A StartCalendarInterval as (key, number) pairs for each time."""
    names = ("Month", "Day", "Weekday", "Hour", "Minute")
    return [{n.lower(): x[n] for n in names if _number(x.get(n)) is not None}
            for x in (v if isinstance(v, list) else [v])
            if isinstance(x, dict)]


def launch(d):
    """What a launch agent's or daemon's property list says, or None."""
    label = _text(d.get("Label"))
    arguments = _texts(d.get("ProgramArguments"))
    program = _text(d.get("Program")) or _text(d.get("BundleProgram"))
    if not label and not program and not arguments:
        return None
    when = []
    if d.get("RunAtLoad") is True:
        when.append({"at": "load"})
    alive = d.get("KeepAlive")
    if alive is True or (alive is None and d.get("OnDemand") is False):
        when.append({"at": "always"})
    elif isinstance(alive, dict) and alive:
        when.append({"at": "conditions", "what": ", ".join(
            str(k) for k in alive)})
    if _number(d.get("StartInterval")):
        when.append({"at": "interval", "seconds": d["StartInterval"]})
    times = _calendar(d.get("StartCalendarInterval"))
    if times:
        when.append({"at": "calendar", "times": times[:50]})
    for key, name in (("WatchPaths", "changed"),
                      ("QueueDirectories", "queue")):
        paths = _texts(d.get(key))
        if paths:
            when.append({"at": name, "what": ", ".join(paths[:20])})
    if d.get("StartOnMount") is True:
        when.append({"at": "mount"})
    return {"label": label, "program": program or (arguments or [None])[0],
            "arguments": arguments, "when": when or [{"at": "demand"}],
            "runs_as": _text(d.get("UserName")),
            "off": d["Disabled"] if isinstance(d.get("Disabled"), bool)
            else None}


def overrides(d):
    """{label: whether launchd has it off} of one of launchd's own lists."""
    out = {}
    for label, v in d.items():
        if isinstance(v, dict):         # up to macOS 10.9
            v = v.get("Disabled")
        if isinstance(v, bool):
            out[label] = v
    return out


# ---- archives

class _Archive:
    def __init__(self, d):
        self.objects = d.get("$objects")
        if not isinstance(self.objects, list) \
                or not isinstance(d.get("$top"), dict):
            raise ValueError("not an archive")
        self.top = d["$top"]

    def get(self, v):
        if isinstance(v, plistlib.UID):
            v = self.objects[v.data] if v.data < len(self.objects) else None
        return None if v == "$null" else v

    def of(self, d, key):
        return self.get(d.get(key)) if isinstance(d, dict) else None

    def list(self, v):
        v = self.get(v)
        got = v.get("NS.objects") if isinstance(v, dict) else v
        return [self.get(x) for x in got] if isinstance(got, list) else []

    def dict(self, v):
        v = self.get(v)
        if not isinstance(v, dict):
            return {}
        keys = v.get("NS.keys")
        if not isinstance(keys, list):
            return {k: self.get(x) for k, x in v.items() if k != "$class"}
        out = {}
        for k, x in zip(keys, self.list(v)):
            k = self.get(k)
            if isinstance(k, (str, int)):
                out[k] = x
        return out


def _archive(data):
    d = plist(data)
    try:
        return _Archive(d) if d else None
    except ValueError:
        return None


def _cocoa(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
        return None
    try:
        return (datetime.datetime(2001, 1, 1)
                + datetime.timedelta(seconds=v)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None


def _path(url):
    """The path in a file's address, or the address as it is."""
    if not url or not url.lower().startswith("file:"):
        return url
    try:
        return unquote(urlsplit(url).path).rstrip("/") or url
    except ValueError:
        return url


def _address(a, v):
    """An address in an archive: text, or a base and what is relative to
    it."""
    if isinstance(v, dict):
        base = _address(a, a.of(v, "NS.base"))
        rest = _text(a.of(v, "NS.relative"))
        if base and rest and "://" not in rest:
            return base.rstrip("/") + "/" + rest.lstrip("/")
        return rest or base
    return _text(v)


def background(data):
    """The items of macOS 13's archive, as {"version", "items"}, or None.
    Entries that only stand for a developer, to group others under, start
    nothing and are left out."""
    a = _archive(data)
    if a is None:
        return None
    store = a.of(a.top, "store")
    if not isinstance(store, dict) or "itemsByUserIdentifier" not in store:
        return None
    items = []
    for owner, records in a.dict(store["itemsByUserIdentifier"]).items():
        records = [r for r in a.list(records) if isinstance(r, dict)]
        groups = {a.of(r, "identifier"): r for r in records
                  if isinstance(a.of(r, "identifier"), str)}
        for r in records:
            bits = _number(a.of(r, "type")) or 0
            kind = next((k for b, k in _TYPES if bits & b), None)
            if kind is None and bits & _DEVELOPER:
                continue
            state = _number(a.of(r, "disposition")) or 0
            inside = _text(a.of(r, "container"))
            group = groups.get(inside)
            app = (_number(a.of(group, "type")) or 0) & 0x2 if group else 0
            items.append({
                "kind": kind or "unknown", "type": bits, "owner": str(owner),
                "name": _text(a.of(r, "name")),
                "developer": _text(a.of(r, "developerName")),
                "team": _text(a.of(r, "teamIdentifier")),
                "identifier": _text(a.of(r, "identifier")),
                "bundle": _text(a.of(r, "bundleIdentifier")),
                "container": (_text(a.of(group, "name")) or inside)
                if app else None,
                "file": _path(_address(a, a.of(r, "url"))),
                "program": _text(a.of(r, "executablePath")),
                "arguments": [x for x in a.list(r.get("programArguments"))
                              if isinstance(x, str)],
                "changed": _cocoa(a.of(r, "modificationDate")),
                "enabled": bool(state & 1), "allowed": bool(state & 2),
                "hidden": bool(state & 4), "notified": bool(state & 8)})
    return {"version": _number(a.of(a.top, "version")), "items": items}


def bookmark(data):
    """{"path", "name", "volume"} of an Apple bookmark, or None."""
    data = data if isinstance(data, bytes) else b""
    if data[:4] != b"book" or len(data) < 24:
        return None
    try:
        base = struct.unpack_from("<I", data, 12)[0]

        def item(at):
            n, kind = struct.unpack_from("<II", data, base + at)
            raw = data[base + at + 8:base + at + 8 + n]
            if kind == 0x101:
                return raw.decode("utf-8", "replace")
            if kind == 0x601:
                return [item(x) for x in struct.unpack(
                    "<%dI" % (n // 4), raw[:n // 4 * 4])[:200]
                    if struct.unpack_from("<I", data, base + x + 4)[0]
                    == 0x101]
            return None

        out = {}
        toc = struct.unpack_from("<I", data, base)[0]
        for _ in range(8):
            _size, _magic, _id, after, count = struct.unpack_from(
                "<IIIII", data, base + toc)
            for i in range(min(count, 500)):
                key, at = struct.unpack_from(
                    "<II", data, base + toc + 20 + 12 * i)
                if key in (0x1004, 0x2002, 0x2010, 0xF017) \
                        and key not in out:
                    out[key] = item(at)
            if not after:
                break
            toc = after
    except struct.error:
        return None
    parts = out.get(0x1004)
    path = "/" + "/".join(parts) if isinstance(parts, list) and parts else None
    mount = out.get(0x2002)
    if path and isinstance(mount, str) and mount != "/" \
            and not path.startswith(mount.rstrip("/") + "/"):
        path = mount.rstrip("/") + path
    if not path and not _text(out.get(0xF017)):
        return None
    return {"path": path, "name": _text(out.get(0xF017)),
            "volume": _text(out.get(0x2010))}


def alias(data):
    """{"path", "name", "volume"} of an alias record, or None."""
    data = data if isinstance(data, bytes) else b""
    if data[:4] == b"book":
        return bookmark(data)
    if len(data) < 8:
        return None
    size, version = struct.unpack_from(">HH", data, 4)
    at = {2: 150, 3: 58}.get(version)
    if at is None:
        return None
    size, tags = min(size or len(data), len(data)), {}
    while at + 4 <= size:
        tag, n = struct.unpack_from(">HH", data, at)
        if tag == 0xFFFF:
            break
        tags.setdefault(tag, data[at + 4:at + 4 + n])
        at += 4 + n + (n & 1)

    def wide(tag):
        return tags.get(tag, b"")[2:].decode("utf-16-be", "replace") or None

    path = tags.get(18, b"").decode("utf-8", "replace").strip("\0")
    mount = tags.get(19, b"").decode("utf-8", "replace").strip("\0")
    if path:
        path = mount.rstrip("/") + "/" + path.lstrip("/")
    if not path and not wide(14):
        return None
    return {"path": path or None, "name": wide(14), "volume": wide(15)}


def _login(name, hidden, where):
    where = where or {}
    path = where.get("path")
    name = _text(name) or where.get("name") or (
        path.rsplit("/", 1)[-1] if path else None)
    return {"kind": "login", "name": name, "program": path,
            "volume": where.get("volume"), "hidden": hidden is True}


def login_items(d):
    """(login items, entries that could not be read) of the property list of
    macOS up to 10.12, or None where it is something else."""
    session = d.get("SessionItems")
    if not isinstance(session, dict):
        return None if d else ([], 0)
    out, bad = [], 0
    got = session.get("CustomListItems")
    for x in got if isinstance(got, list) else []:
        if not isinstance(x, dict):
            bad += 1
            continue
        more = x.get("CustomItemProperties")
        more = more if isinstance(more, dict) else {}
        old = more.get("com.apple.loginitem.legacyprefs")
        old = old if isinstance(old, dict) else {}
        where = alias(x.get("Alias")) or alias(x.get("Bookmark")) or {}
        if _text(old.get("Path")):
            where = dict(where, path=old["Path"])
        item = _login(x.get("Name"), more.get(
            "com.apple.loginitem.HideOnLaunch", old.get("Hide")), where)
        if item["name"] or item["program"]:
            out.append(item)
        else:
            bad += 1
    return out, bad


def agent_items(data):
    """(login items, entries that could not be read) of a user's archive of
    macOS 10.13 to 12, or None where it is something else."""
    a = _archive(data)
    if a is None:
        return None
    top = a.dict(a.top.get("root"))
    held = top.get("backgroundItems")
    if not isinstance(held, dict):
        return None
    out, bad = [], 0
    for box in a.list(held.get("allContainers")):
        inner = a.of(box, "internalItems")
        if not isinstance(inner, dict):
            continue
        # A hash table: a number of options, then its members.
        for x in a.list(inner) or [
                a.get(v) for k, v in inner.items() if k != "$class"]:
            if not isinstance(x, dict) or "bookmark" not in x:
                continue
            mark = a.of(x, "bookmark")
            raw = a.of(mark, "data") if isinstance(mark, dict) else mark
            if isinstance(raw, dict):
                raw = a.of(raw, "NS.data")
            item = _login(None, a.of(x, "hidden"), bookmark(raw))
            if item["name"] or item["program"]:
                out.append(item)
            else:
                bad += 1
    return out, bad


def account(d):
    """(user name, user number, the account's identifier) of a Mac's record
    of an account. Each value is in a list."""
    def first(key):
        v = d.get(key)
        return _text(v[0]) if isinstance(v, list) and v else None
    return first("name"), first("uid"), (first("generateduid") or "").upper()


def uid_of(identifier):
    """The user number in an identifier that macOS made from it, or None."""
    m = re.match(r"FFFFEEEE-DDDD-CCCC-BBBB-AAAA([0-9A-F]{8})$",
                 identifier or "", re.I)
    if not m:
        return None
    n = int(m.group(1), 16)
    return str(n - (1 << 32) if n >= 1 << 31 else n)


# ---- the list

def _key(path):
    """A path to compare by: macOS writes one below /private either way."""
    path = (path or "").rstrip("/").lower()
    return path[8:] if path.startswith("/private/") else path


def together(files):
    """The programs that start by themselves, from (path, what a file is, its
    match, its bytes, whether it was deleted) of each file of `classify`.
    Several Macs may be on one volume, such as in backups: each has a folder
    of its own that its files are below."""
    macs, unread, other = {}, [], []
    for path, kind, m, data, gone in files:
        root = m.group("root") if kind != "other" else ""
        mac = macs.setdefault(root, {
            "launch": [], "off": {}, "btm": [], "login": [], "names": {},
            "ids": {}, "agents": False})
        if kind == "other":
            if not gone:
                other.append(path)
            continue
        # What was deleted is listed where it is itself a program's own list.
        # The others say what is so now, and an old one must not.
        if gone and kind != "launch":
            continue
        user = m.groupdict().get("user") or m.groupdict().get("admin")
        if kind == "btm":
            got = background(data)
            if got:
                mac["btm"].append((int(m.group("version")), path, got))
        elif kind == "agent":
            got = agent_items(data)
            mac["agents"] = True
            for x in got[0] if got else []:
                mac["login"].append(dict(x, user=user, source=path))
            got = got if got and not got[1] else None
        else:
            d = plist(data)
            got = d
            if d is None:
                pass
            elif kind == "launch":
                # One without a name or a program says something else, such
                # as how much memory each daemon may use.
                job = launch(d)
                if job:
                    mac["launch"].append(dict(
                        job, kind=m.group("what").lower(), name=job["label"],
                        user=user, system=bool(m.group("system")),
                        source=path, deleted=gone))
            elif kind == "overrides":
                mac["off"][m.group("uid") or m.group("old")] = (
                    path, overrides(d))
            elif kind == "login":
                got = login_items(d)
                for x in got[0] if got else []:
                    mac["login"].append(dict(x, user=user, source=path,
                                             oldest=True))
                got = got if got and not got[1] else None
            elif kind == "account":
                name, uid, ident = account(d)
                if name and uid:
                    mac["names"][uid] = name
                    mac["ids"][ident] = uid
        # launchd leaves its own list empty where it has nothing to say.
        if not got and got != {} and not gone and kind != "account" \
                and (data or kind != "overrides"):
            unread.append(path)
    items, notes = [], []
    for root, mac in sorted(macs.items()):
        items += _of_mac(root, mac, notes)
    for x in items:
        x.setdefault("arguments", [])
        x.setdefault("when", [{"at": "login"}] if x["kind"] == "login" else [])
    # What came with macOS goes last: there are hundreds of them.
    items.sort(key=lambda x: (bool(x.get("system")), x["kind"] == "setting",
                              x["kind"] not in ("app", "login"),
                              (x.get("name") or x.get("program") or "")
                              .lower()))
    # There are hundreds that came with a Linux system: those go last.
    other.sort(key=lambda p: "/lib/systemd/" in p)
    return {"items": items, "unread": unread, "other": other, "notes": notes}


def _of_mac(root, mac, notes):
    def who(uid):
        return mac["names"].get(uid) or uid

    out, by_file = [], {}
    for x in mac["launch"]:
        # launchd's own list for the computer is about daemons, and the one
        # for a user about that user's agents.
        x["states"] = []
        for uid, (_path, held) in sorted(mac["off"].items(),
                                key=lambda o: (o[0] or "")):
            if x["deleted"] or x["label"] not in held \
                    or (x["kind"] == "daemon") != (uid is None):
                continue
            if x["user"] and mac["names"].get(uid, x["user"]) != x["user"]:
                continue
            x["states"].append({"by": "launchd", "off": held[x["label"]],
                                "user": who(uid) if uid else None})
        if not x["deleted"]:
            by_file[_key(x["source"][len(root):])] = x
        out.append(x)
    # A name in launchd's lists whose own file is not here: it is on another
    # volume, or is gone.
    here = {x["label"] for x in mac["launch"] if not x["deleted"]}
    left = {}
    for uid, (path, held) in sorted(mac["off"].items(),
                                    key=lambda o: (o[0] or "")):
        for label, off in held.items():
            if label not in here:
                left.setdefault(label, {
                    "kind": "setting", "name": label, "label": label,
                    "source": path, "system": False, "deleted": False,
                    "states": []})["states"].append({
                        "by": "launchd", "off": off,
                        "user": who(uid) if uid else None})
    out += left.values()
    mac["btm"].sort(key=lambda b: b[:2])
    for version, path, _got in mac["btm"][:-1]:
        notes.append(("older", path, mac["btm"][-1][1]))
    for version, path, got in mac["btm"][-1:]:
        if version not in CHECKED:
            notes.append(("version", path, version))
        for b in got["items"]:
            uid = uid_of(b["owner"]) or mac["ids"].get(b["owner"].upper())
            # -2 stands for the computer as a whole.
            user = None if uid == "-2" else who(uid) if uid else b["owner"]
            state = {"by": "macos", "off": not (b["enabled"] and b["allowed"]),
                     "enabled": b["enabled"], "allowed": b["allowed"],
                     "notified": b["notified"], "user": user}
            x = by_file.get(_key(b["file"])) \
                if b["kind"] in ("agent", "daemon") else None
            if x:
                x["states"].append(state)
                x["developer"] = x.get("developer") or b["developer"]
                x["listed"] = path
                continue
            out.append(dict(
                b, user=user, source=path, states=[state], system=False,
                label=b["identifier"], deleted=False,
                missing=b["kind"] in ("agent", "daemon"),
                when=[{"at": "login"}] if b["kind"] in ("app", "login")
                else []))
    for x in mac["login"]:
        x.update(states=[], system=False, deleted=False, label=None,
                 earlier=bool(mac["btm"]) or (
                     mac["agents"] and x.pop("oldest", False)))
        x.pop("oldest", None)
        out.append(x)
    return out
