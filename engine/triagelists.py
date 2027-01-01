"""What the lists under Triage hold, said once for each: which values a row
has, which of them are times of something that happened, and which file and
record the row came from.

The table with the boxes for the report, the CSV files, the timeline and the
case report are all made from this. A new list needs an entry in LISTS and the
texts it names, and then has all four. `tests/test_triagelists.py` fails for a
list on the screen that has none.

A time is an event only where the record says that something happened then.
An expiry, a date typed by an author, a time worked out from other records and
one whose zone nobody knows are values of the row and nothing more."""

import csv
import hashlib
import io
import json
import re
import zipfile

from . import text as text_mod
from .nodes import node_key

_t = text_mod.t

# How many rows go into the report with one press.
AT_ONCE = 500

TEXT, TIME, NUMBER, BYTES = "text", "time", "number", "bytes"

_ZONED = re.compile(r"(Z|[+-]\d\d:\d\d)$")
_CLOCK = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d")


class Column:
    """One value of a row. `event` names what happened at a time, or is a
    function of the row that gives the name or None. `told` is for a value
    that came to a list later: a row that was chosen before has none."""

    def __init__(self, key, kind=TEXT, event=None, get=None, told=False):
        self.key, self.kind, self.event = key, kind, event
        self.told = told
        self.get = get or (lambda r: r.get(key))

    @property
    def label(self):
        return _t("lists.col." + self.key)


def _cols(*names):
    return [n if isinstance(n, Column) else Column(n) for n in names]


def _time(key, event=None, get=None):
    return Column(key, TIME, event, get)


def _num(key, get=None):
    return Column(key, NUMBER, get=get)


def _size(key, get=None):
    return Column(key, BYTES, get=get)


class Section:
    """Rows of one shape. `rows` gives them from the list's result; `source`
    the path of the file one came from, `record` which record of it, `title`
    what the row is about, `entry` the file to open."""

    def __init__(self, name, rows, columns, title, source, record=None,
                 entry=None):
        self.name, self.rows, self.columns = name, rows, columns
        self.title, self.source = title, source
        self.record = record or (lambda r: None)
        self.entry = entry or (lambda r: r.get("entry"))


class List:
    def __init__(self, sections, notes=None):
        self.sections, self._notes = sections, notes

    def section(self, name):
        for s in self.sections:
            if s.name == name:
                return s
        raise KeyError(name)

    def notes(self, kind, got):
        """What the reader found wrong or left out, then what a list of this
        kind does not say."""
        out = [got.get("note")] + list(got.get("findings") or [])
        out += self._notes(got) if self._notes else []
        # The screens' own text, unless it also says what to click.
        about = text_mod.page("engine.json", "lists.about." + kind) \
            or text_mod.page("help.json", "%s.what" % kind)
        return [str(x) for x in dict.fromkeys(out + [about]) if x]


# -- the pieces the entries below use --------------------------------------

def _of(key):
    return lambda got: got.get(key) or []


def _path_of(key="entry"):
    return lambda r: (r.get(key) or {}).get("path")


def _ref(name, *keys):
    """A record by its number or place; None where a result has none, as
    those kept by an earlier version."""
    def record(r):
        vals = [r.get(k) for k in keys]
        return None if None in vals else _t("lists.ref." + name, *vals)
    return record


def _joined(key, sep=", "):
    def get(r):
        v = r.get(key)
        return sep.join(str(x) for x in v) if isinstance(v, (list, tuple)) \
            else v
    return get


def _yes(key):
    return Column(key, get=lambda r: _t("lists.yes") if r.get(key) else None)


def _nested(got, outer, inner, **named):
    """The rows in each of a list of things, with values of the thing."""
    for x in got.get(outer) or []:
        more = {k: x.get(v) for k, v in named.items()}
        for r in x.get(inner) or []:
            yield dict(more, **r)


def _with_file(got, rows, files, key):
    """Rows that name their file by its number."""
    held = got.get(files) or []
    for r in got.get(rows) or []:
        yield dict(r, _file=held[r[key]] if r.get(key) is not None
                   and r[key] < len(held) else {})


def _file(key):
    return lambda r: r["_file"].get(key)


def _log_notes(got):
    out = []
    total = got.get("total_events") or 0
    if got.get("truncated"):
        out.append(_t("lists.newest", len(got.get("events") or []), total))
    for log in got.get("logs") or []:
        name = log.get("source") or log.get("name")
        out += ["%s: %s" % (name, x) for x in
                [log.get("error")] + list(log.get("findings") or []) if x]
    return out


def _cut_note(key, count):
    def notes(got):
        have, all_ = len(got.get(key) or []), got.get(count) or 0
        return [_t("lists.first", have, all_)] if all_ > have else []
    return notes


# -- each list -------------------------------------------------------------

def _bin_source(r):
    if r.get("source") == "INFO2":
        return "/%s/%s/INFO2" % (r.get("bin"), r.get("sid"))
    return r.get("i_path") or r.get("r_path")


def _jumps(got):
    for x in _nested(got, "jumplists", "entries", list_kind="kind",
                     app_id="app_id", source="source", list_entry="entry"):
        # The number of an entry has the name its file has elsewhere.
        target = x.get("target") or {}
        yield dict(
            x, target_path=x.get("path") or target.get("path")
            or x.get("target_path"),
            number=x.get("entry") if x["list_kind"] == "automatic" else None,
            entry=x["list_entry"],
            machine_id=x.get("hostname") or x.get("machine_id"),
            volume_serial=x.get("volume_serial")
            or target.get("volume_serial"),
            target_created=x.get("target_created") or target.get("created"),
            target_modified=x.get("target_modified")
            or target.get("modified"))


def _jump_ref(r):
    return _t("lists.ref.entry", r["number"]) if r["number"] is not None \
        else _ref("offset", "offset")(r)


def _jump_notes(got):
    out = ["%s: %s" % (x.get("source"), f) for x in got.get("jumplists") or []
           for f in x.get("findings") or []]
    st = got.get("stat") or {}
    for key in ("empty", "unparsed", "jumplists_empty", "jumplists_unparsed",
                "reused"):
        if st.get(key):
            out.append(_t("lists.lnk." + key, st[key]))
    return out


def _browser_notes(got):
    out = []
    if any(map(_recovered, got.get("history") or [])):
        out.append(text_mod.page("help.json", "recovered_browser_rows"))
    for key, count in (("history", "history_count"),
                       ("cookies", "cookie_count")):
        out += _cut_note(key, count)(got)
    return out


def _recovered(r):
    """Whether a row is from the free space of a database, or was put out of
    use by its -wal file, and so may be wrong. One from a deleted file is
    read like any other."""
    return bool(r.get("deleted")
                and (r.get("page") is not None or r.get("from")))


def _apart(r):
    """Whether a row is deleted or recovered, and is listed apart from the
    others. That an app marked something as deleted is a record like any
    other, so that does not count."""
    return bool(r.get("deleted") or r.get("older") or r.get("leftover")
                or _file_gone(r))


def _file_gone(r):
    """Whether the file a row was read from is a deleted one."""
    return bool(r.get("file_deleted") or r.get("deleted_entry") or any(
        isinstance(r.get(k), dict) and r[k].get("deleted")
        for k in ("_file", "entry", "store_entry")))


def _from_gone():
    return Column("state", get=lambda r: _t("lists.state.file_deleted")
                  if _file_gone(r) else None, told=True)


def _recovered_ref(r):
    return _t("lists.ref.page", r["page"]) if r.get("page") is not None \
        else r.get("from")


def _how_gone(r):
    return None if not r.get("deleted") else \
        _t("lists.state." + ("recovered" if _recovered(r) else "deleted"))


def _visit_ref(r):
    return _recovered_ref(r) if _recovered(r) else (
        _ref("visit", "visit")(r) or _row_ref(r))


def _row_ref(r):
    return _ref("row", "row")(r) or _ref("place", "place")(r)


def _visit(r):
    if _recovered(r):
        return "visit_recovered"
    # The record says when the page was last seen, without a visit of it.
    return "last_visit" if r.get("place") is not None \
        or (r.get("note") or "").startswith("no visit") else "visit"


def _hive(name):
    return lambda r: r.get("hive") or _t("lists.source.hive", name)


def _shim(got):
    return _nested(got, "shimcache", "entries", control_set="control_set",
                   windows="windows", hive="hive", format="format")


def _executed(r):
    v = r.get("executed")
    return None if v is None else _t("lists.yes" if v else "lists.no")


def _amcache(key):
    return lambda got: (got.get("amcache") or {}).get(key) or []


def _appcompat_notes(got):
    return list((got.get("amcache") or {}).get("findings") or []) + [
        f for s in got.get("shimcache") or [] for f in s.get("findings") or []]


def _runs(r):
    return r.get("run_times") or ([r["last_run"]] if r.get("last_run") else [])


def _prefetch_notes(got):
    return [_t("lists.prefetch." + k, got[k])
            for k in ("failed", "undecoded", "reused") if got.get(k)] + ["%s: %s" % (r.get("source"), f)
                              for r in got.get("items") or []
                              for f in r.get("findings") or []]


def _event_title(r):
    return " ".join(str(x) for x in (r.get("event_id"), r.get("description")
                                     or r.get("provider")) if x is not None)


def _state(*names):
    """The marks a row has, such as that its log is a deleted file."""
    return Column("state", get=lambda r: ", ".join(
        _t("lists.state." + n) for n in names if r.get(n)) or None)


def _bags(got):
    for r in _nested(got, "users", "entries", user="user", source="source"):
        yield r


def _bag_written(r):
    # The time a folder was last opened is the better one where there is one.
    return None if r.get("last_opened") else "bag_key"


def _mail_text(r):
    return r.get("text") or r.get("body") or r.get("html_text")


def _attached(r):
    return ", ".join(str(a.get("filename") or a.get("name") or "?")
                     for a in r.get("attachments") or []) or None


def _date(r):
    # In a PST the two below are what is behind this one.
    if not r.get("submitted") and not r.get("delivered"):
        return "mail_date"
    return None


def _store_ref(r):
    return _ref("offset", "offset")(r) or _ref("node", "nid")(r)


def _mail_notes(got):
    return _cut_note("messages", "count")(got)


def _task_result(r):
    v = r.get("last_result")
    return None if v is None or not (r.get("last_run")
                                     or r.get("last_run_local")) \
        else "0x%X" % (v & 0xFFFFFFFF)


def _programs(got):
    held = got.get("entries") or {}
    for r in got.get("programs") or []:
        yield dict(r, entry=held.get(r.get("windows")) or got.get("entry"))


def _srum_total(r):
    return None if r.get("ran_last") else "srum_recorded"


def _srum_notes(got):
    return [text_mod.page("help.json", "srum.other").replace(
        "{tables}", ", ".join("%s (%d)" % (o["name"], o["rows"])
                              for o in got["other"]))] \
        if got.get("other") else []


def _access_stop(r):
    return "access_stop" if r.get("stopped") != r.get("started") else None


def _resources(*keys):
    def get(r):
        return "; ".join(" ".join(str(q[k]) for k in keys if q.get(k))
                         for q in r.get("resources") or []
                         if any(q.get(k) for k in keys)
                         and not str(q.get("type")).startswith("internal")) \
            or None
    return get


def _login_time(r):
    if r.get("kind") == "clock":
        return "login_clock_" + str(r.get("clock"))
    return "login_" + str(r.get("kind"))


def _login_end(r):
    # Only the end the file has. The others are worked out from the next
    # sign-in or from the computer's start, which are in the list themselves.
    return "login_end" if r.get("ended_by") == "end" else None


def _login_what(r):
    return _t("lists.ev." + _login_time(r))


def _ended(r):
    how = r.get("ended_by")
    return _t("lists.ended." + how) if how else None


def _who(r):
    return r.get("user") or r.get("kernel") or (
        str(r["uid"]) if r.get("uid") is not None else "")


def _login_title(r):
    return " ".join(x for x in (_who(r), r.get("line"), r.get("host")
                                or r.get("address")) if x)


def _command_notes(got):
    return [_t("lists.untimed", f.get("path"), f.get("modified") or "?")
            for f in got.get("files") or []
            if f.get("commands") and not f.get("timed")]


def _log_names(r):
    return "; ".join("%s (%s %s)" % (n.get("name"), n.get("from"),
                                     n.get("source"))
                     for n in r.get("names") or []) or None


def _usn_notes(got):
    st, j = got.get("stats") or {}, got.get("journal") or {}
    out = [j.get("note")]
    if st.get("resyncs"):
        out.append(_t("lists.usn.resyncs", st["resyncs"],
                      st.get("resync_bytes") or 0))
    if st.get("truncated"):
        out.append(_t("lists.usn.truncated"))
    return [x for x in out if x]


def _wallet_notes(got):
    c = got.get("coverage") or {}
    out = [_t("lists.wallets.secret")]
    if c:
        out.append(_t("lists.wallets.coverage", c.get("read") or 0,
                      c.get("unreadable") or 0, c.get("partial") or 0,
                      c.get("limit") or 0))
    if c.get("reused"):
        out.append(_t("server.reused", format(c["reused"], ",")))
    for key, count in (("near_misses", "near_miss_count"),
                       ("addresses", "address_count")):
        out += _cut_note(key, count)(got)
    return out


def _ui(key, **named):
    """A text of the screens, for what is worded there already."""
    said = text_mod.page("ui.json", key)
    for k, v in named.items():
        said = said.replace("{%s}" % k, str(v))
    return said


def _messages(got):
    held = got.get("sources") or {}
    for r in got.get("messages") or []:
        yield dict(r, entry=(held.get(r.get("source")) or {}).get("entry"))


def _message_what(r):
    kind = r.get("kind") or "message"
    return ("sent" if r.get("from_me") else "received") \
        if kind == "message" else kind


def _message_time(r):
    # Without a kind there is only a time, and no telling of what.
    if not r.get("kind"):
        return None
    return "msg_recovered" if _recovered(r) else "msg_" + _message_what(r)


def _message_read(r):
    return "msg_read_there" if r.get("from_me") else "msg_read_here"


def _message_text(r):
    # A character stands where a file sent with the message is in its text.
    return (r.get("text") or "").replace("\ufffc", " ").strip()


def _message_from(r):
    return _ui("messages.owner") if r.get("from_me") else \
        r.get("sender") or _ui("messages.nobody")


def _message_state(r):
    return _t("lists.state.recovered") if _recovered(r) else \
        _ui("messages.deleted") if r.get("removed") else _how_gone(r)


def _message_files(r):
    return "; ".join(
        (a.get("path") or a.get("name") or _ui("messages.unnamed"))
        + ("" if a.get("entry") else ", " + _ui("messages.not_here"))
        for a in r.get("attachments") or []) or None


def _message_notes(got):
    out = _cut_note("messages", "total")(got)
    if any(map(_recovered, got.get("messages") or [])):
        out.append(text_mod.page("help.json", "messages.recovered"))
    return out


def _usage(got):
    held = got.get("sources") or {}
    for r in got.get("items") or []:
        yield dict(r, entry=held.get(r.get("source")))


def _usage_start(r):
    return "app_%s" % r["kind"] if r.get("kind") else None


def _usage_end(r):
    if r.get("kind") in (None, "install", "remove") \
            or r.get("end") == r.get("start"):
        return None
    return "app_%s_end" % r["kind"]


def _usage_title(r):
    said = " ".join(dict.fromkeys(str(x) for x in (
        r.get("app"), r.get("url") or r.get("site") or r.get("title")) if x)) \
        or _ui("appusage.unnamed")
    return "%s (%s)" % (said, _ui("appusage.device", device=r["device"])) \
        if r.get("device") else said


def _usage_ref(r):
    return ", ".join(list(r.get("records") or [])
                     + [x for x in [_ref("row", "row")(r)] if x]) or None


def _usage_notes(got):
    other = got.get("other") or []
    return _cut_note("items", "total")(got) + ([_t(
        "lists.usage.other", ", ".join("%s (%d)" % (o["name"], o["rows"])
                                       if o.get("rows") else o["name"]
                                       for o in other))] if other else [])


def _set_time(t):
    """A time in a launch agent's calendar. A part that is not given stands
    for every one."""
    hour, minute = t.get("hour"), t.get("minute")
    out = [_ui("autostart." + k, n=t[k]) for k in ("month", "day")
           if t.get(k) is not None]
    if t.get("weekday") is not None:
        out.append(_ui("autostart.weekday.%d" % (t["weekday"] % 7)))
    if hour is not None and minute is not None:
        out.append("%02d:%02d" % (hour, minute))
    elif hour is not None or minute is not None:
        out.append(_ui("autostart.hour", n="%02d" % hour)
                   if hour is not None
                   else _ui("autostart.minute", n="%02d" % minute))
    return " ".join(out)


def _starts(r):
    out = []
    for w in r.get("when") or []:
        at = w.get("at")
        if at == "load":
            at = "start" if r.get("kind") == "daemon" else "login"
        what = ", ".join(map(_set_time, w.get("times") or [])) \
            if at == "calendar" else w.get("what")
        out.append(_ui("autostart.when.%s" % at, n=w.get("seconds"),
                       what=what))
    return "; ".join(out) or None


def _setting(s):
    if s.get("by") == "launchd":
        what = _ui("autostart.launchd_off" if s.get("off")
                   else "autostart.launchd_on")
    else:
        what = _ui("autostart.listed", state=", ".join(_ui("autostart." + (
            yes if s.get(key) else no)) for key, yes, no in (
                ("enabled", "enabled", "disabled"),
                ("allowed", "allowed", "refused"),
                ("notified", "notified", "not_notified"))))
    return _ui("autostart.for", what=what, user=s["user"]) \
        if s.get("user") else what


def _start_state(r):
    states = r.get("states") or []
    out = []
    if r.get("deleted"):
        out.append(_ui("autostart.deleted"))
    if r.get("off") and not any(s.get("by") == "launchd" for s in states):
        out.append(_ui("autostart.off_itself"))
    if r.get("kind") == "setting":
        out.append(_ui("autostart.no_file"))
    if r.get("missing"):
        out.append(_ui("autostart.missing", path=r.get("file") or ""))
    if r.get("earlier"):
        out.append(_ui("autostart.earlier"))
    return "; ".join(out + [_setting(s) for s in states]) or None


def _start_name(r):
    return r.get("name") or r.get("label") or r.get("program") \
        or _ui("autostart.unnamed")


def _command(r):
    return " ".join(r.get("arguments") or []) or r.get("program") \
        or r.get("file")


_SHOWN_USER = Column("user", get=lambda r: r.get("user") or r.get("user_id"))
_WINDOWS = Column("windows")
_WALLET = dict(source=lambda r: r.get("path"), record=_ref("offset", "offset"))

LISTS = {
    "recyclebin": List([Section(
        "items", _of("items"), _cols(
            "original_path", _time("deleted_at", "recycled"),
            _size("size", lambda r: r.get("size") if r.get("size") is not None
                  else r.get("recoverable_size")),
            "sid", Column("content", get=lambda r: r.get("r_path")),
            Column("missing", get=lambda r: r.get("orphan") and _t(
                "lists.orphan." + r["orphan"])), _from_gone()),
        lambda r: r.get("original_path") or r.get("r_name"), _bin_source,
        lambda r: _ref("number", "index")(r)
        if r.get("source") == "INFO2" else None)]),

    "lnk": List([Section(
        "shortcuts", _of("items"), _cols(
            "target_path", "arguments", _size("target_size"),
            _time("target_created", "lnk_created"),
            _time("target_modified", "lnk_modified"),
            _time("target_accessed", "lnk_accessed"),
            "drive_type", "volume_serial", "volume_label", "machine_id",
            "mac_address", "working_dir", "description", _from_gone()),
        lambda r: r.get("target_path") or r.get("source_name"),
        lambda r: r.get("source")),
        Section(
        "jumplists", _jumps, _cols(
            "target_path", _time("accessed", "jump_opened"),
            _num("access_count"), _yes("pinned"),
            Column("list_kind", get=lambda r: _t(
                "lists.jump." + r["list_kind"])), "app_id",
            _time("target_created", "lnk_created"),
            _time("target_modified", "lnk_modified"),
            _time("target_accessed", "lnk_accessed"),
            "volume_serial", "machine_id", "arguments", _from_gone()),
        lambda r: r.get("target_path"), lambda r: r.get("source"),
        _jump_ref)], _jump_notes),

    "browser": List([Section(
        "history", _of("history"), _cols(
            "url", "title", _time("visited_at", _visit), "transition",
            _num("visit_count"), "product",
            Column("deleted", get=_how_gone), "note"),
        lambda r: r.get("title") or r.get("url"), lambda r: r.get("db"),
        _visit_ref),
        Section(
        "downloads", _of("downloads"), _cols(
            "target", "url", _time("started_at", "download"),
            _time("finished_at", "download_end"), _size("total_bytes"),
            Column("status", get=lambda r: r.get("state")), "product",
            _yes("deleted"), "note"),
        lambda r: r.get("target") or r.get("url"), lambda r: r.get("db"),
        _row_ref),
        Section(
        "cookies", _of("cookies"), _cols(
            "host", "name", Column("cookie_path", get=lambda r: r.get("path")),
            _time("created_at", "cookie_made"),
            _time("last_access", "cookie_used"), _time("expires_at"),
            "value", _yes("encrypted"), _yes("secure"), _yes("http_only"),
            "product", _yes("deleted"), "note"),
        lambda r: "%s %s" % (r.get("host") or "", r.get("name") or ""),
        lambda r: r.get("db"),
        lambda r: _t("lists.ref.cookie", r.get("host"), r.get("path"),
                     r.get("name"))),
        Section(
        "cache", _of("cache"), _cols(
            "url", _time("created", "cached"),
            _time("last_fetched", "cache_fetched"),
            _time("last_used", "cache_used"),
            _time("last_modified", "cache_changed"),
            _num("fetched_count"), "content_type", _num("status"),
            _size("size"), "product", "note"),
        lambda r: r.get("url"), lambda r: r.get("path"),
        _ref("offset", "offset"))], _browser_notes),

    "appcompat": List([Section(
        "shimcache", _shim, _cols(
            Column("program", get=lambda r: r.get("path")),
            _time("file_modified", "shim_modified",
                  lambda r: r.get("modified")),
            _time("updated", "shim_updated"),
            Column("executed", get=_executed), "windows"),
        lambda r: r.get("path"), _hive("SYSTEM"),
        _ref("shim", "control_set", "order")),
        Section(
        "files", _amcache("files"), _cols(
            Column("program", get=lambda r: r.get("path") or r.get("name")),
            "sha1", _size("size"), "publisher", "product", "version",
            _time("key_modified", "amcache_file"),
            _time("file_modified", "amcache_modified"),
            _time("file_created", "amcache_created"),
            _time("linked_at"), "windows"),
        lambda r: r.get("path") or r.get("name"), _hive("Amcache.hve"),
        _ref("key", "key")),
        Section(
        "programs", _amcache("programs"), _cols(
            "name", "version", "publisher", "install_date",
            Column("folder", get=lambda r: r.get("root")),
            _time("key_modified", "amcache_program"), "windows"),
        lambda r: r.get("name"), _hive("Amcache.hve"),
        _ref("key", "key"))], _appcompat_notes),

    "prefetch": List([Section(
        "items", _of("items"), _cols(
            "name", _time("run_times", "prefetch", _runs), _num("run_count"),
            _num("file_count"), "path_hash", _from_gone()),
        lambda r: r.get("name"), lambda r: r.get("source"))],
        _prefetch_notes),

    "evtx": List([Section(
        "events", lambda got: _with_file(got, "events", "logs", "log"), _cols(
            _time("time", "event"), "event_id", "description", "provider",
            "channel", "computer", "level",
            _state("deleted", "damaged", "leftover", "undecoded")),
        _event_title, _file("source"), _ref("number", "record_id"),
        _file("entry"))], _log_notes),

    "usn": List([Section(
        "records", _of("records"), _cols(
            _time("timestamp", "usn"), "name",
            Column("reasons", get=_joined("reasons")), _yes("is_dir"),
            _num("mft"), _num("parent_mft"), "note"),
        lambda r: "%s: %s" % (r.get("name") or "?",
                              ", ".join(r.get("reasons") or [])),
        lambda r: "/$Extend/$UsnJrnl:$J", _ref("usn", "usn"))], _usn_notes),

    "logfile": List([Section(
        "records", _of("records"), _cols(
            Column("operation", get=lambda r: " / ".join(
                x for x in (r.get("redo_name"), r.get("undo_name")) if x)
                or r.get("type")),
            _num("transaction"), _num("target_vcn"),
            Column("names", get=_log_names)),
        lambda r: _log_names(r) or r.get("redo_name") or r.get("type"),
        lambda r: "/$LogFile", _ref("lsn", "lsn", "offset"))],
        lambda got: list((got.get("report") or {}).get("findings") or [])),

    "shellbags": List([Section(
        "entries", _bags, _cols(
            "path", Column("item", get=lambda r: r.get("kind")),
            _time("last_opened", "bag_opened"),
            _time("key_written", _bag_written),
            _time("shell_created"), _time("shell_modified"),
            _time("shell_accessed"), "user"),
        lambda r: r.get("path"), lambda r: r.get("source"),
        _ref("key", "key"))],
        lambda got: ["%s: %s" % (u.get("source"), f)
                     for u in got.get("users") or []
                     for f in u.get("findings") or []]),

    "mail": List([Section(
        "messages", _of("messages"), _cols(
            _time("date", _date), _time("submitted", "mail_sent"),
            _time("delivered", "mail_delivered"), "date_raw",
            Column("from", get=_joined("from")),
            Column("to", get=_joined("to")), Column("cc", get=_joined("cc")),
            Column("bcc", get=_joined("bcc")), "subject", "folder",
            "message_id", Column("attachments", get=_attached),
            Column("deleted", get=lambda r: _t("lists.yes")
                   if r.get("deleted_flag") else None),
            Column("body", get=_mail_text), _from_gone()),
        lambda r: r.get("subject") or _t("lists.no_subject"),
        lambda r: r.get("store"), _store_ref,
        lambda r: r.get("store_entry"))], _mail_notes),

    "leveldb": List([Section(
        "local_storage", _of("local_storage"), _cols(
            "origin", Column("item_key", get=lambda r: r.get("key")), "value",
            "store", "partition",
            _state("deleted", "older", "file_deleted")),
        lambda r: "%s %s" % (r.get("origin") or "", r.get("key") or ""),
        lambda r: r.get("file"), _ref("sequence", "sequence"))],
        lambda got: _cut_note("local_storage", "total")(got) + (
            [_t("lists.leveldb.unreadable", got["unreadable"])]
            if got.get("unreadable") else []) + (
            [_t("server.reused", got["reused"])]
            if got.get("reused") else [])),

    "vss": List([Section(
        "snapshots", _of("snapshots"), _cols(
            _time("created_at", "shadow"), "copy_id", _size("volume_size"),
            Column("missing", get=lambda r: r.get("unsupported"))),
        lambda r: r.get("copy_id") or r.get("id"),
        lambda r: _t("lists.source.vss"), _ref("key", "id"))]),

    "snapshots": List([Section(
        "snapshots", _of("snapshots"), _cols(
            _time("created_at", "snapshot"), "name", _yes("dataless")),
        lambda r: r.get("name"), lambda r: _t("lists.source.apfs"),
        _ref("xid", "snapshot_xid"))]),

    "wallets": List([Section(
        "phrases", _of("phrases"), _cols(
            Column("phrase", get=lambda r: r.get("redacted")),
            _num("words"), _yes("uneven")),
        lambda r: r.get("redacted"), **_WALLET),
        Section(
        "near_misses", _of("near_misses"), _cols(
            Column("phrase", get=lambda r: r.get("redacted")),
            _num("words")),
        lambda r: r.get("redacted"), **_WALLET),
        Section(
        "files", _of("files"), _cols(
            "name", Column("item", get=lambda r: r.get("kind")), "form",
            _size("size")),
        lambda r: r.get("name"), lambda r: r.get("path")),
        Section(
        "addresses", _of("addresses"), _cols(
            "value", Column("item", get=lambda r: r.get("kind")), "form",
            _yes("unverified")),
        lambda r: r.get("value"), **_WALLET)], _wallet_notes),

    "tasks": List([Section(
        "items", _of("items"), _cols(
            Column("task", get=lambda r: r.get("path")), "summary",
            Column("triggers", get=_joined("triggers", "; ")),
            Column("user", get=lambda r: r.get("user_name")
                   or r.get("user")), "author",
            _time("last_run", "task_run"),
            _time("last_run_local", "task_run"),
            _time("last_completed", "task_done"),
            Column("last_result", get=_task_result),
            _time("created", "task_made"),
            Column("registered"), Column("enabled", get=lambda r: None
                   if r.get("enabled") is None else _t(
                       "lists.yes" if r["enabled"] else "lists.no")),
            _yes("hidden"), Column("remarks", get=_joined("findings", " ")),
            Column("registry_hive", get=lambda r: r.get("hive")), "windows"),
        lambda r: r.get("path"),
        lambda r: r.get("source") or _hive("SOFTWARE")(r),
        _ref("key", "id"))]),

    "srum": List([Section(
        "programs", _programs, _cols(
            "program", Column("program_path", get=lambda r: r.get("path")
                              or r.get("package")), "services",
            "user", _time("ran_first"), _time("ran_last", "srum_ran"),
            _time("recorded_first", get=lambda r: r.get("first")),
            _time("recorded_last", _srum_total, lambda r: r.get("last")),
            _size("sent"), _size("received"), _size("read"),
            _size("written"), _num("focus_seconds"), "windows"),
        lambda r: r.get("path") or r.get("package") or r.get("program"),
        lambda r: (r.get("entry") or {}).get("path"),
        _ref("total", "records"))], _srum_notes),

    "winsearch": List([Section(
        "items", _of("items"), _cols(
            Column("item_path", get=lambda r: r.get("path") or r.get("url")),
            "title", _time("indexed", "indexed"),
            _time("created", "index_created"),
            _time("modified", "index_modified"),
            _time("accessed", "index_accessed"),
            _time("received", "index_received"), _size("size"), "type",
            "owner", Column("from", get=lambda r: r.get("from")
                            or r.get("from_address")), "to_address",
            _yes("gone"), "summary"),
        lambda r: r.get("path") or r.get("title") or r.get("name")
        or r.get("url"), lambda r: r.get("source"), _ref("row", "id"))]),

    "messages": List([Section(
        "messages", _messages, _cols(
            _time("at", _message_time),
            Column("what", get=lambda r: _ui(
                "messages." + _message_what(r))),
            Column("from", get=_message_from),
            Column("chat", get=lambda r: r.get("chat_name") or r.get("chat")),
            Column("people", get=_joined("people")),
            Column("body", get=_message_text),
            Column("earlier", get=lambda r: "\n".join(
                "%s: %s" % (x.get("at") or "?", x.get("text") or _ui(
                    "messages.no_text")) for x in r.get("edits") or [])),
            Column("attachments", get=_message_files), "service",
            Column("own_address", get=lambda r: r.get("own")),
            _time("delivered", "msg_delivered",
                  lambda r: r.get("delivered_at")),
            _time("read_at", _message_read),
            _time("removed_at", "msg_deleted"),
            Column("state", get=_message_state),
            Column("note", get=_joined("notes", "; "))),
        lambda r: "%s: %s" % (_message_from(r), _message_text(r) or _ui(
            "messages.only_files" if r.get("attachments")
            else "messages.no_text")), lambda r: r.get("source"),
        lambda r: _recovered_ref(r) if _recovered(r)
        else _ref("message", "id")(r))], _message_notes),

    "appusage": List([Section(
        "items", _usage, _cols(
            Column("what", get=lambda r: _ui("appusage.%s" % r.get("kind"))),
            Column("app", get=lambda r: r.get("app")),
            _time("started", _usage_start, lambda r: r.get("start")),
            _time("end", _usage_end), _num("seconds"), "url", "site",
            "title", "version", "device"),
        _usage_title, lambda r: r.get("source"), _usage_ref)],
        _usage_notes),

    "autostart": List([Section(
        "items", lambda got: _usage(got), _cols(
            Column("name", get=_start_name),
            Column("item", get=lambda r: _ui(
                "autostart.%s" % r.get("kind"))),
            Column("command", get=_command), Column("starts", get=_starts),
            Column("state", get=_start_state), "user", "runs_as", "container",
            "developer", "volume", _yes("hidden"),
            Column("system", get=lambda r: _t("lists.yes")
                   if r.get("system") else None)),
        _start_name, lambda r: r.get("source"),
        lambda r: r.get("label") or r.get("identifier"))]),

    "bam": List([Section(
        "items", _of("items"), _cols(
            "program", _time("last_run", "bam"), _SHOWN_USER, "user_id",
            "moderator", _WINDOWS),
        lambda r: r.get("program"), _path_of(),
        _ref("bam", "moderator", "user_id"))]),

    "access": List([Section(
        "items", _of("items"), _cols(
            "what", "program", _time("started", "access_start"),
            _time("stopped", _access_stop), _yes("in_use"), "permission",
            _yes("blocked"), _SHOWN_USER, "kept", _WINDOWS),
        lambda r: "%s: %s" % (r.get("what"), r.get("program")), _path_of(),
        lambda r: _t("lists.ref.access", r.get("what"), r.get("program")))]),

    "powershell": List([Section(
        "items", lambda got: _with_file(got, "items", "files", "file"), _cols(
            "command", Column("user", get=_file("user")),
            Column("host", get=_file("host")),
            _time("saved_by", get=_file("modified"))),
        lambda r: r.get("command"), _file("path"), _ref("command", "number"),
        _file("entry"))]),

    "defender": List([Section(
        "items", _of("items"), _cols(
            "threat", _time("detected", "defender_found"),
            _time("dealt_with", "defender_done"), "severity", "category",
            Column("status"), Column("resources", get=_resources(
                "type", "path")),
            Column("hashes", get=_resources("md5", "sha1", "sha256")),
            "user", "process",
            Column("found_how", get=lambda r: r.get("source")), "origin",
            "execution", "error", "quarantine", _yes("deleted"),
            Column("missing", get=lambda r: r.get("partial")), _WINDOWS),
        lambda r: r.get("threat"), _path_of(),
        _ref("detection", "detection_id"))]),

    "linuxlogs": List([Section(
        "events", lambda got: _with_file(got, "events", "logs", "log"), _cols(
            _time("time", "log_line"), "program", _num("pid"), "text", "host",
            "unit", Column("exe"), _num("uid"),
            _state("deleted", "guessed")),
        lambda r: " ".join(x for x in (
            "%s:" % r["program"] if r.get("program") else "",
            r.get("text") or "") if x),
        _file("source"), _ref("line", "line"), _file("entry"))], _log_notes),

    "logins": List([Section(
        "items", _of("items"), _cols(
            Column("what", get=_login_what), _time("time", _login_time),
            _time("end", _login_end), Column("ended_by", get=_ended),
            Column("user", get=lambda r: r.get("user")), _num("uid"),
            Column("terminal", get=lambda r: r.get("line")), "host",
            "address", "kernel", _yes("deleted")),
        _login_title, lambda r: r.get("source"),
        _ref("offset", "offset"))]),

    "commands": List([Section(
        "items", lambda got: _with_file(got, "items", "files", "file"), _cols(
            "command", _time("time", "command"),
            Column("shell", get=_file("shell")),
            Column("deleted", get=lambda r: _t("lists.yes")
                   if r["_file"].get("deleted") else None)),
        lambda r: r.get("command"), _file("path"), _ref("line", "line"),
        _file("entry"))], _command_notes),
}

# -- what is made from them ------------------------------------------------


def name_of(kind, section=None):
    """What a list, or one part of it, is called."""
    name = _t("lists.name." + kind)
    if section is None or len(LISTS[kind].sections) == 1:
        return name
    return "%s, %s" % (name, _t("lists.part." + section))


def _clean(v):
    """A value as text or a whole number, which is what can be kept, shown
    and written to a file without becoming another."""
    if v is None or v == "":
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        v = v if isinstance(v, str) else json.dumps(v, default=str,
                                                    ensure_ascii=False)
        return v.encode("utf-8", "backslashreplace").decode("utf-8")
    return v


def _times(v):
    return [str(_clean(x)) for x in (v if isinstance(v, (list, tuple)) else [v])
            if x]


def zoned(when):
    return bool(_ZONED.search(when))


class Row:
    """One row, with its values worked out."""

    __slots__ = ("section", "raw", "values", "source", "record", "title")

    def __init__(self, section, raw):
        self.section, self.raw = section, raw
        self.values = {c.key: (_times(c.get(raw)) or None) if c.kind == TIME
                       else _clean(c.get(raw)) for c in section.columns}
        self.source = _clean(section.source(raw))
        self.record = _clean(section.record(raw))
        self.title = _clean(section.title(raw)) or ""

    def key(self):
        """The same for the same record read again, and for no other."""
        told = {c.key for c in self.section.columns if c.told}
        said = json.dumps([self.section.name, self.source, self.record,
                           {k: v for k, v in self.values.items()
                            if k not in told}], sort_keys=True)
        return hashlib.sha256(said.encode()).hexdigest()[:32]

    def words(self):
        return "\n".join(str(v) for v in [self.source, self.record, *(
            " ".join(x) if isinstance(x, list) else x
            for x in self.values.values())] if v is not None).lower()

    def kept(self):
        """What the case keeps of a row that is chosen for the report."""
        return {"section": self.section.name, "key": self.key(),
                "title": self.title, "source": self.source,
                "record": None if self.record is None else str(self.record),
                "cells": self.cells(), "deleted": self.apart()}

    def entry(self):
        return self.section.entry(self.raw) or None

    def deleted(self):
        r = self.raw
        return bool(r.get("deleted") or r.get("deleted_flag")
                    or _file_gone(r))

    def apart(self):
        return _apart(self.raw)

    def happened(self):
        """[(time, what happened)]: only what the record says."""
        out = []
        for c in self.section.columns:
            if c.kind != TIME or not c.event or not self.values[c.key]:
                continue
            what = c.event(self.raw) if callable(c.event) else c.event
            if what:
                # A mail without a zone has a remark after its time.
                out += [(when.split(" (")[0], what)
                        for when in self.values[c.key]
                        if _CLOCK.match(when)]
        return out

    def zone(self):
        """How the row's times are written."""
        kinds = {zoned(x) for c in self.section.columns if c.kind == TIME
                 for x in self.values[c.key] or []}
        return ", ".join(_t("lists.zone.utc" if k else "lists.zone.none")
                         for k in sorted(kinds, reverse=True))

    def cells(self):
        """[label, kind, value] of what the row has, for keeping."""
        return [[c.label, c.kind, self.values[c.key]]
                for c in self.section.columns
                if self.values[c.key] is not None]


class Reading:
    """One result of a list, on one volume."""

    def __init__(self, kind, got, read_at=None, examiner=None):
        self.kind, self.got = kind, got
        self.read_at, self.examiner = read_at, examiner
        self.list = LISTS[kind]
        self._rows = {}
        self._found = {}
        self._ordered = {}

    def sections(self):
        return [s.name for s in self.list.sections]

    def raw(self, section):
        if section not in self._rows:
            self._rows[section] = list(self.list.section(section)
                                       .rows(self.got))
        return self._rows[section]

    def rows(self, section=None):
        for s in self.list.sections:
            if section in (None, s.name):
                for r in self.raw(s.name):
                    yield Row(s, r)

    def row(self, section, at):
        return Row(self.list.section(section), self.raw(section)[at])

    def find(self, section, words):
        """The places of the rows with these words in what is shown of
        them."""
        words = (words or "").strip().lower()
        if not words:
            return range(len(self.raw(section)))
        if self._found.get("for") != (section, words):
            self._found = {"for": (section, words), "at": [
                i for i, row in enumerate(self.rows(section))
                if words in row.words()]}
        return self._found["at"]

    def ordered(self, section, words=""):
        """(the places find() gives, with the deleted and recovered rows
        after the others, how many of those there are)."""
        if self._ordered.get("for") != (section, words):
            raw, at = self.raw(section), self.find(section, words)
            gone = [i for i in at if _apart(raw[i])]
            if gone:
                at = [i for i in at if not _apart(raw[i])] + gone
            self._ordered = {"for": (section, words), "is": (at, len(gone))}
        return self._ordered["is"]

    def count(self):
        return sum(len(self.raw(s)) for s in self.sections())

    def notes(self):
        return self.list.notes(self.kind, self.got)


def events(reading, lo=None, hi=None, parse=None):
    """What a timeline takes from a reading: (events, rows without a time,
    events whose time has no zone, which are sorted as if it were UTC).
    `parse` gives a time as the timeline sorts it."""
    label = name_of(reading.kind)
    untimed = unzoned = 0
    out = []
    for row in reading.rows():
        happened = row.happened()
        if not happened:
            untimed += 1
            continue
        entry = row.entry()
        for when, what in happened:
            t = parse(when)
            if t is None or (lo and t < lo) or (hi and t > hi):
                continue
            unzoned += not zoned(when)
            out.append({
                "time": when, "sort": t.timestamp(),
                "action": _t("lists.ev." + what), "source": label,
                "name": row.title, "path": row.source or label,
                "is_dir": False, "deleted": row.deleted(), "size": None,
                "node": node_key(entry) if entry else None, "offset": None,
                "flagged": False, "list": reading.kind,
                "detail": row.record})
    return out, untimed, unzoned


def _csv(section, rows, exhibit, volume, safe):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([c.key for c in section.columns] + [
        "time_zone", "source_file", "source_record", "deleted_or_recovered",
        "exhibit", "volume"])
    n = gone = 0
    for row in rows:
        n += 1
        gone += row.apart()
        vals = [row.values[c.key] for c in section.columns] + [
            row.zone(), row.source, row.record,
            _t("lists.yes") if row.apart() else "", exhibit, volume]
        w.writerow(safe(dict(enumerate(
            "; ".join(v) if isinstance(v, list) else v
            for v in vals))).values())
    return n, gone, "\ufeff" + buf.getvalue()


def export(reading, exhibit, volume, about, safe):
    """(bytes of a ZIP, rows): a CSV file for each part of the list, and a
    text that says what they are and what is not in them. `about` is lines
    for its head; `safe` keeps a spreadsheet from running a value."""
    out, total, held = io.BytesIO(), 0, []
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for s in reading.list.sections:
            at, _gone = reading.ordered(s.name)
            n, gone, text = _csv(s, (reading.row(s.name, i) for i in at),
                                 exhibit, volume, safe)
            if not n and len(reading.list.sections) > 1:
                held.append("%s: 0" % name_of(reading.kind, s.name))
                continue
            data, name = text.encode("utf-8"), "%s-%s.csv" % (
                reading.kind, s.name)
            z.writestr(name, data)
            total += n
            held.append("%s: %s, %d. SHA-256 %s" % (
                name, name_of(reading.kind, s.name), n,
                hashlib.sha256(data).hexdigest()))
            if gone:
                held.append("  " + _t("lists.export.apart", gone))
        lines = about + ["", _t("lists.export.files")] + held + [
            "", _t("lists.export.how"), "", _t("lists.export.columns")] + [
            "%s: %s" % (k, v) for k, v in dict(
                (c.key, c.label) for s in reading.list.sections
                for c in s.columns).items()] + [
            "", _t("lists.export.limits")] + reading.notes()
        z.writestr("about.txt", "\ufeff" + "\r\n".join(
            x.replace("\n", "\r\n").encode("utf-8", "backslashreplace")
            .decode("utf-8") for x in lines) + "\r\n")
    return out.getvalue(), total
