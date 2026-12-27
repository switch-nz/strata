"""Windows scheduled tasks: the task files, and what the registry keeps.

Since Vista a task is an XML file under Windows\\System32\\Tasks and a record
in the SOFTWARE hive, under Schedule\\TaskCache. The record has what the task
does in a packed form, when it last ran, and the SHA-256 of the file as it
was registered, so either can show that the other was removed or changed.
Windows XP and Server 2003 had .job files under Windows\\Tasks instead
([MS-TSCH] 2.4), which later versions can still make.
"""
import datetime
import hashlib
import struct
import xml.etree.ElementTree as ET

from . import registry

TASKCACHE = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache"
MAX_FILE = 4 << 20

ACTION_EXEC = 0x6666
ACTION_COM = 0x7777
ACTION_EMAIL = 0x8888
ACTION_MESSAGE = 0x9999

DAYS = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday",
        "Saturday")


def _tag(el):
    return el.tag.rsplit("}", 1)[-1]


def _kids(el):
    return {_tag(c): c for c in el}


def _text(el, *path):
    for name in path:
        if el is None:
            return None
        el = _kids(el).get(name)
    return (el.text or "").strip() or None if el is not None else None


def _flag(el, *path):
    got = _text(el, *path)
    return None if got is None else got.lower() in ("true", "1")


def _span(text):
    """An XML duration (PT1H30M) in words; as it is if it is not one."""
    if not text or not text.startswith("P"):
        return text
    out, n, clock = [], "", False
    for ch in text[1:]:
        if ch == "T":
            clock = True
        elif ch.isdigit() or ch == ".":
            n += ch
        else:
            word = {"Y": "year", "D": "day", "H": "hour", "S": "second",
                    "W": "week", "M": "minute" if clock else "month"}.get(ch)
            if word is None or not n:
                return text
            if n != "0":
                out.append("%s %s%s" % (n, word, "" if n == "1" else "s"))
            n = ""
    return " ".join(out) or "0 seconds"


def _names(el):
    return ", ".join(_tag(c) for c in el) if el is not None else ""


def _trigger(el):
    kind, k = _tag(el), _kids(el)
    start = _text(el, "StartBoundary")
    what = {"BootTrigger": "when Windows starts",
            "RegistrationTrigger": "when the task is registered",
            "IdleTrigger": "when the computer is idle",
            "TimeTrigger": "once"}.get(kind)
    if kind == "LogonTrigger":
        user = _text(el, "UserId")
        what = "when %s logs on" % (user or "anyone")
    elif kind == "SessionStateChangeTrigger":
        what = "on %s%s" % (_text(el, "StateChange") or "a session change",
                            " of " + _text(el, "UserId")
                            if _text(el, "UserId") else "")
    elif kind == "EventTrigger":
        what = "on an event: " + (_text(el, "Subscription") or "")
    elif kind == "WnfStateChangeTrigger":
        what = "on a Windows notification: " + (_text(el, "StateName") or "")
    elif kind == "CalendarTrigger":
        if "ScheduleByDay" in k:
            n = _text(k["ScheduleByDay"], "DaysInterval") or "1"
            what = "every day" if n == "1" else "every %s days" % n
        elif "ScheduleByWeek" in k:
            w = k["ScheduleByWeek"]
            n = _text(w, "WeeksInterval") or "1"
            what = "every %s on %s" % (
                "week" if n == "1" else n + " weeks",
                _names(_kids(w).get("DaysOfWeek")) or "the day it starts")
        elif "ScheduleByMonth" in k:
            m = _kids(k["ScheduleByMonth"])
            days = ", ".join((d.text or "").strip()
                             for d in m.get("DaysOfMonth", ()))
            what = "on day %s of %s" % (days, _names(m.get("Months"))
                                        or "every month")
        elif "ScheduleByMonthDayOfWeek" in k:
            m = _kids(k["ScheduleByMonthDayOfWeek"])
            weeks = ", ".join((d.text or "").strip()
                              for d in m.get("Weeks", ()))
            what = "on %s in week %s of %s" % (
                _names(m.get("DaysOfWeek")), weeks,
                _names(m.get("Months")) or "every month")
    out = what or kind
    if start:
        out += ", from " + start
    if _text(el, "EndBoundary"):
        out += " until " + _text(el, "EndBoundary")
    delay = _text(el, "Delay") or _text(el, "RandomDelay")
    if delay:
        out += ", %safter %s" % ("" if _text(el, "Delay") else
                                 "at random up to ", _span(delay))
    rep = k.get("Repetition")
    if rep is not None and _text(rep, "Interval"):
        out += ", repeated every " + _span(_text(rep, "Interval"))
        if _text(rep, "Duration"):
            out += " for " + _span(_text(rep, "Duration"))
    if _flag(el, "Enabled") is False:
        out += " (switched off)"
    return out


def parse_xml(data):
    """One task file, or None if it is not one."""
    for enc in (("utf-16",) if data[:2] in (b"\xff\xfe", b"\xfe\xff")
                else ("utf-8-sig", "utf-16-le")):
        try:
            text = data.decode(enc)
        except UnicodeDecodeError:
            continue
        if "<Task" in text:
            break
    else:
        return None
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None             # no task has one, and they can be made to blow up
    try:
        root = ET.fromstring(text[text.index("<Task"):])
    except (ET.ParseError, ValueError):
        return None
    if _tag(root) != "Task":
        return None
    k = _kids(root)
    info, settings = k.get("RegistrationInfo"), k.get("Settings")
    who = next(iter(k.get("Principals", ())), None)
    actions = []
    for a in k.get("Actions", ()):
        kind = _tag(a)
        if kind == "Exec":
            actions.append({"kind": "program", "command": _text(a, "Command"),
                            "arguments": _text(a, "Arguments"),
                            "folder": _text(a, "WorkingDirectory")})
        elif kind == "ComHandler":
            actions.append({"kind": "component",
                            "clsid": (_text(a, "ClassId") or "").upper(),
                            "data": _text(a, "Data")})
        elif kind == "SendEmail":
            actions.append({"kind": "email", "to": _text(a, "To"),
                            "subject": _text(a, "Subject"),
                            "server": _text(a, "Server")})
        elif kind == "ShowMessage":
            actions.append({"kind": "message", "title": _text(a, "Title"),
                            "body": _text(a, "Body")})
        else:
            actions.append({"kind": kind})
    enabled = _flag(settings, "Enabled")
    return {
        "uri": _text(info, "URI"), "author": _text(info, "Author"),
        "description": _text(info, "Description"),
        "registered": _text(info, "Date"),
        "user": _text(who, "UserId") or _text(who, "GroupId"),
        "logon": _text(who, "LogonType"),
        "highest": _text(who, "RunLevel") == "HighestAvailable",
        "enabled": enabled is not False,
        "hidden": bool(_flag(settings, "Hidden")),
        "triggers": [_trigger(t) for t in k.get("Triggers", ())],
        "actions": actions,
    }


def _string(raw, at):
    """A length in bytes, then UTF-16 text."""
    n = struct.unpack_from("<I", raw, at)[0]
    if n > len(raw) - at - 4:
        raise ValueError("text runs past the value")
    return (raw[at + 4:at + 4 + n].decode("utf-16-le", "replace") or None,
            at + 4 + n)


def parse_actions(raw):
    """(actions, all read?) of a TaskCache Actions value."""
    out = []
    try:
        version = struct.unpack_from("<H", raw, 0)[0]
        at = 2
        if version >= 2:
            _context, at = _string(raw, at)
        while at + 2 <= len(raw):
            kind = struct.unpack_from("<H", raw, at)[0]
            _ident, at = _string(raw, at + 2)
            if kind == ACTION_EXEC:
                a = {"kind": "program"}
                for field in ("command", "arguments", "folder"):
                    a[field], at = _string(raw, at)
                if version >= 3:
                    at += 2
            elif kind == ACTION_COM:
                a = {"kind": "component",
                     "clsid": _guid(raw[at:at + 16])}
                a["data"], at = _string(raw, at + 16)
            elif kind == ACTION_MESSAGE:
                a = {"kind": "message"}
                a["title"], at = _string(raw, at)
                a["body"], at = _string(raw, at)
            else:       # an e-mail's layout has not been checked
                out.append({"kind": "email" if kind == ACTION_EMAIL
                            else "unknown (0x%04X)" % kind})
                return out, False
            out.append(a)
    except (struct.error, ValueError):
        return out, False
    return out, True


def _guid(b):
    if len(b) < 16:
        raise ValueError("GUID is cut short")
    return "{%08X-%04X-%04X-%s-%s}" % (
        struct.unpack("<IHH", b[:8]) + (b[8:10].hex().upper(),
                                        b[10:].hex().upper()))


def parse_dynamic(raw):
    """When a task was registered and last ran, from DynamicInfo."""
    out = {"created": None, "last_run": None, "last_result": None,
           "last_completed": None}
    if len(raw) >= 28 and struct.unpack_from("<I", raw, 0)[0] == 3:
        out["created"] = registry.filetime(struct.unpack_from("<Q", raw, 4)[0])
        out["last_run"] = registry.filetime(
            struct.unpack_from("<Q", raw, 12)[0])
        out["last_result"] = struct.unpack_from("<I", raw, 24)[0]
        if len(raw) >= 36:
            out["last_completed"] = registry.filetime(
                struct.unpack_from("<Q", raw, 28)[0])
    return out


def from_registry(software):
    """{path in lower case: record} from a SOFTWARE hive's TaskCache."""
    out, tree = {}, {}

    def walk(key, path, depth=0):
        for sub in software.subkeys(key):
            at = path + "\\" + sub["name"]
            v = {x["name"]: x for x in software.values(sub)}
            if "Id" in v:
                tree[at.lower()] = {"id": str(v["Id"].get("value")),
                                    "listed": "SD" in v, "path": at,
                                    "modified": sub["modified"]}
            if depth < 32:
                walk(sub, at, depth + 1)

    walk(software.open_path(TASKCACHE + "\\Tree"), "")
    by_id = {t["id"].lower(): t for t in tree.values()}
    tasks = software.open_path(TASKCACHE + "\\Tasks")
    for sub in software.subkeys(tasks):
        v = {x["name"]: x for x in software.values(sub)}

        def raw(name):
            return software.value_bytes(v[name]["offset"]) \
                if name in v and not v[name].get("unread") else b""

        def text(name):
            got = v.get(name, {}).get("value")
            return got if isinstance(got, str) and got else None

        leaf = by_id.get(sub["name"].lower())
        path = text("Path") or (leaf or {}).get("path") or sub["name"]
        actions, whole = parse_actions(raw("Actions"))
        rec = {"id": sub["name"], "path": path, "actions": actions,
               "actions_whole": whole, "author": text("Author"),
               "description": text("Description"),
               "registered": text("Date"), "hash": raw("Hash"),
               "in_tree": leaf is not None,
               "listed": leaf["listed"] if leaf else None,
               "key_modified": sub["modified"]}
        rec.update(parse_dynamic(raw("DynamicInfo")))
        out[path.lower()] = rec
    # A name still in the tree whose record is gone.
    for low, leaf in tree.items():
        if low not in out:
            out[low] = {"id": leaf["id"], "path": leaf["path"],
                        "actions": [], "actions_whole": True,
                        "in_tree": True, "listed": leaf["listed"],
                        "record_missing": True,
                        "key_modified": leaf["modified"]}
    return out


def same_as_registered(data, digest):
    """Whether a task file is the one Windows registered: it keeps the
    SHA-256 of the text without its byte order mark. None if not known."""
    if len(digest or b"") != 32:
        return None
    body = data[2:] if data[:2] == b"\xff\xfe" else data
    return hashlib.sha256(body).digest() == digest


JOB_FLAGS = ((0x4, "disabled"), (0x200, "hidden"))
JOB_STATUS = {0x41300: "ready", 0x41301: "running", 0x41302: "disabled",
              0x41303: "has not run", 0x41304: "no more runs",
              0x41305: "not scheduled"}


def parse_job(data):
    """A .job file, or None. Its times are local to the computer."""
    if len(data) < 70 or struct.unpack_from("<H", data, 2)[0] != 1:
        return None
    app_at, trig_at = struct.unpack_from("<HH", data, 20)
    if not 68 <= app_at <= len(data) - 2 or trig_at > len(data):
        return None
    code, status, flags = struct.unpack_from("<III", data, 40)
    last = struct.unpack_from("<8H", data, 52)
    try:
        ran = datetime.datetime(last[0], last[1], last[3], last[4], last[5],
                                last[6], last[7] * 1000).isoformat()
    except ValueError:
        ran = None
    texts, at = [], app_at
    try:
        for _ in range(5):
            n = struct.unpack_from("<H", data, at)[0]
            if at + 2 + 2 * n > len(data):
                return None
            texts.append(data[at + 2:at + 2 + 2 * n].decode(
                "utf-16-le", "replace").rstrip("\0") or None)
            at += 2 + 2 * n
    except struct.error:
        return None
    return {
        "actions": [{"kind": "program", "command": texts[0],
                     "arguments": texts[1], "folder": texts[2]}],
        "author": texts[3], "description": texts[4],
        "last_run_local": ran, "last_result": code,
        "status": JOB_STATUS.get(status),
        "enabled": not flags & 0x4, "hidden": bool(flags & 0x200),
        "triggers": _job_triggers(data, trig_at),
    }


def _job_triggers(data, at):
    out = []
    if at + 2 > len(data) or not at:
        return out
    n = struct.unpack_from("<H", data, at)[0]
    at += 2
    for _ in range(min(n, 48)):
        if at + 48 > len(data):
            break
        (_size, _r, y, m, d, ey, em, ed, hh, mm, duration, interval, flags,
         kind, a, b, c) = struct.unpack_from("<10H4I3H", data, at)
        at += 48
        start = "%04d-%02d-%02dT%02d:%02d" % (y, m, d, hh, mm)
        what = {0: "once", 5: "when the computer is idle",
                6: "when Windows starts", 7: "when anyone logs on"}.get(kind)
        if kind == 1:
            what = "every day" if a == 1 else "every %d days" % a
        elif kind == 2:
            what = "every %s on %s" % (
                "week" if a == 1 else "%d weeks" % a,
                ", ".join(x for i, x in enumerate(DAYS) if b >> i & 1))
        elif kind in (3, 4):
            what = "monthly"
        text = "%s, from %s" % (what or "trigger %d" % kind, start)
        if flags & 1:
            text += " until %04d-%02d-%02d" % (ey, em, ed)
        if interval:
            text += ", repeated every %d minutes for %d" % (interval, duration)
        if flags & 4:
            text += " (switched off)"
        out.append(text)
    return out


def merge(files, jobs, records, earlier=False):
    """One list. `files` and `jobs` are (path of the task, entry, bytes);
    `records` is what `from_registry` gave, or None if there was no hive, both
    of one Windows folder. `earlier` is for the Windows before an upgrade,
    whose task files the upgrade moves to the new one."""
    out, unread, seen = [], 0, set()
    for path, entry, data in files:
        got = parse_xml(data)
        low = path.lower()
        rec = (records or {}).get(low)
        if got is None and rec is None:
            unread += 1
            continue
        seen.add(low)
        row = dict(got or {}, path=path, source=entry.get("path"),
                   entry=entry, findings=[],
                   file_modified=entry.get("modified"))
        if got is None:
            row.update(actions=rec["actions"], triggers=[])
            row["findings"].append(
                "The task file could not be read; this is from the registry.")
        if rec:
            _add_record(row, rec)
            same = same_as_registered(data, rec.get("hash"))
            row["file_as_registered"] = same
            if same is False:
                row["findings"].append(
                    "The file is not the one Windows registered: it was "
                    "changed afterwards without Windows.")
            if got and rec["actions_whole"] and not rec.get("record_missing") \
                    and _plain(rec["actions"]) != _plain(got["actions"]):
                row["findings"].append(
                    "The registry has a different action for this task: %s"
                    % "; ".join(action_text(a) for a in rec["actions"]))
        elif records is not None:
            row["findings"].append(
                "The registry has no record of this task, so Windows does "
                "not run it.")
        out.append(row)
    for low, rec in (records or {}).items():
        if low in seen:
            continue
        row = {"path": rec["path"], "source": None, "entry": None,
               "triggers": [], "actions": rec["actions"], "findings": []}
        if earlier:
            row["file_moved"] = True
        else:
            row["findings"].append(
                "The registry has this task but its file is gone.")
        _add_record(row, rec)
        row["name_only"] = bool(rec.get("record_missing"))
        out.append(row)
    for path, entry, data in jobs:
        got = parse_job(data)
        if got is None:
            unread += 1
            continue
        out.append(dict(got, path=path, source=entry.get("path"), entry=entry,
                        old_format=True, findings=[],
                        file_modified=entry.get("modified")))
    for row in out:
        row["summary"] = "; ".join(action_text(a) for a in row["actions"])
    out.sort(key=lambda r: (r["path"] or "").lower())
    return out, unread


def _add_record(row, rec):
    for k in ("id", "created", "last_run", "last_result", "last_completed",
              "key_modified"):
        row[k] = rec.get(k)
    for k in ("author", "description", "registered"):
        row[k] = row.get(k) or rec.get(k)
    if rec.get("record_missing"):
        row["findings"].append(
            "The registry lists this task's name but its record is gone.")
    elif not rec["in_tree"]:
        row["findings"].append(
            "The registry has this task's record but not its name, so "
            "Windows' own tools do not list it.")
    elif rec["listed"] is False:
        row["findings"].append(
            "The registry entry has no security descriptor, so Windows' own "
            "tools do not list this task. It is a known way to hide one.")


def _plain(actions):
    return [{k: (v or "").strip().lower() for k, v in a.items()
             if k in ("kind", "command", "arguments", "folder", "clsid")}
            for a in actions]


def action_text(a):
    kind = a["kind"]
    if kind == "program":
        return " ".join(x for x in (a.get("command"), a.get("arguments"))
                        if x)
    if kind == "component":
        return "component " + a["clsid"] + (
            " (%s)" % a["data"] if a.get("data") else "")
    if kind == "email":
        return "send e-mail to %s" % (a.get("to") or "?")
    if kind == "message":
        return "show message: %s" % (a.get("title") or a.get("body") or "")
    return kind
