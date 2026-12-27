"""SRUM, the System Resource Usage Monitor: what each program used, by the
hour, for about the last 30 to 60 days (Windows 8 and later).

Windows\\System32\\sru\\SRUDB.dat is an ESE database with a table for each kind
of record, named by a GUID, and one that gives every program and user a
number. Windows writes to it about once an hour and when it shuts down, so a
time here is when the record was made and the amounts are what was used since
the one before.

What each table was seen to hold on a Windows 11 machine that kept its own
record (tests/crosscheck_knownrecords.py): the network table has every
program that sent, to the byte, with the packets' headers counted. The usage
table left out programs that ran for less than about a minute; the timeline
had those too, with the time they were last running to within a minute.
"""
import re
import struct

from . import esedb, registry

IDS = "SruDbIdMapTable"
NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
CONNECTED = "{DD6636C4-8929-4683-974E-22C046A43763}"
USAGE = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"

TIMELINE = "{5C8CF1C7-7257-4F13-B223-970EF5939312}"

OTHER = {
    "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}": "vfuprov",
    "{B6D82AF1-F780-4E17-8077-6CB9AD8A6FC4}": "Tagged energy",
    "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}": "Push notifications",
    "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}": "Energy estimation",
    "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": "Energy usage",
}

ID_SID = 3
UNNAMED = "(not named)"
MAX_ROWS = 20000

PROFILES = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList"
WELL_KNOWN = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE",
              "S-1-5-20": "NETWORK SERVICE"}

# name!link time!checksum![services], as Windows writes a program it has no
# path for. A packaged app has its package and app name in front.
STAMPED = re.compile(
    r"^(?:(?P<package>[^!]*)!(?P<app>[^!]*)!)?(?P<name>[^!]*)!"
    r"(?P<linked>\d{4}/\d\d/\d\d:\d\d:\d\d:\d\d)!(?P<sum>[0-9a-fA-F]+)!"
    r"(?P<rest>.*)$", re.S)

INTERFACES = {6: "Ethernet", 23: "PPP", 24: "loopback", 71: "Wi-Fi",
              131: "tunnel", 243: "mobile", 244: "mobile"}


def sid_text(raw):
    if len(raw or b"") < 8 or len(raw) < 8 + 4 * raw[1]:
        return None
    return "S-%d-%d" % (raw[0], int.from_bytes(raw[2:8], "big")) + "".join(
        "-%d" % n for n in struct.unpack_from("<%dI" % raw[1], raw, 8))


def user_names(software):
    """{SID: account name} from the profiles in a SOFTWARE hive. The name is
    the last part of the profile's folder, which is not always the
    account's."""
    out = {}
    if software is not None:
        for key in software.subkeys(software.open_path(PROFILES)):
            for v in software.values(key):
                if v["name"] == "ProfileImagePath" and v.get("value"):
                    out[key["name"]] = str(v["value"]).rsplit("\\", 1)[-1]
    out.update(WELL_KNOWN)
    return out


def program(text):
    """What a program's entry says: {program, path, package, services...}"""
    text = (text or "").rstrip("\0")
    m = STAMPED.match(text)
    if m:
        out = {"program": m["name"], "checksum": m["sum"].lower()}
        d = m["linked"]
        out["linked"] = d[:10].replace("/", "-") + "T" + d[11:] + "Z"
        if m["package"]:
            out["package"], out["app"] = m["package"], m["app"]
        rest = m["rest"].strip()
        if rest:
            out["services"] = rest
        return out
    if "\\" in text:
        return {"program": text.rsplit("\\", 1)[-1], "path": text}
    return {"program": text or UNNAMED}


def ids(db):
    """({number: program}, {number: SID})"""
    programs, users = {}, {}
    table = db.table(IDS)
    for row in db.rows(table, limit=1 << 20)["rows"] if table else ():
        n, blob = row.get("IdIndex"), row.get("IdBlob")
        if not isinstance(blob, bytes):
            blob = b""
        if row.get("IdType") == ID_SID:
            users[n] = sid_text(blob)
        else:
            got = program(blob.decode("utf-16-le", "replace"))
            if row.get("IdType") == 1:
                got["service"] = True
            programs[n] = got
    return programs, users


def num(row, name):
    """A count: stored signed, but none of these can be less than nothing. A
    damaged table can have something else there."""
    v = row.get(name)
    return v if isinstance(v, int) and v > 0 else 0


# What read() gives as rows, each of which is one Windows installation's.
LISTS = ("programs", "network", "usage", "timeline", "connected")


def add_to(out, more):
    """Puts what read() gave for another Windows on the same volume beside
    what is in `out`. Nothing is added together: they are two computers' worth
    of records as far as the totals go."""
    for k in LISTS:
        out[k] += more[k]
    for k, n in more["counts"].items():
        out["counts"][k] = out["counts"].get(k, 0) + n
    out["other"] += more["other"]
    out["findings"] += [f for f in more["findings"]
                        if f not in out["findings"]]
    for k, pick in (("first", min), ("last", max)):
        times = [x[k] for x in (out, more) if x.get(k)]
        if times:
            out[k] = pick(times)


def read(data, software=None):
    """Everything shown, or None if this is not an ESE database."""
    db = esedb.open_db(data)
    if db is None:
        return None
    out = {"network": [], "usage": [], "connected": [], "programs": [],
           "timeline": [], "other": [], "findings": list(db.findings), "counts": {}}
    programs, users = ids(db)
    names = user_names(software)
    tables = {t["name"].upper(): t for t in db.catalog()["tables"]
              if t["name"]}
    if IDS.upper() not in tables:
        out["findings"].append(
            "This ESE database has no SRUM tables, so it is not SRUM's.")
        return out

    def rows(guid):
        table = tables.get(guid)
        if table is None:
            return []
        got = db.rows(table, limit=1 << 20)
        if got.get("note"):
            out["findings"].append("%s: %s" % (guid, got["note"]))
        return got["rows"]

    def base(row):
        who = users.get(row.get("UserId"))
        what = programs.get(row.get("AppId")) or {
            "program": "program %s" % row.get("AppId")}
        when = row.get("TimeStamp")
        return dict(what, time=when if isinstance(when, str) else None,
                    sid=who,
                    user=names.get(who) or who)

    totals = {}
    # The timeline has a program's name and not its folder. It is put with
    # the one of that name whose folder is known, if there is only one.
    paths = {}
    for p in programs.values():
        if p.get("path"):
            paths.setdefault(p["program"].lower(), {}).setdefault(
                p["path"].lower(), p["path"])

    def located(r):
        name = r["program"]
        if r.get("services"):
            name += " " + r["services"]
        found = paths.get(name.lower(), {})
        if len(found) != 1 or r.get("package"):
            return r
        return {"program": name, "path": next(iter(found.values())),
                "sid": r["sid"], "user": r["user"], "time": r["time"]}

    def add(r, **amounts):
        key = ((r.get("path") or "").lower(), (r["program"] or "").lower(),
               r.get("linked") or "", r.get("package") or "",
               r.get("services") or "", r["sid"] or "")
        t = totals.get(key)
        if t is None:
            t = totals[key] = {k: v for k, v in r.items() if k != "time"}
            t.update(first=r["time"], last=r["time"], records=0)
        t["records"] += 1
        if r["time"]:
            t["first"] = min(t["first"] or r["time"], r["time"])
            t["last"] = max(t["last"] or r["time"], r["time"])
        for k, v in amounts.items():
            t[k] = t.get(k, 0) + v
        return t

    for row in rows(NETWORK):
        r = base(row)
        amounts = {"sent": num(row, "BytesSent"),
                   "received": num(row, "BytesRecvd")}
        r.update(amounts, **_interface(row))
        if r["program"] == UNNAMED and not r["sid"]:
            # Everything that went over the card, whoever sent it.
            r["program"], r["total"] = "(everything on the card)", True
        else:
            add(base(row), **amounts)
        out["network"].append(r)
    for row in rows(USAGE):
        r = base(row)
        amounts = {
            "cycles_front": num(row, "ForegroundCycleTime"),
            "cycles_back": num(row, "BackgroundCycleTime"),
            "read": num(row, "ForegroundBytesRead")
            + num(row, "BackgroundBytesRead"),
            "written": num(row, "ForegroundBytesWritten")
            + num(row, "BackgroundBytesWritten")}
        add(r, **amounts)
        r.update(amounts)
        out["usage"].append(r)
    for row in rows(TIMELINE):
        r = base(row)
        until = registry.filetime(num(row, "EndTime"))
        focus = num(row, "InFocusS")
        t = add(located(r), focus_seconds=focus)
        if until:
            t["ran_first"] = min(t.get("ran_first") or until, until)
            t["ran_last"] = max(t.get("ran_last") or until, until)
        r.update(until=until, focus_seconds=focus,
                 seconds=num(row, "DurationMS") / 1000)
        out["timeline"].append(r)
    for row in rows(CONNECTED):
        out["connected"].append(dict(
            time=base(row)["time"],
            started=registry.filetime(num(row, "ConnectStartTime")),
            seconds=num(row, "ConnectedTime"), **_interface(row)))

    # The latest first, and of those the ones that moved the most.
    out["programs"] = sorted(totals.values(), key=lambda t: (
        t.get("ran_last") or t["last"] or "", t.get("sent", 0) + t.get("received", 0),
        t.get("written", 0)), reverse=True)
    for name, t in sorted(tables.items()):
        if name in OTHER:
            n = len(db.rows(t, limit=1 << 20)["rows"])
            if n:
                out["other"].append({"name": OTHER[name], "table": name,
                                     "rows": n})
    for k in ("network", "usage", "timeline", "connected"):
        out[k].sort(key=lambda r: r["time"] or "", reverse=True)
        out["counts"][k] = len(out[k])
        times = [r["time"] for r in out[k] if r["time"]]
        if times and k != "connected":
            out["first"] = min(out.get("first") or times[-1], times[-1])
            out["last"] = max(out.get("last") or times[0], times[0])
        if len(out[k]) > MAX_ROWS:
            out["findings"].append(
                "Only the latest %d of %d %s records are listed. The totals "
                "for each program count them all." % (
                    MAX_ROWS, len(out[k]), k))
            del out[k][MAX_ROWS:]
    return out


def _interface(row):
    luid = row.get("InterfaceLuid")
    luid = luid & (1 << 64) - 1 if isinstance(luid, int) else 0
    kind = luid >> 48
    return {"interface": INTERFACES.get(kind, "type %d" % kind)
            if luid else None,
            "network_id": row.get("L2ProfileId") or None}
