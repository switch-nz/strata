"""The logs of a Linux volume, systemd's journals and text logs alike, as one
list by time."""

import datetime
import heapq

from . import journal as journal_mod
from . import syslogs as syslogs_mod
from . import timezone as timezone_mod

MAX_EVENTS = 200000
MAX_ABOUT_PEOPLE = 50000
TEXT = 4000                             # of one message, for the list


def kind_of(name, path):
    """"journal", "text" or None: by the name and place of a file."""
    low = name.lower()
    if low.endswith((".journal", ".journal~")):
        return "journal"
    if syslogs_mod.is_log(name) and "/log/" in "/" + path.lower():
        return "text"
    return None


def _naive(iso):
    try:
        t = datetime.datetime.fromisoformat((iso or "").replace("Z", ""))
    except ValueError:
        return None
    return t.replace(tzinfo=None)


class _Newest:
    """The newest `limit` of what is added, by time."""

    def __init__(self, limit):
        self.limit, self.heap, self.count = limit, [], 0

    def add(self, key, event):
        """The event that has to go, or None."""
        self.count += 1
        item = (key, self.count, event)
        if len(self.heap) < self.limit:
            heapq.heappush(self.heap, item)
            return None
        return heapq.heappushpop(self.heap, item)


def sweep(files, zone=None, progress=None, max_events=MAX_EVENTS,
          max_people=MAX_ABOUT_PEOPLE):
    """`files` is [(name, path, kind, read, size, modified, deleted)], where
    `read(limit)` gives the bytes. `zone` is the computer's time zone as
    TimeZone.info() gives it, or None: with it, lines without a zone are put
    in their place among those in UTC. Their times are shown as written.

    The newest `max_events` are kept, and up to `max_people` older ones that
    are about sign-ins, commands run as another user, and accounts."""
    logs = []
    rest, people = _Newest(max_events), _Newest(max_people)
    seen = set()

    def ahead(naive):
        """Minutes from UTC of the computer's own clock."""
        return timezone_mod.offset_at(zone, naive) if zone else 0

    def add(row, event, sort):
        row["records"] += 1
        when = event["time"]
        if when:
            row["first"] = min(row.get("first") or when, when)
            row["last"] = max(row.get("last") or when, when)
        kept = people if event["about"] else rest
        # What is not there is left out: there are very many of these.
        kept.add(sort or "", {k: v for k, v in event.items()
                              if v or k in ("log", "time")})

    for i, (name, path, kind, read, size, modified, deleted) \
            in enumerate(files):
        if progress:
            progress(i / max(1, len(files)))
        row = {"name": name, "source": path, "kind": kind, "records": 0,
               "deleted": deleted, "findings": []}
        logs.append(row)
        base = {"log": len(logs) - 1, "deleted": deleted}
        try:
            if kind == "journal":
                _journal(row, base, read(journal_mod.MAX_FILE), size, add,
                         seen, progress and (lambda f, i=i: progress(
                             (i + f) / len(files))))
            else:
                _text_log(row, base, read(syslogs_mod.MAX_FILE), size,
                          modified, ahead, add)
        except journal_mod.JournalError as exc:
            row["error"] = str(exc)
        except (OSError, ValueError) as exc:
            row["error"] = str(exc) or type(exc).__name__
    events = [e for _k, _n, e in sorted(
        rest.heap + people.heap, key=lambda x: (x[0], x[2]["log"], x[1]))]
    total = rest.count + people.count
    return {"logs": logs, "events": events, "total_events": total,
            "truncated": total > len(events),
            "zone": zone.get("name") if zone else None,
            "guessed": any(e.get("guessed") for e in events)}


def _journal(row, base, data, size, add, seen, progress):
    j = journal_mod.Journal(data)
    row["state"] = j.state
    if size > len(data):
        row["findings"].append(("journal_cut", len(data) >> 20))
    n = again = 0
    for e in j.entries():
        n += 1
        if progress and n % 5000 == 0:
            progress(min(1.0, e["offset"] / max(1, len(data))))
        # A deleted or rotated copy of a journal has the same entries.
        key = (j.machine, e["boot"], e["seqnum"], e["realtime"])
        if key in seen:
            again += 1
            continue
        seen.add(key)
        when = None
        if e["realtime"] < 4102444800000000:
            when = (datetime.datetime(1970, 1, 1) + datetime.timedelta(
                microseconds=e["realtime"])).isoformat() + "Z"
        program = e.get("SYSLOG_IDENTIFIER") or e.get("_COMM")
        text = e.get("MESSAGE") or ""
        add(row, dict(
            base, time=when, line=e["seqnum"], host=e.get("_HOSTNAME"),
            program=program, pid=e.get("_PID") or e.get("SYSLOG_PID"),
            uid=e.get("_UID"), exe=e.get("_EXE"),
            unit=e.get("_SYSTEMD_USER_UNIT") or e.get("_SYSTEMD_UNIT"),
            priority=e.get("PRIORITY"), text=text[:TEXT],
            about=syslogs_mod.about(program, text)), when)
    if j.skipped:
        row["findings"].append(("journal_damaged", j.skipped))
    if j.unreadable:
        row["findings"].append(("journal_fields", j.unreadable))
    if j.declared > n and size <= len(data):
        row["findings"].append(("journal_short", n, j.declared))
    if again:
        row["findings"].append(("journal_again", again))


def _text_log(row, base, data, size, modified, ahead, add):
    if size > len(data):
        row["findings"].append(("text_cut", len(data) >> 20))
    data, note = syslogs_mod.content(data)
    if note:
        row["findings"].append(("text_" + note,))
    dated = _naive(modified)
    if dated:
        dated += datetime.timedelta(minutes=ahead(dated))
    rows, other = syslogs_mod.parse(data, dated)
    if other:
        row["findings"].append(("text_other", other))
    for x in rows:
        when = sort = x["time"]
        if when and not when.endswith("Z"):
            local = _naive(when)
            sort = (local - datetime.timedelta(
                minutes=ahead(local))).isoformat() + "Z"
        add(row, dict(
            base, time=when, line=x["line"], host=x["host"],
            program=x["program"], pid=x["pid"], text=x["text"][:TEXT],
            guessed=x.get("guessed", False),
            about=syslogs_mod.about(x["program"], x["text"])), sort)
