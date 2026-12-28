"""Who signed in to a Linux computer, and when: wtmp, btmp and lastlog.

wtmp has a record for each start and stop of the computer and for each
session's beginning and end; btmp has one for each sign-in that failed;
lastlog has the last sign-in of each account, at a place that follows from
its number. The records have no zone: their times are UTC.
"""

import datetime
import ipaddress
import struct

# The record of glibc on x86, 32-bit ARM and most others, and the one of
# 64-bit ARM and others that never had a 32-bit form.
_SMALL = struct.Struct("<h2xi32s4s32s256shhiii16s20x")
_LARGE = struct.Struct("<h2xi32s4s32s256shh4xqqq16s20x")
SIZES = {_SMALL.size: _SMALL, 400: _LARGE}
LASTLOG = 292
MAX_FILE = 256 << 20

RUNLEVEL, BOOT, NEW_TIME, OLD_TIME, INIT, LOGIN, USER, DEAD = range(1, 9)
_EARLIEST, _LATEST = 0, 4102444800                  # 1970 to 2100


def _text(raw):
    return raw.split(b"\0")[0].decode("utf-8", "backslashreplace")


def _when(seconds, micro=0):
    if not _EARLIEST < seconds < _LATEST:
        return None
    t = datetime.datetime(1970, 1, 1) + datetime.timedelta(
        seconds=seconds, microseconds=micro if 0 <= micro < 1000000 else 0)
    return t.isoformat() + "Z"


def _address(raw):
    if not any(raw):
        return None
    if not any(raw[4:]):
        return str(ipaddress.IPv4Address(raw[:4]))
    got = ipaddress.IPv6Address(raw)
    return str(got.ipv4_mapped or got)


def _sound(form, size, data):
    """How many of the first records look like ones of this form."""
    good = 0
    for at in range(0, min(len(data) - size + 1, size * 200), size):
        r = form.unpack_from(data, at)
        good += 0 < r[0] <= 9 and _EARLIEST < r[9] < _LATEST \
            and 0 <= r[10] < 1000000
    return good


def records(data):
    """(records, bytes left over, records that are not sound) of a wtmp, btmp
    or utmp file."""
    size = max(SIZES, key=lambda n: (_sound(SIZES[n], n, data), -n))
    form, out, odd = SIZES[size], [], 0
    for at in range(0, len(data) - size + 1, size):
        if not any(data[at:at + size]):
            continue
        (kind, pid, line, _id, user, host, _term, _code, _session,
         sec, micro, addr) = form.unpack_from(data, at)
        if not 0 <= kind <= 9:
            odd += 1
            continue
        out.append({
            "offset": at, "type": kind, "pid": pid, "line": _text(line),
            "user": _text(user), "host": _text(host),
            "address": _address(addr), "time": _when(sec, micro)})
    return out, len(data) % size, odd


def sessions(rows):
    """What the records of a wtmp say, in their order: starts and stops of the
    computer, and sessions with their ends. The end of a session is the first
    of: the end recorded for its terminal, the next sign-in there, and the
    computer's next stop or start. `last` works it out the same way."""
    out, by_line = [], {}

    def close(session, when, how):
        # A computer without a clock of its own, such as a Raspberry Pi,
        # starts in 1970 until it hears the time.
        known = when and session["time"] and when >= session["time"]
        session["end"], session["ended_by"] = when if known else None, how

    def close_all(when, how):
        for x in by_line.values():
            close(x, when, how)
        by_line.clear()

    for r in rows:
        kind = r["type"]
        base = {k: r[k] for k in ("time", "offset", "pid", "entry")
                if k in r}
        if kind == BOOT:
            if by_line:
                close_all(r["time"], "crash")
            out.append(dict(base, kind="boot", kernel=r["host"]))
        elif kind == RUNLEVEL and r["user"] == "shutdown":
            close_all(r["time"], "stop")
            out.append(dict(base, kind="stop", kernel=r["host"]))
        elif kind in (OLD_TIME, NEW_TIME):
            out.append(dict(base, kind="clock", kernel="",
                            clock="old" if kind == OLD_TIME else "new"))
        elif kind == USER and r["user"]:
            if r["line"] in by_line:
                close(by_line.pop(r["line"]), r["time"], "next")
            x = dict(base, kind="session", user=r["user"], line=r["line"],
                     host=r["host"], address=r["address"], end=None,
                     ended_by=None)
            by_line[r["line"]] = x
            out.append(x)
        elif kind == DEAD and r["line"] in by_line:
            close(by_line.pop(r["line"]), r["time"], "end")
    return out


def failures(rows):
    """The sign-ins that a btmp says have failed."""
    return [dict({k: v for k, v in r.items() if k != "type"}, kind="failed")
            for r in rows]


def accounts(passwd):
    """{number: name} of an /etc/passwd."""
    out = {}
    for line in passwd.decode("utf-8", "replace").splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit():
            out.setdefault(int(parts[2]), parts[0])
    return out


def last_seen(read_at, size, names):
    """The records of a lastlog that are not empty. The file is as long as
    the highest account number needs and nearly all of it holes, so it is read
    from its start and at the numbers of the accounts there are."""
    near = min(size // LASTLOG, 70000)
    out = []
    for first in range(0, near, 3500):
        block = read_at(first * LASTLOG, min(3500, near - first) * LASTLOG)
        if any(block):
            for i in range(len(block) // LASTLOG):
                out.append((first + i, block[i * LASTLOG:(i + 1) * LASTLOG]))
    for uid in sorted(n for n in names if n >= near
                      and (n + 1) * LASTLOG <= size):
        out.append((uid, read_at(uid * LASTLOG, LASTLOG)))
    rows = []
    for uid, raw in out:
        if len(raw) == LASTLOG and any(raw):
            rows.append({
                "kind": "last", "uid": uid, "user": names.get(uid),
                "time": _when(struct.unpack_from("<I", raw)[0]),
                "line": _text(raw[4:36]), "host": _text(raw[36:]),
                "offset": uid * LASTLOG})
    return rows
