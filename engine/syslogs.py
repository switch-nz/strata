"""The text logs of a Linux computer: sign-ins, the system and the kernel.

A line in the older form, "Feb 14 16:30:14 host program[1]: text", has neither
a year nor a zone. The year is worked out from the date of the file, going
back from its last line; the time stays the computer's own. A line in the
newer form has both.
"""

import bz2
import calendar
import datetime
import lzma
import re
import zlib

from .zstd import zstd_decompress

MAX_FILE = 256 << 20                    # of one log, decompressed
LINE = 16384

# Logs in the common form, by the name before what rotation adds.
NAMES = ("auth.log", "secure", "syslog", "messages", "kern.log", "daemon.log",
         "user.log", "cron", "cron.log")
_NAME = re.compile(r"(%s)(?:[.\-]\d{1,10})?(?:\.(?:gz|xz|bz2|zst))?$"
                   % "|".join(re.escape(n) for n in NAMES))
_MONTHS = {m: i + 1 for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
_OLD = re.compile(
    r"([A-Z][a-z]{2}) ([ \d]\d) (\d\d):(\d\d):(\d\d) (\S+) (.*)$", re.S)
_NEW = re.compile(
    r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?)(Z|[+-]\d\d:\d\d) "
    r"(\S+) (.*)$", re.S)
_PROGRAM = re.compile(r"([^\s:\[]{1,64})(?:\[(\d+)\])?: ?(.*)$", re.S)


def is_log(name):
    return bool(_NAME.match(name))


_PACKED = (
    (b"\x1f\x8b", lambda: zlib.decompressobj(31)),
    (b"\xfd7zXZ\0", lambda: lzma.LZMADecompressor(memlimit=256 << 20)),
    (b"BZh", bz2.BZ2Decompressor),
)
_ERRORS = (zlib.error, lzma.LZMAError, OSError, ValueError, EOFError)


def content(data):
    """(the log's bytes, a note or None). A rotated log is compressed. What
    comes before damage is given, with the note "part"."""
    if data[:4] == b"\x28\xb5\x2f\xfd":
        try:
            return zstd_decompress(data, MAX_FILE), None
        except _ERRORS:
            return b"", "damaged"
    out, make = bytearray(), None
    while len(out) < MAX_FILE:
        make = next((m for magic, m in _PACKED if data.startswith(magic)),
                    None)
        if make is None:
            break
        d = make()
        try:
            # In pieces, since an error takes the output of its call with it.
            for at in range(0, len(data), 4096):
                piece = data[at:at + 4096]
                out += d.decompress(piece)
                if d.eof or len(out) >= MAX_FILE:
                    break
        except _ERRORS:
            return bytes(out), "part" if out else "damaged"
        if not d.eof:
            return bytes(out), "part" if out else "damaged"
        data = d.unused_data + data[at + 4096:]
    else:
        return bytes(out), "part"
    # What follows the last stream, or the file itself if it is not packed.
    return (bytes(out) if out else data), None


def _program(rest):
    m = _PROGRAM.match(rest)
    if m:
        # gdm writes "gdm-password]: ", with half of the brackets.
        return m.group(1).rstrip("]"), m.group(2), m.group(3)
    return None, None, rest


def parse(data, dated=None):
    """(rows, lines that are not in either form). Each row has "line",
    "time", "host", "program", "pid" and "text". `dated` is when the file was
    last written, as a datetime on the computer's own clock: the year of the
    last line follows from it. Without it, lines without a year get no time."""
    rows, other = [], 0
    for i, raw in enumerate(data.split(b"\n")):
        # A log that lost power can hold a run of zeros.
        raw = raw.strip(b"\0\r")
        if not raw:
            continue
        text = raw[:LINE].decode("utf-8", "backslashreplace")
        m = _NEW.match(text)
        if m:
            when, zone, host, rest = m.groups()
            time = _utc(when, zone)
        else:
            m = _OLD.match(text)
            if m is None or m.group(1) not in _MONTHS:
                other += 1
                continue
            time = tuple(int(x) for x in (_MONTHS[m.group(1)],) + m.groups()[
                1:5])
            host, rest = m.group(6), m.group(7)
        program, pid, said = _program(rest)
        rows.append({"line": i + 1, "time": time, "host": host,
                     "program": program, "pid": pid, "text": said})
    _give_years(rows, dated)
    return rows, other


def _utc(when, zone):
    base, _, part = when.partition(".")
    try:
        t = datetime.datetime.fromisoformat(base)
        if zone != "Z":
            off = datetime.timedelta(hours=int(zone[1:3]),
                                     minutes=int(zone[4:]))
            t += off if zone[0] == "-" else -off
    except (ValueError, OverflowError):
        return None
    return t.isoformat() + ("." + part[:6] if part else "") + "Z"


_WEEK = datetime.timedelta(days=7)
_YEAR = datetime.timedelta(days=365)
_HALF_YEAR = datetime.timedelta(days=180)


def _runs(stretch):
    """Three lines in a row, or the whole of a shorter stretch. One line
    alone can be the same in two years."""
    keys = [hash((r["time"], r["host"], r["program"], r["pid"], r["text"]))
            for r in stretch]
    return set(zip(keys, keys[1:], keys[2:])) or {tuple(keys)}


def _in_year(year, when):
    """A line's time in a year, or on 1 March for a 29 February it lacks."""
    if when[:2] == (2, 29) and not calendar.isleap(year):
        when = (3, 1) + when[2:]
    return datetime.datetime(year, *when)


def _give_years(rows, dated):
    """Back from the last line, a stretch of lines in order at a time. A
    stretch that ends later in the year than the next one begins is of the
    year before. A clock set back by up to a week is not a new year. Nor is a
    log that says a part twice, as one can after the computer lost power: a
    stretch with lines of a later one is of the same year, and in such a log
    so is one that would leave half a year without a line. A program can also
    add older lines at the end, from before it started: then a stretch ends
    when the file was last written, and the last one does not."""
    stretches, last = [], None
    for row in rows:
        if isinstance(row["time"], tuple):
            try:
                at = datetime.datetime(2000, *row["time"])   # a leap year
            except ValueError:
                row["time"] = None
                continue
            # On from 2 January to 30 December is back over the new year.
            if last is None or at < last - _WEEK \
                    or at > last + _YEAR - _WEEK:
                stretches.append([])
            stretches[-1].append(row)
            last = at
    if dated:
        # The file may have been written a moment before its last line.
        end = after = dated + datetime.timedelta(days=1)
        year, known, repeats = dated.year, {}, False
        runs = [_runs(s) for s in stretches] if len(stretches) > 1 else [()]
        seen = set()
        for r in runs:
            repeats = repeats or not seen.isdisjoint(r)
            seen.update(r)
        ends = [abs(dated - _in_year(dated.year, s[-1]["time"]))
                <= datetime.timedelta(days=1) for s in stretches]
        repeats = repeats or bool(ends) and not ends[-1] and any(ends)
        for stretch, r in zip(reversed(stretches), reversed(runs)):
            first, final = stretch[0]["time"], stretch[-1]["time"]
            # 29 February decides itself: only a leap year has one.
            leap = any(row["time"][:2] == (2, 29) for row in stretch)
            again = [known[k] for k in r if k in known]
            if again:
                year = max(set(again), key=again.count)
            else:
                latest = (after + _WEEK).year
                for y in range(latest, latest - 9, -1):
                    if leap and not calendar.isleap(y):
                        continue
                    t = datetime.datetime(y, *final)
                    if t <= after + _WEEK or repeats and t <= end + _WEEK \
                            and after - (t - _YEAR) > _HALF_YEAR:
                        year = y
                        break
                else:
                    break
            after = datetime.datetime(year, *first)
            for k in r:
                known.setdefault(k, year)
            for row in stretch:
                row["guessed"] = True
                row["time"] = datetime.datetime(year, *row["time"]).isoformat()
    for stretch in stretches:
        for row in stretch:
            if isinstance(row["time"], tuple):
                row["time"] = None


# What a line says of the people who used the computer.
_SAYS = (
    ("failed", re.compile(
        r"Failed (password|publickey|keyboard)|authentication failure"
        r"|FAILED (LOGIN|SU)|Invalid user |maximum authentication attempts"
        r"|incorrect password attempt|user NOT in sudoers")),
    ("signin", re.compile(
        r"Accepted (password|publickey|keyboard|gssapi)"
        r"|session opened for user |New session \S+ of user "
        r"|ROOT LOGIN|LOGIN ON ")),
    ("command", re.compile(r"\bCOMMAND=")),
    ("account", re.compile(
        r"new (user|group):|delete user|removed (group|shadow group)"
        r"|password (for '.*' )?changed|add '.*' to (shadow )?group"
        r"|change user '")),
)
_ACCOUNT = frozenset((
    "useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod",
    "gpasswd", "passwd", "chpasswd", "chage", "adduser", "chsh", "chfn"))


def about(program, text):
    """"signin", "failed", "command", "account" or None."""
    # Regular jobs open a session for root every few minutes.
    if program in ("CRON", "cron", "crond", "/USR/SBIN/CRON", "systemd"):
        return None
    if program in _ACCOUNT:
        return "account"
    for kind, says in _SAYS:
        if says.search(text or ""):
            if kind == "account" and not (program or "").startswith("pam") \
                    and "password" not in text:
                return None
            return kind
    return None
