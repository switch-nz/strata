import bisect
import calendar
import datetime
import re
import struct

FAT_LOCAL_FILESYSTEMS = {"FAT", "FAT12", "FAT16", "FAT32", "exFAT"}

TZ_KEY = "ControlSet001\\Control\\TimeZoneInformation"
TZ_KEY_ALT = "CurrentControlSet\\Control\\TimeZoneInformation"

LOCAL_NOTE = ("FAT and exFAT record local time already, so this offset must "
              "not be applied to them — doing so shifts those timestamps "
              "twice.")
NO_ZONE_FILE = (
    "Only the name of this zone was found. The volume's own file with its "
    "offsets and daylight-saving changes is missing or could not be read, so "
    "no offset is offered. Set one by hand, and note that it applies to every "
    "date, in summer and in winter.")

class Rule:

    __slots__ = ("year", "month", "dow", "week", "hour", "minute")

    def __init__(self, blob):
        (self.year, self.month, self.dow, self.week,
         self.hour, self.minute, _sec, _ms) = struct.unpack("<8H", blob)

    @property
    def active(self):
        return self.month != 0

    def occurrence(self, year):
        if not self.active:
            return None
        if self.year:
            return datetime.datetime(self.year, self.month, self.week or 1,
                                     self.hour, self.minute)
        first = datetime.date(year, self.month, 1)
        delta = (self.dow - first.weekday() - 1) % 7
        day = 1 + delta + (self.week - 1) * 7
        last = _days_in_month(year, self.month)
        while day > last:
            day -= 7
        return datetime.datetime(year, self.month, day, self.hour, self.minute)

def _days_in_month(year, month):
    if month == 12:
        return 31
    return (datetime.date(year + (month // 12), (month % 12) + 1, 1)
            - datetime.timedelta(days=1)).day

class TimeZone:

    def __init__(self, name=None, bias=0, standard_bias=0, daylight_bias=0,
                 standard=None, daylight=None, source=None, key_name=None,
                 dst_disabled=False, confidence="medium", changes=None):
        self.name = name
        # From a zoneinfo file: {"before": minutes, "changes": [[moment in
        # UTC, minutes from it on], ...]}.
        self.changes = changes
        self.key_name = key_name
        self.bias = bias
        self.standard_bias = standard_bias
        self.daylight_bias = daylight_bias
        self.standard = standard
        self.daylight = daylight
        self.source = source
        self.dst_disabled = dst_disabled
        self.confidence = confidence

    @property
    def has_dst(self):
        return bool(self.daylight and self.daylight.active
                    and self.standard and self.standard.active
                    and not self.dst_disabled)

    def offset_minutes(self, when=None):
        if self.changes is not None:
            return _in_force(self.changes, when)
        total = self.bias + (self.daylight_bias if self.in_dst(when)
                             else self.standard_bias)
        return -total

    def in_dst(self, when=None):
        if not self.has_dst or when is None:
            return False
        local = when + datetime.timedelta(minutes=-(self.bias + self.standard_bias))
        start = self.daylight.occurrence(local.year)
        end = self.standard.occurrence(local.year)
        if start is None or end is None:
            return False
        # Windows gives the end in the daylight time that is then in force.
        end += datetime.timedelta(
            minutes=self.daylight_bias - self.standard_bias)
        if start < end:
            return start <= local < end
        return local >= start or local < end

    def label(self, when=None):
        m = self.offset_minutes(when)
        sign = "+" if m >= 0 else "-"
        return "UTC%s%02d:%02d" % (sign, abs(m) // 60, abs(m) % 60)

    @staticmethod
    def _fmt(mins):
        if mins is None:
            return None
        sign = "+" if mins >= 0 else "-"
        return "UTC%s%02d:%02d" % (sign, abs(mins) // 60, abs(mins) % 60)

    def info(self, when=None):
        when = when or datetime.datetime.utcnow()
        if self.confidence == "name only" or self.changes is not None:
            return self._info_by_name(when)
        rules = getattr(self, "rules_from", None)
        active = getattr(self, "active_bias", None)
        std = -(self.bias + self.standard_bias)
        dl = -(self.bias + self.daylight_bias)
        chosen = self.offset_minutes(when) if rules else (
            -active if active is not None else std)
        return {
            "name": self.name, "key_name": self.key_name,
            "standard_name": getattr(self, "standard_name", None),
            "daylight_name": getattr(self, "daylight_name", None),
            "source": self.source, "confidence": self.confidence,
            "offset_minutes": chosen,
            "offset": self._fmt(chosen),
            "standard_offset_minutes": std,
            "standard_offset": self._fmt(std),
            "daylight_offset_minutes": dl,
            "daylight_offset": self._fmt(dl),
            "active_offset_minutes": (-active) if active is not None else None,
            "active_offset": self._fmt(-active) if active is not None else None,
            "observes_dst": bool(dl != std) and not self.dst_disabled,
            "dst_disabled": self.dst_disabled,
            "dst_rules": rules or None,
            "dst_transitions": ({
                "bias": self.bias,
                "standard_bias": self.standard_bias,
                "daylight_bias": self.daylight_bias,
                "daylight": _rule_info(self.daylight),
                "standard": _rule_info(self.standard),
            } if rules and self.has_dst else None),
            "in_dst_now": self.in_dst(when) if rules else None,
            "resolves_transitions": bool(rules),
            "transition_note": (
                None if rules else
                "This hive records the offsets but not usable daylight-saving "
                "transition rules, so the tool will not compute which side of "
                "a transition a given timestamp falls on. Standard, daylight "
                "and the offset in force when the key was last written are all "
                "offered; pick the one the case supports."),
            "applies_to": "filesystems that record UTC",
            "note": LOCAL_NOTE,
        }

    def _info_by_name(self, when):
        """The same for a zone that is given by its name, or by a copy of its
        zoneinfo file, and not by a registry key."""
        known = self.changes is not None
        now = self.offset_minutes(when) if known else None
        varies = known and any(m != self.changes["before"]
                               for _at, m in self.changes["changes"])
        out = dict.fromkeys((
            "key_name", "standard_name", "daylight_name", "in_dst_now",
            "standard_offset_minutes", "standard_offset",
            "daylight_offset_minutes", "daylight_offset",
            "active_offset_minutes", "active_offset"))
        out.update({
            "name": self.name, "source": self.source,
            "confidence": self.confidence,
            "offset_minutes": now, "offset": self._fmt(now),
            "observes_dst": varies, "dst_disabled": False,
            "dst_rules": "zoneinfo" if known else None,
            "dst_transitions": self.changes if varies else None,
            "resolves_transitions": known,
            "transition_note": None if known else NO_ZONE_FILE,
            "applies_to": "filesystems that record UTC",
            "note": LOCAL_NOTE,
        })
        return out

def _in_force(changes, when):
    """The minutes in force at a moment in UTC without a zone."""
    if when is None:
        return changes["before"]
    at = (when - datetime.datetime(1970, 1, 1)).total_seconds()
    i = bisect.bisect_right([c[0] for c in changes["changes"]], at)
    return changes["changes"][i - 1][1] if i else changes["before"]

def offset_at(tz, when):
    """The offset in minutes of a zone kept in the case, as the screen applies
    it (tzOffsetAt in web/app.js), at a moment in UTC without a zone."""
    rules = tz.get("dst_transitions")
    if rules and "changes" in rules:
        return _in_force(rules, when)
    if not rules or not rules.get("daylight") or not rules.get("standard"):
        return tz.get("offset_minutes") or 0

    def rule(kept):
        return Rule(struct.pack("<8H", *[int(kept.get(k) or 0) for k in (
            "year", "month", "dow", "week", "hour", "minute")], 0, 0))

    return TimeZone(
        bias=rules["bias"], standard_bias=rules["standard_bias"],
        daylight_bias=rules["daylight_bias"], standard=rule(rules["standard"]),
        daylight=rule(rules["daylight"])).offset_minutes(when)


def _rule_info(rule):
    if rule is None or not rule.active:
        return None
    return {"year": rule.year, "month": rule.month, "dow": rule.dow,
            "week": rule.week, "hour": rule.hour, "minute": rule.minute}

def _signed32(v):
    if v is None:
        return None
    v = int(v) & 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v

def from_registry(hive):
    key = None
    for path in (TZ_KEY, TZ_KEY_ALT, "ControlSet002\\Control\\TimeZoneInformation"):
        try:
            key = hive.open_path(path)
        except Exception:
            key = None
        if key:
            break
    if not key:
        return None

    vals = {}
    for v in hive.values(key):
        vals[(v.get("name") or "").lower()] = v

    def raw(name):
        v = vals.get(name)
        if not v:
            return None
        try:
            return hive.value_bytes(v["offset"])
        except Exception:
            return None

    def text(name):
        v = vals.get(name)
        if not v:
            return None
        got = v.get("value")
        return got.strip("\x00").strip() if isinstance(got, str) else None

    def dword(name):
        v = vals.get(name)
        if not v:
            return None
        got = v.get("value")
        if isinstance(got, int):
            return _signed32(got)
        blob = raw(name)
        if blob and len(blob) >= 4:
            return struct.unpack_from("<i", blob, 0)[0]
        return None

    tzi = raw("tzi")
    bias = std_bias = dl_bias = 0
    std = dl = None
    rules_from = None

    if tzi and len(tzi) >= 44:
        bias, std_bias, dl_bias = struct.unpack_from("<3i", tzi, 0)
        std = Rule(tzi[12:28])
        dl = Rule(tzi[28:44])
        rules_from = "TZI"
    else:
        bias = dword("bias") or 0
        std_bias = dword("standardbias") or 0
        dl_bias = dword("daylightbias") or 0
        if not vals:
            return None

    disabled = False
    v = vals.get("dynamicdaylighttimedisabled")
    if v and v.get("value"):
        disabled = True

    tz = TimeZone(
        name=text("timezonekeyname") or text("standardname"),
        key_name=text("timezonekeyname"),
        bias=bias, standard_bias=std_bias, daylight_bias=dl_bias,
        standard=std, daylight=dl, dst_disabled=disabled,
        source="SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
        confidence="high")
    tz.rules_from = rules_from
    tz.active_bias = dword("activetimebias")
    for attr, key in (("standard_name", "standardname"),
                      ("daylight_name", "daylightname")):
        got = text(key)
        setattr(tz, attr, None if (got or "").startswith("@") else got)
    return tz

# The years that a zone's standing rule is worked out for.
LAST_YEAR = 2100

_NAME = r"(?:<[A-Za-z0-9+\-]+>|[A-Za-z]{3,})"
_TIME = r"[+\-]?\d{1,3}(?::\d{2}){0,2}"
_POSIX = re.compile("%s(%s)(?:%s(%s)?,([^,]+),([^,]+))?$"
                    % (_NAME, _TIME, _NAME, _TIME))
_WHEN = re.compile(r"(?:M(\d+)\.(\d)\.(\d)|(J?)(\d+))(?:/(%s))?$" % _TIME)

def _seconds(text):
    parts = [int(x) for x in text.lstrip("+-").split(":")] + [0, 0]
    total = parts[0] * 3600 + parts[1] * 60 + parts[2]
    return -total if text.startswith("-") else total

def _moment(rule, year):
    """The local moment a rule of a TZ string falls on, as seconds since 1970
    on that clock."""
    m = _WHEN.match(rule)
    if not m:
        raise ValueError("not a rule: %s" % rule)
    month, week, dow, julian, day, at = m.groups()
    if month:
        month, week, dow = int(month), int(week), int(dow)
        first = datetime.date(year, month, 1)
        date = 1 + (dow - first.isoweekday()) % 7 + (week - 1) * 7
        while date > calendar.monthrange(year, month)[1]:
            date -= 7
        date = datetime.date(year, month, date)
    else:
        # Jn counts from 1 and never counts 29 February; n counts from 0.
        day = int(day)
        if julian:
            day += (day >= 60 and calendar.isleap(year)) - 1
        date = datetime.date(year, 1, 1) + datetime.timedelta(days=day)
    return (calendar.timegm(date.timetuple())
            + (_seconds(at) if at else 7200))

def _standing(text, first, last):
    """The changes that a TZ string such as EST5EDT,M3.2.0,M11.1.0 makes in a
    range of years, as (moment in UTC, seconds from UTC)."""
    m = _POSIX.match(text)
    if not m or not m.group(3):
        return []
    # A TZ string counts offsets west of Greenwich.
    std = -_seconds(m.group(1))
    dst = -_seconds(m.group(2)) if m.group(2) else std + 3600
    out = []
    for year in range(first, last + 1):
        out.append((_moment(m.group(3), year) - std, dst))
        out.append((_moment(m.group(4), year) - dst, std))
    return sorted(out)

def read_zoneinfo(data):
    """What a zoneinfo file (RFC 8536) says from 1970 on, as TimeZone.changes
    holds it, or None if it is not one or is damaged."""
    try:
        def head(at):
            if data[at:at + 4] != b"TZif":
                raise ValueError("not a zoneinfo file")
            return struct.unpack_from(">6L", data, at + 20)

        at, width = 0, 4
        isut, isstd, leap, times, types, chars = head(0)
        if data[4:5] >= b"2":
            # A second table, with times of 8 bytes, follows the first.
            at = (44 + times * 5 + types * 6 + chars + leap * 8 + isstd + isut)
            width = 8
            isut, isstd, leap, times, types, chars = head(at)
        if leap or not types or times > 100000:
            return None             # "right" zones count leap seconds
        at += 44
        when = struct.unpack_from(">%d%s" % (times, "lq"[width == 8]),
                                  data, at)
        at += times * width
        which = struct.unpack_from(">%dB" % times, data, at)
        at += times
        offsets = [struct.unpack_from(">l", data, at + i * 6)[0]
                   for i in range(types)]
        rows = [(w, offsets[k]) for w, k in zip(when, which)]
        if width == 8:
            end = at + types * 6 + chars + leap * 12 + isstd + isut
            footer = data[end + 1:].split(b"\n")[0].decode("ascii")
            since = rows[-1][0] if rows else -1 << 62
            year = (datetime.date(1970, 1, 1) + datetime.timedelta(
                seconds=max(0, since))).year
            rows += [r for r in _standing(footer, year, LAST_YEAR)
                     if r[0] > since]
    except (struct.error, ValueError, IndexError, OverflowError):
        return None
    before, changes = offsets[0], []
    for moment, offset in rows:
        if moment <= 0:
            before = offset
        elif offset != (changes[-1][1] if changes else before):
            changes.append((moment, offset))
    return {"before": round(before / 60),
            "changes": [[w, round(o / 60)] for w, o in changes]}

def from_iana(name, source, zone=None):
    """A zone by its name. `zone(name)` gives the bytes of the volume's own
    file for it, or None."""
    name = (name or "").strip()
    if not name:
        return None
    changes = read_zoneinfo((zone(name) if zone else None) or b"")
    if changes is None and name.upper() in ("UTC", "GMT", "ETC/UTC"):
        changes = {"before": 0, "changes": []}
    return TimeZone(name=name, source=source, changes=changes,
                    confidence="name only" if changes is None else "high")

_AFTER_ZONEINFO = re.compile(rb"zoneinfo/(?:posix/|right/)?"
                             rb"([A-Za-z][\w+\-]*(?:/[A-Za-z][\w+\-]*)*)")
_ZONE_RE = re.compile(rb"\b([A-Za-z]{3,}/[A-Za-z_+\-]{3,}(?:/[A-Za-z_+\-]+)?)")

def from_localtime_link(target, source, zone=None):
    raw = target if isinstance(target, bytes) else \
        target.encode("utf-8", "replace")
    if raw.startswith(b"TZif"):
        # A copy of the zone's file in place of a link to it: no name.
        changes = read_zoneinfo(raw)
        return changes and TimeZone(name=source, source=source,
                                    changes=changes, confidence="high")
    m = _AFTER_ZONEINFO.search(raw)
    if not m:
        for cand in _ZONE_RE.findall(raw):
            name = cand.decode("ascii", "replace")
            if name.split("/")[0].lower() in ("usr", "etc", "var", "share",
                                              "lib", "opt", "posix", "right"):
                continue
            return from_iana(name, source, zone)
        return None
    return from_iana(m.group(1).decode("ascii", "replace"), source, zone)

def fs_records_local_time(fs_name):
    return (fs_name or "").upper().replace("-", "") in {
        n.upper().replace("-", "") for n in FAT_LOCAL_FILESYSTEMS}
