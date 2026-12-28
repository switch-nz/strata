"""Microsoft Defender's detection history: one file for each detection, in
ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory.

A file is a row of values, each with its length and type in front, padded to
eight bytes. They are the members of the MPTHREAT_INFO structure Microsoft
documents for Defender's own programming interface, in its order, and the
numbers are those of its lists."""

import datetime
import struct
import uuid

FOLDER = "/windows defender/scans/history/service/detectionhistory/"
MAX_FILE = 16 << 20

INT, STATUS, NUMBER, ID, TIME, TEXT, GUID, BAG = 0, 5, 6, 8, 0xA, 0x15, 0x1E, 0x28
MAGIC = "Magic.Version:"

SEVERITY = {1: "low", 2: "moderate", 4: "high", 5: "severe"}
CATEGORY = {
    1: "adware", 2: "spyware", 3: "password stealer", 4: "trojan downloader",
    5: "worm", 6: "backdoor", 7: "remote access trojan", 8: "trojan",
    9: "email flooder", 10: "keylogger", 11: "dialer",
    12: "monitoring software", 13: "browser modifier", 14: "cookie",
    15: "browser plugin", 16: "AOL exploit", 17: "nuker",
    18: "security disabler", 19: "joke program",
    20: "hostile ActiveX control", 21: "software bundler",
    22: "stealth notifier", 23: "settings modifier", 24: "toolbar",
    25: "remote control software", 26: "trojan FTP",
    27: "potentially unwanted software", 28: "ICQ exploit",
    29: "trojan telnet", 30: "exploit", 31: "file sharing program",
    32: "malware creation tool", 33: "remote control software", 34: "tool",
    36: "trojan denial of service", 37: "trojan dropper",
    38: "trojan mass mailer", 39: "trojan monitoring software",
    40: "trojan proxy server", 42: "virus", 43: "known", 44: "unknown",
    45: "software protection", 46: "behaviour", 47: "vulnerability",
    48: "policy"}
STATUSES = {
    1: "detected", 2: "cleaned", 3: "quarantined", 4: "removed", 5: "allowed",
    6: "blocked", 102: "cleaning failed", 103: "quarantine failed",
    104: "removal failed", 105: "allowing failed", 106: "abandoned",
    107: "blocking failed"}
SOURCE = {
    1: "a scan a user started", 2: "the system", 3: "real-time protection",
    4: "downloads and attachments", 5: "network inspection",
    6: "Internet Explorer", 7: "early launch protection",
    8: "local attestation", 9: "remote attestation", 10: "script scanning (AMSI)"}
ORIGIN = {1: "local machine", 2: "network share", 4: "internet",
          8: "outbound connection", 16: "inbound connection"}
EXECUTION = {1: "blocked from running", 2: "allowed to run", 3: "running",
             4: "not running"}
STATE = {1: "active", 2: "finished", 3: "more actions needed",
         4: "failed", 5: "failed critically", 6: "cleared"}
FOUND_BY = {0: "a signature", 1: "heuristics", 2: "a generic signature",
            4: "behaviour monitoring", 8: "fast path"}

# What a resource's own values are called here.
KEPT = {"ThreatTrackingMD5": "md5", "ThreatTrackingSha1": "sha1",
        "ThreatTrackingSha256": "sha256", "ThreatTrackingSize": "size",
        "ThreatTrackingStartTime": "started"}


class Unreadable(ValueError):
    pass


def _when(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except OverflowError:
        return None


def _text(raw):
    return raw[:len(raw) & ~1].decode("utf-16-le", "replace").split("\0")[0]


def values(data):
    """[(type, value)] of a file, and whether it ends where a value does."""
    out, at = [], 0
    while at + 8 <= len(data):
        size, kind = struct.unpack_from("<II", data, at)
        raw = data[at + 8:at + 8 + size]
        if len(raw) < size:
            return out, False
        if kind == TEXT:
            raw = _text(raw)
        elif kind in (INT, STATUS, NUMBER) and size == 4:
            raw, = struct.unpack("<I", raw)
        elif kind in (ID, TIME) and size == 8:
            raw, = struct.unpack("<Q", raw)
        elif kind == GUID and size == 16:
            raw = str(uuid.UUID(bytes_le=raw)).upper()
        out.append((kind, raw))
        at += 8 + ((size + 7) & ~7)
    return out, at >= len(data)


def bag(raw):
    """{name: value} of what Defender kept on a resource."""
    # A version, the length of a header and the header, then the entries.
    out, at = {}, 4 + int.from_bytes(raw[4:8], "little")

    def take(n):
        nonlocal at
        if n < 0 or at + n > len(raw):
            raise ValueError
        at += n
        return raw[at - n:at]

    try:
        while at < len(raw):
            name = _text(take(*struct.unpack("<I", take(4))))
            kind, = struct.unpack("<I", take(4))
            if kind == 3:
                out[name], = struct.unpack("<I", take(4))
            elif kind == 4:
                out[name], = struct.unpack("<Q", take(8))
            elif kind == 5:
                out[name] = bool(take(1)[0])
            elif kind == 6:
                out[name] = _text(take(*struct.unpack("<I", take(4))))
            else:
                break           # its length is not known, so nor is the rest
    except ValueError:
        pass
    return out


class _Row:
    """Takes a file's values one by one, each of the type that is due."""

    def __init__(self, items):
        self.items, self.at = items, 0

    def take(self, kind):
        if self.at >= len(self.items) or self.items[self.at][0] != kind \
                or isinstance(self.items[self.at][1], bytes) != (kind == BAG):
            raise Unreadable("value %d is not the one expected" % self.at)
        self.at += 1
        return self.items[self.at - 1][1]

    def count(self):
        n = self.take(NUMBER)
        if n > len(self.items) - self.at:
            raise Unreadable("a count of %d is more than the file holds" % n)
        return n


def _name(table, n, absent=None):
    return absent if not n and n not in table else table.get(n, str(n))


def _resource(row):
    if not row.take(TEXT).startswith(MAGIC):
        raise Unreadable("a resource does not start as one")
    kind, path = row.take(TEXT), row.take(TEXT)
    row.take(NUMBER)
    row.take(NUMBER)
    kept = bag(row.take(BAG))
    out = {"type": kind, "path": path}
    for name, short in KEPT.items():
        if kept.get(name):
            out[short] = kept[name]
    if "started" in out:
        out["started"] = _when(out["started"])
    return out


def parse(data):
    """A detection. Raises Unreadable for what is not one. Where only the
    start is as expected, it has what was read and says so in "partial"."""
    items, whole = values(data)
    row = _Row(items)
    out = {"threat_id": row.take(ID), "detection_id": row.take(GUID)}
    if not row.take(TEXT).startswith(MAGIC):
        raise Unreadable("not a detection")
    out.update({"threat": row.take(TEXT), "resources": []})
    try:
        row.take(NUMBER)                                  # kind of threat
        out["severity"] = _name(SEVERITY, row.take(NUMBER))
        out["category"] = _name(CATEGORY, row.take(NUMBER))
        row.take(NUMBER)                                  # descriptions
        row.take(NUMBER)
        out["status"] = _name(STATUSES, row.take(NUMBER))
        for _ in range(row.count()):                      # actions offered
            row.take(NUMBER)
        for _ in range(row.count()):
            out["resources"].append(_resource(row))
        out["changed"] = _when(row.take(TIME))
        code = row.take(STATUS)
        out["error"] = "0x%08X" % code if code else None
        out["found_by"] = _name(FOUND_BY, row.take(NUMBER))
        held = row.take(GUID)
        out["quarantine"] = held if held.strip("0-") else None
        out["execution"] = _name(EXECUTION, row.take(NUMBER))
        out["state"] = _name(STATE, row.take(NUMBER))
        out["user"] = row.take(TEXT) or None
        out["source"] = _name(SOURCE, row.take(NUMBER))
        out["process"] = row.take(TEXT) or None
        row.take(NUMBER)                                  # the source again
        out["origin"] = _name(ORIGIN, row.take(NUMBER))
        row.take(NUMBER)
        out["detected"] = _when(row.take(TIME))
        row.take(NUMBER)                                  # running before
        out["dealt_with"] = _when(row.take(TIME))
        row.take(NUMBER)                                  # running after
        # Documented as a mark for a critical failure, but Windows' own event
        # log shows none for the detections that have it: not passed on.
        row.take(INT)
        row.take(NUMBER)
        out["dealt_with_by"] = row.take(TEXT) or None
    except Unreadable as exc:
        out["partial"] = str(exc)
    if not whole:
        out["partial"] = out.get("partial") or "the file is cut short"
    return out
