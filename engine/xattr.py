"""Decodes the two Apple extended attributes most relevant to an
examination -- both are plain data formats with no macOS API involved,
so decoding them is exactly as cross-platform as the rest of this
project.

com.apple.quarantine (LSQuarantine, set by Gatekeeper on anything
downloaded, and on files that some programs write) is a semicolon-delimited
string. kMDItemWhereFroms
(set by Safari, Chrome and most other browsers) is a binary property
list holding the URL a file was downloaded from, and often the page
that linked to it.

Everything else -- the resource fork, the Spotlight store, any other
attribute name -- is left alone; this only decodes what it can name a
byte layout for.
"""

import base64
import datetime
import plistlib
import re

QUARANTINE = "com.apple.quarantine"
WHEREFROMS = "com.apple.metadata:kMDItemWhereFroms"

_ESCAPED = re.compile(r"\\x([0-9A-Fa-f]{2})")


def _unix(seconds):
    """The flag's time counts from 1970. (The time of the same event in the
    QuarantineEventsV2 database, which has seconds since 2001, is another
    form of the same moment.)"""
    try:
        return datetime.datetime.fromtimestamp(
            seconds, datetime.timezone.utc).isoformat()
    except (OverflowError, ValueError, OSError):
        return None


def decode_quarantine(value):
    """The quarantine flag's own fields: flags;timestamp;agent;event_id,
    semicolon-delimited (e.g. "0083;5991b778;Safari;<uuid>"). Only
    the first three fields are guaranteed; the event id (a reference into
    ~/Library/Preferences/.../QuarantineEventsV2, not read here) is not
    always present, and up to Mac OS X 10.7 the agent's bundle identifier
    follows it after a "|". A space in the agent's name can be written \\x20.
    Returns None for anything that doesn't look like this shape, rather than
    a best guess."""
    try:
        text = bytes(value).rstrip(b"\0").decode("utf-8")
    except UnicodeDecodeError:
        return None
    parts = text.split(";")
    if len(parts) < 3:
        return None
    flags_hex, stamp_hex, agent = parts[0], parts[1], parts[2]
    agent = _ESCAPED.sub(lambda m: chr(int(m.group(1), 16)), agent)
    try:
        flags = int(flags_hex, 16)
    except ValueError:
        return None
    out = {"flags": "0x%04x" % flags, "agent": agent or None}
    try:
        # Programs that set the flag without a time write 00000000.
        stamp = int(stamp_hex, 16)
        out["quarantined_at"] = _unix(stamp) if stamp else None
    except ValueError:
        out["quarantined_at"] = None
    event, _, bundle = (parts[3] if len(parts) > 3 else "").partition("|")
    if event:
        out["event_id"] = event
    if bundle:
        out["bundle_id"] = bundle
    return out


def decode_wherefroms(value):
    """A binary (or XML) property list holding an array of URL strings --
    usually [download URL, referring page]. Anything that doesn't decode
    to exactly that shape (a plist of strings) is not returned: a
    malformed or unexpected value should show as absent, not guessed at."""
    try:
        obj = plistlib.loads(bytes(value))
    except Exception:
        return None
    if isinstance(obj, list) and obj and all(isinstance(x, str) for x in obj):
        return obj
    return None

_DECODERS = {QUARANTINE: decode_quarantine, WHEREFROMS: decode_wherefroms}


def decode(name, value):
    """The decoded form of a named extended attribute's raw value, or
    None if the name isn't one of the two this module understands, or
    the value doesn't match that attribute's expected shape."""
    fn = _DECODERS.get(name)
    return fn(value) if fn is not None and value is not None else None


def for_client(xattrs):
    """The stat()-side {"name", "size", "value": <raw bytes>?} list a
    filesystem module builds, turned into what /api/stat actually sends:
    "value" base64-encoded (matching how every other raw-byte field in a
    stat() response already travels to the client), plus a "decoded"
    field wherever the name and value are both recognised. An entry with
    no captured value at all -- a large, fork-based attribute this
    project does not read the content of -- keeps only its name and
    size."""
    out = []
    for x in xattrs or ():
        row = {"name": x.get("name"), "size": x.get("size")}
        value = x.get("value")
        if value is not None:
            row["value"] = base64.b64encode(bytes(value)).decode("ascii")
            got = decode(x.get("name"), value)
            if got is not None:
                row["decoded"] = got
        out.append(row)
    return out
