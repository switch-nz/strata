import datetime
import struct
import uuid

from .shellfolders import NAMES

def _readable(name):
    """`name`, or None if it is mostly not text. Names in Chinese, Japanese
    and the like are text."""
    if not name:
        return None
    printable = sum(1 for c in name if c.isprintable())
    return name if printable >= max(1, len(name) * 0.8) else None

def _folder(raw):
    """(identifier, name) of the folder a 16-byte identifier stands for."""
    gid = str(uuid.UUID(bytes_le=bytes(raw)))
    return gid, NAMES.get(gid, "{%s}" % gid)

TYPE_VOLUME = 0x20
TYPE_FILE = 0x30
TYPE_NETWORK = 0x40

EXT_BEEF0004 = 0xBEEF0004
# An item that another folder's code made is wrapped: its own data, then this
# identifier and that of the folder.
DELEGATE = bytes.fromhex("741a595e96dfd3488d671733bcee28ba")

USERS_FILES = "59031a47-3f72-44a7-89c5-5595fe6b30ee"
COMPUTER = "20d04fe0-3aea-1069-a2d8-08002b30309d"

# What the four bytes at 6 say the item is.
SIG_DRIVE = 0xF5A6B710           # a removable drive
SIG_USER_FILE = 0x46534643       # "CFSF", a folder in the user's own
SIG_KNOWN_FOLDER = 0x23FEBBEE
SIG_PHONE = 0x10312005           # a phone or camera's storage, over MTP
SIG_PHONE_FOLDER = 0x07192006
SIG_PHONE_DEVICE = 0x08312006
SIG_SEARCH = 0x23A3DFD5          # what was searched for in Explorer
SEARCH_FOLDER = "04731b67-d933-450a-90e6-4acd2e9408fe"
SIG_PROGRAM = 0x49505241         # "ARPI", in Programs and Features
# ... and the ones at 4.
SIG_CATEGORY = 0x39DE2184
SIG_BURN = 0x4D677541            # "AugM", a folder on a disc to be written
SIG_GAME = 0x49534647            # "GFSI"

CATEGORIES = (
    "All Control Panel Items", "Appearance and Personalization",
    "Hardware and Sound", "Network and Internet",
    "Sounds, Speech, and Audio Devices", "System and Security",
    "Clock, Language, and Region", "Ease of Access", "Programs",
    "User Accounts", "Security Center", "Mobile PC")

# The name Explorer shows; then two that hold a path or an identifier.
NAMED_PROPERTIES = "d5cdd505-2e9c-101b-9397-08002b2cf9ae"
PROPERTY_NAMES = (("b725f130-47ef-101a-a5f1-02608c9eebac", 10),
                  ("28636aa6-953d-11d2-b5d6-00c04fd918d0", 32),
                  ("28636aa6-953d-11d2-b5d6-00c04fd918d0", 30),
                  # what was searched for, and where
                  (NAMED_PROPERTIES, "AutolistCacheKey"))

def dos_datetime(v):
    if not v:
        return None
    # A shell item keeps the date first and the time after it, so read as one
    # number the date is the low half.
    date = v & 0xFFFF
    time = (v >> 16) & 0xFFFF
    y = ((date >> 9) & 0x7F) + 1980
    mo = (date >> 5) & 0x0F
    d = date & 0x1F
    h = (time >> 11) & 0x1F
    mi = (time >> 5) & 0x3F
    s = (time & 0x1F) * 2
    if not (1 <= mo <= 12 and 1 <= d <= 31 and h < 24 and mi < 60 and s < 60):
        return None
    try:
        # A DOS time carries no zone, so no "Z": nothing says it is UTC.
        return datetime.datetime(y, mo, d, h, mi, s).isoformat()
    except ValueError:
        return None

def _utf16z(data, pos):
    end = pos
    while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
        end += 2
    return data[pos:end].decode("utf-16-le", "replace"), end + 2

def _asciiz(data, pos):
    end = data.find(b"\x00", pos)
    if end < 0:
        end = len(data)
    return data[pos:end].decode("latin-1", "replace"), end + 1

def _counted(data, pos, chars):
    """(text, end) of a UTF-16 string of `chars` characters, its last one a
    zero; (None, pos) if it is not one."""
    end = pos + 2 * chars
    if chars < 1 or end > len(data) or data[end - 2:end] != b"\0\0":
        return None, pos
    return data[pos:end - 2].decode("utf-16-le", "replace"), end

def _filetime(data, pos):
    v = struct.unpack_from("<Q", data, pos)[0]
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1) + datetime.timedelta(
            microseconds=v // 10)).replace(microsecond=0).isoformat()
    except OverflowError:
        return None

def _properties(item, pos):
    """{(set, number): text} of the property sets in an item from `pos` on."""
    out = {}
    while True:
        at = item.find(b"1SPS", pos)
        if at < 4 or at + 20 > len(item):
            return out
        end = min(at - 4 + struct.unpack_from("<I", item, at - 4)[0],
                  len(item))
        group = str(uuid.UUID(bytes_le=bytes(item[at + 4:at + 20])))
        p = pos = at + 20
        while p + 13 <= end:
            size, number = struct.unpack_from("<II", item, p)
            if size < 13 or p + size > end:
                break
            at = p + 9
            if group == NAMED_PROPERTIES:
                # A name in place of a number, which is its size instead.
                at += number
                number = item[p + 9:p + 9 + number].decode(
                    "utf-16-le", "replace").rstrip("\0")
            if at + 8 <= end and item[at:at + 2] == b"\x1f\0":
                text, _ = _counted(item, at + 8,
                                   struct.unpack_from("<I", item, at + 4)[0])
                if text:
                    out.setdefault((group, number), text)
            p += size

def _property_name(item, pos):
    found = _properties(item, pos)
    for key in PROPERTY_NAMES:
        name = _readable(found.get(key))
        if name:
            # Explorer's key for a search is its title and a 0.
            return name[:-1] if key[1] == "AutolistCacheKey" and \
                name[-1:] == "0" else name
    return None

def _extension_blocks(item, start):
    out = {}
    pos = start
    while pos + 8 <= len(item):
        size = struct.unpack_from("<H", item, pos)[0]
        if size < 8 or pos + size > len(item):
            break
        version = struct.unpack_from("<H", item, pos + 2)[0]
        sig = struct.unpack_from("<I", item, pos + 4)[0]
        if sig == EXT_BEEF0004:
            created = struct.unpack_from("<I", item, pos + 8)[0]
            accessed = struct.unpack_from("<I", item, pos + 12)[0]
            out["created"] = dos_datetime(created)
            out["accessed"] = dos_datetime(accessed)
            p = pos + 18
            if version >= 7:
                p += 2 + 8 + 8
            if version >= 3:
                p += 2
            if version >= 9:
                p += 4
            if version >= 8:
                p += 4
            if p < pos + size:
                name, _ = _utf16z(item, p)
                if name:
                    out["long_name"] = name
        pos += size
    return out

def _in_archive(item):
    """An item for a folder in a ZIP, CAB or Acronis file, or None if this is
    not one. Nothing in the item says so but its layout: the type byte is left
    over from something else."""
    def text(count_at, at, extra=0):
        if at > len(item):
            return None
        n = struct.unpack_from("<I", item, count_at)[0]
        return _readable(_counted(item, at, n + extra)[0]) \
            if n + extra <= 0x8000 else None

    name = when = None
    if item[2:6] == b"\x52\x67\xb1\xac":
        name = text(46, 50)
    elif item[8:12] == b"\x71\x58\x5a\x9e":
        name = _readable(_utf16z(item, 16)[0])
    else:
        for time_at, count_at, name_at in ((36, 84, 92), (24, 60, 68)):
            name = text(count_at, name_at, 1)
            if name:
                when = _utf16z(item, time_at)[0]
                break
    if not name:
        return None
    out = {"kind": "folder in an archive", "name": name}
    if when and when[:1].isdigit():
        out["listed_time"] = when       # as Explorer wrote it, in local form
    return out

def _file_entry(item):
    itype = item[2]
    if len(item) < 14:
        return {"kind": "file", "name": "(truncated)"}
    size, modified, attrs = struct.unpack_from("<IIH", item, 4)
    if itype & 0x04:
        short, after = _utf16z(item, 14)
    else:
        short, after = _asciiz(item, 14)
    ext = _extension_blocks(item, (after + 1) & ~1)
    label = _readable(ext.get("long_name")) or _readable(short)
    return {
        "kind": "directory" if attrs & 0x10 else "file",
        "name": label or "(name not decodable)",
        "undecoded": label is None,
        "short_name": short,
        "size": size or None,
        "modified": dos_datetime(modified),
        "created": ext.get("created"),
        "accessed": ext.get("accessed"),
    }

def _site(item):
    """An FTP or web site: the server, and the user name if one was given."""
    wide = item[3] & 0x80
    size = struct.unpack_from("<H", item, 4)[0]
    parts, p = [], 42
    while size and len(parts) < 3 and p + 4 <= min(len(item), size + 6):
        n = struct.unpack_from("<I", item, p)[0]
        if p + 4 + n > len(item):
            break
        parts.append((_utf16z if wide else _asciiz)(
            item[p + 4:p + 4 + n], 0)[0])
        p += 4 + n
    scheme = (_utf16z if wide else _asciiz)(item, 6 + size)[0]
    host = _readable(parts[0]) if parts else None
    if not host:
        return {"kind": "uri", "name": _readable(scheme) or "(uri)"}
    user = _readable(parts[1]) if len(parts) > 1 else None
    return {"kind": "uri", "name": "%s://%s%s" % (
        _readable(scheme) or "ftp", user + "@" if user else "", host)}

def _phone(item, sig):
    """A phone or camera, its storage, or a folder on it."""
    if sig == SIG_PHONE_FOLDER and len(item) >= 74:
        first, second = struct.unpack_from("<II", item, 62)
        one, p = _counted(item, 74, first)
        two, _ = _counted(item, p, second)
        name = _readable(two) or _readable(one)
        if name:
            return {"kind": "folder on a device", "name": name,
                    "modified": _filetime(item, 26),
                    "created": _filetime(item, 34)}
    at = {SIG_PHONE: (38, 54), SIG_PHONE_DEVICE: (30, 40)}.get(sig)
    if at and len(item) >= at[1]:
        name = _readable(_counted(
            item, at[1], struct.unpack_from("<I", item, at[0])[0])[0])
        if name:
            return {"kind": "device", "name": name}
    return None

def _drive(item):
    """A removable drive, wrapped in an item of Explorer's own, or None."""
    size = struct.unpack_from("<H", item, 10)[0] if len(item) > 13 else 0
    name = _readable(_asciiz(item[:10 + size], 13)[0]) if size > 3 else None
    return {"kind": "volume", "name": name} if name else None

def _delegate(item, parent=None):
    """An item another folder's code made, or None."""
    # The last one: a search can hold the item it was made in, wrapped too.
    at = item.rfind(DELEGATE)
    if at < 6 or at + 32 > len(item):
        return None
    gid, label = _folder(item[at + 16:at + 32])
    sig = struct.unpack_from("<I", item, 6)[0]
    # Windows XP shows these two in My Computer. Later versions use the same
    # identifier for the user's own folder, on the desktop.
    if gid == USERS_FILES and (parent or {}).get("guid") == COMPUTER:
        name = _readable(_utf16z(item, 10)[0]) if sig == 2 else None
        return {"kind": "special folder", "guid": gid,
                "name": name + "'s Documents" if name else "Shared Documents"}
    if sig == SIG_USER_FILE:
        size = struct.unpack_from("<H", item, 10)[0]
        inner = item[10:10 + size] if 10 + size <= at else b""
        if len(inner) >= 14:
            # The long name and dates are not in it but after the wrapping.
            got = _file_entry(inner)
            ext = _extension_blocks(item, at + 32)
            if _readable(ext.get("long_name")):
                got.update(name=ext["long_name"], undecoded=False)
            for k in ("created", "accessed"):
                got[k] = got[k] or ext.get(k)
            return got
    got = _phone(item, sig)
    if got:
        return got
    if sig == 2:                        # a user's folder, by the user's name
        name = _readable(_utf16z(item, 10)[0])
        if name:
            return {"kind": "special folder", "guid": gid, "name": name}
    return {"kind": "search" if gid == SEARCH_FOLDER else "special folder",
            "guid": gid, "name": _property_name(item, 4) or label}

def parse_shell_item(item, parent=None):
    """What a shell item stands for. `parent` is what this returned for the
    item above it: the ones in an archive or an FTP site can only be told by
    where they are."""
    if len(item) < 4:
        return None
    itype = item[2]
    high = itype & 0x70
    above = (parent or {}).get("kind")

    if above in ("file", "folder in an archive"):
        got = _in_archive(item)
        if got:
            return got
    if above in ("uri", "folder on a site") and high == 0 and len(item) > 39:
        name, after = _asciiz(item, 38)
        wide, _ = _utf16z(item, 38 + ((after - 38 + 3) & ~3))
        name = _readable(wide) or _readable(name)
        if name:
            return {"kind": "folder on a site", "name": name,
                    "modified": _filetime(item, 22)}

    sig4, sig6 = (struct.unpack_from("<I", item, at)[0]
                  if len(item) >= at + 4 else None for at in (4, 6))
    if sig6 is not None and high in (0, 0x10, 0x20, 0x70):
        got = _drive(item) if sig6 == SIG_DRIVE else _delegate(item, parent)
        if got:
            return got

    if itype in (0x00, 0x01):
        if sig4 == SIG_CATEGORY and len(item) >= 12:
            n = struct.unpack_from("<I", item, 8)[0]
            if n < len(CATEGORIES):
                return {"kind": "control panel", "name": CATEGORIES[n]}
        if sig4 == SIG_BURN and len(item) > 24:
            size = struct.unpack_from("<H", item, 20)[0]
            if item[22] & 0x70 == TYPE_FILE and 14 <= size <= len(item) - 20:
                return _file_entry(item[20:20 + size])
        if sig4 == SIG_GAME and len(item) >= 24:
            return {"kind": "game", "name": "{%s}" % uuid.UUID(
                bytes_le=bytes(item[8:24]))}
        if sig6 == SIG_KNOWN_FOLDER and len(item) >= 30:
            gid, label = _folder(item[14:30])
            return {"kind": "special folder", "guid": gid, "name": label}
        got = _phone(item, sig6) if len(item) >= 10 else None
        if got:
            return got
        if sig6 == SIG_PROGRAM:
            return {"kind": "control panel",
                    "name": "(a program in Programs and Features)"}
        name = _property_name(item, 4)
        if name:
            return {"kind": "search" if sig6 == SIG_SEARCH else "virtual folder",
                    "name": name}
        if len(item) > 26 and sig4 is not None and (
                sig4 == 0 or sig4 >= 0xFFFFE000):
            name = _readable(_utf16z(item, 24)[0])
            if name and len(name) > 1:
                return {"kind": "control panel", "name": name}

    if high == 0x10:
        if sig6 == SIG_SEARCH:
            return {"kind": "search",
                    "name": _property_name(item, 4) or "(search)"}
        if len(item) >= 20:
            gid, label = _folder(item[4:20])
            return {"kind": "special folder", "guid": gid, "name": label}
        return {"kind": "special folder", "name": "(root)"}

    if high == TYPE_VOLUME:
        if not itype & 0x01 and len(item) >= 20:
            gid, label = _folder(item[4:20])
            return {"kind": "special folder", "guid": gid, "name": label}
        clean = _readable(_asciiz(item, 3)[0])
        if not clean:
            return {"kind": "volume", "name": "(volume, name not decodable)",
                    "undecoded": True}
        return {"kind": "volume", "name": clean}

    if high == TYPE_FILE:
        return _file_entry(item)

    if high == TYPE_NETWORK:
        name = _readable(_asciiz(item, 5)[0])
        return {"kind": "network", "name": name or "(network)"}

    if itype & 0x7F == 0x61 and len(item) >= 8:
        return _site(item)

    if itype == 0x70 and len(item) >= 20:           # Windows XP
        gid, label = _folder(item[4:20])
        return {"kind": "control panel", "guid": gid, "name": label}

    if itype & 0x7F == 0x71:
        if len(item) >= 30:
            gid, label = _folder(item[14:30])
            return {"kind": "control panel", "guid": gid, "name": label}
        return {"kind": "control panel", "name": "(control panel)"}

    return {"kind": "unknown", "type": "0x%02X" % itype,
            "name": "(unrecognised shell item 0x%02X)" % itype}

def _registered(hive, guid):
    """The name a program gave a folder of its own, such as a cloud drive's,
    in the same hive; `guid` if there is none."""
    key = hive.open_path("CLSID\\" + guid)
    for v in hive.values(key) if key else ():
        if v["name"] in ("", "(Default)") and v.get("value"):
            return str(v["value"])
    return guid

def walk_bagmru(hive, key, path=(), out=None, depth=0, seen=None,
                parent=None, place="BagMRU"):
    if out is None:
        out = []
    if seen is None:
        seen = set()
    if depth > 32 or not key:
        return out
    if key["offset"] in seen:
        return out
    seen.add(key["offset"])

    values = {str(v["name"]): v for v in hive.values(key, inline=False)}
    # Opening a folder puts it first in the list of the key above it, which
    # writes that key. So that key's time is the first one's, and Windows keeps
    # none for the others. A folder's own key is written when it is first
    # opened, and again when a folder inside it is.
    order = values.get("MRUListEx")
    order = hive.value_bytes(order["offset"]) or b"" if order else b""
    first = str(struct.unpack_from("<I", order)[0]) if len(order) >= 4 else None
    keys = {sub["name"]: sub for sub in hive.subkeys(key)}
    # A folder can be on the list when its own key is gone.
    for name in list(keys) + [n for n in values if n not in keys]:
        if not name.isdigit():
            continue
        sub = keys.get(name)
        v = values.get(name)
        item = hive.value_bytes(v["offset"]) if v else b""
        parsed = parse_shell_item(item, parent) if item else None
        if parsed and parsed["name"] == "{%s}" % parsed.get("guid"):
            parsed["name"] = _registered(hive, parsed["name"])
        label = parsed["name"] if parsed else "(no shell item)"
        # The name of a network share is a whole path.
        here = (label,) if label.startswith("\\\\") else path + (label,)
        out.append({
            # A drive's name ends in a backslash of its own.
            "path": "\\".join([p.rstrip("\\") for p in here[:-1]]
                              + [here[-1]]),
            "name": label,
            "kind": parsed["kind"] if parsed else "unknown",
            "shell_size": parsed.get("size") if parsed else None,
            "shell_modified": parsed.get("modified") if parsed else None,
            "shell_created": parsed.get("created") if parsed else None,
            "shell_accessed": parsed.get("accessed") if parsed else None,
            "listed_time": parsed.get("listed_time") if parsed else None,
            "last_opened": key.get("modified") if name == first else None,
            "key_written": sub.get("modified") if sub else None,
            "depth": depth,
            "key": place + "\\" + name,
            "slot": next((x.get("value") for x in hive.values(sub)
                          if x["name"] == "NodeSlot"), None) if sub else None,
        })
        if sub:
            walk_bagmru(hive, sub, here, out, depth + 1, seen, parsed,
                        place + "\\" + name)
    return out

# Windows XP keeps folders on local drives in ShellNoRoam and the others, such
# as network shares, in Shell.
BAG_PATHS = [
    r"Software\Microsoft\Windows\ShellNoRoam\BagMRU",
    r"Software\Microsoft\Windows\Shell\BagMRU",
    r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
    r"Wow6432Node\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
]

def parse(hive, source=""):
    out = {"entries": [], "findings": [], "root": None}
    for path in BAG_PATHS:
        k = hive.open_path(path)
        if not k:
            continue
        entries = walk_bagmru(hive, k, place=path)
        if entries:
            out["root"] = out["root"] or path
            out["entries"] += entries
    if not out["entries"]:
        out["findings"].append(
            "No shellbags in this hive. On Windows 10 they live in "
            "UsrClass.dat, not NTUSER.DAT.")
    unknown = sum(1 for e in out["entries"] if e["kind"] == "unknown")
    if unknown:
        out["findings"].append(
            "%d entries use a shell item type this parser does not decode; "
            "their position in the tree is right but the name is not." % unknown)
    out["source"] = source
    return out
