import datetime
import struct

# The AppCompatCache value starts with a signature, or (Windows 10 and 11)
# the size of its header. Layouts as described in Mandiant's "Leveraging the
# Application Compatibility Cache in Forensic Investigations" (2012) and as
# AppCompatCacheParser reads them.
WIN10_HEADER = 0x34          # Windows 10 Creators Update and later, 11
WIN10_EARLY_HEADER = 0x30    # Windows 10 before the Creators Update
WIN81_HEADER = WIN10_EARLY_HEADER   # the old (wrong) name, kept for callers
XP_MAGIC = 0xDEADBEEF
VISTA_MAGIC = 0xBADC0FFE     # Vista, Server 2003 and 2008
WIN7_MAGIC = 0xBADC0FEE      # 7 and Server 2008 R2
WIN7_HEADER = 0x80           # where the 7 and 8 tables start

ENTRY_WIN10 = b"10ts"        # 8.1 / Server 2012 R2, and 10 / 11
ENTRY_WIN8 = b"00ts"         # 8.0 / Server 2012

XP_HEADER = 400
XP_SLOT = 552

# fixed-size table entries: (entry size, path offset field at, its width,
# modified time at, insert flags at)
LAYOUT_VISTA32 = (24, 4, 4, 8, 16)
LAYOUT_VISTA64 = (32, 8, 8, 16, 24)
LAYOUT_WIN7_32 = (32, 4, 4, 8, 16)
LAYOUT_WIN7_64 = (48, 8, 8, 16, 24)

# insert flag set when the shim engine saw the file executed (7 and 8)
INSERT_EXECUTED = 0x2

MAX_ENTRIES = 4096

def filetime(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def unix_time(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1970, 1, 1)
                + datetime.timedelta(seconds=int(v))).isoformat() + "Z"
    except (OverflowError, ValueError, TypeError):
        return None

def _clean(path):
    return path.split("\x00", 1)[0]


def _plausible(data, start, count, layout):
    size, poff_at, pwidth = layout[0], layout[1], layout[2]
    if not count or start + size > len(data):
        return False
    plen, pmax = struct.unpack_from("<HH", data, start)
    poff = int.from_bytes(data[start + poff_at:start + poff_at + pwidth],
                          "little")
    end = start + count * size
    return plen % 2 == 0 and pmax >= plen and poff >= end and \
        poff + plen <= len(data)


def _table(data, start, count, layout32, layout64, x86, executed_flag, out):
    """The fixed-size entry tables of Vista and 7: 32- and 64-bit systems
    lay them out differently; the one that makes sense of the first entry
    is used, the architecture `x86` names breaking a tie."""
    fits32 = _plausible(data, start, count, layout32)
    fits64 = _plausible(data, start, count, layout64)
    if fits32 and not fits64:
        x86 = True
    elif fits64 and not fits32:
        x86 = False
    elif x86 is None:
        x86 = False
    size, poff_at, pwidth, time_at, flags_at = layout32 if x86 else layout64
    out["bits"] = 32 if x86 else 64
    for i in range(min(count, MAX_ENTRIES)):
        at = start + i * size
        if at + size > len(data):
            out["findings"].append(
                "The cache declares %d entries but the value ends after %d."
                % (count, i))
            break
        plen = struct.unpack_from("<H", data, at)[0]
        poff = int.from_bytes(data[at + poff_at:at + poff_at + pwidth],
                              "little")
        path = ""
        if poff + plen <= len(data):
            path = data[poff:poff + plen].decode("utf-16-le", "replace")
        modified = struct.unpack_from("<Q", data, at + time_at)[0]
        flags = struct.unpack_from("<I", data, at + flags_at)[0]
        out["entries"].append({
            "path": _clean(path), "modified": filetime(modified), "order": i,
            "executed": bool(flags & INSERT_EXECUTED) if executed_flag
            else None})


def _parse_xp(data, out):
    """Windows XP: a most-recently-used list of slot numbers in the header,
    each slot a fixed 552 bytes (path, modified time, size, update time)."""
    out["format"] = "Windows XP"
    out["bits"] = 32
    count = struct.unpack_from("<I", data, 8)[0]
    room = (XP_HEADER - 16) // 4
    if count > room:
        out["findings"].append(
            "The XP cache declares %d entries in a list with room for %d."
            % (count, room))
        count = room
    seen = set()
    for i in range(count):
        slot = struct.unpack_from("<I", data, 16 + i * 4)[0]
        at = XP_HEADER + slot * XP_SLOT
        if slot in seen or at + XP_SLOT > len(data):
            continue
        seen.add(slot)
        path = data[at:at + 528].decode("utf-16-le", "replace")
        modified = struct.unpack_from("<Q", data, at + 528)[0]
        updated = struct.unpack_from("<Q", data, at + 544)[0]
        out["entries"].append({
            "path": _clean(path).strip(), "modified": filetime(modified),
            "updated": filetime(updated), "order": i, "executed": None})


def _parse_8x(data, pos, sig, out, windows10):
    """8.0, 8.1 and 10 / 11: a run of entries, each with a signature and its
    own size. 8.x keeps package data, insert flags and shim flags before
    the time; 10 keeps only the time."""
    order = 0
    while pos + 12 <= len(data) and order < MAX_ENTRIES * 4:
        if data[pos:pos + 4] != sig:
            break
        cell_size = struct.unpack_from("<I", data, pos + 8)[0]
        end = pos + 12 + cell_size
        p = pos + 12
        if end > len(data) or p + 2 > end:
            out["findings"].append(
                "Entry %d at offset 0x%X runs past the end of the value; "
                "reading stopped there." % (order, pos))
            break
        path_len = struct.unpack_from("<H", data, p)[0]
        p += 2
        if p + path_len > end:
            out["findings"].append(
                "Entry %d at offset 0x%X declares a path longer than the "
                "entry; reading stopped there." % (order, pos))
            break
        path = data[p:p + path_len].decode("utf-16-le", "replace")
        p += path_len
        executed = None
        if not windows10:
            if p + 2 > end:
                break
            package = struct.unpack_from("<H", data, p)[0]
            p += 2 + package
            if p + 8 > end:
                break
            flags = struct.unpack_from("<I", data, p)[0]
            executed = bool(flags & INSERT_EXECUTED)
            p += 8
        modified = struct.unpack_from("<Q", data, p)[0] if p + 8 <= end else 0
        out["entries"].append({
            "path": _clean(path), "modified": filetime(modified),
            "order": order, "executed": executed})
        order += 1
        pos = end


def parse_shimcache(data, x86=None):
    """The AppCompatCache value, from Windows XP to 11. `x86`, where known
    (from the SYSTEM hive's PROCESSOR_ARCHITECTURE), settles whether the
    Vista and 7 tables are the 32- or 64-bit layout when the data alone does
    not."""
    out = {"entries": [], "findings": [], "format": None}
    if len(data) < 8:
        return out
    header = struct.unpack_from("<I", data, 0)[0]

    if header in (WIN10_HEADER, WIN10_EARLY_HEADER) and \
            data[header:header + 4] == ENTRY_WIN10:
        out["format"] = "Windows 10/11" if header == WIN10_HEADER \
            else "Windows 10"
        _parse_8x(data, header, ENTRY_WIN10, out, windows10=True)
        return out

    if header == XP_MAGIC:
        _parse_xp(data, out)
        return out

    if header == VISTA_MAGIC:
        out["format"] = "Windows Vista / Server 2003 / 2008"
        count = struct.unpack_from("<I", data, 4)[0]
        _table(data, 8, count, LAYOUT_VISTA32, LAYOUT_VISTA64, x86, False,
               out)
        return out

    if header == WIN7_MAGIC:
        out["format"] = "Windows 7 / Server 2008 R2"
        count = struct.unpack_from("<I", data, 4)[0]
        _table(data, WIN7_HEADER, count, LAYOUT_WIN7_32, LAYOUT_WIN7_64, x86,
               True, out)
        return out

    sig = data[WIN7_HEADER:WIN7_HEADER + 4]
    if sig in (ENTRY_WIN8, ENTRY_WIN10):
        out["format"] = "Windows 8.0 / Server 2012" if sig == ENTRY_WIN8 \
            else "Windows 8.1 / Server 2012 R2"
        _parse_8x(data, WIN7_HEADER, sig, out, windows10=False)
        return out

    out["findings"].append(
        "Unrecognised AppCompatCache header 0x%08X — this parser handles "
        "Windows XP to 11. The value is present but not decoded." % header)
    return out

def shimcache_from_system(hive):
    out = []
    for cs in ("ControlSet001", "ControlSet002", "ControlSet003",
               "CurrentControlSet"):
        # XP keeps it under AppCompatibility
        k = hive.open_path(cs + r"\Control\Session Manager\AppCompatCache") \
            or hive.open_path(cs + r"\Control\Session Manager\AppCompatibility")
        if not k:
            continue
        for val in hive.values(k, inline=False):
            if val["name"] != "AppCompatCache":
                continue
            raw = hive.value_bytes(val["offset"])
            parsed = parse_shimcache(raw, _is_x86(hive, cs))
            parsed["control_set"] = cs
            parsed["bytes"] = len(raw)
            if parsed["entries"]:
                parsed["findings"].append(SHIMCACHE_CAVEAT)
            out.append(parsed)
    return out

def _is_x86(hive, cs):
    """Whether the control set says the machine is 32-bit, or None."""
    try:
        k = hive.open_path(cs + r"\Control\Session Manager\Environment")
        if not k:
            return None
        for v in hive.values(k):
            if v["name"] == "PROCESSOR_ARCHITECTURE":
                return str(v.get("value") or "").strip().lower() == "x86"
    except Exception:
        return None
    return None

SHIMCACHE_CAVEAT = (
    "An AppCompatCache/ShimCache entry proves the file was present and "
    "examined by the compatibility subsystem -- typically at execution, but "
    "also on some file-open and file-copy operations. It is not proof the "
    "program ran; Amcache records execution more directly and is not "
    "cleared by ShimCache-clearing tools.")

# The value names of a legacy (Windows 7 / 8 / Server 2012) File entry, as
# AmcacheParser and the published research read them: 6 is the file size and
# 17 a FILETIME, not the other way round
LEGACY_FILE_FIELDS = {
    "0": "product_name", "1": "company_name", "5": "file_version",
    "6": "size", "c": "file_description", "f": "link_date",
    "11": "modified", "12": "created", "15": "path", "17": "modified_store",
    "100": "program_id", "101": "sha1",
}

def _clean_sha1(v):
    if not isinstance(v, str):
        return None
    s = v.strip().lower()
    if s.startswith("0000") and len(s) == 44:
        return s[4:]
    return s or None

def parse_amcache(hive, limit=20000):
    out = {"files": [], "programs": [], "findings": [], "layout": None}
    root = hive.root()
    if not root:
        return out
    subs = hive.subkeys(root)
    if len(subs) == 1 and subs[0]["name"].lower() == "root":
        root = subs[0]
        subs = hive.subkeys(root)
    tops = {s["name"].lower(): s for s in subs}

    inv = tops.get("inventoryapplicationfile")
    if inv:
        out["layout"] = "InventoryApplicationFile"
        bare = 0
        for k in hive.subkeys(inv)[:limit]:
            v = {x["name"]: x.get("value") for x in hive.values(k)}
            name = v.get("Name")
            if not name and not v.get("LowerCaseLongPath"):
                # Recent Windows 11 keeps no name or path here, only the
                # hash; the key itself is called "<first 16 letters>|<hash>".
                name = str(k["name"]).split("|", 1)[0]
                if len(name) >= 16:
                    name += "\u2026"
                bare += 1
            out["files"].append({
                "path": v.get("LowerCaseLongPath"),
                "name": name,
                "sha1": _clean_sha1(v.get("FileId")),
                "size": v.get("Size"),
                "publisher": v.get("Publisher") or v.get("ProductName"),
                "version": v.get("Version") or v.get("BinFileVersion"),
                "product": v.get("ProductName"),
                "linked_at": unix_time(v.get("LinkDate"))
                if isinstance(v.get("LinkDate"), int) else v.get("LinkDate"),
                "program_id": v.get("ProgramId"),
                "key_modified": k.get("modified"),
                "source": "InventoryApplicationFile", "key": k["name"],
            })

        if bare:
            out["findings"].append(
                "%d of the files have no path, size or publisher: this "
                "version of Windows records only the SHA-1 and the first 16 "
                "letters of the name (\u2026 marks a name that may be cut)."
                % bare)

    app = tops.get("inventoryapplication")
    if app:
        for k in hive.subkeys(app)[:limit]:
            v = {x["name"]: x.get("value") for x in hive.values(k)}
            out["programs"].append({
                "name": v.get("Name"),
                "version": v.get("Version"),
                "publisher": v.get("Publisher"),
                "install_date": v.get("InstallDate"),
                "root": v.get("RootDirPath"),
                "source": v.get("Source"),
                "key_modified": k.get("modified"), "key": k["name"],
            })

    legacy = tops.get("file")
    if legacy and not out["files"]:
        out["layout"] = "File (legacy)"
        for volume in hive.subkeys(legacy):
            for k in hive.subkeys(volume)[:limit]:
                v = {}
                for x in hive.values(k):
                    field = LEGACY_FILE_FIELDS.get(str(x["name"]).lower())
                    if field:
                        v[field] = x.get("value")
                if not v:
                    continue
                out["files"].append({
                    "path": v.get("path"),
                    "name": (v.get("path") or "").replace("/", "\\").rsplit("\\", 1)[-1],
                    "sha1": _clean_sha1(v.get("sha1")),
                    "size": v.get("size"),
                    "publisher": v.get("company_name"),
                    "version": v.get("file_version"),
                    "product": v.get("product_name"),
                    "linked_at": unix_time(v.get("link_date"))
                    if isinstance(v.get("link_date"), int) else None,
                    "file_modified": filetime(v.get("modified"))
                    if isinstance(v.get("modified"), int) else None,
                    "file_created": filetime(v.get("created"))
                    if isinstance(v.get("created"), int) else None,
                    "volume": volume["name"],
                    "key_modified": k.get("modified"),
                    "source": "File (legacy)",
                    "key": "%s\\%s" % (volume["name"], k["name"]),
                })

    if not out["files"] and not out["programs"]:
        out["findings"].append(
            "No recognised Amcache layout — the hive parsed but neither "
            "InventoryApplicationFile nor File was present.")
    if hive.dirty:
        out["findings"].append(
            "Amcache hive was not cleanly unmounted; its .LOG files may hold "
            "entries missing here.")
    return out
