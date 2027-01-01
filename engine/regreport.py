import codecs
import copy
import datetime
import struct
import uuid

SYSTEM, SOFTWARE, NTUSER, SAM, USRCLASS = (
    "SYSTEM", "SOFTWARE", "NTUSER", "SAM", "USRCLASS")

def _filetime(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def _unix(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1970, 1, 1)
                + datetime.timedelta(seconds=v)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def classify(hive, name=""):
    def _leaf(s):
        return (s or "").upper().replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]

    for probe in (_leaf(getattr(hive, "embedded_name", "")), _leaf(name)):
        if not probe:
            continue
        if probe.startswith("USRCLASS"):
            return USRCLASS
        if probe.startswith("NTUSER"):
            return NTUSER
        if probe == "SYSTEM":
            return SYSTEM
        if probe == "SOFTWARE":
            return SOFTWARE
        if probe == "SAM":
            return SAM
    for path, kind in (("Select", SYSTEM),
                       ("Microsoft\\Windows NT\\CurrentVersion", SOFTWARE),
                       ("SAM\\Domains\\Account", SAM),
                       ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer",
                        NTUSER)):
        try:
            if hive.open_path(path):
                return kind
        except Exception:
            continue
    return None

class Values(dict):
    """The values of a key by name. A name's case does not count when one is
    asked for, as it does not to Windows: some builds of Windows 10 write
    HostName where others write Hostname."""

    def _held(self, name):
        if dict.__contains__(self, name):
            return name
        low = name.lower()
        return next((n for n in self if n.lower() == low), None)

    def __contains__(self, name):
        return self._held(name) is not None

    def __getitem__(self, name):
        return dict.__getitem__(self, self._held(name))

    def get(self, name, default=None):
        held = self._held(name)
        return default if held is None else dict.__getitem__(self, held)

class Reader:

    def __init__(self, hive):
        self.hive = hive

    def key(self, path):
        try:
            return self.hive.open_path(path)
        except Exception:
            return None

    def values(self, path_or_key):
        k = self.key(path_or_key) if isinstance(path_or_key, str) else path_or_key
        out = Values()
        if not k:
            return out
        try:
            for v in self.hive.values(k):
                name = v.get("name") or "(default)"
                # The hive reader calls a key's unnamed value "(Default)".
                out["(default)" if name == "(Default)" else name] = v
        except Exception:
            return Values()
        return out

    def val(self, path, name, default=None):
        v = self.values(path).get(name)
        if not v:
            return default
        got = v.get("value")
        return default if got is None else got

    def raw(self, path, name):
        v = self.values(path).get(name)
        if not v:
            return None
        try:
            return self.hive.value_bytes(v["offset"])
        except Exception:
            return None

    def subkeys(self, path):
        k = self.key(path)
        if not k:
            return []
        try:
            return self.hive.subkeys(k)
        except Exception:
            return []

    def current_control_set(self):
        n = self.val("Select", "Current")
        if isinstance(n, int) and 0 < n < 10:
            return "ControlSet%03d" % n
        return "ControlSet001"

def _rot13(s):
    try:
        return codecs.decode(s, "rot_13")
    except Exception:
        return s

def _system_identity(r):
    cs = r.current_control_set()
    rows = []
    name = r.val("%s\\Control\\ComputerName\\ComputerName" % cs, "ComputerName")
    if name:
        rows.append({"item": "Computer name", "value": name})
    dom = r.val("%s\\Services\\Tcpip\\Parameters" % cs, "Domain")
    host = r.val("%s\\Services\\Tcpip\\Parameters" % cs, "Hostname")
    if host:
        rows.append({"item": "Hostname", "value": host})
    if dom:
        rows.append({"item": "Domain", "value": dom})
    rows.append({"item": "Current control set", "value": cs,
                 "note": "From Select\\Current, not assumed."})
    zone = "%s\\Control\\TimeZoneInformation" % cs
    name = (r.val(zone, "TimeZoneKeyName") or r.val(zone, "StandardName"))
    if name:
        # The buffer is longer than the name, and what follows is left over.
        rows.append({"item": "Time zone", "value": str(name).split("\0")[0]})
    bias = r.val(zone, "ActiveTimeBias")
    if isinstance(bias, int):
        if bias >= 1 << 31:
            bias -= 1 << 32
        rows.append({"item": "Offset from UTC", "value": "%s%02d:%02d" % (
            "-" if bias > 0 else "+", abs(bias) // 60, abs(bias) % 60),
            "note": "When the machine last ran, daylight saving included."})
    blob = r.raw("%s\\Control\\Windows" % cs, "ShutdownTime")
    if blob and len(blob) >= 8:
        when = _filetime(struct.unpack_from("<Q", blob, 0)[0])
        if when:
            rows.append({"item": "Last shutdown", "value": when,
                         "note": "The last clean shutdown this control set "
                                 "recorded."})
    return rows, None

# The device property set Windows keeps a device's dates in. Windows 8 and later
# have all three; Windows 7 has only the first, a level further down.
_DEVICE_DATES = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"

def _device_date(r, path, number):
    raw = r.raw("%s\\%s\\%04X" % (path, _DEVICE_DATES, number), "(default)") \
        or r.raw("%s\\%s\\%08X\\00000000" % (path, _DEVICE_DATES, number),
                 "Data")
    if not raw or len(raw) != 8:
        return None
    return _filetime(struct.unpack("<Q", raw)[0])

def _usb_devices(r):
    cs = r.current_control_set()
    rows, unnumbered = [], False
    for vendor in r.subkeys("%s\\Enum\\USBSTOR" % cs):
        vname = vendor.get("name") or ""
        for inst in r.hive.subkeys(vendor):
            ident = inst.get("name") or ""
            path = "%s\\Enum\\USBSTOR\\%s\\%s" % (cs, vname, ident)
            vals = r.values(path)
            # Windows makes an identifier up when a device has no serial
            # number of its own, and marks it with & as the second character.
            made_up = ident[1:2] == "&"
            unnumbered = unnumbered or made_up
            rows.append({
                "device": (vals.get("FriendlyName", {}).get("value")
                           or vname),
                "serial": None if made_up else ident.rsplit("&", 1)[0],
                "instance_id": ident,
                "vendor_id": vname,
                "first_seen": _device_date(r, path, 0x65),
                "last_connected": _device_date(r, path, 0x66),
                "last_removed": _device_date(r, path, 0x67),
                "key_written": inst.get("modified"),
                # "@disk.inf,%disk_devdesc%;Disk drive": the text is at the end
                "note": str(vals.get("DeviceDesc", {}).get("value")
                            or "").rsplit(";", 1)[-1] or None,
            })
    note = None
    if not rows and not r.key("%s\\Enum\\USBSTOR" % cs):
        note = ("The USBSTOR key does not exist in this hive, which is not the "
                "same as no USB storage having been attached — it is the key "
                "that would record it being absent.")
    elif not rows:
        note = ("USBSTOR exists but lists no devices: no USB mass storage was "
                "attached while this control set was live.")
    else:
        note = ("The dates are the ones Windows keeps with each device. "
                "Windows 8 and later keep all three, Windows 7 only when it "
                "was first connected, earlier ones none. A date missing here "
                "can still be in other records, such as setupapi.dev.log or "
                "the event log.")
        if unnumbered:
            note += (" A device with no serial shown did not report one: its "
                     "instance ID was made up by Windows from where it was "
                     "plugged in, so another device of the same model can "
                     "have the same one.")
    return rows, note

def _mounted(r):
    rows = []
    for name, v in sorted(r.values("MountedDevices").items()):
        if name == "(default)":
            continue
        blob = None
        try:
            blob = r.hive.value_bytes(v["offset"])
        except Exception:
            pass
        target = None
        if blob:
            if len(blob) == 12:
                sig, off = struct.unpack_from("<IQ", blob, 0)
                target = "disk signature %08X at offset %d" % (sig, off)
            elif len(blob) == 24 and blob[:8] == b"DMIO:ID:":
                target = "GPT partition {%s}" % uuid.UUID(
                    bytes_le=bytes(blob[8:]))
            elif blob[:15] in (b"TrueCryptVolume", b"VeraCryptVolume"):
                # Plain text here, where Windows' own are UTF-16. The last
                # letter is the drive letter it was opened as.
                target = blob.decode("latin-1")
            else:
                try:
                    target = blob.decode("utf-16-le", "replace").rstrip("\x00")
                except Exception:
                    target = blob[:48].hex(" ")
        rows.append({"mount": name, "target": target})
    return rows, ("Drive letters and volume GUIDs mapped to the disks that "
                  "carried them. A letter here with no matching volume in this "
                  "image is a device that was attached and is not present."
                  if rows else None)

def _os_install(r):
    p = "Microsoft\\Windows NT\\CurrentVersion"
    rows = []
    for label, key in (("Product", "ProductName"),
                       ("Edition", "EditionID"),
                       ("Release", "DisplayVersion"),
                       ("Build", "CurrentBuild"),
                       ("Build number", "CurrentBuildNumber"),
                       ("UBR", "UBR"),
                       ("Registered owner", "RegisteredOwner"),
                       ("Registered organisation", "RegisteredOrganization"),
                       ("Product ID", "ProductId"),
                       ("System root", "SystemRoot")):
        got = r.val(p, key)
        if got in (None, ""):
            continue
        row = {"item": label, "value": got}
        if key == "ProductName":
            # Windows 11 still calls itself Windows 10 here; the build tells.
            build = str(r.val(p, "CurrentBuild") or "")
            if build.isdigit() and int(build) >= 22000 \
                    and str(got).startswith("Windows 10"):
                row = {"item": label, "value": "Windows 11" + got[10:],
                       "note": "The registry says \"%s\", as it does on "
                               "every Windows 11; build %s is Windows 11."
                               % (got, build)}
        rows.append(row)
    when = r.val(p, "InstallDate")
    if isinstance(when, int):
        rows.append({"item": "Installed", "value": _unix(when),
                     "note": "InstallDate, seconds since 1970."})
    blob = r.raw(p, "InstallTime")
    if blob and len(blob) >= 8:
        got = _filetime(struct.unpack_from("<Q", blob, 0)[0])
        if got:
            rows.append({"item": "Installed (precise)", "value": got})
    return rows, None

def _autoruns(r, hive_kind):
    base = ("Microsoft\\Windows\\CurrentVersion" if hive_kind == SOFTWARE
            else "Software\\Microsoft\\Windows\\CurrentVersion")
    bases = [(base, "")]
    if hive_kind == SOFTWARE:
        bases.append(("WOW6432Node\\" + base, " (32-bit)"))
    rows = []
    for at, label in bases:
        for sub in ("Run", "RunOnce", "RunServices", "RunServicesOnce"):
            for name, v in r.values("%s\\%s" % (at, sub)).items():
                if name == "(default)":
                    continue
                rows.append({"where": sub + label, "name": name,
                             "command": v.get("value")})
    return rows, ("Programs started automatically. This covers the Run keys "
                  "only — scheduled tasks, services and startup folders are "
                  "separate mechanisms and are not shown here."
                  if rows else None)

def _networks(r):
    rows = []
    for prof in r.subkeys("Microsoft\\Windows NT\\CurrentVersion\\NetworkList"
                          "\\Profiles"):
        vals = r.values(prof)
        created = vals.get("DateCreated", {})
        rows.append({
            "network": vals.get("ProfileName", {}).get("value") or prof.get("name"),
            "description": vals.get("Description", {}).get("value"),
            "created": _systemtime(created.get("value")),
            "last_connected": _systemtime(
                vals.get("DateLastConnected", {}).get("value")),
            "managed": vals.get("Managed", {}).get("value"),
        })
    return rows, ("Networks this machine joined. The dates are local to the "
                  "machine, as SYSTEMTIME structures, not UTC."
                  if rows else None)

def _systemtime(v):
    if isinstance(v, str):
        try:
            v = bytes.fromhex(v.replace(" ", ""))
        except ValueError:
            return None
    if not isinstance(v, (bytes, bytearray)) or len(v) < 16:
        return None
    y, mo, _dw, d, h, mi, s, _ms = struct.unpack("<8H", bytes(v[:16]))
    try:
        return datetime.datetime(y, mo, d, h, mi, s).isoformat()
    except ValueError:
        return None

def _installed(r, hive_kind=SOFTWARE):
    rows = []
    base = "Microsoft\\Windows\\CurrentVersion\\Uninstall"
    for base in ((base, "WOW6432Node\\" + base) if hive_kind == SOFTWARE
                 else ("Software\\" + base,)):
        for k in r.subkeys(base):
            vals = r.values(k)
            name = vals.get("DisplayName", {}).get("value")
            if not name:
                continue
            rows.append({
                "program": name,
                "version": vals.get("DisplayVersion", {}).get("value"),
                "publisher": vals.get("Publisher", {}).get("value"),
                "installed": vals.get("InstallDate", {}).get("value"),
            })
    return rows, None

def _mru_order(r, path, names):
    """The value names under an MRU key, most recently used first, by its
    MRUList (letters) or MRUListEx (numbers). Names on neither come last."""
    vals = r.values(path)
    order = []
    if "MRUList" in vals:
        order = list(str(vals["MRUList"].get("value") or ""))
    elif "MRUListEx" in vals:
        raw = r.hive.value_bytes(vals["MRUListEx"]["offset"]) or b""
        for n, in struct.iter_unpack("<I", raw[:len(raw) & ~3]):
            if n == 0xFFFFFFFF:
                break
            order.append(str(n))
    rank = {n: i for i, n in reversed(list(enumerate(order)))}
    return sorted(names, key=lambda n: rank.get(n, len(order))), order[:1]

def _user_assist(raw):
    """(run count, last run, seconds in use) of a UserAssist value, each None
    where the value does not hold it."""
    if raw and len(raw) == 72:              # Windows 7 and later
        runs, _focused, focus_ms = struct.unpack_from("<III", raw, 4)
        last, = struct.unpack_from("<Q", raw, 60)
        return runs, _filetime(last), focus_ms // 1000
    if raw and len(raw) == 16:              # Windows XP and Vista
        runs, = struct.unpack_from("<I", raw, 4)
        last, = struct.unpack_from("<Q", raw, 8)
        # The count starts at 5 there; less, and without a time, is an entry
        # that was made but never run.
        return max(runs - 5, 0), _filetime(last), None
    return None, None, None

USER_ASSIST = {
    "": "Program run (UserAssist)",
    "UEME_RUNPATH": "Program run (UserAssist)",
    "UEME_RUNPIDL": "Shortcut used (UserAssist)",
    "UEME_RUNCPL": "Control Panel opened (UserAssist)",
}

def _user_activity(r):
    base = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
    rows = []

    def row(kind, entry, when=None, runs=None, in_use=None):
        rows.append({"kind": kind, "entry": entry, "last_time": when,
                     "runs": runs, "seconds_in_use": in_use})

    vals = r.values("%s\\RunMRU" % base)
    names, latest = _mru_order(r, "%s\\RunMRU" % base, [
        n for n in vals if n not in ("(default)", "MRUList")])
    written = (r.key("%s\\RunMRU" % base) or {}).get("modified")
    for name in names:
        text = vals[name].get("value")
        if isinstance(text, str) and text.endswith("\\1"):
            text = text[:-2]       # Windows ends every entry with \\1
        row("Run dialog", text, written if [name] == latest else None)
    for name, v in r.values("%s\\TypedPaths" % base).items():
        if name == "(default)":
            continue
        row("Typed into Explorer", v.get("value"))
    for name, v in r.values(
            "Software\\Microsoft\\Internet Explorer\\TypedURLs").items():
        if name == "(default)":
            continue
        row("Typed URL", v.get("value"))
    for k in r.subkeys("%s\\UserAssist" % base):
        for sub in r.hive.subkeys(k):
            if (sub.get("name") or "").lower() != "count":
                continue
            for name, v in r.values(sub).items():
                entry, kind = _rot13(name), USER_ASSIST[""]
                if entry.startswith("UEME_"):
                    # Windows XP and Vista put what was run after a mark. The
                    # marks without it are Explorer's own totals.
                    mark, _, entry = entry.partition(":")
                    kind = USER_ASSIST.get(mark)
                if name == "(default)" or not kind or not entry:
                    continue
                runs, last, in_use = _user_assist(
                    r.hive.value_bytes(v["offset"]))
                row(kind, entry, last, runs, in_use)
    return rows, ("What was typed and what was launched. The Run dialog's "
                  "entries are most recent first; only the first has a time, "
                  "that of the last change to the list. UserAssist counts "
                  "programs started from the desktop, Start menu and "
                  "Explorer: 0 runs means it was seen in use but not started "
                  "that way. On Windows XP one start can be there twice, as "
                  "the shortcut and as the program."
                  if rows else None)

def _recent_docs(r):
    base = ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs")
    rows = []
    for k in [r.key(base)] + list(r.subkeys(base)):
        if not k:
            continue
        ext = k.get("name") if k.get("name") != "RecentDocs" else "(all)"
        vals = r.values(k)
        names, latest = _mru_order(r, k, [
            n for n in vals if n not in ("(default)", "MRUListEx")])
        for name in names:
            blob = None
            try:
                blob = r.hive.value_bytes(vals[name]["offset"])
            except Exception:
                pass
            if not blob:
                continue
            try:
                text = blob.decode("utf-16-le", "replace").split("\x00")[0]
            except Exception:
                continue
            if text.strip():
                rows.append({"type": ext, "document": text,
                             "last_time": k.get("modified")
                             if [name] == latest else None})
    return rows, ("Most recent first within each type. Only the first of each "
                  "has a time, that of the last change to its list."
                  if rows else None)

def _accounts(r):
    users = "SAM\\Domains\\Account\\Users"
    rows = []
    for k in r.subkeys(users + "\\Names"):
        # The type of the name's unnamed value is the account's RID.
        rid = r.values(k).get("(default)", {}).get("type_id")
        f = r.raw("%s\\%08X" % (users, rid), "F") if rid else None
        row = {"user": k.get("name"), "rid": rid, "logon_count": None,
               "last_logon": None, "password_set": None,
               "last_failed_logon": None, "disabled": None}
        if f and len(f) >= 0x44 and struct.unpack_from("<I", f, 0x30)[0] == rid:
            last, = struct.unpack_from("<Q", f, 0x08)
            pwd, = struct.unpack_from("<Q", f, 0x18)
            failed, = struct.unpack_from("<Q", f, 0x28)
            row.update({
                "logon_count": struct.unpack_from("<H", f, 0x42)[0],
                "last_logon": _filetime(last), "password_set": _filetime(pwd),
                "last_failed_logon": _filetime(failed),
                "disabled": bool(struct.unpack_from("<H", f, 0x38)[0] & 1)})
        rows.append(row)
    return rows, ("Local accounts. The count and times are the ones Windows "
                  "keeps with each account."
                  if rows else None)

SECTIONS = [
    (SYSTEM, "identity", "Machine identity", _system_identity),
    (SYSTEM, "usb", "USB storage attached", _usb_devices),
    (SYSTEM, "mounted", "Mounted devices", _mounted),
    (SOFTWARE, "os", "Operating system", _os_install),
    (SOFTWARE, "autoruns", "Auto-start programs (machine)",
     lambda r: _autoruns(r, SOFTWARE)),
    (SOFTWARE, "networks", "Networks joined", _networks),
    (SOFTWARE, "installed", "Installed programs", _installed),
    (NTUSER, "user_autoruns", "Auto-start programs (user)",
     lambda r: _autoruns(r, NTUSER)),
    (NTUSER, "user_installed", "Installed programs (user)",
     lambda r: _installed(r, NTUSER)),
    (NTUSER, "activity", "Typed paths, URLs and launched programs",
     _user_activity),
    (NTUSER, "recent", "Recent documents", _recent_docs),
    (SAM, "accounts", "Local accounts", _accounts),
]

def why_unreadable(data, whole=True):
    if not data:
        return "The file is empty — it has no content to read."
    if not data.strip(b"\x00"):
        return (("Every byte of the file is zero. " if whole else
                 "The first %d bytes are all zero, including the header. "
                 % len(data))
                + "It was allocated and never written, so there is nothing "
                  "missing here — Windows leaves service-profile hives in "
                  "this state routinely.")
    if data[:4] != b"regf":
        return ("The file does not begin with the `regf` signature, so it is "
                "not a registry hive whatever its name says.")
    if len(data) >= 12:
        seq1, seq2 = struct.unpack_from("<II", data, 4)
        if seq1 != seq2:
            return ("The header's two sequence numbers disagree (%d and %d): "
                    "the hive was in the middle of a write. Replaying its "
                    "`.LOG` transaction files would be needed, and that is "
                    "not implemented." % (seq1, seq2))
    return ("The header is a valid hive but the body would not parse. This is "
            "damage, not an empty file.")

def _cause(data):
    """Why there is no hive, as a word. Only a valid header with a body that
    does not parse is damage."""
    if data is None:
        return "not_read"
    if not data.strip(b"\x00"):
        return "empty"
    if data[:4] != b"regf":
        return "not_a_hive"
    if len(data) >= 12 and data[4:8] != data[8:12]:
        return "mid_write"
    return "damaged"

def report(hive, name="", data=None, whole=True, error=None):
    if hive is None:
        why = why_unreadable(data, whole) if data is not None else error
        return {"hive": name, "kind": None, "sections": [], "unreadable": True,
                "cause": _cause(data),
                "empty": data is not None and not (data or b"").strip(b"\x00"),
                "why": why,
                "note": (why + " " if why else
                         "This hive could not be opened, so nothing was "
                         "checked. ")
                        + "That is not the same as finding nothing in it."}
    kind = classify(hive, name)
    if not kind:
        return {"hive": name, "kind": None, "sections": [],
                "note": "This hive is not one of the ones with a known layout."}
    out = []
    for want, sid, title, fn in SECTIONS:
        if want != kind:
            continue
        # Each section reads through its own view of the hive, so that what
        # it could not read is told with it.
        view = copy.copy(hive)
        view.lost = {}
        try:
            rows, note = fn(Reader(view))
        except Exception as exc:
            out.append({"id": sid, "title": title, "rows": [],
                        "error": "Could not read: %s" % exc})
            continue
        damage = view.lost_note()
        hive.lost.update(view.lost)
        # The columns shown are those of the first row, so every row gets all.
        names = list(dict.fromkeys(k for row in rows for k in row))
        rows = [{k: row.get(k) for k in names} for row in rows]
        out.append({"id": sid, "title": title, "rows": rows,
                    "count": len(rows), "note": note, "damage": damage})
    return {"hive": name, "kind": kind, "sections": out,
            "note": "Sections with no rows and no word of damage mean the "
                    "key held nothing. Where "
                    "the key itself is missing, the section says so — that is "
                    "a different statement from finding nothing in it."}
