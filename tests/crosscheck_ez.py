"""Eric Zimmerman's command-line tools as reference readers for the artefact
layer, and the Strata side of the artefact kinds only they check here.

His tools (PECmd, LECmd, JLECmd, EvtxECmd, RBCmd, AppCompatCacheParser,
AmcacheParser, MFTECmd) are what many examiners use for these artefacts, and
his test files are already the corpus for most of them. They are open source
(MIT), built from a pinned commit with the .NET SDK
(tests/eztools_build.sh), and run here on Linux under `dotnet`. Each is run
on the sample with timestamps written to the 100-nanosecond tick, and its
CSV (or XML, for EvtxECmd) is reduced to the same items as Strata's.

Where the tools are: the directory in STRATA_EZTOOLS, else
crosscheck-cache/eztools, holding <Tool>/<Tool>.dll as `dotnet publish`
leaves them. A tool that is not there is reported as missing, like any
other reference. ShellBags Explorer (SBECmd) is not open source and is not
used."""

import csv
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import crosscheck_artefacts as A                              # noqa: E402
from crosscheck_artefacts import Items, Rejected, digest, iso_us  # noqa: E402
from crosscheck_refs import reference                         # noqa: E402
from engine import appcompat, jumplist, recyclebin, registry  # noqa: E402
from engine import reglog, usnjrnl                            # noqa: E402
from engine.fs import ntfs                                    # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS_ENV = "STRATA_EZTOOLS"
# every time to the tick, as the tools hold it
DT = "yyyy-MM-dd HH:mm:ss.fffffff"
TIMEOUT = 1800


def tools_dir():
    return os.environ.get(TOOLS_ENV) or os.path.join(
        os.path.dirname(HERE), "crosscheck-cache", "eztools")


def _dll(tool):
    return os.path.join(tools_dir(), tool, tool + ".dll")


def _available(tool):
    def check():
        if not shutil.which("dotnet"):
            return False, "needs dotnet on the PATH (the .NET 10 runtime)"
        if not os.path.exists(_dll(tool)):
            return False, ("needs %s built into %s (tests/eztools_build.sh)"
                           % (tool, os.path.join(tools_dir(), tool)))
        return True, ""
    return check


def run_tool(tool, args, out_name):
    """Runs `tool` with `args` (where "{out}" stands for a fresh output
    directory) and returns the text of `out_name` in it, or None if the tool
    wrote nothing."""
    out = tempfile.mkdtemp(prefix="ez-")
    try:
        cmd = ["dotnet", _dll(tool)] + [a.replace("{out}", out) for a in args]
        cmd += ["--co", "false"]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=TIMEOUT)
        path = os.path.join(out, out_name)
        if not os.path.exists(path):
            tail = p.stdout.decode("utf-8", "replace").strip().splitlines()
            raise Rejected("%s wrote nothing: %s" % (
                tool, " / ".join(tail[-3:])[:300]))
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            return fh.read()
    finally:
        shutil.rmtree(out, ignore_errors=True)


def csv_rows(text):
    return list(csv.DictReader(io.StringIO(text, newline="")))


def _blank(v):
    return None if v in (None, "") else v


def t(v):
    """A tool's time ('2016-01-11 22:08:20.9853304') in iso_us form; none
    for an empty cell or the year 1 a tool writes for a zero FILETIME."""
    v = _blank(v)
    if v is None or v.startswith("0001-01-01"):
        return None
    return iso_us(v)


def _int(v):
    v = _blank(v)
    if v is None:
        return None
    try:
        return int(v, 0) if isinstance(v, str) and v.lower().startswith(
            "0x") else int(v)
    except ValueError:
        return v


def _hex(v):
    v = _blank(v)
    try:
        return int(v, 16) if v is not None else None
    except ValueError:
        return v


# -- prefetch: PECmd ----------------------------------------------------------

@reference("artefact", ("prefetch",), "PECmd", check=_available("PECmd"),
           hint="tests/eztools_build.sh")
def _pecmd(path):
    rows = csv_rows(run_tool("PECmd", ["-f", path, "--csv", "{out}",
                                       "--csvf", "pe.csv", "-q",
                                       "--dt", DT], "pe.csv"))
    if not rows:
        raise Rejected("PECmd listed nothing")
    r = rows[0]
    if (r.get("ParsingError") or "").lower() == "true":
        raise Rejected("PECmd could not parse it")
    times = [t(r.get("LastRun"))] + [t(r.get("PreviousRun%d" % i))
                                     for i in range(7)]
    files = [f for f in (r.get("FilesLoaded") or "").split(", ") if f]
    out = Items()
    out.add("header", name=r["ExecutableName"], hash=_hex(r.get("Hash")),
            run_count=_int(r.get("RunCount")),
            run_times=[x for x in times if x],
            files=len(files), file_names=digest("\n".join(files).encode()))
    # it lists the first two volumes only
    for i in range(2):
        name = _blank(r.get("Volume%dName" % i))
        if name is None:
            continue
        out.add("volume %d" % i, device=name,
                serial=_hex(r.get("Volume%dSerial" % i)),
                created=t(r.get("Volume%dCreated" % i)))
    return out.items


# -- shortcuts: LECmd ---------------------------------------------------------

def _path_join(a, b):
    if not a:
        return b
    if not b:
        return a
    return a if a.endswith("\\") and not b else (
        a + b if a.endswith("\\") else a + "\\" + b)


@reference("artefact", ("lnk",), "LECmd", check=_available("LECmd"),
           hint="tests/eztools_build.sh")
def _lecmd(path):
    rows = csv_rows(run_tool("LECmd", ["-f", path, "--all", "--csv", "{out}",
                                       "--csvf", "le.csv", "-q",
                                       "--dt", DT], "le.csv"))
    if not rows:
        raise Rejected("LECmd listed nothing")
    r = rows[0]

    def g(k):
        return _blank(r.get(k))
    serial = g("VolumeSerialNumber")
    fields = {
        "target_created": t(g("TargetCreated")),
        "target_accessed": t(g("TargetAccessed")),
        "target_modified": t(g("TargetModified")),
        "target_size": _int(g("FileSize")),
        "description": g("Name"),
        "relative_path": g("RelativePath"),
        "working_dir": g("WorkingDirectory"),
        "arguments": g("Arguments"),
        "icon_location": g("IconLocation"),
        "volume_label": g("VolumeLabel"),
        "volume_serial": _hex(serial),
        "machine_id": g("MachineID"),
        "droid_volume": g("VolumeDroid"),
        "droid_file": g("FileDroid"),
        "birth_droid_volume": g("VolumeDroidBirth"),
        "birth_droid_file": g("FileDroidBirth"),
    }
    return [dict(fields, path="link")]


# -- event logs: EvtxECmd ----------------------------------------------------

_TOKEN_SPLIT = re.compile(r"\s*\n\s*|,\s*")


def token_digest(vals):
    """The event data as EvtxECmd can be compared with it: it joins values
    that have no name into one with ", ", and writes a value that spans
    lines on one, also with ", ", and the items of an array with ",". So
    both sides are taken apart at line breaks and commas, and compared as
    the set of the pieces."""
    out = set()
    for v in vals:
        for x in (v if isinstance(v, list) else [v]):
            for piece in _TOKEN_SPLIT.split("" if x is None else str(x)):
                piece = A._event_value(piece)
                if piece:
                    out.add(piece)
    return digest("\x1f".join(sorted(out)).encode("utf-8"))


_DASHED = re.compile(r"^[0-9A-F]{2}(-[0-9A-F]{2})*$")


def _undash(v):
    """EvtxECmd writes binary data as .NET does (E1-07-07-00); Strata and
    the others in plain hex."""
    return v.replace("-", "").lower() if _DASHED.match(v or "") else v


def _events(text):
    """EvtxECmd's XML output: <Event> elements one after another, no root."""
    return re.findall(r"<Event>.*?</Event>", text, re.S)


@reference("artefact", ("evtx",), "EvtxECmd", check=_available("EvtxECmd"),
           hint="tests/eztools_build.sh")
def _evtxecmd(path):
    """Records as EvtxECmd renders them. It writes no record header, so the
    written time is not compared, and a record is named by its
    EventRecordID. Its event data is compared as token_digest says."""
    text = run_tool("EvtxECmd", ["-f", path, "--xml", "{out}", "--xmlf",
                                 "ev.xml", "--dt", DT, "--met", "false"],
                    "ev.xml")
    out = Items()
    for ev in _events(text):
        m = re.search(r"<EventRecordID>(\d+)</EventRecordID>", ev)
        if not m:
            continue
        try:
            fields = A._xml_fields(ev, _undash, token_digest)
        except ET.ParseError:
            fields = {}
        out.add("record %s" % m.group(1), **fields)
    return out.items


def _evtx_as_tokens(mine):
    out = []
    for m in mine:
        m = dict(m)
        if "_values" in m:
            m["data"] = token_digest(m["_values"])
        out.append(m)
    return out


_evtxecmd.adapt_strata = _evtx_as_tokens


# -- jump lists: JLECmd ------------------------------------------------------
#
# Automatic lists: one item per DestList entry ("entry N"), with its path,
# host, the time the entry was last updated, how often it was used, whether
# it is pinned, and the shortcut stored with it (target times, size, volume
# serial). Custom lists: one item per shortcut, in order ("link N").

def strata_jumplist(path):
    data = A._readall(path)
    got = jumplist.parse(data, os.path.basename(path))
    if not got:
        raise Rejected("not a jump list")
    out = Items()
    if got["kind"] == "automatic":
        for e in got["entries"]:
            tg = e.get("target") or {}
            serial = tg.get("volume_serial")
            out.add("entry %d" % e["entry"],
                    path_in_list=e.get("path"), hostname=e.get("hostname"),
                    updated=iso_us(e.get("accessed")),
                    uses=e.get("access_count"), pinned=e.get("pinned"),
                    target_created=iso_us(tg.get("created")),
                    target_modified=iso_us(tg.get("modified")),
                    target_size=tg.get("size"),
                    volume_serial=int(serial, 16) if isinstance(
                        serial, str) else serial)
    else:
        for i, e in enumerate(got["entries"]):
            serial = e.get("volume_serial")
            out.add("link %d" % i,
                    target_created=iso_us(e.get("target_created")),
                    target_modified=iso_us(e.get("target_modified")),
                    target_accessed=iso_us(e.get("target_accessed")),
                    target_size=e.get("target_size"),
                    arguments=e.get("arguments"),
                    volume_serial=int(serial, 16) if isinstance(
                        serial, str) else serial)
    return out.items


@reference("artefact", ("jumplist",), "JLECmd", check=_available("JLECmd"),
           hint="tests/eztools_build.sh")
def _jlecmd(path):
    custom = path.lower().endswith(".customdestinations-ms")
    name = "jl_%s.csv" % ("CustomDestinations" if custom
                          else "AutomaticDestinations")
    rows = csv_rows(run_tool("JLECmd", ["-f", path, "--all", "--csv", "{out}",
                                        "--csvf", "jl.csv", "-q",
                                        "--dt", DT], name))
    out = Items()
    for i, r in enumerate(rows):
        def g(k):
            return _blank(r.get(k))
        if custom:
            out.add("link %d" % i,
                    target_created=t(g("TargetCreated")),
                    target_modified=t(g("TargetModified")),
                    target_accessed=t(g("TargetAccessed")),
                    target_size=_int(g("FileSize")),
                    arguments=g("Arguments"),
                    volume_serial=_hex(g("VolumeSerialNumber")))
            continue
        # its Path adds " ==> " and the shell item path where the entry
        # names a shell item rather than a file
        p = g("Path")
        if p and " ==> " in p:
            p = p.split(" ==> ", 1)[0]
        fields = dict(
                path_in_list=p, hostname=g("Hostname"),
                updated=t(g("LastModified")),
                pinned=(g("PinStatus") or "").lower() == "true",
                target_created=t(g("TargetCreated")),
                target_modified=t(g("TargetModified")),
                target_size=_int(g("FileSize")),
                volume_serial=_hex(g("VolumeSerialNumber")))
        # version 1 (Windows 7 and 8) keeps no interaction count; it
        # writes 0
        if g("DestListVersion") != "1":
            fields["uses"] = _int(g("InteractionCount"))
        # its entry numbers are in hex, without saying so
        out.add("entry %d" % int(g("EntryNumber"), 16), **fields)
    return out.items


# -- Recycle Bin: RBCmd -------------------------------------------------------
#
# A $I file is one item ("record"); an INFO2 file one item per record, in
# order ("record N"). Each with the original path, size and deletion time.

def strata_recyclebin(path):
    data = A._readall(path)
    out = Items()
    one = recyclebin.parse_i(data)
    if one is not None:
        out.add("record", original_path=one["original_path"],
                size=one["size"], deleted=iso_us(one["deleted_at"]))
        return out.items
    recs = recyclebin.parse_info2(data)
    if not recs:
        raise Rejected("neither a $I file nor an INFO2 file")
    for i, r in enumerate(recs):
        out.add("record %d" % i, original_path=r["original_path"],
                size=r["size"], deleted=iso_us(r["deleted_at"]))
    return out.items


@reference("artefact", ("recyclebin",), "RBCmd", check=_available("RBCmd"),
           hint="tests/eztools_build.sh")
def _rbcmd(path):
    rows = csv_rows(run_tool("RBCmd", ["-f", path, "--csv", "{out}",
                                       "--csvf", "rb.csv", "-q",
                                       "--dt", DT], "rb.csv"))
    if not rows:
        raise Rejected("RBCmd listed nothing")
    out = Items()
    single = len(rows) == 1 and rows[0].get("FileType") == "$I"
    for i, r in enumerate(rows):
        out.add("record" if single else "record %d" % i,
                original_path=r.get("FileName"),
                size=_int(r.get("FileSize")),
                deleted=t(r.get("DeletedOn")))
    return out.items


# -- ShimCache: AppCompatCacheParser -----------------------------------------
#
# One item per entry ("ControlSet00N entry I", I counted from 0 in the order
# the cache holds them) with its path and last-modified time. A sample may be
# a SYSTEM hive or the bare AppCompatCache value (the .bin test files), which
# is put into a minimal SYSTEM hive so that both sides read it the same way.

def _replayed(path):
    """A hive's bytes, with its transaction logs (beside it, as .LOG1 and
    .LOG2) applied if it is dirty, as Strata's registry viewer does."""
    data = A._readall(path)
    seqs = reglog.hive_sequences(data)
    if seqs is None or seqs[0] == seqs[1]:
        return data
    logs = []
    for ext in (".LOG1", ".LOG2"):
        if os.path.exists(path + ext):
            logs.append(A._readall(path + ext))
    new, _report = reglog.recover(data, logs)
    return new or data


def _wrap_value(path):
    """A .bin file (the bare value) as a SYSTEM hive, written beside it."""
    hive = path + ".SYSTEM"
    if not os.path.exists(hive) or \
            os.path.getmtime(hive) < os.path.getmtime(path):
        name = os.path.basename(path).lower()
        x86 = "x86" in name
        with open(hive + ".part", "wb") as fh:
            fh.write(system_hive(A._readall(path), xp="xp" in name, x86=x86))
        os.replace(hive + ".part", hive)
    return hive


def system_hive(value, xp=False, x86=False):
    """A SYSTEM hive holding only ControlSet001 with the AppCompatCache
    value (under AppCompatibility on XP, as there), Select\\Current = 1 and
    PROCESSOR_ARCHITECTURE, which the readers use to tell 32-bit caches from
    64-bit ones."""
    import imagebuild_registry as R
    b = R.HiveBuilder()

    def key(name, children=(), values=()):
        vals = [b.vk(n, ty, d) for n, ty, d in values]
        vlist = b.cell(struct.pack("<%dI" % len(vals), *vals)) if vals \
            else 0xFFFFFFFF
        kids = sorted(children, key=lambda c: c[0].upper())
        klist = b.hashed_list(b"lf", [o for _n, o in kids]) if kids \
            else 0xFFFFFFFF
        off = b.nk(name, 0, subkeys=len(kids), subkey_list=klist,
                   values=len(vals), value_list=vlist)
        for _n, o in kids:
            struct.pack_into("<I", b.cells, o + 4 + 16, off)
        return (name, off)

    arch = ("x86" if x86 else "AMD64").encode("utf-16-le") + b"\x00\x00"
    env = key("Environment", values=[("PROCESSOR_ARCHITECTURE", R.REG_SZ,
                                      arch)])
    cache = key("AppCompatibility" if xp else "AppCompatCache",
                values=[("AppCompatCache", R.REG_BINARY, value)])
    sm = key("Session Manager", [env, cache])
    control = key("Control", [sm])
    cs = key("ControlSet001", [control])
    select = key("Select", values=[("Current", R.REG_DWORD,
                                    struct.pack("<I", 1))])
    name, root = key("ROOT", [cs, select])
    struct.pack_into("<H", b.cells, root + 4 + 2,
                     R.KEY_HIVE_ENTRY | R.KEY_NO_DELETE | R.KEY_COMP_NAME)
    hbins = b.hbins()
    return bytes(R.base_block(root, len(hbins), name="SYSTEM")) + hbins


def _shim_input(path):
    return _wrap_value(path) if path.lower().endswith(".bin") else path


def strata_shimcache(path):
    hive = registry.open_hive(_replayed(_shim_input(path)), "SYSTEM")
    if hive is None:
        raise Rejected("not a registry hive")
    caches = appcompat.shimcache_from_system(hive)
    if not caches:
        raise Rejected("no AppCompatCache value")
    out = Items()
    for c in caches:
        if c["control_set"] == "CurrentControlSet":
            continue
        for e in c["entries"]:
            # AppCompatCacheParser drops the \\??\\ prefix of NT paths
            out.add("%s entry %d" % (c["control_set"], e["order"]),
                    entry_path=(e["path"] or "").replace("\\??\\", ""),
                    modified=iso_us(e["modified"]),
                    executed=e.get("executed"))
            if e.get("executed") is None:
                out.items[-1].pop("executed")
    return out.items


@reference("artefact", ("shimcache",), "AppCompatCacheParser",
           check=_available("AppCompatCacheParser"),
           hint="tests/eztools_build.sh")
def _appcompatcacheparser(path):
    rows = csv_rows(run_tool("AppCompatCacheParser", [
        "-f", _shim_input(path), "--csv", "{out}", "--csvf", "ac.csv",
        "--dt", DT], "ac.csv"))
    # whether an entry was executed is compared where the insert flags say
    # so (7, 8.0, 8.1); on 10 and 11 AppCompatCacheParser reads it from a
    # tag in the entry's data, which Strata does not interpret
    flags = path.lower().endswith(".bin") and _shim_flags(A._readall(path))
    out = Items()
    for r in rows:
        # it also lists entries left in the value's slack; those are not
        # in the cache
        if (r.get("FromSlack") or "").lower() == "true":
            continue
        fields = dict(entry_path=r.get("Path"),
                      modified=t(r.get("LastModifiedTimeUTC")))
        if flags:
            fields["executed"] = {"Yes": True, "No": False}.get(
                r.get("Executed"))
        out.add("ControlSet%03d entry %d" % (_int(r["ControlSet"]),
                                             _int(r["CacheEntryPosition"])),
                **fields)
    return out.items


def _shim_flags(value):
    return value[:4] == struct.pack("<I", 0xBADC0FEE) or \
        value[128:132] in (b"00ts", b"10ts")


# -- Amcache: AmcacheParser --------------------------------------------------
#
# One item per file entry, named by its path in lower case (numbered where
# a path repeats, ordered by SHA-1), with its SHA-1, size and when its key
# was last written.

def strata_amcache(path):
    hive = registry.open_hive(_replayed(path), "Amcache")
    if hive is None:
        raise Rejected("not a registry hive")
    got = appcompat.parse_amcache(hive)
    rows = sorted(got["files"], key=lambda f: (
        (f.get("path") or "").lower(), f.get("sha1") or ""))
    out = Items()
    for f in rows:
        out.add("file " + (f.get("path") or "").lower(),
                sha1=f.get("sha1"), size=_int(f.get("size")),
                key_modified=iso_us(f.get("key_modified")))
    return out.items


@reference("artefact", ("amcache",), "AmcacheParser",
           check=_available("AmcacheParser"), hint="tests/eztools_build.sh")
def _amcacheparser(path):
    out = tempfile.mkdtemp(prefix="ez-")
    try:
        subprocess.run(["dotnet", _dll("AmcacheParser"), "-f", path, "-i",
                        "--csv", out, "--csvf", "am.csv", "--dt", DT,
                        "--co", "false"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=TIMEOUT)
        rows = []
        for name in sorted(os.listdir(out)):
            if not name.endswith(".csv"):
                continue
            low = name.lower()
            if "fileentries" not in low:
                continue
            with open(os.path.join(out, name), encoding="utf-8-sig",
                      errors="replace") as fh:
                rows += csv_rows(fh.read())
    finally:
        shutil.rmtree(out, ignore_errors=True)
    if not rows:
        raise Rejected("AmcacheParser listed no file entries")
    rows.sort(key=lambda r: ((r.get("FullPath") or "").lower(),
                             (r.get("SHA1") or "").lower()))
    items = Items()
    for r in rows:
        sha = _blank(r.get("SHA1"))
        items.add("file " + (r.get("FullPath") or "").lower(),
                  sha1=sha.lower() if sha else None,
                  size=_int(r.get("Size")),
                  key_modified=t(r.get("FileKeyLastWriteTimestamp")
                                 or r.get("FileIDLastWriteTimestamp")))
    return items.items


# -- the change journal ($J): MFTECmd ----------------------------------------
#
# One item per record ("usn N") with the file's name, MFT entry and
# sequence, its parent's, the time and the reasons.

class _Flat(object):
    """A $J extracted to a file, read the way usnjrnl.read reads the
    attribute on a volume: one extent from offset 0."""

    def __init__(self, data):
        self.data = data

    def read_attr_range(self, _attr, offset, length):
        return self.data[offset:offset + length]


class _JAttr(object):
    resident = True

    def __init__(self, data):
        self.body = data
        self.real_size = len(data)


def strata_usn(path):
    data = A._readall(path)
    recs, _stats = usnjrnl.read(_Flat(data), _JAttr(data))
    out = Items()
    for r in recs:
        if r.get("kind") != "record":
            continue
        out.add("usn %d" % r["usn"], name=r["name"], entry=r["mft"],
                seq=r["seq"], parent=r["parent_mft"],
                parent_seq=r["parent_seq"],
                when=iso_us(r["timestamp"]),
                reasons=r["reason_raw"])
    return out.items


_REASONS = {
    "DataOverwrite": 0x1, "DataExtend": 0x2, "DataTruncation": 0x4,
    "NamedDataOverwrite": 0x10, "NamedDataExtend": 0x20,
    "NamedDataTruncation": 0x40, "FileCreate": 0x100, "FileDelete": 0x200,
    "EaChange": 0x400, "SecurityChange": 0x800, "RenameOldName": 0x1000,
    "RenameNewName": 0x2000, "IndexableChange": 0x4000,
    "BasicInfoChange": 0x8000, "HardLinkChange": 0x10000,
    "CompressionChange": 0x20000, "EncryptionChange": 0x40000,
    "ObjectIdChange": 0x80000, "ReparsePointChange": 0x100000,
    "StreamChange": 0x200000, "TransactedChange": 0x400000,
    "IntegrityChange": 0x800000, "DesiredStorageClassChange": 0x1000000,
    "Close": 0x80000000,
}


def _reasons(text):
    v = 0
    for part in (text or "").split("|"):
        part = part.strip()
        if not part:
            continue
        if part in _REASONS:
            v |= _REASONS[part]
        else:
            try:
                v |= int(part, 0)
            except ValueError:
                return text
    return v


@reference("artefact", ("usn",), "MFTECmd", check=_available("MFTECmd"),
           hint="tests/eztools_build.sh")
def _mftecmd_usn(path):
    rows = csv_rows(run_tool("MFTECmd", ["-f", path, "--csv", "{out}",
                                         "--csvf", "j.csv", "--dt", DT],
                             "j.csv"))
    out = Items()
    for r in rows:
        out.add("usn %s" % r["UpdateSequenceNumber"], name=r.get("Name"),
                entry=_int(r.get("EntryNumber")),
                seq=_int(r.get("SequenceNumber")),
                parent=_int(r.get("ParentEntryNumber")),
                parent_seq=_int(r.get("ParentSequenceNumber")),
                when=t(r.get("UpdateTimestamp")),
                reasons=_reasons(r.get("UpdateReasons")))
    return out.items


# -- the MFT ($MFT): MFTECmd -------------------------------------------------
#
# One item per name a record holds that is not a DOS 8.3 name ("entry N-S
# name"), with whether the record is in use, whether it is a directory, the
# parent entry and sequence of that name, the $STANDARD_INFORMATION times
# and that name's $FILE_NAME times.

class _MftFile(object):
    """What MftRecord asks of a filesystem, for a $MFT extracted to a
    file: the sector size its fixups use."""
    bytes_per_sector = 512
    cluster_count = 0
    findings = None

    def __init__(self, data, size):
        self.data, self.size = data, size

    def record(self, n, cache=False, follow_list=False):
        buf = self.data[n * self.size:(n + 1) * self.size]
        return ntfs.MftRecord(n, buf, self, follow_list=follow_list)


def _record_size(data):
    for off in range(0, min(len(data), 1 << 20), 1024):
        if data[off:off + 4] == b"FILE":
            size = struct.unpack_from("<I", data, off + 28)[0]
            if size in (1024, 4096):
                return size
    return 1024


def strata_mft(path):
    data = A._readall(path)
    size = _record_size(data)
    fs = _MftFile(data, size)
    out = Items()
    for n in range(len(data) // size):
        buf = data[n * size:(n + 1) * size]
        if buf[:4] != b"FILE":
            continue
        rec = ntfs.MftRecord(n, buf, fs, follow_list=True)
        if not rec.valid or rec.base_reference:
            continue
        si = rec.si or {}
        for nm in rec.names:
            if nm["namespace"] == 2:
                continue
            out.add("entry %d-%d %s" % (n, rec.sequence, nm["name"]),
                    in_use=rec.in_use, directory=rec.is_dir,
                    parent=nm["parent"],
                    si_created=iso_us(si.get("created")),
                    si_modified=iso_us(si.get("modified")),
                    si_changed=iso_us(si.get("mft_modified")),
                    si_accessed=iso_us(si.get("accessed")),
                    fn_created=iso_us(nm["fn_created"]),
                    fn_modified=iso_us(nm["fn_modified"]),
                    fn_changed=iso_us(nm["fn_mft_modified"]),
                    fn_accessed=iso_us(nm["fn_accessed"]))
    return out.items


def _bool(v):
    return (v or "").lower() == "true"


@reference("artefact", ("mft",), "MFTECmd", check=_available("MFTECmd"),
           hint="tests/eztools_build.sh")
def _mftecmd_mft(path):
    """With --at, so that every name's $FILE_NAME times are written, not
    only those that differ from $STANDARD_INFORMATION. Rows for alternate
    data streams are left out: they are not names."""
    rows = csv_rows(run_tool("MFTECmd", ["-f", path, "--csv", "{out}",
                                         "--csvf", "mft.csv", "--at",
                                         "--dt", DT], "mft.csv"))
    out = Items()
    for r in rows:
        if _bool(r.get("IsAds")):
            continue
        name = r.get("FileName") or ""
        out.add("entry %s-%s %s" % (r["EntryNumber"], r["SequenceNumber"],
                                    name),
                in_use=_bool(r.get("InUse")),
                directory=_bool(r.get("IsDirectory")),
                parent=_int(r.get("ParentEntryNumber")),
                si_created=t(r.get("Created0x10")),
                si_modified=t(r.get("LastModified0x10")),
                si_changed=t(r.get("LastRecordChange0x10")),
                si_accessed=t(r.get("LastAccess0x10")),
                fn_created=t(r.get("Created0x30")),
                fn_modified=t(r.get("LastModified0x30")),
                fn_changed=t(r.get("LastRecordChange0x30")),
                fn_accessed=t(r.get("LastAccess0x30")))
    return out.items


A.STRATA.update({"jumplist": strata_jumplist,
                 "recyclebin": strata_recyclebin,
                 "shimcache": strata_shimcache, "amcache": strata_amcache,
                 "usn": strata_usn, "mft": strata_mft})
