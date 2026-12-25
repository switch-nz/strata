"""The artefact layer: single files an examiner opens inside an image (registry
hives, event logs, mail stores, prefetch files, shortcuts, OLE2 compound
files), read by Strata and by independent parsers, and reduced to the same
shape so that crosscheck_lib can compare them.

Each artefact becomes a list of items, each a dict with a "path" that names
it (a registry key or value, an event record, a mail folder or message, a
stream) and the fields both sides report about it. A reference is compared on
the fields it reports and nothing more, so one that does not read, say,
value data is not counted as disagreeing about it.

The samples are published test files from the projects that test the
reference parsers themselves (and Eric Zimmerman's tools, whose test files are
the de facto corpus for Windows artefacts), listed in
crosscheck_artefacts.json with the commit they are taken from and their
sha256. Like the public images, they are downloaded once into the cache and
checked before every use."""

import datetime
import fnmatch
import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import crosscheck_lib as lib                                  # noqa: E402
import crosscheck_refs as refs                                # noqa: E402
from crosscheck_refs import reference, Rejected               # noqa: E402
from engine import evtx, lnk, ole2, prefetch, pst, registry   # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "crosscheck_artefacts.json")
RAW = "https://raw.githubusercontent.com/%s/%s/%s"

# the most items compared per artefact; a hive or log larger than this is
# compared on its first ITEM_BUDGET items (in each reader's own order, so a
# reader that orders differently shows up as only_strata/only_ref)
ITEM_BUDGET = 400000


# -- the corpus ---------------------------------------------------------------

class Sample(object):

    def __init__(self, source, path, sha256):
        self.source = source
        self.path = path
        self.sha256 = sha256
        self.kind = source["kind"]
        self.id = "public:artefact/%s/%s" % (source["id"], path.rsplit(
            "/", 1)[-1] if source.get("flat") else _tail(source, path))
        self.url = RAW % (source["repo"], source["commit"],
                          urllib.parse.quote(path))

    @property
    def exercises(self):
        return self.source.get("exercises", "")


def _tail(source, path):
    prefix = source.get("prefix", "")
    return path[len(prefix):] if prefix and path.startswith(prefix) else path


def samples(patterns=None, manifest=MANIFEST):
    with open(manifest, encoding="utf-8") as fh:
        sources = json.load(fh)["sources"]
    out = []
    for s in sources:
        for path, digest in sorted(s["files"].items()):
            out.append(Sample(s, path, digest))
    if not patterns:
        return out
    return [x for x in out
            if any(fnmatch.fnmatchcase(x.id, w)
                   or fnmatch.fnmatchcase(x.id[len("public:artefact/"):], w)
                   or fnmatch.fnmatchcase(x.kind, w) for w in patterns)]


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fetch(sample, cache, log=print):
    """The local path of `sample`, downloaded into `cache` if it is not
    there, and decompressed if the source publishes it compressed (the
    listed digest is of the file as published). Checked either way. The
    source's "support" files (a hive's transaction logs, say) are fetched
    beside it the same way."""
    s = sample.source
    for extra, digest_ in sorted(s.get("support", {}).items()):
        _fetch(Sample(s, extra, digest_), cache, log)
    return _fetch(sample, cache, log)


def _fetch(sample, cache, log):
    s = sample.source
    path = os.path.join(cache, "artefacts", s["repo"].replace("/", "_"),
                        s["commit"][:12], *sample.path.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path) or _sha256(path) != sample.sha256:
        log("  fetching %s" % sample.url)
        part = path + ".part"
        for wait in (2, 8, 30, None):       # the server is busy at times
            try:
                with urllib.request.urlopen(sample.url, timeout=120) as r, \
                        open(part, "wb") as out:
                    shutil.copyfileobj(r, out, 1 << 20)
                break
            except OSError:
                if wait is None:
                    raise
                time.sleep(wait)
        got = _sha256(part)
        if got != sample.sha256:
            os.remove(part)
            raise ValueError("%s: sha256 %s, expected %s"
                             % (sample.url, got, sample.sha256))
        os.replace(part, path)
    opener = {"xz": lzma.open, "gz": gzip.open}.get(s.get("compression"))
    ext = "." + s.get("compression", "")
    if opener is not None and path.endswith(ext):
        out = path[:-len(ext)]
        if not os.path.exists(out) or \
                os.path.getmtime(out) < os.path.getmtime(path):
            with opener(path) as src, open(out + ".part", "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            os.replace(out + ".part", out)
        return out
    return path


# -- shared helpers -----------------------------------------------------------

def digest(data):
    return lib.sha(bytes(data))[:lib.HASH_LEN] if data is not None else None


def ft_iso(v):
    """A FILETIME in the form iso_us gives, to the microsecond (as Strata
    shows it); None for 0."""
    if not v:
        return None
    try:
        return iso_us((datetime.datetime(1601, 1, 1)
                       + datetime.timedelta(microseconds=v // 10)).isoformat())
    except (OverflowError, ValueError):
        return None


def dt_iso(d):
    """A datetime (naive UTC or aware) in the same form."""
    if d is None:
        return None
    if d.tzinfo is not None:
        d = d.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return iso_us(d.isoformat())


def iso_us(s):
    """An ISO 8601 text normalised to microseconds and Z, whatever the
    writer: '2016-01-11 22:08:20.985330', '...T...Z', '...+00:00'."""
    if s is None:
        return None
    s = str(s).strip().replace(" ", "T")
    if s.endswith("+00:00"):
        s = s[:-6]
    s = s.rstrip("Z")
    if "." in s:
        head, frac = s.split(".", 1)
        frac = (frac + "000000")[:6]
        s = head + "." + frac
    if s.endswith(".000000"):
        s = s[:-7]
    return s + "Z"


class Items(object):
    """Collects items, numbering duplicates of a path (#2, #3) the way both
    sides meet them, and stopping at the budget."""

    def __init__(self, budget=ITEM_BUDGET):
        self.items, self.seen, self.budget = [], {}, budget

    def add(self, path, **fields):
        if len(self.items) >= self.budget:
            return False
        n = self.seen.get(path, 0) + 1
        self.seen[path] = n
        fields["path"] = path if n == 1 else "%s#%d" % (path, n)
        self.items.append(fields)
        return True


def _readall(path):
    with open(path, "rb") as fh:
        return fh.read()


# -- registry hives -----------------------------------------------------------
#
# One item per key ("\\a\\b", the root being "\\") with when it was last
# written and how many subkeys and values it has, and one per value
# ("\\a\\b@name", "@" alone for the default value) with its type, the length
# of its data and a digest of it. The root key's own name is left out: it is
# whatever the hive was saved as, and the readers do not agree on showing it.

def _key_path(parent, name):
    return "\\" + name if parent == "\\" else parent + "\\" + name


def strata_regf(path):
    hive = registry.open_hive(_readall(path), os.path.basename(path))
    if hive is None:
        raise Rejected("not a registry hive (no regf signature)")
    root = hive.root()
    if root is None:
        raise Rejected("no root key")
    out = Items()
    stack, seen = [("\\", root)], set()
    while stack:
        kpath, key = stack.pop()
        if key["offset"] in seen:
            continue
        seen.add(key["offset"])
        subs = hive.subkeys(key)
        vals = []
        lst = hive.cell(key["values"]) if key["value_count"] else None
        for i in range(key["value_count"] if lst else 0):
            if i * 4 + 4 > len(lst):
                break
            off = registry._u32(lst, i * 4)
            vk = hive.cell(off)
            if not vk or len(vk) < 20 or vk[:2] != b"vk":
                continue
            v = hive.value(off, inline=False)
            name = "" if registry._u16(vk, 2) == 0 else v["name"]
            data = hive.value_bytes(off)
            vals.append((name, v["type_id"], data))
        if not out.add(kpath, kind="key", modified=iso_us(key["modified"]),
                       subkeys=key["subkey_count"], values=key["value_count"]):
            break
        for name, vtype, data in vals:
            out.add(kpath + "@" + name, kind="value", type=vtype,
                    data_len=len(data), data=digest(data))
        for s in reversed(subs):
            stack.append((_key_path(kpath, s["name"]), s))
    return out.items


def _walk_ref(root, children, describe, values):
    """Depth first, children in the order Strata lists them (by name,
    case-insensitively), so a budget cuts both sides at the same place."""
    out = Items()
    stack = [("\\", root)]
    while stack:
        kpath, key = stack.pop()
        fields = describe(key)
        if not out.add(kpath, kind="key", **fields):
            break
        for name, fields in values(key):
            out.add(kpath + "@" + name, kind="value", **fields)
        kids = sorted(children(key), key=lambda kv: kv[0].lower())
        for name, k in reversed(kids):
            stack.append((_key_path(kpath, name), k))
    return out.items


@reference("artefact", ("regf",), "libregf", modules=("pyregf",),
           hint="pip install libregf-python")
def _libregf(path):
    import pyregf
    f = pyregf.file()
    try:
        f.open(path)
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])
    root = f.get_root_key()
    if root is None:
        raise Rejected("no root key")

    def describe(k):
        return {"modified": ft_iso(k.get_last_written_time_as_integer()),
                "subkeys": k.number_of_sub_keys,
                "values": k.number_of_values}

    def children(k):
        return [(s.name, s) for s in k.sub_keys]

    def values(k):
        # libregf cuts string data (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ) at
        # its terminator, and returns data of under four bytes kept in the
        # value record itself as zeros (Dissect and python-registry read
        # those bytes as Strata does), so for those only the type is
        # compared
        for v in k.values:
            data = v.data or b""
            fields = {"type": v.type}
            if v.type not in (1, 2, 7) and v.data_size >= 4:
                fields.update(data_len=len(data), data=digest(data))
            yield (v.name or "", fields)
    try:
        return _walk_ref(root, children, describe, values)
    finally:
        f.close()


@reference("artefact", ("regf",), "python-registry", modules=("Registry",),
           hint="pip install python-registry")
def _python_registry(path):
    from Registry import Registry
    try:
        reg = Registry.Registry(path)
        root = reg.root()
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])

    def describe(k):
        # the FILETIME itself: timestamp() goes through a float and can be
        # a microsecond off
        return {"modified": ft_iso(k._nkrecord.unpack_qword(0x4)),
                "subkeys": k.subkeys_number(),
                "values": k.values_number()}

    def children(k):
        return [(s.name(), s) for s in k.subkeys()]

    def values(k):
        for v in k.values():
            # raw_data() gives all four bytes of data kept in the value
            # record itself, however many are declared, and value_type()
            # masks off the high bits of device-property types; the record's
            # own length and type are what the hive says
            vk = v._vkrecord
            vtype = vk.unpack_dword(0xC)
            fields = {"type": vtype}
            resident = bool(vk.unpack_dword(0x4) & 0x80000000)
            if not (resident and vtype & 0xFFF == 7):
                # it returns no bytes at all for a REG_MULTI_SZ kept in the
                # value record, so for those only the type is compared
                data = v.raw_data()[:vk.data_length()]
                fields.update(data_len=len(data), data=digest(data))
            # python-registry names the default value "(default)"; a value
            # really called that is told apart by its name length, which
            # python-registry does not give, so this can hide one
            yield ("" if v.name() == "(default)" else v.name(), fields)
    return _walk_ref(root, children, describe, values)


@reference("artefact", ("regf",), "regipy", modules=("regipy",),
           hint="pip install regipy")
def _regipy(path):
    """Keys and value names only: regipy hands values back decoded, not as
    the bytes in the hive."""
    import logging
    from regipy.registry import RegistryHive
    logging.getLogger("regipy").setLevel(logging.CRITICAL)
    try:
        hive = RegistryHive(path)
        root = hive.root
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])

    def describe(k):
        return {"modified": ft_iso(k.header.last_modified),
                "subkeys": k.subkey_count,
                "values": k.values_count}

    def children(k):
        return [(s.name, s) for s in k.iter_subkeys()]

    def values(k):
        for v in k.iter_values(trim_values=False):
            yield ("" if v.name == "(default)" else v.name, {})
    return _walk_ref(root, children, describe, values)


# regipy reads about a megabyte of hive in ten seconds; past this it is left
# to the other three
_regipy.max_bytes = 8 << 20


@reference("artefact", ("regf",), "dissect.regf", modules=("dissect.regf",),
           hint="pip install dissect.regf")
def _dissect_regf(path):
    from dissect.regf import regf
    fh = open(path, "rb")
    try:
        try:
            hive = regf.RegistryHive(fh)
            root = hive.root()
        except Exception as exc:                               # noqa: BLE001
            raise Rejected(str(exc)[:200])

        def describe(k):
            c = k.cell
            return {"modified": ft_iso(c.LastWriteTime),
                    "subkeys": c.SubKeyCounts[0],
                    "values": c.ValueList.Count}

        def children(k):
            return [(s.name, s) for s in k.subkeys()]

        def values(k):
            for v in k.values():
                data = v.data
                yield ("" if v.cell.NameLength == 0 else v.name,
                       {"type": v.type, "data_len": len(data),
                        "data": digest(data)})
        return _walk_ref(root, children, describe, values)
    finally:
        fh.close()


# -- event logs ---------------------------------------------------------------
#
# One item per record ("record N", by its record number), with when it was
# written, its event id, provider, channel, computer, level and creation time,
# and the values of its EventData or UserData in order.

_HEX = re.compile(r"^0x[0-9A-Fa-f]+$")
_GUID = re.compile(r"^\{?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                   r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}?$")
_WHEN = re.compile(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?"
                   r"(Z|\+00:00)?$")
_HEXBLOB = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_ARRAY = re.compile(r"<string>(.*?)</string>", re.S)


def _event_value(v):
    """One event data value in a form the renderers agree on. What differs
    between them is how a typed value is written, not what it is:
    hexadecimal numbers in upper or lower case (0x3E7, 0x3e7), some padded
    to 16 digits; times with a T and a Z, or with a space; GUIDs with or without
    braces; XML turns CR LF into LF, and cannot carry control characters at
    all."""
    if isinstance(v, bool):
        # Strata keeps a boolean as one; Windows writes it as true / false,
        # python-evtx as True / False
        return "true" if v else "false"
    v = "" if v is None else str(v)
    if v in ("True", "False"):
        return v.lower()
    if _HEX.match(v):
        # and with or without leading zeros (python-evtx pads a 64-bit hex
        # value to 16 digits; Windows, Strata, libevtx and EvtxECmd do not)
        return "0x%x" % int(v, 16)
    m = _GUID.match(v)
    if m:
        return m.group(1).lower()
    if _HEXBLOB.match(v):
        # binary data: libevtx writes it in upper case, the others in lower
        return v.lower()
    if _WHEN.match(v):
        v = iso_us(v)
        # a FILETIME of 0: Strata shows no time, the others the year 1601
        return "" if v.startswith("1601-01-01T00:00:00") else v
    # XML turns a lone CR into LF too
    return _CONTROL.sub("", v.replace("\r\n", "\n").replace("\r", "\n")).strip()


def _data_set(vals):
    """The event data values compared: each one written as _event_value
    writes it, the empty ones left out, as a sorted list. Compared as a set,
    not in order: Strata keeps the values by name and shows a name that
    appears twice with the same value once, and leaves out an element with
    no text, where the XML renderers show both."""
    out = set()
    for v in vals:
        for x in (v if isinstance(v, list) else [v]):
            x = _event_value(x)
            if x:
                out.add(x)
    return sorted(out)


def _event_values(flat):
    vals = []
    for k, v in flat.items():
        if "/EventData/" in k or "/UserData/" in k:
            if "@" in k.rsplit("/", 1)[-1]:
                continue
            vals.append(v)
    return vals


# characters XML 1.0 cannot carry: the C0 controls other than tab, LF and
# CR, lone surrogates, and U+FFFE / U+FFFF
_XML_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_XML_BAD_REF = re.compile(
    r"&#(?:x0*(?:[0-8bBcCeEfF]|1[0-9a-fA-F])|0*(?:[0-8]|1[124-9]|2[0-9]|3[01]));")


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _xml_fields(text, rewrite=None, values=None):
    """The fields compared for one event, from its XML as a reader renders
    it: event id, provider, channel, computer, level, creation time, and a
    digest of its EventData or UserData values (each leaf element's text,
    `rewrite` first if given, then as _data_set writes them)."""
    text = _XML_BAD.sub("", _XML_BAD_REF.sub("", text))
    root = ET.fromstring(text)
    out = {}
    system = next((c for c in root if _local(c.tag) == "System"), None)
    if system is not None:
        for c in system:
            name = _local(c.tag)
            if name == "EventID":
                out["event_id"] = _int((c.text or "").strip())
            elif name == "Provider":
                out["provider"] = c.get("Name")
            elif name == "Channel":
                out["channel"] = (c.text or "").strip() or None
            elif name == "Computer":
                out["computer"] = (c.text or "").strip() or None
            elif name == "Level":
                out["level"] = _int((c.text or "").strip())
            elif name == "TimeCreated":
                out["created"] = iso_us(c.get("SystemTime"))
    vals = []
    for part in root:
        if _local(part.tag) not in ("EventData", "UserData"):
            continue
        for el in part.iter():
            if el is part or len(el):
                continue
            v = el.text or ""
            if rewrite is not None:
                v = rewrite(v)
            vals.append(v)
    out["data"] = (values or _data_digest)(vals)
    return out


def _data_digest(vals):
    return digest("\x1f".join(_data_set(vals)).encode("utf-8"))


def strata_evtx(path):
    parsed = evtx.parse(_readall(path))
    if parsed is None:
        raise Rejected("not an EVTX log (no ElfFile signature)")
    out = Items()
    for r in parsed["records"]:
        f = r.get("fields") or {}
        level = None
        for k, v in f.items():
            if k.endswith("System/Level"):
                level = v
                break
        out.add("record %d" % r["record_id"],
                written=iso_us(r.get("written_at")),
                event_id=_int(r.get("event_id")),
                provider=r.get("provider") or None,
                channel=r.get("channel") or None,
                computer=r.get("computer") or None,
                level=_int(level),
                created=iso_us(r.get("created")),
                data=digest("\x1f".join(
                    _data_set(_event_values(f))).encode("utf-8")),
                decoded="unsupported" not in r,
                # the values themselves, for a reference that has to
                # compare them its own way (never compared as they are)
                _values=_event_values(f))
    return out.items


def _int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return v


def _blank(v):
    """An empty name or a FILETIME of 0, as python-evtx renders them ("",
    the year 1), is no value."""
    return None if v in ("", "Z", "0001-01-01T00:00:00Z") else v


@reference("artefact", ("evtx",), "libevtx", modules=("pyevtx",),
           hint="pip install libevtx-python")
def _libevtx(path):
    """Each record as libevtx renders it to XML, and the written time from
    its record header."""
    import pyevtx
    f = pyevtx.file()
    try:
        f.open(path)
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])
    out = Items()
    try:
        for i in range(f.number_of_records):
            try:
                r = f.get_record(i)
                rid = r.identifier
                written = ft_iso(r.get_written_time_as_integer())
            except Exception:                                  # noqa: BLE001
                continue        # a record libevtx cannot read is not listed
            try:
                fields = _xml_fields(r.xml_string)
            except Exception:                                  # noqa: BLE001
                # it read the record but cannot write it out as XML (an
                # unpaired UTF-16 surrogate, say): compared on its header
                fields = {}
            out.add("record %d" % rid, written=written, **fields)
    finally:
        f.close()
    return out.items


def _binary_renderings(root):
    """python-evtx writes binary values (type 0x0E) in base64, where Strata
    writes them in hex: base64 text -> hex, for every binary substitution in
    the record, nested templates included."""
    import Evtx.Nodes as N
    out, stack = {}, [root]
    while stack:
        node = stack.pop()
        try:
            subs = node.substitutions()
        except Exception:                                      # noqa: BLE001
            continue
        for sub in subs:
            if isinstance(sub, N.BinaryTypeNode):
                out[sub.string()] = sub.binary().hex()
            elif isinstance(sub, N.BXmlTypeNode):
                try:
                    stack.append(sub._root)
                except AttributeError:
                    pass
    return out


@reference("artefact", ("evtx",), "python-evtx", modules=("Evtx",),
           hint="pip install python-evtx")
def _python_evtx(path):
    """python-evtx renders times through floats: they are allowed to be a
    few microseconds out. A string array is written as <string> elements
    inside the text, and binary in base64; both are taken back to their
    elements and to hex."""
    import Evtx.Evtx as E
    out = Items()
    with E.Evtx(path) as log:
        for chunk in log.chunks():
            if not chunk.check_magic():
                continue
            for r in chunk.records():
                try:
                    binary = _binary_renderings(r.root())

                    def rewrite(text, binary=binary):
                        if text in binary:
                            return binary[text]
                        if text.startswith("<string>"):
                            return _ARRAY.findall(text)
                        return text
                    fields = _xml_fields(r.xml(), rewrite, ms_digest)
                except Exception:                              # noqa: BLE001
                    fields = {}
                for k in ("provider", "channel", "computer", "created"):
                    if k in fields:
                        fields[k] = _blank(fields[k])
                out.add("record %d" % r.record_num(),
                        written=_blank(dt_iso(r.timestamp())), **fields)
    return out.items


_python_evtx.time_tolerance_us = 10


def ms_digest(vals):
    """The event data digest with every time in it cut to the millisecond:
    python-evtx renders times through floating point, a microsecond or two
    out, inside event data as well as in the record's own fields."""
    out = set()
    for v in _data_set(vals):
        if _TIME.match(v):
            v = v[:23] + "Z" if "." in v else v
        out.add(v)
    return digest("\x1f".join(sorted(out)).encode("utf-8"))


def _ms_strata(mine):
    out = []
    for m in mine:
        m = dict(m)
        if "_values" in m:
            m["data"] = ms_digest(m["_values"])
        out.append(m)
    return out


_python_evtx.adapt_strata = _ms_strata


@reference("artefact", ("evtx",), "dissect.eventlog",
           modules=("dissect.eventlog",), hint="pip install dissect.eventlog")
def _dissect_evtx(path):
    """Dissect flattens each event into named fields (EventData among them,
    already converted to numbers where it could), so only the System fields
    are compared."""
    from dissect.eventlog import evtx as devtx
    out = Items()
    with open(path, "rb") as fh:
        try:
            log = devtx.Evtx(fh)
        except Exception as exc:                               # noqa: BLE001
            raise Rejected(str(exc)[:200])
        for r in log:
            def get(name):
                try:
                    return r[name]
                except Exception:                              # noqa: BLE001
                    return None
            prov = get("Provider_Name")
            created = get("TimeCreated_SystemTime")
            out.add("record %s" % get("EventRecordID"),
                    event_id=_int(get("EventID")),
                    provider=None if prov is None else str(prov),
                    channel=get("Channel"),
                    computer=get("Computer"),
                    level=_int(get("Level")),
                    created=dt_iso(created) if hasattr(
                        created, "isoformat") else iso_us(created))
    return out.items


_dissect_evtx.time_tolerance_us = 10


# -- prefetch -----------------------------------------------------------------

def strata_prefetch(path):
    r = prefetch.parse(_readall(path))
    if not r or not r.get("name"):
        raise Rejected("; ".join(r.get("findings", [])) if r else
                       "not a prefetch file")
    out = Items()
    out.add("header", name=r["name"],
            hash=int(r["path_hash"], 16) if r.get("path_hash") else None,
            version=r.get("version"), run_count=r.get("run_count"),
            run_times=[iso_us(t) for t in r.get("run_times") or []],
            files=len(r.get("files") or []),
            file_names=digest("\n".join(r.get("files") or []).encode()),
            volumes=len(r.get("volumes") or []))
    for i, v in enumerate(r.get("volumes") or []):
        out.add("volume %d" % i, device=v.get("device"),
                serial=int(v["serial"], 16) if v.get("serial") else None,
                created=iso_us(v.get("created")))
    return out.items


@reference("artefact", ("prefetch",), "libscca", modules=("pyscca",),
           hint="pip install libscca-python")
def _libscca(path):
    import pyscca
    f = pyscca.file()
    try:
        f.open(path)
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])
    try:
        times = []
        for i in range(8):
            try:
                t = f.get_last_run_time_as_integer(i)
            except Exception:                                  # noqa: BLE001
                break
            if t:
                times.append(ft_iso(t))
        names = [f.get_filename(i) for i in range(f.number_of_filenames)]
        out = Items()
        out.add("header", name=f.executable_filename, hash=f.prefetch_hash,
                version=f.format_version, run_count=f.run_count,
                run_times=times, files=len(names),
                file_names=digest("\n".join(names).encode()),
                volumes=f.number_of_volumes)
        for i in range(f.number_of_volumes):
            v = f.get_volume_information(i)
            out.add("volume %d" % i, device=v.device_path,
                    serial=v.serial_number,
                    created=ft_iso(v.get_creation_time_as_integer()))
        return out.items
    finally:
        f.close()


# -- shortcuts ----------------------------------------------------------------

def strata_lnk(path):
    r = lnk.parse(_readall(path))
    if not r:
        raise Rejected("not a shell link")
    serial = r.get("volume_serial")
    fields = {
        "target_created": iso_us(r.get("target_created")),
        "target_accessed": iso_us(r.get("target_accessed")),
        "target_modified": iso_us(r.get("target_modified")),
        "target_size": r.get("target_size"),
        "description": r.get("description"),
        "relative_path": r.get("relative_path"),
        "working_dir": r.get("working_dir"),
        "arguments": r.get("arguments"),
        "icon_location": r.get("icon_location"),
        "icon_index": r.get("icon_index"),
        "target_path": r.get("target_path"),
        "volume_label": r.get("volume_label") or None,
        "volume_serial": int(serial, 16) if isinstance(serial, str) else serial,
        "machine_id": r.get("machine_id"),
        "droid_volume": r.get("droid_volume"),
        "droid_file": r.get("droid_file"),
        "birth_droid_volume": r.get("birth_droid_volume"),
        "birth_droid_file": r.get("birth_droid_file"),
    }
    return [dict(fields, path="link")]


def _signed32(v):
    return v - (1 << 32) if isinstance(v, int) and v >= 1 << 31 else v


def _guid(g):
    return str(g).lower() if g else None


@reference("artefact", ("lnk",), "liblnk", modules=("pylnk",),
           hint="pip install liblnk-python")
def _liblnk(path):
    import pylnk
    f = pylnk.file()
    try:
        f.open(path)
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])
    try:
        def get(name):
            try:
                return getattr(f, name)
            except Exception:                                  # noqa: BLE001
                return None
        serial = get("drive_serial_number")
        fields = {
            "target_created": ft_iso(f.get_file_creation_time_as_integer()),
            "target_accessed": ft_iso(f.get_file_access_time_as_integer()),
            "target_modified": ft_iso(
                f.get_file_modification_time_as_integer()),
            "target_size": get("file_size"),
            "description": get("description"),
            "relative_path": get("relative_path"),
            "working_dir": get("working_directory"),
            "arguments": get("command_line_arguments"),
            "icon_location": get("icon_location"),
            "icon_index": _signed32(get("icon_index")),
            # what Strata shows as the target: the full local or network
            # path, else the relative path
            "target_path": (get("local_path") or get("network_path")
                            or get("relative_path")),
            "volume_label": get("volume_label") or None,
            "volume_serial": serial,
            "machine_id": get("machine_identifier"),
            "droid_volume": _guid(get("droid_volume_identifier")),
            "droid_file": _guid(get("droid_file_identifier")),
            "birth_droid_volume": _guid(get("birth_droid_volume_identifier")),
            "birth_droid_file": _guid(get("birth_droid_file_identifier")),
        }
        return [dict(fields, path="link")]
    finally:
        f.close()


# -- mail stores --------------------------------------------------------------
#
# One item per folder (its path from the root, and how many messages it
# lists), and one per message (its folder path and subject, numbered where
# subjects repeat, ordered by when it was delivered) with its times, sender
# name and number of attachments.

def strata_pst(path):
    store = pst.open_pst(_readall(path))
    if store is None:
        raise Rejected("not a PST/OST")
    mail = store.mail()
    out = Items()
    for f in mail["folders"]:
        out.add("folder " + _folder(f["path"]), messages=f["message_count"])
    msgs = sorted(mail["messages"], key=lambda m: (
        _folder(m.get("folder") or "?"), m.get("delivered") or "",
        m.get("subject") or "", m.get("nid") or 0))
    for m in msgs:
        out.add("message %s|%s" % (_folder(m.get("folder") or "?"),
                                   m.get("subject") or ""),
                delivered=iso_us(m.get("delivered")),
                submitted=iso_us(m.get("submitted")),
                attachments=len(m.get("attachments") or []))
    return out.items


def _folder(p):
    """Folder paths without the root folder's own name, which the readers
    show differently (Strata: "", libpff: the store's top-level name)."""
    p = (p or "").strip("/")
    return "/" + p


def _pff_subject(m):
    """libpff hands an item it does not take for a message (a free/busy
    record, say) back as a plain item with no subject; its PR_SUBJECT
    (0x0037) is still among its properties."""
    subj = getattr(m, "subject", None)
    if subj is not None:
        return subj
    try:
        for rs in m.record_sets:
            for e in rs.entries:
                if e.entry_type == 0x0037 and e.data:
                    raw = e.data
                    text = raw.decode("utf-16-le", "replace") if \
                        e.value_type == 0x001F else raw.decode("latin-1")
                    text = text.rstrip("\x00")
                    if text[:1] == "\x01":
                        text = text[2:]     # the prefix-length marker
                    return text
    except Exception:                                          # noqa: BLE001
        pass
    return ""


@reference("artefact", ("pst",), "libpff", modules=("pypff",),
           hint="pip install libpff-python")
def _libpff(path):
    import pypff
    f = pypff.file()
    try:
        f.open(path)
        root = f.get_root_folder()
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])
    out = Items()
    msgs = []
    try:
        stack = [("", root)]
        while stack:
            p, folder = stack.pop()
            n = folder.number_of_sub_messages
            out.add("folder " + _folder(p), messages=n)
            for i in range(n):
                try:
                    m = folder.get_sub_message(i)
                except Exception:                              # noqa: BLE001
                    continue
                msgs.append((_folder(p), m))
            subs = []
            for i in range(folder.number_of_sub_folders):
                s = folder.get_sub_folder(i)
                subs.append((p.rstrip("/") + "/" + (s.name or ""), s))
            for item in reversed(subs):
                stack.append(item)
        rows = []
        for fp, m in msgs:
            def t(name):
                try:
                    return iso_us(getattr(m, name))
                except Exception:                              # noqa: BLE001
                    return None
            try:
                natt = m.number_of_attachments
            except Exception:                                  # noqa: BLE001
                natt = None
            subj = _pff_subject(m)
            rows.append((fp, t("delivery_time") or "", subj,
                         {"delivered": t("delivery_time"),
                          "submitted": t("client_submit_time"),
                          "attachments": natt}))
        for fp, _d, subj, fields in sorted(rows, key=lambda r: r[:3]):
            out.add("message %s|%s" % (fp, subj), **fields)
    finally:
        f.close()
    return out.items


# -- OLE2 compound files ------------------------------------------------------

def strata_ole2(path):
    doc = ole2.Ole2(_readall(path), os.path.basename(path))
    if not doc.valid:
        raise Rejected("; ".join(doc.findings) or "not an OLE2 file")
    out = Items()
    for name, e in doc.streams():
        data = doc.read(e)
        out.add("/" + name, size=e.size, data=digest(data))
    return out.items


@reference("artefact", ("ole2",), "olefile", modules=("olefile",),
           hint="pip install olefile")
def _olefile(path):
    import olefile
    try:
        o = olefile.OleFileIO(path)
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])
    out = Items()
    try:
        for parts in sorted(o.listdir(streams=True, storages=False),
                            key=lambda p: "/".join(p).lower()):
            name = "/".join(parts)
            data = o.openstream(parts).read()
            out.add("/" + name, size=o.get_size(parts), data=digest(data))
    finally:
        o.close()
    return out.items


@reference("artefact", ("ole2",), "libolecf", modules=("pyolecf",),
           hint="pip install libolecf-python")
def _libolecf(path):
    import pyolecf
    f = pyolecf.file()
    try:
        f.open(path)
        root = f.root_item
    except Exception as exc:                                   # noqa: BLE001
        raise Rejected(str(exc)[:200])
    out = Items()
    rows = []
    try:
        stack = [("", root)]
        while stack:
            p, item = stack.pop()
            for i in range(item.number_of_sub_items):
                s = item.get_sub_item(i)
                sp = (p + "/" + s.name) if p else s.name
                if isinstance(s, pyolecf.stream):
                    size = s.size
                    data = s.read_buffer(size) if size else b""
                    rows.append((sp, size, data))
                else:
                    stack.append((sp, s))
        for sp, size, data in sorted(rows, key=lambda r: r[0].lower()):
            out.add("/" + sp, size=size, data=digest(data))
    finally:
        f.close()
    return out.items


STRATA = {"regf": strata_regf, "evtx": strata_evtx,
          "prefetch": strata_prefetch, "lnk": strata_lnk, "pst": strata_pst,
          "ole2": strata_ole2}


_TIME = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$")


def _as_us(v):
    m = _TIME.match(v) if isinstance(v, str) else None
    if not m:
        return None
    whole = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    frac = int(((m.group(2) or ".")[1:] + "000000")[:6])
    return int((whole - datetime.datetime(1601, 1, 1)).total_seconds()) \
        * 1000000 + frac


def align_times(mine, theirs, tolerance_us):
    """A reference that renders times through floating point can be off by
    a little in the last digit. Where its time is within `tolerance_us` of
    Strata's for the same item and field, take it as Strata's; anything
    further apart is still a difference."""
    by_path = {m["path"]: m for m in mine}
    out = []
    for t in theirs:
        m = by_path.get(t["path"])
        if m is not None:
            t = dict(t)
            for k, v in t.items():
                a, b = _as_us(m.get(k)), _as_us(v)
                if a is not None and b is not None and \
                        abs(a - b) <= tolerance_us:
                    t[k] = m[k]
        out.append(t)
    return out


def references_for(kind):
    return refs.references_for("artefact", kind)


# Eric Zimmerman's tools, and the artefact kinds only they check here
import crosscheck_ez                                          # noqa: E402,F401
