import base64
import csv
import hashlib
import hmac
import io
import json
import mimetypes
import os
import posixpath
import re
import secrets
import socket
import tempfile
import threading
import time
import traceback
import uuid
import socketserver
import struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, urlencode, quote
from html import escape as _html_escape

from . import carve as carve_mod
from .nodes import handle_of, node_key, node_of
from . import volmap as volmap_mod
from . import nativedialog
from . import attack as attack_mod
from . import wallets as wallets_mod
from . import timeline as timeline_mod
from . import triagelists as lists_mod
from . import profile as profile_mod
from . import filesearch as filesearch_mod
from . import hashing as hashing_mod
from . import kernelsyms as kernelsyms_mod
from . import textindex as textindex_mod
from . import appcompat as appcompat_mod
from . import bam as bam_mod
from . import capability as capability_mod
from . import defender as defender_mod
from . import browser as browser_mod
from . import browsercache as browsercache_mod
from . import shellbags as shellbags_mod
from . import evtx as evtx_mod
from . import leveldb as leveldb_mod
from . import linuxlogs as linuxlogs_mod
from . import logins as logins_mod
from . import mbox as mbox_mod
from . import pst as pst_mod
from . import bitlocker as bitlocker_mod
from . import pdfdoc as pdfdoc_mod
from . import saferender as saferender_mod
from . import timezone as timezone_mod
from . import archive as archive_mod
from . import sqlitehints as sqlitehints_mod
from . import prefs as prefs_mod
from . import recents as recents_mod
from .text import t as _t
from . import logfile as logfile_mod
from . import usnjrnl as usnjrnl_mod
from . import entropy as entropy_mod
from . import exif as exif_mod
from . import officedoc as officedoc_mod
from . import report as report_mod
from . import filetype as filetype_mod
from . import regreport as regreport_mod
from . import luks as luks_mod
from . import filevault as filevault_mod
from . import prefetch as prefetch_mod
from . import pshistory as pshistory_mod
from . import sqlitedb as sqlitedb_mod
from . import lnk as lnk_mod
from . import jumplist as jumplist_mod
from . import esedb as esedb_mod
from . import safari as safari_mod
from . import schedtasks as schedtasks_mod
from . import srum as srum_mod
from . import winsearch as winsearch_mod
from . import recyclebin as recyclebin_mod
from . import shellhist as shellhist_mod
from . import syslogs as syslogs_mod
from . import unread as unread_mod
from . import registry as registry_mod
from . import reglog as reglog_mod
from . import vss as vss_mod
from . import listingdiff as listingdiff_mod
from . import pluginlock as pluginlock_mod
from . import plugins as plugins_mod
from . import casepref as casepref_mod
from . import raid as raid_mod
from . import leftover as leftover_mod
from . import sparse as sparse_mod
from . import mdraid as mdraid_mod
from . import structure as structure_mod
from . import together as together_mod
from . import volume as volume_mod
from . import logical as logical_mod
from . import casedb as casedb_mod
from .casedb import Case
from .ewf import open_image, OffsetReader
from . import ewf as ewf_mod
from . import applemessages as applemessages_mod
from . import appusage as appusage_mod
from . import autostart as autostart_mod
from . import artifacts as artifacts_mod
from . import sessions as sessions_mod
from . import treecache as treecache_mod
from . import version as version_mod
from .fs import ntfs as ntfs_mod
from .fs import streams as streams_mod
from .fs import apfs as apfs_mod
from .fs import zfs as zfs_mod
from .fs import fatlost as fatlost_mod
from . import origin as origin_mod
from .fs import reused as reused_mod

WEB_ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "web")

_BOUND = {"host": "127.0.0.1", "port": 8722}

# Largest request body the engine will read. Every API body is a small JSON
# object (paths, names, notes); the largest the interface sends are notes
# and templates, far below this.
MAX_BODY = 16 * 1024 * 1024
# A refused request's body is read and discarded up to this size, so the
# refusal reaches the client (see _close_after_refusal).
_REFUSED_BODY_DRAIN = 64 * 1024
# How much of a body refused for its size or length is discarded after the
# refusal has been sent, and for how long (see _discard_unread_body).
_LINGER_BYTES = 256 * 1024 * 1024
_LINGER_SECONDS = 5

_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "[::1]"}

# Set once by serve() from --read-only, before the server starts accepting
# requests. Session.read_only reads this live rather than capturing it at
# construction time, because the module-level SESSION singleton below is
# built at import time -- before serve() has parsed the CLI flag.
READ_ONLY = False

# Set once by serve() from --plugins. Off, no route runs a plugin; results a
# case already holds can still be read.
PLUGINS = False

# Server-side export and report-writing routes refused while READ_ONLY is
# set. Analysis endpoints that only compute or cache results (registry
# report, artefact collectors, ...) are not export/report writes and are
# deliberately left out -- read-only mode narrows to what issue #70 asks
# for, not every write.
_READONLY_BLOCKED_PATHS = frozenset({
    "/api/export", "/api/export/file", "/api/export/folder",
    "/api/export/manifest", "/api/report/write",
})

def _blocked_by_readonly(read_only, path):
    return bool(read_only) and path in _READONLY_BLOCKED_PATHS

def set_bound_address(host, port):
    _BOUND["host"] = host or "127.0.0.1"
    _BOUND["port"] = int(port)

# Network access token. Set by serve() when the engine is bound to anything
# other than loopback, unless the examiner opts out with --no-token. While it
# is set, every request -- the interface's own files included -- must carry
# it, either as the cookie the access link sets or as an X-Strata-Token
# header. None means no token is required (loopback, or --no-token).
_ACCESS = {"token": None}

TOKEN_HEADER = "X-Strata-Token"
TOKEN_QUERY = "token"

def is_loopback_bind(host):
    return (host or "127.0.0.1").lower() in _LOOPBACK_NAMES

def set_access_token(token):
    _ACCESS["token"] = token or None

def access_token():
    return _ACCESS["token"]

def new_access_token():
    # 192 bits, URL-safe, so it can travel in the access link unescaped.
    return secrets.token_urlsafe(24)

def token_cookie_name():
    # Cookies are not scoped by port, so two engines on one machine must not
    # overwrite each other's token.
    return "strata_token_%d" % _BOUND["port"]

def token_cookie_value(token):
    return ("%s=%s; Path=/; HttpOnly; SameSite=Lax"
            % (token_cookie_name(), token))

def _token_matches(offered, expected):
    if not offered or not expected:
        return False
    return hmac.compare_digest(offered.encode("utf-8", "replace"),
                               expected.encode("utf-8", "replace"))

def _cookie_token(header):
    want = token_cookie_name()
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == want and v:
            return v
    return None

def token_allowed(headers):
    """True when no token is required, or the request carries the right
    one in the token cookie or the X-Strata-Token header."""
    expected = _ACCESS["token"]
    if not expected:
        return True
    return (_token_matches(headers.get(TOKEN_HEADER), expected)
            or _token_matches(_cookie_token(headers.get("Cookie")), expected))

def access_link(host, port, token):
    """The URL an examiner hands to colleagues. A wildcard bind has no single
    address to name, so the placeholder says what to put there."""
    h = host or ""
    if h in ("0.0.0.0", "::", "[::]", ""):
        h = "<this-machine's-address>"
    elif ":" in h and not h.startswith("["):
        h = "[%s]" % h
    url = "http://%s:%d/" % (h, port)
    return url + ("?%s=%s" % (TOKEN_QUERY, token) if token else "")

def _split_host(value):
    v = (value or "").strip()
    if v.startswith("["):
        close = v.find("]")
        if close < 0:
            return v.lower(), None
        host, rest = v[:close + 1], v[close + 1:]
        port = rest[1:] if rest.startswith(":") else None
        return host.lower(), port or None
    host, sep, port = v.partition(":")
    return host.lower(), (port if sep else None)

def _is_ip_literal(host):
    h = host.strip("[]")
    if ":" in h:
        return all(c in "0123456789abcdefABCDEF:." for c in h)
    parts = h.split(".")
    return len(parts) == 4 and all(p.isdigit() and len(p) <= 3 for p in parts)

def host_allowed(value):
    host, port = _split_host(value)
    if not host:
        return False
    if port is not None and port != str(_BOUND["port"]):
        return False
    bound = (_BOUND["host"] or "").lower()
    if bound in ("0.0.0.0", "::", "[::]", ""):
        return host in _LOOPBACK_NAMES or _is_ip_literal(host)
    if bound in _LOOPBACK_NAMES:
        return host in _LOOPBACK_NAMES
    return host == bound or host == "[%s]" % bound

def origin_allowed(origin, host_header):
    o = (origin or "").strip()
    if not o:
        return True
    if "://" not in o:
        return False
    scheme, _, authority = o.partition("://")
    if scheme.lower() not in ("http", "https"):
        return False
    if not host_allowed(authority):
        return False
    return _split_host(authority)[0] == _split_host(host_header)[0]

# Shown to a browser that reaches a token-protected engine without the
# access link. Plain, self-contained and script-free.
_TOKEN_PAGE = ("<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
               "<title>Strata</title></head><body>"
               "<h1>Strata</h1><p>%s</p></body></html>")

# The interface's own pages. Everything it runs is its own files: no inline
# script and no inline handlers, so evidence text that reaches the page
# unescaped cannot execute. Styles are set inline by the interface itself.
CSP_APP = ("default-src 'self'; script-src 'self'; "
           "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
           "media-src 'self'; frame-src 'self'; object-src 'none'; "
           "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

def _within(root, candidate):
    try:
        root = os.path.abspath(root)
        candidate = os.path.abspath(candidate)
    except (OSError, ValueError):
        return False
    if os.path.normcase(root) == os.path.normcase(candidate):
        return True
    prefix = root if root.endswith(os.sep) else root + os.sep
    return os.path.normcase(candidate).startswith(os.path.normcase(prefix))

class TaskCancelled(Exception):
    pass

class EvidenceWriteRefused(ValueError):
    """Raised before anything is written to a path that is, or is inside,
    evidence that is open or recorded in the case."""

def _real(path):
    try:
        return os.path.normcase(os.path.realpath(os.path.abspath(
            os.path.expanduser(path))))
    except (OSError, ValueError, TypeError):
        return None

def _evidence_paths(session):
    """Every file and folder that is evidence for this session: each open
    exhibit with all its segments, the parents a differencing disk reads
    through and RAID members, and every exhibit the open case records."""
    out = set(getattr(session, "seen_evidence", None) or ())
    if session is None:
        return out
    for item in list(getattr(session, "items", {}).values()):
        out.add(item.path)
        img = getattr(item, "image", None)
        out.update(getattr(img, "segment_paths", None) or [])
        parents_of = getattr(img, "parent_paths", None)
        if callable(parents_of):
            try:
                out.update(parents_of() or [])
            except Exception:
                pass
    case = getattr(session, "case", None)
    db = getattr(case, "db", None)
    if db is not None:
        try:
            for row in db.execute("SELECT * FROM evidence"):
                keys = row.keys() if hasattr(row, "keys") else ()
                out.add(row["path"] if "path" in keys else row[1])
                blob = row["parents"] if "parents" in keys else None
                if blob:
                    try:
                        out.update(str(p) for p in json.loads(blob))
                    except ValueError:
                        pass
        except Exception:
            pass
    return {p for p in out if p}

def _refuse_evidence_write(session, dest, extra=()):
    """Refuse `dest` as somewhere to write if it is an evidence file, a
    segment of one, or lies inside an evidence folder. Paths are compared
    after resolving links, so a symlink or a ../ route to the evidence is
    refused too. `extra` adds paths about to become evidence."""
    target = _real(dest)
    if target is None:
        return
    resolved = list(_resolved_evidence(session))
    for ev in extra or ():
        real = _real(ev)
        if real is not None:
            resolved.append((ev, real, os.path.isdir(real)))
    for ev, real, is_dir in resolved:
        if target == real or (is_dir and _within(real, target)):
            raise EvidenceWriteRefused(
                _t("server.evidence_write_refused") % (dest, ev))

def _default_export_dir(session):
    """Where an export goes when the examiner names no folder: the case's
    own exports folder. Beside the evidence would write to the evidence
    media, which a write blocker or read-only mount refuses and which
    should not change anyway."""
    case = getattr(session, "case", None)
    if case is not None and getattr(case, "path", None):
        return os.path.join(case.path, "exports")
    return os.path.join(os.path.dirname(session.path), "strata-export")

def _resolved_evidence(session):
    """(path, resolved path, is a folder) for each evidence path, kept on
    the session until what is open or recorded changes, so a folder export
    of many files does not resolve every segment once per file."""
    if session is None:
        return []
    case = getattr(session, "case", None)
    rows = None
    db = getattr(case, "db", None)
    if db is not None:
        try:
            rows = db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        except Exception:
            rows = None
    key = (tuple(sorted(getattr(session, "items", {}) or {})), id(case),
           rows, len(getattr(session, "seen_evidence", None) or ()))
    memo = getattr(session, "_evidence_memo", None)
    if memo is not None and memo[0] == key:
        return memo[1]
    out = []
    for ev in _evidence_paths(session):
        real = _real(ev)
        if real is not None:
            out.append((ev, real, os.path.isdir(real)))
    try:
        session._evidence_memo = (key, out)
    except AttributeError:
        pass
    return out

class LogReader:
    """A file read a piece at a time, so a sweep over big event logs holds a
    chunk of one and not the whole file."""

    def __init__(self, fs, entry):
        self.fs = fs
        self.entry = entry
        self.size = int(entry.get("size") or 0)

    def read_at(self, offset, length):
        length = min(length, self.size - offset)
        if offset < 0 or length <= 0:
            return b""
        ranged = getattr(self.fs, "read_range", None)
        if ranged is not None:
            return ranged(self.entry, offset, length)
        return self.fs.read_file(self.entry, offset + length)[
            offset:offset + length]

class FileRegion:

    def __init__(self, fs, entry, size, stream="", cache=None):
        self.fs = fs
        self.entry = entry
        self.stream = stream
        self.size = int(size or 0)
        self._cache = cache if cache is not None else {}

    def _key(self):
        e = self.entry
        return (id(self.fs), str(node_key(e)),
                e.get("path") or e.get("name") or "", self.stream)

    WHOLE_MAX = 64 << 20

    def _content(self):
        key = self._key()
        got = self._cache.get(key)
        if got is None:
            try:
                got = self.fs.read_file(self.entry, stream=self.stream) \
                    if self.stream else self.fs.read_file(self.entry)
            except TypeError:
                got = self.fs.read_file(self.entry)
            got = got or b""
            self._cache.clear()
            self._cache[key] = got
        return got

    def read_at(self, off, length):
        if off < 0 or length <= 0 or off >= self.size:
            return b""
        length = min(length, self.size - off)

        ranged = getattr(self.fs, "read_range", None)
        if ranged is not None:
            try:
                return ranged(self.entry, off, length, self.stream) \
                    if self.stream else ranged(self.entry, off, length)
            except TypeError:
                pass

        if self.size <= self.WHOLE_MAX:
            data = self._content()
            return data[off:off + length] if off < len(data) else b""

        try:
            data = self.fs.read_file(self.entry, max_bytes=off + length,
                                     stream=self.stream) \
                if self.stream else \
                self.fs.read_file(self.entry, max_bytes=off + length)
        except TypeError:
            data = self.fs.read_file(self.entry)
        return data[off:off + length] if off < len(data) else b""

def _ident_for_ui(ident, layout=None):
    """memvirt.identify() output with addresses as hex text (JavaScript
    numbers lose precision above 2^53, and kernel addresses are 64-bit),
    and whether the kernel's structure layout is available: Strata reads a
    Windows kernel's structures only from its exact build's symbols."""
    out = dict(ident)
    out.pop("kernels", None)
    k = out.get("kernel")
    if k:
        k = dict(k)
        k["base"] = "0x%X" % k["base"]
        out["kernel"] = k
        if isinstance(layout, dict):
            out["layout"] = {"available": True, "source": layout["source"],
                             "key": layout["key"],
                             "file": layout.get("file"),
                             "structures": len(layout["types"])}
        else:
            out["layout"] = {"available": False,
                             "error": layout or None}
    return out


def _find_memory_layout(ev, case):
    """The kernel's structure layout for this evidence, once: Strata's own
    table first, then one the examiner supplied earlier in this case."""
    kernel = (ev.memory_ident or {}).get("kernel")
    if ev.memory_layout is not None or not kernel:
        return
    try:
        ev.memory_layout = kernelsyms_mod.lookup(kernel)
    except kernelsyms_mod.KernelTableError as exc:
        ev.memory_layout = exc.message
    if not isinstance(ev.memory_layout, dict) and case is not None:
        kept = case.memory_layout(kernel["symbol_key"])
        if kept is not None:
            ev.memory_layout = kept
    if isinstance(ev.memory_layout, dict):
        # Windows 10+ entries for pages not in memory carry the kernel's
        # invalid-entry mask; every reader of this image needs it.
        # Hibernation files: kernel entries converted on the way down, and
        # standby pages left out (read from page files the examiner adds).
        from . import memvirt as memvirt_mod
        memvirt_mod.attach_layout(ev.image, ev.memory_ident, ev.memory_layout)


def _pagefile_candidates(s, cur, progress=None):
    """Page files the memory image itself carries (an AFF4 volume the
    imager wrote them into, with the number it recorded) and those the
    case's other exhibits hold: [{evidence_id, part, exhibit, path, size,
    _reader}], part None for an exhibit that is itself a page file. Only
    NTFS volumes' root folders are looked in, where Windows keeps
    pagefile.sys."""
    out = []
    # Page files the memory imager captured into the same AFF4 volume.
    for pf in getattr(cur.image, "pagefiles", None) or []:
        out.append({"evidence_id": cur.evidence_id,
                    "part": "aff4:" + pf["urn"], "exhibit": cur.label,
                    "path": pf["name"], "size": pf["size"],
                    "number": pf["number"] if pf["number"] is not None
                    and 0 <= pf["number"] < 16 else 0,
                    "_reader": pf["stream"]})
    items = [ev for ev in list(s.items.values()) if ev is not cur]
    for n, ev in enumerate(items):
        if progress:
            progress(n / max(1, len(items)))
        if getattr(ev.image, "memory", False):
            continue
        if os.path.basename(ev.path).lower() == "pagefile.sys":
            out.append({"evidence_id": ev.evidence_id, "part": None,
                        "exhibit": ev.label, "path": ev.path,
                        "size": ev.image.size, "_reader": ev.image})
            continue
        for p in ev.volumes.get("partitions", []):
            if p.get("detected") != "NTFS":
                continue
            try:
                fs = s.fs(p["offset"], ev=ev)
                root = fs.listdir(fs.root_node)
            except Exception:
                continue
            for e in root:
                if e.get("is_dir") or \
                        (e.get("name") or "").lower() != "pagefile.sys":
                    continue
                out.append({"evidence_id": ev.evidence_id,
                            "part": p["offset"], "exhibit": ev.label,
                            "path": "%s%s" % (p.get("slot", ""), e["path"]),
                            "size": e.get("size") or 0,
                            "_reader": _FsFileReader(fs, e)})
    if progress:
        progress(1.0)
    return out


class _FsFileReader:
    """read_at/size over one file in a filesystem, for the page file."""

    def __init__(self, fs, entry):
        self.fs, self.entry = fs, entry
        self.size = entry.get("size") or 0

    def read_at(self, offset, n):
        if offset >= self.size:
            return b""
        return self.fs.read_range(self.entry, offset,
                                  min(n, self.size - offset))


def _pagefile_state(cur, layout, found):
    from . import memvirt as memvirt_mod
    why = memvirt_mod.PageFiles({}, layout, memvirt_mod.invalid_pte_mask(
        cur.image, cur.memory_ident, layout)).why_not if layout else \
        _t("server.memory.no_layout")
    return {"candidates": [{k: v for k, v in c.items()
                            if not k.startswith("_")} for c in found],
            "used": getattr(cur, "pagefiles_used", None) or [],
            "unavailable": why}


class Evidence:

    def __init__(self, path, evidence_id, image=None):
        self.path = path
        self.evidence_id = evidence_id
        self.image = image or open_image(path)
        self.volumes = volume_mod.scan(self.image)
        self.label = getattr(self.image, "label", None) or os.path.basename(path)
        self.fs_cache = {}
        self.snapshot_cache = {}
        self.vss_stores = {}
        self._structures = None
        self.index_tasks = {}
        self.hive_cache = {}
        self.unlocked = {}
        self.vault_cache = {}
        self.reader_cache = {}
        self.tz_candidates = []
        self.tz_scanned = False
        self.usn = {}                          # by volume, as is logfile
        self.readings = {}                     # (part, kind) -> Reading
        self.registry = None                   # once read, its hives
        self.logfile = {}
        self.file_bytes = {}
        self.memory_ident = None
        self.memory_layout = None
        self.memory_procs = None
        self.memory_store = None
        self.memory_mods = None

    def regrow(self, places):
        """List the volumes at `places` too, which a search found. Returns
        how many of them are new."""
        if not places:
            return 0
        return volume_mod.grow(self.volumes, volume_mod.scan(
            self.image, places))

    def brief(self):
        return {
            "evidence_id": self.evidence_id, "path": self.path,
            "label": self.label,
            "format": self.image.info().get("format"),
            "size": self.image.size,
            "partitions": len(self.volumes.get("partitions") or []),
            "volumes": self.volumes,
            "unlocked": sorted(self.unlocked),
        }

REGISTRY = None

class Session:

    _PER_EVIDENCE = (
        "image", "path", "volumes", "fs_cache", "snapshot_cache",
        "index_tasks", "hive_cache",
        "unlocked", "vault_cache", "reader_cache", "tz_candidates",
        "tz_scanned", "evidence_id", "_structures", "usn", "logfile",
        "file_bytes", "memory_ident", "memory_layout", "memory_procs",
        "memory_mods", "memory_store",
    )

    def __init__(self):
        self.case = None
        self._pins = threading.local()
        self.items = {}
        self.active_id = None
        self.tasks = {}
        self.lock = threading.Lock()
        self.fs_lock = threading.Lock()
        self._timeline_tmp = None
        # AES keys found in this case's memory images: held here for the
        # session only, never written to the case, its log or an export.
        self.memory_keys = []
        self.damaged = {}           # see note_damage()

    @property
    def active_id(self):
        """The exhibit being worked on. A request and a task keep the one
        they were started with: the examiner can choose another exhibit
        before they end, and what they find is not that one's."""
        pins = self.__dict__.get("_pins")
        if pins is not None and hasattr(pins, "exhibit"):
            return pins.exhibit
        return self.__dict__.get("_active_id")

    @active_id.setter
    def active_id(self, value):
        self.__dict__["_active_id"] = value
        if hasattr(self._pins, "exhibit"):
            self._pins.exhibit = value

    def pin(self, exhibit=None):
        """Keep this thread on `exhibit`, or on the one now chosen where none
        is named. One that is named and not open stays unanswered: the answer
        would be of another exhibit."""
        try:
            exhibit = int(exhibit)
        except (TypeError, ValueError):
            exhibit = None
        self._pins.missing = exhibit is not None and exhibit not in self.items
        self._pins.exhibit = exhibit if exhibit in self.items \
            else self.__dict__.get("_active_id")

    @property
    def pinned_elsewhere(self):
        return getattr(self._pins, "missing", False)

    @property
    def current(self):
        return self.items.get(self.active_id)

    @property
    def read_only(self):
        return READ_ONLY

    def __getattr__(self, name):
        if name in Session._PER_EVIDENCE:
            cur = self.__dict__.get("items", {}).get(self.active_id)
            if cur is None:
                return {} if name in ("fs_cache", "snapshot_cache") else None
            return getattr(cur, name)
        raise AttributeError(name)

    def __setattr__(self, name, value):
        if name in Session._PER_EVIDENCE and self.__dict__.get("items"):
            cur = self.items.get(self.active_id)
            if cur is not None:
                setattr(cur, name, value)
                return
        object.__setattr__(self, name, value)

    def timeline_path(self, key, create=False):
        base = self.case.cache_dir(create=create) if self.case else None
        if not base:
            if self._timeline_tmp is None and create:
                self._timeline_tmp = tempfile.mkdtemp(prefix="strata-timeline-")
            base = self._timeline_tmp
        if not base:
            return None
        return os.path.join(base, "timeline-%s.sqlite" % key)

    def drop_timelines(self, evidence_id, tagged=False):
        probe = self.timeline_path("x")
        if not probe:
            return []
        base = os.path.dirname(probe)
        keys = r"ev%d-p\d+" % int(evidence_id)
        if tagged:
            keys += "|tagged"
        pattern = re.compile(r"^timeline-(%s)\.sqlite(-wal|-shm|-journal)?$"
                             % keys)
        try:
            names = os.listdir(base)
        except OSError:
            return []
        return [name for name in sorted(names)
                if pattern.match(name) and _remove(os.path.join(base, name))]

    def sweep_cache(self):
        if self.case is None or READ_ONLY:
            return []
        base = self.case.cache_dir()
        try:
            names = os.listdir(base)
        except OSError:
            return []
        rows = self.case.db.execute("SELECT id, path FROM evidence").fetchall()
        ids = {int(r["id"]) for r in rows}
        owners = tuple(treecache_mod.prefix_for(r["path"]) for r in rows)
        orphans = []
        for name in sorted(names):
            m = _TIMELINE_FILE.match(name)
            if m and int(m.group(1)) not in ids:
                orphans.append(name)
            elif (name.startswith(treecache_mod.PREFIX)
                  and not name.startswith(owners)):
                orphans.append(name)
        gone, freed = [], 0
        for name in orphans:
            p = os.path.join(base, name)
            try:
                size = os.path.getsize(p)
            except OSError:
                size = 0
            if _remove(p):
                gone.append(name)
                freed += size
        if gone:
            self.case.log("cache.swept", {"removed": gone,
                                          "freed_bytes": freed})
            self.case.db.commit()
        return gone

    def _drop_items(self):
        """Let go of every exhibit. A RAID set holds its members open, and
        nothing else does, so they are closed here."""
        for item in list(self.items.values()):
            if isinstance(item.image, raid_mod.RaidImage):
                item.image.close()
        self.items = {}

    def evidence(self, which=None):
        if which in (None, ""):
            return self.current
        try:
            return self.items.get(int(which))
        except (TypeError, ValueError):
            return None

    def _use_case(self, case_path, examiner=None, name=None):
        old = getattr(self, "case", None)
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        _refuse_evidence_write(self, case_path)
        self.memory_keys, self.damaged = [], {}
        self.case = Case(case_path, name=name, examiner=examiner)
        self.case.exhibit = lambda: self.active_id
        try:
            self.sweep_cache()
        except Exception:
            pass
        try:
            recents_mod.note(self.case.examiner, self.case.path,
                             self.case.get("name"))
        except Exception:
            pass
        return self.case

    def running_tasks(self):
        return [t for t in self.tasks.values() if t.get("state") == "running"]

    def index_updating(self):
        return any(t.get("name") == "index-relocate"
                   for t in self.running_tasks())

    def new_case(self, case_path, name=None, examiner=None):
        self._use_case(case_path, examiner, name=name)
        self._drop_items()
        self.active_id = None
        return self.state()

    def close_case(self):
        case = getattr(self, "case", None)
        if case is None:
            return {"closed": False, "error": _t("server.export.case_open")}
        path = case.path
        try:
            case.log("case.close", {"path": path, "exhibits": len(self.items)})
            case.db.commit()
        except Exception:
            pass
        try:
            case.close()
        except Exception:
            pass
        self.case = None
        self.memory_keys, self.damaged = [], {}
        self._drop_items()
        self.active_id = None
        self.tasks = {}
        if REGISTRY is not None:
            REGISTRY.release_images()
        out = self.state()
        out["closed"] = True
        out["closed_case"] = path
        return out

    def open(self, path, case_path=None, examiner=None, add=False,
             logical=False, raid=None, password=None):
        if path:
            # "/evidence/folder/" and "/evidence/folder" are one exhibit; a
            # trailing separator would also put the default case folder and
            # exports inside the evidence folder.
            path = os.path.abspath(path)
        if path and raid is None and not logical:
            # Chosen by the property list inside it, a sparse bundle is
            # still the folder.
            path = sparse_mod.bundle_of(path) or path
        if raid is not None:
            # A RAID set is assembled from its members for this exhibit
            # alone, so it is not shared between sessions as a file is; its
            # name is an identifier derived from the definition, not a path.
            img = raid_mod.RaidImage(raid)
            try:
                return self._open(img.path, img, case_path, examiner, add,
                                  definition=img.definition)
            except BaseException:
                img.close()
                raise
        if REGISTRY is not None:
            img = REGISTRY.image(path, logical=logical, password=password)
        else:
            img = logical_mod.open_logical(path) if logical \
                else open_image(path, password)
        try:
            return self._open(path, img, case_path, examiner, add)
        finally:
            if REGISTRY is not None:
                REGISTRY.done_opening(path, logical=logical)

    def _open(self, path, img, case_path, examiner, add, definition=None):
        if not add or self.case is None:
            case_path = case_path or os.path.splitext(path)[0] + ".strata"
            _refuse_evidence_write(self, case_path,
                                   extra=[path] + list(
                                       getattr(img, "segment_paths", None)
                                       or []))
            if self.case is None or (case_path and
                                     os.path.abspath(case_path) !=
                                     os.path.abspath(self.case.path)):
                self._use_case(case_path, examiner)
            if not add:
                self._drop_items()
                self.active_id = None
        # A differencing disk reads through its parents; which files those
        # were is part of what the exhibit is.
        parents_of = getattr(img, "parent_paths", None)
        parents = parents_of() if callable(parents_of) else []
        ev_id = self.case.add_evidence(path, img.info(), parents=parents,
                                       label=getattr(img, "label", None),
                                       definition=definition)
        item = Evidence(path, ev_id, image=img)
        item.label = self.case.evidence_label(ev_id) or item.label
        again = self.items.get(ev_id)
        if again is not None and again.image is not img \
                and isinstance(again.image, raid_mod.RaidImage):
            # The same set opened twice: the earlier assembly is replaced.
            again.image.close()
        item.regrow(self._found_store(item)[0]())
        self.items[ev_id] = item
        self.active_id = ev_id
        # Remembered after the exhibit is closed: its segments and parents
        # stay evidence for every later export in this session.
        seen = getattr(self, "seen_evidence", None)
        if seen is None:
            seen = self.seen_evidence = set()
        seen.update(_evidence_paths(self))
        self.case.log("evidence.open", {"path": path, "evidence_id": ev_id,
                                        "alongside": len(self.items) - 1,
                                        "parents": parents or None,
                                        "decrypted": img.info().get(
                                            "encryption"),
                                        "tool": version_mod.label()})
        if self.case is not None:
            try:
                found = volume_mod.identities(img, item.volumes)
                self.case.register_volumes(ev_id, found)
                # An exhibit that is still at hand keeps its tags: only what a
                # new image replaces hands them on.
                kept = {row["id"] for row in self.case.summary()["evidence"]
                        if row["id"] in self.items
                        or os.path.exists(row["path"])}
                self.case.reassociate_tags(
                    ev_id, found,
                    skip=self.case.related_evidence(path, parents) | kept)
            except Exception as exc:
                # Identity extraction or remap errors must never turn an
                # open into a failure; the audit chain records the miss.
                self.case.log("tags.reassociation_failed",
                              {"evidence_id": ev_id, "error": str(exc)})
        return self.state()

    def open_case(self, case_path, examiner=None):
        self._use_case(case_path, examiner)
        self._drop_items()
        self.active_id = None
        self.case.log("case.open", {"path": case_path, "evidence": 0,
                                    "tool": version_mod.label(),
                                    "note": _t("server.opened_evidence")})
        return self.state()

    def close(self, ev_id):
        item = self.items.pop(int(ev_id), None)
        if item is None:
            return False
        if int(ev_id) in (self.active_id, self._active_id):
            self.active_id = next(iter(self.items), None)
        self.case.log("evidence.close", {"evidence_id": int(ev_id),
                                         "path": item.path})
        if isinstance(item.image, raid_mod.RaidImage):
            item.image.close()
        return True

    def state(self):
        cur = self.current
        if cur is None:
            return {"open": False,
                    "case": self.case.summary() if self.case else None,
                    "read_only": self.read_only}
        return {
            "open": True, "path": cur.path,
            "image": cur.image.info(),
            "volumes": cur.volumes,
            "case": self.case.summary() if self.case else None,
            "case_path": getattr(self.case, "path", None) if self.case else None,
            "evidence_id": cur.evidence_id,
            "evidence": [i.brief() for i in self.items.values()],
            "active_id": self.active_id,
            "index_reset": bool(getattr(self.case, "index_reset", False)),
            "index_pending": int(getattr(self.case, "index_pending", 0) or 0),
            "read_only": self.read_only,
        }

    def reader(self, offset, size, slot="?", ev=None):
        ev = ev or self.current
        if ev is None:
            return None
        vault = ev.unlocked.get(offset)
        if vault is None:
            v = self.vault(offset, ev=ev)
            if v is None or not getattr(v, "unlocked", False):
                return None
            vault = v
        if getattr(vault, "filesystem", None) is not None:
            return None         # APFS: no decrypted device under the FS
        got = ev.reader_cache.get(offset)
        if got is None:
            # A LUKS payload starts after its header, so it is shorter than
            # the partition it is in.
            got = DecryptedReader(
                vault, min(size, getattr(vault, "plaintext_size", size)),
                slot)
            ev.reader_cache[offset] = got
        return got

    def region(self, offset, size=None, ev=None):
        ev = ev or self.current
        if offset is None and size is None:
            return ev.image
        for p in ev.volumes["partitions"]:
            if p["offset"] == offset:
                dec = self.reader(offset, p["size"], p["slot"], ev=ev)
                if dec is not None:
                    return dec
                if offset == 0 and size is None:
                    break
                return volume_mod.region(ev.image, ev.volumes, p)
        if offset == 0 and size is None:
            return ev.image
        return OffsetReader(ev.image, offset, size or (ev.image.size - offset))

    def hive(self, offset, entry, ev=None, snap=None):
        ev = ev or self.current
        if entry.get("memory_hive"):
            return self._memory_hive(entry["memory_hive"], ev)
        key = (offset, node_key(entry), entry.get("name"), snap)
        if key in ev.hive_cache:
            return ev.hive_cache[key]
        fs = self.fs_at(offset, snap=snap, ev=ev)
        data = fs.read_file(entry, MAX_HIVE)
        data, replay = self._replay(fs, entry, data)
        h = registry_mod.open_hive(data, entry.get("path") or entry.get("name", ""))
        if h is not None:
            h.replay = replay
        ev.hive_cache[key] = h
        return h

    def _memory_hive(self, cmhive, ev):
        """A registry hive as the kernel held it in a memory image, by the
        address of its hive object: rebuilt from the captured memory,
        with pages not captured marked so no cell on them is read."""
        key = ("memory", cmhive)
        if key in ev.hive_cache:
            return ev.hive_cache[key]
        if not getattr(ev.image, "memory", False):
            return None
        from . import memproc as memproc_mod
        from . import memreg as memreg_mod
        from . import memvirt as memvirt_mod
        if ev.memory_ident is None:
            ev.memory_ident = memvirt_mod.identify(ev.image)
        _find_memory_layout(ev, self.case)
        layout = ev.memory_layout
        if not isinstance(layout, dict):
            return None
        try:
            out = memreg_mod.read_hive(ev.image, ev.memory_ident, layout,
                                       cmhive)
        except memproc_mod.ProcessListError:
            return None
        h = registry_mod.Hive(out["data"], "memory hive " + cmhive,
                              root_offset=out["root_cell"],
                              root_source=out.get("root_source"),
                              missing=out["missing"],
                              volatile=out["volatile"],
                              volatile_missing=out["volatile_missing"])
        if not h.valid:
            h = None
        elif out["missing"]:
            h.findings.append(
                "%d of %d 4 KB pages of this hive were not in the captured "
                "memory; keys and values on them are not shown."
                % (len(out["missing"]), out["stable_size"] // 0x1000))
        if h is not None:
            h.replay = None
        ev.hive_cache[key] = h
        return h

    def _replay(self, fs, entry, data):
        seqs = reglog_mod.hive_sequences(data)
        if seqs is None or seqs[0] == seqs[1]:
            return data, None

        logs = []
        for sib in _beside(fs, entry, (".log1", ".log2")):
            try:
                logs.append(fs.read_file(sib, MAX_HIVE))
            except Exception:
                pass
        try:
            new, report = reglog_mod.recover(data, logs)
        except Exception as exc:
            return data, {"dirty": True, "recovered": False,
                          "findings": ["The transaction logs could not be "
                                       "read (%s); the hive is shown as it "
                                       "stands." % exc]}
        report["summary"] = reglog_mod.summarise(report)
        return (new or data), report

    def _found_store(self, ev):
        """(read, write) of where a search of an exhibit's unpartitioned
        space found volumes. Kept with the case's caches."""
        cache = self.case.cache_dir(create=True) if self.case else None
        parents_of = getattr(ev.image, "parent_paths", None)
        want = treecache_mod.stamp(
            getattr(ev.image, "stamp_path", None) or ev.path, 0,
            parents=parents_of() if callable(parents_of) else (),
            extra=getattr(ev.image, "stamp_extra", ""))
        if not cache or not want:
            return (lambda: None), (lambda found: None)
        path = os.path.splitext(treecache_mod.path_for(
            cache, ev.path, 0))[0] + "-volumes.json"

        def read():
            kept = treecache_mod.load_lost(path, want)
            return None if kept is None else [at for at, _n in kept]
        return read, lambda found: treecache_mod.save_lost(
            path, [(at, 0) for at in found], want)

    def search_volumes(self, ev, progress):
        """Read all of the space outside an exhibit's partitions for volumes,
        and list those it finds."""
        spans = volume_mod.unclaimed(ev.volumes)
        known = [p["offset"] for p in ev.volumes["partitions"]
                 if p.get("lost")]
        places = leftover_mod.search(ev.image, spans, progress)
        with self.lock:
            new = ev.regrow(sorted(set(places + known)))
        self._found_store(ev)[1](sorted(set(places + known)))
        size = sum(hi - lo for lo, hi in spans)
        self.case.log("volumes.search", {
            "evidence_id": ev.evidence_id, "searched_bytes": size,
            "found": new})
        return {"volumes": ev.volumes, "found": new, "searched": size,
                "evidence_id": ev.evidence_id}

    def ensure_index(self, offset, fs, ev=None):
        ev = ev or self.current
        with self.lock:
            task = ev.index_tasks.get(offset)
            if task and task["state"] in ("running", "done"):
                return task

            if hasattr(fs, "find_lost"):
                def look(progress):
                    return {"folders": len(fs.find_lost(progress))}

                fs.lost_pending = True
                task = self.start_task(
                    "lost-folders", look,
                    label=fs.lost_label,
                    detail=fs.lost_detail)
                ev.index_tasks[offset] = task
                return task

            def build(progress):
                nodes, _ = fs.build_tree(progress=progress)
                return {"records": len(nodes)}

            task = self.start_task("mft-index", build,
                                   label="Indexing the master file table",
                                   detail="One pass over every MFT record.")
            ev.index_tasks[offset] = task
            return task

    def structures(self, ev=None):
        ev = ev or self.current
        if ev._structures is None:
            ev._structures = structure_mod.map_image(ev.image, ev.volumes)
        return ev._structures

    def fs(self, offset, ev=None, snap=None):
        ev = ev or self.current
        if ev is None:
            raise ValueError(_t("server.evidence_open"))
        if snap:
            base = ev.fs_cache.get(("snap", offset, snap))
            if base is not None:
                return base
            live = self.fs(offset, ev=ev)
            if not isinstance(live, apfs_mod.ApfsVolume):
                raise ValueError("Snapshots are only available on APFS "
                                 "volumes.")
            sv = live.snapshot_volume(snap)
            ev.fs_cache[("snap", offset, snap)] = sv
            return sv
        made = getattr(ev.image, "filesystem", None)
        if made is not None:
            ev.fs_cache[offset] = made
            return made
        hit = ev.fs_cache.get(offset)
        if hit is not None:
            return hit
        with self.fs_lock:
            hit = ev.fs_cache.get(offset)
            if hit is not None:
                return hit
            part = None
            for p in ev.volumes["partitions"]:
                if p["offset"] == offset:
                    part = p
                    break
            size = part["size"] if part else ev.image.size - offset
            own = getattr(self.vault(offset, ev=ev), "filesystem", None) \
                if part else None
            if own is not None:
                # Encrypted APFS decrypts inside the filesystem. While it is
                # locked it lists nothing, and every reader of it has to say
                # so and not that there is nothing on it. A ZFS pool can have
                # parts that are open.
                if own.locked and isinstance(own, apfs_mod.ApfsVolume):
                    raise ntfs_mod.EncryptedVolume("APFS", own.locked_note())
                if not own.locked:
                    self._attach_tree_cache(own, ev, offset)
                ev.fs_cache[offset] = own
                return own
            dec = self.reader(offset, size, part["slot"] if part else "?",
                              ev=ev)
            src = dec if dec is not None else (
                volume_mod.region(ev.image, ev.volumes, part) if part else
                OffsetReader(ev.image, offset, size))
            if REGISTRY is not None:
                fs = REGISTRY.shared("fs", ev.path, offset,
                                     lambda: ntfs_mod.open_fs(src))
            else:
                fs = ntfs_mod.open_fs(src)
            self._attach_tree_cache(fs, ev, offset)
            ev.fs_cache[offset] = fs
            return fs

    def snapshot_fs(self, offset, snap_index, ev=None):
        """Filesystem over a shadow copy: an NtfsFS reading a SnapshotReader
        wrapped around the base region. Cached per (offset, snap_index)."""
        ev = ev or self.current
        if ev is None:
            raise ValueError(_t("server.evidence_open"))
        key = (offset, snap_index)
        hit = ev.snapshot_cache.get(key)
        if hit is not None:
            return hit
        with self.fs_lock:
            hit = ev.snapshot_cache.get(key)
            if hit is not None:
                return hit
            region = self.region(offset, ev=ev)
            overlay = vss_mod.open_snapshot(
                region, snap_index,
                cache=ev.vss_stores.setdefault(offset, {}))
            fs = ntfs_mod.open_fs(overlay)
            # Snapshot trees must not reuse the base volume's persisted tree
            # cache: pass snap_index through as its own filename component
            # (path_for/stamp), not folded into the offset arithmetically --
            # a pseudo-offset computed from a real one can still collide
            # with a genuine partition offset elsewhere on the same image.
            self._attach_tree_cache(fs, ev, offset, snap=snap_index)
            ev.snapshot_cache[key] = fs
            return fs

    def snapshot_label(self, offset, snap):
        """What to call a snapshot where something kept in the case is of a
        file in it: its own name (APFS), or when it was made (Windows)."""
        try:
            index = int(snap)
        except (TypeError, ValueError):
            return snap
        found = vss_mod.snapshots(self.region(offset))["snapshots"]
        made = found[index].get("created_at") \
            if 0 <= index < len(found) else None
        return _t("server.snapshot.shadow", made or index)

    def fs_at(self, offset, snap=None, ev=None):
        """The base filesystem, or a snapshot of it -- VSS snapshots are
        addressed by their numeric index (snapshot_fs), APFS snapshots by
        their name (fs's own snap=); both features share the same `snap`
        query param, so a value that parses as an integer is a VSS index
        and anything else is taken as an APFS snapshot name."""
        if snap in (None, ""):
            return self.fs(offset, ev=ev)
        try:
            snap_index = int(snap)
        except (TypeError, ValueError):
            return self.fs(offset, ev=ev, snap=snap)
        return self.snapshot_fs(offset, snap_index, ev=ev)

    def _attach_tree_cache(self, fs, ev, offset, snap=None):
        slot = next((n for n in ("tree_store", "lost_store")
                     if hasattr(fs, n)), None)
        if slot is None or getattr(fs, slot) is not None \
                or self.case is None:
            return
        cache = self.case.cache_dir(create=True)
        if not cache:
            return
        path = treecache_mod.path_for(cache, ev.path, offset, snap=snap)
        parents_of = getattr(ev.image, "parent_paths", None)
        parents = parents_of() if callable(parents_of) else ()
        # A RAID set is not a file: its listing is stamped by its first
        # member, the others, and how they were put together.
        base = getattr(ev.image, "stamp_path", None)
        if base:
            parents = [p for p in parents if p != base]
        want = treecache_mod.stamp(
            base or ev.path, offset, snap=snap, parents=parents,
            # An earlier version kept a listing of the same volume without
            # the changes that are only in its log.
            extra=getattr(ev.image, "stamp_extra", "")
            + (" log" if getattr(fs, "disk", fs) is not
               getattr(fs, "source", fs) else ""))
        if slot == "lost_store":
            path = os.path.splitext(path)[0] + "-lost.json"
            fs.lost_store = (lambda: treecache_mod.load_lost(path, want),
                             lambda found: treecache_mod.save_lost(
                                 path, found, want))
            return
        fs.tree_store = (lambda: treecache_mod.load(path, want, fs.damage),
                         lambda tree: treecache_mod.save(path, tree, want,
                                                         fs.damage))

    def vault(self, offset, ev=None):
        ev = ev or self.current
        if offset in ev.vault_cache:
            return ev.vault_cache[offset]
        part = next((p for p in ev.volumes["partitions"]
                     if p["offset"] == offset), None)
        if part is None:
            return None
        size = part["size"]

        def build():
            src = volume_mod.region(ev.image, ev.volumes, part)
            head = src.read_at(0, 4096)
            if bitlocker_mod.looks_like_bitlocker(head):
                return bitlocker_mod.BitLocker(src, size)
            if luks_mod.looks_like_luks(head):
                return luks_mod.Luks(src, size)
            if filevault_mod.looks_like_corestorage(head):
                cs = filevault_mod.CoreStorage(src, size)
                if cs.valid and cs.encrypted and cs.context is None:
                    _find_wipekey(self, ev, offset, cs)
                return cs
            if head[32:36] == b"NXSB":
                return apfs_mod.open_vault(src, size)
            if part.get("detected") == "ZFS":
                return zfs_mod.open_vault(src, size)
            return None

        v = (REGISTRY.shared("vault", ev.path, offset, build)
             if REGISTRY is not None else build())
        ev.vault_cache[offset] = v
        if v is not None and getattr(v, "unlocked", False):
            ev.unlocked[offset] = v
            self._note_unlock(offset, v, ev)
            self.open_lvm(offset, ev)
        return v

    def close_volume(self, offset):
        """Forget an unlocked volume, and the volumes inside it."""
        ev = self.current
        others = self._close_inside(offset, ev) if ev is not None else ()
        if ev is not None:
            volume_mod.locked(ev.volumes, offset)
        for cache in (self.unlocked, self.vault_cache, self.fs_cache,
                      self.reader_cache):
            cache.pop(offset, None)
        self._structures = None
        for at in others:               # what they hold without this one
            if at in ev.unlocked:
                self.open_lvm(at, ev)

    def _close_inside(self, offset, ev):
        """Forget the volumes inside an unlocked one. Returns the other
        unlocked volumes that some of them were also in."""
        layout, others = ev.volumes, set()
        inner = volume_mod.holds(layout, offset)
        for p in inner:
            others.update(p.get("across") or ())
        for p in inner:
            at = p["offset"]
            self.close_volume(at)
            layout.regions.pop(at, None)
            layout.over.pop(at, None)
            if REGISTRY is not None:
                REGISTRY.drop_shared("fs", ev.path, at)
                REGISTRY.drop_shared("vault", ev.path, at)
        gone = {id(p) for p in inner}
        was = {at: layout.locked.pop(at) for at in others | {offset}
               if at in layout.locked}
        layout["partitions"] = [was.get(p["offset"], p)
                                for p in layout["partitions"]
                                if id(p) not in gone]
        for at in others | {offset}:
            for back in together_mod.put_back(layout, at):
                self._forget(back, ev)
        return sorted(others - {offset})

    def _forget(self, offset, ev):
        """Drop what was read through a volume that is now read another
        way."""
        for cache in (self.fs_cache, self.reader_cache, self.vault_cache):
            cache.pop(offset, None)
        if REGISTRY is not None:
            REGISTRY.drop_shared("fs", ev.path, offset)
            REGISTRY.drop_shared("vault", ev.path, offset)

    def open_lvm(self, offset, ev):
        """List the logical volumes on an LVM2 physical volume inside a
        partition that has just been unlocked, which is how Linux's
        installers encrypt a system. Where it is one of several unlocked
        volumes that hold something together, that is listed."""
        volume_mod.unlocked(ev.volumes, offset, ev.unlocked[offset])
        part = next((p for p in ev.volumes["partitions"]
                     if p["offset"] == offset), None)
        src = part and self.reader(offset, part["size"], part["slot"], ev=ev)
        if not src or volume_mod.holds(ev.volumes, offset):
            return False
        try:
            shared = self._together(offset, ev)
            if shared is not None:
                return shared
            volume_mod.note_inside(ev.volumes, offset, src)
            return volume_mod.open_lvm(
                src, ev.volumes, part,
                getattr(ev.unlocked[offset], "payload_offset", 0))
        except (ValueError, OSError, struct.error) as exc:
            ev.volumes.setdefault("findings", []).append(
                "The LVM2 volumes inside %s could not be listed: %s" % (
                    part["slot"], exc))
            return False

    def _together(self, offset, ev):
        """List what the volume at `offset` holds together with others that
        are unlocked or were never encrypted; None if there is nothing like
        that."""
        def inner(at):
            p = next((p for p in ev.volumes["partitions"]
                      if p["offset"] == at), None)
            got = p and self.reader(at, p["size"], p["slot"], ev=ev)
            return together_mod.Inner(ev.volumes, p, got) if got else None

        new = inner(offset)
        if new is None or new.group is None:
            return None
        def members():
            return together_mod.of_one_group(
                [i for i in map(inner, sorted(ev.unlocked)) if i] +
                together_mod.not_encrypted(ev.volumes), new)

        found = members()
        if not found:
            return together_mod.say_alone(ev.volumes, new) or None
        for one in found:
            self._close_inside(one.offset, ev)
        for one in found:
            if not one.encrypted:
                for p in together_mod.listed_from(ev.volumes, one):
                    self.close_volume(p["offset"])
                    self._forget(p["offset"], ev)
        found = sorted(members(), key=lambda i: i.offset)
        return together_mod.open_all(ev.volumes, found)

    def _note_unlock(self, offset, vault, ev):
        if self.case is None:
            return
        seen = getattr(ev, "unlock_noted", None)
        if seen is None:
            seen = ev.unlock_noted = set()
        if offset in seen:
            return
        seen.add(offset)
        info = {}
        try:
            info = vault.info() or {}
        except Exception:
            pass
        self.case.log("volume.unlock.inherited", {
            "evidence_id": ev.evidence_id, "part": offset,
            "encryption": info.get("encryption") or info.get("method"),
            "note": _t("server.unlock.inherited")})

    def keep_artefact(self, kind, part, payload, ev=None):
        ev = ev or self.current
        evidence_id = ev.evidence_id if ev is not None else self.evidence_id
        now = casedb_mod.utcnow()
        if ev is not None and payload and kind in lists_mod.LISTS:
            ev.readings[part, kind] = lists_mod.Reading(
                kind, payload, now,
                self.case.examiner if self.case else None)
        if not self.case or evidence_id is None or not payload:
            return None
        try:
            return self.case.save_artefact(evidence_id, part, kind, payload,
                                           now)
        except Exception:
            return None

    def reading(self, ev, part, kind):
        """A list under Triage as it was last read on this volume, in this
        session or before it, or None."""
        if kind in ("usn", "logfile"):      # not kept with the case
            got = getattr(ev, kind).get(part)
            held = ev.readings.get((part, kind))
            if got and (held is None or held.got is not got):
                held = ev.readings[part, kind] = lists_mod.Reading(
                    kind, got, got.get("read_at"),
                    self.case.examiner if self.case else None)
            return held if got else None
        if kind not in lists_mod.LISTS:
            return None
        held = ev.readings.get((part, kind))
        if held is None and self.case and ev.evidence_id is not None:
            row = self.case.artefact(ev.evidence_id, part, kind)
            if row:
                held = ev.readings[part, kind] = lists_mod.Reading(
                    kind, row["payload"], row["ran_at"], row["examiner"])
        return held

    def lists_read(self, ev, part):
        """{kind: when} of the lists that have been read on a volume."""
        out = dict(self.case.artefacts_kept(ev.evidence_id, part)) \
            if self.case and ev.evidence_id is not None else {}
        out.update({k: r.read_at for (p, k), r in ev.readings.items()
                    if p == part})
        for kind in ("usn", "logfile"):
            if part in getattr(ev, kind):
                out[kind] = getattr(ev, kind)[part].get("read_at")
        return {k: out[k] for k in lists_mod.LISTS if k in out}

    DAMAGE_KEY = "damage:"

    def note_damage(self):
        """Keep what the open volumes' readers found damaged with the case,
        and log what is new. Readers find it as they go, so this is asked
        after anything that read a volume."""
        for ev in list(self.items.values()):
            slots = {p.get("offset"): p.get("slot")
                     for p in ev.volumes.get("partitions") or []}
            readers = [(k, fs) for cache in (ev.fs_cache, ev.snapshot_cache)
                       for k, fs in list(cache.items())]
            for key, fs in readers:
                if not hasattr(fs, "damage_texts"):
                    continue
                if isinstance(key, tuple):
                    off, snap = (key[1], key[2]) if key[0] == "snap" else key
                else:
                    off, snap = key, None
                try:
                    texts = fs.damage_texts()
                except Exception:
                    continue
                if not texts:
                    continue
                where = "%s:%s:%s" % (ev.evidence_id, off,
                                      "" if snap is None else snap)
                before = self.damaged.get(where, {}).get("texts") or []
                if before == texts:
                    continue
                row = {"evidence": ev.evidence_id, "part": off, "snap": snap,
                       "volume": slots.get(off), "exhibit": ev.label,
                       "texts": texts}
                self.damaged[where] = row
                if self.case is not None:
                    self.case.keep(self.DAMAGE_KEY + where, json.dumps(row))
                    if len(texts) > len(before):    # a new kind of it
                        self.case.log("volume.damage", row)

    FAILED_KEY = "failed:"

    def note_failed(self, kind, part, error, evidence_id):
        """Keep with the case that a list could not be made, until it is:
        a list that is missing must not be taken for an empty one."""
        if self.case is None or evidence_id is None:
            return
        try:
            where = "%s%s:%s:%s" % (self.FAILED_KEY, evidence_id, part, kind)
            known = any(k == where and v for k, v in
                        self.case.starting(self.FAILED_KEY))
            if not error and not known:
                return
            row = {"evidence": evidence_id, "part": part, "list": kind,
                   "error": error}
            self.case.keep(where, json.dumps(row) if error else "")
            if error:
                self.case.log("list.failed", row)
        except Exception:
            traceback.print_exc()

    def failed_lists(self):
        out = []
        for _key, value in self.case.starting(self.FAILED_KEY) \
                if self.case is not None else ():
            try:
                row = json.loads(value)
            except ValueError:
                continue                        # made since
            ev = self.items.get(row["evidence"])
            if ev is not None:
                slot = next((p.get("slot") for p in ev.volumes["partitions"]
                             if p.get("offset") == row["part"]), None)
                out.append(dict(row, exhibit=ev.label, volume=slot))
        return out

    def damage_known(self):
        """Every volume of the case found damaged so far, those of earlier
        sittings included."""
        self.note_damage()
        known = {}
        if self.case is not None:
            for key, value in self.case.starting(self.DAMAGE_KEY):
                try:
                    known[key[len(self.DAMAGE_KEY):]] = json.loads(value)
                except ValueError:
                    continue
        known.update(self.damaged)
        return [known[k] for k in sorted(known)
                if known[k]["evidence"] in self.items]

    def start_task(self, name, fn, label=None, detail=None, keep=None):
        tid = uuid.uuid4().hex[:12]
        task = {"id": tid, "name": name, "label": label or name,
                "detail": detail, "progress": 0.0, "state": "running",
                "result": None, "error": None, "cancel": False,
                "started_at": time.time(), "finished_at": None}
        self.tasks[tid] = task
        exhibit = self.active_id

        def run():
            self._pins.exhibit = exhibit
            # Said last of all: a case can be closed as soon as nothing
            # runs, and the list must be in it by then.
            end = "error"
            try:
                def progress(p, partial=None, count=None):
                    if task["cancel"]:
                        raise TaskCancelled()
                    task["progress"] = round(p, 4)
                    if count is not None:
                        task["found"] = count
                    if partial is not None:
                        task["partial"] = partial
                        task["found"] = len(partial)
                task["result"] = fn(progress)
                task["progress"] = 1.0
                if keep:
                    self.keep_artefact(keep[0], keep[1], task["result"])
                    self.note_failed(keep[0], keep[1], "", exhibit)
                end = "done"
            except TaskCancelled:
                end = "cancelled"
                task["error"] = "Cancelled by the examiner."
            except Exception as exc:
                task["error"] = "%s: %s" % (type(exc).__name__, exc)
                task["trace"] = traceback.format_exc()
                if keep:
                    self.note_failed(keep[0], keep[1], task["error"], exhibit)
            finally:
                try:
                    self.note_damage()
                except Exception:
                    pass        # the work itself is done
                task["finished_at"] = time.time()
                task["state"] = end
        threading.Thread(target=run, daemon=True).start()
        return task

    def cancel_task(self, tid):
        t = self.tasks.get(tid)
        if not t or t["state"] != "running":
            return False
        t["cancel"] = True
        return True

    def task_list(self):
        now = time.time()
        out = []
        for t in sorted(self.tasks.values(), key=lambda x: x["started_at"]):
            out.append({
                "id": t["id"], "name": t["name"], "label": t["label"],
                "detail": t["detail"], "state": t["state"],
                "progress": t["progress"], "error": t["error"],
                "found": t.get("found"),
                "elapsed": round((t["finished_at"] or now) - t["started_at"], 1),
            })
        return out

    def forget_finished(self):
        for tid in [k for k, t in self.tasks.items() if t["state"] != "running"]:
            self.tasks.pop(tid, None)

SESSION = Session()

REGISTRY = sessions_mod.Registry(factory=Session, opener=open_image,
                                 logical_opener=logical_mod.open_logical)
REGISTRY.adopt_local(SESSION)

def _close_after_refusal(handler):
    """Mark a refused request's connection to close, first reading and
    discarding a small request body. Closing a socket with unread data in
    its receive buffer makes it send a reset instead of a normal close, and
    on Windows the client then loses the refusal it was already sent
    ("connection aborted") rather than reading it. Only a body of known,
    small length is read, and only for a short time: anything else is left
    unread, as before."""
    handler.close_connection = True
    headers = handler.headers
    if (headers.get("Transfer-Encoding") or "").strip():
        return
    raw = (headers.get("Content-Length") or "").strip()
    if not raw.isdigit():
        return
    n = int(raw)
    rfile = getattr(handler, "rfile", None)
    if not n or n > _REFUSED_BODY_DRAIN or rfile is None:
        return
    conn = getattr(handler, "connection", None)
    old = conn.gettimeout() if conn is not None else None
    try:
        if conn is not None:
            conn.settimeout(2)
        rfile.read(n)
    except OSError:
        pass
    finally:
        if conn is not None:
            try:
                conn.settimeout(old)
            except OSError:
                pass

def _discard_unread_body(handler, length=None):
    """After a refusal has been sent, read and throw away what the client is
    still sending, so that it gets to read the refusal: closing with unread
    data resets the connection (see _close_after_refusal). For bodies too
    large, or of unknown length, to read before answering. Never kept in
    memory, and bounded in bytes and in time; a client still sending after
    that is cut off."""
    conn = getattr(handler, "connection", None)
    rfile = getattr(handler, "rfile", None)
    if conn is None or rfile is None:
        return
    left = _LINGER_BYTES if length is None else min(length, _LINGER_BYTES)
    end = time.monotonic() + _LINGER_SECONDS
    try:
        conn.shutdown(socket.SHUT_WR)
        while left > 0:
            wait = end - time.monotonic()
            if wait <= 0:
                return
            conn.settimeout(min(wait, 1))
            got = rfile.read1(min(left, 65536))
            if not got:
                return
            left -= len(got)
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = "Strata/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _begin_request(self):
        # Keep-alive reuses one handler instance for every request on the
        # connection, so anything derived from a request must be cleared here
        # or the next request inherits it.
        self._sess = None
        self._sid = None
        self._new_cookie = None

    def _session(self):
        got = getattr(self, "_sess", None)
        if got is not None:
            return got
        cookie = sessions_mod.parse_cookie(self.headers.get("Cookie"))
        sess = REGISTRY.get(cookie)
        sid = cookie
        if sess is None:
            if cookie:
                sid, sess = REGISTRY.create()
                self._new_cookie = sid
            else:
                sid, sess = REGISTRY.default()
        # The page says which exhibit it shows, so a request sent just before
        # another was chosen is still answered from the one it was about.
        sess.pin(self.headers.get("X-Strata-Exhibit")
                 or (getattr(self, "query", None) or {}).get(
                     "exhibit", [None])[0])
        self._sid = sid
        self._sess = sess
        return sess

    def _cookie_header(self):
        # Every response that follows a create() must carry the cookie, 304
        # included: a session the client is never told about is a session it
        # cannot reach, and the pending value must not survive into the next
        # response on this connection.
        if getattr(self, "_new_cookie", None):
            self.send_header("Set-Cookie",
                             sessions_mod.set_cookie_value(self._new_cookie))
            self._new_cookie = None

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, default=str).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self._cookie_header()
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if getattr(self, "close_connection", False):
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, data, ctype, csp):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _parse_range(self, total):
        rng = self.headers.get("Range", "")
        start, end = 0, total - 1
        partial = False
        m = re.match(r"bytes=(\d*)-(\d*)", rng or "")
        if m and total:
            g1, g2 = m.group(1), m.group(2)
            if g1:
                start = min(int(g1), max(0, total - 1))
                end = int(g2) if g2 else total - 1
            elif g2:
                start = max(0, total - int(g2))
            end = min(end, total - 1)
            if start > end:
                start, end = 0, total - 1
            else:
                partial = True
        return start, end, partial

    def _write_range(self, body, ctype, start, end, total, partial):
        self.send_response(206 if partial else 200)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(len(body)))
        if partial:
            self.send_header("Content-Range",
                             "bytes %d-%d/%d" % (start, end, total))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_range(self, data, ctype):
        total = len(data)
        start, end, partial = self._parse_range(total)
        self._write_range(data[start:end + 1], ctype, start, end, total,
                          partial)

    def _send_range_region(self, region, total, ctype):
        """Like _send_range, but reads only the bytes a Range request asks
        for from `region` (a FileRegion) instead of the whole file --
        region.read_at() already seeks directly via fs.read_range() where
        the filesystem supports it, or caches a small file's full content
        across requests rather than re-reading it from the image every
        time (#78)."""
        start, end, partial = self._parse_range(total)
        body = region.read_at(start, end - start + 1) if total else b""
        self._write_range(body, ctype, start, end, total, partial)

    def _body(self):
        """The request's JSON object, or None after a refusal has been sent.
        Bodies are read whole into memory, so the length is checked before
        anything is read: a missing length is an empty body, a chunked or
        unreadable length is refused, and anything over MAX_BODY is refused
        on its length alone (what arrives of it is discarded). A body that is
        not a JSON object is refused rather than treated as empty, so a
        request is never acted on with defaults it did not ask for."""
        if (self.headers.get("Transfer-Encoding") or "").strip():
            return self._refuse_body(411, "server.body.length_required")
        raw = (self.headers.get("Content-Length") or "").strip()
        if not raw:
            return {}
        if not raw.isdigit():
            return self._refuse_body(400, "server.body.bad_length")
        n = int(raw)
        if n > MAX_BODY:
            return self._refuse_body(413, "server.body.too_large", n)
        if not n:
            return {}
        data = self.rfile.read(n)
        try:
            got = json.loads(data)
        except ValueError:
            return self._refuse_body(400, "server.body.not_json", 0)
        if not isinstance(got, dict):
            return self._refuse_body(400, "server.body.not_json", 0)
        return got

    def _refuse_body(self, code, key, unread=None):
        """Refuse a request for its body. `unread` is how much of the body
        has not been read: 0 for none, None when its length is not known."""
        # The body may be left unread, so this connection cannot be reused.
        self.close_connection = True
        msg = _t(key)
        if code == 413:
            msg = msg % fmt_bytes(MAX_BODY)
        self._send(code, {"error": msg})
        if unread != 0:
            _discard_unread_body(self, unread)
        return None

    def _q(self, key, default=None, cast=None):
        v = self.query.get(key, [default])[0]
        if v is None:
            return default
        if cast:
            try:
                return cast(v)
            except (TypeError, ValueError):
                return default
        return v

    def _gate(self):
        # Every refusal closes the connection: a refused POST leaves its body
        # unread, and on a kept-alive connection that body would be parsed
        # as the next request.
        host = self.headers.get("Host")
        if not host_allowed(host):
            _close_after_refusal(self)
            self._send(421, {"error": _t("server.gate.host")})
            return False
        origin = self.headers.get("Origin")
        site = (self.headers.get("Sec-Fetch-Site") or "").lower()
        if site and site not in ("same-origin", "same-site", "none"):
            _close_after_refusal(self)
            self._send(403, {"error": _t("server.gate.origin")})
            return False
        if not origin_allowed(origin, host):
            _close_after_refusal(self)
            self._send(403, {"error": _t("server.gate.origin")})
            return False
        if not token_allowed(self.headers):
            _close_after_refusal(self)
            self._refuse_token()
            return False
        return True

    def _refuse_token(self):
        path = urlparse(getattr(self, "path", "") or "").path
        if path.startswith("/api/"):
            return self._send(401, {"error": _t("server.gate.token")})
        return self._send(401, _TOKEN_PAGE % _html_escape(
            _t("server.gate.token")), "text/html; charset=utf-8")

    def _accept_token_link(self, u):
        """GET with ?token=: if it is the right token, set the token cookie
        and redirect to the same path without it, so the token does not stay
        in the address bar or browser history. A wrong token falls through to
        the gate and is refused like no token at all."""
        expected = _ACCESS["token"]
        offered = (self.query.get(TOKEN_QUERY) or [None])[0]
        if not expected or offered is None \
                or not _token_matches(offered, expected):
            return False
        if not host_allowed(self.headers.get("Host")):
            return False
        rest = [(k, v) for k, vs in self.query.items() if k != TOKEN_QUERY
                for v in vs]
        # Percent-encode the path (no CR/LF or backslash can reach the
        # header) and keep it to one leading slash, so the redirect can
        # never name another host.
        path = "/" + quote(u.path or "/", safe="/-._~!$'()*+,;=:@%").lstrip("/")
        target = path + ("?" + urlencode(rest) if rest else "")
        self.send_response(303)
        self.send_header("Set-Cookie", token_cookie_value(expected))
        self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        return True

    def _fail(self, exc):
        if isinstance(exc, EvidenceWriteRefused):
            return self._send(400, {"error": str(exc), "evidence": True})
        if isinstance(exc, ntfs_mod.EncryptedVolume):
            return self._send(400, {"error": str(exc)})     # no fault
        if isinstance(exc, reused_mod.AnothersContent):
            return self._send(400, {"error": str(exc), "reused": True})
        ref = uuid.uuid4().hex[:12]
        print("Strata error %s: %s\n%s"
              % (ref, exc, traceback.format_exc()))
        return self._send(500, {"error": str(exc), "ref": ref})

    def do_GET(self):
        self._begin_request()
        u = urlparse(self.path)
        self.query = parse_qs(u.query)
        try:
            if TOKEN_QUERY in self.query and self._accept_token_link(u):
                return
            if not self._gate():
                return
            if u.path.startswith("/api/"):
                return self._api_get(u.path)
            if u.path in ("/", "/index.html"):
                if not sessions_mod.parse_cookie(self.headers.get("Cookie")):
                    self._new_cookie = REGISTRY.create()[0]
            return self._static(u.path)
        except Exception as exc:
            return self._fail(exc)

    def do_POST(self):
        self._begin_request()
        u = urlparse(self.path)
        self.query = parse_qs(u.query)
        try:
            if not self._gate():
                return
            body = self._body()
            if body is None:
                return
            return self._api_post(u.path, body)
        except Exception as exc:
            return self._fail(exc)

    def _static(self, path):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        full = os.path.normpath(os.path.join(WEB_ROOT, rel))
        if not _within(WEB_ROOT, full) or not os.path.isfile(full):
            return self._send(404, "Not found", "text/plain")
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        with open(full, "rb") as f:
            data = f.read()

        etag = '"%s"' % hashlib.sha256(data).hexdigest()[:32]
        if (self.headers.get("If-None-Match") or "").strip() == etag:
            self.send_response(304)
            self._cookie_header()
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Security-Policy", CSP_APP)
            self.end_headers()
            return

        self.send_response(200)
        self._cookie_header()
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("ETag", etag)
        self.send_header("Content-Security-Policy", CSP_APP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _who(self, s, stated=None):
        return ((stated or "").strip()
                or REGISTRY.name(getattr(self, "_sid", None))
                or getattr(getattr(s, "case", None), "examiner", None)
                or os.environ.get("STRATA_EXAMINER", "unattributed"))

    def _claim(self, s, body):
        stated = (body.get("examiner") or "").strip()
        if stated:
            REGISTRY.name(getattr(self, "_sid", None), stated)
        return self._who(s, stated)

    def _tasks_busy(self, s, doing):
        running = s.running_tasks()
        return {
            "error": _t("server.while_still_running") % (
                doing,
                ("%d tasks are" % len(running)) if len(running) != 1
                else "a task is"),
            "tasks": [{"id": t["id"], "label": t.get("label") or t["name"],
                       "progress": t.get("progress", 0.0)} for t in running],
            "advice": _t("server.wait_finish_cancel_task"),
        }

    def _api_get(self, path):
        s = self._session()
        if path == "/api/case/pulse":
            if not s.case:
                return self._send(200, {"open": False})
            out = s.case.pulse()
            out["open"] = True
            return self._send(200, out)

        if path == "/api/version":
            return self._send(200, {"name": version_mod.NAME,
                                    "version": version_mod.__version__,
                                    "label": version_mod.label(),
                                    "stale": _engine_changed()})

        if path == "/api/state":
            return self._send(200, s.state())

        if path == "/api/whoami":
            return self._send(200, {
                "name": REGISTRY.name(getattr(self, "_sid", None)),
                "session": bool(getattr(self, "_sid", None)),
                "note": _t("server.whoami.name_what_audit_log"),
            })

        if path == "/api/analysts":
            REGISTRY.sweep()
            out = REGISTRY.describe()
            out.update(REGISTRY.stats())
            return self._send(200, out)

        if path == "/api/carve/types":
            return self._send(200, {
                "types": carve_mod.catalogue(),
                "categories": list(carve_mod.CATEGORIES),
                "limits": carve_mod.CUSTOM_LIMITS,
            })

        if path == "/api/prefs":
            who = self._who(s, self._q("examiner", ""))
            return self._send(200, {"examiner": who,
                                    "prefs": prefs_mod.get(who),
                                    "path": prefs_mod.path()})

        if path == "/api/browse":
            root = self._q("path", os.path.expanduser("~"))
            kind = self._q("for", "image")
            exts = {"case": CASE_EXTS, "any": None}.get(kind, IMAGE_EXTS)
            return self._send(200, _browse(root, exts))

        if path == "/api/case/recent":
            who = self._who(s, self._q("examiner", ""))
            return self._send(200, {"examiner": who,
                                    "cases": recents_mod.entries(who),
                                    "path": recents_mod.path()})

        if path == "/api/case/peek":
            p = self._q("path", "")
            if not p or not casedb_mod.is_case(p):
                return self._send(400, {"error": _t(
                    "casedb.not_a_case" if p and os.path.exists(p)
                    else "server.case_peek.such_case_file") % p})
            try:
                c = Case(p, read_only=True)
                out = c.summary()
                out["audit_integrity"] = c.verify_audit()
                c.close()
                return self._send(200, out)
            except Exception as exc:
                return self._send(400, {"error": _t("server.case_peek.strata_case_file") % exc})

        # Tasks belong to the session, not to an exhibit: moving the index or
        # compacting runs with a case open and nothing loaded, and has to be
        # followable then too.
        if path == "/api/task":
            tid = self._q("id")
            t = s.tasks.get(tid)
            if not t:
                return self._send(200, {"error": _t("server.task.such_task")})
            out = {k: v for k, v in t.items() if k != "partial"}
            live = t.get("partial")
            if live is not None:
                n = len(live)
                since = min(self._q("since", 0, int), n)
                out["found"] = n
                out["new"] = live[since:min(n, since + 2000)]
            if out["state"] != "running":
                out["damage"] = s.damage_known()
            return self._send(200, out)

        if path == "/api/tasks":
            items = s.task_list()
            return self._send(200, {
                "tasks": items,
                "running": sum(1 for t in items if t["state"] == "running"),
            })

        if path == "/api/notes":
            # Notes belong to the case, not an exhibit: a case with no
            # evidence loaded still has them.
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            return self._send(200, {"case": s.case.path, "notes": s.case.notes(
                include_retracted=self._q("retracted", "") in ("1", "true"))})

        if path == "/api/case/templates":
            # Templates belong to the case, like its notes: shared by everyone
            # who opens it, and available with no evidence loaded.
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            return self._send(200, {
                "case": s.case.path, "templates": s.case.templates(),
                "kinds": list(structure_mod.TEMPLATE_KINDS),
                "limits": {"fields": structure_mod.MAX_TEMPLATE_FIELDS,
                           "field_size": structure_mod.MAX_FIELD_SIZE,
                           "extent": structure_mod.MAX_TEMPLATE_EXTENT,
                           "name": structure_mod.MAX_NAME,
                           "note": structure_mod.MAX_NOTE,
                           "description": structure_mod.MAX_DESCRIPTION}})

        if path == "/api/case/prefs":
            # Shared by everyone who opens the case, so it is the case's, not
            # the examiner's; a case with no evidence loaded still has them.
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            return self._send(200, {
                "case": s.case.path,
                "folder_columns": s.case.folder_columns(),
                "folder_columns_default": list(
                    casepref_mod.DEFAULT_FOLDER_COLUMNS)})

        if not s.image:
            return self._send(409, {"error": _t("server.case_peek.evidence_open")})
        if s.pinned_elsewhere:
            return self._send(409, {"error": _t("server.exhibit.not_open")})

        if path == "/api/hex":
            off = self._q("offset", 0, int)
            length = min(self._q("length", 4096, int), 1 << 20)
            try:
                src = self._region_from_query()
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            data = src.read_at(off, length)
            return self._send(200, {"offset": off, "length": len(data),
                                    "data": base64.b64encode(data).decode(),
                                    "source_size": src.size})

        if path == "/api/dir":
            off = self._q("part", 0, int)
            ev = s.evidence(self._q("ev", None)) or s.current
            snap = self._q("snap", "") or None
            try:
                fs = s.fs_at(off, snap=snap, ev=ev)
            except ntfs_mod.EncryptedVolume as exc:
                return self._send(200, {"entries": [], "encrypted": True,
                                        "kind": exc.kind, "part": off,
                                        "error": str(exc)})
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            node = self._q("node", None)
            root = getattr(fs, "root_node", None)
            if root is None:
                root = {"NTFS": 5, "ext4": 2, "ext3": 2, "ext2": 2,
                        "APFS": 2}.get(fs.name, 0)
            handle = int(node) if node not in (None, "") else root
            if getattr(fs, "index_pending", None) and fs.index_pending():
                return self._send(200, {"building": True,
                                        "task": s.ensure_index(
                                            _index_key(off, snap), fs,
                                            ev=ev)})
            if hasattr(fs, "find_lost") and fs._lost is None:
                # Looked for while the top folder is shown already. Once
                # stopped, only opening the folder for them starts it again.
                task = ev.index_tasks.get(off)
                if task is None or handle == fatlost_mod.NODE:
                    task = s.ensure_index(off, fs, ev=ev)
                if handle == fatlost_mod.NODE and task["state"] == "running":
                    return self._send(200, {"building": True, "task": task})
            entries = fs.listdir(handle, self._q("path", "/"))
            # Datasets below one that is locked are listed, with a notice.
            locked = fs.locked_at(handle) if hasattr(fs, "locked_at") \
                else None
            if locked and all(e["name"] == ".zfs" for e in entries):
                return self._send(200, {
                    "entries": [], "encrypted": True, "kind": "zfs",
                    "part": off, "error": locked})
            typed = capped = 0
            if self._q("types", "") in ("1", "true"):
                for e in entries:
                    if e.get("is_dir"):
                        continue
                    if typed >= TYPE_CHECK_CAP:
                        capped += 1
                        continue
                    size = e.get("size") or 0
                    data = b""
                    if size:
                        try:
                            data = fs.read_file(e, filetype_mod.HEAD_BYTES)
                        except Exception:
                            data = None
                    e["type_check"] = filetype_mod.examine(
                        data, e.get("name"), size=size)
                    typed += 1
            info = fs.info()
            if info.get("damage"):
                s.note_damage()
            return self._send(200, {"entries": entries, "fs": info,
                                    "part": off, "root_node": root,
                                    "locked": locked,
                                    "types_checked": typed,
                                    "types_skipped": capped})

        if path == "/api/stat":
            off = self._q("part", 0, int)
            snap = self._q("snap", "") or None
            try:
                fs = s.fs_at(off, snap=snap)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = json.loads(self._q("entry", "{}"))
            stream = self._q("stream", "")
            try:
                info = fs.stat(entry, stream) if stream else fs.stat(entry)
            except TypeError:
                info = fs.stat(entry)
                if stream:
                    info["stream_unsupported"] = True
            info["partition_offset"] = off
            info["came_from"] = origin_mod.of(fs, entry)
            if snap is not None and not entry.get("is_dir"):
                info["not_kept"] = _not_kept(fs, entry, stream)
            if hasattr(fs, "damage_texts"):
                damage = getattr(fs, "damage", None)
                info["damage"] = damage.of(entry.get("id")) \
                    if damage is not None else []
            if "runs" in info:
                info["runs"] = volume_mod.place_runs(s.volumes, off,
                                                     info["runs"])
            if info.get("slack"):
                info["slack"]["absolute"] = volume_mod.place(
                    s.volumes, off, info["slack"]["offset"])

            if (s.case and s.evidence_id is not None
                    and not entry.get("is_dir") and not stream
                    and snap is None):
                got = s.case.hash_for(s.evidence_id, off, entry)
                if got:
                    digests = [got.get("md5"), got.get("sha1"),
                               got.get("sha256")]
                    matches = s.case.match_hashes([d for d in digests if d])
                    hits = []
                    for d in digests:
                        for m in matches.get((d or "").lower(), []):
                            hits.append(m)
                    got["matches"] = hits
                    read = got.get("read_bytes")
                    claimed = got.get("size")
                    got["partial"] = (read is not None and claimed is not None
                                      and read < claimed)
                    got["read_unknown"] = read is None
                    got["claimed_size"] = claimed
                    info["hashes"] = got
            if not entry.get("is_dir") and (entry.get("size") or 0) > 0:
                try:
                    sample = fs.read_file(entry, 1 << 20)
                    if sample:
                        e = entropy_mod.describe(sample)
                        e["sampled"] = len(sample) < (entry.get("size") or 0)
                        info["entropy"] = e
                        got = exif_mod.parse(sample)
                        if got:
                            info["exif"] = got
                except Exception:
                    pass
            return self._send(200, info)

        if path == "/api/preview":
            off = self._q("part", 0, int)
            snap = self._q("snap", "") or None
            try:
                fs = s.fs_at(off, snap=snap)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = json.loads(self._q("entry", "{}"))
            n = min(self._q("length", 65536, int), 1 << 20)
            stream = self._q("stream", "")
            try:
                data = fs.read_file(entry, n, stream) if stream \
                    else fs.read_file(entry, n)
            except _STREAM_ERRORS as exc:
                return self._send(400, _stream_error(exc, stream))
            size = entry.get("size", 0)
            if stream:
                size = next((t["size"] for t in _streams_of(fs, entry)
                             if t["name"] == stream), len(data))
            return self._send(200, {"data": base64.b64encode(data).decode(),
                                    "length": len(data),
                                    "stream": stream or None,
                                    "size": size})

        if path == "/api/volumemap":
            part = self._q("part", None, int)
            if part is None:
                return self._send(200, {"covered": False, "spans": [],
                                        "note": _t("server.volumemap.volume_map_needs_volume")})
            ev = s.evidence(self._q("ev", None)) or s.current
            if ev is None:
                return self._send(409, {"error": _t("server.case_peek.evidence_open")})
            size = next((p2["size"] for p2 in ev.volumes["partitions"]
                         if p2["offset"] == part), None)
            try:
                fs = s.fs(part, ev=ev)
            except ntfs_mod.EncryptedVolume as exc:
                return self._send(200, {"covered": False, "spans": [],
                                        "encrypted": True, "kind": exc.kind,
                                        "note": str(exc)})
            except Exception as exc:
                return self._send(200, {"covered": False, "spans": [],
                                        "note": str(exc)})
            got = volmap_mod.volume_map(fs, size)
            got["part"] = part
            return self._send(200, got)

        if path == "/api/structure":
            part = self._q("part", None, int)
            structs = s.structures()
            if part is None:
                return self._send(200, {"structures": structs, "base": 0})
            region = None
            for p in s.volumes["partitions"]:
                if p["offset"] == part:
                    region = p
                    break
            lo = part
            hi = part + (region["size"] if region else (s.image.size - part))
            out = []
            for st in structs:
                if not (lo <= st["offset"] < hi):
                    continue
                st = dict(st, offset=st["offset"] - lo,
                          fields=[dict(f, offset=f["offset"] - lo)
                                  for f in st["fields"]])
                out.append(st)
            return self._send(200, {"structures": out, "base": lo})

        if path == "/api/registry":
            off = self._q("part", 0, int)
            entry = json.loads(self._q("entry", "{}"))
            hive = s.hive(off, entry,
                          snap=self._q("snap", "") or None)
            if hive is None:
                return self._send(400, {"error": _t(
                    "server.memory.hive_unreadable"
                    if entry.get("memory_hive") else
                    "server.registry.registry_hive")})
            keypath = self._q("key", "")
            k = hive.open_path(keypath)
            if not k:
                return self._send(404, {"error": _t("server.registry.such_key") % keypath})
            subkeys, values = hive.subkeys(k), hive.values(k)
            # Asked last: reading them is what shows that some are damaged.
            info = hive.info()
            info["replay"] = getattr(hive, "replay", None)
            return self._send(200, {
                "info": info, "path": keypath,
                "key": k,
                "subkeys": subkeys,
                "values": _exact(values),
            })

        if path == "/api/registry/value":
            off = self._q("part", 0, int)
            entry = json.loads(self._q("entry", "{}"))
            hive = s.hive(off, entry,
                          snap=self._q("snap", "") or None)
            if hive is None:
                return self._send(400, {"error": _t("server.registry.registry_hive")})
            vk_offset = self._q("offset", -1, int)
            v = hive.value(vk_offset, inline=False)
            if v is None:
                return self._send(404, {"error": _t("server.registry.such_value")})
            raw = hive.value_bytes(vk_offset)
            v["value"] = hive.decode(v["type_id"], raw)
            v.pop("truncated", None)
            return self._send(200, _exact(v))

        if path == "/api/mail/attachment":
            off = self._q("part", 0, int)
            fs = s.fs_at(off, snap=self._q("snap", "") or None)
            entry = json.loads(self._q("entry", "{}"))
            data = fs.read_file(entry, 512 << 20)
            p = pst_mod.open_pst(data) if pst_mod.looks_like_pst(data[:8]) \
                else None
            if p is None:
                return self._send(400,
                                  {"error": _t("server.mail.not_pst")})
            node = p.nbt().get(self._q("msg", -1, int))
            if not node:
                return self._send(404,
                                  {"error": _t("server.mail.no_message")})
            att_nid = self._q("att", -1, int)
            content = p.attachment_bytes(node, att_nid)
            if content is None:
                return self._send(404,
                                  {"error": _t("server.mail.no_attachment")})
            ctype = None
            for a in p.attachments(node):
                if a.get("nid") == att_nid:
                    ctype = a.get("content_type")
                    break
            return self._send(200, {
                "bytes": len(content), "content_type": ctype or _sniff_mime(content),
                "preview": base64.b64encode(content[:MAX_INLINE]).decode(),
                "truncated": len(content) > MAX_INLINE,
            })

        if path == "/api/registry/deleted":
            off = self._q("part", 0, int)
            entry = json.loads(self._q("entry", "{}"))
            hive = s.hive(off, entry,
                          snap=self._q("snap", "") or None)
            if hive is None:
                return self._send(400, {"error": _t("server.registry.registry_hive")})
            return self._send(200, _exact(hive.carve_deleted()))

        if path == "/api/entry":
            try:
                fs = s.fs_at(self._q("part", 0, int),
                             snap=self._q("snap", "") or None)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            return self._send(200, {"entry": _kept_entry(
                fs, json.loads(self._q("kept", "{}")))})

        if path == "/api/file":
            off = self._q("part", 0, int)
            snap = self._q("snap", "") or None
            try:
                fs = s.fs_at(off, snap=snap)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = json.loads(self._q("entry", "{}"))
            try:
                info = fs.stat(entry)
            except Exception:
                info = {}
            size = info.get("size")
            if size is None:
                size = entry.get("size") or 0
            size = min(size, MAX_STREAM)
            cur = s.current
            region = FileRegion(fs, entry, size, "",
                                cur.file_bytes if cur is not None else None)
            ctype = _sniff_mime(region.read_at(0, 64))
            return self._send_range_region(region, size, ctype)

        if path == "/api/thumbnail":
            off = self._q("part", 0, int)
            try:
                fs = s.fs_at(off, snap=self._q("snap", "") or None)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = json.loads(self._q("entry", "{}"))
            try:
                sample = fs.read_file(entry, 1 << 20)
            except Exception:
                sample = None
            thumb = exif_mod.thumbnail(sample) if sample else None
            if not thumb:
                return self._send(404,
                                  {"error": _t("server.thumbnail.no_thumbnail")})
            return self._send_range(thumb, _sniff_mime(thumb))

        if path == "/api/document":
            off = self._q("part", 0, int)
            snap = self._q("snap", "") or None
            try:
                fs = s.fs_at(off, snap=snap)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = json.loads(self._q("entry", "{}"))
            size = int(entry.get("size") or 0)
            if size > MAX_ARCHIVE:
                return self._send(400, {
                    "error": _t("server.document.document_ceiling_reading_one") % (fmt_bytes(size), fmt_bytes(MAX_ARCHIVE))})
            got = officedoc_mod.parse(fs.read_file(entry, MAX_ARCHIVE),
                                      entry.get("name") or "")
            if not got:
                return self._send(200, {
                    "document": False,
                    "note": _t("server.document.office_document_its_content")})
            got["document"] = True
            return self._send(200, got)

        if path == "/api/archive":
            off = self._q("part", 0, int)
            snap = self._q("snap", "") or None
            try:
                fs = s.fs_at(off, snap=snap)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = json.loads(self._q("entry", "{}"))
            inner = self._q("inner", None)
            size = int(entry.get("size") or 0)
            if size > MAX_ARCHIVE:
                return self._send(400, {
                    "error": _t("server.archive.archive_ceiling_opening_one")
                             % (fmt_bytes(size), fmt_bytes(MAX_ARCHIVE))})
            blob = fs.read_file(entry, min(size or MAX_ARCHIVE, MAX_ARCHIVE))
            z = archive_mod.Zip(blob, entry.get("name") or "")
            if not z.valid:
                return self._send(400, {
                    "error": _t("server.archive.readable_archive"),
                    "findings": z.findings})
            if inner is None:
                return self._send(200, z.info())
            data, notes = z.read({"name": inner,
                                  "offset": self._q("at", None, int)})
            return self._send(200, {
                "name": inner, "bytes": len(data), "notes": notes,
                "preview": base64.b64encode(data[:MAX_INLINE]).decode(),
                "truncated": len(data) > MAX_INLINE,
            })

        if path == "/api/timezone":
            applied = s.case.get("timezone_offset")
            return self._send(200, {
                "candidates": s.tz_candidates,
                "detected": s.tz_scanned,
                "applied": json.loads(applied) if applied else None,
                "note": _t("server.timezone.timestamps_stored_reported_utc"),
            })

        if path == "/api/render":
            off = self._q("part", 0, int)
            snap = self._q("snap", "") or None
            try:
                fs = s.fs_at(off, snap=snap)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = json.loads(self._q("entry", "{}"))
            size = int(entry.get("size") or 0)
            data = fs.read_file(entry, min(size or MAX_STREAM, MAX_STREAM))
            want = self._q("as", "")
            if pdfdoc_mod.looks_like_pdf(data[:5]):
                doc = pdfdoc_mod.Pdf(data)
                if want == "bytes":
                    clean = doc.sanitised()
                    if clean is None:
                        return self._send(409, {
                            "error": _t("server.render.pdf_could_made_inert"),
                            "findings": doc.findings})
                    s.case.log("preview.render", {
                        "path": entry.get("path"), "type": "pdf",
                        "neutralised": [a["key"] for a in doc.active
                                        if a.get("neutralised")]})
                    return self._send_bytes(clean, "application/pdf",
                                            saferender_mod.CSP_PDF)
                info = doc.info()
                info["text"] = doc.text(20000)
                return self._send(200, info)

            kind = _markup_kind(data, entry.get("name") or "")
            if kind:
                r = saferender_mod.sanitise_html(data, is_svg=(kind == "svg"))
                if not r["ok"]:
                    return self._send(200, {"type": kind, "renderable": False,
                                            "findings": r["findings"]})
                if want == "bytes":
                    s.case.log("preview.render", {
                        "path": entry.get("path"), "type": kind,
                        "removed": len(r["findings"])})
                    body = ("<!doctype html><meta charset=utf-8>"
                            "<style>body{font:13px system-ui;margin:12px;"
                            "color:#c6d2da;background:#171f26}"
                            "img{max-width:100%}</style>" + r["html"])
                    return self._send_bytes(body.encode("utf-8"),
                                            "text/html; charset=utf-8",
                                            saferender_mod.CSP)
                return self._send(200, {"type": kind, "renderable": True,
                                        "findings": r["findings"],
                                        "removed": len(r["findings"])})

            return self._send(400, {"error": _t("server.render.nothing_here_needs_sanitising")})

        if path == "/api/artefacts":
            if not s.case or s.evidence_id is None:
                return self._send(200, {"items": {}, "dropped": [],
                                        "note": _t("server.artefacts.case_file_so_nothing")})
            return self._send(200, s.case.artefacts(s.evidence_id))

        if path in ("/api/lists/rows", "/api/lists/export"):
            part, kind = self._q("part", 0, int), self._q("kind", "") or ""
            ev = s.current
            got = s.reading(ev, part, kind) if ev is not None else None
            if got is None:
                return self._send(404, {"error": _t("lists.not_read")})
            if path == "/api/lists/rows":
                return self._send(200, _list_rows(
                    s, ev, part, got, self._q("section", "") or "",
                    self._q("q", "") or "", self._q("from", 0, int),
                    self._q("limit", 200, int),
                    self._q("chosen", "") == "1"))
            if s.read_only:
                return self._send(403, self._readonly_refusal(s, path))
            data, n = lists_mod.export(
                got, ev.label, _volume_name(ev, part),
                _list_about(s, ev, part, got), _csv_safe)
            s.case.log("export.list", {"kind": kind, "part": part, "rows": n,
                                       "sha256": hashlib.sha256(
                                           data).hexdigest()})
            return self._send(200, data, "application/zip")

        if path == "/api/plugins":
            runs = s.case.plugin_runs(s.evidence_id) \
                if s.case and s.evidence_id is not None else []
            out = {"enabled": PLUGINS, "plugins": [], "runs": runs}
            if PLUGINS:
                out["lock"], out["lock_detail"] = _plugin_lock()
                try:
                    out["plugins"] = plugins_mod.listing()
                except plugins_mod.PluginError as exc:
                    out["problem"] = str(exc)
            return self._send(200, out)

        if path in ("/api/plugins/rows", "/api/plugins/csv"):
            run = s.case.plugin_run(self._q("run", 0, int)) if s.case \
                else None
            if run is None:
                return self._send(404, {"error": _t("server.plugins.no_run")})
            if path == "/api/plugins/csv":
                s.case.log("plugin.export", {"run": run["id"],
                                             "rows": run["row_count"]})
                return self._send(200, _plugin_csv(s.case, run),
                                  "text/csv; charset=utf-8")
            start = max(0, self._q("from", 0, int))
            limit = max(1, min(1000, self._q("limit", 200, int)))
            return self._send(200, {
                "run": run, "from": start,
                "rows": _exact(s.case.plugin_rows(run["id"], start, limit))})

        if path == "/api/searches":
            return self._send(200, {"searches": s.case.searches()})

        if path == "/api/search/saved":
            got = s.case.search_hits(self._q("id", 0, int))
            if not got:
                return self._send(404, {"error": _t("server.search_saved.such_saved_search")})
            return self._send(200, got)

        if path == "/api/encryption":
            part = self._q("part", 0, int)
            v = s.vault(part)
            if v is None:
                return self._send(200, {"encrypted": False, "part": part})
            info = v.info()
            info["encrypted"] = True
            info["part"] = part
            # In a ZFS pool there can be more to unlock after the first.
            info["unlocked"] = part in s.unlocked and not info.get("locked")
            if volume_mod.changed(s.volumes, part):
                info["volumes"] = s.volumes
            if isinstance(v, (bitlocker_mod.BitLocker, luks_mod.Luks)):
                # Keys found in the case's memory images this session.
                info["memory_keys"] = len(s.memory_keys)
            if isinstance(v, bitlocker_mod.BitLocker) and not v.unlocked:
                # System drives unlocked in this case that keep keys for
                # data drives. Whether one is for this drive is only looked
                # up on request: it can mean listing a whole system drive.
                info["auto_unlock"] = [
                    "%s, partition at %d" % (os.path.basename(ev.path), at)
                    for ev, at, _v in _auto_unlock_systems(s, v)]
            return self._send(200, info)

        if path == "/api/index/status":
            part = self._q("part", None, int)
            return self._send(200, textindex_mod.status(
                s.case, part, None if part is None else s.evidence_id))

        if path == "/api/hashes":
            return self._send(200, {"items": s.case.hashes(s.evidence_id)})

        if path == "/api/hashmap":
            if not s.case or s.evidence_id is None:
                return self._send(200, {"map": {}})
            return self._send(200, {
                "map": hashing_mod.matched_hash_map(
                    s.case, s.evidence_id, self._q("part", 0, int))})

        if path == "/api/attack":
            cat = None
            if s.case:
                got = s.case.attack_catalogue()
                if got:
                    cat = attack_mod.imported(got[0], got[1])
            cat = cat or attack_mod.builtin()
            out = {"catalogue": cat}
            if s.case and s.evidence_id is not None:
                out["tags"] = s.case.attack_tags(s.evidence_id)
                out["summary"] = s.case.attack_summary(s.evidence_id)
            else:
                out["tags"], out["summary"] = [], []
            kind = self._q("suggest")
            if kind:
                out["suggestions"] = attack_mod.suggestions_for(
                    kind, cat["techniques"] and
                    [(t["id"], t["name"], t["tactic"]) for t in cat["techniques"]])
            return self._send(200, out)

        if path == "/api/hashsets":
            return self._send(200, {"sets": s.case.hash_sets()})

        if path == "/api/hashes/duplicates":
            if not s.case:
                return self._send(200, {"groups": []})
            groups = s.case.duplicate_files()
            for g in groups:
                for it in g["items"]:
                    held = s.items.get(it.get("evidence_id"))
                    it["exhibit"] = held.label if held else None
            return self._send(200, {"groups": groups})

        if path == "/api/recyclebin":
            part = self._q("part", 0, int)
            fs = s.fs(part)
            root = _root_node(fs)
            out = recyclebin_mod.scan(fs, lambda node, p: fs.listdir(node, p),
                                      root, find=lambda p: _resolve_path(fs, p))
            trash = [x for x in _linux_unread(s, part) if x["kind"] == "trash"]
            if trash:
                out["findings"] = out["findings"] + [
                    _t("server.unread.trash", trash[0]["count"],
                       "; ".join(trash[0]["paths"]))]
            s.keep_artefact("recyclebin", part, out)
            return self._send(200, out)

        if path == "/api/lnk":
            part = self._q("part", 0, int)
            fs = s.fs(part)
            entry = json.loads(self._q("entry", "{}"))
            jump_suffixes = (".automaticdestinations-ms",
                             ".customdestinations-ms")
            if entry:
                if (entry.get("name") or "").lower().endswith(jump_suffixes):
                    data = fs.read_file(entry, 16 << 20)
                    r = jumplist_mod.parse(data, entry.get("name") or "")
                    if not r:
                        return self._send(400, {"error": _t("server.lnk.jump_list")})
                    return self._send(200, r)
                data = fs.read_file(entry, 1 << 20)
                r = lnk_mod.parse(data)
                if not r:
                    return self._send(400, {"error": _t("server.lnk.shortcut_file")})
                return self._send(200, r)
            root = _root_node(fs)
            found, jumps = [], []
            stat = {"seen": 0, "empty": 0, "unparsed": 0,
                    "jumplists": 0, "jumplists_empty": 0,
                    "jumplists_unparsed": 0, "reused": 0}
            for e in filesearch_mod.collect(fs, root):
                if e.get("is_dir"):
                    continue
                nm = (e.get("name") or "").lower()
                if nm.endswith(jump_suffixes):
                    stat["jumplists"] += 1
                    try:
                        data = fs.read_file(e, 16 << 20)
                    except reused_mod.AnothersContent:
                        stat["reused"] += 1
                        continue
                    except Exception:
                        stat["jumplists_unparsed"] += 1
                        continue
                    if not data:
                        stat["jumplists_empty"] += 1
                        continue
                    try:
                        r = jumplist_mod.parse(data, e.get("name") or "")
                    except Exception:
                        r = None
                    if not r:
                        stat["jumplists_unparsed"] += 1
                        continue
                    r["source"] = e.get("path")
                    r["source_name"] = e.get("name")
                    r["app_id"] = (e.get("name") or "").split(".", 1)[0]
                    r["entry"] = e
                    jumps.append(r)
                    continue
                if not nm.endswith(".lnk"):
                    continue
                stat["seen"] += 1
                try:
                    data = fs.read_file(e, 1 << 20)
                except reused_mod.AnothersContent:
                    stat["reused"] += 1
                    continue
                except Exception:
                    stat["unparsed"] += 1
                    continue
                if not data:
                    stat["empty"] += 1
                    continue
                try:
                    r = lnk_mod.parse(data)
                except Exception:
                    r = None
                if not r:
                    stat["unparsed"] += 1
                    continue
                r["source"] = e.get("path")
                r["source_name"] = e.get("name")
                r["entry"] = e
                found.append(r)
            out = {"items": found, "jumplists": jumps, "stat": stat,
                   "scanned": stat["seen"] + stat["jumplists"]}
            s.keep_artefact("lnk", part, out)
            return self._send(200, out)

        if path == "/api/snapshots":
            part = self._q("part", 0, int)
            fs = s.fs(part)
            if isinstance(fs, apfs_mod.ApfsVolume):
                snaps = fs.snapshots()
                r = {"present": bool(snaps), "snapshots": snaps,
                     "findings": list(fs.findings)}
                broken = [t for t in fs.damage_texts()
                          if t.startswith(apfs_mod.BAD_SNAPSHOTS)]
                if broken:
                    r["note"] = broken[0]
                elif not snaps:
                    r["note"] = "No snapshots on this volume."
            else:
                r = {"present": False, "snapshots": [],
                     "findings": [], "note": "Snapshots are an APFS feature "
                     "— this partition is not APFS."}
            s.keep_artefact("snapshots", part, r)
            return self._send(200, r)

        if path == "/api/vss":
            part = self._q("part", 0, int)
            ev = s.evidence(self._q("ev")) or s.current
            region = s.region(part, ev=ev)
            r = vss_mod.snapshots(region)
            if not r.get("present"):
                r["note"] = ("No shadow copy store on this volume — the VSS "
                             "volume header at 0x1E00 is absent or empty.")
            s.keep_artefact("vss", part, r, ev=ev)
            return self._send(200, r)

        if path in ("/api/timeline/summary", "/api/timeline/page",
                    "/api/timeline/flag", "/api/timeline/histogram"):
            key = self._q("key", "") or ""
            if not _TIMELINE_KEY.match(key):
                return self._send(400, {"error": _t("server.timeline.bad_key")})
            store = s.timeline_path(key)

            def span():
                a = self._q("start", "") or ""
                b = self._q("end", "") or ""
                if a == "" and b == "":
                    return None, None
                lo, hi = float(a), float(b)
                if not (lo < hi) or abs(lo) > 3e11 or abs(hi) > 3e11:
                    raise ValueError((a, b))
                return lo, hi

            if path == "/api/timeline/histogram":
                try:
                    lo, hi = span()
                except ValueError:
                    return self._send(400, {"error": _t("server.timeline.bad_range")})
                got = timeline_mod.histogram(
                    store, bins=self._q("bins", 300, int), start=lo, end=hi,
                    q=(self._q("q", "") or "").strip() or None,
                    flagged=self._q("flagged", "") in ("1", "true"),
                    only=self._q("only", "") or None,
                    gone={"1": True, "0": False}.get(self._q("gone", "")))
                if got is None:
                    return self._send(404, {"error": _t("server.timeline.not_built")})
                return self._send(200, got)
            if path == "/api/timeline/summary":
                got = timeline_mod.summary(store)
                return self._send(200, {
                    "exists": got is not None, "key": key, "summary": got,
                    "lists_since": _lists_since(s, key, got)})
            if path == "/api/timeline/page":
                raw = self._q("cursor", "") or ""
                try:
                    cursor = json.loads(raw) if raw else None
                    if cursor is not None and not (
                            isinstance(cursor, list) and len(cursor) == 4):
                        raise ValueError(raw)
                except ValueError:
                    return self._send(400, {"error": _t("server.timeline.bad_cursor")})
                try:
                    lo, hi = span()
                except ValueError:
                    return self._send(400, {"error": _t("server.timeline.bad_range")})
                got = timeline_mod.page(
                    store, cursor=cursor, limit=self._q("limit", 400, int),
                    q=(self._q("q", "") or "").strip() or None,
                    flagged=self._q("flagged", "") in ("1", "true"),
                    start=lo, end=hi, only=self._q("only", "") or None,
                    gone={"1": True, "0": False}.get(self._q("gone", "")))
                if got is None:
                    return self._send(404, {"error": _t("server.timeline.not_built")})
                return self._send(200, got)
            got = timeline_mod.observations(
                store, self._q("ev", None, int), self._q("part", None, int),
                self._q("node", "") or None)
            return self._send(200, {"flag": got})

        if path == "/api/tags":
            return self._send(200, {
                "items": s.case.tagged(s.evidence_id, self._q("tag") or None),
                "counts": s.case.tag_counts(s.evidence_id),
                "suggested": casedb_mod.DEFAULT_TAGS,
            })

        if path == "/api/elsewhere":
            # How many of the case's tags, marks and attributions are about
            # other exhibits than the one on show.
            return self._send(200, {
                key: sum(s.case.elsewhere(table, s.evidence_id).values())
                for key, table in (("marks", "bookmarks"),
                                   ("tags", "tagged_items"),
                                   ("attack", "attack_tags"))})

        if path == "/api/bookmarks":
            return self._send(200, s.case.bookmarks(s.evidence_id))

        if path == "/api/bookmark/categories":
            return self._send(200, {"categories": casedb_mod.MARK_CATEGORIES})

        if path == "/api/audit":
            return self._send(200, {"entries": s.case.audit(),
                                    "total": s.case.audit_count(),
                                    "integrity": s.case.verify_audit()})

        if path == "/api/filetypes":
            ev = s.evidence(self._q("evidence", None))
            return self._send(200, {
                "mismatches": s.case.type_mismatches(
                    ev.evidence_id if ev else None),
                "scans": s.case.type_scan_summary(),
            })

        if path == "/api/registry/report":
            return self._send(200, {"hives": [
                h for ev in s.items.values() for h in ev.registry or []]})

        if path == "/api/logfile":
            got = (s.logfile or {}).get(self._q("part", 0, int))
            if not got:
                return self._send(200, {"loaded": False, "records": [],
                                        "total": 0})
            recs = got["records"]
            q = (self._q("q", "") or "").lower()
            op = self._q("op", "") or ""
            if q or op:
                recs = recs.search(q, op)
            total = len(recs)
            off = max(0, self._q("offset", 0, int) or 0)
            n = min(2000, max(1, self._q("limit", 200, int) or 200))
            return self._send(200, {
                "loaded": True, "total": total, "offset": off,
                "records": _exact(recs[off:off + n]),
                "report": _exact(got["report"]),
                "part": got["part"],
                "operations": got["operations"],
            })

        if path == "/api/usn":
            got = (s.usn or {}).get(self._q("part", 0, int))
            if not got:
                return self._send(200, {"loaded": False, "records": [],
                                        "total": 0})
            recs = got["records"]
            q = (self._q("q", "") or "").lower()
            reason = self._q("reason", "") or ""
            if q:
                recs = [r for r in recs if q in (r.get("name") or "").lower()]
            if reason:
                recs = [r for r in recs if reason in r.get("reasons", [])]
            total = len(recs)
            off = max(0, self._q("offset", 0, int) or 0)
            n = min(2000, max(1, self._q("limit", 200, int) or 200))
            return self._send(200, {
                "loaded": True, "total": total, "offset": off,
                "records": _exact(recs[off:off + n]),
                "stats": got["stats"], "journal": got["journal"],
                "part": got["part"],
                "reasons": sorted({x for r in got["records"]
                                   for x in r.get("reasons", [])}),
            })

        if path == "/api/artifacts":
            avail, why = set(), {}
            ev = s.current
            if ev is not None:
                parts = [p for p in ev.volumes["partitions"]
                         if p.get("allocated") and p.get("detected")]
                kinds = {p.get("detected") for p in parts}
                has_ntfs = "NTFS" in kinds
                # Windows keeps these on any volume it can write to, and an
                # AD1 or a folder may hold files copied from one.
                has_windows = any(
                    k.upper().startswith(("NTFS", "FAT", "EXFAT", "AD1",
                                          "LOGICAL")) for k in kinds)
                copied = kinds and kinds <= {"AD1", "Logical"}
                has_fs = bool(kinds - {"LVM2"})
                for a in artifacts_mod.CATALOGUE:
                    ok, reason = True, None
                    if "NTFS" in a["needs"] and not has_ntfs:
                        ok, reason = False, _t(
                            "server.artifacts.copied_files" if copied
                            else "server.artifacts.no_ntfs")
                    elif "Windows volume" in a["needs"] and \
                            not has_windows:
                        ok, reason = False, _t("server.artifacts.no_windows")
                    elif "filesystem walk" in a["needs"] and not has_fs:
                        ok = False
                        reason = "No readable filesystem on this image."
                    if ok:
                        avail.add(a["id"])
                    else:
                        why[a["id"]] = reason
            rows = artifacts_mod.catalogue(avail if ev is not None else None)
            for r in rows:
                if r["id"] in why:
                    r["unavailable_because"] = why[r["id"]]
            return self._send(200, {
                "artifacts": rows,
                "triage": artifacts_mod.TRIAGE,
                "open": ev is not None,
                "note": _t("server.artifacts.cost_what_will_take"),
            })

        if path == "/api/artifacts/presence":
            ev = s.current
            agg = {"recyclebin": {"found": False, "count": 0},
                  "prefetch": {"found": False, "count": 0},
                  "browser": {"found": False, "profiles": []}}
            if ev is not None:
                parts = [p for p in ev.volumes["partitions"]
                        if p.get("allocated") and p.get("detected")]
                for p in parts:
                    try:
                        fs = s.fs(p["offset"])
                    except Exception:
                        continue
                    got = artifacts_mod.presence(fs, _root_node(fs))
                    for key in ("recyclebin", "prefetch"):
                        agg[key]["found"] = agg[key]["found"] or got[key]["found"]
                        agg[key]["count"] += got[key]["count"]
                    if got["browser"]["found"]:
                        agg["browser"]["found"] = True
                        agg["browser"]["profiles"] += got["browser"]["profiles"]
            return self._send(200, agg)

        if path == "/api/triage":
            return self._send(200, _triage(s))

        if path == "/api/evidence":
            return self._send(200, {
                "items": [i.brief() for i in s.items.values()],
                "active_id": s.active_id,
                "case": s.case.summary() if s.case else None,
            })

        if path == "/api/report":
            if self._q("format", "") == "html":
                return self._send(200, _render_report(s), "text/html; charset=utf-8")
            return self._send(200, s.case.report())

        return self._send(404, {"error": _t("server.report.unknown_route")})

    def _region_from_query(self):
        sess = self._session()
        part = self._q("part", None, int)
        snap = self._q("snap", "") or None
        raw = self._q("entry", "")
        if raw:
            fs = sess.fs_at(part or 0, snap=snap)
            entry = json.loads(raw)
            stream = self._q("stream", "")
            try:
                info = fs.stat(entry, stream) if stream else fs.stat(entry)
            except Exception:
                info = {}
            size = info.get("size")
            if size is None:
                size = entry.get("size") or 0
            cur = sess.current
            return FileRegion(fs, entry, size, stream,
                              cur.file_bytes if cur is not None else None)
        if part is None:
            return sess.image
        if snap is not None:
            region = sess.region(part)
            return vss_mod.open_snapshot(region, int(snap))
        return sess.region(part)

    def _readonly_refusal(self, s, path):
        if s.case is not None:
            try:
                s.case.log("readonly.refused", {"path": path})
            except Exception:
                pass
        return {"error": _t("server.readonly.refused")}

    def _api_post(self, path, body):
        s = self._session()
        if _blocked_by_readonly(s.read_only, path):
            return self._send(403, self._readonly_refusal(s, path))
        if path == "/api/whoami":
            name = (body.get("name") or "").strip()
            if not name:
                return self._send(400, {"error": _t("server.whoami.examiner_name_needed_what")})
            REGISTRY.name(getattr(self, "_sid", None), name)
            if s.case is not None and s.case.examiner != name:
                before = s.case.examiner
                s.case.examiner = name
                s.case.log("examiner.change", {"from": before, "to": name})
            if s.case is not None:
                # Recent cases are kept per examiner and the case was noted
                # under whoever had it open; the new name has to find it.
                try:
                    recents_mod.note(name, s.case.path, s.case.get("name"))
                except Exception:
                    pass
            return self._send(200, {"name": name})

        if path == "/api/prefs":
            who = self._who(s, body.get("examiner"))
            return self._send(200, {"examiner": who,
                                    "prefs": prefs_mod.put(who, body)})

        if path == "/api/carve/signature":
            try:
                _, canon = carve_mod.custom_signature(body.get("signature"))
            except carve_mod.SignatureError as exc:
                return self._send(400, {"error": _carve_error(exc),
                                        "field": exc.key})
            return self._send(200, {"signature": canon})

        if path == "/api/prefs/reset":
            who = self._who(s, body.get("examiner"))
            return self._send(200, {"examiner": who,
                                    "prefs": prefs_mod.forget(who)})

        if path == "/api/raid/sets":
            # What the disks themselves say of the Linux RAID sets they are
            # from. Nothing is assembled and nothing is added to a case.
            paths = body.get("paths")
            if not isinstance(paths, list) or not paths or \
                    len(paths) > raid_mod.MAX_MEMBERS or not all(
                        isinstance(p, str) and p and "\x00" not in p
                        for p in paths):
                return self._send(400, {"error": _t("raid.members_missing")})
            paths = list(dict.fromkeys(os.path.abspath(p) for p in paths))
            try:
                return self._send(200, mdraid_mod.look(paths))
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})

        if path in ("/api/raid/check", "/api/raid/open"):
            try:
                defn = raid_mod.clean_definition(body.get("definition"))
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            if path == "/api/raid/open":
                # A set has no file to name a case after, so a new case
                # must be named; adding to an open one needs nothing.
                if not (body.get("case") or (body.get("add") and s.case)):
                    return self._send(400, {"error": _t("server.raid.case_needed")})
                if not body.get("add") and s.running_tasks():
                    return self._send(409, self._tasks_busy(
                        s, "replace what is open"))
                try:
                    return self._send(200, s.open(
                        None, body.get("case"), self._claim(s, body),
                        add=bool(body.get("add")), raid=defn))
                except casedb_mod.NotACase as exc:
                    return self._send(400, {"error": str(exc)})
                except raid_mod.RaidError as exc:
                    return self._send(400, {"error": exc.message,
                                            "advice": exc.advice})
            # A check assembles the set, looks at what it holds, and lets go:
            # nothing is added to a case.
            try:
                img = raid_mod.RaidImage(defn)
            except raid_mod.RaidError as exc:
                return self._send(400, {"error": exc.message,
                                        "advice": exc.advice})
            try:
                scan = volume_mod.scan(img)
                found = [{"offset": p.get("offset"), "size": p.get("size"),
                          "slot": p.get("slot"), "fs": p.get("detected")}
                         for p in scan.get("partitions") or []]
                # With the disks in the wrong order a volume can still seem
                # to start somewhere, but not where a table says.
                sure = any(p.get("detected") and not p.get("lost")
                           for p in scan.get("partitions") or [])
                return self._send(200, {
                    "definition": defn, "id": img.path, "info": img.info(),
                    "scheme": scan.get("scheme"), "volumes": found,
                    "recognised": sure})
            finally:
                img.close()

        if path == "/api/open":
            p = body.get("path")
            kind = body.get("kind")
            if kind is None and body.get("logical"):
                kind = "logical"
            if kind is None and p and s.case:
                kind = s.case.evidence_kind(p)
            if kind == "raid" or (p and raid_mod.is_set_id(p)):
                # An exhibit that is a RAID set is opened from its stored
                # definition, not from a path.
                defn = s.case.evidence_definition(p) if s.case else None
                if defn is None:
                    return self._send(400, {"error": _t("server.open.raid_definition")})
                try:
                    return self._send(200, s.open(
                        None, body.get("case"), self._claim(s, body),
                        add=bool(body.get("add")),
                        raid=raid_mod.clean_definition(defn)))
                except (ValueError, raid_mod.RaidError) as exc:
                    return self._send(400, {
                        "error": getattr(exc, "message", None) or str(exc)})
            kind = "file" if kind == "zip" else (kind or "image")
            if kind not in ("image", "file", "folder", "logical"):
                return self._send(400, {"error": _t("server.open.bad_kind") % kind})
            bundle = sparse_mod.bundle_of(p) \
                if p and kind in ("image", "folder") else None
            if bundle and (bundle == p or kind == "image"):
                # An Apple disk image that happens to be a folder: the disk
                # is the evidence, not the files it is stored in.
                kind = "bundle"
            if not p or not os.path.exists(p):
                return self._send(400, {"error": _t("server.open.file_found") % p})
            if kind in ("image", "file") and os.path.isdir(p):
                return self._send(400, {"error": _t("server.open.not_a_file") % p})
            if kind == "folder" and not os.path.isdir(p):
                return self._send(400, {"error": _t("server.open.not_a_folder") % p})
            want_logical = kind not in ("image", "bundle")
            if not body.get("add") and s.running_tasks():
                return self._send(409, self._tasks_busy(s, "replace what is open"))
            try:
                return self._send(200, s.open(p, body.get("case"),
                                              self._claim(s, body),
                                              add=bool(body.get("add")),
                                              logical=want_logical,
                                              password=body.get("password")
                                              or None))
            except casedb_mod.NotACase as exc:
                return self._send(400, {"error": str(exc)})
            except ewf_mod.PasswordNeeded as exc:
                if exc.wrong and s.case is not None:
                    s.case.log("evidence.unlock.failed", {"path": p})
                return self._send(400, {"error": exc.advice,
                                        "needs_password": True,
                                        "wrong": exc.wrong})
            except ewf_mod.UnsupportedContainer as exc:
                return self._send(400, {
                    "error": _t("server.open.read_by_strata") % exc.format,
                    "format": exc.format, "advice": exc.advice})

        if path == "/api/report/write":
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            dest = body.get("path") or os.path.join(
                os.path.dirname(s.case.path),
                "%s-report.html" % os.path.splitext(
                    os.path.basename(s.case.path))[0])
            _refuse_evidence_write(s, dest)
            try:
                got = report_mod.write(dest, _render_report(s))
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            except OSError as exc:
                return self._send(400, {"error": _t("server.report_write.could_write") % exc})
            s.case.log("report.write", {"path": got["path"],
                                        "bytes": got["bytes"]})
            return self._send(200, got)

        if path == "/api/hashes/similar":
            named = {row["id"]: row["label"]
                     for row in s.case.summary()["evidence"]}

            def run(progress):
                total, pairs = s.case.similar_pairs(
                    threshold=int(body.get("threshold") or 60),
                    progress=progress)
                for p in pairs:
                    for side in ("a", "b"):
                        p[side]["exhibit"] = named.get(
                            p[side].get("evidence_id"))
                return {"pairs": pairs, "total": total}

            return self._send(200, s.start_task(
                "similar", run, label=_t("server.similar.comparing")))

        if path == "/api/registry/report":
            across = bool(body.get("all_evidence"))
            targets = (list(s.items.values()) if across
                       else ([s.current] if s.current else []))

            def run(progress):
                out = []
                jobs = []
                for ev in targets:
                    for p in ev.volumes["partitions"]:
                        if p.get("allocated") and p.get("detected"):
                            jobs.append((ev, p))
                for n, (ev, p) in enumerate(jobs):
                    progress(n / max(1, len(jobs)))
                    try:
                        fs = s.fs(p["offset"], ev=ev)
                        entries = filesearch_mod.collect(fs, _root_node(fs))
                    except Exception as exc:
                        out.append({
                            "kind": None, "hive": p["slot"], "sections": [],
                            "unreadable": True, "exhibit": ev.label,
                            "evidence": ev.evidence_id, "part": p["offset"],
                            "partition": p["slot"], "size": p.get("size"),
                            "note": _t("server.unread.volume", exc)})
                        continue
                    for e in entries:
                        nm = (e.get("name") or "").lower()
                        if nm not in ("system", "software", "sam", "security",
                                      "ntuser.dat", "usrclass.dat"):
                            continue
                        if e.get("is_dir"):
                            continue
                        hive, head, error = None, None, None
                        try:
                            if (e.get("size") or 0) >= 4096:
                                hive = s.hive(p["offset"], e, ev=ev)
                        except Exception:
                            hive = None
                        if hive is None:
                            try:
                                fsx = s.fs(p["offset"], ev=ev)
                                head = fsx.read_file(e, 8 << 20)
                            except Exception as exc:
                                head, error = None, str(exc)
                        rep = regreport_mod.report(
                            hive, e.get("path") or e.get("name"), data=head,
                            whole=head is not None
                            and len(head) >= (e.get("size") or 0),
                            error=error)
                        if not rep.get("kind") and not rep.get("unreadable"):
                            continue
                        rep["exhibit"] = ev.label
                        rep["evidence"] = ev.evidence_id
                        rep["part"] = p["offset"]
                        rep["partition"] = p["slot"]
                        rep["size"] = e.get("size")
                        rep["deleted"] = bool(e.get("deleted"))
                        out.append(rep)
                progress(1.0)
                for ev in targets:
                    ev.registry = [h for h in out
                                   if h["evidence"] == ev.evidence_id]
                s.case.log("registry.report", {
                    "hives": len(out),
                    "unreadable": sum(1 for r in out if r.get("unreadable"))})
                return {"hives": out}

            return self._send(200, s.start_task(
                "registry", run, label="Reading well-known registry keys",
                detail="Machine identity, USB devices, networks joined, "
                       "auto-start programs, installed software, accounts and "
                       "user activity — read from the hives rather than "
                       "navigated to by hand."))

        if path == "/api/filetypes/scan":
            across = bool(body.get("all_evidence"))
            targets = (list(s.items.values()) if across
                       else ([s.current] if s.current else []))
            want_part = body.get("part")

            def run(progress):
                out = []
                jobs = []
                for ev in targets:
                    for p in ev.volumes["partitions"]:
                        if not (p.get("allocated") and p.get("detected")):
                            continue
                        if want_part is not None and p["offset"] != int(want_part):
                            continue
                        jobs.append((ev, p))
                for n, (ev, p) in enumerate(jobs):
                    base = n / max(1, len(jobs))
                    span = 1.0 / max(1, len(jobs))

                    def sub(frac, base=base, span=span):
                        progress(min(0.999, base + span * frac))

                    try:
                        fs = s.fs(p["offset"], ev=ev)
                        entries = filesearch_mod.collect(fs, _root_node(fs))
                    except Exception as exc:
                        out.append({"exhibit": ev.label, "partition": p["slot"],
                                    "error": str(exc)})
                        continue
                    r = filetype_mod.scan(fs, entries, progress=sub)
                    s.case.save_type_scan(ev.evidence_id, p["offset"], r)
                    out.append({
                        "exhibit": ev.label, "evidence": ev.evidence_id,
                        "partition": p["slot"], "part": p["offset"],
                        "filesystem": fs.name,
                        "checked": r["checked"],
                        "mismatches": r["mismatch_count"],
                        "high": sum(1 for m in r["mismatches"]
                                    if m["severity"] == "high"),
                        "census": r["census"],
                    })
                progress(1.0)
                return {"scans": out,
                        "mismatches": s.case.type_mismatches(),
                        "note": filetype_mod.scan(None, [])["note"]}

            return self._send(200, s.start_task(
                "filetypes", run, label="Verifying file types",
                detail="Reading the first few hundred bytes of every file and "
                       "comparing what it holds against what its name claims."))

        if path == "/api/dir/recurse":
            part = int(body.get("part") or 0)
            ev = s.evidence(body.get("ev")) or s.current
            try:
                fs = s.fs_at(part, snap=body.get("snap"), ev=ev)
            except ntfs_mod.EncryptedVolume as exc:
                return self._send(200, {"entries": [], "encrypted": True,
                                        "kind": exc.kind, "part": part,
                                        "error": str(exc)})
            if getattr(fs, "index_pending", None) and fs.index_pending():
                return self._send(200, {"building": True,
                                        "task": s.ensure_index(
                                            _index_key(part, body.get("snap")),
                                            fs, ev=ev)})
            node = body.get("node")
            handle = int(node) if node not in (None, "") else _root_node(fs)
            start = body.get("path") or "/"

            def run(progress):
                state = {}
                entries = filesearch_mod.collect(
                    fs, handle, path=start, state=state,
                    progress=lambda n: progress(0.0, count=n))
                progress(1.0, count=len(entries))
                return {
                    "entries": entries,
                    "part": part,
                    "root_path": start,
                    "truncated": bool(state.get("truncated")),
                    "budget": filesearch_mod.DEFAULT_BUDGET,
                }

            return self._send(200, s.start_task(
                "recurse", run,
                label=_t("server.recurse.label")
                      % (body.get("name") or start),
                detail=_t("server.recurse.detail")))

        if path == "/api/diff":
            # body: {"a": {"ev": <evidence_id?>, "part": <int>,
            #              "snap": <int?>},
            #         "b": {...}} -- ev omitted = current exhibit; snap
            # omitted = live volume. fold is optional (server decides).
            fold = bool(body.get("fold"))

            def side(spec):
                ev = s.evidence((spec or {}).get("ev")) or s.current
                part = int((spec or {}).get("part") or 0)
                snap = (spec or {}).get("snap")
                region = s.region(part, ev=ev)
                if snap in (None, ""):
                    return s.fs(part, ev=ev), ev, part, None
                snap = int(snap)
                # Not s.fs(): Session.fs caches by int offset only and a
                # snapshot fs instance would poison that cache; the
                # snapshot fs stays local to the task.
                try:
                    reader = vss_mod.open_snapshot(region, snap)
                except ValueError as exc:
                    raise _DiffSideError(str(exc))
                fs = ntfs_mod.open_fs(reader)
                return fs, ev, part, snap

            try:
                fa, ev_a, part_a, snap_a = side(body.get("a"))
                fb, ev_b, part_b, snap_b = side(body.get("b"))
            except _DiffSideError as exc:
                return self._send(400, {"error": str(exc)})
            except ntfs_mod.EncryptedVolume as exc:
                return self._send(200, {"encrypted": True, "kind": exc.kind,
                                        "error": str(exc)})

            # NTFS is case-preserving/case-insensitive; exFAT/FAT store
            # upcased names so folding is a no-op there; ext4/APFS stay
            # case-sensitive. The client may force folding with "fold".
            # Each side folds on its OWN filesystem type: an ext4-vs-NTFS
            # diff must not fold the ext4 side too, or two ext4 entries
            # differing only in case collapse into one and the other is
            # silently dropped from the whole diff.
            ignore_case_a = fold or getattr(fa, "name", "") == "NTFS"
            ignore_case_b = fold or getattr(fb, "name", "") == "NTFS"

            def run_diff(progress):
                state_a, state_b = {}, {}
                ea = filesearch_mod.collect(
                    fa, _root_node(fa), state=state_a,
                    progress=lambda n: progress(0.0, count=n))
                progress(0.5)
                eb = filesearch_mod.collect(
                    fb, _root_node(fb), state=state_b,
                    progress=lambda n: progress(0.5, count=n))
                progress(1.0)
                d = listingdiff_mod.compare(ea, eb,
                                            ignore_case_a=ignore_case_a,
                                            ignore_case_b=ignore_case_b)
                return {
                    "diff": d,
                    "a": {"ev": getattr(ev_a, "evidence_id", None),
                          "part": part_a, "snap": snap_a,
                          "truncated": bool(state_a.get("truncated")),
                          "unreadable": state_a.get("unreadable", 0)
                          + state_a.get("too_deep", 0)},
                    "b": {"ev": getattr(ev_b, "evidence_id", None),
                          "part": part_b, "snap": snap_b,
                          "truncated": bool(state_b.get("truncated")),
                          "unreadable": state_b.get("unreadable", 0)
                          + state_b.get("too_deep", 0)},
                }

            return self._send(200, s.start_task(
                "diff", run_diff, label=_t("server.diff.label"),
                detail=_t("server.diff.detail")))

        if path == "/api/evidence/select":
            ev = s.evidence(body.get("evidence_id"))
            if ev is None:
                return self._send(400, {"error": _t("server.evidence_select.such_evidence_item")})
            s.active_id = ev.evidence_id
            return self._send(200, s.state())

        if path == "/api/evidence/holdings":
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            ev_id = body.get("evidence_id")
            row = next((i for i in s.case.summary()["evidence"]
                        if i["id"] == ev_id), None)
            if row is None:
                return self._send(400, {"error": _t("server.evidence_select.such_evidence_item")})
            return self._send(200, {
                "evidence_id": ev_id, "path": row["path"],
                "label": row["label"],
                "holdings": s.case.evidence_holdings(ev_id),
            })

        if path == "/api/evidence/remove":
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            ev_id = body.get("evidence_id")
            gone = s.case.remove_evidence(ev_id)
            if gone is None:
                return self._send(400, {"error": _t("server.evidence_select.such_evidence_item")})
            s.close(ev_id)
            s.damaged = {k: v for k, v in s.damaged.items()
                         if v["evidence"] != int(ev_id)}
            gone["timelines"] = s.drop_timelines(
                ev_id, tagged=bool(gone.get("removed")))
            state = s.state()
            state["removed"] = gone
            return self._send(200, state)

        if path == "/api/evidence/close":
            if not s.close(body.get("evidence_id")):
                return self._send(400, {"error": _t("server.evidence_select.such_evidence_item")})
            return self._send(200, s.state())

        if path == "/api/case/new":
            cp = (body.get("path") or "").strip()
            if not cp:
                return self._send(400, {"error": _t("server.case_new.path_new_case")})
            cp = os.path.abspath(os.path.expanduser(cp))
            if not cp.lower().endswith(".strata"):
                cp += ".strata"
            if os.path.exists(cp):
                return self._send(400, {
                    "error": _t("server.case_new.there_already_file_open") % cp,
                    "exists": cp})
            parent = os.path.dirname(cp)
            if parent and not os.path.isdir(parent):
                return self._send(400, {
                    "error": _t("server.case_new.there_folder") % parent})
            if s.running_tasks():
                return self._send(409, self._tasks_busy(s, "start a new case"))
            try:
                return self._send(200, s.new_case(
                    cp, body.get("name"), self._claim(s, body)))
            except Exception as exc:
                return self._send(400, {
                    "error": _t("server.case_new.could_create_case") % exc})

        if path == "/api/case/close":
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            if s.running_tasks():
                return self._send(409, self._tasks_busy(s, "close the case"))
            return self._send(200, s.close_case())

        # Both of these change the case, so they are POST routes -- and they
        # sit ahead of the "no evidence open" gate below, because a case can
        # be opened with nothing loaded yet. The relocation used to be
        # served only on GET while the interface POSTed to it, so the move
        # never ran and legacy cases kept the whole index in the record.
        if path == "/api/index/relocate":
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            if not getattr(s.case, "index_pending", 0):
                return self._send(200, {"moved": 0, "nothing_to_do": True})

            def run(progress):
                return s.case.relocate_index(progress=progress)

            return self._send(200, s.start_task(
                "index-relocate", run,
                label=_t("server.index_relocate.label"),
                detail=_t("server.index_relocate.detail")))

        if path == "/api/case/compact":
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            if s.running_tasks():
                return self._send(409, self._tasks_busy(s, "compact the case"))

            def run(progress):
                return s.case.compact(progress=progress)

            return self._send(200, s.start_task(
                "case-compact", run,
                label=_t("server.case_compact.label"),
                detail=_t("server.case_compact.detail")))

        if path == "/api/case/forget":
            who = self._who(s, body.get("examiner"))
            cp = body.get("path")
            left = recents_mod.forget(who, cp)
            return self._send(200, {"cases": recents_mod.entries(who),
                                    "forgotten": cp, "remaining": len(left),
                                    "note": _t("server.case_forget.removed_from_list_only")})

        if path == "/api/case/open":
            cp = body.get("path")
            if not cp or not casedb_mod.is_case(cp):
                return self._send(400, {"error": _t(
                    "casedb.not_a_case" if cp and os.path.exists(cp)
                    else "server.case_peek.such_case_file") % cp})
            who = self._claim(s, body)
            if s.running_tasks():
                return self._send(409, self._tasks_busy(s, "open another case"))
            try:
                peek = Case(cp, read_only=True)
                items = peek.summary()["evidence"]
                peek.close()
            except Exception as exc:
                return self._send(400, {"error": _t("server.case_peek.strata_case_file") % exc})
            if not items:
                return self._send(200, s.open_case(cp, who))
            want = body.get("evidence_path")
            wanted = [want] if want else [i["path"] for i in items]

            kinds = {i["path"]: (i.get("kind")
                                 or casedb_mod.infer_kind(i["path"],
                                                          i.get("format")))
                     for i in items}
            # A RAID set is not a file: it is its definition, and it can be
            # opened when its members are there.
            defs = {}
            for i in items:
                if kinds.get(i["path"]) == "raid":
                    try:
                        defs[i["path"]] = raid_mod.clean_definition(
                            json.loads(i.get("definition") or "null"))
                    except (ValueError, TypeError):
                        defs[i["path"]] = None
            here, missing = [], []
            for path in wanted:
                k = kinds.get(path) or "image"
                if k == "raid":
                    gone = [m for m in raid_mod.member_paths(defs[path])
                            if not os.path.isfile(m)] if defs.get(path) \
                        else [path]
                    if gone:
                        missing.extend(gone)
                    else:
                        here.append(path)
                    continue
                if k != "folder" and sparse_mod.bundle_of(path):
                    here.append(path)
                    continue
                there = (os.path.isdir(path) if k == "folder"
                         else os.path.isfile(path))
                (here if there else missing).append(path)

            if not here:
                return self._send(400, {
                    "error": _t("server.case_open.case_refers_evidence_move") % missing[0],
                    "missing_evidence": missing[0],
                    "missing": missing, "case": cp})

            state = None
            failed = []
            for n, path in enumerate(here):
                try:
                    state = s.open(path, cp, who, add=n > 0,
                                   logical=(kinds.get(path) or "image")
                                   not in ("image", "raid"),
                                   raid=defs.get(path))
                except ewf_mod.PasswordNeeded as exc:
                    failed.append({"path": path, "error": exc.advice,
                                   "needs_password": True})
                except Exception as exc:
                    failed.append({"path": path, "error": str(exc)})
            if state is None and any(f.get("needs_password") for f in failed):
                # The case opens without it, and it is opened from there.
                state = s.open_case(cp, who)
            if state is None:
                return self._send(400, {
                    "error": _t("server.case_open.none_case_evidence_could"),
                    "failed": failed, "case": cp})
            if missing:
                state["missing_evidence_files"] = missing
            if failed:
                state["unreadable_evidence"] = failed
            return self._send(200, state)

        if path == "/api/pick":
            host = (self.client_address or ("",))[0]
            if host not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                return self._send(200, {"unavailable":
                    _t("server.pick.interface_running_same_machine")})
            if body.get("mode") == "probe":
                ok, why = nativedialog.available()
                return self._send(200, {"ok": ok} if ok
                                  else {"ok": False, "unavailable": why})
            try:
                chosen = nativedialog.ask(
                    body.get("mode") or "open",
                    title=body.get("title") or "",
                    initial_dir=body.get("dir") or "",
                    initial_file=body.get("file") or "",
                    kind=body.get("kind") or "image")
            except RuntimeError as exc:
                return self._send(200, {"unavailable": str(exc)})
            return self._send(200, {"path": chosen, "cancelled": not chosen})

        if path in ("/api/note", "/api/note/edit", "/api/note/retract"):
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            # The id is only meaningful in the case the note was read from;
            # a page still showing another case's notes must not act here.
            shown = body.get("case")
            if not shown or os.path.abspath(shown) != \
                    os.path.abspath(s.case.path):
                return self._send(409, {"error": _t("server.note.other_case"),
                                        "case": s.case.path,
                                        "notes": s.case.notes()})
            if path == "/api/note/retract":
                ok = s.case.retract_note(int(body.get("id") or 0))
                return self._send(200 if ok else 409, {
                    "retracted": ok, "notes": s.case.notes()} if ok else
                    {"error": _t("server.note.not_current")})
            try:
                if path == "/api/note":
                    nid = s.case.add_note(body.get("body"))
                else:
                    nid = s.case.edit_note(int(body.get("id") or 0),
                                           body.get("body"))
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            if nid is None:
                return self._send(409, {"error": _t("server.note.not_current")})
            return self._send(200, {"id": nid, "notes": s.case.notes()})

        if path in ("/api/case/template", "/api/case/template/delete"):
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            # An id and revision only mean something in the case they were
            # read from.
            shown = body.get("case")
            if not shown or os.path.abspath(shown) != \
                    os.path.abspath(s.case.path):
                return self._send(409, {"error": _t("server.case.other_case"),
                                        "case": s.case.path,
                                        "templates": s.case.templates()})
            tid, rev = body.get("id"), body.get("revision")
            if (tid is not None and (isinstance(tid, bool)
                                     or not isinstance(tid, int))) or \
                    (rev is not None and (isinstance(rev, bool)
                                          or not isinstance(rev, int))):
                return self._send(400, {"error": _t("server.template.ids")})
            if path.endswith("/delete"):
                if tid is None or rev is None:
                    return self._send(400, {"error": _t("server.template.ids")})
                if not s.case.delete_template(tid, rev):
                    return self._send(409, {
                        "error": _t("server.template.changed"),
                        "templates": s.case.templates()})
                return self._send(200, {"templates": s.case.templates()})
            if (tid is None) != (rev is None):
                return self._send(400, {"error": _t("server.template.ids")})
            try:
                saved = s.case.save_template(body.get("template"), tid, rev)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            if saved is None:
                return self._send(409, {"error": _t("server.template.changed"),
                                        "templates": s.case.templates()})
            return self._send(200, {"id": saved["id"],
                                    "template": saved,
                                    "templates": s.case.templates()})

        if path == "/api/case/prefs":
            if not s.case:
                return self._send(400, {"error": _t("server.export.case_open")})
            shown = body.get("case")
            if not shown or os.path.abspath(shown) != \
                    os.path.abspath(s.case.path):
                return self._send(409, {"error": _t("server.case.other_case"),
                                        "case": s.case.path})
            if "folder_columns" not in body:
                return self._send(400, {"error": _t("casepref.nothing_to_set")})
            try:
                cols = s.case.set_folder_columns(body["folder_columns"])
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            return self._send(200, {"case": s.case.path,
                                    "folder_columns": cols})

        if not s.image:
            return self._send(409, {"error": _t("server.case_peek.evidence_open")})
        if s.pinned_elsewhere:
            return self._send(409, {"error": _t("server.exhibit.not_open")})

        if path == "/api/structure/preview":
            # A template applied to the bytes at one offset, without saving
            # it: what the editor shows as an examiner builds a structure.
            try:
                tpl = structure_mod.validate_template(body.get("template"))
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            off, base = body.get("offset"), body.get("part") or 0
            if isinstance(off, bool) or not isinstance(off, int) \
                    or isinstance(base, bool) or not isinstance(base, int) \
                    or off < 0 or base < 0:
                return self._send(400, {"error": _t("server.template.offset")})
            at = base + off
            size = s.image.size
            if at >= size:
                return self._send(400, {
                    "error": _t("server.template.offset_past_end") % (
                        at, size)})
            extent = max(f["offset"] + f["size"] for f in tpl["fields"])
            # A logical volume's bytes are not always next to its start.
            data = (s.region(base).read_at(off, extent)
                    if base in getattr(s.volumes, "regions", {})
                    else s.image.read_at(at, extent))
            got = structure_mod.preview(tpl, data, at)
            got.update(offset=at, image_size=size,
                       read=len(data), short=len(data) < extent)
            return self._send(200, got)

        if path == "/api/verify":
            def run(progress):
                r = s.image.verify(progress)
                s.case.record_verification(s.evidence_id, r)
                return r
            return self._send(200, s.start_task("Verify acquisition hashes", run))

        if path == "/api/profile":
            part = body.get("part")
            entry = body.get("entry")
            if entry:
                fs = s.fs_at(part or 0, snap=body.get("snap"))
                stream = body.get("stream") or ""
                try:
                    info = fs.stat(entry, stream) if stream else fs.stat(entry)
                except Exception:
                    info = {}
                size = info.get("size")
                if size is None:
                    size = entry.get("size") or 0
                cur = s.current
                src = FileRegion(fs, entry, size, stream,
                                 cur.file_bytes if cur is not None else None)
            else:
                src = s.region(part) if part is not None else s.image
            buckets = int(body.get("buckets", 2048))
            def run(progress):
                return profile_mod.profile(src, buckets=buckets, progress=progress)
            return self._send(200, s.start_task("Profile evidence", run))

        if path == "/api/carve":
            part = body.get("part")
            src = s.region(part) if part is not None else s.image
            exts = body.get("extensions")
            custom = body.get("custom") or []
            if exts is not None and not (isinstance(exts, list) and all(
                    isinstance(e, str) for e in exts)):
                return self._send(400, {"error": _t("server.carve.bad_types")})
            if not isinstance(custom, list) or \
                    len(custom) > carve_mod.CUSTOM_LIMITS["count"]:
                return self._send(400, {"error": _t(
                    "server.carve.too_many_custom",
                    carve_mod.CUSTOM_LIMITS["count"])})
            try:
                sigs, custom = carve_mod.signatures_for(exts, custom)
            except carve_mod.SignatureError as exc:
                return self._send(400, {"error": _carve_error(exc),
                                        "field": exc.key})
            if not sigs:
                return self._send(400, {"error": _t("server.carve.nothing_selected")})
            unalloc = body.get("unallocated_only", True)
            partial = body.get("partial", True) is not False
            alignment = int(body.get("alignment", 512))
            align_base = 0
            # The largest file to carve; none unless the examiner sets one.
            max_size = body.get("max_size") or None
            if max_size is not None and (
                    isinstance(max_size, bool) or
                    not isinstance(max_size, int) or max_size < 512):
                return self._send(400, {"error": _t("server.carve.bad_max")})
            if part is not None:
                try:
                    fs = s.fs(part)
                except Exception:
                    fs = None
                if fs is not None:
                    # Each separately: a reader without a cluster size must
                    # not also lose the list of space in use.
                    align_base = getattr(fs, "data_offset", 0) or 0
                    if alignment == 0:
                        alignment = (getattr(fs, "cluster_size", 0)
                                     or getattr(fs, "block_size", 0) or 512)
            # The whole image, or a volume that cannot be read, has no cluster
            # size: files start on its sectors.
            alignment = alignment or 512
            ev = s.current

            def run(progress):
                ended = {}
                space = _CarveSpace(s, ev, part)
                exclude = space.used if unalloc else []
                hits = carve_mod.carve(src, exclude=exclude,
                                       alignment=alignment, align_base=align_base,
                                       progress=progress, signatures=sigs,
                                       partial=partial, ended=ended,
                                       max_size=max_size)
                over = ended.get("over") or []
                counts = space.mark(hits)
                s.case.log("carve.run", {"part": part, "hits": len(hits),
                                         "partial_hits": sum(
                                             1 for h in hits
                                             if h.get("partial")),
                                         "partial_photos": partial,
                                         "unallocated_only": unalloc,
                                         "allocated_ranges_excluded":
                                             len(exclude),
                                         "volumes_not_checked": space.unread,
                                         "starting_in": counts,
                                         "stopped_at": ended.get("at"),
                                         "largest_file": max_size,
                                         "larger_left_out": len(over),
                                         "alignment": alignment,
                                         "types": (sorted(set(exts))
                                                   if exts is not None
                                                   else "all"),
                                         "custom": custom})
                return {"hits": hits, "excluded_ranges": len(exclude),
                        "space": counts, "unallocated_only": unalloc,
                        "volumes_not_checked": space.unread,
                        "stopped_at": ended.get("at"),
                        "max_size": max_size, "larger": len(over),
                        "larger_first": over[:100],
                        "base": part or 0}
            return self._send(200, s.start_task(
                "Carve for files", run, keep=("carve", part or 0)))

        if path == "/api/free-space":
            part = int(body.get("part") or 0)
            ev = s.evidence(body.get("ev")) or s.current
            try:
                fs = s.fs(part, ev=ev)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            if not hasattr(fs, "search_free_space"):
                return self._send(400, {"error": _t(
                    "server.free_space.not_here")})

            def run(progress):
                more = fs.search_free_space(progress)
                g = fs.gone
                done = {"part": part, "found": more, "searched": g.searched,
                        "free": g.free}
                s.case.log("deleted.free_space", done)
                return done
            return self._send(200, s.start_task(
                "Search free space for deleted files", run))

        if path == "/api/search":
            part = body.get("part")
            src = s.region(part) if part is not None else s.image
            terms = [t for t in body.get("terms", []) if t]
            if not terms:
                return self._send(400, {"error": _t("server.search.enter_least_one_term")})
            encs = body.get("encodings", ["ascii", "utf-16le"])
            if not encs:
                return self._send(400, {"error": _t("server.search.no_encoding")})
            rx = bool(body.get("regex"))

            def run(progress):
                cov = {}
                hits = profile_mod.search(src, terms, encodings=encs, regex=rx,
                                          case_sensitive=body.get("case_sensitive",
                                                                  False),
                                          progress=progress, coverage=cov)
                s.case.log("search.run", {"terms": terms, "encodings": encs,
                                          "regex": rx, "hits": len(hits),
                                          "truncated": cov["truncated"]})
                return {"hits": hits, "base": part or 0,
                        "truncated": cov["truncated"],
                        "complete_to": cov["complete_to"]}
            return self._send(200, s.start_task("Search evidence", run))

        if path == "/api/timeline":
            scope = body.get("scope") or "volume"
            include_accessed = bool(body.get("include_accessed", True))
            extra = {"built_at": casedb_mod.utcnow(),
                     "examiner": s.case.examiner if s.case else None,
                     "include_accessed": include_accessed,
                     "note": timeline_mod.NOTE}

            if scope == "tagged":
                if not s.case:
                    return self._send(400, {"error": _t("server.export.case_open")})
                rows = s.case.tagged()
                if not rows:
                    return self._send(400, {"error": _t("server.timeline.nothing_tagged")})
                for r in rows:
                    held = s.items.get(r["evidence_id"])
                    r["exhibit"] = held.label if held else None
                key = "tagged"
                dest = s.timeline_path(key, create=True)
                label = _t("server.timeline.tagged_label")

                def run(progress):
                    def open_volume(ev_id, part, snap=None):
                        ev = s.items.get(ev_id)
                        if ev is None:
                            raise LookupError("exhibit_not_open")
                        try:
                            fs = s.fs_at(part, snap=snap, ev=ev)
                        except ntfs_mod.EncryptedVolume:
                            raise LookupError("volume_locked")
                        except Exception:
                            raise LookupError("volume_unreadable")
                        if getattr(fs, "index_pending", None) \
                                and fs.index_pending():
                            fs.build_tree(progress=lambda p: progress(p * 0.5))
                        return fs

                    writer = timeline_mod.Writer(dest)
                    try:
                        out = timeline_mod.build_tagged(
                            writer, rows, open_volume,
                            include_accessed=include_accessed,
                            start=body.get("start"), end=body.get("end"),
                            progress=lambda n: progress(0.5, count=n),
                            extra=extra)
                    except BaseException:
                        writer.abandon()
                        raise
                    s.case.log("timeline.build", {
                        "scope": "tagged", "events": out["count"],
                        "files": out["files"], "flagged": out["flagged"],
                        "tagged": out["tagged"],
                        "unresolved": out["unresolved_count"],
                        "truncated": out["truncated"]})
                    out["key"] = key
                    return out
            else:
                part = body.get("part")
                if part is None:
                    return self._send(400, {"error":
                                            _t("server.timeline.choose_partition_build_timeline")})
                part = int(part)
                ev = s.evidence(body.get("ev"))
                if ev is None:
                    return self._send(400, {"error": _t("server.evidence_select.such_evidence_item")})
                try:
                    fs = s.fs(part, ev=ev)
                except ntfs_mod.EncryptedVolume as exc:
                    return self._send(400, {"error": str(exc)})
                key = "ev%d-p%d" % (ev.evidence_id, part)
                dest = s.timeline_path(key, create=True)
                label = ev.label
                lists = [s.reading(ev, part, k) for k in s.lists_read(
                    ev, part)] if body.get("lists", True) else []
                extra["lists_left_out"] = not body.get("lists", True)

                def run(progress):
                    if getattr(fs, "index_pending", None) and fs.index_pending():
                        fs.build_tree(progress=lambda p: progress(p * 0.3))
                    writer = timeline_mod.Writer(dest)
                    try:
                        out = timeline_mod.build_volume(
                            writer, fs, ev=ev.evidence_id, exhibit=ev.label,
                            part_offset=part, include_accessed=include_accessed,
                            start=body.get("start"), end=body.get("end"),
                            progress=lambda n: progress(0.3, count=n),
                            extra=extra, lists=[r for r in lists if r])
                    except BaseException:
                        writer.abandon()
                        raise
                    if s.case:
                        s.case.log("timeline.build", {
                            "scope": "volume", "evidence_id": ev.evidence_id,
                            "part": part, "events": out["count"],
                            "files": out["files"], "flagged": out["flagged"],
                            "lists": {x["kind"]: x["events"]
                                      for x in out["lists"]},
                            "truncated": out["truncated"]})
                    out["key"] = key
                    return out

            return self._send(200, s.start_task(
                "timeline", run,
                label=_t("server.timeline.label") % label,
                detail=_t("server.timeline.detail")))

        if path == "/api/journal":
            part = body.get("part")
            fs = s.fs(part if part is not None else 0)
            if not hasattr(fs, "journal_info"):
                return self._send(400, {"error": _t("server.journal.filesystem_journal_strata_read")})
            info = fs.journal_info()
            node = body.get("inode")
            if node:
                versions = fs.journal.inode_versions(int(node))
                info["versions"] = [
                    {k: v for k, v in ver.items() if k != "inode"}
                    for ver in versions]
            s.case.log("journal.read", {"part": part, "inode": node})
            return self._send(200, info)

        if path == "/api/bookmark":
            bid = s.case.add_bookmark(
                s.evidence_id, int(body["offset"]), int(body.get("length", 1)),
                body.get("label", ""), body.get("note", ""),
                body.get("tags", []), body.get("source", ""),
                category=body.get("category", ""),
                colour=body.get("colour", ""),
                in_report=body.get("in_report", True),
                frame=body.get("frame", "media"),
                part=body.get("part"), node=body.get("node"),
                stream=body.get("stream"), mark_in=body.get("mark_in"),
                snap=body.get("snap"),
                snap_name=None if body.get("snap") is None else
                s.snapshot_label(int(body.get("part") or 0), body["snap"]))
            return self._send(200, {"id": bid})

        if path == "/api/bookmark/update":
            fields = {k: body[k] for k in
                      ("label", "note", "category", "colour", "in_report")
                      if k in body}
            ok = s.case.update_bookmark(int(body["id"]), **fields)
            return self._send(200 if ok else 404,
                              {"updated": ok} if ok else
                              {"error": _t("server.bookmark_update.such_bookmark")})

        if path == "/api/bookmark/remove":
            ok = s.case.remove_bookmark(int(body["id"]))
            return self._send(200, {"removed": ok})

        if path == "/api/tag":
            items = body.get("items") or ([body["item"]] if body.get("item") else [])
            tag = (body.get("tag") or "").strip()
            if not tag:
                return self._send(400, {"error": _t("server.tag.tag_needs_name")})
            if not items:
                return self._send(400, {"error": _t("server.tag.nothing_tag")})
            part, snap = int(body.get("part") or 0), body.get("snap")
            named = None if snap is None else s.snapshot_label(part, snap)
            ids = [s.case.tag_item(s.evidence_id, it, tag, body.get("note", ""),
                                   part, snap=snap, snap_name=named,
                                   came_from=_came_from(s, part, it, snap))
                   for it in items]
            return self._send(200, {"ids": ids, "count": len(ids),
                                    "counts": s.case.tag_counts(
                                        s.evidence_id)})

        if path == "/api/tag/remove":
            ok = s.case.untag_item(int(body["id"]))
            return self._send(200, {"removed": ok,
                                    "counts": s.case.tag_counts(
                                        s.evidence_id)})

        if path == "/api/search/files":
            terms = [t for t in body.get("terms", []) if t]
            if not terms:
                return self._send(400, {"error": _t("server.search.enter_least_one_term")})

            try:
                filters = filesearch_mod.clean_filters(body.get("filters"))
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})

            raw_part = body.get("part")
            one = None if raw_part in (None, "") else int(raw_part)

            targets, skipped, sealed = [], [], []
            for p in (s.volumes.get("partitions") or []):
                if one is not None and p.get("offset") != one:
                    continue
                if one is None and not (p.get("allocated")
                                        and p.get("detected")):
                    continue
                try:
                    targets.append((p, s.fs(p["offset"])))
                except Exception as exc:
                    if isinstance(exc, ntfs_mod.EncryptedVolume):
                        sealed.append(str(exc))
                    skipped.append({"part": p.get("offset"),
                                    "label": p.get("slot"),
                                    "reason": str(exc)})
            if one is not None and not targets:
                return self._send(400, {
                    "error": next(iter(sealed), None) or _t(
                        "server.search_files.supported_filesystem_partition")})
            if not targets:
                return self._send(400, {
                    "error": _t("server.search_files.filesystem_image_search_use"),
                    "skipped": skipped})

            def run(progress):
                merged = None
                n = len(targets)
                for i, (p, fs) in enumerate(targets):
                    root = getattr(fs, "root_node", None)
                    if root is None:
                        root = {"NTFS": 5, "ext4": 2, "ext3": 2, "ext2": 2,
                                "APFS": 2}.get(fs.name, 0)
                    got = filesearch_mod.search(
                        fs, terms, root_node=root,
                        mode=body.get("mode", "both"),
                        encodings=body.get("encodings",
                                           ["ascii", "utf-16le"]),
                        regex=bool(body.get("regex")),
                        case_sensitive=bool(body.get("case_sensitive")),
                        filters=filters,
                        scan_bytes=(None if body.get("full") else
                                    int(body.get("scan_bytes")
                                        or filesearch_mod.DEFAULT_SCAN_BYTES)),
                        progress=(lambda f, i=i: progress((i + f) / n)))
                    if got.get("error"):
                        return got
                    if s.case and s.evidence_id is not None:
                        matched = hashing_mod.matched_hash_map(
                            s.case, s.evidence_id, p["offset"])
                        if matched:
                            hashing_mod.annotate_hits(
                                got.get("hits") or [], matched)
                    for h in got.get("hits") or []:
                        h["part"] = p["offset"]
                        h["volume"] = p.get("slot")
                        h["came_from"] = origin_mod.of(fs, h["entry"])
                    merged = _merge_search(merged, got)
                merged["partitions_searched"] = [
                    {"part": p["offset"], "label": p.get("slot"),
                     "fs": p.get("detected")} for p, _fs in targets]
                merged["partitions_skipped"] = skipped
                return merged

            label = ("Searching files" if one is not None
                     else "Searching every filesystem")
            t = s.start_task("search-files", run, label=label,
                             detail="Reading each allocated file in turn.")
            s.case.log("search.files", {"terms": terms,
                                        "part": one if one is not None
                                        else "all",
                                        "mode": body.get("mode", "both")})
            return self._send(200, t)

        if path == "/api/evtx":
            part = int(body.get("part") or 0)
            fs = s.fs_at(part, snap=body.get("snap"))
            entry = body.get("entry")
            if not entry:
                # No file named: every event log on the volume, as one
                # timeline across logs.
                root = _root_node(fs)

                def sweep(progress):
                    files = [e for e in filesearch_mod.collect(fs, root)
                             if not e.get("is_dir") and (e.get("size") or 0)
                             and (e.get("name") or "").lower()
                             .endswith((".evtx", ".evt"))]
                    found = [e for e in files
                             if e["name"].lower().endswith(".evtx")]
                    old = [e.get("path") or e["name"] for e in files
                           if e["name"].lower().endswith(".evt")]
                    # A live log sorts before a deleted one of the same path.
                    found.sort(key=lambda e: ((e.get("path") or "").lower(),
                                              bool(e.get("deleted"))))
                    logs = [(e.get("name"), e.get("path"),
                             LogReader(fs, e), e.get("size"),
                             bool(e.get("deleted")))
                            for e in found]
                    r = evtx_mod.sweep(logs, progress=progress)
                    for row, e in zip(r["logs"], found):
                        row["entry"] = e
                    if old:
                        r["note"] = " ".join(filter(None, (
                            _t("server.unread.evt", len(old),
                               "; ".join(old[:10])), r.get("note"))))
                    logs = [x for x in _linux_unread(s, part)
                            if x["kind"] == "read"]
                    if logs:
                        r["note"] = " ".join(filter(None, (
                            _t("server.unread.linux_logs"),
                            r.get("note"))))
                    return r

                return self._send(200, s.start_task(
                    "evtx", sweep, label="Reading event logs",
                    detail="Every .evtx file on the volume, merged into one "
                           "timeline across logs.",
                    keep=("evtx", part)))
            limit = int(body.get("limit") or 2000)
            offset = int(body.get("offset") or 0)

            def run(progress):
                data = fs.read_file(entry, 256 << 20)
                r = evtx_mod.parse(data, max_records=limit, progress=progress,
                                   offset=offset)
                if r is None:
                    return {"error": _t("server.evtx.event_log")}
                r["total"] = evtx_mod.count_records(data)
                return r

            return self._send(200, s.start_task(
                "evtx", run, label="Decoding %s" % (entry.get("name") or "event log"),
                detail="Resolving binary XML templates for every record."))

        if path == "/api/sqlite":
            part = int(body.get("part") or 0)
            fs = s.fs_at(part, snap=body.get("snap"))
            entry = body.get("entry")
            if not entry:
                return self._send(400, {"error": _t("server.sqlite.pick_database")})

            def run(progress):
                progress(0.05)
                db = _open_sqlite(fs, entry)
                if not db:
                    return {"error": _t("server.sqlite.sqlite_database")}
                progress(0.3)
                out = {"info": db.info(), "tables": [], "kind": None}
                for t in db.tables():
                    out["tables"].append({"name": t["name"],
                                          "columns": t["columns"],
                                          "sql": t.get("sql")})
                out["kind"] = browser_mod.identify(db)
                progress(0.5)
                want = body.get("table")
                if want:
                    got = db.read_table(want, int(body.get("limit") or 5000))
                    cols, decoded = sqlitehints_mod.decode_rows(
                        want, got.get("columns"), got.get("rows"))
                    got["decoded_columns"] = cols
                    got["decoded"] = decoded
                    got["rows"] = _exact(got["rows"])
                    out["table"] = got
                if body.get("recover"):
                    progress(0.7)
                    out["recovered"] = _exact(db.recover(
                        limit=int(body.get("recover_limit") or 5000)))
                progress(1.0)
                return out

            return self._send(200, s.start_task(
                "sqlite", run,
                label="Reading %s" % (entry.get("name") or "database"),
                detail="Walking b-tree pages directly, not through a driver."))

        if path == "/api/ese":
            part = int(body.get("part") or 0)
            fs = s.fs_at(part, snap=body.get("snap"))
            entry = body.get("entry")
            if not entry:
                return self._send(400, {"error": _t("server.sqlite.pick_database")})

            def run(progress):
                progress(0.05)
                data = fs.read_file(entry, 512 << 20)
                db = esedb_mod.open_db(data)
                if not db:
                    return {"error": _t("server.ese.not_ese")}
                progress(0.3)
                info = db.info()
                size = entry.get("size") or 0
                if size > len(data):
                    info["findings"].append(
                        _t("server.ese.truncated", len(data), size))
                out = {"info": info, "tables": info.get("tables") or []}
                want = body.get("table")
                if want:
                    try:
                        table = db.table(want)
                    except esedb_mod.EseError:
                        table = None
                    if table is None:
                        out["error_table"] = _t("server.ese.no_table", want)
                    else:
                        progress(0.5)
                        limit = int(body.get("limit") or 2000)
                        got = db.rows(table, limit=limit)
                        named = [(c["name"] or "column_%d" % c["id"], c)
                                 for c in table["columns"]]
                        cols = [n for n, _c in named]
                        seen = set(cols)
                        for row in got["rows"]:
                            for k in row:
                                if k not in seen:
                                    seen.add(k)
                                    cols.append(k)
                        out["table"] = {
                            "name": want, "columns": cols,
                            "types": {n: c.get("type_name") for n, c in named},
                            "rows": [_exact({k: _ese_cell(v)
                                             for k, v in row.items()})
                                     for row in got["rows"]],
                            "read": got.get("read", 0),
                            "skipped": got.get("skipped", 0),
                            "markers": got.get("markers", 0),
                            "truncated": bool(got.get("truncated")),
                            "limit": limit, "note": got.get("note"),
                        }
                progress(1.0)
                return out

            return self._send(200, s.start_task(
                "ese", run,
                label="Reading %s" % (entry.get("name") or "database"),
                detail="Walking ESE pages directly, not through Windows."))

        if path == "/api/browser":
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            root = _root_node(fs)

            def run(progress):
                found, history, downloads, cookies = [], [], [], []
                notes, unread, lost, safari = [], [], [], []
                others, reused = [], 0
                entries = filesearch_mod.collect(fs, root)
                total = max(1, len(entries))
                for i, e in enumerate(entries):
                    if i % 64 == 0:
                        progress(i / total)
                    if e.get("is_dir") or not (e.get("size") or 0):
                        continue
                    if browsercache_mod.classify(e):
                        continue                  # read by collect() below
                    nm = (e.get("name") or "").lower()
                    if browser_mod.is_internet_explorer(e.get("path")):
                        unread.append(e.get("path"))
                        continue
                    if safari_mod.classify(e.get("path")):
                        safari.append(e)
                        continue
                    if safari_mod.is_other(e.get("path")):
                        others.append(e.get("path"))
                        continue
                    if not (nm in _BROWSER_FILES or nm.endswith(".sqlite")):
                        continue
                    try:
                        head = fs.read_file(e, 16)
                    except reused_mod.AnothersContent:
                        reused += 1
                        continue
                    except Exception:
                        lost.append(e.get("path"))
                        continue
                    if not sqlitedb_mod.looks_like_sqlite(head):
                        continue
                    try:
                        db = _open_sqlite(fs, e)
                    except Exception:
                        db = None
                    if not db:
                        lost.append(e.get("path"))
                        continue
                    kind = browser_mod.identify(db)
                    if kind:
                        notes.extend(
                            "%s: %s" % (e.get("path"), x) for x in db.findings
                            if x not in sqlitedb_mod.NOTHING_NEWER)
                    elif nm in _BROWSER_FILES and (
                            db.unreadable or not db.tables()):
                        lost.append(e.get("path"))
                    product = browser_mod.product_from_path(e.get("path"))
                    gone = {"deleted": True, "note": "from a deleted file"} \
                        if e.get("deleted") else {}
                    found.append({"path": e.get("path"), "name": e.get("name"),
                                  "kind": kind, "product": product,
                                  "size": e.get("size"),
                                  "deleted": bool(gone)})
                    h = browser_mod.by_app(browser_mod.history(db) or [],
                                           e.get("path"))
                    for r in h:
                        r.update(gone, product=product, db=e.get("path"))
                    history += h
                    for d in browser_mod.downloads(db) or []:
                        d.update(gone, product=product, db=e.get("path"))
                        downloads.append(d)
                    for c in browser_mod.cookies(db) or []:
                        c.update(gone, product=product, db=e.get("path"))
                        cookies.append(c)
                    if body.get("recover"):
                        for r in browser_mod.recovered_urls(db):
                            r["product"] = product
                            r["db"] = e.get("path")
                            history.append(r)
                for e, got in _read_safari(fs, entries, safari,
                                           body.get("recover"), notes):
                    if got is None:
                        lost.append(e.get("path"))
                        continue
                    found.append(got["file"])
                    history += got["history"]
                    downloads += got["downloads"]
                got = browsercache_mod.collect(fs, entries)
                cache, cache_skipped = got["rows"], got["skipped"]
                cache.sort(key=lambda c: c.get("last_modified")
                           or c.get("last_fetched") or "", reverse=True)
                history.sort(key=lambda r: r.get("visited_at") or "",
                             reverse=True)
                progress(1.0)
                cookies.sort(key=lambda c: (c.get("host") or "",
                                            c.get("name") or ""))
                if reused:
                    notes.append(_t("server.reused", format(reused, ",")))
                if unread:
                    notes.insert(0, "Strata does not read the history of "
                                 "Internet Explorer, or of Edge before 2020. "
                                 "This volume has %d file%s of it, the first "
                                 "at %s. Read %s with another tool." % (
                                     len(unread), "s"[:len(unread) > 1],
                                     unread[0],
                                     "them" if len(unread) > 1 else "it"))
                if others:
                    notes.append(_t("server.unread.safari", len(others),
                                    "; ".join(others[:10])))
                if lost:
                    notes.insert(0, _t("server.unread.databases", len(lost),
                                       "; ".join(lost[:10])))
                cache_findings = notes + got["findings"]
                for what, n in (("history", len(history)),
                                ("cookie", len(cookies))):
                    if n > 20000:
                        cache_findings.append(
                            "Only %s of the %s %s records are listed: the "
                            "%s. The databases' own tables hold them all." % (
                                "20,000", format(n, ","), what,
                                "latest" if what == "history" else
                                "first by site"))
                return {"databases": found, "history": history[:20000],
                        "downloads": downloads,
                        "cookies": cookies[:20000],
                        "cookie_count": len(cookies),
                        "history_count": len(history),
                        "cache": cache,
                        "cache_count": got["count"],
                        "cache_skipped": cache_skipped,
                        "findings": cache_findings}

            return self._send(200, s.start_task(
                "browser", run, label="Collecting browser history",
                detail="Identifying databases by schema, then joining visits "
                       "to URLs.",
                keep=("browser", part)))

        if path == "/api/leveldb":
            part = int(body.get("part") or 0)
            fs = s.fs_at(part, snap=body.get("snap"))
            entry = body.get("entry")

            def run(progress):
                if entry:
                    data = fs.read_file(entry, 256 << 20)
                    nm = (entry.get("name") or "").lower()
                    r = (leveldb_mod.read_log(data) if nm.endswith(".log")
                         else leveldb_mod.read_sst(data))
                    if not r:
                        return {"error": _t("server.leveldb.leveldb_table_log")}
                    progress(1.0)
                    return {"rows": leveldb_mod.summarise(r["entries"]),
                            "local_storage": leveldb_mod.local_storage(
                                r["entries"], r["sequences"]),
                            "findings": r.get("findings", []),
                            "count": len(r["entries"])}
                root = _root_node(fs)
                entries = filesearch_mod.collect(fs, root)
                total = max(1, len(entries))
                rows, stores, by_store, failed, reused = [], {}, {}, 0, 0
                for i, e in enumerate(entries):
                    if i % 64 == 0:
                        progress(i / total)
                    if e.get("is_dir") or not (e.get("size") or 0):
                        continue
                    nm = (e.get("name") or "").lower()
                    pth = e.get("path") or ""
                    is_tbl = nm.endswith((".ldb", ".sst"))
                    is_log = nm.endswith(".log") and any(
                        k in pth for k in ("Local Storage", "Session Storage",
                                           "IndexedDB", "Sync Data", "leveldb"))
                    if not (is_tbl or is_log):
                        continue
                    try:
                        data = fs.read_file(e, 128 << 20)
                        r = (leveldb_mod.read_log(data) if is_log
                             else leveldb_mod.read_sst(data))
                    except reused_mod.AnothersContent:
                        reused += 1
                        continue
                    except Exception:
                        failed += 1
                        continue
                    if not r:
                        failed += 1
                        continue
                    store = next((k for k in ("Local Storage", "Session Storage",
                                              "IndexedDB", "Sync Data")
                                  if k in pth), "other")
                    stores[store] = stores.get(store, 0) + len(r["entries"])
                    folder = (e.get("path") or "").rpartition("/")[0]
                    for row in leveldb_mod.local_storage(
                            r["entries"], r["sequences"]):
                        row["store"] = store
                        row["file"] = e.get("path")
                        if e.get("deleted"):
                            row["file_deleted"] = True
                        by_store.setdefault(folder, []).append(row)
                        rows.append(row)
                for of_one in by_store.values():
                    leveldb_mod.mark_older(of_one)
                progress(1.0)
                rows.sort(key=lambda x: (bool(x.get("deleted")), x["older"]))
                return {"local_storage": rows[:20000], "stores": stores,
                        "unreadable": failed, "reused": reused,
                        "total": len(rows)}

            return self._send(200, s.start_task(
                "leveldb", run, label="Reading LevelDB stores",
                detail="Snappy-compressed tables plus the write-ahead logs, "
                       "where the most recent writes live.",
                keep=("leveldb", part)))

        if path == "/api/appcompat":
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            root = _root_node(fs)

            def run(progress):
                out = {"amcache": None, "shimcache": [], "findings": []}
                entries = filesearch_mod.collect(fs, root)
                progress(0.65)
                folders = [w for w in _windows_folders(entries)
                           if w.get("amcache") or w.get("system")]
                several = len(folders) > 1
                out["findings"] += _several_windows(
                    [w["path"] for w in folders])
                if not any(w.get("amcache") for w in folders):
                    out["findings"].append("No Amcache.hve on this volume.")
                if not any(w.get("system") for w in folders):
                    out["findings"].append("No SYSTEM hive on this volume.")
                for i, w in enumerate(folders):
                    progress(0.65 + 0.35 * i / len(folders))
                    if w.get("amcache"):
                        name = _named("Amcache.hve", w["path"], several)
                        h = s.hive(part, w["amcache"])
                        if not h:
                            out["findings"].append(_t(
                                "server.unread.hive", w["amcache"]["path"]))
                        else:
                            got = appcompat_mod.parse_amcache(h)
                            for r in got["files"] + got["programs"]:
                                r["hive"] = w["amcache"]["path"]
                            if several:
                                for r in got["files"] + got["programs"]:
                                    r["windows"] = w["path"] or "/"
                            if out["amcache"] is None:
                                out["amcache"] = got
                            else:
                                for k in ("files", "programs", "findings"):
                                    out["amcache"][k] += got[k]
                            out["findings"] += _replay_notes(h, name) \
                                + _lost_notes(h, name)
                    if w.get("system"):
                        name = _named("SYSTEM", w["path"], several)
                        h = s.hive(part, w["system"])
                        if not h:
                            out["findings"].append(_t(
                                "server.unread.hive", w["system"]["path"]))
                        else:
                            for c in appcompat_mod.shimcache_from_system(h):
                                c["hive"] = w["system"]["path"]
                                if several:
                                    c["windows"] = w["path"] or "/"
                                out["shimcache"].append(c)
                            out["findings"] += _replay_notes(h, name) \
                                + _lost_notes(h, name)
                progress(1.0)
                return out

            return self._send(200, s.start_task(
                "appcompat", run, label="Reading Amcache and ShimCache",
                detail="Program presence and execution evidence from the "
                       "compatibility caches.",
                keep=("appcompat", part)))

        if path in ("/api/tasks", "/api/srum", "/api/winsearch", "/api/bam",
                    "/api/access", "/api/powershell", "/api/defender",
                    "/api/messages", "/api/appusage", "/api/autostart"):
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            root = _root_node(fs)
            kind = path.rsplit("/", 1)[-1]
            run, label, detail = {
                "tasks": (_read_tasks, "Reading scheduled tasks",
                          "The task files, against what the registry keeps "
                          "of each."),
                "srum": (_read_srum, "Reading SRUM",
                         "What each program used, by the hour: network, "
                         "processor and disk."),
                "winsearch": (_read_winsearch, "Reading the search index",
                              "What Windows Search indexed, and which of it "
                              "is gone."),
                "bam": (_read_bam, "Reading when programs last ran",
                        "The last run of each program by each user, from "
                        "the registry."),
                "access": (_read_access, "Reading camera and microphone use",
                           "Which programs used the camera, microphone, "
                           "location and more, and when."),
                "powershell": (_read_powershell, "Reading PowerShell history",
                               "The commands each user typed at a "
                               "PowerShell prompt."),
                "defender": (_read_defender, "Reading Defender's detections",
                             "What Microsoft Defender found, where, and what "
                             "it did about it."),
                "messages": (_read_messages, "Reading Messages",
                             "The conversations the Messages app keeps on a "
                             "Mac or an iPhone."),
                "appusage": (_read_appusage, "Reading app usage",
                             "Which apps and web pages were in front on a "
                             "Mac or an iPhone, and when."),
                "autostart": (_read_autostart, "Reading startup programs",
                              "What a Mac starts by itself: launch agents "
                              "and daemons, and login items."),
            }[kind]
            return self._send(200, s.start_task(
                kind, lambda progress: run(s, part, fs, root, progress),
                label=label, detail=detail, keep=(kind, part)))

        if path in ("/api/linuxlogs", "/api/logins", "/api/commands"):
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            root = _root_node(fs)
            kind = path.rsplit("/", 1)[-1]
            run, label, detail = {
                "linuxlogs": (_read_linux_logs, "Reading Linux logs",
                              "The system journal, and the text logs of "
                              "sign-ins, the system and the kernel."),
                "logins": (_read_logins, "Reading sign-ins",
                           "wtmp, btmp and lastlog."),
                "commands": (_read_commands, "Reading shell histories",
                             "The commands that shells kept for each user."),
            }[kind]
            return self._send(200, s.start_task(
                kind, lambda progress: run(s, part, fs, root, progress),
                label=label, detail=detail, keep=(kind, part)))

        if path == "/api/logfile":
            part = int(body.get("part") or 0)
            fs = s.fs(part)

            def run(progress):
                attr = logfile_mod.find(fs) if hasattr(fs, "record") else None
                if attr is None:
                    return {"present": False, "note":
                            _t("server.logfile.not_found")}
                try:
                    report, recs = logfile_mod.read_volume(
                        fs, attr, progress=progress)
                except logfile_mod.LogFileError as exc:
                    return {"present": True, "error": str(exc)}
                s.logfile[part] = {
                    "part": part, "records": recs, "report": report,
                    "read_at": casedb_mod.utcnow(),
                    "operations": recs.operations()}
                st = report["stats"]
                s.case.log("logfile.read", {
                    "part": part, "records": st["records"],
                    "log_pages": st["log_pages"],
                    "torn_pages": st["torn_pages"]})
                return {"present": True, "report": report,
                        "records": st["records"]}

            return self._send(200, s.start_task(
                "logfile", run, label="Reading the NTFS log",
                detail="$LogFile is NTFS's crash-recovery log. What is "
                       "shown is what its restart areas and log records "
                       "hold, as recorded; no sequence of events is "
                       "reconstructed."))

        if path == "/api/usn":
            part = int(body.get("part") or 0)
            fs = s.fs(part)

            def run(progress):
                found = usnjrnl_mod.find(fs)
                if not found:
                    return {"present": False, "records": 0, "note":
                            _t("server.usn.volume_extend_usnjrnl_journal")}
                ent, j, mx = found
                info = usnjrnl_mod.journal_info(
                    fs.read_attr(mx) if mx is not None else None)
                recs, st = usnjrnl_mod.read(fs, j, progress=progress)
                s.usn[part] = {"part": part, "records": recs, "stats": st,
                               "journal": info, "mft": ent.get("mft"),
                               "read_at": casedb_mod.utcnow()}
                s.case.log("usn.read", {"part": part, "records": st["records"],
                                        "resyncs": st["resyncs"],
                                        "journal_id": info.get("journal_id")})
                return {"present": True, "records": st["records"],
                        "stats": st, "journal": info}

            return self._send(200, s.start_task(
                "usn", run, label="Reading the change journal",
                detail="$Extend\\$UsnJrnl records what happened to files — "
                       "creations, renames, moves and deletions — including "
                       "for files whose MFT records have since been reused."))

        if path == "/api/shellbags":
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            root = _root_node(fs)

            def run(progress):
                out = {"users": [], "findings": []}
                entries = filesearch_mod.collect(fs, root)
                total = max(1, len(entries))
                hives = []
                for i, e in enumerate(entries):
                    if i % 128 == 0:
                        progress(0.5 * i / total)
                    nm = (e.get("name") or "").lower()
                    if nm in ("usrclass.dat", "ntuser.dat"):
                        hives.append(e)
                for j, e in enumerate(hives):
                    progress(0.5 + 0.5 * j / max(1, len(hives)))
                    try:
                        h = s.hive(part, e)
                    except Exception:
                        h = None
                    if not h:
                        if (e.get("size") or 0) and not e.get("deleted"):
                            out["findings"].append(
                                _t("server.unread.hive", e.get("path")))
                        continue
                    r = shellbags_mod.parse(h, e.get("path"))
                    lost = _lost_notes(h, e.get("name"))
                    if not r["entries"]:
                        out["findings"] += [
                            x.replace(e.get("name"), e.get("path"), 1)
                            for x in lost if e.get("path")]
                    else:
                        r["findings"] += _replay_notes(h, e.get("name")) + lost
                        r["user"] = _user_from_path(e.get("path"))
                        out["users"].append(r)
                if not out["users"]:
                    out["findings"].append(
                        "No shellbags found. On Windows 10 they live in "
                        "UsrClass.dat under AppData\\Local\\Microsoft\\Windows.")
                else:
                    out["findings"].append(
                        "Windows keeps the time a folder was last opened only "
                        "for the latest one in each folder. It can also be "
                        "when a folder inside that one was opened, and opening "
                        "the same folder again need not change it. For the "
                        "others there is only the time their registry key was "
                        "last written: when the folder was first opened, or "
                        "later when a folder inside it was.")
                progress(1.0)
                return out

            return self._send(200, s.start_task(
                "shellbags", run, label="Reading shellbags",
                detail="Reconstructing folder access from BagMRU shell items.",
                keep=("shellbags", part)))

        if path == "/api/mail":
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            entry = body.get("entry")

            def parse_store(data, progress=None):
                if pst_mod.looks_like_pst(data[:8]):
                    p = pst_mod.open_pst(data)
                    if p is None:
                        return None
                    r = p.mail(progress=progress)
                    r["format"] = p.info()["format"]
                    r["kind"] = "pst"
                    return r
                if mbox_mod.looks_like_mbox(data[:mbox_mod.HEAD]):
                    r = mbox_mod.parse(data, progress=progress)
                    r["kind"] = "mbox"
                    r.setdefault("folders", [])
                    return r
                return None

            def run(progress):
                if entry:
                    data = fs.read_file(entry, 512 << 20)
                    r = parse_store(data, progress)
                    if r is None:
                        return {"stores": [], "messages": [], "count": 0,
                                "findings": ["Not a recognised mail store."]}
                    return r
                root = _root_node(fs)
                entries = filesearch_mod.collect(fs, root)
                total = max(1, len(entries))
                stores, messages, findings, apple = [], [], [], []
                unread, reused, app, express = [], 0, [], []
                for i, e in enumerate(entries):
                    if i % 64 == 0:
                        progress(i / total)
                    if e.get("is_dir") or (e.get("size") or 0) < 32:
                        continue
                    if (e.get("name") or "").lower().endswith(".emlx"):
                        apple.append(e.get("path"))
                        continue
                    if not e.get("deleted") and _MAIL_APP.search(
                            e.get("path") or ""):
                        app.append(e.get("path"))
                        continue
                    try:
                        head = fs.read_file(e, 8)
                        if mbox_mod.may_be_mbox(head):
                            head = fs.read_file(e, mbox_mod.HEAD)
                    except reused_mod.AnothersContent:
                        reused += 1
                        continue
                    except Exception:
                        unread.append(e.get("path"))
                        continue
                    if head[:4] == _OUTLOOK_EXPRESS:
                        express.append(e.get("path"))
                        continue
                    if not (mbox_mod.looks_like_mbox(head)
                            or pst_mod.looks_like_pst(head)):
                        continue
                    try:
                        r = parse_store(fs.read_file(e, 512 << 20))
                    except Exception:
                        r = None
                    if r is None:
                        findings.append(_t("server.unread.mail",
                                           e.get("path")))
                        continue
                    if (e.get("size") or 0) > 512 << 20:
                        findings.append(_t("server.unread.mail_start",
                                           e.get("path"), fmt_bytes(e["size"])))
                    stores.append({"path": e.get("path"), "name": e.get("name"),
                                   "size": e.get("size"), "kind": r["kind"],
                                   "format": r.get("format"),
                                   "folders": r.get("folders") or [],
                                   "messages": r["count"]})
                    for f in r.get("findings") or []:
                        findings.append("%s: %s" % (e.get("path"), f))
                    store_entry = {
                        "name": e.get("name"), "path": e.get("path"),
                        "size": e.get("size"), "deleted": e.get("deleted"),
                        "mft": e.get("mft"), "inode": e.get("inode"),
                        "oid": e.get("oid"), "cnid": e.get("cnid"),
                        "start_cluster": e.get("start_cluster")}
                    for m in r["messages"]:
                        m["store"] = e.get("path")
                        m["store_entry"] = store_entry
                        messages.append(m)
                if reused:
                    findings.insert(0, _t("server.reused",
                                          format(reused, ",")))
                if unread:
                    findings.insert(0, _t("server.unread.mail_check",
                                          len(unread), unread[0]))
                if app:
                    findings.insert(0, _t("server.unread.mail_app", len(app),
                                          "; ".join(app[:5])))
                if express:
                    findings.insert(0, _t("server.unread.mail_express",
                                          len(express), express[0]))
                if apple:
                    findings.insert(0, _t("server.unread.emlx", len(apple),
                                          apple[0]))
                progress(1.0)
                messages.sort(key=lambda m: m.get("date") or "", reverse=True)
                return {"stores": stores, "messages": messages[:20000],
                        "count": len(messages), "findings": findings}

            return self._send(200, s.start_task(
                "mail", run, label="Reading mail stores",
                detail="Identifying mbox and Outlook PST stores by content and "
                       "parsing every message, including any the client marked "
                       "deleted.",
                keep=("mail", part)))

        if path == "/api/prefetch":
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            root = _root_node(fs)

            def run(progress):
                entries = filesearch_mod.collect(fs, root)
                total = max(1, len(entries))
                items, undecoded, failed, reused = [], 0, 0, 0
                for i, e in enumerate(entries):
                    if i % 64 == 0:
                        progress(i / total)
                    if e.get("is_dir") or not (e.get("size") or 0):
                        continue
                    if not (e.get("name") or "").lower().endswith(".pf"):
                        continue
                    try:
                        r = prefetch_mod.parse(fs.read_file(e, 8 << 20))
                    except reused_mod.AnothersContent:
                        reused += bool(_PREFETCH_NAME.search(e["name"]))
                        continue
                    except Exception:
                        r = None
                    if r is None:
                        # Colour profiles and others are called .pf too.
                        failed += bool(_PREFETCH_NAME.search(e["name"]))
                        continue
                    if r.get("undecoded"):
                        undecoded += 1
                    r["source"] = e.get("path")
                    r["entry"] = e
                    items.append(r)
                progress(1.0)
                items.sort(key=lambda r: r.get("last_run") or "", reverse=True)
                return {"items": items, "undecoded": undecoded,
                        "failed": failed, "reused": reused,
                        "decompressor": prefetch_mod.decompression_available()}

            return self._send(200, s.start_task(
                "prefetch", run, label="Reading prefetch",
                detail="Execution evidence: what ran, when, how often, and "
                       "which files each program opened at startup.",
                keep=("prefetch", part)))

        if path == "/api/plugins/run":
            if not PLUGINS:
                return self._send(403, {"error": _t("server.plugins.off")})
            ev = s.current
            if ev is None or not s.case or ev.evidence_id is None:
                return self._send(400, {
                    "error": _t("server.plugins.case_needed")})
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            try:
                plugin = plugins_mod.approved(str(body.get("id") or ""))
            except plugins_mod.PluginError as exc:
                return self._send(400, {"error": str(exc)})
            return self._send(200, s.start_task(
                "plugin", lambda progress: _run_plugin(
                    s, ev, part, fs, plugin, progress),
                label=_t("server.plugins.running", plugin["name"]),
                detail=_t("plugins.unchecked")))

        if path == "/api/plugins/report":
            if not s.case or s.case.plugin_run(int(body.get("run") or 0)) \
                    is None:
                return self._send(404, {"error": _t("server.plugins.no_run")})
            seqs = body.get("rows")
            if seqs is not None and not (
                    isinstance(seqs, list)
                    and all(type(x) is int for x in seqs)):
                return self._send(400, {"error": _t("server.plugins.rows")})
            n = s.case.tick_plugin_rows(int(body["run"]), seqs,
                                        bool(body.get("on")))
            return self._send(200, {"changed": n})

        if path == "/api/lists/report":
            part, kind = int(body.get("part") or 0), body.get("kind") or ""
            ev = s.current
            if not s.case or ev is None:
                return self._send(400, {"error": _t("server.export.case_open")})
            if not body.get("on"):
                keys = body.get("keys")
                n = s.case.drop_rows(ev.evidence_id, part, kind, keys)
            else:
                got = s.reading(ev, part, kind)
                if got is None:
                    return self._send(404, {"error": _t("lists.not_read")})
                name = body.get("section") or got.sections()[0]
                try:
                    if body.get("all"):
                        at = got.find(name, body.get("q"))
                        if len(at) > lists_mod.AT_ONCE:
                            return self._send(400, {"error": _t(
                                "lists.too_many", len(at),
                                lists_mod.AT_ONCE)})
                        rows = [got.row(name, i).kept() for i in at]
                    else:
                        rows = [got.row(name, int(i)).kept()
                                for i, _k in body.get("rows") or []]
                        if [r["key"] for r in rows] != [
                                k for _i, k in body.get("rows") or []]:
                            # Read again in the meantime.
                            return self._send(409, {"error": _t(
                                "lists.changed")})
                except (KeyError, IndexError, TypeError, ValueError):
                    return self._send(409, {"error": _t("lists.changed")})
                n = s.case.choose_rows(ev.evidence_id, part, kind, {
                    "read_at": got.read_at, "read_by": got.examiner,
                    "rows": got.count(), "notes": got.notes()}, rows)
            return self._send(200, {"changed": n, "chosen": len(
                s.case.chosen_rows(ev.evidence_id, part, kind))})

        if path == "/api/task/cancel":
            return self._send(200, {"cancelled": s.cancel_task(body.get("id"))})

        if path == "/api/tasks/clear":
            s.forget_finished()
            return self._send(200, {"tasks": s.task_list()})

        if path == "/api/search/index":
            # The index is being rewritten into a new file; anything written
            # to the old one now would be lost when the new one is swapped in.
            if s.index_updating():
                return self._send(409, self._tasks_busy(s, "build the index"))
            try:
                filters = filesearch_mod.clean_filters(body.get("filters"))
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            full = bool(body.get("full"))
            if "whole_disk" in body:
                whole = bool(body.get("whole_disk"))
            else:
                whole = body.get("part") in (None, "")

            if not whole:
                part = int(body.get("part") or 0)
                fs = s.fs(part)
                root = _root_node(fs)

                ev_here = s.current

                def run(progress):
                    return textindex_mod.build(
                        fs, s.case, part, root, progress=progress,
                        filters=filters,
                        read_bytes=None if full
                        else textindex_mod.DEFAULT_READ_BYTES,
                        max_text=None if full
                        else textindex_mod.MAX_TEXT_PER_FILE,
                        evidence=ev_here.evidence_id if ev_here else None)

                t = s.start_task(
                    "index-build", run,
                    label="Building content index",
                    detail=("Reading every file in full." if full else
                            "Reading the first %s of each file."
                            % fmt_bytes(textindex_mod.DEFAULT_READ_BYTES)))
                s.case.log("index.build", {"part": part, "full": full})
                return self._send(200, t)

            across = bool(body.get("all_evidence"))
            targets = (list(s.items.values()) if across
                       else ([s.current] if s.current else []))

            def holds_others(ev, p):
                return p.get("container") or \
                    volume_mod.holds(ev.volumes, p["offset"])

            def run(progress):
                filesystems, regions, findings = [], [], []
                # What the index does not hold, to be told with each search.
                uncovered = []
                covered = 0
                grand = max(1, sum((p.get("size") or 0)
                                   for ev in targets
                                   for p in ev.volumes["partitions"]
                                   if not holds_others(ev, p)))
                done = 0

                def sub(base, weight):
                    def inner(frac):
                        progress(min(0.999, (base + weight * frac) / grand))
                    return inner

                for ev in targets:
                    tag = ev.label if len(targets) > 1 else None
                    for p in ev.volumes["partitions"]:
                        off = p["offset"]
                        sz = p.get("size") or 0
                        if holds_others(ev, p):
                            # What it holds is listed after it and swept
                            # there, its unused space included.
                            continue
                        label = "%s - %s" % (p.get("slot") or "?",
                                             p.get("detected") or p.get("type")
                                             or "unknown")
                        if tag:
                            label = "%s / %s" % (tag, label)

                        opened = None
                        if p.get("allocated") and p.get("detected"):
                            try:
                                opened = s.fs(off, ev=ev)
                            except Exception as exc:
                                findings.append(
                                    "%s: filesystem did not open (%s); indexed "
                                    "as raw bytes instead." % (label, exc))

                        if opened is not None:
                            is_ntfs = (p.get("detected") or "").upper()                                .startswith("NTFS")
                            try:
                                r = textindex_mod.build(
                                    opened, s.case, off, _root_node(opened),
                                    progress=sub(done, sz * 0.7),
                                    want_live_names=is_ntfs,
                                    read_bytes=None if full
                                    else textindex_mod.DEFAULT_READ_BYTES,
                                    max_text=None if full
                                    else textindex_mod.MAX_TEXT_PER_FILE,
                                    evidence=ev.evidence_id)
                            except Exception as exc:
                                r = {"error": str(exc)}
                            live = r.pop("live_names", None)

                            if is_ntfs:
                                try:
                                    u = textindex_mod.build_usn(
                                        opened, s.case, off, live_names=live,
                                        evidence=ev.evidence_id)
                                except Exception as exc:
                                    u = {"error": str(exc)}
                                if u.get("error"):
                                    uncovered.append(
                                        "%s: the change journal could not be "
                                        "indexed (%s). Filenames that survive "
                                        "only there are not searchable."
                                        % (label, u["error"]))
                                elif u.get("present"):
                                    r["usn"] = u
                                    if u.get("resyncs"):
                                        uncovered.append(
                                            "%s: %d point(s) in the change "
                                            "journal could not be followed, so "
                                            "some names it held are missing "
                                            "from the index."
                                            % (label, u["resyncs"]))

                            r["partition"] = label
                            r["offset"] = off
                            r["evidence"] = ev.evidence_id
                            r["exhibit"] = ev.label
                            if full and r.get("text_capped"):
                                findings.append(
                                    "%s: %d file(s) held more than %s of "
                                    "text; only the first %s of each is "
                                    "searchable." % (
                                        label, r["text_capped"],
                                        fmt_bytes(r["text_cap"]),
                                        fmt_bytes(r["text_cap"])))
                            filesystems.append(r)
                            covered += sz

                            # The volumes of an APFS container share its free
                            # space, which is swept with the first of them.
                            free = [] if p.get("apfs") else \
                                textindex_mod.free_regions(opened, 0, sz)
                            if free is None:
                                uncovered.append(
                                    "%s: this filesystem cannot report its "
                                    "allocation map, so free space inside it "
                                    "was not swept. Files still in the file "
                                    "table are indexed; content in reclaimed "
                                    "clusters is not." % label)
                            else:
                                free_bytes = sum(b - a for a, b in free)
                                acc = None
                                for a, b in free:
                                    rr = textindex_mod.build_region(
                                        s.region(off, ev=ev), s.case, off,
                                        a, b - a,
                                        "%s / unallocated and metadata" % label,
                                        kind="unallocated", base=off,
                                        evidence=ev.evidence_id,
                                        progress=sub(
                                            done + sz * 0.7,
                                            sz * 0.3 * ((b - a)
                                                        / max(1, free_bytes))))
                                    acc = _merge_region(acc, rr)
                                if acc:
                                    acc["label"] = ("%s / unallocated and "
                                                    "metadata" % label)
                                    acc["extents"] = len(free)
                                    acc["evidence"] = ev.evidence_id
                                    acc["exhibit"] = ev.label
                                    regions.append(acc)
                        else:
                            kind = ("gap" if not p.get("allocated")
                                    else "unparsed")
                            gap_label = (label if p.get("allocated") else
                                         "%s%s (unpartitioned)"
                                         % (("%s / " % tag) if tag else "",
                                            p.get("slot") or "gap"))
                            rr = textindex_mod.build_region(
                                s.region(off, ev=ev), s.case, off, 0, sz,
                                gap_label, kind=kind, base=off,
                                evidence=ev.evidence_id,
                                progress=sub(done, sz))
                            rr["evidence"] = ev.evidence_id
                            rr["exhibit"] = ev.label
                            regions.append(rr)
                            covered += sz
                        done += sz

                progress(1.0)
                for r in regions:
                    if r.get("budget_reached"):
                        uncovered.append(
                            "%s: the text budget was reached after %s; the "
                            "rest of the region is not in the index."
                            % (r["label"], fmt_bytes(r["bytes_scanned"])))
                for f in filesystems:
                    if f.get("error"):
                        uncovered.append("%s: its files could not be indexed "
                                         "(%s)." % (f["partition"], f["error"]))
                textindex_mod.keep_gaps(
                    s.case, [ev.evidence_id for ev in targets], uncovered)
                findings += uncovered
                total_docs = (sum(f.get("indexed") or 0 for f in filesystems)
                              + sum(r.get("documents") or 0 for r in regions))
                media = sum(ev.image.size for ev in targets)
                return {
                    "whole_disk": True,
                    "evidence_count": len(targets),
                    "exhibits": [ev.label for ev in targets],
                    "image_size": media,
                    "bytes_covered": covered,
                    "coverage": round(covered / max(1, media), 4),
                    "documents": total_docs,
                    "filesystems": filesystems,
                    "regions": regions,
                    "findings": findings,
                }

            t = s.start_task(
                "index-build", run,
                label="Indexing the whole disk",
                detail="Every filesystem, plus unpartitioned gaps, unparsed "
                       "partitions and free space — so unallocated content is "
                       "searchable, not just files.")
            s.case.log("index.build", {
                "whole_disk": True, "full": full,
                "evidence" if across else "evidence_id":
                    [ev.evidence_id for ev in targets] if across
                    else s.evidence_id})
            return self._send(200, t)

        if path == "/api/search/indexed":
            terms = [t for t in body.get("terms", []) if t]
            if not terms:
                return self._send(400, {"error": _t("server.search.enter_least_one_term")})
            part = body.get("part")
            got = textindex_mod.query(
                s.case, terms, part=part,
                mode=body.get("match", "any"),
                limit=int(body.get("limit") or 1000),
                evidence=None if part is None else s.evidence_id,
                exhibits={ev.evidence_id: ev.label
                          for ev in s.items.values()})
            for h in got.get("hits") or []:
                if h["kind"] == "file" and h["evidence"] in s.items:
                    h["came_from"] = _came_from(
                        s, int(h["part"] or 0), h, exhibit=h["evidence"])
            got["damage"] = s.damage_known()
            return self._send(200, got)

        if path == "/api/unlock":
            part = int(body.get("part") or 0)
            secret = body.get("secret") or ""
            keyfile_path = body.get("keyfile") or ""
            v = s.vault(part)
            if v is None:
                return self._send(400, {
                    "error": _t("server.unlock.partition_encrypted_volume_tool")})

            is_bde = isinstance(v, bitlocker_mod.BitLocker)
            bek_key = None
            is_cs = isinstance(v, filevault_mod.CoreStorage)
            is_zfs = isinstance(v, zfs_mod.ZfsVault)
            if keyfile_path:
                if not is_bde and not is_cs and not is_zfs:
                    return self._send(400, {
                        "error": _t("server.unlock.startup_key_file_only")})
                try:
                    with open(keyfile_path, "rb") as fh:
                        bek_data = fh.read(1 << 20 if is_cs else 4096)
                except OSError as exc:
                    return self._send(400, {"error": str(exc)})
                if is_cs:
                    # A FileVault system volume's EncryptedRoot.plist.wipekey,
                    # copied off the Recovery HD by the examiner.
                    if not v.set_wipekey(bek_data):
                        return self._send(400, {
                            "error": _t("server.unlock.not_a_valid_wipekey")})
                    s.case.log("volume.unlock.wipekey", {
                        "part": part, "file": keyfile_path,
                        "sha256": hashlib.sha256(bek_data).hexdigest()})
                elif is_zfs:
                    bek_key = bek_data
                    if not bek_key:
                        return self._send(400, {
                            "error": _t("server.unlock.enter_password_key")})
                else:
                    bek_key = bitlocker_mod.parse_bek_file(bek_data)
                    if bek_key is None:
                        return self._send(400, {
                            "error": _t("server.unlock.not_a_valid_bek_file")})

            method = None
            auto = bool(body.get("auto_unlock"))
            if auto:
                if not is_bde or not _auto_unlock_systems(s, v):
                    return self._send(400, {
                        "error": _t("server.unlock.auto_unlock_none")})
                secret = ""
                method = "automatic unlock key on the system drive"

            if body.get("memory_keys"):
                kind = ("bitlocker" if is_bde else
                        "luks" if isinstance(v, luks_mod.Luks) else None)
                if kind is None:
                    return self._send(400, {
                        "error": _t("server.unlock.memory_keys_kind")})
                if not s.memory_keys:
                    return self._send(400, {
                        "error": _t("server.unlock.memory_keys_none")})

                def run_keys(progress):
                    from . import memkeys as memkeys_mod
                    used = memkeys_mod.try_keys(v, kind, s.memory_keys,
                                                progress=progress)
                    if not used:
                        s.case.log("volume.unlock.failed", {
                            "part": part, "method": "keys found in memory",
                            "tried": len(s.memory_keys)})
                        return {"unlocked": False, "part": part,
                                "reason": _t("server.unlock.memory_keys_failed")
                                % len(s.memory_keys)}
                    s.unlocked[part] = v
                    s.fs_cache.pop(part, None)
                    s.reader_cache.pop(part, None)
                    if REGISTRY is not None and s.current is not None:
                        REGISTRY.drop_shared("fs", s.current.path, part)
                    s._structures = None
                    if s.current is not None:
                        s.open_lvm(part, s.current)
                    where = "; ".join(
                        "%s at physical 0x%X (key %s)" % (
                            u["source"], u["offset"], u["fingerprint"])
                        for u in used)
                    info = {}
                    try:
                        info = v.info() or {}
                    except Exception:
                        pass
                    s.case.log("volume.unlock", {
                        "part": part, "method": "key found in memory: " + where,
                        "encryption": info.get("encryption")
                        or info.get("method"), "verified": True})
                    return {"unlocked": True, "part": part,
                            "protector": "key found in memory", "from": where,
                            "volumes": s.volumes}

                return self._send(200, s.start_task(
                    "unlock", run_keys, label="Trying keys found in memory",
                    detail="Each key is checked by the volume's own test."))

            has_free = is_bde and any(
                p.usable and p.kind == "none" for p in v.protectors)
            if not secret and not bek_key and not has_free and not auto:
                return self._send(400, {"error": _t("server.unlock.enter_password_key")})

            def run(progress):
                how, key, origin = method, bek_key, None
                if auto:
                    found = _auto_unlock_keys(s, v)
                    if not found:
                        s.case.log("volume.unlock.failed", {
                            "part": part, "method": how})
                        return {"unlocked": False, "part": part,
                                "reason": _t("server.unlock.auto_unlock_none")}
                    key, origin = found[0]["key"], found[0]["from"]
                    how = "automatic unlock key from " + origin
                kwargs = {"bek_key": key} if is_bde or is_zfs else {}
                r = v.unlock(secret, progress=progress, **kwargs)
                if r.get("unlocked"):
                    s.unlocked[part] = v
                    s.fs_cache.pop(part, None)
                    s.reader_cache.pop(part, None)
                    if REGISTRY is not None and s.current is not None:
                        REGISTRY.drop_shared("fs", s.current.path, part)
                    s._structures = None
                    if s.current is not None:
                        s.open_lvm(part, s.current)
                    s.case.log("volume.unlock", {
                        "part": part, "method": how or r.get("protector")
                        or ("key slot %s" % r.get("slot")),
                        "encryption": r.get("encryption"),
                        "verified": r.get("verified")})
                else:
                    s.case.log("volume.unlock.failed", dict(
                        {"part": part}, **({"method": how} if how else {})))
                r["part"] = part
                if volume_mod.changed(s.volumes, part):
                    r["volumes"] = s.volumes
                if origin:
                    r["from_system"] = origin
                return r

            return self._send(200, s.start_task(
                "unlock", run, label="Unlocking volume",
                detail="Deriving the key. The format specifies about a million "
                       "rounds of hashing, which takes a second or two and is "
                       "the whole point — it is what stops a short password "
                       "being guessed quickly."))

        if path == "/api/timezone/detect":
            parts = [p for p in s.volumes["partitions"]
                     if p.get("allocated") and p.get("detected")]

            def run(progress):
                found = []
                for n, p in enumerate(parts):
                    progress(n / max(1, len(parts)))
                    try:
                        fs = s.fs(p["offset"])
                    except Exception:
                        continue
                    for tz in _detect_timezone(s, fs, p):
                        d = tz.info()
                        d["partition"] = p["slot"]
                        d["part"] = p["offset"]
                        d["filesystem"] = fs.name
                        d["filesystem_records_local"] =                             timezone_mod.fs_records_local_time(fs.name)
                        found.append(d)
                progress(1.0)
                s.tz_candidates = found
                s.tz_scanned = True
                return {"candidates": found}

            return self._send(200, s.start_task(
                "timezone", run, label="Looking for the time zone",
                detail="Reading the SYSTEM hive and the Unix zone files. On "
                       "NTFS the first directory read builds the master file "
                       "table index, which is the slow part."))

        if path == "/api/memory/identify":
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})

            def run(progress):
                if s.memory_ident is None:
                    from . import memvirt as memvirt_mod
                    s.memory_ident = memvirt_mod.identify(s.image)
                _find_memory_layout(s, s.case)
                return _ident_for_ui(s.memory_ident, s.memory_layout)

            return self._send(200, s.start_task(
                "memory-identify", run,
                label="Identifying the operating system",
                detail="Reading the page tables and looking for the kernel's "
                       "own debug record in memory."))

        if path == "/api/memory/processes":
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})

            def run(progress):
                if s.memory_ident is None:
                    from . import memvirt as memvirt_mod
                    s.memory_ident = memvirt_mod.identify(s.image)
                if s.memory_ident.get("os") == "Linux":
                    from . import linuxproc as linuxproc_mod
                    if s.memory_procs is None:
                        try:
                            s.memory_procs = linuxproc_mod.processes(
                                s.image, progress)
                        except linuxproc_mod.ERRORS as exc:
                            return {"os": "Linux", "processes": [],
                                    "unavailable": exc.message}
                    return s.memory_procs
                _find_memory_layout(s, s.case)
                layout = s.memory_layout
                if not isinstance(layout, dict):
                    return {"processes": [], "unavailable":
                            _t("server.memory.no_layout")}
                if s.memory_procs is None or \
                        s.memory_procs.get("layout") != layout["key"] or \
                        s.memory_procs.get("source") != layout["source"]:
                    from . import memproc as memproc_mod
                    try:
                        r = memproc_mod.processes(
                            s.image, s.memory_ident, layout, progress)
                    except memproc_mod.ProcessListError as exc:
                        return {"processes": [], "unavailable": exc.message}
                    r["source"] = layout["source"]
                    s.memory_procs = r
                    # Pages Windows compressed in memory: read for every
                    # view over this image once its processes are known.
                    from . import memstore as memstore_mod
                    store = memstore_mod.Store(
                        s.image, s.memory_ident, layout,
                        [p for p in r.get("processes", [])
                         if p.get("on_list")])
                    memstore_mod.attach(s.image, store)
                    s.memory_store = store
                store = getattr(s, "memory_store", None)
                return dict(s.memory_procs, compressed_store=store.summary()
                            if store is not None else None)

            return self._send(200, s.start_task(
                "memory-processes", run,
                label="Listing processes",
                detail="Walking the kernel's active process list and "
                       "scanning memory for process objects, with this "
                       "build's own structure layout."))

        if path == "/api/memory/linux/process":
            listed = (s.memory_procs or {}).get("processes", []) \
                if (s.memory_ident or {}).get("os") == "Linux" else []
            match = [p for p in listed if p["task"] == body.get("task")
                     and (p["on_list"] or p["in_table"])]
            if not match:
                return self._send(400, {
                    "error": _t("server.memory.linux_not_listed")})

            def run(progress):
                from . import linuxproc as linuxproc_mod
                from . import linuxfiles as linuxfiles_mod
                task = int(match[0]["task"], 16)
                try:
                    r = linuxproc_mod.details(s.image, task)
                    r["open_files"] = linuxfiles_mod.open_files(s.image, task)
                    return r
                except linuxproc_mod.ERRORS as exc:
                    return {"unavailable": exc.message}

            return self._send(200, s.start_task(
                "memory-linux-process", run, label="Reading a process",
                detail="Its command line and environment from its own "
                       "memory, and the paths the kernel holds for it."))

        if path in ("/api/memory/modules", "/api/memory/dlls"):
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})
            want = body.get("eprocess")

            def run(progress):
                if s.memory_ident is None:
                    from . import memvirt as memvirt_mod
                    s.memory_ident = memvirt_mod.identify(s.image)
                if s.memory_ident.get("os") == "Linux" and \
                        path == "/api/memory/modules":
                    from . import linuxmod as linuxmod_mod
                    from . import linuxproc as linuxproc_mod
                    try:
                        return linuxmod_mod.modules(s.image)
                    except linuxproc_mod.ERRORS as exc:
                        return {"os": "Linux", "unavailable": exc.message}
                _find_memory_layout(s, s.case)
                layout = s.memory_layout
                if not isinstance(layout, dict):
                    return {"unavailable": _t("server.memory.no_layout")}
                from . import memmod as memmod_mod
                from . import memproc as memproc_mod
                try:
                    if path == "/api/memory/modules":
                        cache = s.memory_mods
                        if cache is None or cache.get("layout") != \
                                layout["key"] or cache.get("source") != \
                                layout["source"]:
                            cache = memmod_mod.kernel_modules(
                                s.image, s.memory_ident, layout)
                            cache.update(layout=layout["key"],
                                         source=layout["source"])
                            s.memory_mods = cache
                        return cache
                    # One process on the active list, named by its object.
                    listed = memproc_mod.active_processes(
                        s.image, s.memory_ident, layout)
                    match = [p for p in listed["processes"]
                             if p["eprocess"] == want]
                    if not match:
                        return {"unavailable":
                                _t("server.memory.not_listed")}
                    r = memmod_mod.process_dlls(
                        s.image, s.memory_ident, layout, match[0])
                    r["process"] = match[0]
                    r["parameters"] = memmod_mod.process_parameters(
                        s.image, s.memory_ident, layout, match[0])
                    r["environment"] = memmod_mod.process_environment(
                        s.image, s.memory_ident, layout, match[0])
                    from . import memhandle as memhandle_mod
                    r["handles"] = memhandle_mod.process_handles(
                        s.image, s.memory_ident, layout, match[0])
                    from . import memvad as memvad_mod
                    r["regions"] = memvad_mod.process_regions(
                        s.image, s.memory_ident, layout, match[0])
                    return r
                except memproc_mod.ProcessListError as exc:
                    return {"unavailable": exc.message}

            kind = "modules" if path == "/api/memory/modules" else "dlls"
            return self._send(200, s.start_task(
                "memory-" + kind, run,
                label="Listing kernel modules" if kind == "modules"
                else "Listing a process's DLLs",
                detail="Walking the kernel's own list with this build's "
                       "structure layout."))

        if path == "/api/memory/hives":
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})

            def run(progress):
                if s.memory_ident is None:
                    from . import memvirt as memvirt_mod
                    s.memory_ident = memvirt_mod.identify(s.image)
                _find_memory_layout(s, s.case)
                layout = s.memory_layout
                if not isinstance(layout, dict):
                    return {"unavailable": _t("server.memory.no_layout")}
                from . import memproc as memproc_mod
                from . import memreg as memreg_mod
                try:
                    return memreg_mod.hive_list(s.image, s.memory_ident,
                                                layout)
                except memproc_mod.ProcessListError as exc:
                    return {"unavailable": exc.message}

            return self._send(200, s.start_task(
                "memory-hives", run, label="Listing registry hives",
                detail="Walking the kernel's hive list with this build's "
                       "structure layout."))

        if path == "/api/memory/network":
            # TCP connections and TCP/UDP sockets, read with Strata's own
            # table for the exact tcpip.sys build (not Microsoft symbols);
            # on Linux with the kernel's own type information.
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})

            def run(progress):
                if s.memory_ident is None:
                    from . import memvirt as memvirt_mod
                    s.memory_ident = memvirt_mod.identify(s.image)
                if s.memory_ident.get("os") == "Linux":
                    from . import linuxnet as linuxnet_mod
                    from . import linuxproc as linuxproc_mod
                    try:
                        return linuxnet_mod.connections(s.image, progress)
                    except linuxproc_mod.ERRORS as exc:
                        return {"os": "Linux", "unavailable": exc.message}
                _find_memory_layout(s, s.case)
                layout = s.memory_layout
                if not isinstance(layout, dict):
                    return {"unavailable": _t("server.memory.no_layout")}
                from . import memnet as memnet_mod
                from . import memproc as memproc_mod
                try:
                    return memnet_mod.connections(
                        s.image, s.memory_ident, layout, progress=progress)
                except memproc_mod.ProcessListError as exc:
                    return {"unavailable": exc.message}

            return self._send(200, s.start_task(
                "memory-network", run, label="Listing network connections",
                detail="Finding TCP and UDP objects in memory, and which "
                       "process each belongs to."))

        if path == "/api/memory/files":
            # Files the processes hold open or have mapped, with how many
            # of each section's pages were in memory.
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})

            def run(progress):
                if s.memory_ident is None:
                    from . import memvirt as memvirt_mod
                    s.memory_ident = memvirt_mod.identify(s.image)
                _find_memory_layout(s, s.case)
                layout = s.memory_layout
                if not isinstance(layout, dict):
                    return {"unavailable": _t("server.memory.no_layout")}
                from . import memfiles as memfiles_mod
                from . import memproc as memproc_mod
                try:
                    listed = memproc_mod.active_processes(
                        s.image, s.memory_ident, layout)
                    return memfiles_mod.cached_files(
                        s.image, s.memory_ident, layout,
                        listed["processes"], progress)
                except memproc_mod.ProcessListError as exc:
                    return {"unavailable": exc.message}

            return self._send(200, s.start_task(
                "memory-files", run, label="Listing files cached in memory",
                detail="Following each process's open files and mapped "
                       "regions to the file's pages in memory."))

        if path == "/api/memory/files/export":
            # One section of a file cached in memory, written to the case's
            # exports folder with zeros where a page was not in memory and
            # a note beside it listing the parts that were.
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})
            layout = s.memory_layout
            if s.memory_ident is None or not isinstance(layout, dict):
                return self._send(400, {"error":
                                        _t("server.memory.no_layout")})
            fo = str(body.get("file_object") or "")
            kind = body.get("kind")
            from . import memfiles as memfiles_mod
            if kind not in memfiles_mod.EXPORTABLE or \
                    not re.match(r"^0x[0-9A-Fa-f]{1,16}$", fo):
                return self._send(400, {"error":
                                        _t("server.memory.file_bad")})
            section = memfiles_mod.find_section(
                s.image, s.memory_ident, layout, fo, kind)
            if section is None:
                return self._send(404, {"error":
                                        _t("server.memory.file_gone")})
            have, name = section["have"], section["name"]
            size = section["size"]
            # Always the case's own exports folder; the name is made from
            # the file's last name part and the checked object address.
            out_dir = os.path.abspath(os.path.join(_default_export_dir(s),
                                                   "memory-files"))
            base = memfiles_mod.export_name(
                name, "0x%X" % int(fo, 16),
                {"image": "image", "cache": "cache"}.get(kind, "data"))
            if os.name == "nt":
                base = _windows_rel(base)
            safe = os.path.join(out_dir, base)
            note = safe + ".in-memory.txt"
            for target in (safe, note, os.path.join(out_dir,
                                                    "manifest.csv")):
                _refuse_evidence_write(s, target)
            os.makedirs(out_dir, exist_ok=True)
            md5, sha1, sha256 = (hashlib.md5(), hashlib.sha1(),
                                 hashlib.sha256())
            with open(safe, "wb") as f:
                for piece in memfiles_mod.section_bytes(s.image, section):
                    f.write(piece)
                    for h in (md5, sha1, sha256):
                        h.update(piece)
            with open(note, "w", encoding="utf-8") as f:
                f.write(memfiles_mod.coverage_note(
                    name, fo, kind, size, have, s.current.label,
                    section["left_out"]))
            digest = sha256.hexdigest()
            in_mem = sum(n for _, n in have)
            s.case.log("export.memory_file", {
                "evidence_id": s.evidence_id, "file_object": fo,
                "kind": kind, "name": name, "dest": safe,
                "bytes": size, "bytes_in_memory": in_mem,
                "sha256": digest})
            rec = {"source": "%s (%s section, file object %s, from memory)"
                             % (name, kind, fo),
                   "exported_to": os.path.relpath(safe, out_dir),
                   "bytes": size,
                   "md5": md5.hexdigest(),
                   "sha1": sha1.hexdigest(),
                   "sha256": digest, "deleted": False, "modified": None,
                   "exported_at": casedb_mod.utcnow(),
                   "examiner": s.case.examiner, "snapshot": ""}
            _append_manifest(out_dir, rec, s)
            return self._send(200, {"path": safe, "note": note,
                                    "bytes": size,
                                    "bytes_in_memory": in_mem,
                                    "sha256": digest})

        if path == "/api/memory/keys":
            # AES keys whose schedules are in this memory image, kept in the
            # session to try on the case's encrypted volumes.
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})
            cur = s.current
            image, label, evid = s.image, cur.label, s.evidence_id

            def run(progress):
                from . import memkeys as memkeys_mod
                found = memkeys_mod.find_keys(image, progress=progress)
                kept = [k for k in s.memory_keys
                        if k.get("evidence_id") != evid]
                for k in found:
                    k["evidence_id"] = evid
                    k["source"] = label
                    k["fingerprint"] = memkeys_mod.fingerprint(k["key"])
                s.memory_keys = kept + found
                s.case.log("memory.keys.found", {
                    "evidence_id": evid, "count": len(found),
                    "fingerprints": [k["fingerprint"] for k in found][:256]})
                return {"keys": [{"bits": k["bits"],
                                  "offset": "0x%X" % k["offset"],
                                  "byte_order": k["byte_order"],
                                  "fingerprint": k["fingerprint"]}
                                 for k in found],
                        "held": len(s.memory_keys)}

            return self._send(200, s.start_task(
                "memory-keys", run, label="Looking for encryption keys",
                detail="Searching all captured memory for AES key "
                       "schedules. Keys stay in this session only."))

        if path == "/api/memory/pagefile":
            # The machine's page file, from the case's own evidence: a
            # pagefile.sys in the root of an NTFS volume of another exhibit,
            # or an exhibit that is itself a page file. With no "use", lists
            # what the case holds; with "use", reads pages that went to those
            # files (an empty list stops). Nothing is copied or written.
            if not getattr(s.image, "memory", False):
                return self._send(400, {"error": "Not a memory image."})
            cur = s.current
            use = body.get("use")
            if use is not None and (not isinstance(use, list) or len(use) > 16):
                return self._send(400, {"error": _t("server.memory.pagefile_bad")})

            def run(progress):
                from . import memvirt as memvirt_mod
                if cur.memory_ident is None:
                    cur.memory_ident = memvirt_mod.identify(cur.image)
                _find_memory_layout(cur, s.case)
                layout = cur.memory_layout if isinstance(
                    cur.memory_layout, dict) else None
                found = _pagefile_candidates(s, cur, progress)
                if use is None:
                    return _pagefile_state(cur, layout, found)
                files, chosen = {}, []
                for u in use:
                    if not isinstance(u, dict):
                        return dict(_pagefile_state(cur, layout, found),
                                    error=_t("server.memory.pagefile_bad"))
                    hit = next((c for c in found
                                if c["evidence_id"] == u.get("evidence_id")
                                and c["part"] == u.get("part")), None)
                    number = u.get("number", 0)
                    if hit is None or not isinstance(number, int) or \
                            not 0 <= number < 16 or number in files:
                        return dict(_pagefile_state(cur, layout, found),
                                    error=_t("server.memory.pagefile_bad"))
                    files[number] = hit.pop("_reader")
                    chosen.append(dict(hit, number=number))
                pf = memvirt_mod.PageFiles(
                    files, layout, memvirt_mod.invalid_pte_mask(
                        cur.image, cur.memory_ident, layout)) \
                    if files else None
                if pf is not None and pf.why_not:
                    return dict(_pagefile_state(cur, layout, found),
                                error=pf.why_not)
                memvirt_mod.attach_pagefiles(cur.image, pf)
                cur.pagefiles_used = [
                    {k: v for k, v in c.items() if not k.startswith("_")}
                    for c in chosen]
                # What was read from memory alone is read again.
                cur.memory_procs = None
                cur.memory_mods = None
                for k in [k for k in cur.hive_cache
                          if isinstance(k, tuple) and k[:1] == ("memory",)]:
                    cur.hive_cache.pop(k, None)
                if s.case:
                    s.case.log("memory.pagefile", {
                        "evidence_id": cur.evidence_id,
                        "page_files": cur.pagefiles_used})
                return _pagefile_state(cur, layout, found)

            return self._send(200, s.start_task(
                "memory-pagefile", run, label="Looking for the page file",
                detail="Looking for pagefile.sys in the other exhibits of "
                       "this case. The first look at an NTFS volume reads "
                       "its master file table, which is the slow part."))

        if path == "/api/memory/pdb":
            # The examiner's copy of the kernel's own PDB, for a build that
            # is not in Strata's table. Read here, locally; refused unless
            # its GUID and age are exactly the kernel's.
            kernel = (s.memory_ident or {}).get("kernel")
            if not getattr(s.image, "memory", False) or not kernel:
                return self._send(400, {"error": _t("server.memory.no_kernel")})
            pdb_path = body.get("path") or ""
            # The examiner names a file on their own machine on purpose, as
            # they do for evidence and key files. Only a regular file is
            # read (a folder, device or pipe could hang the request), and
            # no more than a PDB can be.
            if not os.path.isfile(pdb_path):
                return self._send(400, {
                    "error": _t("server.memory.pdb_not_file")})
            try:
                with open(pdb_path, "rb") as fh:
                    data = fh.read(kernelsyms_mod.MAX_PDB + 1)
            except OSError as exc:
                return self._send(400, {"error": str(exc)})
            try:
                if len(data) > kernelsyms_mod.MAX_PDB:
                    raise kernelsyms_mod.KernelTableError(
                        _t("server.memory.pdb_too_large"))
                layout = kernelsyms_mod.from_examiner_pdb(data, kernel)
            except kernelsyms_mod.KernelTableError as exc:
                return self._send(400, {"error": exc.message,
                                        "advice": exc.advice})
            layout["file"] = pdb_path
            s.memory_layout = layout
            from . import memvirt as memvirt_mod
            memvirt_mod.attach_layout(s.image, s.memory_ident, layout)
            if s.case:
                # Kept in the case, so the examiner supplies it once.
                s.case.keep_memory_layout(
                    layout, pdb_path, hashlib.sha256(data).hexdigest())
            return self._send(200, _ident_for_ui(s.memory_ident, layout))

        if path == "/api/timezone/apply":
            tz = body.get("timezone")
            if tz is None:
                s.case.db.execute("DELETE FROM meta WHERE key='timezone_offset'")
                s.case.db.commit()
                s.case.log("timezone.clear", {})
                return self._send(200, {"applied": None})
            if not isinstance(tz, dict) or "offset_minutes" not in tz:
                return self._send(400, {"error": _t("server.timezone_apply.need_offset_minutes")})
            s.case.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)",
                              ("timezone_offset", json.dumps(tz)))
            s.case.db.commit()
            s.case.log("timezone.apply", {
                "name": tz.get("name"), "offset_minutes": tz.get("offset_minutes"),
                "source": tz.get("source"), "confidence": tz.get("confidence")})
            return self._send(200, {"applied": tz})

        if path == "/api/volumes/search":
            ev = s.evidence(body.get("evidence"))
            if ev is None:
                return self._send(409, {
                    "error": _t("server.case_peek.evidence_open")})
            return self._send(200, s.start_task(
                "volumes", lambda progress: s.search_volumes(ev, progress),
                label="Searching for lost volumes",
                detail="All of the space that no partition covers."))

        if path == "/api/lock":
            part = int(body.get("part") or 0)
            if s.current is not None:
                if REGISTRY is not None:
                    REGISTRY.drop_shared("vault", s.current.path, part)
            s.close_volume(part)
            s.case.log("volume.lock", {"part": part})
            return self._send(200, {"locked": True, "part": part})

        if path == "/api/index/clear":
            if s.index_updating():
                return self._send(409, self._tasks_busy(s, "clear the index"))
            part = body.get("part")
            ev_id = None if part is None else s.evidence_id
            textindex_mod.clear(s.case, part, ev_id)
            s.case.log("index.clear", {"part": part,
                                       "evidence_id": ev_id})
            return self._send(200, {"cleared": True})

        if path == "/api/search/save":
            name = (body.get("name") or "").strip()
            if not name:
                return self._send(400, {"error": _t("server.search_save.saved_search_needs_name")})
            sid = s.case.save_search(s.evidence_id, name, body.get("query") or {},
                                     body.get("hits") or [], body.get("part"),
                                     body.get("summary"))
            return self._send(200, {"id": sid, "searches": s.case.searches()})

        if path == "/api/search/delete":
            ok = s.case.delete_search(int(body["id"]))
            return self._send(200, {"removed": ok, "searches": s.case.searches()})

        if path == "/api/hash":
            part = int(body.get("part") or 0)
            fs = s.fs_at(part, snap=body.get("snap"))
            snap = body.get("snap")
            root = _root_node(fs)
            scope = body.get("scope", "all")
            entry = body.get("entry")
            try:
                filters = filesearch_mod.clean_filters(body.get("filters"))
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})

            def run(progress):
                targets = hashing_mod.collect_scope(
                    fs, root, scope, entry, filters)
                failed = []
                rows = hashing_mod.hash_many(fs, targets, progress=progress,
                                             failures=failed)
                # First those that should have had a hash.
                failed.sort(key=lambda f: f["reused"])
                reused = sum(f["reused"] for f in failed)
                hashing_mod.annotate_matches(s.case, rows)
                if snap is not None:
                    lost = {node_key(e): _not_kept(fs, e) for e in targets
                            if not e.get("is_dir")}
                    for r in rows:
                        r["not_kept"] = lost.get(r["node"], 0)
                # The case keeps the hashes of the volume as it is now, by
                # file: one of the same file in a snapshot would replace it.
                if snap is None:
                    s.case.record_hashes(s.evidence_id, rows, part)
                if failed:
                    s.case.log("hash.failed", {"part": part, "snap": snap,
                                               "count": len(failed),
                                               "reused": reused,
                                               "files": failed[:200]})
                counts = {}
                for r in rows:
                    if r.get("match_kind"):
                        counts[r["match_kind"]] = counts.get(r["match_kind"], 0) + 1
                return {"hashed": len(rows), "rows": rows[:2000],
                        "match_counts": counts,
                        "truncated": len(rows) > 2000, "snap": snap,
                        "failed": len(failed) - reused, "reused": reused,
                        "failures": failed[:200]}

            t = s.start_task("hash", run, label="Hashing files",
                              detail="MD5, SHA-1, SHA-256 and a fuzzy hash "
                                      "in one pass per file.")
            s.case.log("hash.run", {"part": part, "scope": scope,
                                    "snap": snap})
            return self._send(200, t)

        if path == "/api/hashset/import":
            r = hashing_mod.import_hash_set(
                s.case, body.get("path", ""), body.get("name"),
                body.get("kind", "known_bad"))
            if r.get("error"):
                return self._send(400, r)
            return self._send(200, {**r, "sets": s.case.hash_sets()})

        if path == "/api/hashset/delete":
            ok = s.case.delete_hash_set(int(body["id"]))
            return self._send(200, {"removed": ok, "sets": s.case.hash_sets()})

        if path == "/api/attack/tag":
            tid = (body.get("technique") or "").strip()
            if not attack_mod.TECHNIQUE_ID.match(tid):
                return self._send(400, {
                    "error": _t("server.attack_tag.r_att_ck_technique") % tid})
            rid = s.case.attack_tag(
                s.evidence_id, int(body.get("part") or 0),
                body.get("target_kind") or "file",
                body.get("target_ref") or "",
                tid, body.get("technique_name"), body.get("tactic"),
                note=body.get("note") or "",
                asserted=bool(body.get("asserted", True)),
                catalogue=body.get("catalogue"),
                target_label=body.get("target_label"))
            return self._send(200, {"id": rid,
                                    "tags": s.case.attack_tags(s.evidence_id),
                                    "summary": s.case.attack_summary(s.evidence_id)})

        if path == "/api/attack/untag":
            ok = s.case.attack_untag(int(body.get("id") or 0))
            return self._send(200, {"removed": ok,
                                    "tags": s.case.attack_tags(s.evidence_id),
                                    "summary": s.case.attack_summary(s.evidence_id)})

        if path == "/api/attack/import":
            p = body.get("path") or ""
            if not os.path.isfile(p):
                return self._send(400, {"error": _t("server.attack_import.such_file") % p})
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    techniques = attack_mod.parse_stix(f.read())
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            except Exception as exc:
                return self._send(400, {
                    "error": _t("server.attack_import.could_read_as_stix") % exc})
            n = s.case.set_attack_catalogue(techniques, body.get("version"))
            return self._send(200, {
                "techniques": n,
                "catalogue": attack_mod.imported(techniques,
                                                 body.get("version"))})

        if path == "/api/wallets":
            part = int(body.get("part") or 0)
            fs = s.fs(part)
            root = _root_node(fs)

            def run(progress):
                walk = {}
                entries = filesearch_mod.collect(fs, root, state=walk)
                total = max(1, len(entries))
                phrases, near, addrs, files = [], [], [], []
                read = unreadable = partial = reused = 0
                for i, e in enumerate(entries):
                    if i % 32 == 0:
                        progress(i / total)
                    if e.get("is_dir") or not (e.get("size") or 0):
                        continue
                    try:
                        data = fs.read_file(e, WALLET_READ)
                    except reused_mod.AnothersContent:
                        reused += 1
                        continue
                    except Exception:
                        data = None
                    if not data:
                        unreadable += 1
                        continue
                    read += 1
                    if e["size"] > len(data):
                        partial += 1
                    what = wallets_mod.identify_wallet(e.get("name"), data)
                    if what:
                        files.append({"path": e.get("path"), "name": e.get("name"),
                                      "size": e.get("size"), "kind": what[0],
                                      "form": what[1], "entry": e})
                    where = {"path": e.get("path"), "name": e.get("name"),
                             "entry": e}
                    seen = list(wallets_mod.views(data))
                    for hit in wallets_mod.find_mnemonics(data, seen):
                        (phrases if hit["valid"] else near).append(
                            {**hit, **where})
                    for hit in wallets_mod.find_addresses(data, seen):
                        addrs.append({**hit, **where})

                # Keys that spend the money first, so that a long list of
                # addresses cannot push one out.
                phrases.sort(key=lambda h: h["uneven"])
                addrs.sort(key=lambda a: (not a["secret"],
                                          bool(a.get("unverified"))))
                out = {
                    "phrases": phrases,
                    "near_misses": near[:NEAR_CAP],
                    "near_miss_count": len(near),
                    "addresses": addrs[:ADDR_CAP],
                    "address_count": len(addrs),
                    "unverified_count": sum(1 for a in addrs
                                            if a.get("unverified")),
                    "files": files,
                    "wordlist": wallets_mod.wordlist_status(),
                    "coverage": {"read": read, "unreadable": unreadable,
                                 "reused": reused,
                                 "partial": partial, "limit": WALLET_READ,
                                 "walk_truncated":
                                     bool(walk.get("truncated"))},
                }

                def strip(rows):
                    return [wallets_mod.for_case(r) for r in rows]
                s.keep_artefact("wallets", part, {
                    **out,
                    "phrases": strip(phrases),
                    "near_misses": strip(near[:NEAR_CAP]),
                    "addresses": strip(addrs[:ADDR_CAP]),
                    "files": strip(files),
                    "redacted": True,
                })
                if phrases and s.case:
                    s.case.log("wallets.found", {
                        "part": part, "phrases": len(phrases),
                        "note": _t("server.wallets.phrase_text_deliberately_recorded")})
                progress(1.0)
                return out

            return self._send(200, s.start_task(
                "wallets", run, label="Looking for wallets and seed phrases",
                detail="BIP-39 phrases are checked against their own checksum "
                       "rather than matched by shape, and addresses against "
                       "theirs. Recovered phrases stay in this session and are "
                       "never written to the case."))

        if path == "/api/export/file":
            part = int(body.get("part") or 0)
            snap = body.get("snap")
            try:
                fs = s.fs_at(part, snap=snap)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = body.get("entry") or _kept_entry(fs, body)
            out_dir = body.get("dir") or _default_export_dir(s)
            try:
                rec, safe, n = _export_one(
                    fs, entry, out_dir, s, dest=body.get("dest"),
                    manifest=body.get("manifest", True),
                    stream=body.get("stream") or "", snap=snap)
            except _STREAM_ERRORS as exc:
                return self._send(400,
                                  _stream_error(exc, body.get("stream") or ""))
            except reused_mod.AnothersContent as exc:
                # The name and the dates are still the file's own. The
                # folder was made before the content was asked for.
                if body.get("manifest", True) and not body.get("dest"):
                    _manifest_failure(out_dir, fs, entry, s, snap, exc)
                s.case.log("export.refused", {"path": entry.get("path"),
                                              "why": str(exc), "snap": snap})
                raise
            out = {"path": safe, "bytes": n,
                   "stream": body.get("stream") or None,
                   "sha256": rec["sha256"], "manifest": rec}
            if body.get("add_exhibit") and s.case:
                try:
                    out["exhibit"] = _add_derived(
                        s, safe, s.current, entry.get("path"), rec["sha256"],
                        body.get("add_as") or "auto", snap=snap)
                except Exception as exc:
                    out["exhibit"] = {"added": False, "error": str(exc)}
            return self._send(200, out)

        if path == "/api/export/folder":
            part = int(body.get("part") or 0)
            snap = body.get("snap")
            try:
                fs = s.fs_at(part, snap=snap)
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            entry = body.get("entry")
            if not entry or not entry.get("is_dir"):
                return self._send(400, {"error": _t("server.export_folder.folder")})
            base = (entry.get("path") or "").rstrip("/\\")
            out_dir = body.get("dest") or _default_export_dir(s)
            out_dir = os.path.abspath(os.path.expanduser(out_dir))
            _refuse_evidence_write(s, out_dir)

            ev_at_start = s.current

            def run(progress):
                targets = hashing_mod.collect_scope(
                    fs, _root_node(fs), "folder", entry, None)
                done = failed = written = refused = noted = 0
                for i, t in enumerate(targets):
                    progress(i / max(1, len(targets)))
                    p = t.get("path") or t.get("name") or "item"
                    rel = p[len(base):] if base and p.startswith(base) else p
                    try:
                        rec, _, n = _export_one(fs, t, out_dir, s, rel=rel,
                                                snap=snap)
                        written += n
                        done += 1
                        noted += bool(rec["note"])
                    except TaskCancelled:
                        raise
                    except EvidenceWriteRefused:
                        refused += 1
                        failed += 1
                    except Exception as exc:
                        failed += 1
                        _manifest_failure(out_dir, fs, t, s, snap, exc)
                s.case.log("export.folder", {"path": entry.get("path"),
                                             "dest": out_dir, "files": done,
                                             "failed": failed,
                                             "refused_evidence": refused,
                                             "snap": snap})
                out = {"dir": out_dir, "files": done, "failed": failed,
                       "refused_evidence": refused, "noted": noted,
                       "bytes": written, "considered": len(targets)}
                if body.get("add_exhibit") and s.case and done:
                    try:
                        out["exhibit"] = _add_derived(
                            s, out_dir, ev_at_start, entry.get("path"), None,
                            "logical", snap=snap)
                    except Exception as exc:
                        out["exhibit"] = {"added": False, "error": str(exc)}
                return out

            return self._send(200, s.start_task(
                "export-folder", run,
                label="Exporting %s" % (entry.get("name") or "folder"),
                detail="Every file beneath it, structure preserved."))

        if path == "/api/export/manifest":
            out_dir = body.get("dir") or _default_export_dir(s)
            rows = body.get("rows") or []
            return self._send(200, _write_manifest(out_dir, rows, s))

        if path == "/api/export":
            part = body.get("part")
            off = int(body["offset"]) + int(part or 0)
            length = int(body["length"])
            fragments = body.get("fragments")
            if fragments is not None and not (
                    isinstance(fragments, list) and fragments and all(
                        isinstance(fr, (list, tuple)) and len(fr) == 2
                        for fr in fragments)):
                return self._send(400, {"error": "Invalid fragments."})
            chosen = body.get("dest")
            if chosen:
                dest = os.path.abspath(os.path.expanduser(chosen))
                out_dir = os.path.dirname(dest)
                wanted = dest
            else:
                out_dir = body.get("dir") or _default_export_dir(s)
                name = body.get("name") or ("%016x%s.%s" % (
                    off, "-partial" if body.get("partial") else "",
                    body.get("ext", "bin")))
                wanted = os.path.join(out_dir, name)
                # The same place in another exhibit, or another length from
                # it, has the same name and is not the same export.
                dest = _free_name(out_dir, wanted)
            _refuse_evidence_write(s, dest)
            os.makedirs(out_dir or ".", exist_ok=True)
            src = s.region(part) if part is not None else s.image
            asked = length if not fragments else sum(
                int(frag_len) for _off, frag_len in fragments)

            def read_range(rel_offset, rel_length, f):
                pos = int(rel_offset)
                remaining = int(rel_length)
                n = 0
                while remaining > 0:
                    chunk = src.read_at(pos, min(1 << 20, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    n += len(chunk)
                    pos += len(chunk)
                    remaining -= len(chunk)
                return n

            written = 0
            with open(dest, "wb") as f:
                if fragments:
                    for frag_off, frag_len in fragments:
                        written += read_range(frag_off, frag_len, f)
                else:
                    written = read_range(body["offset"], length, f)
            h = hashlib.sha256()
            with open(dest, "rb") as f:
                for blk in iter(lambda: f.read(1 << 20), b""):
                    h.update(blk)
            if not chosen:
                dest = _keep_once(out_dir, dest, wanted, h.hexdigest())
            logged = {"offset": off, "length": written, "dest": dest,
                      "sha256": h.hexdigest()}
            if written < asked:
                logged["asked_for"] = asked
            if fragments:
                logged["fragments"] = [
                    [int(frag_off) + int(part or 0), int(frag_len)]
                    for frag_off, frag_len in fragments]
            if body.get("partial"):
                logged["partial"] = True
            if part and part in getattr(s.volumes, "regions", {}):
                # The offset above is not always a place on the disk for a
                # logical volume, so say where in the volume it was.
                logged.update(part=part, offset_in_volume=int(body["offset"]))
            s.case.log("export.file", logged)
            return self._send(200, {"path": dest, "bytes": written,
                                    "short": max(0, asked - written),
                                    "sha256": h.hexdigest()})

        return self._send(404, {"error": _t("server.report.unknown_route")})

_TIMELINE_KEY = re.compile(r"^(tagged|ev[0-9]+-p[0-9]+)$")
_TIMELINE_FILE = re.compile(
    r"^timeline-ev([0-9]+)-p[0-9]+\.sqlite(-wal|-shm|-journal)?$")

def _remove(path, tries=30):
    # Windows refuses to delete a file anything still has open, and that is
    # usually momentary -- a request finishing, a scanner letting go.
    for i in range(tries):
        try:
            os.remove(path)
            return True
        except FileNotFoundError:
            return False
        except PermissionError:
            if i == tries - 1:
                return False
            time.sleep(0.1)
        except OSError:
            return False

MAX_HIVE = 512 << 20

MAX_STREAM = 256 << 20

EXPORT_CHUNK = 8 << 20

MAX_ARCHIVE = 512 << 20
MAX_INLINE = 2 << 20

TYPE_CHECK_CAP = 2000

_MIME_MAGIC = [
    (b"\x89PNG", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF8", "image/gif"),
    (b"BM", "image/bmp"),
    (b"II*\x00", "image/tiff"),
    (b"MM\x00*", "image/tiff"),
    (b"ID3", "audio/mpeg"),
    (b"OggS", "audio/ogg"),
    (b"fLaC", "audio/flac"),
    (b"\x1a\x45\xdf\xa3", "video/webm"),
]

_FTYP_MIME = {
    "qt": "video/quicktime", "heic": "image/heic", "heix": "image/heic",
    "mif1": "image/heic", "avif": "image/avif",
}

MANIFEST_COLS = ["source", "exported_to", "bytes", "md5", "sha1", "sha256",
                 "deleted", "modified", "exported_at", "examiner", "snapshot",
                 "listed_size", "note", "exhibit", "came_from"]

_WIN_BAD = set('<>:"|?*')
_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    "%s%d" % (p, i) for p in ("COM", "LPT") for i in range(1, 10)}

def _windows_rel(rel):
    """An exported item's path made writable on Windows: a name that holds
    : * ? " < > | or a control character (an AD1 item's top folder is
    "image:Partition 1 ..."), ends in a dot or space, or is a device name
    cannot be created there. The manifest keeps the original path."""
    parts = []
    for part in rel.split("/"):
        part = "".join("_" if (c in _WIN_BAD or ord(c) < 32) else c
                       for c in part).rstrip(". ")
        if part.split(".")[0].upper() in _WIN_RESERVED:
            part = "_" + part
        parts.append(part or "_")
    return "/".join(parts)

def _safe_stream_name(stream):
    out = "".join(c if (c.isalnum() or c in "-_.") else "_"
                  for c in stream)[:64]
    while ".." in out:
        out = out.replace("..", ".")
    return out.strip(".") or "unnamed"

_STREAM_ERRORS = (streams_mod.NoSuchStream, streams_mod.UnsupportedStream)

def _stream_error(exc, stream):
    out = {"error": str(exc), "stream": stream}
    if isinstance(exc, streams_mod.NoSuchStream):
        out["available"] = exc.available
    else:
        out["unsupported"] = True
    return out

def _streams_of(fs, entry):
    fn = getattr(fs, "streams", None)
    if fn is not None:
        try:
            return fn(entry)
        except Exception:
            return []
    return list(entry.get("streams") or [])

def _exhibit_kind(path, asked="auto"):
    if asked in ("image", "logical"):
        return asked
    if os.path.isdir(path):
        return "logical"
    try:
        img = open_image(path)
    except Exception:
        return "logical"
    try:
        if not isinstance(img, ewf_mod.RawImage):
            return "image"
        scan = volume_mod.scan(img)
        if scan.get("scheme") in ("MBR", "GPT", "APM"):
            return "image"
        for p in scan.get("partitions") or []:
            if p.get("detected"):
                return "image"
        return "logical"
    except Exception:
        return "logical"
    finally:
        closer = getattr(img, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:
                pass

def _add_derived(s, path, parent, source_path, digest, asked="auto", snap=None):
    kind = _exhibit_kind(path, asked)
    s.case.log("exhibit.derived", {
        "dest": path,
        "kind": kind,
        "from_evidence": getattr(parent, "evidence_id", None),
        "from_exhibit": getattr(parent, "label", None),
        "from_image": getattr(parent, "path", None),
        "source_path": source_path,
        "sha256": digest,
        "snap": snap,
    })
    state = s.open(path, add=True, logical=(kind == "logical"))
    return {"added": True, "as": kind, "path": path, "state": state}

def _ranged_read(fs, entry, stream):
    ranged = getattr(fs, "read_range", None)
    if ranged is None:
        return None
    try:
        ranged(entry, 0, 1, stream) if stream else ranged(entry, 0, 1)
    except Exception:
        return None
    if stream:
        return lambda off, n: ranged(entry, off, n, stream)
    return lambda off, n: ranged(entry, off, n)

def _chunks(fs, entry, stream, size):
    reader = _ranged_read(fs, entry, stream) if size else None
    if reader is not None:
        at = 0
        while at < size:
            piece = reader(at, min(EXPORT_CHUNK, size - at))
            if not piece:
                break
            yield piece
            at += len(piece)
        return
    data = fs.read_file(entry, MAX_STREAM, stream) if stream \
        else fs.read_file(entry, MAX_STREAM)
    if data:
        yield data

def _stream_size(fs, entry, stream):
    for st in _streams_of(fs, entry):
        if (st.get("name") or "") == (stream or ""):
            return st.get("size") or 0
    return 0 if stream else (entry.get("size") or 0)

def _kept_entry(fs, row):
    """The listed entry that something kept in the case is about (a tag, a
    search hit, an event), by its path and handle. Where that no longer finds
    it, what the row itself says."""
    pending = getattr(fs, "index_pending", None)
    if row.get("path") and row.get("node") not in (None, "", "None", "null") \
            and not (pending and pending()):
        try:
            entry, how = timeline_mod.resolve(
                fs, row["path"], row["node"], deleted=row.get("deleted"))
        except Exception:
            entry, how = None, ""
        if entry is not None and how == "handle":
            return entry
    return dict(_entry_from_body(fs, row), is_dir=bool(row.get("is_dir")))


def _entry_from_body(fs, body):
    """Reconstruct a minimal entry from a bare node handle: a caller that
    has only the filesystem handle (mft/inode/oid/start_cluster) rather than
    a full listdir() entry -- the bulk "export tagged items" action is the
    one in-app case, since a tagged item is stored by handle. Any of the
    fields below that the caller does have are used, so a deleted file
    exported this way is still read the way engine.fs.* expects a deleted
    entry to be read, rather than as if it were live, and the export
    manifest records what the caller actually knew about it. `contiguous`
    is exFAT-specific: a NoFatChain stream is read by extent rather than by
    walking the FAT (#94)."""
    node = body.get("node")
    n = None if node in (None, "", "None", "null") \
        else int(handle_of(node))
    lookup = getattr(fs, "entry_by_node", None)
    if lookup is not None and n is not None:
        # A reader whose entries carry what is needed to read them (HFS+
        # keeps a file's extents in its catalog record) is asked for the
        # entry itself, rather than given a bare handle it cannot read.
        found = lookup(n)
        if found is not None:
            return found
    entry = {"name": body.get("name"), "path": body.get("path"),
             "size": body.get("size"), "is_dir": False,
             "deleted": bool(body.get("deleted")),
             "contiguous": bool(body.get("contiguous")),
             "modified": body.get("modified"),
             "accessed": body.get("accessed"),
             "created": body.get("created")}
    fsname = (fs.name or "").upper()
    if fsname.startswith("NTFS"):
        entry["mft"] = n
    elif fsname.startswith(("EXT", "XFS", "BTRFS", "ZFS", "UDF",
                            "UFS", "EROFS")):
        entry["inode"] = n
    elif fsname.startswith(("APFS", "LOGICAL", "ISO", "AD1")):
        entry["oid"] = n
    elif fsname.startswith("HFS"):
        entry["cnid"] = n
    else:
        entry["start_cluster"] = n
    return entry

def _inside(folder, path):
    """`path` made absolute, refused where it is not in `folder`."""
    path = os.path.abspath(path)
    if not path.startswith(os.path.abspath(folder)):
        raise ValueError("%s is not in %s" % (path, folder))
    return path

def _free_name(folder, path):
    """`path`, or the first name like it that nothing in `folder` has."""
    path = _inside(folder, path)
    stem, ext = os.path.splitext(path)
    n = 1
    while os.path.lexists(path):
        n += 1
        path = _inside(folder, "%s (%d)%s" % (stem, n, ext))
    return path

def _keep_once(folder, path, wanted, sha256):
    """Where an export of this digest is, once `path` is removed again if
    `wanted`, whose name was taken, has the same content."""
    path, wanted = _inside(folder, path), _inside(folder, wanted)
    if path == wanted or not os.path.isfile(wanted):
        return path
    h = hashlib.sha256()
    with open(wanted, "rb") as f:
        for piece in iter(lambda: f.read(1 << 20), b""):
            h.update(piece)
    if h.hexdigest() != sha256:
        return path
    os.unlink(path)
    return wanted

def _index_key(offset, snap):
    """Each snapshot has a tree of its own to build, beside the volume's."""
    return offset if snap in (None, "") else (offset, str(snap))

def _not_kept(fs, entry, stream=""):
    """Bytes of a file that the shadow copy it is read in did not keep."""
    count = getattr(fs, "not_kept", None)
    try:
        return count(entry, stream) if count is not None else 0
    except Exception:
        return 0

def _export_one(fs, entry, out_dir, session, rel=None, dest=None,
                manifest=True, stream="", snap=None):
    if dest:
        safe = os.path.abspath(os.path.expanduser(dest))
        out_dir = os.path.dirname(safe)
    else:
        if rel is None:
            rel = entry.get("path") or entry.get("name") or "item"
        rel = rel.lstrip("/\\").replace("\\", "/")
        if os.name == "nt":
            rel = _windows_rel(rel)
        if stream:
            rel = "%s.stream-%s" % (rel, _safe_stream_name(stream))
        safe = os.path.normpath(os.path.join(out_dir, rel))
        if not _within(out_dir, safe):
            safe = os.path.join(out_dir, os.path.basename(rel) or "item")
    _refuse_evidence_write(session, safe)
    if manifest:
        _refuse_evidence_write(session, os.path.join(out_dir, "manifest.csv"))
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(os.path.dirname(safe) or out_dir, exist_ok=True)
    wanted = safe
    if not dest:
        # A deleted file and the one that took its name have one path, and so
        # may two names this computer cannot tell apart: neither may replace
        # what was exported before it.
        safe = _free_name(out_dir, safe)
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    written, size = 0, _stream_size(fs, entry, stream)
    try:
        with open(safe, "wb") as f:
            for piece in _chunks(fs, entry, stream, size):
                f.write(piece)
                md5.update(piece)
                sha1.update(piece)
                sha256.update(piece)
                written += len(piece)
    except BaseException:
        try:
            os.unlink(safe)
        except OSError:
            pass
        raise
    digest = sha256.hexdigest()
    if not dest:
        safe = _keep_once(out_dir, safe, wanted, digest)
    session.case.log("export.item", {"path": entry.get("path"),
                                     "stream": stream or None,
                                     "dest": safe, "bytes": written,
                                     "sha256": digest, "snap": snap})
    rec = {"source": (entry.get("path") or entry.get("name"))
           + (":" + stream if stream else ""),
           "exported_to": os.path.relpath(safe, out_dir),
           "bytes": written,
           "md5": md5.hexdigest(),
           "sha1": sha1.hexdigest(),
           "sha256": digest,
           "deleted": bool(entry.get("deleted")),
           "modified": entry.get("modified"),
           "exported_at": casedb_mod.utcnow(),
           "examiner": session.case.examiner,
           "snapshot": snap if snap is not None else "",
           "listed_size": size, "came_from": origin_mod.of(fs, entry)}
    notes = []
    if written < size:
        notes.append(_t("server.export.short", written, size))
    lost = _not_kept(fs, entry, stream) if snap is not None else 0
    if lost:
        notes.append(_t("server.export.not_kept", lost))
    rec["note"] = " ".join(notes)
    if manifest:
        _append_manifest(out_dir, rec, session)
    return rec, safe, written

def _append_manifest(out_dir, rec, session):
    rec.setdefault("exhibit", session.path)
    path = os.path.join(out_dir, "manifest.csv")
    fresh = not os.path.exists(path)
    cols = MANIFEST_COLS
    if not fresh:
        # One begun by an earlier Strata has fewer columns.
        with open(_inside(out_dir, path), newline="", encoding="utf-8") as f:
            cols = next(csv.reader(f), None) or cols
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        if fresh:
            w.writeheader()
        w.writerow(_csv_safe(rec))
    return path

def _manifest_failure(out_dir, fs, entry, session, snap, exc):
    """A line for a file whose content could not be exported."""
    return _append_manifest(out_dir, {
        "source": entry.get("path") or entry.get("name") or "item",
        "listed_size": entry.get("size") or 0,
        "deleted": bool(entry.get("deleted")),
        "modified": entry.get("modified"),
        "exported_at": casedb_mod.utcnow(),
        "examiner": session.case.examiner,
        "snapshot": "" if snap is None else snap,
        "came_from": origin_mod.of(fs, entry),
        "note": _t("server.export.failed", exc)}, session)

def _came_from(session, part, entry, snap=None, exhibit=None):
    """Where a file is from, or None if its volume cannot be read now."""
    try:
        fs = session.fs_at(part, snap=snap, ev=session.items.get(exhibit))
        if entry.get("node") is not None and node_of(entry) is None:
            # From a list that only has the handle.
            handle = str(entry["node"]).split("@", 1)[0]
            if handle.lstrip("-").isdigit():
                entry = dict(entry, mft=int(handle), inode=int(handle))
        return origin_mod.of(fs, entry)
    except Exception:
        return None

_PLUGIN_LOCK = []

def _plugin_lock():
    """Whether this computer can hold a plugin back; tested once per run of
    Strata here, and again by every plugin's own process."""
    if not _PLUGIN_LOCK:
        _PLUGIN_LOCK.append(pluginlock_mod.probe())
    return _PLUGIN_LOCK[0]

def _plugin_source(fs, entry, companions=()):
    """`entry` as engine.plugins.run() needs it, read through the filesystem
    and nothing else."""
    size = entry.get("size") or 0
    held = {}

    def read_at(off, n):
        if "ranged" not in held:
            held["ranged"] = _ranged_read(fs, entry, "")
        ranged = held["ranged"]
        if ranged is None:
            if "all" not in held:
                held["all"] = fs.read_file(entry, MAX_STREAM) or b""
            return held["all"][off:off + n]
        out, n = [], min(n, max(0, size - off))
        while n > 0:
            got = ranged(off, n)
            if not got:
                break
            out.append(got)
            off += len(got)
            n -= len(got)
        return b"".join(out)

    return plugins_mod.Source(entry, read_at,
                              {suffix: _plugin_source(fs, e)
                               for suffix, e in companions})

def _plugin_sources(fs, plugin, progress):
    state = {}
    entries = filesearch_mod.collect(fs, _root_node(fs), state=state,
                                     progress=lambda n: progress(0.0))
    beside = {}
    for e in entries:
        name = e.get("name") or ""
        if not e.get("is_dir") and not e.get("deleted") \
                and name.endswith(tuple(plugin["companions"])):
            beside[e.get("path")] = e
    out = []
    for e in entries:
        if e.get("is_dir") or not (e.get("size") or 0) \
                or not plugins_mod.wants(plugin, e):
            continue
        out.append(_plugin_source(fs, e, [
            (c, beside[e["path"] + c]) for c in plugin["companions"]
            if e.get("path") and e["path"] + c in beside]))
    return out, state

def _run_plugin(s, ev, part, fs, plugin, progress):
    """Run a plugin over a volume, with its start and its end, however it
    ends, in the audit log, and what it returned in the case."""
    about = {"plugin": plugin["id"], "name": plugin["name"],
             "version": plugin["version"], "sha256": plugin["sha256"],
             "evidence_id": ev.evidence_id, "part": part}
    started = casedb_mod.utcnow()
    s.case.log("plugin.start", dict(
        about, author=plugin["author"], approved_by=plugin["approved_by"],
        approved_at=plugin["approved_at"]))
    try:
        sources, walk = _plugin_sources(fs, plugin, progress)
        result = plugins_mod.run(plugin, sources, _evidence_paths(s),
                                 progress)
        for key, what in (("truncated", "server.plugins.walk_short"),
                          ("unreadable", "server.plugins.walk_unreadable")):
            if walk.get(key):
                # Some files were never offered to the plugin.
                result["complete"] = False
                result["notes"].insert(0, {"path": None, "text": _t(what)})
        run = s.case.save_plugin_run(ev.evidence_id, part, plugin, result,
                                     started)
    except plugins_mod.EvidenceChanged as exc:
        s.case.log("plugin.evidence_changed", dict(about, error=str(exc)))
        raise
    except TaskCancelled:
        s.case.log("plugin.cancelled", about)
        raise
    except Exception as exc:
        s.case.log("plugin.failed", dict(about, error=str(exc)))
        raise
    s.case.log("plugin.finish", dict(
        about, run=run, rows=len(result["rows"]), files=len(result["files"]),
        errors=sum(1 for f in result["files"] if f["error"]),
        complete=result["complete"], lock=result["lock"]))
    return {"run": run, "rows": len(result["rows"]),
            "files": len(result["files"]), "complete": result["complete"]}

def _plugin_csv(case, run):
    """A run's rows, each carrying what it came from and the label."""
    files = run["detail"].get("files") or []
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([_t("plugins.label"), "plugin", "version", "plugin_sha256",
                "run_complete", "source_path", "source_sha256",
                "source_offset", "shortened"]
               + [c["key"] for c in run["columns"]])
    for r in case.plugin_rows(run["id"]):
        f = files[r["file"]]
        cells = dict(enumerate(
            [_t("plugins.unchecked"), run["name"], run["version"],
             run["sha256"], "yes" if run["complete"] else "NO", f["path"],
             f["sha256"], r["offset"], "yes" if r["cut"] else ""]
            + [r["values"].get(c["key"]) for c in run["columns"]]))
        w.writerow(_csv_safe(cells).values())
    return "\ufeff" + buf.getvalue()

def _volume_name(ev, part):
    """A volume as an examiner finds it again: its place in the partition
    table, what it holds, and where it starts."""
    p = next((p for p in ev.volumes.get("partitions") or []
              if p.get("offset") == part), None) or {}
    return " ".join(str(x) for x in (
        p.get("slot"), p.get("detected"),
        _t("lists.volume_at", part)) if x)

def _list_about(s, ev, part, got):
    """The head of the text that goes with an exported list."""
    case = s.case.summary()
    return [
        _t("lists.export.list", lists_mod.name_of(got.kind)),
        _t("lists.export.case", case.get("name") or ""),
        _t("lists.export.exhibit", ev.label, ev.path),
        _t("lists.export.volume", _volume_name(ev, part)),
        _t("lists.export.read", got.read_at, got.examiner or ""),
        _t("lists.export.made", casedb_mod.utcnow(), s.case.examiner,
           version_mod.label())]

def _list_rows(s, ev, part, got, section, q, start, limit, chosen):
    """A page of a list as a table, or of what is in the report from it."""
    names = got.sections()
    section = section if section in names else names[0]
    start, limit = max(0, start), max(1, min(limit, 1000))
    kept = s.case.chosen_rows(ev.evidence_id, part, got.kind) \
        if s.case else []
    out = {
        "kind": got.kind, "name": lists_mod.name_of(got.kind),
        "section": section, "read_at": got.read_at, "chosen": len(kept),
        "sections": [{"name": n, "count": len(got.raw(n)),
                      "label": lists_mod.name_of(got.kind, n)}
                     for n in names],
        "columns": [{"key": c.key, "label": c.label, "kind": c.kind}
                    for c in got.list.section(section).columns],
        "notes": got.notes(), "from": start}
    if chosen:
        out["total"] = len(kept)
        out["rows"] = _exact(kept[start:start + limit])
        for r in out["rows"]:
            r.pop("notes")
            r["label"] = lists_mod.name_of(got.kind, r["section"])
        return out
    keys = {r["key"] for r in kept}
    at, out["gone"] = got.ordered(section, q)
    out["total"], rows = len(at), []
    for i in at[start:start + limit]:
        r = got.row(section, i)
        key = r.key()
        rows.append({"at": i, "key": key, "values": _exact(r.values),
                     "source": r.source, "record": r.record,
                     "deleted": r.apart(), "entry": r.entry(),
                     "chosen": key in keys})
    out["rows"] = rows
    return out

def _lists_since(s, key, summary):
    """The lists read on a volume that its timeline does not have as they
    are now."""
    m = re.match(r"ev(\d+)-p(\d+)$", key)
    ev = s.items.get(int(m.group(1))) if m else None
    if ev is None or not summary or summary.get("lists_left_out"):
        return []
    had = {x["kind"]: x["read_at"] for x in summary.get("lists") or []}
    return [lists_mod.name_of(k) for k, at in s.lists_read(
        ev, int(m.group(2))).items() if had.get(k) != at]

def _csv_safe(row):
    out = {}
    for k, v in row.items():
        if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
            v = "'" + v
        out[k] = v
    return out

def _write_manifest(out_dir, rows, session):
    for name in ("manifest.csv", "manifest.json"):
        _refuse_evidence_write(session, os.path.join(out_dir, name))
    os.makedirs(out_dir, exist_ok=True)
    csv_path = os.path.join(out_dir, "manifest.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=MANIFEST_COLS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(_csv_safe(r))
    meta = {
        "case": session.case.summary() if session.case else None,
        "evidence": session.path,
        "image": session.image.info() if session.image else None,
        "generated_at": casedb_mod.utcnow(),
        "examiner": session.case.examiner if session.case else None,
        "items": rows,
        "audit_integrity": session.case.verify_audit() if session.case else None,
    }
    json_path = os.path.join(out_dir, "manifest.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2, default=str)
    if session.case:
        session.case.log("export.manifest", {"dir": out_dir, "items": len(rows)})
    return {"csv": csv_path, "json": json_path, "items": len(rows)}

def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%g %s" % (round(n, 1), unit)
        n /= 1024.0

def _user_from_path(path):
    parts = (path or "").replace("\\", "/").split("/")
    for i, seg in enumerate(parts):
        if seg.lower() == "users" and i + 1 < len(parts):
            return parts[i + 1]
    return None

class DecryptedReader:

    CACHE_BLOCKS = 512

    def __init__(self, vault, size, slot="?"):
        self.vault = vault
        self.size = size
        self.slot = slot
        self.bytes_per_sector = getattr(vault, "sector_size", 512)
        self._cache = {}
        self._order = []
        self.blocks_read = 0

    def _block(self, n):
        got = self._cache.get(n)
        if got is not None:
            return got
        data = self.vault.read(n << 16, 1 << 16)
        self.blocks_read += 1
        self._cache[n] = data
        self._order.append(n)
        if len(self._order) > self.CACHE_BLOCKS:
            self._cache.pop(self._order.pop(0), None)
        return data

    def read_at(self, offset, length):
        if offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        out = bytearray()
        pos = offset
        while len(out) < length:
            n = pos >> 16
            blk = self._block(n)
            if not blk:
                break
            start = pos - (n << 16)
            take = min(len(blk) - start, length - len(out))
            if take <= 0:
                break
            out += blk[start:start + take]
            pos += take
        return bytes(out)

    def info(self):
        return {"decrypted": True, "slot": self.slot, "size": self.size}

def _merge_region(acc, r):
    if acc is None:
        return dict(r)
    for k in ("documents", "bytes_read", "bytes_scanned", "text_indexed",
              "skipped_high_entropy", "skipped_zeroed"):
        acc[k] = (acc.get(k) or 0) + (r.get(k) or 0)
    acc["budget_reached"] = acc.get("budget_reached") or r.get("budget_reached")
    return acc

NEAR_CAP = 2000
# Of one file, read when looking for wallets and seed phrases.
WALLET_READ = 64 << 20
ADDR_CAP = 5000

def _code_stamp(here=None):
    here = here or os.path.dirname(os.path.abspath(__file__))
    newest = 0.0
    for dirpath, dirs, names in os.walk(here):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for n in names:
            if n.endswith(".py"):
                try:
                    newest = max(newest,
                                 os.stat(os.path.join(dirpath, n)).st_mtime)
                except OSError:
                    pass
    return newest

_STARTED_STAMP = _code_stamp()

def _engine_changed():
    return _code_stamp() > _STARTED_STAMP + 1

_CARVE_ERRORS = {
    "not_a_signature": lambda *a: _t("carve.custom.not_a_signature", *a),
    "bad_byte": lambda *a: _t("carve.custom.bad_byte", *a),
    "not_ascii": lambda *a: _t("carve.custom.not_ascii", *a),
    "bad_name": lambda *a: _t("carve.custom.bad_name", *a),
    "bad_ext": lambda *a: _t("carve.custom.bad_ext", *a),
    "header_too_long": lambda *a: _t("carve.custom.header_too_long", *a),
    "header_too_short": lambda *a: _t("carve.custom.header_too_short", *a),
    "header_starts_wild": lambda *a: _t("carve.custom.header_starts_wild", *a),
    "footer_too_long": lambda *a: _t("carve.custom.footer_too_long", *a),
    "footer_ends_wild": lambda *a: _t("carve.custom.footer_ends_wild", *a),
    "bad_header_offset": lambda *a: _t("carve.custom.bad_header_offset", *a),
    "bad_footer_extra": lambda *a: _t("carve.custom.bad_footer_extra", *a),
    "bad_max_size": lambda *a: _t("carve.custom.bad_max_size", *a),
    "bad_choice": lambda *a: _t("carve.custom.bad_choice", *a),
    "bad_id": lambda *a: _t("carve.custom.bad_id", *a),
}

def _carve_error(exc):
    say = _CARVE_ERRORS.get(exc.key, _CARVE_ERRORS["not_a_signature"])
    return say(*exc.args_)

class _DiffSideError(ValueError):
    """A /api/diff side cannot be resolved (no such snapshot)."""




def _replay_notes(hive, name):
    """What replaying a hive's transaction logs did, as a list of notes."""
    replay = getattr(hive, "replay", None) or {}
    return ["%s: %s" % (name, x) for x in
            [replay.get("summary")] + replay.get("findings", []) if x]

def _lost_notes(hive, name):
    """What of a hive could not be read, once it has been read."""
    lost = hive.lost_note() if hive is not None else None
    return ["%s: %s" % (name, lost)] if lost else []

# Where names that differ only in the case of their letters are two files.
_CASED = ("ext2", "ext3", "ext4", "XFS", "Btrfs", "ZFS", "UFS1", "UFS2",
          "EROFS", "HFSX")

def _beside(fs, entry, endings):
    """The files in the same folder that have this one's name and one of
    these endings, if they hold anything."""
    name = (entry.get("name") or "").lower()
    if not name:
        return []
    parent = entry.get("parent")
    try:
        if parent is None and entry.get("path"):
            # Folders of files, containers and FAT do not say which folder
            # an entry is in; its path does.
            above = entry["path"].rstrip("/").rpartition("/")[0]
            if not above:
                parent = _root_node(fs)
            else:
                found = _resolve_path(fs, above)
                parent = node_of(found) if found else None
        if parent is None:
            return []
        near = [x for x in fs.listdir(parent) if x.get("size")
                and (x.get("name") or "").lower() in
                [name + e for e in endings]]
        # Where the case of letters tells files apart, "a.db-wal" is not
        # "A.db"'s.
        own = [x for x in near if x["name"][:len(name)] == entry["name"]]
        return own if own or getattr(fs, "name", "") in _CASED else near
    except Exception:
        return []

def _windows_folder(path):
    """The Windows folder a file of Windows' own is in, or None when its path
    does not tell."""
    low = path.lower()
    at = max(low.rfind("/system32/"), low.rfind("/appcompat/"))
    return path[:at] if at >= 0 else None

def _windows_folders(entries):
    """Each Windows folder whose registry or usage records are on a volume,
    the one in use first: [{"path", "software", "system", "amcache", "srum"}],
    where "path" is None for files that were collected without their folders.
    An upgrade leaves the Windows before it in Windows.old, with a registry
    and records of its own."""
    found = {}
    for e in entries:
        name = (e.get("name") or "").lower()
        if name not in ("software", "system", "amcache.hve", "srudb.dat") \
                or e.get("is_dir"):
            continue
        path = e.get("path") or ""
        low = path.lower()
        if (name == "software"
                and not low.endswith("system32/config/software")) \
                or (name == "system"
                    and ("config" not in low or "regback" in low)) \
                or (name == "amcache.hve" and "appcompat" not in low):
            continue
        root = _windows_folder(path)
        w = found.setdefault((root or "").lower(), {"path": root})
        kind = {"amcache.hve": "amcache", "srudb.dat": "srum"}.get(name, name)
        w[kind] = _live_first(w.get(kind), e)

    def there(w):
        return any(not e.get("deleted") for k, e in w.items() if k != "path")

    whole = [w for w in found.values() if there(w)]
    return sorted(whole or found.values(), key=lambda w: (
        _earlier_windows(w["path"]), (w["path"] or "").count("/"),
        (w["path"] or "").lower()))

def _earlier_windows(path):
    return "/windows.old" in (path or "").lower()

def _several_windows(paths):
    """The note for a volume with more than one Windows folder, as a list."""
    paths = [p or "/" for p in paths]
    return [_t("server.windows.several", len(paths), ", ".join(paths))] \
        if len(paths) > 1 else []

def _named(name, path, several):
    """A file's name for a note, with its folder where there are several."""
    return "%s (%s)" % (name, path or "/") if several else name

def _software_hive(s, part, folders, path, out):
    """The SOFTWARE hive of the Windows folder `path`, or None, with notes on
    it. Never another Windows' hive: it would say wrong things of this one."""
    mine = [w for w in folders if w.get("software")
            and not w["software"].get("deleted")]
    if path is not None:
        mine = [w for w in mine if (w["path"] or "").lower() == path.lower()]
    if len(mine) == 1:
        try:
            hive = s.hive(part, mine[0]["software"])
        except Exception:
            hive = None
        if hive is not None:
            out["findings"] += _replay_notes(
                hive, _named("SOFTWARE", mine[0]["path"], len(folders) > 1))
            return hive
    out["findings"].append(
        _t("server.windows.no_software_in", path or "/")
        if path is not None and any(w.get("software") for w in folders)
        else _t("server.windows.no_software"))
    return None

def _read_tasks(s, part, fs, root, progress):
    out = {"items": [], "findings": []}
    # Each Windows folder's tasks, against its own registry.
    tasks, failed = {}, 0
    entries = filesearch_mod.collect(fs, root)
    progress(0.4)
    for e in entries:
        path = e.get("path") or ""
        low = path.lower()
        if e.get("is_dir") or e.get("deleted") or not e.get("size"):
            continue
        at = low.find("/system32/tasks/")
        job = low.find("/windows/tasks/") if low.endswith(".job") else -1
        if at < 0 and job < 0:
            continue
        try:
            data = fs.read_file(e, schedtasks_mod.MAX_FILE)
        except Exception:
            failed += 1
            continue
        where = path[:at] if at >= 0 else path[:job + 8]
        t = tasks.setdefault(where.lower(), {"path": where, "files": [],
                                             "jobs": []})
        if at >= 0:
            t["files"].append((path[at + 15:].replace("/", "\\"), e, data))
        else:
            t["jobs"].append(("\\" + e["name"], e, data))
    progress(0.7)
    folders = _windows_folders(entries)
    for w in folders:
        if w.get("software") and not w["software"].get("deleted"):
            tasks.setdefault((w["path"] or "").lower(), {
                "path": w["path"] or "", "files": [], "jobs": []})
    if not tasks:
        _software_hive(s, part, folders, None, out)
    ordered = sorted(tasks.values(), key=lambda t: (
        _earlier_windows(t["path"]), t["path"].count("/"), t["path"].lower()))
    several = len(ordered) > 1
    out["findings"] += _several_windows([t["path"] for t in ordered])
    unread, left_out = 0, []
    for t in ordered:
        where = t["path"]
        hive = _software_hive(s, part, folders, where, out)
        records = schedtasks_mod.from_registry(hive) \
            if hive is not None else None
        items, bad = schedtasks_mod.merge(t["files"], t["jobs"], records,
                                          _earlier_windows(where))
        unread += bad
        users = srum_mod.user_names(hive)
        out["findings"] += _lost_notes(
            hive, _named("SOFTWARE", where, several))
        software = next((w["software"]["path"] for w in folders
                         if hive is not None and w.get("software")
                         and (w["path"] or "").lower() == where.lower()),
                        None)
        for r in items:
            r["user_name"] = users.get(r.get("user"))
            if r.get("id"):
                r["hive"] = software
            if several:
                r["windows"] = where or "/"
        names = [r for r in items if r.pop("name_only", False)]
        if names:
            items = [r for r in items if r not in names]
            left_out += [(r["path"], where) for r in names]
        moved = sum(1 for r in items if r.pop("file_moved", False))
        if moved:
            out["findings"].append(
                _t("server.windows.tasks_moved", moved, where or "/"))
        out["items"] += items
    if left_out:
        # Those Windows does not come with are the ones to be told of.
        names = sorted({n for n, _ in left_out}, key=lambda x: (
            x.lower().startswith("\\microsoft\\"), x.lower()))
        out["name_only"] = names
        out["findings"].append(
            "The registry also has the names of %d tasks that have neither a "
            "record nor a file. Windows' own updates leave such names: %s"
            % (len(names), ", ".join(names[:6])
               + (" and others." if len(names) > 6 else ".")))
    if unread or failed:
        out["findings"].append("%d files among the tasks could not be read "
                               "as tasks." % (unread + failed))
    progress(1.0)
    return out

def _read_srum(s, part, fs, root, progress):
    out = {"programs": [], "findings": []}
    entries = filesearch_mod.collect(fs, root)
    progress(0.4)
    folders = _windows_folders(entries)
    kept = [w for w in folders if w.get("srum") and w["srum"].get("size")
            and not w["srum"].get("deleted")]
    several = len(kept) > 1
    out["findings"] += _several_windows([w["path"] for w in kept])
    for w in kept:
        e = w["srum"]
        hive = _software_hive(s, part, folders, w["path"], out)
        progress(0.6)
        try:
            got = srum_mod.read(fs.read_file(e, 512 << 20), hive)
        except ValueError as exc:
            out["findings"].append("%s could not be read: %s"
                                   % (e.get("path"), exc))
            continue
        if got is None or not got.get("programs"):
            out["findings"] += (got or {}).get("findings", []) or [
                "%s holds no SRUM records." % e.get("path")]
            continue
        if several:
            got["findings"] = ["%s: %s" % (e.get("path"), f)
                               for f in got["findings"]]
            for k in srum_mod.LISTS:
                for r in got[k]:
                    r["windows"] = w["path"] or "/"
        if out.get("source"):
            srum_mod.add_to(out, got)
            out["entries"][w["path"] or "/"] = e
            continue
        got["findings"] = out["findings"] + got["findings"]
        got["source"], got["entry"] = e.get("path"), e
        got["entries"] = {w["path"] or "/": e}
        out = got
    progress(1.0)
    return out

def _windows_beside(path, marker, folders):
    """The Windows folder that a file outside it belongs to: the one beside
    the folder `marker` its path goes through."""
    low = (path or "").lower()
    at = low.find(marker)
    if at < 0:
        return None
    want = low[:at] + "/windows"
    return next((w["path"] for w in folders
                 if (w["path"] or "").lower() == want), path[:at] + "/Windows")

def _user_of(path):
    """The name of the user's folder a file is in."""
    parts = (path or "").strip("/").split("/")
    low = [p.lower() for p in parts]
    for top in ("users", "documents and settings", "home"):
        if top in low[:-2]:
            return parts[low.index(top) + 1]
    return "root" if low[:1] == ["root"] else None

def _read_bam(s, part, fs, root, progress):
    out = {"items": [], "findings": []}
    entries = filesearch_mod.collect(fs, root)
    progress(0.5)
    folders = _windows_folders(entries)
    kept = [w for w in folders if w.get("system")
            and not w["system"].get("deleted")]
    several = len(kept) > 1
    out["findings"] += _several_windows([w["path"] for w in kept])
    for w in kept:
        name = _named("SYSTEM", w["path"], several)
        try:
            hive = s.hive(part, w["system"])
        except Exception:
            hive = None
        if hive is None:
            out["findings"].append(
                _t("server.unread.hive", w["system"].get("path")))
            continue
        out["findings"] += _replay_notes(hive, name)
        rows = bam_mod.from_system(hive)
        users = srum_mod.user_names(
            _software_hive(s, part, folders, w["path"], out)) if rows else {}
        for r in rows:
            r["user"] = users.get(r["user_id"])
            r["entry"] = w["system"]
            if several:
                r["windows"] = w["path"] or "/"
        out["findings"] += _lost_notes(hive, name)
        out["items"] += rows
    out["items"].sort(key=lambda r: r["last_run"] or "", reverse=True)
    progress(1.0)
    return out

def _read_access(s, part, fs, root, progress):
    out = {"items": [], "findings": []}
    entries = [e for e in filesearch_mod.collect(fs, root)
               if not e.get("is_dir") and not e.get("deleted")]
    progress(0.4)
    folders = _windows_folders(entries)
    several = len(folders) > 1

    def add(rows, e, where, **more):
        for r in rows:
            r.update(more, entry=e)
            if several:
                r["windows"] = where or "/"
        out["items"] += rows

    for e in entries:
        low = (e.get("path") or "").lower()
        software = low.endswith("/system32/config/software")
        if not software and not low.endswith("/ntuser.dat"):
            continue
        try:
            hive = s.hive(part, e)
        except Exception:
            hive = None
        if hive is None:
            if e.get("size"):
                out["findings"].append(_t("server.unread.hive", e["path"]))
            continue
        rows = capability_mod.from_hive(hive)
        where = _windows_folder(e["path"]) if software \
            else _windows_beside(e["path"], "/users/", folders)
        if rows:
            out["findings"] += _replay_notes(hive, e["path"])
        out["findings"] += _lost_notes(hive, e["path"])
        add(rows, e, where, user=None if software else _user_of(e["path"]))
    progress(0.8)
    for e in entries:
        if not (e.get("path") or "").lower().endswith(capability_mod.DATABASE):
            continue
        db = None
        try:
            db = _open_sqlite(fs, e)
        except Exception:
            pass
        if db is None:
            out["findings"].append(_t("server.access.database", e["path"]))
            continue
        where = _windows_beside(e["path"], "/programdata/", folders)
        rows = capability_mod.from_database(db)
        out["findings"] += ["%s: %s" % (e["path"], f) for f in db.findings]
        notes = {"findings": []}
        users = srum_mod.user_names(
            _software_hive(s, part, folders, where, notes)) if rows else {}
        for r in rows:
            r["user"] = users.get(r["user_id"])
        add(rows, e, where)
    out["findings"] = list(dict.fromkeys(out["findings"]))
    # The latest use first; what was only allowed or refused last.
    out["items"].sort(key=lambda r: r["started"] or "", reverse=True)
    progress(1.0)
    return out


def _read_powershell(s, part, fs, root, progress):
    out = {"items": [], "files": [], "findings": []}
    entries = filesearch_mod.collect(fs, root)
    progress(0.6)
    for e in entries:
        if e.get("is_dir") or not pshistory_mod.wanted(e.get("path")):
            continue
        f = {"path": e["path"], "user": _user_of(e["path"]),
             "host": pshistory_mod.host(e["name"]), "entry": e,
             "modified": e.get("modified"), "created": e.get("created"),
             "deleted": bool(e.get("deleted")), "size": e.get("size") or 0}
        try:
            data = fs.read_file(e, pshistory_mod.MAX_FILE)
        except Exception as exc:
            out["findings"].append(
                _t("server.powershell.unread", e["path"], exc))
            continue
        if f["deleted"] and b"\0" in data[:4096] \
                and data[:2] != b"\xff\xfe":
            # Its place holds something else now.
            out["findings"].append(_t("server.powershell.gone", e["path"]))
            continue
        if f["size"] > pshistory_mod.MAX_FILE:
            out["findings"].append(_t("server.powershell.cut", e["path"]))
        got = pshistory_mod.commands(data)
        f["count"] = len(got)
        out["items"] += [{"command": c, "number": n, "file": len(out["files"])}
                         for n, c in enumerate(got, 1)]
        out["files"].append(f)
    progress(1.0)
    return out

def _read_defender(s, part, fs, root, progress):
    out = {"items": [], "findings": []}
    entries = filesearch_mod.collect(fs, root)
    progress(0.6)
    folders = _windows_folders(entries)
    for e in entries:
        low = (e.get("path") or "").lower()
        if e.get("is_dir") or defender_mod.FOLDER not in low \
                or not e.get("size"):
            continue
        try:
            r = defender_mod.parse(fs.read_file(e, defender_mod.MAX_FILE))
        except Exception as exc:
            # A deleted file whose place was used again says nothing.
            if not e.get("deleted"):
                out["findings"].append(
                    _t("server.defender.unread", e["path"], exc))
            continue
        if r.get("partial"):
            out["findings"].append(
                _t("server.defender.partial", e["path"], r["partial"]))
        r["deleted"] = bool(e.get("deleted"))
        r["entry"] = e
        if len(folders) > 1:
            r["windows"] = _windows_beside(e["path"], "/programdata/", folders)
        out["items"].append(r)
    out["items"].sort(key=lambda r: r.get("detected") or "", reverse=True)
    progress(1.0)
    return out

def _read_winsearch(s, part, fs, root, progress):
    out = {"items": [], "findings": [], "total": 0}
    entries = filesearch_mod.collect(fs, root)
    progress(0.3)
    older = [e for e in entries if (e.get("name") or "").lower()
             == "windows.edb" and not e.get("deleted")]
    for e in entries:
        low = (e.get("path") or "").lower()
        if e.get("deleted") or not e.get("size") or \
                (e.get("name") or "").lower() != "windows.db" or \
                "/search/data/applications/" not in low:
            continue
        try:
            db = _open_sqlite(fs, e)
        except Exception:
            db = None
        got = winsearch_mod.read(db) if db else None
        if got is None:
            out["findings"].append("%s is not a search index Strata reads."
                                   % e.get("path"))
            continue
        for it in got["items"]:
            it["source"] = e.get("path")
        out["items"] += got["items"]
        out["findings"] += got["findings"]
    if older:
        out["findings"].append(
            "%s is the index of Windows 10 or earlier, which is not read "
            "here. It can be opened as a database from the file list."
            % older[0].get("path"))
    progress(0.8)
    paths = {(e.get("path") or "").lower().rstrip("/") for e in entries
             if not e.get("deleted")}
    out["gone"] = winsearch_mod.mark_gone(out["items"], paths)
    items = out["items"]
    items.sort(key=lambda r: r.get("indexed") or "", reverse=True)
    # What is no longer here, and what is not a file, first.
    items.sort(key=lambda r: not (r.get("gone") or not r.get("path")))
    out["total"] = len(items)
    if len(items) > winsearch_mod.MAX_ITEMS:
        out["findings"].append(
            "Only %d of %d items are listed: those that are gone first, then "
            "the latest indexed." % (winsearch_mod.MAX_ITEMS, len(items)))
        del items[winsearch_mod.MAX_ITEMS:]
    here = {(e.get("path") or "").lower(): e for e in entries
            if not e.get("deleted")}
    for it in items:
        if it.get("path") and not it.get("gone"):
            it["entry"] = here.get(it["path"][2:].replace("\\", "/").lower())
    progress(1.0)
    return out

MAX_MESSAGES = 20000

def _read_messages(s, part, fs, root, progress):
    out = {"messages": [], "findings": [], "sources": {}}
    entries = filesearch_mod.collect(fs, root)
    progress(0.3)
    here = {(e.get("path") or "").lower(): e for e in entries
            if not e.get("deleted") and not e.get("is_dir")}
    archived = [e.get("path") for e in entries
                if applemessages_mod.is_archived(e.get("path"))]
    stores = [e for e in entries if not e.get("is_dir")
              and applemessages_mod.home_of(e.get("path")) is not None]
    for at, e in enumerate(stores):
        path = e.get("path")
        try:
            db = _open_sqlite(fs, e)
            got = applemessages_mod.read(db) if db else None
            if got:
                got["messages"] += applemessages_mod.recovered(db)
        except Exception:
            db = got = None
        if got is None:
            out["findings"].insert(0, _t("server.unread.messages", path))
            continue
        out["findings"] += ["%s: %s" % (path, f) for f in got["findings"]
                            + [x for x in db.findings
                               if x not in sqlitedb_mod.NOTHING_NEWER]]
        out["sources"][path] = {"entry": e, "count": len(got["messages"])}
        home = applemessages_mod.home_of(path)
        for m in got["messages"]:
            m["source"] = path
            for a in m["attachments"]:
                a["entry"] = here.get(
                    applemessages_mod.place(a["path"], home).lower())
        out["messages"] += got["messages"]
        progress(0.3 + 0.6 * (at + 1) / len(stores))
    if archived:
        out["findings"].append(_t("server.unread.ichat", len(archived),
                                  archived[0]))
    found = out["messages"]
    found.sort(key=lambda m: m.get("at") or "", reverse=True)
    out["total"] = len(found)
    if len(found) > MAX_MESSAGES:
        out["findings"].insert(0, _t("server.messages.latest",
                                     format(MAX_MESSAGES, ","),
                                     format(len(found), ",")))
        del found[MAX_MESSAGES:]
    progress(1.0)
    return out

MAX_USAGE = 20000

def _read_appusage(s, part, fs, root, progress):
    out = {"items": [], "findings": [], "sources": {}}
    entries = [e for e in filesearch_mod.collect(fs, root)
               if not e.get("is_dir") and not e.get("deleted")]
    progress(0.3)
    rows, other, streams, unread = [], {}, {}, []
    for e in entries:
        path = e.get("path")
        got = appusage_mod.stream_of(path)
        if got and got[1] in appusage_mod.READ:
            streams.setdefault(got, []).append(e)
        elif got and e.get("size"):
            other.setdefault("Biome " + got[1], 0)
        if not appusage_mod.is_knowledge(path):
            continue
        try:
            db = _open_sqlite(fs, e)
            got = appusage_mod.knowledge(db) if db else None
        except Exception:
            got = None
        if got is None:
            unread.append(path)
            continue
        for r in got["rows"]:
            r["source"] = path
        rows += got["rows"]
        for k, n in got["other"].items():
            k = "KnowledgeC " + k
            other[k] = other.get(k, 0) + n
        out["sources"][path] = e
        out["findings"] += ["%s: %s" % (path, f) for f in db.findings
                            if f not in sqlitedb_mod.NOTHING_NEWER]
    progress(0.6)
    for (folder, name, device), files in sorted(
            streams.items(), key=lambda x: x[0][0]):
        files.sort(key=lambda e: e.get("path"))
        got = appusage_mod.stream(
            name, [fs.read_file(e, 64 << 20) for e in files], device)
        if not got["known"]:
            unread.append(folder)
            continue
        for r in got["rows"]:
            r["source"] = folder
        rows += got["rows"]
        out["sources"][folder] = files[-1]
        if got["wiped"]:
            out["findings"].append(_t("server.usage.wiped", folder,
                                      got["wiped"]))
        if got["damaged"]:
            out["findings"].append(_t("server.usage.damaged", folder,
                                      got["damaged"]))
    if unread:
        out["findings"].insert(0, _t("server.unread.usage",
                                     "; ".join(unread[:10])))
    items = appusage_mod.together(rows)
    items.sort(key=lambda r: r["start"] or r["end"] or "", reverse=True)
    out["other"] = [{"name": k, "rows": n} for k, n in sorted(other.items())]
    out["total"] = len(items)
    if len(items) > MAX_USAGE:
        out["findings"].insert(0, _t("server.usage.latest",
                                     format(MAX_USAGE, ","),
                                     format(len(items), ",")))
        del items[MAX_USAGE:]
    out["items"] = items
    progress(1.0)
    return out

def _some(paths, most):
    """The first paths of a list, and how many more there are."""
    return "; ".join(paths[:most]) + (
        "" if len(paths) <= most
        else _t("server.and_more", len(paths) - most))


def _read_autostart(s, part, fs, root, progress):
    out = {"findings": [], "sources": {}}
    files, unread = [], []
    entries = filesearch_mod.collect(fs, root)
    progress(0.5)
    for e in entries:
        got = None if e.get("is_dir") else autostart_mod.classify(
            e.get("path"))
        if not got:
            continue
        try:
            data = b"" if got[0] == "other" else fs.read_file(
                _behind_link(fs, e), 32 << 20)
        except Exception:
            if not e.get("deleted"):
                unread.append(e["path"])
            continue
        files.append((e["path"],) + got + (data, bool(e.get("deleted"))))
        if not e.get("deleted") or e["path"] not in out["sources"]:
            out["sources"][e["path"]] = e
    got = autostart_mod.together(files)
    unread += got["unread"]
    if unread:
        out["findings"].append(_t("server.unread.autostart",
                                  "; ".join(unread[:10])))
    for kind, path, more in got["notes"]:
        out["findings"].append(_t("server.autostart." + kind, path, more))
    if got["other"]:
        out["findings"].append(_t("server.autostart.other",
                                  _some(got["other"], 20)))
    out["items"], out["total"] = got["items"], len(got["items"])
    progress(1.0)
    return out

MAX_SQLITE = 1 << 30

def _open_sqlite(fs, entry):
    """A SQLite database with the changes in its -wal file, or None. A -wal
    that was deleted belongs to an earlier time and is not used, unless the
    database was deleted too."""
    wal = None
    for x in _beside(fs, entry, ("-wal",)):
        if not x.get("deleted") or entry.get("deleted"):
            wal = fs.read_file(x, MAX_SQLITE)
    db = sqlitedb_mod.open_db(fs.read_file(entry, MAX_SQLITE), wal)
    if db and (entry.get("size") or 0) > MAX_SQLITE:
        db.findings.append("Only the first 1 GB of this database was read.")
    return db

def _read_safari(fs, entries, files, recover, notes):
    """What each of Safari's files holds: (its entry, {file, history,
    downloads}), or (its entry, None) for one that cannot be read. What there
    is to say of a file is added to `notes`."""
    names = {}
    if any(safari_mod.profile_folder(e.get("path")) for e in files):
        for e in entries:
            if (e.get("name") or "").lower() == "safaritabs.db":
                try:
                    db = _open_sqlite(fs, e)
                except Exception:
                    db = None
                if db:
                    names.update(safari_mod.profile_names(db))
    for e in files:
        path = e.get("path")
        kind = safari_mod.classify(path)
        folder = safari_mod.profile_folder(path)
        product = "Safari"
        if folder:
            product = "Safari (%s)" % names.get(folder.upper(), folder)
        history, downloads = [], []
        try:
            if kind == "history_db":
                db = _open_sqlite(fs, e)
                if not db or not safari_mod.is_history(db):
                    yield e, None
                    continue
                history = safari_mod.history(db)
                said = [x for x in db.findings
                        if x not in sqlitedb_mod.NOTHING_NEWER]
                said += safari_mod.cleared(db)
                notes.extend("%s: %s" % (path, x) for x in said)
                if recover:
                    history += safari_mod.recovered(db)
            else:
                data = fs.read_file(e, 64 << 20)
                if kind == "history_plist":
                    history = safari_mod.history_plist(data)
                else:
                    downloads = safari_mod.downloads(data)
        except Exception:
            history = None
        if history is None or downloads is None:
            yield e, None
            continue
        for r in history + downloads:
            r["product"] = product
            r["db"] = path
        yield e, {"history": history, "downloads": downloads,
                  "file": {"path": path, "name": e.get("name"),
                           "kind": "safari_" + kind, "product": product,
                           "size": e.get("size")}}

# The largest whole number a browser reads exactly.
_WHOLE = (1 << 53) - 1

def _exact(v):
    """`v` with each number a browser would show as another one as text: past
    2^53 it rounds, 1.0 it shows as 1, and it has none that is not finite."""
    if isinstance(v, dict):
        return {k: _exact(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_exact(x) for x in v]
    if isinstance(v, int) and not isinstance(v, bool) and abs(v) > _WHOLE:
        return str(v)
    if isinstance(v, float) and (v != v or v == int(v)
                                 if abs(v) != float("inf") else True):
        return repr(v)
    return v

_BROWSER_FILES = ("history", "places.sqlite", "cookies", "web data",
                  "login data", "downloads.sqlite")

def _live_first(one, other):
    """The one of two files that is there now, or the first."""
    return other if one is None or (
        one.get("deleted") and not other.get("deleted")) else one

class _CarveSpace:
    """Which of the space that is carved belongs to existing files, so that a
    find is not said to be from unused space unless that was looked at."""

    def __init__(self, s, ev, part):
        self.used, self.unread, self._volumes = [], [], []
        for p in ev.volumes["partitions"] if ev is not None else ():
            if part is not None and p["offset"] != part or \
                    not p.get("allocated") or p.get("container"):
                continue
            base, extents = 0 if part is not None else p["offset"], None
            try:
                if part is not None or (
                        volume_mod.placed_plainly(ev.volumes, p["offset"])
                        and s.reader(p["offset"], p["size"], p["slot"],
                                     ev=ev) is None):
                    extents = s.fs(p["offset"], ev=ev).allocated_extents()
            except Exception:
                extents = None
            self._volumes.append((base, base + p["size"], extents is not None))
            if extents is None:
                self.unread.append(p.get("slot") or "0x%X" % p["offset"])
            else:
                self.used += [(base + a, base + b) for a, b in extents]
        self._whole = part is None
        self._merged = carve_mod._merge(self.used)

    def where(self, offset):
        """"used": where the content of an existing file is. "unused": in a
        volume, and not there. "outside": in no volume. "unknown"."""
        inside = [read for a, b, read in self._volumes if a <= offset < b]
        if self._merged and carve_mod._excluded(offset, self._merged):
            return "used"
        if not inside:
            return "outside" if self._whole and self._volumes else "unknown"
        return "unused" if all(inside) else "unknown"

    def mark(self, hits):
        counts = {}
        for h in hits:
            h["space"] = self.where(h["offset"])
            counts[h["space"]] = counts.get(h["space"], 0) + 1
        return counts

def _root_node(fs):
    root = getattr(fs, "root_node", None)
    if root is None:
        root = {"NTFS": 5, "ext4": 2, "ext3": 2, "ext2": 2,
                "APFS": 2}.get(fs.name, 0)
    return root

def _auto_unlock_systems(s, vault):
    """(exhibit, offset, volume) of the BitLocker system drives unlocked in
    this case that keep keys for data drives, if this volume is one that can
    be opened with such a key."""
    if not any(p.kind == "keyfile" for p in vault.protectors):
        return []
    return [(ev, offset, v) for ev in list(s.items.values())
            for offset, v in list(ev.unlocked.items())
            if getattr(v, "auto_unlock_key", None) and v is not vault]


def _auto_unlock_keys(s, vault):
    """Keys for a BitLocker data drive that Windows keeps on its system
    drive, looked for on every system drive unlocked in this case:
    [{"key", "from"}]. Newest first."""
    out = []
    for ev, offset, system in _auto_unlock_systems(s, vault):
        e = _resolve_path(s.fs(offset, ev=ev),
                          "/Windows/System32/config/SYSTEM")
        hive = s.hive(offset, e, ev=ev) if e else None
        if hive is None:
            continue
        for entry in vault.auto_unlock_match(
                bitlocker_mod.auto_unlock_entries(hive)):
            key = vault.open_auto_unlock_entry(entry, system)
            if key:
                out.append({
                    "key": key, "changed": entry["changed"] or "",
                    "from": "%s, partition at %d, %s, %s" % (
                        os.path.basename(ev.path), offset,
                        e.get("path") or "SYSTEM", entry["path"])})
    out.sort(key=lambda x: str(x["changed"]), reverse=True)
    return out


def _find_wipekey(s, ev, offset, cs):
    """A FileVault system volume keeps its encryption context on the Recovery
    HD partition beside it, as EncryptedRoot.plist.wipekey. Look there (any
    HFS+ partition of the same exhibit, in /com.apple.boot.*/) and use the
    first copy that decrypts with this volume's header key. Logged."""
    want = filevault_mod.WIPEKEY.split("/")
    for p in ev.volumes["partitions"]:
        if p["offset"] == offset or p.get("detected") not in ("HFS+", "HFSX"):
            continue
        try:
            fs = s.fs(p["offset"], ev=ev)
            for top in fs.listdir():
                if not (top["is_dir"] and top["name"].startswith(
                        "com.apple.boot.")):
                    continue
                entry = top
                for name in want:
                    entry = next((e for e in fs.listdir(entry["cnid"],
                                                        entry["path"])
                                  if e["name"] == name), None)
                    if entry is None:
                        break
                if entry is None or entry["is_dir"]:
                    continue
                data = fs.read_file(entry, max_bytes=1 << 20)
                if cs.set_wipekey(data):
                    if s.case is not None:
                        s.case.log("volume.unlock.wipekey", {
                            "evidence_id": (ev or s.current).evidence_id,
                            "part": offset, "found_on": p["offset"],
                            "file": entry["path"],
                            "sha256": hashlib.sha256(data).hexdigest()})
                    return entry["path"]
        except Exception:
            continue
    return None


def _detect_timezone(s, fs, part):
    out = []
    for path in ("/Windows/System32/config/SYSTEM",
                 "/WINDOWS/system32/config/system",
                 "/Windows.old/Windows/System32/config/SYSTEM"):
        e = _resolve_path(fs, path)
        if not e or e.get("is_dir") or (e.get("size") or 0) < 4096:
            continue
        try:
            hive = s.hive(part["offset"], e)
            tz = timezone_mod.from_registry(hive)
        except Exception:
            continue
        if tz:
            tz.source = "%s — %s" % (e.get("path") or path, tz.source)
            out.append(tz)
        break

    def zone(name):
        """The volume's own file for a zone. macOS keeps newer ones, by
        version, outside the system volume."""
        root = "/private/var/db/timezone/tz"
        found = _resolve_path(fs, root)
        versions = []
        if found and found.get("is_dir"):
            try:
                versions = sorted((e["name"] for e in fs.listdir(
                    node_of(found), root) if e.get("is_dir")), reverse=True)
            except Exception:
                pass
        for folder in ["%s/%s/zoneinfo" % (root, v) for v in versions] + [
                "/usr/share/zoneinfo"]:
            for _ in range(3):              # a name may link to another
                e = _resolve_path(fs, folder + "/" + name)
                if not e or e.get("is_dir"):
                    break
                link = e.get("link_target") or e.get("symlink")
                if not link:
                    try:
                        data = fs.read_file(e, 1 << 20)
                    except Exception:
                        break
                    if data.startswith(b"TZif"):
                        return data
                    link = data[:4096].decode("utf-8", "replace")
                name = posixpath.normpath(posixpath.join(
                    posixpath.dirname(name), link))
                name = name.split("zoneinfo/")[-1]
        return None

    for cand in ("/etc/timezone", "/private/etc/timezone"):
        e = _resolve_path(fs, cand)
        if not e or e.get("is_dir"):
            continue
        try:
            body = fs.read_file(e, 256).decode("utf-8", "replace").strip()
        except Exception:
            continue
        tz = timezone_mod.from_iana(body.splitlines()[0] if body else "", cand,
                                    zone)
        if tz:
            out.append(tz)
    for cand in ("/etc/localtime", "/private/etc/localtime"):
        e = _resolve_path(fs, cand)
        if not e:
            continue
        target = e.get("link_target") or e.get("symlink")
        if not target:
            try:
                target = fs.read_file(e, 4096)
            except Exception:
                continue
        tz = timezone_mod.from_localtime_link(target, cand, zone)
        if tz:
            out.append(tz)
    return out

def _resolve_path(fs, path):
    """The entry at a path. In a container that puts names of its own above
    a volume's top folder (an AD1), a path from the volume's top is looked
    for in each volume, and a full path from the container's top."""
    tops = getattr(fs, "volume_tops", None)
    if tops is None:
        return _resolve_from(fs, _root_node(fs), "",
                             path.replace("\\", "/"))
    # Its own names may hold a backslash ("E:\\:OS [NTFS]").
    for node, top in [(_root_node(fs), "")] + tops():
        hit = _resolve_from(fs, node, top, path)
        if hit is not None:
            return hit
    return None

def _resolve_from(fs, node, here, path):
    parts = [p for p in path.split("/") if p]
    for i, want in enumerate(parts):
        try:
            listing = fs.listdir(node, here or "/")
        except Exception:
            return None
        # Linux can have "Cache" and "cache" in one folder: the name as it was
        # asked for comes first, and a deleted entry last.
        hit = min((e for e in listing
                   if (e.get("name") or "").lower() == want.lower()),
                  key=lambda e: (bool(e.get("deleted")),
                                 e.get("name") != want), default=None)
        if hit is None:
            return None
        if i == len(parts) - 1:
            return hit
        if not hit.get("is_dir"):
            return None
        node = node_of(hit)
        here = hit.get("path") or (here + "/" + want)
    return None

def _behind_link(fs, entry):
    """The file a symbolic link leads to, where it is on the same volume;
    any other entry as it is."""
    e, seen = entry, 0
    while e.get("type") == "symlink" and seen < 8:
        seen += 1
        target = e.get("link_target") or fs.read_file(e, 4096).decode(
            "utf-8", "replace")
        path = posixpath.normpath(posixpath.join(
            posixpath.dirname(e.get("path") or "/"), target))
        # /etc, /tmp and /var of a Mac are links into /private.
        e = _resolve_path(fs, path) or _resolve_path(fs, "/private" + path)
        if e is None:
            raise ValueError("the link leads to nothing on this volume")
    return e

def _markup_kind(data, name=""):
    head = data[:4096].lstrip()[:512].lower()
    if b"<svg" in head or (name.lower().endswith(".svg") and b"<" in head):
        return "svg"
    if (head.startswith(b"<!doctype html") or head.startswith(b"<html")
            or b"<html" in head or b"<body" in head
            or (name.lower().endswith((".html", ".htm", ".xhtml", ".mht"))
                and b"<" in head)):
        return "html"
    return None

def _sniff_mime(data):
    head = data[:16]
    for sig, mime in _MIME_MAGIC:
        if head.startswith(sig):
            return mime
    if len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].decode("ascii", "replace").strip().lower()
        return _FTYP_MIME.get(brand, "video/mp4")
    if len(data) >= 12 and data[:4] == b"RIFF":
        form = data[8:12]
        if form == b"WEBP":
            return "image/webp"
        if form == b"WAVE":
            return "audio/wav"
        if form == b"AVI ":
            return "video/x-msvideo"
    return "application/octet-stream"

IMAGE_EXTS = (
    ".e01", ".ex01", ".l01",
    ".dd", ".raw", ".img", ".001", ".bin", ".iso",
    ".vhdx", ".avhdx",
    ".vmdk",
    ".vhd", ".vdi", ".qcow", ".qcow2", ".dmg", ".sparseimage",
    ".asif", ".ad1", ".aff", ".aff4", ".af4", ".simg",
    ".dmp", ".lime", ".mem", ".vmem",
)
CASE_EXTS = (".strata",)

def _browse(root, exts=IMAGE_EXTS):
    root = os.path.abspath(os.path.expanduser(root))
    if not os.path.isdir(root):
        root = os.path.dirname(root) or "/"
    items = []
    try:
        for name in sorted(os.listdir(root)):
            full = os.path.join(root, name)
            try:
                is_dir = os.path.isdir(full)
                size = 0 if is_dir else os.path.getsize(full)
            except OSError:
                continue
            if name.startswith("."):
                continue
            case = is_dir and casedb_mod.is_case(full)
            bundle = is_dir and exts is IMAGE_EXTS \
                and sparse_mod.bundle_of(full)
            if bundle:
                is_dir = False            # one disk image, kept as a folder
                size = None
            if is_dir or bundle or exts is None \
                    or os.path.splitext(name)[1].lower() in exts:
                items.append({"name": name, "path": full,
                              "dir": is_dir and not case, "case": case,
                              "size": size})
    except PermissionError:
        pass
    return {"path": root, "parent": os.path.dirname(root), "items": items}

class _Server(ThreadingHTTPServer):

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port

def serve(host="127.0.0.1", port=8722, image=None, examiner=None,
          read_only=False, on_ready=None, require_token=True, token=None,
          plugins=False):
    """require_token only matters for a non-loopback bind: there a random
    access token (or `token`, if given) is required on every request unless
    require_token is False. A loopback bind never needs one."""
    global READ_ONLY, PLUGINS
    READ_ONLY = bool(read_only)
    PLUGINS = bool(plugins)
    if image:
        SESSION.open(image, examiner=examiner)
    set_bound_address(host, port)
    configure_access(host, require_token, token)
    httpd = _Server((host, port), Handler)
    print("Strata engine listening on http://%s:%d" % (host, port))
    for line in access_banner(host, port):
        print(line)
    if image:
        print("Evidence: %s" % image)
    if on_ready is not None:
        # The socket is bound and listening, so a request made now queues
        # until serve_forever() picks it up rather than being refused.
        try:
            on_ready(host, port)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")

def configure_access(host, require_token=True, token=None):
    """Decide whether this run needs an access token and set it. Returns the
    token, or None when none is required."""
    need = require_token and not is_loopback_bind(host)
    set_access_token((token or new_access_token()) if need else None)
    return access_token()

def access_banner(host, port):
    """The start-up lines about network access: the access link, or a
    warning when serving to the network with no token. Nothing for a
    loopback bind."""
    if is_loopback_bind(host):
        return []
    tok = access_token()
    if not tok:
        return ["WARNING: serving to the network with no access token "
                "(--no-token). Anyone who can reach port %d can browse this "
                "machine's files, open evidence and export it." % port]
    lines = ["Serving to the network. Every request needs this run's "
             "access token.",
             "Access link: %s" % access_link(host, port, tok)]
    if host in ("0.0.0.0", "::", "[::]", ""):
        local = "[::1]" if host in ("::", "[::]") else "127.0.0.1"
        lines.append("On this machine: http://%s:%d/?%s=%s"
                     % (local, port, TOKEN_QUERY, tok))
    lines.append("Anyone with the link can drive this engine. The connection "
                 "is plain HTTP, so use a network you trust.")
    return lines

def _merge_search(into, got):
    if into is None:
        return dict(got)
    into["hits"] = (into.get("hits") or []) + (got.get("hits") or [])
    for k in ("entries", "searched", "bytes_read", "partial_files",
              "skipped_bytes", "unreadable", "reused"):
        if isinstance(got.get(k), (int, float)):
            into[k] = (into.get(k) or 0) + got[k]
    for k in ("truncated", "walk_truncated"):
        into[k] = bool(into.get(k)) or bool(got.get(k))
    into["partial_examples"] = ((into.get("partial_examples") or [])
                                + (got.get("partial_examples") or []))[:12]
    return into

def _render_report(s):
    data = s.case.report()
    detail = [{"label": ev.label, "id": ev.evidence_id,
               "partitions": ev.volumes.get("partitions") or []}
              for ev in s.items.values()]
    damage, failed = s.damage_known(), s.failed_lists()

    applied = s.case.get("timezone_offset")
    tz = json.loads(applied) if applied else None

    # Rows of lists say which volume they are from, where it is still open.
    for r in data.get("lists") or []:
        ev = s.items.get(r["evidence_id"])
        r["volume"] = _volume_name(ev, r["part"]) if ev is not None \
            else _t("lists.volume_at", r["part"])

    status = None
    try:
        st = textindex_mod.status(s.case)
        if st.get("built"):
            status = ("A content index of %s documents was built for this "
                      "case. Keyword results quoted here were answered from "
                      "it, and an index is a snapshot: it reflects the "
                      "evidence as it was when built."
                      % format(st["documents"], ","))
            limits = textindex_mod.not_indexed(s.case, {
                row["id"]: row["label"]
                for row in s.case.summary()["evidence"]}) \
                + (st.get("limits") or [])
            if limits:
                status += " It does not hold everything: " + _html_escape(
                    " ".join(limits))
        elif not st.get("available"):
            status = ("This SQLite build has no FTS5, so no content index "
                      "could be built. Searches were run live against the "
                      "filesystem.")
    except Exception:
        status = None
    return report_mod.render(data, evidence_detail=detail, tz=tz,
                             index_status=status, damage=damage,
                             failed=failed)

def _ese_cell(v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return b[:256].hex() + ("\u2026" if len(b) > 256 else "")
    if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
        return str(v)
    if isinstance(v, dict):
        return {k: _ese_cell(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_ese_cell(x) for x in v]
    return v

def _by_name(fs, root, wanted):
    """The files whose name `wanted` accepts: those that are there, by path,
    then the deleted ones."""
    found = [e for e in filesearch_mod.collect(fs, root)
             if not e.get("is_dir") and (e.get("size") or 0)
             and not e.get("name_only")
             and wanted(e.get("name") or "", e.get("path") or "")]
    found.sort(key=lambda e: (bool(e.get("deleted")), e.get("path") or ""))
    return found


def _read_linux_logs(s, part, fs, root, progress):
    progress(0.0)
    others = set()

    def wanted(name, path):
        if linuxlogs_mod.kind_of(name, path):
            return True
        if path.startswith("/var/log/") and name != "lastlog" \
                and not _LOGIN_FILE.match(name):
            others.add(path)
        return False

    found = _by_name(fs, root, wanted)
    zone = next((z.info() for z in _detect_timezone(s, fs, {"offset": part})
                 if z.changes is not None), None)
    files = [(e["name"], e.get("path"),
              linuxlogs_mod.kind_of(e["name"], e.get("path") or ""),
              lambda limit, e=e: fs.read_file(e, limit), e.get("size"),
              e.get("modified"), bool(e.get("deleted"))) for e in found]
    out = linuxlogs_mod.sweep(files, zone, progress=progress)
    for row, e in zip(out["logs"], found):
        row["entry"] = e
        row["findings"] = [_t("linuxlogs." + f[0], *f[1:])
                           for f in row["findings"]]
    out["findings"] = []
    if out["guessed"]:
        out["findings"].append(
            _t("linuxlogs.guessed_zone", out["zone"]) if out["zone"]
            else _t("linuxlogs.guessed"))
    if sum(1 for x in out["logs"] if x["records"]) > 1:
        out["findings"].append(_t("linuxlogs.twice"))
    if others:
        out["findings"].append(_t("linuxlogs.others", len(others), "; ".join(
            sorted(others)[:8])))
    return out


_LOGIN_FILE = re.compile(r"(wtmp|btmp)(?:[.\-](\d{1,10}))?(?:\.(?:gz|xz|bz2|zst))?$")
_LOGIN_DB = ("wtmp.db", "lastlog2.db")


def _read_logins(s, part, fs, root, progress):
    progress(0.0)
    out = {"items": [], "files": [], "findings": []}
    newer = []

    def wanted(name, path):
        if name in _LOGIN_DB:
            newer.append(path)
        return "/log/" in path and (
            name == "lastlog" or bool(_LOGIN_FILE.match(name)))

    def turn(e):
        """Older files first: wtmp.2, wtmp.1, wtmp, or by a date."""
        n = int(_LOGIN_FILE.match(e["name"]).group(2) or 0)
        return (0, n) if n > 9999 else (1, -n)

    groups = {}
    for e in _by_name(fs, root, wanted):
        m = _LOGIN_FILE.match(e["name"])
        kind = m.group(1) if m else "lastlog"
        folder = (e.get("path") or "").rpartition("/")[0]
        # A deleted file is a list of its own: it can be a copy.
        own = str(node_key(e)) if e.get("deleted") else ""
        groups.setdefault((folder, kind, own), []).append(e)
    for (folder, kind, _own), files in groups.items():
        named = {"deleted": bool(files[0].get("deleted")), "entry": files[-1]}
        try:
            if kind == "lastlog":
                e = files[0]
                top = folder[:-len("/var/log")] \
                    if folder.endswith("/var/log") else None
                names = {}
                passwd = _resolve_path(fs, top + "/etc/passwd") \
                    if top is not None else None
                if passwd and not passwd.get("is_dir"):
                    names = logins_mod.accounts(fs.read_file(passwd, 4 << 20))
                rows = logins_mod.last_seen(
                    LogReader(fs, e).read_at, e.get("size") or 0, names)
                out["files"].append({"path": e.get("path"),
                                     "records": len(rows)})
                out["items"] += [dict(r, source=e.get("path"), **named)
                                 for r in rows]
                continue
            rows = []
            for e in sorted(files, key=turn):
                data, note = syslogs_mod.content(
                    fs.read_file(e, logins_mod.MAX_FILE))
                got, left, odd = logins_mod.records(data)
                name = _t("logins.deleted", e.get("path")) \
                    if e.get("deleted") else e.get("path")
                if note:
                    out["findings"].append(_t("logins.packed", name))
                elif left:
                    out["findings"].append(_t("logins.cut", name, left))
                if odd:
                    out["findings"].append(_t("logins.damaged", name, odd))
                for r in got:
                    r["entry"] = e
                rows += got
                out["files"].append({"path": e.get("path"),
                                     "records": len(got)})
            made = (logins_mod.sessions if kind == "wtmp"
                    else logins_mod.failures)(rows)
            for x in made:
                e = x.pop("entry")
                out["items"].append(dict(x, source=e.get("path"), **dict(
                    named, entry=e)))
        except Exception as exc:
            out["findings"].append(_t(
                "logins.unread", files[0].get("path"),
                str(exc) or type(exc).__name__))
        progress(0.9)
    if any((x.get("time") or "9") < "2000" for x in out["items"]):
        out["findings"].append(_t("logins.no_clock"))
    if out["items"] and not any(x["kind"] == "failed" for x in out["items"]):
        out["findings"].append(_t("logins.none_failed"))
    if newer:
        out["findings"].append(_t("logins.newer", "; ".join(sorted(newer))))
    out["items"].sort(key=lambda x: x.get("time") or "", reverse=True)
    return out


def _read_commands(s, part, fs, root, progress):
    progress(0.0)
    out = {"items": [], "files": [], "findings": []}
    found = _by_name(fs, root,
                     lambda name, path: shellhist_mod.shell_of(name))
    for i, e in enumerate(found):
        progress(i / len(found))
        shell = shellhist_mod.shell_of(e["name"])
        try:
            data = fs.read_file(e, shellhist_mod.MAX_FILE)
        except Exception as exc:
            out["findings"].append(_t("logins.unread", e.get("path"),
                                      str(exc) or type(exc).__name__))
            continue
        if b"\0" in data[:4096]:
            # A deleted file whose place another has taken, most often.
            out["findings"].append(_t("commands.not_text", e.get("path")))
            continue
        rows = shellhist_mod.commands(data, shell)
        if len(data) < (e.get("size") or 0):
            out["findings"].append(_t("commands.cut", e.get("path"),
                                      len(data) >> 20))
        out["files"].append({
            "path": e.get("path"), "shell": shell, "commands": len(rows),
            "timed": sum(1 for r in rows if r.get("time")),
            "modified": e.get("modified"), "deleted": bool(e.get("deleted")),
            "entry": e})
        out["items"] += [dict(r, file=len(out["files"]) - 1) for r in rows]
    if len(out["items"]) > MAX_COMMANDS:
        out["findings"].append(_t("commands.many", MAX_COMMANDS,
                                  len(out["items"])))
        out["items"] = out["items"][:MAX_COMMANDS]
    return out


MAX_COMMANDS = 100000


# Where the Mail app of Windows 10 and 11 keeps mail, and the one before it.
_MAIL_APP = re.compile(
    r"/microsoft\.windowscommunicationsapps_[^/]+/.*/HxStore\.hxd$"
    r"|/Comms/UnistoreDB/store\.vol$", re.I)
_OUTLOOK_EXPRESS = b"\xcf\xad\x12\xfe"           # how its files (.dbx) begin
_PREFETCH_NAME = re.compile(r"-[0-9A-F]{6,8}\.pf$", re.I)


def _linux_unread(s, part, ev=None):
    """Linux's or macOS's own records on a volume: see engine/unread.py."""
    ev = ev or s.current
    held = ev.__dict__.setdefault("linux_unread", {})
    if part not in held:
        try:
            fs = s.fs(part, ev=ev)
        except Exception:
            return []               # locked, perhaps opened later
        held[part] = (
            unread_mod.mac(fs, _root_node(fs))
            if fs.name in ("APFS", "HFS+", "HFSX") else
            unread_mod.linux(fs, _root_node(fs)) if fs.name in _CASED else [])
    return held[part]


def _triage(s):
    out = []
    if not s.case:
        return {"findings": [], "note": _t("server.export.case_open")}

    enc, blind, gap_bytes, media = [], [], 0, 0
    for ev in s.items.values():
        media += ev.image.size
        for p in ev.volumes["partitions"]:
            if not p.get("allocated"):
                gap_bytes += p.get("size") or 0
                continue
            if p.get("container"):
                continue            # its logical partitions are listed
            det = p.get("detected")
            if det in ("BitLocker", "LUKS", "Core Storage") or (
                    det in ("APFS", "ZFS") and
                    s.vault(p["offset"], ev=ev) is not None):
                enc.append({"exhibit": ev.label, "slot": p["slot"],
                            "type": det, "part": p["offset"],
                            "evidence": ev.evidence_id,
                            "unlocked": p["offset"] in ev.unlocked and
                            not getattr(getattr(
                                s.vault(p["offset"], ev=ev), "filesystem",
                                None), "locked", False)})
            elif not det or det == "LVM2":
                blind.append({"exhibit": ev.label, "slot": p["slot"],
                              "note": p.get("note"), "size": p.get("size")})

    if enc:
        locked = [e for e in enc if not e["unlocked"]]
        out.append({
            "kind": "encrypted", "severity": "high" if locked else "info",
            "title": "%d encrypted volume%s" % (len(enc), "" if len(enc) == 1 else "s"),
            "detail": ("%d still locked. Nothing on a locked volume is "
                       "searchable, indexable or hashable until it is opened."
                       % len(locked)) if locked else
                      "All are unlocked and readable.",
            "items": enc, "action": "unlock",
        })
    if blind:
        out.append({
            "kind": "unreadable", "severity": "medium",
            "title": "%d partition%s with no readable filesystem"
                     % (len(blind), "" if len(blind) == 1 else "s"),
            "detail": "Declared in the partition table but presenting nothing "
                      "this tool recognises. The notes say why for each.",
            "items": blind, "action": None,
        })
    if gap_bytes:
        out.append({
            "kind": "unallocated", "severity": "info",
            "title": "%s claimed by no partition" % fmt_bytes(gap_bytes),
            "detail": "Space outside every partition. A whole-disk index or a "
                      "carve is what reaches it; a filesystem walk never will.",
            "items": [], "action": "index",
        })

    scans = s.case.type_scan_summary()
    mism = s.case.type_mismatches()
    named = {row["id"]: row["label"] for row in s.case.summary()["evidence"]}
    unchecked = [
        ev.label for ev in s.items.values()
        if any(p.get("allocated") and p.get("detected")
               and not p.get("container")
               and "%s:%s" % (ev.evidence_id, p["offset"]) not in scans
               for p in ev.volumes["partitions"])]
    for m in mism:
        m["exhibit"] = named.get(m.get("evidence_id"))
    if not scans:
        out.append({
            "kind": "filetype", "severity": "info", "not_run": True,
            "title": "File types not verified",
            "detail": "Nothing has been checked for a name that disagrees "
                      "with its content. This has not been looked for, which "
                      "is not the same as nothing being there.",
            "items": [], "action": "filetypes",
        })
    else:
        high = [m for m in mism if m.get("severity") == "high"]
        hidden = sum(map(filetype_mod.hides, mism))
        mism.sort(key=lambda m: bool(m.get("deleted")))
        gone = sum(1 for m in mism if m.get("deleted"))
        live = len(mism) - gone
        checked = sum(v.get("checked") or 0 for v in scans.values())
        out.append({
            "kind": "filetype",
            "severity": "high" if high else "info",
            "title": "%d file%s whose content contradicts its name"
                     % (live, "" if live == 1 else "s"),
            "detail": (_t("server.types.deleted", format(gone, ",")) + " "
                       if gone else "") + (
                      _t("server.types.hidden", format(hidden, ","),
                         format(checked, ",")) if hidden else
                      _t("server.types.none_hidden", format(checked, ",")))
            + (" " + _t("server.triage.types_left", ", ".join(unchecked))
               if unchecked else ""),
            "items": mism[:200], "items_total": len(mism),
            "action": "filetypes",
        })

    for ev in s.items.values():
        for p in ev.volumes["partitions"]:
            if not (p.get("allocated") and p.get("detected") == "NTFS"):
                continue
            got = (getattr(ev, "usn", None) or {}).get(p["offset"])
            if got:
                st = got["stats"]
                recs = got["records"]
                dels = sum(1 for r in recs if "deleted" in r.get("reasons", []))
                ren = sum(1 for r in recs if "renamed from" in r.get("reasons", []))
                out.append({
                    "kind": "usn",
                    "severity": "medium" if st.get("resyncs") else "info",
                    "title": "%s change journal records on %s"
                             % (format(st["records"], ","), ev.label),
                    "detail": ("%s deletions and %s renames. These outlive the "
                               "MFT records they describe, so a name here may "
                               "be the only surviving record of a file."
                               % (format(dels, ","), format(ren, ",")))
                              + ((" %s point(s) could not be followed and were "
                                  "skipped." % format(st["resyncs"], ","))
                                 if st.get("resyncs") else ""),
                    "items": [{"exhibit": ev.label, "section": k, "count": v}
                              for k, v in (("deletions recorded", dels),
                                           ("renames recorded", ren),
                                           ("records total", st["records"]))],
                    "action": "usn", "part": p["offset"],
                    "evidence": ev.evidence_id,
                })
                continue
            try:
                fs = s.fs(p["offset"], ev=ev)
                present = usnjrnl_mod.find(fs) is not None
            except Exception:
                present = False
            if present:
                out.append({
                    "kind": "usn", "severity": "info", "not_run": True,
                    "title": "Change journal present on %s, not read"
                             % ev.label,
                    "detail": "$UsnJrnl records what happened to files rather "
                              "than what they are — creations, renames, moves "
                              "and deletions — and its entries survive the MFT "
                              "records being reused. It has not been read.",
                    "items": [], "action": "usn", "part": p["offset"],
                    "evidence": ev.evidence_id,
                })

    left = [{"exhibit": ev.label, "slot": p["slot"], "count": x["count"],
             "what": _t("server.unread.linux." + x["kind"]),
             "paths": x["paths"]}
            for ev in s.items.values() for p in ev.volumes["partitions"]
            if p.get("allocated") and not p.get("container")
            for x in _linux_unread(s, p["offset"], ev)
            if x["kind"] != "read"]
    if left:
        out.append({
            "kind": "unread", "severity": "medium",
            "title": _t("server.unread.linux_title"),
            "detail": _t("server.unread.linux_detail"),
            "items": left, "action": None,
        })

    reg = [h for ev in s.items.values() for h in ev.registry or []]
    unread = [ev.label for ev in s.items.values() if ev.registry is None]
    if len(unread) == len(s.items):
        out.append({
            "kind": "registry", "severity": "info", "not_run": True,
            "title": "Registry not read",
            "detail": "Windows keeps machine identity, USB devices attached, "
                      "networks joined, auto-start programs and local "
                      "accounts in its registry hives. No hives have been "
                      "looked for, so this does not show that Windows is "
                      "here.",
            "items": [], "action": "registry",
        })
    else:
        rows, bad, blank, other = [], [], [], []
        for h in reg:
            if h.get("unreadable"):
                cause = h.get("cause")
                (blank if h.get("empty") else bad if cause == "damaged"
                 else other).append({
                    "hive": h.get("hive") or "(unnamed hive)",
                    "exhibit": h.get("exhibit"),
                    "deleted": h.get("deleted"),
                    "section": ("allocated but never written"
                                if h.get("empty") else "would not parse"
                                if cause == "damaged" else "not read"),
                    "note": h.get("why"),
                    "count": h.get("size")})
                continue
            label = h.get("kind")
            if label in ("NTUSER", "USRCLASS"):
                parts = [x for x in (h.get("hive") or "").replace(
                    "\\", "/").split("/") if x]
                who = next((parts[i + 1] for i, x in enumerate(parts[:-1])
                            if x.lower() in ("users", "serviceprofiles",
                                             "documents and settings")), None)
                if who:
                    label = "%s (%s)" % (label, who)
            for sec in h.get("sections") or []:
                if sec.get("count"):
                    rows.append({"hive": label,
                                 "path": h.get("hive"),
                                 "deleted": h.get("deleted"),
                                 "exhibit": h.get("exhibit"),
                                 "section": sec["title"],
                                 "count": sec["count"]})
        interesting = [r for r in rows if r["section"] in
                       ("USB storage attached", "Networks joined",
                        "Auto-start programs (machine)",
                        "Auto-start programs (user)", "Local accounts")]
        read = len(reg) - len(bad) - len(blank) - len(other)
        detail = ""
        if bad:
            detail += ("%d hive%s has a valid header but would not parse — "
                       "that is damage, and it is listed first. "
                       % (len(bad), "" if len(bad) == 1 else "s"))
        if other:
            detail += ("%d file%s named like a hive could not be read as one. "
                       "The reason is given with each. "
                       % (len(other), "" if len(other) == 1 else "s"))
        if blank:
            detail += ("%d hive%s allocated and never written, which is "
                       "normal and means nothing is missing. "
                       % (len(blank), " was" if len(blank) == 1 else "s were"))
        if unread:
            detail += _t("server.triage.registry_left", ", ".join(unread)) + " "
        out.append({
            "kind": "registry",
            "severity": "medium" if bad else "info",
            "title": "%d registry section%s with content across %d hive%s"
                     % (len(rows), "" if len(rows) == 1 else "s",
                        read, "" if read == 1 else "s"),
            "detail": detail + "Machine identity, attached USB devices, "
                               "networks joined, auto-start programs and "
                               "accounts.",
            "items": bad + (interesting or rows) + other + blank,
            "action": "registry",
        })

    try:
        hs = s.case.hash_sets()
    except Exception:
        hs = []
    if not hs:
        out.append({
            "kind": "hashsets", "severity": "info", "not_run": True,
            "title": "No hash sets imported",
            "detail": "Without a known-bad or known-good list there is nothing "
                      "to match computed hashes against.",
            "items": [], "action": "hashes",
        })

    tags = s.case.tag_counts()
    if tags:
        out.append({
            "kind": "tagged", "severity": "info",
            "title": "%d tagged item%s" % (sum(tags.values()),
                                           "" if sum(tags.values()) == 1 else "s"),
            "detail": ", ".join("%s: %d" % (k, v) for k, v in sorted(tags.items())),
            "items": [], "action": "tags",
        })

    try:
        st = textindex_mod.status(s.case)
    except Exception:
        st = {"built": False}
    if not st.get("built"):
        out.append({
            "kind": "index", "severity": "info", "not_run": True,
            "title": "No content index",
            "detail": "Keyword searches will re-read the evidence each time, "
                      "and unallocated space is not covered at all until a "
                      "whole-disk sweep is run.",
            "items": [], "action": "index",
        })
    else:
        left = textindex_mod.not_indexed(s.case, {
            ev.evidence_id: ev.label for ev in s.items.values()})
        if left:
            out.append({
                "kind": "index", "severity": "info", "not_run": True,
                "title": _t("server.triage.index_part"),
                "detail": " ".join(left),
                "items": [], "action": "index",
            })

    order = {"high": 0, "medium": 1, "info": 2}
    out.sort(key=lambda f: (order.get(f["severity"], 3), f["kind"]))
    return {
        "findings": out,
        "evidence": len(s.items),
        "media_bytes": media,
        "note": _t("server.export.everything_here_either_free"),
    }
