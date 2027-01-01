"""Parse browser disk-cache entry files found during the volume walk.

Chromium Simple Cache entries (``<16-hex-hash>_0``) and Firefox cache2
entries (``cache2/entries/<2hex>/<2hex>/<40hex>``) are self-describing;
this module decodes the URL, HTTP status and timestamps straight out of
each entry file. Chromium's blockfile backend (``data_0``..``data_3``,
``f_XXXXXX``), which Chrome and Edge on Windows write for web content, is
read folder by folder through engine.blockfilecache. The Chromium index
(``index-dir/the-real-index``) is detected and reported but not parsed.
"""

import re
import struct

from . import blockfilecache
from . import browser
from .fs.reused import AnothersContent
from .text import t as _t

SIMPLE_INITIAL_MAGIC = 0xFCFB6D1BA7725C30
SIMPLE_FINAL_MAGIC = 0xF4FA6F45970D41D8
_SIMPLE_HDR = struct.Struct("<QIIII")   # SimpleFileHeader, 24 B
_SIMPLE_EOF = struct.Struct("<QIIII")   # SimpleFileEOF, 24 B
FLAG_HAS_CRC32 = 1 << 0
FLAG_HAS_KEY_SHA256 = 1 << 1

CHUNK_SIZE = 262144                     # netwerk/cache2/CacheFileChunk.h

CHROMIUM_ENTRY_RE = re.compile(r"^[0-9a-f]{16}_0$")
CACHE2_ENTRY_RE = re.compile(r"^[0-9a-f]{40}$")
BLOCKFILE_RE = re.compile(r"^(?:f_[0-9a-f]{6}|data_[0-4])$")
_URL_SCHEME_RE = re.compile(rb":(?=(?:https?|ftp|file|wss?)://)")
_CACHE2_LIMIT = 1 << 20

READ_CAP = 16 << 20


def classify(e):
    """Classify a walked entry as a cache artefact, or None.

    Decides from name + path only, before any file read.
    """
    name = (e.get("name") or "").lower()
    path = (e.get("path") or "").lower()
    if "code cache" in path.replace("\\", "/").split("/"):
        # Chromium's V8 compiled-code cache uses the same on-disk formats
        # as the HTTP cache but holds no web content, only script bytecode
        # keyed by script URL.
        return None
    if name == "the-real-index" or "index-dir/the-real-index" in path:
        return "index"
    if "cache" in path:
        if BLOCKFILE_RE.match(name):
            return "blockfile"
    if CHROMIUM_ENTRY_RE.match(name):
        return "chromium"
    if CACHE2_ENTRY_RE.match(name) and "cache2" in path:
        return "firefox"
    return None


_STATUS_LINE = re.compile(rb"HTTP/\d(?:\.\d)? +\d{3}")


def _split_http_headers(blob):
    """(status, content_type, note) from a stream holding an HTTP head."""
    # A status line, not any "HTTP/" (a header such as "Server: BaseHTTP/0.6"
    # contains one); the last one, as the head sits after any preamble.
    found = list(_STATUS_LINE.finditer(blob))
    if not found:
        return None, None, "no HTTP headers in stream 0"
    head = blob[found[-1].start():]
    end = head.find(b"\r\n\r\n")
    if end >= 0:
        head = head[:end]
    status = None
    content_type = None
    lines = head.decode("utf-8", "replace").split("\r\n")
    for i, line in enumerate(lines):
        if i == 0:
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
            continue
        k, _, v = line.partition(":")
        if k.lower() == "content-type":
            content_type = v.strip()
    return status, content_type, None


_KEY_URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*:", re.I)


def _chromium_key_url(key):
    """The resource URL in a Chromium HTTP cache key, as Chromium's own
    HttpCache::GetResourceURLFromHttpCacheKey reads it. The key is
    ``credential_key/upload_id/[isolation_key]url``; an entry stored under
    a partitioned cache has an isolation key that starts ``_dk_`` and ends
    at the last space (a URL never holds an unescaped space). Before the
    credential key was added (browsers up to about 2021) the key was
    ``[upload_id/][isolation_key]url``, where 0 was not written. The numeric
    ids used by the service worker script cache have no URL and give None."""
    old = re.match(r"(?:\d+/)?(?:(_dk_)|(?:https?|ftp|file|wss?)://)", key)
    if old and not old.group(1):
        return key[key.index("/") + 1:] if key[0].isdigit() else key
    if old:
        space = key.rfind(" ")
        rest = key[space + 1:]
        return rest if space >= 0 and _KEY_URL_RE.match(rest) else None
    first = key.find("/")
    second = key.find("/", first + 1) if first >= 0 else -1
    if second < 0:
        return None
    rest = key[second + 1:]
    if rest.startswith("_dk_"):
        space = rest.rfind(" ")
        if space < 0:
            return None
        rest = rest[space + 1:]
    return rest if _KEY_URL_RE.match(rest) else None


def parse_simple_entry(data):
    """Chromium Simple Cache ``_0`` stream -> row or None.

    Layout: SimpleFileHeader(24) | key | stream-1 data |
    SimpleFileEOF(24) | stream-0 data | [key SHA256 (32)] |
    SimpleFileEOF(24) trailing. Sizes are little-endian; the final
    EOF's flags say whether a key SHA256 sits before it.
    """
    if len(data) < _SIMPLE_HDR.size:
        return None
    _, version, key_length, _, _ = _SIMPLE_HDR.unpack_from(data, 0)
    magic = struct.unpack_from("<Q", data, 0)[0]
    if magic != SIMPLE_INITIAL_MAGIC:
        return None
    head_end = _SIMPLE_HDR.size + key_length
    if len(data) < head_end:
        return None
    key = data[_SIMPLE_HDR.size:head_end].decode("utf-8", "replace")
    if len(data) < _SIMPLE_EOF.size:
        return None
    final_magic, flags, _, stream0_size, _ = _SIMPLE_EOF.unpack_from(
        data, len(data) - _SIMPLE_EOF.size)
    if final_magic != SIMPLE_FINAL_MAGIC:
        return None
    block_end = (len(data) - _SIMPLE_EOF.size - 32
                 if flags & FLAG_HAS_KEY_SHA256
                 else len(data) - _SIMPLE_EOF.size)
    if stream0_size > block_end - head_end:
        return None
    stream0 = data[block_end - stream0_size:block_end] if stream0_size else b""
    status, content_type, note = _split_http_headers(stream0)
    url = _chromium_key_url(key)
    if url is None:
        note = "key has no URL: %s" % key
    return {
        "url": url, "key": key, "status": status,
        "content_type": content_type,
        "last_modified": None, "last_fetched": None,
        "fetched_count": None, "source": "chromium", "note": note,
    }


def _unix_seconds(v):
    if not v:
        return None
    import datetime
    try:
        return (browser.UNIX_EPOCH
                + datetime.timedelta(seconds=int(v))).isoformat() + "Z"
    except (OverflowError, ValueError, TypeError):
        return None


def cache2_encrypted(data):
    """Whether a Firefox cache2 entry says it is encrypted (version 4)."""
    if len(data) < 8:
        return False
    version, offset = struct.unpack_from(">II", data, len(data) - 8)
    return version == 4 and bool(offset & 0x80000000)


def parse_cache2_entry(data):
    """Firefox cache2 entry -> row or None.

    Trailing 4 B big-endian uint32 is the metadata-block offset. The
    metadata block holds a CityHash-based metadata hash (never verified
    — damaged evidence must still parse), one uint16 chunk hash per
    256 KiB chunk, a big-endian CacheFileMetadataHeader (32 B for
    version >= 2, 28 B for version 1), the key, then NUL-separated
    ``key\\0value\\0`` element pairs. An entry without a body, such as a
    redirect, starts with its metadata.

    Version 4 has the version once more, before the offset; an encrypted
    entry of it is refused (see cache2_encrypted).
    """
    if len(data) < 40 or cache2_encrypted(data):
        return None
    before, meta_offset = struct.unpack_from(">II", data, len(data) - 8)
    end = len(data) - (8 if before == 4 else 4)
    if end - meta_offset < 36:
        return None
    block = data[meta_offset:end]
    hash_count = -(-meta_offset // CHUNK_SIZE)
    hdr_at = 4 + hash_count * 2
    if hdr_at + 32 > len(block):
        return None
    (version, fetch_count, last_fetched, last_modified, _frecency,
     _expiration, key_size, flags) = struct.unpack_from(">8I", block, hdr_at)
    if version == 1:
        # v1 header has no flags field: 28 B, seven uint32s.
        (version, fetch_count, last_fetched, last_modified, _frecency,
         _expiration, key_size) = struct.unpack_from(">7I", block, hdr_at)
        flags = 0
    elif version not in (2, 3, 4):
        return None
    hdr_size = 32 if version >= 2 else 28
    key_at = hdr_at + hdr_size
    if key_size > len(block) - key_at - 1:
        return None
    key = block[key_at:key_at + key_size]
    if block[key_at + key_size:key_at + key_size + 1] != b"\0":
        return None
    rest = block[key_at + key_size + 1:]
    if not rest or not rest.endswith(b"\0") or rest.count(b"\0") % 2:
        return None
    elements = {}
    pos = 0
    while pos < len(rest):
        kend = rest.find(b"\0", pos)
        if kend < 0:
            break
        ek = rest[pos:kend]
        vend = rest.find(b"\0", kend + 1)
        if vend < 0:
            break
        elements[ek.decode("utf-8", "replace")] = rest[
            kend + 1:vend].decode("utf-8", "replace")
        pos = vend + 1
    head = elements.get("response-head")
    if head is not None:
        status, content_type, note = _split_http_headers(
            head.encode("utf-8", "replace"))
    else:
        status, content_type, note = None, None, None
    key_s = key.decode("utf-8", "replace")
    m = _URL_SCHEME_RE.search(key)
    if key.startswith((b"https://", b"http://", b"ftp://", b"file://",
                       b"ws://", b"wss://")):
        url = key_s
    elif m:
        url = key_s[m.start() + 1:]
    elif key_s.startswith(":"):
        url, note = key_s[1:], (note or "key has no URL")
    else:
        url, note = None, "key has no URL: %s" % key_s
    return {
        "url": url, "key": key_s, "status": status,
        "content_type": content_type,
        "last_modified": _unix_seconds(last_modified),
        "last_fetched": _unix_seconds(last_fetched),
        "fetched_count": fetch_count, "source": "firefox", "note": note,
    }


def parse_entry(data, entry):
    kind = classify(entry)
    parse = (parse_simple_entry if kind == "chromium"
             else parse_cache2_entry if kind == "firefox" else None)
    row = parse(data) if parse else None
    if row is None:
        return None
    row["product"] = browser.product_from_path(entry.get("path"))
    row["path"] = entry.get("path")
    row["size"] = entry.get("size")
    return row


class _EntryReader:
    """Random access to one walked file: the filesystem's ranged read when
    it has one, otherwise the file read once, up to a cap."""

    CAP = 512 << 20

    def __init__(self, fs, entry):
        self.fs, self.entry = fs, entry
        self.size = int(entry.get("size") or 0)
        self._all = None

    def read_at(self, offset, length):
        ranged = getattr(self.fs, "read_range", None)
        if ranged is not None:
            try:
                return ranged(self.entry, offset, length)
            except TypeError:
                pass
        if self._all is None:
            self._all = self.fs.read_file(self.entry,
                                          min(self.size, self.CAP))
        return self._all[offset:offset + length]


def parse_blockfile_folder(readers, folder):
    """Rows for every coherent entry in one blockfile cache folder.

    readers: {file name: reader with ``size`` and ``read_at``}. Returns
    (rows, sparse_children_left_out). An entry that is doomed, evicted or
    in a freed block is still a row, with a note saying so."""
    found, sparse = blockfilecache.entries(blockfilecache.Files(readers))
    product = browser.product_from_path(folder)
    rows = []
    for e in found:
        status = content_type = fetched = None
        notes = []
        info = blockfilecache._response(e["stream0"])
        if info is None:
            notes.append("response headers could not be read")
        else:
            lines = info[2]
            status, content_type, _ = _split_http_headers(
                b"\r\n".join(lines) + b"\r\n\r\n")
            fetched = blockfilecache.chromium_time(info[1])
        url = _chromium_key_url(e["key"])
        if url is None:
            notes.append("key has no URL: %s" % e["key"])
        if e["state"]:
            notes.append("entry was %s" % e["state"])
        if not e["allocated"]:
            notes.append("entry's block is not allocated (deleted)")
        rows.append({
            "url": url, "key": e["key"], "status": status,
            "content_type": content_type,
            "last_modified": None, "last_fetched": fetched,
            "fetched_count": e["refetch_count"],
            "created": blockfilecache.chromium_time(e["created"]),
            "last_used": blockfilecache.chromium_time(e["last_used"]),
            "source": "chromium", "format": "blockfile",
            "note": "; ".join(notes) or None,
            "product": product,
            "path": "%s/%s" % (folder, e["file"]),
            "offset": e["offset"],
            "size": e["sizes"][1],
        })
    return rows, sparse


def _folder_of(path):
    return (path or "").rstrip("/").rsplit("/", 1)[0]


def _latest(rows, limit):
    """At most `limit` of the rows, the latest; in the order they came when
    there are no more."""
    if len(rows) <= limit:
        return rows
    return sorted(rows, key=lambda r: r.get("last_modified")
                  or r.get("last_fetched") or "", reverse=True)[:limit]


def collect(fs, entries, progress=None, limit=20000):
    """Parse cache entry files out of an already-collected walk. `count` is
    how many were read, `rows` the latest `limit` of them.

    Returns {"rows", "count", "skipped", "findings", "blockfile",
    "index_present"}; never raises.
    """
    rows, findings = [], []
    parsed = skipped = blockfile = encrypted = taken = 0
    index_present = False
    folders = {}
    total = max(1, len(entries))
    for i, e in enumerate(entries):
        if progress is not None and i % 64 == 0:
            progress(i / total)
        if e.get("is_dir") or not (e.get("size") or 0):
            continue                          # nothing to read
        kind = classify(e)
        if kind == "blockfile":
            blockfile += 1
            folders.setdefault(_folder_of(e.get("path")), {})[
                (e.get("name") or "").lower()] = _EntryReader(fs, e)
            continue
        if kind == "index":
            index_present = True
            continue
        if kind not in ("chromium", "firefox"):
            continue
        if (e.get("size") or 0) > READ_CAP:
            skipped += 1
            continue
        locked = False
        try:
            data = fs.read_file(e, READ_CAP)
            locked = kind == "firefox" and cache2_encrypted(data)
            row = parse_entry(data, e)
        except AnothersContent:
            taken += 1
            continue
        except Exception:
            row = None
        if locked:
            encrypted += 1
        elif row is None:
            skipped += 1
        else:
            if e.get("deleted"):
                row["deleted"] = True
                row["note"] = "; ".join(filter(None, (
                    row.get("note"), "from a deleted file")))
            rows.append(row)
            parsed += 1
            if len(rows) >= 5 * limit:
                rows = _latest(rows, limit)
    block_rows = block_folders = sparse = 0
    for folder, readers in sorted(folders.items()):
        try:
            got, left_out = parse_blockfile_folder(readers, folder)
        except Exception:
            got, left_out = [], 0
        if not got and not any(n.startswith("data_") for n in readers):
            continue
        block_folders += 1
        sparse += left_out
        rows = _latest(rows + got, 5 * limit)
        parsed += len(got)
        block_rows += len(got)
    if blockfile:
        findings.append(
            "Chromium blockfile cache read from %d folder%s (%d file%s): "
            "%d entr%s, including any doomed, evicted or deleted ones, "
            "which are marked. Only response headers and metadata are "
            "read, not cached bodies%s."
            % (block_folders, "" if block_folders == 1 else "s",
               blockfile, "" if blockfile == 1 else "s",
               block_rows, "y" if block_rows == 1 else "ies",
               "; %d sparse range entr%s left out"
               % (sparse, "y" if sparse == 1 else "ies") if sparse else ""))
    if index_present:
        findings.append(
            "A Chromium cache index (index-dir/the-real-index) is present; "
            "entry files were read directly and the index was not parsed.")
    if encrypted:
        findings.append(
            "%d Firefox cache entr%s encrypted by Firefox and %s not read."
            % (encrypted, "y is" if encrypted == 1 else "ies are",
               "was" if encrypted == 1 else "were"))
    rows = _latest(rows, limit)
    if parsed > len(rows):
        findings.append(
            "Only %s of the %s cache entries read are listed: the latest."
            % (format(len(rows), ","), format(parsed, ",")))
    if skipped:
        findings.append(
            "%d cache entry file%s could not be read or parsed."
            % (skipped, "" if skipped == 1 else "s"))
    if taken:
        findings.append(_t("server.reused_cache", taken))
    return {"rows": rows, "count": parsed, "skipped": skipped,
            "findings": findings, "blockfile": blockfile,
            "index_present": index_present}