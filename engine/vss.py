"""Volume Shadow Copies: listing the snapshots Windows keeps on an NTFS
volume, and reading the volume as it was when one was made.

Written from libvshadow's description of the format ("Volume Shadow Snapshot
(VSS) format"), and compared byte for byte with libvshadow on a volume that
Windows made (docs/CROSSCHECK.md).

A store holds only what changed between its snapshot and the next one. A block
that changed later is kept in a newer store alone, so a snapshot can be read
only through every store newer than it, and never past one that is damaged:
what comes out would be later data shown as the old."""

import datetime
import struct
import uuid

VSS_GUID = "3808876b-c176-4e48-b7ae-04046e6cc752"
_GUID_BYTES = uuid.UUID(VSS_GUID).bytes_le
VOLUME_HEADER_OFFSET = 0x1E00
BLOCK_SIZE = 0x4000              # catalog, store and data blocks alike
BLOCK_HEADER_SIZE = 128
CHUNK = 512                      # what one bit of an overlay's bitmap covers

# Record types, in the header of every block.
VOLUME_HEADER = 0x01
CATALOG = 0x02
BLOCK_LIST = 0x03
STORE_HEADER = 0x04
BLOCK_BITMAP = 0x06

CATALOG_ENTRY_SIZE = 128
ENTRY_STORE = 0x02
ENTRY_STORE_LOCATION = 0x03

STORE_INFO_SIZE = 64             # fixed part, before the machine names

# Snapshot context (why the copy was taken).
CONTEXTS = {
    0x0: "backup",
    0x9: "application rollback",
    0xD: "client accessible (writers)",
    0x10: "file share backup",
    0x19: "NAS rollback",
    0x1D: "client accessible",
}

# VSS_VOLUME_SNAPSHOT_ATTRIBUTES
FLAG_NAMES = {
    0x1: "persistent",
    0x2: "no auto recovery",
    0x4: "client accessible",
    0x8: "no auto release",
    0x10: "no writers",
    0x20: "transportable",
    0x40: "not surfaced",
    0x80: "not transacted",
    0x10000: "hardware assisted",
    0x20000: "differential",
    0x40000: "plex",
    0x80000: "imported",
    0x100000: "exposed locally",
    0x200000: "exposed remotely",
    0x400000: "auto recovered",
    0x800000: "rollback recovery",
    0x1000000: "delayed post snapshot",
    0x2000000: "TxF recovery",
}

# Block-list descriptor flags.
DESC_FORWARDER = 0x01
DESC_OVERLAY = 0x02
DESC_NOT_USED = 0x04

_DESCRIPTOR = struct.Struct("<QQQII")


class DamagedStore(ValueError):
    """A snapshot's record cannot be read whole, so its content cannot be
    told from later data."""


def filetime(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None


def _guid(b):
    try:
        return str(uuid.UUID(bytes_le=bytes(b)))
    except (ValueError, TypeError):
        return None


def detect(source):
    try:
        hdr = source.read_at(VOLUME_HEADER_OFFSET, 128)
    except Exception:
        return None
    if len(hdr) < 128 or hdr[0:16] != _GUID_BYTES:
        return None
    version, rec_type = struct.unpack_from("<II", hdr, 16)
    if rec_type != VOLUME_HEADER:
        return None
    catalog, maximum = struct.unpack_from("<QQ", hdr, 48)
    return {
        "present": True, "version": version, "record_type": rec_type,
        "catalog_offset": catalog, "maximum_size": maximum,
        "volume_id": _guid(hdr[64:80]),
        "storage_volume_id": _guid(hdr[80:96]),
    }


def _read_block(source, offset, record_type, what):
    """One 16 KiB block of the given type, or DamagedStore saying why not."""
    try:
        block = source.read_at(offset, BLOCK_SIZE)
    except Exception as exc:
        raise DamagedStore("%s at 0x%X could not be read (%s)"
                           % (what, offset, exc))
    if len(block) < BLOCK_SIZE:
        raise DamagedStore("%s at 0x%X is cut short" % (what, offset))
    if block[0:16] != _GUID_BYTES:
        raise DamagedStore("%s at 0x%X is not there: the block has no shadow "
                           "copy identifier" % (what, offset))
    found = struct.unpack_from("<I", block, 20)[0]
    if found != record_type:
        raise DamagedStore("%s at 0x%X is another kind of block (type 0x%X)"
                           % (what, offset, found))
    return block


def _chain(source, offset, record_type, what):
    """The blocks of a chain, each naming the next."""
    seen = set()
    while offset:
        if offset in seen:
            raise DamagedStore("%s leads back to itself at 0x%X"
                               % (what, offset))
        seen.add(offset)
        block = _read_block(source, offset, record_type, what)
        yield block
        offset = struct.unpack_from("<Q", block, 40)[0]


def read_catalog(source, catalog_offset, findings):
    entries = []
    try:
        for block in _chain(source, catalog_offset, CATALOG, "The catalog"):
            # Unused entries (types 0 and 1) can stand between used ones.
            for pos in range(BLOCK_HEADER_SIZE, BLOCK_SIZE,
                             CATALOG_ENTRY_SIZE):
                etype = struct.unpack_from("<Q", block, pos)[0]
                if etype in (ENTRY_STORE, ENTRY_STORE_LOCATION):
                    entries.append((etype,
                                    block[pos:pos + CATALOG_ENTRY_SIZE]))
    except DamagedStore as exc:
        findings.append("The list of shadow copies is damaged, so some may "
                        "be missing here: %s." % exc)
    return entries


def _string16(block, pos):
    """(value, next_pos) for a UTF-16LE string at pos that starts with its
    size in bytes. value is None when it is empty or cannot be read."""
    if pos + 2 > len(block):
        return None, pos
    (n,) = struct.unpack_from("<H", block, pos)
    end = pos + 2 + n
    if end > len(block):
        return None, pos
    try:
        value = bytes(block[pos + 2:end]).decode("utf-16-le")
    except UnicodeDecodeError:
        return None, end
    return value.rstrip("\x00") or None, end


def read_store_header(source, header_offset):
    """What the store header says of its snapshot; DamagedStore if it is not
    there."""
    block = _read_block(source, header_offset, STORE_HEADER,
                        "The store header")
    pos = BLOCK_HEADER_SIZE
    context, _provider, flags = struct.unpack_from("<III", block, pos + 48)
    info = {
        "copy_id": _guid(block[pos + 16:pos + 32]),
        "copy_set_id": _guid(block[pos + 32:pos + 48]),
        "context": context,
        "attribute_flags": flags,
    }
    pos += STORE_INFO_SIZE
    info["originating_machine"], pos = _string16(block, pos)
    info["service_machine"], _ = _string16(block, pos)
    return info


def snapshots(source):
    """The volume's snapshots, newest first. One that cannot be read has an
    "unsupported" reason."""
    info = detect(source)
    if not info:
        return {"present": False, "snapshots": [], "findings": []}
    findings = []
    report = {"present": True, "snapshots": [], "findings": findings,
              "catalog_offset": info["catalog_offset"],
              "volume_maximum": info["maximum_size"]}
    if not info["catalog_offset"]:
        report["note"] = ("Shadow copies are set up on this volume, but it "
                          "holds none.")
        return report

    stores, locations = {}, {}
    for etype, e in read_catalog(source, info["catalog_offset"], findings):
        gid = _guid(e[16:32])
        if etype == ENTRY_STORE:
            sequence, _flags, created = struct.unpack_from("<QQQ", e, 32)
            stores[gid] = {"id": gid,
                           "volume_size": struct.unpack_from("<Q", e, 8)[0],
                           "created_at": filetime(created),
                           "_order": (created, sequence)}
        else:
            header, _ranges, bitmap = struct.unpack_from("<QQQ", e, 32)
            locations[gid] = {
                "header_offset": header,
                "block_list_offset": struct.unpack_from("<Q", e, 8)[0],
                "bitmap_offset": bitmap,
                "previous_bitmap_offset": struct.unpack_from("<Q", e, 72)[0]}

    out = sorted(stores.values(), key=lambda s: s["_order"], reverse=True)
    elsewhere = ""
    if info["volume_id"] != info["storage_volume_id"]:
        elsewhere = (" The volume says its shadow copies are kept on another "
                     "volume.")
    newer_unreadable = None
    for snap in out:
        del snap["_order"]
        label = "Shadow copy %s" % (snap["created_at"] or snap["id"])
        loc = locations.get(snap["id"])
        if loc is None:
            snap["unsupported"] = ("The catalog does not say where this shadow "
                                   "copy is kept." + elsewhere)
        else:
            snap.update(loc)
            try:
                _describe(snap, read_store_header(source,
                                                  loc["header_offset"]))
            except DamagedStore as exc:
                findings.append("%s: %s." % (label, exc))
            try:
                _read_block(source, loc["block_list_offset"], BLOCK_LIST,
                            "The list of changed blocks")
            except DamagedStore as exc:
                snap["unsupported"] = "%s.%s" % (exc, elsewhere)
        if snap.get("unsupported"):
            newer_unreadable = newer_unreadable or snap
        elif newer_unreadable is not None:
            snap["unsupported"] = (
                "A newer shadow copy (%s) cannot be read. Blocks of this one "
                "that changed after it are kept there, so later data could be "
                "shown as this shadow copy's own."
                % (newer_unreadable["created_at"] or newer_unreadable["id"]))
    for gid in locations:
        if gid not in stores:
            findings.append("The catalog says where shadow copy %s is kept, "
                            "but not when it was made. It is not listed."
                            % gid)
    if not out and not findings:
        report["note"] = ("Shadow copies are set up on this volume, but it "
                          "holds none.")
    report["snapshots"] = out
    return report


def _describe(snap, hdr):
    snap["copy_id"] = hdr["copy_id"]
    snap["copy_set_id"] = hdr["copy_set_id"]
    snap["originating_machine"] = hdr["originating_machine"]
    snap["service_machine"] = hdr["service_machine"]
    snap["context"] = "0x%X" % hdr["context"]
    snap["context_name"] = CONTEXTS.get(hdr["context"])
    flags = hdr["attribute_flags"]
    snap["attribute_flags"] = "0x%X" % flags
    snap["attribute_flag_names"] = [name for bit, name
                                    in sorted(FLAG_NAMES.items())
                                    if flags & bit]


class _Moved(object):
    """A descriptor that says more than "this block is kept there"."""

    __slots__ = ("block", "relative", "offset", "flags", "bitmap", "overlay")

    def __init__(self, block, relative, offset, flags, bitmap):
        self.block = block
        self.relative = relative
        self.offset = offset
        self.flags = flags
        self.bitmap = bitmap
        self.overlay = None


class Store(object):
    """One store's block list, put together the way Windows applies it."""

    def __init__(self, source, block_list_offset):
        # original block number -> where it is kept (an int: the usual case,
        # and there can be millions), or a _Moved
        self.blocks = {}
        # where a forwarder points (block number) -> that forwarder
        self.reverse = {}
        for block in _chain(source, block_list_offset, BLOCK_LIST,
                            "The list of changed blocks"):
            for d in _DESCRIPTOR.iter_unpack(
                    memoryview(block)[BLOCK_HEADER_SIZE:]):
                if any(d):
                    self._add(*d)

    def _add(self, original, relative, offset, flags, bitmap):
        if flags & DESC_NOT_USED:
            return
        number = original // BLOCK_SIZE
        overlay = flags & DESC_OVERLAY
        if not overlay:
            # A block that was moved here: what is saved belongs to where it
            # came from.
            came_from = self.reverse.pop(number, None)
            if came_from is not None:
                number = came_from.block
            if flags & DESC_FORWARDER and number == relative // BLOCK_SIZE:
                return
        existing = self.blocks.get(number)
        if existing is None and not overlay and not flags & DESC_FORWARDER:
            self.blocks[number] = offset
            return
        new = _Moved(number, relative, offset, flags, bitmap)
        if existing is None:
            self.blocks[number] = new
        else:
            if isinstance(existing, int):
                existing = _Moved(number, 0, existing, 0, 0)
            if overlay:
                old = (existing if existing.flags & DESC_OVERLAY
                       else existing.overlay)
                if old is not None:
                    old.bitmap |= bitmap
                else:
                    existing.overlay = new
                    self.blocks[number] = existing
                return
            if existing.flags & DESC_OVERLAY:
                if existing.flags & DESC_FORWARDER:
                    self.reverse.pop(existing.relative // BLOCK_SIZE, None)
                new.overlay = existing
            else:
                new.overlay = existing.overlay
            self.blocks[number] = new
        if flags & DESC_FORWARDER:
            self.reverse[relative // BLOCK_SIZE] = new


def _read_bitmap(source, offset):
    return b"".join(block[BLOCK_HEADER_SIZE:] for block in
                    _chain(source, offset, BLOCK_BITMAP, "The block bitmap"))


def _bit(bitmap, number):
    at = number >> 3
    return at < len(bitmap) and bitmap[at] >> (number & 7) & 1


class SnapshotReader(object):
    """The volume as it was when a snapshot was made. Offsets are relative to
    the volume, as in the region underneath."""

    def __init__(self, base, stores, size, unused=None, findings=None):
        """stores: this snapshot's own first, then each newer one in turn."""
        self.base = base
        self.stores = stores
        self.size = size
        self.bytes_per_sector = getattr(base, "bytes_per_sector", 512)
        self.findings = findings if findings is not None else []
        self._unused = unused
        self.skipped = unused
        self._short = set()
        self._pos = 0

    def _where(self, offset, length):
        """(volume offset or None for zeros, how much of length it covers)"""
        stores = self.stores
        moved = False
        for i, store in enumerate(stores):
            within = offset % BLOCK_SIZE
            length = min(length, BLOCK_SIZE - within)
            entry = store.blocks.get(offset // BLOCK_SIZE)
            if entry is None:
                continue
            if isinstance(entry, int):
                return entry + within, length
            only_overlay = entry.flags & DESC_OVERLAY
            if i == 0:
                # What was written into the snapshot itself after it was made
                # (its recovery by Windows). It shows in this one alone.
                overlay = entry if only_overlay else entry.overlay
                if overlay is not None:
                    chunk = within // CHUNK
                    used = overlay.bitmap >> chunk & 1
                    end = chunk + 1
                    while end < 32 and overlay.bitmap >> end & 1 == used:
                        end += 1
                    length = min(length, end * CHUNK - within)
                    if used:
                        return overlay.offset + within, length
            if only_overlay:
                continue
            if entry.flags & DESC_FORWARDER:
                offset = entry.relative + within
                moved = True
                continue
            return entry.offset + within, length
        # Only the newest snapshot says what was unused when it was made.
        # Whatever is there now was written later.
        if len(stores) == 1 and self._unused is not None and not moved \
                and offset // BLOCK_SIZE not in stores[0].reverse:
            now, before = self._unused
            number = offset // BLOCK_SIZE
            if _bit(now, number) and (before is None or _bit(before, number)):
                return None, length
        return offset, length

    def not_kept(self, offset, length):
        """How many of these bytes are in blocks Windows was told not to keep
        for this shadow copy. Since Windows 8 a restore point leaves most
        files outside Windows' own folders out like that: what was there then
        is zeros here, or in an older shadow copy may be later data."""
        if self.skipped is None:
            return 0
        now, before = self.skipped
        first = self.stores[0]
        lost, end = 0, min(offset + length, self.size)
        while offset < end:
            number = offset // BLOCK_SIZE
            n = min(end, (number + 1) * BLOCK_SIZE) - offset
            if _bit(now, number) and (before is None or _bit(before, number)) \
                    and number not in first.blocks \
                    and number not in first.reverse:
                lost += n
            offset += n
        return lost

    def _fetch(self, offset, length):
        if offset is None:
            return b"\x00" * length
        data = self.base.read_at(offset, length)
        if len(data) < length:
            if offset not in self._short:
                self._short.add(offset)
                self.findings.append(
                    "%d bytes at 0x%X of the volume, which this shadow copy "
                    "needs, could not be read and are shown as zeros."
                    % (length - len(data), offset + len(data)))
            data += b"\x00" * (length - len(data))
        return data

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        end = min(offset + length, self.size)
        parts = []
        start, run = None, 0
        while offset < end:
            where, n = self._where(offset, end - offset)
            offset += n
            if run and (where is None if start is None
                        else where == start + run):
                run += n
                continue
            if run:
                parts.append(self._fetch(start, run))
            start, run = where, n
        parts.append(self._fetch(start, run))
        return b"".join(parts)

    def read(self, n=-1):
        d = self.read_at(self._pos, self.size - self._pos if n < 0 else n)
        self._pos += len(d)
        return d

    def seek(self, off, whence=0):
        if whence == 0:
            self._pos = off
        elif whence == 1:
            self._pos += off
        else:
            self._pos = self.size + off
        return self._pos

    def tell(self):
        return self._pos


def open_snapshot(source, index, cache=None):
    """A reader for snapshots(source)["snapshots"][index]. cache: a dict that
    keeps the volume's stores, which its snapshots share. ValueError says why
    there is none."""
    report = snapshots(source)
    if not report["present"]:
        raise ValueError("No shadow copies on this volume.")
    snaps = report["snapshots"]
    if index < 0 or index >= len(snaps):
        raise ValueError("No such shadow copy (index %d)." % index)
    snap = snaps[index]
    if snap.get("unsupported"):
        raise ValueError(snap["unsupported"])
    cache = {} if cache is None else cache
    stores = []
    for s in reversed(snaps[:index + 1]):
        at = s["block_list_offset"]
        if at not in cache:
            try:
                cache[at] = Store(source, at)
            except DamagedStore as exc:
                raise DamagedStore(
                    "%s, which belongs to shadow copy %s. Without it, later "
                    "data could be shown as this shadow copy's own."
                    % (exc, s["created_at"] or s["id"]))
        stores.append(cache[at])
    findings = list(report["findings"])
    unused = None
    if snap["bitmap_offset"]:
        try:
            before = snap["previous_bitmap_offset"]
            unused = (_read_bitmap(source, snap["bitmap_offset"]),
                      _read_bitmap(source, before) if before else None)
        except DamagedStore as exc:
            if index == 0:
                findings.append("%s. Space that was free when the shadow copy was "
                                "made may show later data." % exc)
    size = snap["volume_size"]
    if not 0 < size <= source.size:
        findings.append("The catalog gives a volume size of %d bytes for this "
                        "shadow copy, but the volume has %d. The volume's own "
                        "size is used." % (size, source.size))
        size = source.size
    reader = SnapshotReader(source, stores, size,
                            unused if index == 0 else None, findings)
    reader.skipped = unused
    return reader
