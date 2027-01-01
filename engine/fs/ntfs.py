from .streams import NoSuchStream
from .damage import Damage, no_record
from .ranges import slack_of
import array
import collections
import struct
import datetime
import threading

from . import lznt1, ntfsnames, ntfsreplay, reused, wof
from .. import native

STANDARD_INFORMATION = 0x10
ATTRIBUTE_LIST = 0x20
FILE_NAME = 0x30
VOLUME_NAME = 0x60
DATA = 0x80
BITMAP = 0xB0
REPARSE_POINT = 0xC0

ATTR_NAMES = {
    0x10: "$STANDARD_INFORMATION", 0x20: "$ATTRIBUTE_LIST", 0x30: "$FILE_NAME",
    0x40: "$OBJECT_ID", 0x50: "$SECURITY_DESCRIPTOR", 0x60: "$VOLUME_NAME",
    0x70: "$VOLUME_INFORMATION", 0x80: "$DATA", 0x90: "$INDEX_ROOT",
    0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP", 0xC0: "$REPARSE_POINT",
    0x100: "$LOGGED_UTILITY_STREAM",
}

REF_MASK = 0xFFFFFFFFFFFF   # a reference: record number, sequence above it
ROOT = 5
# The folder for files whose own is gone; no record has this number.
ORPHANS = REF_MASK + 1
# Names that are only in a folder's index get numbers from here on: the
# folder's record number times LEFT_STEP, and which name it is.
LEFT = 1 << 51
LEFT_STEP = 1 << 20
LEFT_CACHE = 64         # folders
ORPHANS_NAME = "$OrphanFiles"
LEFT_NO_CONTENT = ("Only the name of this file is left, in its folder's "
                   "index. Nothing says any more where its content was.")
LEFT_NOTE = ("Only a name is left here. It was found in the part of its "
             "folder's index, or of the folder's file record, that is not in "
             "use any more, with the size and the times that the index had "
             "for it, which can be older than the file's last ones.")
LEFT_NO_RECORD = "Which file record it had has been written over."
LEFT_GONE = "It had file record %d, which cannot be read."
LEFT_REUSED = ("It had file record %d, which has been used again since, and "
               "is now or was last \"%s\".")
LEFT_RENAMED = ("The file still has its record, %d, under another name or in "
                "another folder: \"%s\".")
LEFT_LIVE = ("The folder lists this file, but its file record, %d, cannot "
             "be read. Its name, size and times here are from the folder's "
             "index; where its content is, is not known.")
LEFT_LIVE_REUSED = ("The folder lists this file, but its file record, %d, is "
                    "another file's: %s. A disk that was copied while in use "
                    "can look like this. The name, size and times here are "
                    "from the folder's index; where the content is, is not "
                    "known.")
BAD_INDEX = ("A folder's index could not be read, so names of deleted files "
             "in it may be missing here.")
ORPHANS_NOTE = ("This folder is not on the volume. It lists the files and "
                "folders whose own folder is gone: its record in the file "
                "table is damaged, or was used again for something else "
                "after the folder was deleted.")

SYSTEM_FILES = {
    0: "$MFT", 1: "$MFTMirr", 2: "$LogFile", 3: "$Volume", 4: "$AttrDef",
    5: ".", 6: "$Bitmap", 7: "$Boot", 8: "$BadClus", 9: "$Secure",
    10: "$UpCase", 11: "$Extend",
}

# MFT records read and decoded at a time when the native sidecar builds the
# file tree.
TREE_BATCH = 1024

# Flags in a row of native.ntfs_tree_rows. Mirror of native/src/ntfs.rs.
_ROW_DIR = 1
_ROW_DELETED = 2
_ROW_RESIDENT = 4
_ROW_FIXUP_OK = 8
_ROW_HAS_NAMES = 16

_FILETIME_CACHE = {}

def _unnamed(n):
    """What a record with no $FILE_NAME is listed as."""
    return SYSTEM_FILES.get(n, "<%d>" % n)

def filetime(v):
    if not v:
        return None
    hit = _FILETIME_CACHE.get(v)
    if hit is not None:
        return hit
    try:
        out = (datetime.datetime(1601, 1, 1)
               + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None
    if len(_FILETIME_CACHE) < 400000:
        _FILETIME_CACHE[v] = out
    return out

def apply_fixups(buf, sector_size):
    if len(buf) < 8:
        return buf, False
    usa_off, usa_count = struct.unpack("<HH", buf[4:8])
    if usa_count == 0 or usa_off + usa_count * 2 > len(buf):
        return buf, False
    usn = buf[usa_off:usa_off + 2]
    b = bytearray(buf)
    ok = True
    for i in range(1, usa_count):
        end = i * sector_size - 2
        if end + 2 > len(b):
            break
        if bytes(b[end:end + 2]) != usn:
            ok = False
        b[end:end + 2] = buf[usa_off + i * 2: usa_off + i * 2 + 2]
    return bytes(b), ok

BAD_RECORD = ("A file record that is in use is damaged: the file or folder it "
              "describes, with everything in such a folder, is missing from "
              "the listing, or part of a larger file is.")
TORN_RECORD = ("A file record was only partly written, or is damaged: what is "
               "shown of the file or folder it describes may be wrong.")
NO_MFT = ("The first record of the file table is damaged. The copy the volume "
          "keeps of it was used instead.")
NO_MFT_COPY = ("The first record of the file table and the copy the volume "
               "keeps of it are both damaged. The table was read as one "
               "piece from where it begins, so files may be missing.")
BAD_PIECES = ("A file's list of the records that describe it is damaged, or "
              "points at one that is: part of its content or some of its "
              "names are missing here.")
PIECES_GONE = ("The file record that said where this content is cannot be "
               "used: it is damaged, or it describes another file now. How "
               "long the content was and where it is are not known.")
LIST_GONE = ("The list of the file records that describe this file was kept "
             "outside its own record, and is gone. What those of its records "
             "that are left say is shown; how long the content was and where "
             "it is, none of them says.")
REST_GONE = ("A file record that said where a part of this content is cannot "
             "be used: it is damaged, or it describes another file now. Only "
             "the first %d of %d bytes can be found.")
SHORT_RUNS = ("The list of where a file's content is ends before the content "
              "does: the rest of the file is missing here.")
NOT_IN_LOG = ("The content of a small file was not on the disk yet when the "
              "volume was cut off, and its log has only how long it is. It "
              "reads as zeros here.")
NO_BITMAP = ("The list of which file records are in use is damaged, so "
             "whether any record that cannot be read was in use is not "
             "known.")

RUN_TOO_LONG = ("A data run claimed more clusters than the volume holds. "
                "That run and everything after it in the same run list was "
                "not read — those files are incomplete here.")

RUN_OUT_OF_VOLUME = ("A data run pointed outside the volume. That run and "
                     "everything after it in the same run list was not read "
                     "— those files are incomplete here.")

MFT_RECORDS_CLAMPED = ("The $MFT's run list claims more records than the "
                       "image holds. The record count was clamped to the "
                       "image — records beyond it are not read here.")

ATTR_CUT_OFF = ("An MFT record holds an attribute whose header runs past the "
                "end of the record. That attribute and any after it in the "
                "same record were not read — those files may be incomplete "
                "here.")

def _note(findings, text):
    if findings is not None and text not in findings:
        findings.append(text)

def decode_runlist(data, cluster_count=None, findings=None):
    runs = []
    i = 0
    lcn = 0
    while i < len(data):
        head = data[i]
        if head == 0:
            break
        len_size = head & 0x0F
        off_size = (head >> 4) & 0x0F
        i += 1
        if len_size == 0 or i + len_size + off_size > len(data):
            break
        length = int.from_bytes(data[i:i + len_size], "little", signed=False)
        i += len_size
        if off_size:
            # A run list is a chain of deltas, so one bogus entry poisons
            # every entry after it. Stop at the first one rather than carry
            # on from a base we no longer trust. Only a run that occupies
            # clusters is bounded by the volume: a sparse run is a hole, and
            # a sparse file's holes may add up to more than the volume holds.
            if cluster_count and length > cluster_count:
                _note(findings, RUN_TOO_LONG)
                break
            delta = int.from_bytes(data[i:i + off_size], "little", signed=True)
            i += off_size
            lcn += delta
            if lcn < 0 or (cluster_count and lcn + length > cluster_count):
                _note(findings, RUN_OUT_OF_VOLUME)
                break
            runs.append((lcn, length))
        else:
            runs.append((None, length))
    return runs

# Windows writes 2^4-cluster compression units; the field is 16 bits, so a
# hostile value would otherwise ask for 2^65535 clusters per unit.
MAX_COMPRESSION_UNIT_SHIFT = 16
MAX_COMPRESSION_UNIT_BYTES = 64 << 20
# How much of a compressed file is tried when its details are opened.
CHECKED_BYTES = 64 << 20


def compression_unit_clusters(attr):
    """Clusters per compression unit, or None when the header's value is
    implausible."""
    shift = attr.compression_unit or 4
    if shift > MAX_COMPRESSION_UNIT_SHIFT:
        return None
    return 1 << shift


class Attribute:
    def __init__(self, type_id, name, resident, header, body, runs=None,
                 alloc_size=0, real_size=0, flags=0, start_vcn=0,
                 compression_unit=0, init_size=None):
        self.type_id = type_id
        self.name = name
        self.resident = resident
        self.body = body
        self.runs = runs or []
        self.alloc_size = alloc_size
        self.real_size = real_size
        self.flags = flags
        self.start_vcn = start_vcn
        self.compression_unit = compression_unit
        self._init_size = init_size
        self.record = "?"           # its MFT record's number, for messages

    @property
    def init_size(self):
        """Valid data length: bytes from here to real_size were never
        written, and read as zeros whatever the clusters hold. Only the
        first extent declares one; without it the whole file is valid."""
        if self._init_size is None:
            return self.real_size
        return max(0, min(self._init_size, self.real_size))

    @property
    def type_name(self):
        return ATTR_NAMES.get(self.type_id, "0x%X" % self.type_id)

    @property
    def compressed(self):
        return bool(self.flags & 0x0001)

    @property
    def encrypted(self):
        return bool(self.flags & 0x4000)

    @property
    def sparse(self):
        return bool(self.flags & 0x8000)

FN_TIMES = ("fn_created", "fn_modified", "fn_accessed", "fn_mft_modified")


class MftRecord:
    def __init__(self, number, buf, fs, follow_list=True):
        self.number = number
        self.valid = False
        self.in_use = False
        self.is_dir = False
        self.attrs = []
        self.parent = None
        self.names = []
        self.si = {}
        self.fs = fs
        self.fixup_ok = True
        self.base_reference = 0
        self.sequence = 0
        self._follow_list = follow_list
        self.lost_data = set()  # streams whose record is not there any more
        self.list_gone = False  # what lists its other records is gone
        self._parse(buf)

    def _parse(self, buf):
        if len(buf) < 48 or buf[0:4] != b"FILE":
            return
        buf, self.fixup_ok = apply_fixups(buf, self.fs.bytes_per_sector)
        (lsn,) = struct.unpack("<Q", buf[8:16])
        seq, link_count, attr_off, flags = struct.unpack("<HHHH", buf[16:24])
        used, alloc = struct.unpack("<II", buf[24:32])
        self.base_reference = struct.unpack("<Q", buf[32:40])[0] & 0xFFFFFFFFFFFF
        self.sequence = seq
        self.link_count = link_count
        self.lsn = lsn
        self.in_use = bool(flags & 0x01)
        self.is_dir = bool(flags & 0x02)
        self.valid = True

        off = attr_off
        guard = 0
        while off + 4 <= len(buf) and guard < 512:
            guard += 1
            type_id = struct.unpack("<I", buf[off:off + 4])[0]
            if type_id == 0xFFFFFFFF:
                break
            if off + 16 > len(buf):
                break
            length = struct.unpack("<I", buf[off + 4:off + 8])[0]
            if length < 16 or off + length > len(buf):
                break
            non_res = buf[off + 8]
            if off + (56 if non_res else 22) > len(buf):
                _note(getattr(self.fs, "findings", None), ATTR_CUT_OFF)
                break
            name_len = buf[off + 9]
            name_off = struct.unpack("<H", buf[off + 10:off + 12])[0]
            attr_flags = struct.unpack("<H", buf[off + 12:off + 14])[0]
            name = ""
            if name_len:
                name = buf[off + name_off: off + name_off + name_len * 2] \
                    .decode("utf-16-le", "replace")
            if non_res:
                start_vcn, last_vcn = struct.unpack("<QQ", buf[off + 16:off + 32])
                run_off = struct.unpack("<H", buf[off + 32:off + 34])[0]
                comp_unit = struct.unpack("<H", buf[off + 34:off + 36])[0]
                alloc_size, real_size = struct.unpack("<QQ", buf[off + 40:off + 56])
                init_size = (struct.unpack("<Q", buf[off + 56:off + 64])[0]
                             if length >= 64 else None)
                runs = decode_runlist(buf[off + run_off: off + length],
                                      getattr(self.fs, "cluster_count", 0),
                                      getattr(self.fs, "findings", None))
                # Sizes are meaningful only in an attribute's first extent.
                a = Attribute(type_id, name, False, None, None, runs,
                              alloc_size, real_size, attr_flags, start_vcn,
                              comp_unit,
                              init_size if start_vcn == 0 else None)
            else:
                content_len = struct.unpack("<I", buf[off + 16:off + 20])[0]
                content_off = struct.unpack("<H", buf[off + 20:off + 22])[0]
                body = buf[off + content_off: off + content_off + content_len]
                if type_id == FILE_NAME and len(body) >= 66:
                    # a name longer than the declared content, but inside
                    # the attribute, is read whole rather than cut short
                    need = 66 + body[64] * 2
                    if content_len < need <= length - content_off:
                        body = buf[off + content_off: off + content_off + need]
                a = Attribute(type_id, name, True, None, body,
                              real_size=len(body), flags=attr_flags)
            self.attrs.append(a)
            self._interpret(a)
            off += length

        if self._follow_list:
            self._follow_attribute_list()

    def _follow_attribute_list(self):
        listing = next((a for a in self.attrs if a.type_id == ATTRIBUTE_LIST),
                       None)
        if listing is None or self.fs is None:
            return
        broken = False
        try:
            if listing.resident:
                body = listing.body
            else:
                got = bytearray()
                for ext in self.fs.attribute_extents(listing):
                    if ext["offset"] is None:
                        got += bytes(ext["length"])
                    else:
                        got += self.fs.source.read_at(ext["offset"],
                                                      ext["length"])
                    if len(got) >= listing.real_size:
                        break
                body = bytes(got[:listing.real_size])
        except Exception:
            body = b""
        wanted = {}
        if not body:
            self._broken_list()
            wanted = self._without_list()
            if not wanted:
                self._lose_data({""})
                return
            broken = True
        pos = 0
        guard = 0
        while pos + 26 <= len(body) and guard < 4096:
            guard += 1
            type_id, entry_len = struct.unpack_from("<IH", body, pos)
            if entry_len < 26 or pos + entry_len > len(body):
                broken = True
                break
            name_len = body[pos + 6]
            name_off = body[pos + 7]
            start_vcn = struct.unpack_from("<Q", body, pos + 8)[0]
            ref = struct.unpack_from("<Q", body, pos + 16)[0] & 0xFFFFFFFFFFFF
            name = ""
            if name_len:
                name = body[pos + name_off:
                            pos + name_off + name_len * 2].decode(
                                "utf-16-le", "replace")
            if ref != self.number:
                wanted.setdefault((type_id, name), []).append((start_vcn, ref))
            pos += entry_len
        if broken and body and not self.in_use:
            for key, more in self._without_list().items():
                have = wanted.setdefault(key, [])
                have += [x for x in more if x not in have]

        records = {}
        for entries in wanted.values():
            for _vcn, ref in entries:
                if ref in records:
                    continue
                try:
                    records[ref] = self.fs.record(ref, cache=False,
                                                  follow_list=False)
                except Exception:
                    records[ref] = None
        if broken or any(rec is None or not rec.in_use
                         or rec.base_reference != self.number
                         for rec in records.values()):
            self._broken_list()
        # A record that is another file's by now says nothing of this one.
        for ref, rec in records.items():
            if rec is not None and rec.base_reference != self.number:
                records[ref] = None

        for (type_id, name), entries in wanted.items():
            if type_id == FILE_NAME:
                # One attribute per name the file has, not pieces of one.
                for ref in dict.fromkeys(ref for _vcn, ref in entries):
                    rec = records.get(ref)
                    for a in rec.attrs if rec else ():
                        if a.type_id == FILE_NAME:
                            self.attrs.append(a)
                            self._interpret(a)
                continue
            have = next((a for a in self.attrs
                         if a.type_id == type_id and a.name == name), None)
            pieces = []
            for _vcn, ref in sorted(entries):
                rec = records.get(ref)
                if not rec:
                    continue
                for a in rec.attrs:
                    if a.type_id == type_id and a.name == name:
                        pieces.append(a)
            if not pieces:
                continue
            if have is not None and have.start_vcn > min(
                    a.start_vcn for a in pieces):
                self.attrs.remove(have)
                pieces.append(have)
                have = None
            if have is None:
                pieces.sort(key=lambda a: a.start_vcn)
                first = pieces[0]
                merged = Attribute(
                    first.type_id, first.name, first.resident, None,
                    first.body, list(first.runs), first.alloc_size,
                    first.real_size, first.flags, first.start_vcn,
                    first.compression_unit, first._init_size)
                if first.start_vcn:
                    continue            # where it begins is not known
                self._join(merged, pieces[1:])
                self.attrs.append(merged)
                self._interpret(merged)
            else:
                self._join(have, [a for a in pieces
                                  if a.start_vcn > have.start_vcn])

        if not self.in_use:
            self._data_not_in_list(records.values())
        self._lose_data({name for type_id, name in wanted if type_id == DATA}
                        | ({""} if broken else set()))

    @staticmethod
    def _join(a, pieces):
        """Add an attribute's further pieces, up to the first that is not
        there: what follows it would be read in its place."""
        at = a.start_vcn + sum(n for _lcn, n in a.runs)
        for extra in sorted(pieces, key=lambda p: p.start_vcn):
            if extra.start_vcn != at:
                break
            a.runs.extend(extra.runs)
            a.real_size = max(a.real_size, extra.real_size)
            a.alloc_size = max(a.alloc_size, extra.alloc_size)
            at += sum(n for _lcn, n in extra.runs)

    def _lose_data(self, listed):
        """Of the streams the list names, those that were not found."""
        if not self.is_dir:
            self.lost_data = listed - {a.name for a in self.data_attrs()}

    def _data_not_in_list(self, records):
        """Adds the $DATA that a deleted file's other records still hold but
        its list no longer names. Windows takes a file with many names apart
        in steps, and can leave a list cut short on the way."""
        have = {(a.type_id, a.name) for a in self.attrs}
        for rec in records:
            if rec is None or rec.in_use or rec.base_reference != self.number:
                continue
            for a in rec.attrs:
                if a.type_id == DATA and a.start_vcn == 0 \
                        and (DATA, a.name) not in have:
                    have.add((DATA, a.name))
                    self.attrs.append(a)

    def _without_list(self):
        """What a deleted file's list would have said, from the records that
        name it as the one they belong to. {} for a file that is there: its
        list is only missing where the volume is damaged."""
        out = {}
        self.list_gone = not self.in_use
        for number in self.fs.belonging(self) if self.list_gone else ():
            rec = self.fs.record(number, cache=False, follow_list=False)
            for a in rec.attrs if rec else ():
                out.setdefault((a.type_id, a.name), []).append(
                    (a.start_vcn, number))
        return out

    def _broken_list(self):
        if self.in_use and getattr(self.fs, "damage", None) is not None:
            self.fs.damage.add(BAD_PIECES, "record %d" % self.number,
                               "mft:%d" % self.number)

    def _interpret(self, a):
        if a.type_id == STANDARD_INFORMATION and a.resident and len(a.body) >= 48:
            c, m, mft, acc = struct.unpack("<QQQQ", a.body[0:32])
            self.si = {
                "created": filetime(c), "modified": filetime(m),
                "mft_modified": filetime(mft), "accessed": filetime(acc),
                "flags": struct.unpack("<I", a.body[32:36])[0],
            }
        elif a.type_id == FILE_NAME and a.resident and len(a.body) >= 66:
            ref = struct.unpack("<Q", a.body[0:8])[0]
            c, m, mft, acc = struct.unpack("<QQQQ", a.body[8:40])
            alloc, real = struct.unpack("<QQ", a.body[40:56])
            nlen = a.body[64]
            namespace = a.body[65]
            nm = a.body[66:66 + nlen * 2].decode("utf-16-le", "replace")
            self.names.append({"name": nm, "namespace": namespace,
                               "parent": ref & REF_MASK,
                               "parent_sequence": ref >> 48, "size": real,
                               "fn_created": filetime(c), "fn_modified": filetime(m),
                               "fn_mft_modified": filetime(mft),
                               "fn_accessed": filetime(acc)})
            self.parent = self._best()["parent"]

    def _best(self):
        for ns in (3, 1, 0, 2):
            for n in self.names:
                if n["namespace"] == ns:
                    return n
        return self.names[0]

    def best_name(self):
        return self._best()["name"] if self.names else _unnamed(self.number)

    def links(self):
        """Every (folder, name) the file is listed under, when there is more
        than one: a hard link is another name for the same record. A name's
        short (8.3) form is not one of them."""
        out = list(dict.fromkeys((n["parent"], n["name"]) for n in self.names
                                 if n["namespace"] != 2))
        if len(out) < 2:
            return []
        first = (self.parent, self.best_name())
        return [first] + [x for x in out if x != first]

    def name_times(self, link=None):
        """The $FILE_NAME times of the name the file is listed under, or of
        `link`, one of links(): each name of a file has its own."""
        if not self.names:
            return {}
        name = self._best() if link is None else next(
            n for n in self.names if n["namespace"] != 2
            and (n["parent"], n["name"]) == link)
        return {k: name[k] for k in FN_TIMES}

    def data_attrs(self):
        return [a for a in self.attrs if a.type_id == DATA]

    def size(self):
        for a in self.data_attrs():
            if a.name == "":
                return a.real_size if not a.resident else len(a.body)
        return 0

class Folders(object):
    """Finds the files whose folder is gone, while the file table is read.

    A name says which record its folder has and that record's sequence
    number, which goes up by one when the record is given up. So a deleted
    file whose folder's record has moved on was not in the folder that has
    the record now. Such files, and those whose folder's record is damaged,
    are listed in a folder of their own, as other tools do it."""

    def __init__(self, total):
        self.sequence = array.array("H", bytes(2 * total))
        self.wanted = {}        # deleted file: {folder: sequence number}

    def add(self, n, sequence, deleted, folders):
        self.sequence[n] = sequence
        if deleted:
            for folder, wants in folders:
                if folder != ROOT:
                    self.wanted.setdefault(n, {})[folder] = wants

    def _is_in(self, n, folder, nodes):
        node = nodes.get(folder)
        if node is None or not node["is_dir"]:
            return False
        wants = self.wanted.get(n, {}).get(folder, 0)
        has = self.sequence[folder]
        if not wants or not has or wants == has:
            return True
        return node["deleted"] and has == (wants + 1 & 0xFFFF or 1)

    def settle(self, nodes, children):
        lost = {}
        for folder in list(children):
            if folder == ROOT:
                continue
            here = children[folder]
            keep = [n for n in here if self._is_in(n, folder, nodes)]
            if len(keep) < len(here):
                kept = set(keep)
                for n in here:
                    if n not in kept:
                        lost.setdefault(n, set()).add(folder)
                if keep:
                    children[folder] = keep
                else:
                    del children[folder]
        for n, folders in lost.items():
            self._move(n, folders, nodes)
        orphans = children.setdefault(ORPHANS, [])
        orphans += lost
        # What is still not reached is in folders that are inside each other.
        seen = {ROOT, ORPHANS}
        self._reach([ROOT, ORPHANS], seen, children)
        for n in nodes:
            if n not in seen:
                up, chain = n, set()
                while up not in chain:
                    chain.add(up)
                    up = nodes[up]["parent"]
                folder = nodes[up]["parent"]
                children[folder].remove(up)
                self._move(up, {folder}, nodes)
                orphans.append(up)
                seen.add(up)
                self._reach([up], seen, children)
        if not orphans:
            del children[ORPHANS]
            return
        nodes[ORPHANS] = {
            "mft": ORPHANS, "name": ORPHANS_NAME, "is_dir": True,
            "deleted": False, "size": 0, "parent": ROOT, "created": None,
            "modified": None, "accessed": None, "mft_modified": None,
            "resident": None, "streams": [], "system": False,
            "fixup_ok": True, "id": "mft:%d" % ORPHANS}
        children.setdefault(ROOT, []).append(ORPHANS)

    @staticmethod
    def _move(n, folders, nodes):
        node = nodes[n]
        if node["parent"] in folders:
            node["parent"] = ORPHANS
        if node.get("links"):
            node["links"] = [[ORPHANS if p in folders else p, name]
                             for p, name in node["links"]]

    @staticmethod
    def _reach(todo, seen, children):
        while todo:
            for n in children.get(todo.pop(), ()):
                if n not in seen:
                    seen.add(n)
                    todo.append(n)


class NtfsFS:
    name = "NTFS"
    root_node = ROOT

    def __init__(self, source):
        # `disk` is the volume as it is; `source` is what is read, with the
        # changes that are only in the log in their places.
        self.source = self.disk = source
        self.replayed = None
        b = source.read_at(0, 512)
        if len(b) < 512 or b[3:11] != b"NTFS    ":
            raise ValueError("Not an NTFS volume boot record.")
        self.bytes_per_sector = struct.unpack("<H", b[11:13])[0]
        self.sectors_per_cluster = b[13]
        if self.sectors_per_cluster > 0x80:
            self.sectors_per_cluster = 1 << (256 - self.sectors_per_cluster)
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        self.total_sectors = struct.unpack("<Q", b[40:48])[0]
        # Bound for run-list sanity checks. The boot record is as untrusted as
        # anything else on the image, so take the smaller of what it claims and
        # what the reader underneath us actually holds.
        limits = []
        if self.sectors_per_cluster:
            limits.append(self.total_sectors // self.sectors_per_cluster)
        src_size = getattr(source, "size", 0) or 0
        if src_size and self.cluster_size:
            limits.append(src_size // self.cluster_size)
        self.cluster_count = min([n for n in limits if n] or [0])
        self.mft_cluster = struct.unpack("<Q", b[48:56])[0]
        self.mftmirr_cluster = struct.unpack("<Q", b[56:64])[0]
        raw_rec = struct.unpack("<b", b[64:65])[0]
        self.record_size = (1 << -raw_rec) if raw_rec < 0 else raw_rec * self.cluster_size
        raw_idx = struct.unpack("<b", b[68:69])[0]
        self.index_size = (1 << -raw_idx) if raw_idx < 0 else raw_idx * self.cluster_size
        self.serial = struct.unpack("<Q", b[72:80])[0]
        if not 128 <= self.record_size <= 65536:
            self.record_size = 1024

        self.findings = []
        self.damage = Damage()
        self.mft_offset = self.mft_cluster * self.cluster_size
        self.data_offset = 0
        self._mft_runs = None
        self._left = collections.OrderedDict()
        self._left_lock = threading.Lock()
        self._cache = {}
        self._tree = None
        self._tree_lock = threading.Lock()
        self._tree_progress = 0.0
        self.tree_store = None
        self._load_mft_runs()
        kept = dict(self._cache)
        self._replay()
        if self.source is self.disk:
            self._cache = kept

    def _replay(self):
        """Put the changes that are only in the log in place, in memory.
        `replayed` is then what was done, and stays None where the volume was
        closed cleanly or nothing can be told of it."""
        from .. import logfile
        try:
            if logfile.closed(self) is not False:
                return
            log = logfile.find(self)
            if log.resident:
                return
            self.replayed = {"changes": 0, "undone": 0, "refused": 0,
                             "newer": 0, "blank": 0, "cut": False,
                             "unusable": None}
            got = ntfsreplay.Replay(
                lambda at, n: self.read_attr_range(log, at, n), log.real_size,
                self.disk, self.cluster_size, self.cluster_count,
                self.record_size, self.index_size)
        except (ntfsreplay.NotUsable, struct.error, OSError) as exc:
            if self.replayed is not None:
                self.replayed["unusable"] = str(exc)
            return
        self.replayed.update(
            changes=got.redone, undone=got.undone, refused=len(got.refused),
            newer=len(got.newer), blank=len(got.blank), cut=got.cut)
        if not got.clusters:
            return
        self.source = ntfsreplay.Overlay(self.disk, self.cluster_size,
                                         got.clusters)
        self._cache.clear()
        self.findings = []
        self.damage = Damage()
        self._load_mft_runs()
        for n in got.blank:
            self.damage.add(NOT_IN_LOG, "record %d" % n, "mft:%d" % n)

    def _load_mft_runs(self):
        at = self.mft_offset
        rec = MftRecord(0, self.source.read_at(at, self.record_size), self,
                        follow_list=False)
        if not (rec.valid and rec.fixup_ok):
            other = self.mftmirr_cluster * self.cluster_size
            copy = MftRecord(0, self.source.read_at(other, self.record_size),
                             self, follow_list=False)
            good = copy.valid and copy.fixup_ok
            self.damage.add(NO_MFT if good else NO_MFT_COPY)
            if good:
                rec, at = copy, other
        runs = self._table_runs(rec)
        if runs and any(a.type_id == ATTRIBUTE_LIST for a in rec.attrs):
            # A table in many pieces has the rest of its runs in further
            # records, which are found through the runs known so far.
            while True:
                self._mft_runs = runs
                rec = MftRecord(0, self.source.read_at(at, self.record_size),
                                self)
                more = self._table_runs(rec)
                if len(more) <= len(runs):
                    break
                runs = more
        if at != self.mft_offset:
            rec.record_offset = at
            self._cache[0] = rec
        self._mft_runs = runs or [(self.mft_cluster,
                                   max(1, min(1 << 20, self.cluster_count)))]
        self.record_count = sum(l for _, l in self._mft_runs) \
            * self.cluster_size // self.record_size
        src_size = getattr(self.source, "size", 0) or 0
        if src_size:
            most = src_size // self.record_size
            if self.record_count > most:
                _note(self.findings, MFT_RECORDS_CLAMPED)
                self.record_count = most

    def _table_runs(self, rec):
        for a in rec.data_attrs():
            if a.name == "" and not a.resident:
                self.mft_size = a.real_size
                return list(a.runs)
        return []

    def _record_offset(self, n):
        target = n * self.record_size
        pos = 0
        for lcn, length in self._mft_runs:
            span = length * self.cluster_size
            if pos + span > target:
                if lcn is None:
                    return None
                return lcn * self.cluster_size + (target - pos)
            pos += span
        return None

    def record(self, n, cache=True, follow_list=True):
        if n in self._cache:
            return self._cache[n]
        off = self._record_offset(n)
        if off is None:
            return None
        buf = self.source.read_at(off, self.record_size)
        if len(buf) < self.record_size:
            return None
        rec = MftRecord(n, buf, self, follow_list=follow_list)
        rec.record_offset = off
        if cache and rec.valid and len(self._cache) < 200000:
            self._cache[n] = rec
        return rec if rec.valid else None

    def belonging(self, rec):
        """The freed records that say they are a part of this freed one."""
        got = self.__dict__.get("_parts")
        if got is None:
            got = {}
            size = self.record_size
            for first, count, offset in self._record_spans(self.record_count):
                try:
                    buf = self.source.read_at(offset, count * size)
                except Exception:
                    continue
                for at in range(0, len(buf) - 47, size):
                    if buf[at:at + 4] == b"FILE" and not buf[at + 22] & 1 \
                            and any(buf[at + 32:at + 38]):
                        base = struct.unpack_from("<Q", buf, at + 32)[0]
                        got.setdefault(base & REF_MASK, []).append(
                            (first + at // size, base >> 48))
            self._parts = got
        # A record's number of uses goes up by one when it is freed.
        return [n for n, seq in got.get(rec.number, ())
                if (rec.sequence - seq) & 0xFFFF <= 1]

    def attribute_extents(self, attr):
        out = []
        remaining = attr.real_size
        for lcn, length in attr.runs:
            span = length * self.cluster_size
            entry = {"offset": None if lcn is None else lcn * self.cluster_size,
                     "length": span, "sparse": lcn is None,
                     "cluster": lcn, "clusters": length}
            entry["used"] = min(span, remaining) if remaining > 0 else 0
            out.append(entry)
            remaining -= span
        return out

    def _expand_runs(self, runs):
        # One entry per cluster, so this has to stay bounded by the volume
        # even if a run list slipped past decode_runlist.
        cap = self.cluster_count or (1 << 32)
        out = []
        for lcn, length in runs:
            length = max(0, min(length, cap - len(out)))
            if lcn is None:
                out.extend([None] * length)
            else:
                out.extend(range(lcn, lcn + length))
            if len(out) >= cap:
                break
        return out

    def read_compressed(self, attr, max_bytes=None):
        limit = attr.real_size if max_bytes is None \
            else min(attr.real_size, max_bytes)
        return self.read_compressed_range(attr, 0, limit)

    def _compression_unit(self, attr, unit, vcns, cu_clusters, want):
        base = unit * cu_clusters
        block = vcns[base:base + cu_clusters]
        allocated = [c for c in block if c is not None]
        if not allocated:
            return b"\x00" * want
        if len(allocated) == cu_clusters:
            return self._read_clusters(allocated, want)
        raw = self._read_clusters(allocated, len(allocated) * self.cluster_size)
        data, bad = lznt1.decompress_checked(raw, want)
        # Of a deleted file this is what becomes of it, and says nothing of
        # the volume. Its own details say it.
        if bad and not self._is_gone(attr.record):
            _note(self.findings,
                  "%s of MFT record %s is compressed, and not all of it could "
                  "be decompressed: those parts read as zeros." % (
                      "The stream %s" % attr.name if attr.name
                      else "The content", attr.record))
        return data

    def _is_gone(self, number):
        """Whether a record is known to be of a deleted file."""
        try:
            rec = self.record(number)
        except Exception:
            return False
        return rec is not None and not rec.in_use

    def not_kept(self, entry, stream=""):
        """Of a file in a shadow copy: how many bytes of what is stored of it
        the shadow copy did not keep (see vss.SnapshotReader.not_kept)."""
        count = getattr(self.source, "not_kept", None)
        rec = self.record(entry["mft"]) if count is not None \
            and entry["mft"] < LEFT else None
        if not rec:
            return 0
        name = wof.STREAM if not stream and self._compact_os(rec) is not None \
            else stream
        lost = 0
        for a in rec.data_attrs():
            if a.name != name or a.resident:
                continue
            left = a.alloc_size if a.compressed or a.sparse else a.init_size
            for lcn, n in a.runs:
                size = n * self.cluster_size
                if not (a.compressed or a.sparse):
                    size = min(size, left)
                    left -= size
                if lcn is not None:
                    lost += count(lcn * self.cluster_size, size)
        return lost

    def _undecodable(self, attr):
        """(bytes that cannot be decompressed, bytes looked at) of a
        compressed attribute, from its start up to CHECKED_BYTES."""
        cu_clusters = compression_unit_clusters(attr)
        cu_bytes = cu_clusters * self.cluster_size if cu_clusters else 0
        if not cu_bytes or cu_bytes > MAX_COMPRESSION_UNIT_BYTES:
            return 0, 0
        end = min(attr.real_size, CHECKED_BYTES)
        vcns = self._expand_runs(attr.runs)
        bad = 0
        for unit in range(-(-end // cu_bytes)):
            base = unit * cu_clusters
            held = [c for c in vcns[base:base + cu_clusters] if c is not None]
            if held and len(held) < cu_clusters:
                bad += lznt1.decompress_checked(
                    self._read_clusters(held, len(held) * self.cluster_size),
                    min(cu_bytes, attr.real_size - unit * cu_bytes))[1]
        return bad, end

    def read_compressed_range(self, attr, offset, length):
        cu_clusters = compression_unit_clusters(attr)
        cu_bytes = cu_clusters * self.cluster_size if cu_clusters else 0
        if not cu_clusters or cu_bytes > MAX_COMPRESSION_UNIT_BYTES:
            raise ValueError(
                "Compressed $DATA attribute has an implausible compression "
                "unit (2^%d clusters); its content cannot be decoded."
                % attr.compression_unit)
        end = min(offset + length, attr.real_size)
        if offset < 0 or offset >= end or cu_bytes <= 0:
            return b""
        # Kept on the attribute: a file read a piece at a time would
        # otherwise rebuild the whole cluster map for every piece.
        vcns = getattr(attr, "_vcns", None)
        if vcns is None or attr._vcns_runs != len(attr.runs):
            vcns = attr._vcns = self._expand_runs(attr.runs)
            attr._vcns_runs = len(attr.runs)
        out = bytearray()
        unit = offset // cu_bytes
        pos = unit * cu_bytes
        while pos < end:
            if unit * cu_clusters >= len(vcns):
                break
            want = min(cu_bytes, attr.real_size - pos)
            if want <= 0:
                break
            chunk = self._compression_unit(attr, unit, vcns, cu_clusters, want)
            lo = max(offset, pos) - pos
            hi = min(end, pos + want) - pos
            out += chunk[lo:hi]
            pos += want
            unit += 1
        return bytes(out)

    def _read_clusters(self, clusters, want):
        out = bytearray()
        i = 0
        while i < len(clusters) and len(out) < want:
            j = i
            while j + 1 < len(clusters) and clusters[j + 1] == clusters[j] + 1:
                j += 1
            n = (j - i + 1) * self.cluster_size
            out += self.source.read_at(clusters[i] * self.cluster_size,
                                       min(n, want - len(out)))
            i = j + 1
        return bytes(out)

    def attr_extents(self, attr):
        if attr.resident or attr.compressed:
            return
        vcn = 0
        end = attr.real_size
        for lcn, length in attr.runs:
            start = vcn * self.cluster_size
            span = length * self.cluster_size
            vcn += length
            if lcn is None or start >= end:
                continue
            yield start, lcn * self.cluster_size, min(span, end - start)

    @staticmethod
    def _past_valid_data(attr, offset, data):
        """data (read from `offset`) with every byte at or past the valid
        data length replaced by zeros, as Windows returns them."""
        cut = attr.init_size - offset
        if attr.resident or cut >= len(data):
            return data
        cut = max(0, cut)
        return data[:cut] + bytes(len(data) - cut)

    def read_attr_range(self, attr, offset, length):
        return self._past_valid_data(
            attr, offset, self._read_attr_range(attr, offset, length))

    def _read_attr_range(self, attr, offset, length):
        if attr.resident:
            return attr.body[offset:offset + length]
        if attr.compressed:
            return self.read_compressed_range(attr, offset, length)
        out = bytearray()
        want_end = min(offset + length, attr.real_size)
        vcn = 0
        for lcn, n in attr.runs:
            start = vcn * self.cluster_size
            span = n * self.cluster_size
            vcn += n
            if start + span <= offset:
                continue
            if start >= want_end:
                break
            lo = max(offset, start)
            hi = min(want_end, start + span)
            if lcn is None:
                out += b"\x00" * (hi - lo)
            else:
                out += self.source.read_at(lcn * self.cluster_size + (lo - start),
                                           hi - lo)
        return bytes(out)

    def read_attr(self, attr, max_bytes=None):
        return self._past_valid_data(attr, 0,
                                     self._read_attr(attr, max_bytes))

    def _read_attr(self, attr, max_bytes=None):
        if attr.resident:
            return attr.body if max_bytes is None else attr.body[:max_bytes]
        if attr.compressed:
            return self.read_compressed(attr, max_bytes)
        limit = attr.real_size if max_bytes is None else min(attr.real_size, max_bytes)
        out = bytearray()
        for lcn, length in attr.runs:
            need = limit - len(out)
            if need <= 0:
                break
            span = length * self.cluster_size
            if lcn is None:
                out += b"\x00" * min(span, need)
            else:
                out += self.source.read_at(lcn * self.cluster_size,
                                           min(span, need))
        return bytes(out[:limit])

    def _compact_os(self, rec):
        """The content of a file Windows compressed with Compact OS, or None
        when it is not one (see wof.py)."""
        for a in rec.attrs:
            if a.type_id == REPARSE_POINT:
                body = a.body if a.resident else self.read_attr(a, 64)
                alg = wof.algorithm(body)
                break
        else:
            return None
        if alg is None:
            return None
        got = getattr(rec, "_wof", None)
        if got is None:
            data = {a.name: a for a in rec.data_attrs()}
            packed = data.get(wof.STREAM)
            if packed is None or "" not in data:
                return None
            size = len(packed.body) if packed.resident else packed.real_size
            got = rec._wof = wof.WofFile(
                alg, data[""].real_size, size,
                lambda off, n: self.read_attr_range(packed, off, n),
                lambda text: _note(self.findings, text))
        return got

    def _all_used(self, runs):
        """Whether the volume has every cluster of these runs as used."""
        rec = self.record(6)
        bits = next((a for a in rec.data_attrs() if not a.name), None) \
            if rec else None
        for r in runs if bits is not None else ():
            at, end = r["cluster"], r["cluster"] + r["clusters"]
            while at < end:
                first = at // 8
                raw = self.read_attr_range(bits, first, min(
                    1 << 20, (end + 7) // 8 - first))
                last = min(end, (first + len(raw)) * 8)
                if last <= at:
                    return False
                want = (1 << last - at) - 1
                if int.from_bytes(raw, "little") >> at - first * 8 & want \
                        != want:
                    return False
                at = last
        return bits is not None

    def _owned(self):
        """(start, end, who) of what each existing record has: its content,
        and what the volume keeps of it, such as a folder's index."""
        out, size = [], self.cluster_size
        for n in range(int(self.record_count)):
            rec = self.record(n, cache=False, follow_list=False)
            if rec is None or not rec.in_use:
                continue
            for a in rec.attrs:
                for lcn, count in () if a.resident else a.runs:
                    if lcn is not None:
                        out.append((lcn * size, (lcn + count) * size,
                                    n if not rec.base_reference else
                                    rec.base_reference & REF_MASK))
        return out

    def _path_of(self, n):
        """The path of an existing record, for naming it."""
        parts, seen = [], set()
        while n != ROOT and n not in seen and len(parts) < 64:
            seen.add(n)
            rec = self.record(n, cache=False)
            if rec is None:
                break
            parts.append(rec.best_name() or "record %d" % n)
            n = ROOT if rec.parent is None else rec.parent
        return "/" + "/".join(reversed(parts))

    def taken_by(self, entry, stream=""):
        rec = self.record(entry["mft"]) if entry["mft"] < LEFT else None
        if rec is None or rec.in_use:
            return None
        name = wof.STREAM if not stream and self._compact_os(rec) \
            is not None else stream
        runs = [r for a in rec.data_attrs() if a.name == name
                for r in (() if a.resident else self.attribute_extents(a))
                if not r["sparse"]]
        if not runs or not self._all_used(runs):
            return None
        got = reused.by_place(self, runs, self._owned)
        return got and reused.AnothersContent(self._path_of(got.owner))

    def read_file(self, entry, max_bytes=None, stream=""):
        if entry["mft"] >= LEFT:
            raise ValueError(LEFT_NO_CONTENT)
        reused.refuse(self, entry, stream)
        rec = self.record(entry["mft"])
        if not rec:
            return no_record(entry)
        packed = None if stream else self._compact_os(rec)
        if packed is not None:
            return packed.read(0, packed.size if max_bytes is None
                               else max_bytes)
        for a in rec.data_attrs():
            if a.name == stream:
                self._whole_runs(rec, a)
                return self.read_attr(a, max_bytes)
        if stream in rec.lost_data:
            raise ValueError(self._why_gone(rec))
        if stream:
            raise NoSuchStream(entry.get("name"), stream,
                               [a.name for a in rec.data_attrs() if a.name])
        return b""

    def read_range(self, entry, off, length, stream=""):
        if entry["mft"] >= LEFT:
            raise ValueError(LEFT_NO_CONTENT)
        reused.refuse(self, entry, stream)
        rec = self.record(entry["mft"])
        if not rec:
            return no_record(entry)
        packed = None if stream else self._compact_os(rec)
        if packed is not None:
            return packed.read(off, length)
        for a in rec.data_attrs():
            if a.name == stream:
                self._whole_runs(rec, a)
                return self.read_attr_range(a, off, length)
        if stream in rec.lost_data:
            raise ValueError(self._why_gone(rec))
        if stream:
            raise NoSuchStream(entry.get("name"), stream,
                               [a.name for a in rec.data_attrs() if a.name])
        return b""

    def streams(self, entry):
        rec = self.record(entry["mft"])
        if not rec:
            return []
        out = []
        for a in rec.data_attrs():
            out.append({
                "name": a.name,
                "size": a.real_size if not a.resident else len(a.body),
                "resident": a.resident,
                "compressed": a.compressed,
                "encrypted": a.encrypted,
                "sparse": a.sparse,
                "default": a.name == "",
            })
        return out

    def index_pending(self):
        return self._tree is None

    def build_tree(self, limit=None, progress=None):
        if self._tree is not None:
            return self._tree
        if self.tree_store is not None:
            got = self.tree_store[0]()
            if got is not None:
                self._tree = got
                return self._tree
        while not self._tree_lock.acquire(timeout=0.2):
            if progress is not None:
                progress(self._tree_progress)
        try:
            if self._tree is not None:
                return self._tree
            return self._build_tree_locked(limit, progress)
        finally:
            self._tree_lock.release()

    def _build_tree_locked(self, limit, progress):
        total = int(self.record_count if limit is None
                    else min(limit, self.record_count))
        self._check_records()
        build = self._tree_native if native.available() else self._tree_py
        self._tree = build(total, progress)
        if self.tree_store is not None:
            self.tree_store[1](self._tree)
        return self._tree

    def _check_records(self):
        """Note every file record that is in use, as the file table's own
        list has it, and is damaged. A record that was never used holds
        anything at all, so that alone says nothing."""
        rec = self.record(0)
        table = next((a for a in rec.attrs if a.type_id == BITMAP), None) \
            if rec else None
        try:
            used = self.read_attr(table) if table else b""
        except Exception:
            used = b""
        if not used or not used[0] & 1:     # record 0 is always in use
            self.damage.add(NO_BITMAP)
            used = b""
        size, step = self.record_size, self.bytes_per_sector
        for first, count, offset in self._record_spans(
                int(min(self.record_count, len(used) * 8))):
            if not any(used[first // 8:(first + count + 7) // 8]):
                continue
            try:
                buf = self.source.read_at(offset, count * size)
            except Exception:
                buf = b""
            for k in range(count):
                n = first + k
                if not used[n >> 3] >> (n & 7) & 1:
                    continue
                at = k * size
                if buf[at:at + 4] != b"FILE":
                    if n or not self._cache.get(0):
                        self.damage.add(BAD_RECORD, "record %d" % n,
                                        "mft:%d" % n)
                    continue
                # The last two bytes of each sector repeat a number.
                usa, words = struct.unpack("<HH", buf[at + 4:at + 8])
                mark = buf[at + usa:at + usa + 2]
                if any(buf[at + s * step - 2:at + s * step] != mark
                       for s in range(1, min(words, size // step + 1))) \
                        or usa + words * 2 > size:
                    self.damage.add(TORN_RECORD, "record %d" % n,
                                    "mft:%d" % n)

    def _whole_runs(self, rec, a):
        """Note an attribute whose runs do not reach its end."""
        a.record = rec.number
        if a.resident or a.start_vcn or not rec.in_use:
            return
        if sum(n for _lcn, n in a.runs) * self.cluster_size < a.real_size:
            self.damage.add(SHORT_RUNS, "record %d" % rec.number,
                            "mft:%d" % rec.number)

    def _tree_py(self, total, progress=None):
        """The file tree of the first `total` records, one at a time in
        Python. The reference for _tree_native."""
        nodes, children, found = {}, {}, Folders(total)
        step = max(1, total // 200)
        for n in range(total):
            if n % step == 0:
                self._tree_progress = n / total
                if progress is not None:
                    progress(n / total)
            self._add_node_py(n, nodes, children, found)
        found.settle(nodes, children)
        return nodes, children

    def _tree_native(self, total, progress=None):
        """_tree_py with the records read and decoded TREE_BATCH at a time
        by the native sidecar. Whatever it hands back, and any batch that
        does not read whole, goes through the Python code in its turn, so
        the tree and the findings are the same."""
        nodes, children, found = {}, {}, Folders(total)
        for first, count, offset in self._record_spans(total):
            self._tree_progress = first / total
            if progress is not None:
                progress(first / total)
            rows, times = self._tree_rows(offset, count)
            for n, row in enumerate(rows, first):
                if row == 0 and n not in self._cache:
                    continue
                if not row:     # None, or read from the table's copy
                    self._add_node_py(n, nodes, children, found)
                    continue
                (name, flags, size, parent, created, modified, accessed,
                 mft_modified, fn_created, fn_modified, fn_accessed,
                 fn_mft_modified, streams) = row
                if name is None:
                    name = _unnamed(n)
                found.add(n, flags >> 16, bool(flags & _ROW_DELETED),
                          ((parent & REF_MASK, parent >> 48),))
                parent &= REF_MASK
                node = {
                    "mft": n, "name": name, "is_dir": bool(flags & _ROW_DIR),
                    "deleted": bool(flags & _ROW_DELETED), "size": size,
                    "parent": parent,
                    "created": times[created],
                    "modified": times[modified],
                    "accessed": times[accessed],
                    "mft_modified": times[mft_modified],
                    "resident": True if flags & _ROW_RESIDENT else None,
                    "streams": [{"name": s, "size": z} for s, z in streams]
                    if streams else [],
                    "system": n < 16,
                    "fixup_ok": bool(flags & _ROW_FIXUP_OK),
                    "id": "mft:%d" % n,
                }
                if flags & _ROW_HAS_NAMES:
                    node["fn_created"] = times[fn_created]
                    node["fn_modified"] = times[fn_modified]
                    node["fn_accessed"] = times[fn_accessed]
                    node["fn_mft_modified"] = times[fn_mft_modified]
                nodes[n] = node
                children.setdefault(parent, []).append(n)
        found.settle(nodes, children)
        return nodes, children

    def _record_spans(self, total):
        """(first record, count, offset) for the records below `total` that
        are on the volume, in order: at most TREE_BATCH of them at a time,
        next to each other on disk. The offsets are _record_offset's."""
        size = self.record_size
        pos = n = 0
        for lcn, length in self._mft_runs:
            start, pos = pos, pos + length * self.cluster_size
            stop = min(total, -(-pos // size))
            if lcn is None:
                n = max(n, stop)
            while n < stop:
                count = min(TREE_BATCH, stop - n)
                yield n, count, lcn * self.cluster_size + n * size - start
                n += count

    def _tree_rows(self, offset, count):
        """The sidecar's rows for `count` records at `offset` and the time
        table they point into; all None (use Python) when it cannot."""
        want = count * self.record_size
        try:
            buf = self.source.read_at(offset, want)
            if len(buf) == want:
                return native.ntfs_tree_rows(
                    buf, self.record_size, self.bytes_per_sector,
                    self.cluster_count)
        except Exception:
            # An unreadable record must only cost itself, not its batch,
            # and the Python code reports it.
            pass
        return [None] * count, []

    def _add_node_py(self, n, nodes, children, found):
        rec = self.record(n, cache=False)
        if not rec or rec.base_reference:
            # An extension record: overflow attributes for a different
            # (base) record, reached through that base's $ATTRIBUTE_LIST,
            # not a file or folder of its own. Listing it here as well
            # duplicated it under the root with a numeric placeholder
            # name, since it carries no $FILE_NAME of its own.
            return
        streams = []
        for a in rec.data_attrs():
            if a.name:
                streams.append({"name": a.name,
                                "size": a.real_size if not a.resident
                                else len(a.body)})
        node = {
            "mft": n, "name": rec.best_name(), "is_dir": rec.is_dir,
            "deleted": not rec.in_use, "size": rec.size(),
            "parent": rec.parent if rec.parent is not None else 5,
            "created": rec.si.get("created"),
            "modified": rec.si.get("modified"),
            "accessed": rec.si.get("accessed"),
            "mft_modified": rec.si.get("mft_modified"),
            "resident": not rec.lost_data and all(
                a.resident for a in rec.data_attrs()) or None,
            "streams": streams,
            "system": n < 16,
            "fixup_ok": rec.fixup_ok,
            "id": "mft:%d" % n,
        }
        node.update(rec.name_times())
        links = rec.links()
        if links:
            node["links"] = [list(x) for x in links]
            node["link_times"] = [[rec.name_times(x)[k] for k in FN_TIMES]
                                  for x in links]
        nodes[n] = node
        found.add(n, rec.sequence, not rec.in_use,
                  [(x["parent"], x["parent_sequence"]) for x in rec.names])
        for parent in dict.fromkeys(p for p, _ in links) or [node["parent"]]:
            children.setdefault(parent, []).append(n)

    def listdir(self, mft_number=5, path="/"):
        nodes, children = self.build_tree()
        out = []
        for n in sorted(children.get(mft_number, [])):
            if n == mft_number:
                continue
            links = nodes[n].get("links") or [(mft_number, nodes[n]["name"])]
            for k, (parent, name) in enumerate(links):
                if parent != mft_number:
                    continue
                node = dict(nodes[n])
                times = node.pop("link_times", None)
                if times:
                    node.update(zip(FN_TIMES, times[k]))
                node["name"], node["parent"] = name, parent
                node["path"] = path.rstrip("/") + "/" + name
                out.append(node)
        for e in self._left_in(mft_number):
            out.append(dict(e, path=path.rstrip("/") + "/" + e["name"]))
        # What is there comes before what was: a path is looked up by name.
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower(),
                                e["deleted"], bool(e.get("name_only"))))
        return out

    def _left_in(self, number):
        """Entries for the names in a folder's index whose file records do
        not have them: in use for a file whose record is damaged, else left
        behind from a file that is gone, or had another name or folder
        since."""
        if number >= LEFT_STEP << 11 or number not in self.build_tree()[0]:
            return []
        with self._left_lock:
            if number in self._left:
                self._left.move_to_end(number)
                return self._left[number]
        rec = self.record(number, cache=False)
        out = []
        try:
            if rec is not None and rec.is_dir:
                out = self._read_left(rec)
        except Exception:
            self.damage.add(BAD_INDEX, "record %d" % number,
                            "mft:%d" % number)
        with self._left_lock:
            self._left[number] = out
            while len(self._left) > LEFT_CACHE:
                self._left.popitem(last=False)
        return out

    def _read_left(self, folder):
        nodes, children = self.build_tree()
        have = {}               # name: the records that have it here
        for n in children.get(folder.number, ()):
            for p, name in nodes[n].get("links") or \
                    [(folder.number, nodes[n]["name"])]:
                if p == folder.number:
                    have.setdefault(name, set()).add(n)
        found, listed = {}, set()
        # More file records than this do not fit in the volume.
        most = self.cluster_count * self.cluster_size // self.record_size
        for live, x in ntfsnames.names(self, folder):
            number = None if x.ref is None else x.ref & REF_MASK
            if not live and number is not None and \
                    number >= most:
                number = x.ref = None       # its start is written over
            if live:
                listed.add(x.name)      # the short forms too
                if number in nodes and (
                        x.space == 2 or number in have.get(x.name, ())
                        or not self._anothers(x.ref)):
                    continue
            elif number is None:
                if x.name in have:
                    continue
            elif number in have.get(x.name, ()):
                # The same file, unless the record was used again for a file
                # of the same name.
                node = nodes[number]
                if (self.sequence_of(number) - (x.ref >> 48)) & 0xFFFF <= \
                        int(node["deleted"]):
                    continue
            key = (x.name, x.ref)
            old = found.get(key)
            if old is None or live or x.times[2] > old[1].times[2]:
                found[key] = (live, x)
        named = {name for name, ref in found if ref is not None}
        kept, long = [], set()
        for (name, ref), (live, x) in found.items():
            if ref is None and (name in named or name in listed):
                continue
            kept.append((live, x))
            if x.space != 2:
                long.add((x.times, x.size))
        out = []
        for k, (live, x) in enumerate(kept[:LEFT_STEP]):
            if x.space == 2 and ((x.times, x.size) in long
                                 or self._short_name(x, folder)):
                continue        # the short form of a name that is listed
            out.append(self._left_entry(folder.number, k, live, x))
        return out

    def sequence_of(self, number):
        rec = self.record(number, cache=False)
        return rec.sequence if rec else 0

    def _anothers(self, ref):
        """True when a file record is not that of the file `ref` was for."""
        rec = self.record(ref & REF_MASK, cache=False)
        # Its number of uses goes up by one when a record is freed.
        return rec is not None and (rec.sequence - (ref >> 48)) & 0xFFFF != (
            0 if rec.in_use else 1)

    def _short_name(self, x, folder):
        if x.ref is None:
            return False
        rec = self.record(x.ref & REF_MASK, cache=False)
        return rec is not None and rec.sequence in (
            x.ref >> 48, (x.ref >> 48) + 1) and any(
                n["parent"] == folder.number for n in rec.names)

    def _left_entry(self, folder, k, live, x):
        number = LEFT + folder * LEFT_STEP + k
        created, modified, mft_modified, accessed = map(filetime, x.times)
        out = {
            "mft": number, "name": x.name,
            "is_dir": bool(x.flags & 0x10000000), "deleted": not live,
            "size": 0, "size_was": x.size, "parent": folder,
            "created": created, "modified": modified, "accessed": accessed,
            "mft_modified": mft_modified, "fn_created": created,
            "fn_modified": modified, "fn_accessed": accessed,
            "fn_mft_modified": mft_modified, "resident": None, "streams": [],
            "system": False, "fixup_ok": True, "name_only": True,
            "number": None if x.ref is None else x.ref & REF_MASK,
            "sequence": None if x.ref is None else x.ref >> 48,
            "id": "mft:%d" % number}
        if live:
            out["damaged"] = True
        return out

    def _left_stat(self, number):
        folder = (number - LEFT) // LEFT_STEP
        e = next((e for e in self._left_in(folder)
                  if e["mft"] == number), None)
        if e is None:
            return {}
        info = {"filesystem": "NTFS", "cluster_size": self.cluster_size,
                "attributes": [], "names": [], "streams": [],
                "size_when_listed": e["size_was"], "folder_record": folder}
        if e["number"] is None:
            info["recovery"] = LEFT_NOTE + " " + LEFT_NO_RECORD
            return info
        info["mft_record"] = e["number"]
        if not e["deleted"]:
            info["note"] = LEFT_LIVE % e["number"]
            if self._anothers(e["number"] | e["sequence"] << 48):
                info["note"] = LEFT_LIVE_REUSED % (
                    e["number"], self.record(e["number"],
                                             cache=False).best_name())
            return info
        info["recovery"] = LEFT_NOTE + " " + self._left_now(
            e["number"], e["sequence"])
        return info

    def _left_now(self, number, sequence):
        """What became of the file that a left-over name was for."""
        rec = self.record(number, cache=False)
        if rec is None:
            return LEFT_GONE % number
        if (rec.sequence - sequence) & 0xFFFF > (0 if rec.in_use else 1):
            return LEFT_REUSED % (number, rec.best_name())
        return LEFT_RENAMED % (number, rec.best_name())

    def content_runs(self, entry):
        """The `runs` that stat has of a file, without the rest, which
        decompresses a compressed file to look for damage."""
        if entry["mft"] == ORPHANS or entry["mft"] >= LEFT:
            return []
        rec, runs = self.record(entry["mft"]), []
        for a in rec.data_attrs() if rec else ():
            if a.name == "":
                self._whole_runs(rec, a)
                if not a.resident:
                    runs = self.attribute_extents(a)
        return runs

    def stat(self, entry, stream=""):
        if entry["mft"] == ORPHANS:
            return {"filesystem": "NTFS", "note": ORPHANS_NOTE}
        if entry["mft"] >= LEFT:
            return self._left_stat(entry["mft"])
        rec = self.record(entry["mft"])
        if not rec:
            return {}
        info = {"filesystem": "NTFS", "cluster_size": self.cluster_size,
                "mft_record": entry["mft"], "sequence": rec.sequence,
                "link_count": rec.link_count,
                "record_offset": getattr(rec, "record_offset", None),
                "attributes": [], "names": rec.names,
                "streams": self.streams(entry)}
        if stream:
            info["stream"] = stream
        for a in rec.attrs:
            item = {"type": a.type_name, "name": a.name, "resident": a.resident,
                    "size": a.real_size, "compressed": a.compressed,
                    "encrypted": a.encrypted, "sparse": a.sparse}
            if a.compressed:
                item["compression_unit_clusters"] = \
                    compression_unit_clusters(a)
            if not a.resident:
                item["runs"] = self.attribute_extents(a)
            info["attributes"].append(item)
        want = stream or ""
        found = False
        for a in rec.data_attrs():
            if a.name == want:
                found = True
                self._whole_runs(rec, a)
            if a.name == want and not a.resident:
                info["runs"] = self.attribute_extents(a)
                slack = None if a.compressed else slack_of(
                    info["runs"], a.real_size, self.cluster_size)
                if slack:
                    info["slack"] = slack
        if stream and not found:
            info["stream_missing"] = True
            info.pop("runs", None)
            info.pop("slack", None)
            return info
        for a in rec.data_attrs():
            if a.name == want and a.compressed:
                info["runs_compressed"] = True
                cu = compression_unit_clusters(a)
                info["note"] = (
                    "Attribute is LZNT1 compressed in %s units. The "
                    "runs below point at compressed bytes — the hex view will "
                    "not show file content at those offsets, and carving will "
                    "not recognise it. Use the extracted content instead."
                    % ("%d-cluster" % cu if cu else
                       "implausible (2^%d-cluster)" % a.compression_unit))
                bad, seen = (0, 0) if a.resident else self._undecodable(a)
                if bad:
                    info["undecodable_bytes"] = bad
                    info["note"] = (
                        "%d of %s %d bytes cannot be decompressed and read as "
                        "zeros here: %s. A hash of this content is not the "
                        "hash of the file as it was. " % (
                            bad, "the" if seen >= a.real_size else "the first",
                            seen, "other data is now in the clusters this "
                            "deleted file had" if entry.get("deleted")
                            else "what is stored there is damaged")
                    ) + info["note"]
            if a.name == want and a.encrypted:
                info["note"] = ("Attribute is EFS encrypted. The runs point at "
                                "ciphertext; this build does not decrypt.")
        try:
            packed = None if stream else self._compact_os(rec)
        except ValueError as exc:
            packed, info["note"] = None, str(exc)
        if packed is not None:
            info["compact_os"] = packed.name
            info["note"] = (
                "Compressed by Windows (Compact OS, %s): the content is in "
                "the stream %s, and what is shown and exported here is that "
                "decompressed, as Windows returns it." % (
                    packed.name, wof.STREAM))
        if len(rec.links()) > 1:
            info["hard_links"] = [n for _, n in rec.links()]
        for a in rec.data_attrs():
            if a.name == want and not a.resident and packed is None and \
                    a.init_size < a.real_size:
                info["valid_data_length"] = a.init_size
                info["note"] = ((info["note"] + " ") if info.get("note")
                                else "") + (
                    "Valid data length (%d) is shorter than the file size "
                    "(%d). Bytes after it were never written by this file and "
                    "read as zeros, as Windows returns them; the clusters "
                    "there still hold whatever was on disk before, which the "
                    "runs below point at." % (a.init_size, a.real_size))
        if entry.get("deleted"):
            info["recovery"] = ("Record marked not-in-use. Runlist is intact "
                                "but clusters may have been reallocated; "
                                "verify content before relying on it.")
        gone = self._why_gone(rec) if want in rec.lost_data \
            else self._rest_gone(rec, want)
        if gone and entry.get("deleted"):
            info["recovery"] = "Record marked not-in-use. " + gone
        elif gone:
            info["note"] = " ".join(
                t for t in (gone, info.get("note")) if t)
        reused.tell(self, entry, info)
        return info

    @staticmethod
    def _why_gone(rec):
        return LIST_GONE if rec.list_gone else PIECES_GONE

    def _rest_gone(self, rec, stream):
        """What to say of content whose list of runs ends too early."""
        for a in rec.data_attrs():
            if a.name == stream and not a.resident:
                got = sum(n for _lcn, n in a.runs) * self.cluster_size
                if got < a.real_size:
                    return REST_GONE % (got, a.real_size)
        return None

    def damage_texts(self):
        return list(self.findings) + self.damage.texts()

    def info(self):
        rec = self.record(3)
        label = ""
        if rec:
            for a in rec.attrs:
                if a.type_id == VOLUME_NAME and a.resident:
                    label = a.body.decode("utf-16-le", "replace")
        return {
            "type": "NTFS", "label": label,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.sectors_per_cluster,
            "cluster_size": self.cluster_size,
            "total_sectors": self.total_sectors,
            "mft_offset": self.mft_offset,
            "mft_record_size": self.record_size,
            "mft_records": int(self.record_count),
            "serial": "%016X" % self.serial,
            "log_replayed": self.replayed,
            "findings": list(self.findings),
            "damage": self.damage_texts(),
        }

    def allocated_extents(self):
        nodes, _ = self.build_tree()
        out = []
        for n, node in nodes.items():
            if node["deleted"] or node["is_dir"]:
                continue
            rec = self.record(n, cache=False)
            if not rec:
                continue
            for a in rec.data_attrs():
                if not a.resident:
                    for r in self.attribute_extents(a):
                        if not r["sparse"]:
                            out.append((r["offset"], r["offset"] + r["length"]))
        return out

class EncryptedVolume(ValueError):

    def __init__(self, kind, text=None):
        self.kind = kind
        super().__init__(
            text or "This volume is encrypted with %s. Unlock it to read "
            "its contents." % kind)

ENCRYPTED_SIGS = (
    (3, b"-FVE-FS-", "BitLocker"),
    (0, b"LUKS\xba\xbe", "LUKS"),
)

def open_fs(source):
    """The file system of a volume. One that is read with a copy of its lost
    first sectors (engine/headers.py) says so."""
    fs = _open_fs(source)
    text = getattr(source, "repaired", None)
    if text and getattr(fs, "damage", None) is not None:
        fs.damage.add(text)
    return fs


def _open_fs(source):
    from . import fat, exfat, ext4, xfs, btrfs, zfs, apfs, hfs, hfsplus, \
        ad1fs, iso9660, udf, ufs, erofs
    from .. import ad1 as ad1_mod, bitlocker, lvm
    b = source.read_at(0, 512)
    if ad1_mod.looks_like_ad1(b):
        return ad1fs.Ad1FS(source)
    # A pool leaves the start of what was here before it in place.
    if zfs.on_top(source):
        return zfs.ZfsFS(source)
    for at, sig, kind in ENCRYPTED_SIGS:
        if b[at:at + len(sig)] == sig:
            raise EncryptedVolume(kind)
    if bitlocker.is_to_go(b):
        raise EncryptedVolume("BitLocker")
    # And FAT leaves what marks a Btrfs volume or a pool that was here
    # before it, which lie further in.
    if fat.marked(b):
        try:
            return fat.FatFS(source)
        except Exception:
            pass
    if len(b) >= 11:
        if b[3:11] == b"NTFS    ":
            return NtfsFS(source)
        if b[3:11] == b"EXFAT   ":
            return exfat.ExfatFS(source)
    if b[:4] == b"XFSB":
        return xfs.XfsFS(source)
    if erofs.detect(source):
        return erofs.ErofsFS(source)
    if source.read_at(1024 + 56, 2) == b"\x53\xEF":
        return ext4.Ext4FS(source)
    if lvm.label_at(source) is not None:
        raise ValueError("This is an LVM2 physical volume. The logical "
                         "volumes on it are listed on their own.")
    if source.read_at(btrfs.SUPER + 64, 8) == btrfs.MAGIC:
        return btrfs.BtrfsFS(source)
    if hfsplus.detect(source):
        return hfsplus.open_volume(source)
    if hfs.detect(source):
        return hfs.open_volume(source)
    if apfs.looks_like_apfs(source):
        return apfs.ApfsContainer(source).default_volume()
    if zfs.detect(source):
        return zfs.ZfsFS(source)
    if ufs.detect(source):
        return ufs.UfsFS(source)
    if udf.detect(source):
        return udf.open_volume(source)
    if iso9660.detect(source):
        return iso9660.Iso9660(source)
    try:
        return fat.FatFS(source)
    except Exception:
        pass
    raise ValueError("No supported filesystem found at this offset.")
