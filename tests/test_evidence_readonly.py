"""Strata never writes to evidence.

Every supported evidence type is built with the tests/imagebuild_*.py
builders into one temporary "evidence" directory, and the real application
code path (engine.server.Session: open, volume scan, directory listing and
a tree walk, file reads, image verify, hashing, carving, unlock, export to
a separate directory, close, reopen) is driven over each. Around it:

  * a snapshot of the evidence directory -- every path, size, sha256,
    st_mtime_ns, st_mode and the set of names in each directory -- must be
    identical afterwards, and
  * a write tripwire wraps builtins.open, io.open, os.open, the os calls that
    create, remove, rename or change a file, shutil's copy, move and rmtree
    functions and sqlite3.connect. A call that could write and names a path
    inside the evidence is recorded (the call still proceeds), and the test
    asserts nothing was recorded. The tripwire matters because the tests may
    run as root, where chmod does not stop a write; the snapshot would still
    catch a changed file, but not one opened for writing and left alone.

The case folder is exercised both ways: passed explicitly (in a directory of
its own) and defaulted (Session.open without case_path). A defaulted case
lands next to the evidence as <name>.strata; it must never be the evidence
itself or inside an evidence folder. (A RAID set has no file to put a
default case beside, so those are only opened with an explicit case.)

Finally the whole run is repeated with the evidence files 0400 and the
evidence directories 0500.
"""

import builtins
import hashlib
import io
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock
import uuid
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

os.environ.setdefault("STRATA_CONFIG_DIR",
                      tempfile.mkdtemp(prefix="strata-cfg-"))

import imagebuild_ad1 as ad1_build                               # noqa: E402
import imagebuild_aff4 as aff4_build                             # noqa: E402
import imagebuild_apfs as apfs_build                             # noqa: E402
import imagebuild_bitlocker as bde_build                         # noqa: E402
import imagebuild_dmg as dmg_build                               # noqa: E402
import imagebuild_ewf as ewf_build                               # noqa: E402
import imagebuild_ewf2 as ewf2_build                             # noqa: E402
import imagebuild_ext4 as ext4_build                             # noqa: E402
import imagebuild_fat as fat_build                               # noqa: E402
import imagebuild_gpt as gpt_build                               # noqa: E402
import imagebuild_hfsplus as hfs_build                           # noqa: E402
import imagebuild_luks as luks_build                             # noqa: E402
import imagebuild_memory as mem_build                            # noqa: E402
import imagebuild_ntfs as ntfs_build                             # noqa: E402
import imagebuild_qcow2 as qcow2_build                           # noqa: E402
import imagebuild_raid as raid_build                             # noqa: E402
import imagebuild_vdi as vdi_build                               # noqa: E402
import imagebuild_vhd as vhd_build                               # noqa: E402
import imagebuild_vhdx as vhdx_build                             # noqa: E402
import imagebuild_vmdk as vmdk_build                             # noqa: E402
from engine import carve, hashing, server                        # noqa: E402
from engine.nodes import node_of                                 # noqa: E402

EXAMINER = "evidence-readonly"
SECTOR = 512
WALK_CAP = 200
READ_CAP = 1 << 16


# ---------------------------------------------------------------------------
# the snapshot
# ---------------------------------------------------------------------------

def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def snapshot(root, ignore=()):
    """Every path under `root` with what identifies it, and the set of names
    in each directory. Paths in `ignore` (and beneath them) are left out."""
    ignore = [os.path.abspath(p) for p in ignore]

    def skipped(path):
        return any(path == i or path.startswith(i + os.sep) for i in ignore)

    out = {}
    root = os.path.abspath(root)

    def visit(path):
        st = os.lstat(path)
        rel = os.path.relpath(path, root)
        if stat.S_ISDIR(st.st_mode):
            names = sorted(n for n in os.listdir(path)
                           if not skipped(os.path.join(path, n)))
            out[rel] = ("dir", st.st_mode, st.st_mtime_ns, tuple(names))
            for n in names:
                visit(os.path.join(path, n))
        elif stat.S_ISLNK(st.st_mode):
            out[rel] = ("link", st.st_mode, st.st_mtime_ns,
                        os.readlink(path))
        else:
            out[rel] = ("file", st.st_mode, st.st_mtime_ns, st.st_size,
                        _sha256(path))

    visit(root)
    return out


def without_mtime(snap, root, paths):
    """`snap` with the mtime of the directories holding `paths` blanked:
    making a case folder beside the evidence is what moves it."""
    out = dict(snap)
    for p in paths:
        rel = os.path.relpath(os.path.dirname(os.path.abspath(p)), root)
        if rel in out:
            kind, mode, _, names = out[rel]
            out[rel] = (kind, mode, None, names)
    return out


def describe_difference(before, after):
    lines = []
    for rel in sorted(set(before) | set(after)):
        if rel not in after:
            lines.append("removed: %s" % rel)
        elif rel not in before:
            lines.append("added: %s" % rel)
        elif before[rel] != after[rel]:
            lines.append("changed: %s %r -> %r" % (rel, before[rel],
                                                   after[rel]))
    return "\n".join(lines[:20])


# ---------------------------------------------------------------------------
# the tripwire
# ---------------------------------------------------------------------------

def _as_path(value):
    if isinstance(value, int):
        return None
    try:
        value = os.fspath(value)
    except TypeError:
        return None
    if isinstance(value, bytes):
        value = os.fsdecode(value)
    return value


def _caller():
    """The innermost engine/ frame of the call that tripped the wire."""
    frame = sys._getframe(2)
    marker = os.sep + "engine" + os.sep
    while frame is not None:
        name = frame.f_code.co_filename
        if marker in name:
            return "engine/%s:%d in %s" % (
                name.split(marker, 1)[1], frame.f_lineno, frame.f_code.co_name)
        frame = frame.f_back
    return "outside engine/"


_WRITE_FLAGS = (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
                | os.O_APPEND)

# (module, name, positional indexes of the paths written, keyword names)
_PATH_CALLS = (
    (os, "remove", (0,), ("path",)),
    (os, "unlink", (0,), ("path",)),
    (os, "rmdir", (0,), ("path",)),
    (os, "removedirs", (0,), ("name",)),
    (os, "rename", (0, 1), ("src", "dst")),
    (os, "replace", (0, 1), ("src", "dst")),
    (os, "utime", (0,), ("path",)),
    (os, "chmod", (0,), ("path",)),
    (os, "chown", (0,), ("path",)),
    (os, "truncate", (0,), ("path",)),
    (os, "mkdir", (0,), ("path",)),
    (os, "makedirs", (0,), ("name",)),
    (os, "symlink", (1,), ("dst",)),
    (os, "link", (1,), ("dst",)),
    (shutil, "copy", (1,), ("dst",)),
    (shutil, "copy2", (1,), ("dst",)),
    (shutil, "copyfile", (1,), ("dst",)),
    (shutil, "copymode", (1,), ("dst",)),
    (shutil, "copystat", (1,), ("dst",)),
    (shutil, "copytree", (1,), ("dst",)),
    (shutil, "move", (0, 1), ("src", "dst")),
    (shutil, "rmtree", (0,), ("path",)),
)


def _sqlite_target(database, uri):
    """(filesystem path or None, opened read-only) for a connect() target."""
    path = _as_path(database)
    if not path or path == ":memory:":
        return None, True
    if uri and path.startswith("file:"):
        rest = path[5:]
        query = ""
        if "?" in rest:
            rest, query = rest.split("?", 1)
        params = urllib.parse.parse_qs(query)
        if rest.startswith("//"):
            rest = rest[2:]
            rest = rest[rest.index("/"):] if "/" in rest else ""
        rest = urllib.parse.unquote(rest)
        if not rest or rest == ":memory:":
            return None, True
        return rest, "ro" in params.get("mode", [])
    return path, False


class WriteTripwire:
    """Records, without stopping, every write-capable call on a path inside
    `roots` (and not inside `allowed`). Use as a context manager."""

    def __init__(self, roots, allowed=()):
        self.roots = [os.path.realpath(r) for r in roots]
        self.allowed = [os.path.realpath(a) for a in allowed]
        self.hits = []
        self.reads = 0
        self._undo = []

    def permit(self, *paths):
        self.allowed.extend(os.path.realpath(p) for p in paths)

    @staticmethod
    def _within(path, root):
        return path == root or path.startswith(root.rstrip(os.sep) + os.sep)

    def inside(self, path):
        path = _as_path(path)
        if not path:
            return False
        real = os.path.realpath(path)
        if any(self._within(real, a) for a in self.allowed):
            return False
        return any(self._within(real, r) for r in self.roots)

    def record(self, api, path, detail=""):
        if self.inside(path):
            self.hits.append("%s(%s%s) from %s" % (
                api, _as_path(path), detail, _caller()))

    def _patch(self, owner, name, wrapper):
        original = getattr(owner, name, None)
        if original is None:
            return
        setattr(owner, name, wrapper(original))
        self._undo.append((owner, name, original))

    def __enter__(self):
        wire = self

        def opener(api):
            def wrap(original):
                def open_(file, mode="r", *args, **kwargs):
                    if isinstance(mode, str) and any(c in mode
                                                     for c in "wax+"):
                        wire.record(api, file, ", mode=%r" % (mode,))
                    elif wire.inside(file):
                        wire.reads += 1
                    return original(file, mode, *args, **kwargs)
                return open_
            return wrap

        self._patch(builtins, "open", opener("open"))
        self._patch(io, "open", opener("io.open"))

        def os_open(original):
            def open_(path, flags, *args, **kwargs):
                if flags & _WRITE_FLAGS:
                    wire.record("os.open", path, ", flags=%#x" % flags)
                elif wire.inside(path):
                    wire.reads += 1
                return original(path, flags, *args, **kwargs)
            return open_

        self._patch(os, "open", os_open)

        for owner, name, indexes, keywords in _PATH_CALLS:
            def make(original, owner=owner, name=name, indexes=indexes,
                     keywords=keywords):
                api = "%s.%s" % (owner.__name__, name)

                def call(*args, **kwargs):
                    for i in indexes:
                        if i < len(args):
                            wire.record(api, args[i])
                    for k in keywords:
                        if k in kwargs:
                            wire.record(api, kwargs[k])
                    return original(*args, **kwargs)
                return call
            self._patch(owner, name, make)

        def connect(original):
            def connect_(database, *args, **kwargs):
                path, read_only = _sqlite_target(database,
                                                 kwargs.get("uri", False))
                if path and not read_only:
                    wire.record("sqlite3.connect", path)
                return original(database, *args, **kwargs)
            return connect_

        self._patch(sqlite3, "connect", connect)
        return self

    def __exit__(self, *exc):
        while self._undo:
            owner, name, original = self._undo.pop()
            setattr(owner, name, original)
        return False


# ---------------------------------------------------------------------------
# the evidence
# ---------------------------------------------------------------------------

def _write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def _hfs_volume():
    return hfs_build.build([
        hfs_build.File("hello.txt", b"hello from hfs+\n"),
        hfs_build.Dir("Docs", [hfs_build.File("a.txt", b"a" * 5000),
                               hfs_build.File("b.txt", b"b" * 70)]),
    ])


def multi_fs_disk():
    """One GPT disk holding NTFS, ext4, HFS+, APFS, exFAT and FAT12
    volumes."""
    parts = []
    first = 64
    for name, guid, volume in (
            ("ntfs", gpt_build.BASIC, ntfs_build.build_ntfs()),
            ("ext4", gpt_build.LINUX, ext4_build.build_ext4()),
            ("hfs", gpt_build.HFS, _hfs_volume()),
            ("apfs", gpt_build.BASIC, apfs_build.build_apfs()),
            ("exfat", gpt_build.BASIC, fat_build.build_exfat()),
            ("fat12", gpt_build.BASIC, fat_build.build_fat(12))):
        count = (len(volume) + SECTOR - 1) // SECTOR
        parts.append((first, count, guid, name, volume))
        first += (count + 63) // 64 * 64
    disk, _ = gpt_build.build(parts, first + 64)
    return disk


def _blocks(data, size):
    """{index: block} of the non-zero blocks of `data`."""
    out = {}
    for i in range(0, len(data), size):
        block = data[i:i + size].ljust(size, b"\x00")
        if any(block):
            out[i // size] = block
    return out


class Item:
    """One exhibit to open: where, how, and what the run should find."""

    def __init__(self, name, path=None, logical=False, raid=None,
                 secret=None, filesystems=True, multi=False):
        self.name = name
        self.path = path
        self.logical = logical
        self.raid = raid
        self.secret = secret
        self.filesystems = filesystems     # expect files to be read
        self.multi = multi                 # the multi-filesystem disk

    @property
    def has_default_case(self):
        return self.raid is None

    def open(self, session, case_path):
        if self.raid is not None:
            return session.open(None, case_path=case_path,
                                examiner=EXAMINER, raid=self.raid)
        return session.open(self.path, case_path=case_path,
                            examiner=EXAMINER, logical=self.logical)

    def evidence_paths(self):
        if self.raid is not None:
            return [m["path"] for m in self.raid["members"]]
        return [self.path]


def build_evidence(root):
    """Write every kind of evidence under `root`; returns [Item]."""
    P = multi_fs_disk()
    items = []

    def add(name, rel, data, **kw):
        path = _write(os.path.join(root, rel), data)
        items.append(Item(name, path, **kw))
        return path

    # raw, split raw, a bare MBR disk
    add("raw dd", "raw/disk.dd", P, multi=True)
    pieces = ewf_build.split_raw(P, len(P) // 3 + SECTOR)
    names = ewf_build.split_names("split", len(pieces))
    for n, piece in zip(names, pieces):
        _write(os.path.join(root, "split", n), piece)
    items.append(Item("split raw (%d pieces)" % len(pieces),
                      os.path.join(root, "split", names[0]), multi=True))
    add("mbr fat16", "raw/mbr-fat16.img",
        fat_build.wrap_mbr(fat_build.build_fat(16)))

    # EnCase
    add("E01", "e01/single.E01", ewf_build.build_e01(P)[0], multi=True)
    chunks = -(-len(P) // ewf_build.CHUNK_SIZE)
    segs = ewf_build.build_e01(P, per_segment=-(-chunks // 3))
    seg_names = ewf_build.segment_names("multi", len(segs))
    for n, seg in zip(seg_names, segs):
        _write(os.path.join(root, "e01", n), seg)
    items.append(Item("E01 set (%d segments)" % len(segs),
                      os.path.join(root, "e01", seg_names[0]), multi=True))
    add("Ex01", "ex01/disk.Ex01", ewf2_build.build_ex01(P), multi=True)

    # AccessData, AFF4, Apple
    add("AD1", "ad1/logical.ad1", ad1_build.build_ad1()[0])
    add("AFF4", "aff4/disk.aff4", aff4_build.build_disk_image([(0, P)]),
        multi=True)
    add("DMG", "dmg/disk.dmg", dmg_build.build([("disk", 0, P)]),
        multi=True)

    # hypervisors
    add("QCOW2", "qcow2/disk.qcow2",
        qcow2_build.build(len(P), _blocks(P, 4096)), multi=True)
    add("VDI dynamic", "vdi/dynamic.vdi",
        vdi_build.build(len(P), _blocks(P, 4096))[0], multi=True)
    add("VDI fixed", "vdi/fixed.vdi",
        vdi_build.build(len(P), _blocks(P, 4096), kind=vdi_build.FIXED)[0],
        multi=True)
    add("VHD fixed", "vhd/fixed.vhd",
        P + vhd_build.footer(2, len(P), uuid.uuid4().bytes), multi=True)
    blocks = {i: (b, None) for i, b in _blocks(P, 4096).items()}
    parent_uid = b"strata-ro-parent"
    dynamic, _ = vhd_build.sparse(len(P), blocks, block_size=4096,
                                  unique_id=parent_uid)
    add("VHD dynamic", "vhd/dynamic.vhd", dynamic, multi=True)
    _write(os.path.join(root, "vhd-diff", "base.vhd"), dynamic)
    child, _ = vhd_build.sparse(len(P), {}, block_size=4096,
                                parent=parent_uid, parent_name="base.vhd")
    add("VHD differencing child", "vhd-diff/child.vhd", child, multi=True)
    add("VHDX", "vhdx/disk.vhdx",
        vhdx_build.build(len(P), _blocks(P, vhdx_build.MIB)), multi=True)
    add("VMDK monolithicSparse", "vmdk/sparse.vmdk",
        vmdk_build.build_sparse(), filesystems=False)
    add("VMDK streamOptimized", "vmdk/stream.vmdk",
        vmdk_build.build_stream_optimized()[0], filesystems=False)

    # RAID member sets
    for level, count in ((0, 2), (1, 2), (5, 4)):
        chunk = None if level == 1 else 65536
        blobs = raid_build.split(P, level, count, chunk, "left-symmetric")
        members = [{"path": _write(os.path.join(
            root, "raid%d" % level, "member%d.img" % i), blob), "offset": 0}
            for i, blob in enumerate(blobs)]
        definition = {"name": "ro raid%d" % level, "level": level,
                      "members": members}
        if chunk:
            definition["chunk"] = chunk
        if level == 5:
            definition["layout"] = "left-symmetric"
        items.append(Item("RAID %d members" % level, raid=definition,
                          multi=True))

    # encrypted volumes, unlocked with the builders' secrets
    add("LUKS2", "luks/v2.luks", luks_build.build_luks2("hunter2")[0],
        secret="hunter2", filesystems=False)
    add("LUKS1", "luks/v1.luks", luks_build.build_luks1("hunter1")[0],
        secret="hunter1", filesystems=False)
    add("BitLocker", "bitlocker/volume.bde",
        bde_build.build_bitlocker_volume()[0], secret=bde_build.PASSWORD,
        filesystems=False)

    # memory images: no filesystems, physical memory only
    mem = bytes(P[:3 * 0x100000])
    runs = [(0x1000, 0x9E000), (0x100000, 0x200000)]
    for name, rel, writer, kw in (
            ("LiME memory", "memory/capture.lime", mem_build.write_lime, {}),
            ("crash dump complete", "memory/complete.dmp",
             mem_build.write_complete_dump, {}),
            ("crash dump bitmap", "memory/bitmap.dmp",
             mem_build.write_bitmap_dump, {"bits": 0x400})):
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        writer(path, mem, runs, **kw)
        items.append(Item(name, path, filesystems=False))
    add("raw memory", "memory/capture.vmem", mem, filesystems=False)

    # logical evidence: a folder, one loose file, a zip
    folder = os.path.join(root, "logical", "case-folder")
    _write(os.path.join(folder, "readme.txt"), b"loose file\n" * 40)
    _write(os.path.join(folder, "sub", "deep", "data.bin"),
           bytes(range(256)) * 64)
    _write(os.path.join(folder, "sub", "image.jpg"),
           b"\xff\xd8\xff\xe0" + b"\x00" * 200 + b"\xff\xd9")
    _write(os.path.join(folder, "empty.dat"), b"")
    db = os.path.join(folder, "browser", "History")
    os.makedirs(os.path.dirname(db))
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE urls (id INTEGER, url TEXT)")
    con.execute("INSERT INTO urls VALUES (1, 'http://example.test/')")
    con.commit()
    con.close()
    os.symlink("readme.txt", os.path.join(folder, "link-to-readme"))
    items.append(Item("logical folder", folder, logical=True))
    add("loose file", "logical/single-file.txt", b"just one file\n" * 100,
        logical=True)
    zpath = os.path.join(root, "logical", "bundle.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("top.txt", b"zip member\n" * 50)
        z.writestr("dir/inner.bin", bytes(range(256)) * 8)
    items.append(Item("zip", zpath, logical=True))
    return items


def make_read_only(root):
    for here, dirs, files in os.walk(root):
        for f in files:
            p = os.path.join(here, f)
            if not os.path.islink(p):
                os.chmod(p, 0o400)
        os.chmod(here, 0o500)


def restore_writable(root):
    for here, dirs, files in os.walk(root):
        os.chmod(here, 0o700)
        for f in files:
            p = os.path.join(here, f)
            if not os.path.islink(p):
                os.chmod(p, 0o600)


# ---------------------------------------------------------------------------
# driving the application
# ---------------------------------------------------------------------------

class Outcome:

    def __init__(self):
        self.files_read = 0
        self.dirs = 0
        self.fs_names = set()
        self.verified = False
        self.hashed = 0
        self.exported = 0
        self.carved = False
        self.unlocked = False
        self.case_path = None
        self.errors = []


def walk(fs, cap):
    """Entries from the root down, breadth first, at most `cap`."""
    root = getattr(fs, "root_node", None)
    if root is None:
        root = {"NTFS": 5, "ext4": 2, "ext3": 2, "ext2": 2,
                "APFS": 2}.get(fs.name, 0)
    queue = [(root, "/")]
    seen = 0
    while queue and seen < cap:
        handle, path = queue.pop(0)
        for e in fs.listdir(handle, path):
            seen += 1
            yield e
            if e.get("is_dir") and node_of(e) is not None:
                queue.append((node_of(e), e.get("path") or path))
            if seen >= cap:
                return


def drive(item, case_path, out_dir):
    """Everything an examiner does with one exhibit, in the real Session."""
    out = Outcome()
    s = server.Session()
    try:
        item.open(s, case_path)
        out.case_path = s.case.path

        try:
            s.image.verify()
            out.verified = True
        except Exception as exc:
            out.errors.append("verify: %r" % (exc,))
        try:
            s.structures()
        except Exception as exc:
            out.errors.append("structures: %r" % (exc,))

        parts = [p for p in s.volumes["partitions"] if p.get("detected")]
        if not parts:
            parts = list(s.volumes["partitions"])
        if not parts:
            parts = [{"offset": 0, "size": s.image.size, "slot": "?"}]
        for part in parts:
            drive_volume(s, item, part, out_dir, out)
        s.case.verify_audit()
    finally:
        s.close_case()
    return out


def drive_volume(s, item, part, out_dir, out):
    off = part["offset"]
    if item.secret is not None:
        vault = s.vault(off)
        if vault is not None:
            result = vault.unlock(item.secret)
            if result.get("unlocked"):
                out.unlocked = True
                s.unlocked[off] = vault
                s.fs_cache.pop(off, None)
                s.reader_cache.pop(off, None)
                s._structures = None
    try:
        fs = s.fs(off)
    except Exception as exc:
        out.errors.append("fs@%d: %r" % (off, exc))
        return
    out.fs_names.add(getattr(fs, "name", "?"))
    try:
        carve.carve(s.region(off, part.get("size")), end=1 << 20,
                    extensions=["png", "jpg", "zip"])
        out.carved = True
    except Exception as exc:
        out.errors.append("carve: %r" % (exc,))
    files = []
    try:
        for e in walk(fs, WALK_CAP):
            if e.get("is_dir"):
                out.dirs += 1
                continue
            files.append(e)
            try:
                fs.read_file(e, READ_CAP)
                out.files_read += 1
            except Exception as exc:
                out.errors.append("read %s: %r" % (e.get("name"), exc))
    except Exception as exc:
        out.errors.append("walk: %r" % (exc,))
    for e in files[:3]:
        try:
            hashing.hash_entry(fs, e, max_bytes=READ_CAP)
            out.hashed += 1
        except Exception as exc:
            out.errors.append("hash: %r" % (exc,))
    dest = os.path.join(out_dir, "p%d" % off)
    rows = []
    for e in files[:3]:
        try:
            rec, _, _ = server._export_one(fs, e, dest, s)
            rows.append(rec)
            out.exported += 1
        except Exception as exc:
            out.errors.append("export: %r" % (exc,))
    if rows:
        server._write_manifest(dest, rows, s)


def reopen(item, case_path):
    """The same case again: cached trees, the sweep of the cache folder."""
    s = server.Session()
    try:
        item.open(s, case_path)
        for p in s.volumes["partitions"]:
            if p.get("detected"):
                try:
                    list(walk(s.fs(p["offset"]), 20))
                except Exception:
                    pass
    finally:
        s.close_case()


def default_case_for(path):
    return os.path.splitext(os.path.abspath(path))[0] + ".strata"


# ---------------------------------------------------------------------------
# the tests
# ---------------------------------------------------------------------------

class TripwireWorks(unittest.TestCase):
    """The tripwire is only worth anything if it sees what it should."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-wire-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.ev = os.path.join(self.dir, "ev")
        self.other = os.path.join(self.dir, "other")
        os.makedirs(self.ev)
        os.makedirs(self.other)
        self.target = os.path.join(self.ev, "e.bin")
        with open(self.target, "wb") as fh:
            fh.write(b"x" * 10)

    def hits(self, fn):
        with WriteTripwire([self.ev]) as wire:
            fn()
        return wire.hits

    def test_each_kind_of_write_is_recorded_and_still_happens(self):
        t = self.target
        ev = self.ev
        calls = [
            ("open w", lambda: open(t, "wb").close()),
            ("open a", lambda: open(t, "ab").close()),
            ("open r+", lambda: open(t, "r+b").close()),
            ("open x", lambda: open(t + "2", "xb").close()),
            ("io.open w", lambda: io.open(t, "wb").close()),
            ("os.open wronly", lambda: os.close(os.open(t, os.O_WRONLY))),
            ("os.open creat", lambda: os.close(
                os.open(t + "3", os.O_RDONLY | os.O_CREAT))),
            ("os.utime", lambda: os.utime(t, (1, 1))),
            ("os.chmod", lambda: os.chmod(t, 0o600)),
            ("os.truncate", lambda: os.truncate(t, 1)),
            ("os.mkdir", lambda: os.mkdir(os.path.join(ev, "d"))),
            ("os.makedirs", lambda: os.makedirs(os.path.join(ev, "m", "n"))),
            ("os.rename", lambda: os.rename(t + "2", t + "4")),
            ("os.replace", lambda: os.replace(t + "4", t + "5")),
            ("os.remove", lambda: os.remove(t + "5")),
            ("os.unlink", lambda: os.unlink(t + "3")),
            ("shutil.copy", lambda: shutil.copy(__file__, t + "6")),
            ("shutil.copyfile", lambda: shutil.copyfile(__file__, t + "7")),
            ("shutil.move", lambda: shutil.move(t + "7", t + "8")),
            ("shutil.rmtree", lambda: shutil.rmtree(os.path.join(ev, "m"))),
            ("sqlite3.connect", lambda: sqlite3.connect(t + ".db").close()),
        ]
        for label, call in calls:
            with self.subTest(call=label):
                self.assertTrue(self.hits(call), label)

    def test_reads_and_other_directories_are_not_recorded(self):
        outside = os.path.join(self.other, "o.bin")

        def quiet():
            with open(self.target, "rb") as fh:
                fh.read()
            os.close(os.open(self.target, os.O_RDONLY))
            os.stat(self.target)
            os.listdir(self.ev)
            with open(outside, "wb") as fh:
                fh.write(b"fine")
            os.utime(outside, (1, 1))
            shutil.copy(self.target, os.path.join(self.other, "copy"))
            sqlite3.connect(outside + ".db").close()
            try:
                sqlite3.connect("file:%s?mode=ro" % self.target,
                                uri=True).close()
            except sqlite3.Error:
                pass
        with WriteTripwire([self.ev]) as wire:
            quiet()
        self.assertEqual(wire.hits, [])
        self.assertGreater(wire.reads, 0)

    def test_a_symlink_into_the_evidence_is_followed(self):
        link = os.path.join(self.other, "link.bin")
        os.symlink(self.target, link)
        self.assertTrue(self.hits(lambda: open(link, "ab").close()))

    def test_the_hooks_are_removed_afterwards(self):
        before = (builtins.open, io.open, os.open, os.utime, shutil.copy,
                  sqlite3.connect)
        with WriteTripwire([self.ev]):
            self.assertIsNot(builtins.open, before[0])
        self.assertEqual(before, (builtins.open, io.open, os.open, os.utime,
                                  shutil.copy, sqlite3.connect))

    def test_the_snapshot_notices_every_kind_of_change(self):
        base = snapshot(self.ev)
        self.assertEqual(snapshot(self.ev), base)
        # Read-only: the one mode bit Windows keeps.
        os.chmod(self.target, 0o400)
        self.assertNotEqual(snapshot(self.ev), base)
        os.chmod(self.target, 0o600)
        base = snapshot(self.ev)
        st = os.stat(self.target)
        with open(self.target, "r+b") as fh:
            fh.write(b"y")
        os.utime(self.target, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertNotEqual(snapshot(self.ev), base)  # same size and mtime
        base = snapshot(self.ev)
        new = os.path.join(self.ev, "new")
        open(new, "wb").close()
        self.assertNotEqual(snapshot(self.ev), base)
        base = snapshot(self.ev)
        os.remove(new)
        self.assertNotEqual(snapshot(self.ev), base)


class ARealWriteIsCaught(unittest.TestCase):
    """End to end: were the application to touch its evidence, both the
    tripwire and the snapshot would say so."""

    def test_a_write_from_inside_the_engine_is_reported_with_its_site(self):
        tmp = tempfile.mkdtemp(prefix="strata-wire-e2e-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        evidence = os.path.join(tmp, "evidence")
        path = _write(os.path.join(evidence, "disk.dd"),
                      fat_build.wrap_mbr(fat_build.build_fat(16)))
        item = Item("raw dd", path)
        before = snapshot(evidence)
        original = server.Session.close_case

        def careless(self):
            with open(self.path, "r+b") as fh:       # the bug
                fh.write(b"\xff")
            return original(self)

        with WriteTripwire([evidence]) as wire:
            with mock.patch.object(server.Session, "close_case", careless):
                drive(item, os.path.join(tmp, "c.strata"),
                      os.path.join(tmp, "out"))
        self.assertEqual(len(wire.hits), 1, wire.hits)
        self.assertIn("open(" + path, wire.hits[0])
        self.assertNotEqual(snapshot(evidence), before)


class EvidenceIsNeverWritten(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="strata-ro-")

    @classmethod
    def tearDownClass(cls):
        restore_writable(cls.tmp)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_all(self, name, explicit_case, read_only=False):
        root = os.path.join(self.tmp, name)
        evidence = os.path.join(root, "evidence")
        os.makedirs(evidence)
        items = build_evidence(evidence)
        if not explicit_case:
            items = [i for i in items if i.has_default_case]
        self.assertGreaterEqual(len(items), 20)
        if read_only:
            make_read_only(evidence)
        cases = []
        try:
            before = snapshot(evidence)
            with WriteTripwire([evidence]) as wire:
                for item in items:
                    with self.subTest(format=item.name):
                        self.check(item, root, evidence, wire, before,
                                   explicit_case, cases)
            self.assertEqual(wire.hits, [],
                             "tripwire:\n" + "\n".join(wire.hits))
            self.assertGreater(wire.reads, 0,
                               "the tripwire never saw evidence being read")
            return evidence, before, cases
        finally:
            if read_only:
                restore_writable(evidence)

    def check(self, item, root, evidence, wire, before, explicit_case,
              cases):
        slug = "".join(c if c.isalnum() else "-" for c in item.name)
        out_dir = os.path.join(root, "export", slug)
        if explicit_case:
            case_path = os.path.join(root, "cases", slug + ".strata")
            expected = case_path
        else:
            case_path = None
            expected = default_case_for(item.path)
            # a case beside the evidence is allowed to appear, and only it
            wire.permit(expected)
            cases.append(expected)
        mark = len(wire.hits)
        out = drive(item, case_path, out_dir)
        self.assertEqual(os.path.abspath(out.case_path),
                         os.path.abspath(expected))
        self.assertTrue(os.path.exists(out.case_path))
        case = os.path.realpath(out.case_path)
        for p in item.evidence_paths():
            real = os.path.realpath(p)
            self.assertNotEqual(case, real)
            self.assertFalse(case.startswith(real + os.sep),
                             "the case is inside the evidence: %s" % case)
        reopen(item, out.case_path)

        self.assertEqual(wire.hits[mark:], [], "written to evidence:\n"
                         + "\n".join(wire.hits[mark:]))
        after = snapshot(evidence, ignore=cases)
        want = before
        if cases:
            after = without_mtime(after, evidence, cases)
            want = without_mtime(before, evidence, cases)
        self.assertEqual(after, want, "evidence changed:\n"
                         + describe_difference(want, after))

        # and the run did something
        self.assertTrue(out.verified, out.errors)
        self.assertEqual([e for e in out.errors if not
                          e.startswith(("structures", "carve", "fs@"))
                          or item.filesystems], [], out.errors)
        if item.filesystems:
            self.assertGreater(out.files_read, 0, out.errors)
            self.assertGreater(out.hashed, 0, out.errors)
            self.assertGreater(out.exported, 0, out.errors)
            self.assertTrue(os.path.isdir(out_dir))
        if item.multi:
            self.assertGreaterEqual(len(out.fs_names), 5, out.fs_names)
        if item.secret is not None:
            self.assertTrue(out.unlocked, out.errors)

    def test_explicit_case_folder(self):
        evidence, before, _ = self.run_all("explicit", True)
        self.assertEqual(snapshot(evidence), before)

    def test_default_case_location(self):
        evidence, before, cases = self.run_all("default", False)
        # the only change under the evidence is the case folders beside it
        self.assertEqual(
            without_mtime(snapshot(evidence, ignore=cases), evidence, cases),
            without_mtime(before, evidence, cases))
        for case in cases:
            self.assertTrue(os.path.exists(case), case)
            self.assertTrue(case.endswith(".strata"), case)

    def test_evidence_read_only_on_disk(self):
        # Files 0400, directories 0500. Run as root this stops nothing,
        # which is what the tripwire is for.
        self.run_all("readonly", True, read_only=True)


if __name__ == "__main__":
    unittest.main()
