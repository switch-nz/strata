"""The reference readers: established tools that read the same formats as
Strata, reached through a thin adapter each so that what they report has the
same shape as what crosscheck_strata reports.

An adapter is registered with its facet, the formats it can check, and what it
needs (Python modules, or programs on the PATH). One whose needs are missing is
listed as unavailable and skipped; nothing here is imported until it is used,
so Strata's own tests need none of them.

Most are the Python bindings of the libyal libraries (libewf, libvhdi,
libqcow, libvmdk, libvsgpt, libfsntfs, libfshfs, libfsext, libfsfat, ...),
which are written and maintained independently of Strata and are what many
other forensic tools build on. `qemu-img` is the reference for the virtual
disk formats it reads (QCOW2, VDI, VHD, VMDK, DMG)."""

import importlib
import os
import shutil
import subprocess
import tempfile

import crosscheck_lib as lib


class Rejected(Exception):
    """The reference reader refused the input or could not finish reading it.
    Not a disagreement about content, and not agreement either; it is
    reported, and has to be explained in the baseline."""


class Reference(object):

    def __init__(self, facet, keys, name, modules, tools, run, hint):
        self.facet, self.keys, self.name = facet, tuple(keys), name
        self.modules, self.tools, self.run, self.hint = modules, tools, run, hint

    def available(self):
        """(True, "") or (False, what is missing)."""
        for m in self.modules:
            try:
                importlib.import_module(m)
            except Exception:                              # noqa: BLE001
                return False, "needs the Python module %s%s" % (
                    m, (" (" + self.hint + ")") if self.hint else "")
        for t in self.tools:
            if not shutil.which(t):
                return False, "needs %s on the PATH%s" % (
                    t, (" (" + self.hint + ")") if self.hint else "")
        return True, ""


REFERENCES = []


def reference(facet, keys, name, modules=(), tools=(), hint=""):
    def register(fn):
        REFERENCES.append(Reference(facet, keys, name, modules, tools, fn,
                                    hint))
        return fn
    return register


def references_for(facet, key):
    return [r for r in REFERENCES if r.facet == facet and key in r.keys]


# -- whole-disk formats ---------------------------------------------------------

def _from_handle(handle, plan, chunk):
    size = handle.media_size

    def read_at(offset, length):
        return handle.read_buffer_at_offset(length, offset)
    return lib.disk_observation(read_at, size, plan, chunk)


@reference("container", ("raw",), "the file itself")
def _raw(path, plan, chunk, key=None):
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        def read_at(offset, length):
            fh.seek(offset)
            return fh.read(length)
        return lib.disk_observation(read_at, size, plan, chunk)


@reference("container", ("ewf",), "libewf", modules=("pyewf",),
           hint="pip install libewf-python")
def _libewf(path, plan, chunk, key=None):
    import pyewf
    handle = pyewf.handle()
    handle.open(pyewf.glob(path))
    try:
        return _from_handle(handle, plan, chunk)
    finally:
        handle.close()


@reference("container", ("vhd", "vhdx"), "libvhdi", modules=("pyvhdi",),
           hint="pip install libvhdi-python")
def _libvhdi(path, plan, chunk, key=None):
    import pyvhdi
    disk, parent = pyvhdi.file(), None
    disk.open(path)
    try:
        name = disk.parent_filename
        if name:
            beside = os.path.join(os.path.dirname(path),
                                  os.path.basename(name.replace("\\", "/")))
            if not os.path.exists(beside):
                raise Rejected("the parent disk %r is not beside it" % name)
            parent = pyvhdi.file()
            parent.open(beside)
            disk.set_parent(parent)
        return _from_handle(disk, plan, chunk)
    finally:
        disk.close()
        if parent:
            parent.close()


@reference("container", ("qcow2",), "libqcow", modules=("pyqcow",),
           hint="pip install libqcow-python")
def _libqcow(path, plan, chunk, key=None):
    import pyqcow
    handle = pyqcow.file()
    handle.open(path)
    try:
        return _from_handle(handle, plan, chunk)
    finally:
        handle.close()


@reference("container", ("vmdk",), "libvmdk", modules=("pyvmdk",),
           hint="pip install libvmdk-python")
def _libvmdk(path, plan, chunk, key=None):
    import pyvmdk
    handle = pyvmdk.handle()
    handle.open(path)
    try:
        handle.open_extent_data_files()
        return _from_handle(handle, plan, chunk)
    finally:
        handle.close()


QEMU_FORMATS = {"qcow2": "qcow2", "vdi": "vdi", "vhd": "vpc", "vmdk": "vmdk",
                "dmg": "dmg"}


@reference("container", tuple(QEMU_FORMATS), "qemu-img", tools=("qemu-img",),
           hint="apt-get install qemu-utils")
def _qemu(path, plan, chunk, key=None):
    out = tempfile.mkdtemp(prefix="crosscheck-qemu-")
    try:
        raw = os.path.join(out, "disk.raw")
        cmd = ["qemu-img", "convert", "-f", QEMU_FORMATS[key], "-O", "raw",
               path, raw]
        done = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=600)
        if done.returncode:
            raise Rejected(done.stderr.decode("utf-8", "replace").strip()[:200])
        return _raw(raw, plan, chunk)
    finally:
        shutil.rmtree(out, ignore_errors=True)


# -- partition tables -------------------------------------------------------------

@reference("volumes", ("gpt",), "libvsgpt", modules=("pyvsgpt",),
           hint="pip install libvsgpt-python")
def _libvsgpt(fileobj):
    import pyvsgpt
    volume = pyvsgpt.volume()
    volume.open_file_object(fileobj)
    try:
        return [{"index": p.entry_index, "offset": p.volume_offset,
                 "size": p.size,
                 "type": str(p.type_identifier).strip("{}").lower(),
                 "identifier": str(p.identifier).strip("{}").lower()}
                for p in volume.partitions]
    finally:
        volume.close()


# -- filesystems ----------------------------------------------------------------

MAX_DEPTH = 64
MAX_ENTRIES = 500000
S_IFMT, S_IFDIR, S_IFLNK = 0o170000, 0o040000, 0o120000


def _digest(read, size, hash_bytes):
    if not size:
        return lib.sha(b"")
    try:
        return lib.sha(read(min(size, hash_bytes)))
    except Exception as exc:                               # noqa: BLE001
        return "error:" + type(exc).__name__


def _walk(root, hash_bytes, describe):
    """Every file and folder below `root` (which has no name of its own),
    depth first. `describe(entry)` gives (name, kind, size, read, streams,
    children): `read(n)` returns the first n bytes, `streams` is
    {name: (size, digest)} and `children` is a list for a folder, else None."""
    out = []
    stack = [("", c, 1) for c in reversed(describe(root)[5] or [])]
    while stack and len(out) < MAX_ENTRIES:
        base, entry, depth = stack.pop()
        name, kind, size, read, streams, kids = describe(entry)
        path = base + "/" + name
        out.append(lib.entry_observation(
            path, kind, size,
            _digest(read, size, hash_bytes) if kind != "dir" else None,
            streams))
        if kids is not None and depth < MAX_DEPTH:
            stack.extend((path, k, depth + 1) for k in reversed(kids))
    out.sort(key=lambda e: e["path"])
    return out


def _reader(entry):
    def read(n):
        entry.seek_offset(0)
        return entry.read_buffer(n)
    return read


def _posix_kind(entry):
    mode = entry.file_mode & S_IFMT
    return ("dir" if mode == S_IFDIR else "link" if mode == S_IFLNK
            else "file")


@reference("fs", ("ntfs",), "libfsntfs", modules=("pyfsntfs",),
           hint="pip install libfsntfs-python")
def _libfsntfs(fileobj, hash_bytes):
    import pyfsntfs
    volume = pyfsntfs.volume()
    try:
        volume.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    try:
        def describe(e):
            is_dir = e.has_directory_entries_index()
            streams = {}
            for i in range(e.number_of_alternate_data_streams):
                s = e.get_alternate_data_stream(i)
                streams[s.name] = (s.size, _digest(
                    _reader(s), s.size, hash_bytes))
            return (e.name, "dir" if is_dir else "file", e.size,
                    _reader(e), streams,
                    list(e.sub_file_entries) if is_dir else None)
        root = volume.get_root_directory()
        return _walk(root, hash_bytes, describe)
    finally:
        volume.close()


@reference("fs", ("hfsplus",), "libfshfs", modules=("pyfshfs",),
           hint="pip install libfshfs-python")
def _libfshfs(fileobj, hash_bytes):
    import pyfshfs
    volume = pyfshfs.volume()
    try:
        volume.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    try:
        def describe(e):
            # The root folder (CNID 2) can have no permissions recorded, so
            # a file mode of 0: it is a folder whatever its mode says.
            kind = "dir" if e.identifier == 2 else _posix_kind(e)
            streams = {}
            if kind == "file" and e.has_resource_fork():
                fork = e.get_resource_fork()
                streams["rsrc"] = (fork.size, _digest(
                    _reader(fork), fork.size, hash_bytes))
            return (e.name, kind, e.size, _reader(e), streams,
                    list(e.sub_file_entries) if kind == "dir" else None)
        return _walk(volume.root_directory, hash_bytes, describe)
    finally:
        volume.close()


@reference("fs", ("ext",), "libfsext", modules=("pyfsext",),
           hint="pip install libfsext-python")
def _libfsext(fileobj, hash_bytes):
    import pyfsext
    volume = pyfsext.volume()
    try:
        volume.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    try:
        def describe(e):
            kind = _posix_kind(e)
            return (e.name, kind, e.size, _reader(e), {},
                    list(e.sub_file_entries) if kind == "dir" else None)
        try:
            return _walk(volume.root_directory, hash_bytes, describe)
        except OSError as exc:
            raise Rejected(str(exc)[:240])
    finally:
        volume.close()


@reference("fs", ("fat",), "libfsfat", modules=("pyfsfat",),
           hint="pip install libfsfat-python")
def _libfsfat(fileobj, hash_bytes):
    import pyfsfat
    volume = pyfsfat.volume()
    try:
        volume.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    try:
        def describe(e):
            flags = e.file_attribute_flags      # none for the root
            is_dir = flags is None or bool(flags & 0x10)
            return (e.name, "dir" if is_dir else "file", e.size,
                    _reader(e), {},
                    list(e.sub_file_entries) if is_dir else None)
        return _walk(volume.root_directory, hash_bytes, describe)
    finally:
        volume.close()


@reference("fs", ("apfs",), "libfsapfs", modules=("pyfsapfs",),
           hint="pip install libfsapfs-python")
def _libfsapfs(fileobj, hash_bytes):
    """The container's first volume, which is the one Strata opens by
    default for a container with no volume chosen."""
    import pyfsapfs
    container = pyfsapfs.container()
    try:
        container.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    try:
        if not container.number_of_volumes:
            raise Rejected("the container has no volumes")
        volume = container.get_volume(0)
        if volume.is_locked():
            raise Rejected("the first volume is encrypted")

        def describe(e):
            kind = _posix_kind(e)
            return (e.name, kind, e.size, _reader(e), {},
                    list(e.sub_file_entries) if kind == "dir" else None)
        try:
            return _walk(volume.get_root_directory(), hash_bytes, describe)
        except OSError as exc:
            raise Rejected(str(exc)[:240])
    finally:
        container.close()


# -- The Sleuth Kit -----------------------------------------------------------------
#
# A second, separately written reader for most filesystems: TSK shares no code
# with the libyal libraries, so where Strata and one of them disagree it is the
# third opinion, and where all three agree the agreement means more.

def _tsk_image(fileobj):
    import pytsk3

    class Image(pytsk3.Img_Info):
        def __init__(self):
            super(Image, self).__init__(
                url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def read(self, offset, length):
            fileobj.seek(offset)
            return fileobj.read(length)

        def get_size(self):
            return fileobj.get_size()

        def close(self):
            pass
    return Image()


# Entries TSK makes up that are not on the disk as files: the volume label,
# its virtual $MBR/$FAT1/$FAT2/$OrphanFiles (meta types VIRT and VIRT_DIR),
# and the HFS+ and exFAT special files it shows in the root.
_TSK_SKIP_SUFFIX = "(Volume Label Entry)"
_TSK_SPECIAL = {
    "hfsplus": ("$ExtentsFile", "$CatalogFile", "$BadBlockFile",
                "$AllocationFile", "$StartupFile", "$AttributesFile"),
    "exfat": ("$ALLOC_BITMAP", "$UPCASE_TABLE"),
}

# The attribute types TSK reports for named extra streams, by filesystem.
_TSK_STREAMS = {"ntfs": 0x80, "hfsplus": 0x1101}   # NTFS $DATA, HFS rsrc


# TSK is told which family to read, as the libyal readers are by being chosen:
# left to guess, it refuses a volume that also carries a stale signature of
# another filesystem ("Multiple file system types detected").
_TSK_TYPES = {"ntfs": "NTFS_DETECT", "fat": "FAT_DETECT", "exfat": "EXFAT",
              "ext": "EXT_DETECT", "hfsplus": "HFS_DETECT"}


def _tsk_fs(fileobj, hash_bytes, kind):
    import pytsk3
    try:
        fs = pytsk3.FS_Info(_tsk_image(fileobj), type=getattr(
            pytsk3, "TSK_FS_TYPE_" + _TSK_TYPES[kind]))
    except (IOError, OSError) as exc:
        raise Rejected(str(exc).strip()[:240])
    virtual = (pytsk3.TSK_FS_META_TYPE_VIRT, pytsk3.TSK_FS_META_TYPE_VIRT_DIR)
    unalloc = int(pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
    special = _TSK_SPECIAL.get(kind, ())
    stream_type = _TSK_STREAMS.get(kind)

    def name_of(f):
        return f.info.name.name.decode("utf-8", "replace")

    def is_real(f):
        name, meta = f.info.name, f.info.meta
        n = name_of(f)
        if n in (".", "..") or meta is None:
            return False
        if int(name.flags) & unalloc or meta.type in virtual:
            return False
        return not (n.endswith(_TSK_SKIP_SUFFIX) or n in special)

    def reader(f, atype=None, aid=None):
        def read(n):
            if atype is None:
                return f.read_random(0, n)
            return f.read_random(0, n, atype, aid)
        return read

    def describe(f):
        if f is None:                               # the root
            listing = list(fs.open_dir(path="/"))
            for k in listing:
                if name_of(k) == "." and int(k.info.name.flags) & unalloc:
                    # TSK takes allocation from the bitmaps, so it shows
                    # every file as deleted when they do not mark the root
                    raise Rejected("the root directory is not marked "
                                   "allocated, so every entry reads as "
                                   "deleted")
            return ("", "dir", 0, None, {},
                    [k for k in listing if is_real(k)])
        meta = f.info.meta
        t = meta.type
        kind_ = ("dir" if t == pytsk3.TSK_FS_META_TYPE_DIR else
                 "link" if t == pytsk3.TSK_FS_META_TYPE_LNK else "file")
        streams = {}
        if stream_type is not None:
            for a in f:
                if int(a.info.type) != stream_type:
                    continue
                sname = (a.info.name or b"").decode("utf-8", "replace")
                if kind == "ntfs" and not sname:
                    continue                        # the unnamed $DATA
                if kind == "hfsplus":
                    sname = "rsrc"
                elif sname == "$I30":
                    continue
                streams[sname] = (a.info.size, _digest(
                    reader(f, a.info.type, a.info.id), a.info.size,
                    hash_bytes))
        kids = None
        if kind_ == "dir":
            kids = [k for k in f.as_directory() if is_real(k)]
        return (name_of(f), kind_, meta.size if kind_ == "file" else 0,
                reader(f), streams, kids)
    return _walk(None, hash_bytes, describe)


def _tsk_reference(kind):
    @reference("fs", (kind,), "sleuthkit", modules=("pytsk3",),
               hint="pip install pytsk3")
    def run(fileobj, hash_bytes):
        return _tsk_fs(fileobj, hash_bytes, kind)
    return run


for _kind in ("ntfs", "fat", "exfat", "ext", "hfsplus"):
    _tsk_reference(_kind)


# -- partition tables, by offset -------------------------------------------------
#
# These report where each partition starts and how long it is, and nothing
# else, so a difference is about the layout and not about how a tool names a
# partition type. Extended (container) entries are left out on both sides.

@reference("volumes", ("mbr",), "libvsmbr", modules=("pyvsmbr",),
           hint="pip install libvsmbr-python")
def _libvsmbr(fileobj):
    import pyvsmbr
    volume = pyvsmbr.volume()
    try:
        volume.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    try:
        return [{"offset": p.volume_offset, "size": p.size}
                for p in volume.partitions]
    finally:
        volume.close()


@reference("volumes", ("mbr", "gpt"), "sleuthkit", modules=("pytsk3",),
           hint="pip install pytsk3")
def _tsk_volumes(fileobj):
    import pytsk3
    try:
        vs = pytsk3.Volume_Info(_tsk_image(fileobj))
    except (IOError, OSError) as exc:
        raise Rejected(str(exc).strip()[:240])
    block = vs.info.block_size
    return [{"offset": p.start * block, "size": p.len * block}
            for p in vs
            if int(p.flags) & int(pytsk3.TSK_VS_PART_FLAG_ALLOC)]
