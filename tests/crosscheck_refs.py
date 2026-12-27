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
import sys
import tempfile

import crosscheck_lib as lib


class Rejected(Exception):
    """The reference reader refused the input or could not finish reading it.
    Not a disagreement about content, and not agreement either; it is
    reported, and has to be explained in the baseline."""


class Reference(object):

    def __init__(self, facet, keys, name, modules, tools, run, hint,
                 check=None):
        self.facet, self.keys, self.name = facet, tuple(keys), name
        self.modules, self.tools, self.run, self.hint = modules, tools, run, hint
        self.check = check

    def available(self):
        """(True, "") or (False, what is missing)."""
        if self.check is not None:
            return self.check()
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


def reference(facet, keys, name, modules=(), tools=(), hint="", check=None):
    def register(fn):
        REFERENCES.append(Reference(facet, keys, name, modules, tools, fn,
                                    hint, check))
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


# pyaff4, the AFF4 reference implementation, pins packages that no longer
# build on current Python, so it is usually installed in an interpreter of
# its own (Python 3.8 works) named by STRATA_PYAFF4_PYTHON. Its pinned
# Snappy binding, aff4-snappy 0.5.1, mis-decodes some chunks of the AFF4
# reference images; install python-snappy in its place (docs/CROSSCHECK.md).
PYAFF4_SCRIPT = r"""
import hashlib, json, sys
from pyaff4 import data_store, lexicon, rdfvalue, version, zip as aff4zip
path, chunk = sys.argv[1], int(sys.argv[2])
plan = json.loads(sys.stdin.read())
resolver = data_store.MemoryDataStore()
with aff4zip.ZipFile.NewZipFile(resolver, version.aff4v10,
                                rdfvalue.URN.FromFileName(path)) as zf:
    images = list(resolver.QueryPredicateObject(
        zf.urn, lexicon.AFF4_TYPE, lexicon.standard.Image))
    if len(images) != 1:
        sys.exit("%d images in the volume" % len(images))
    stream = list(resolver.QuerySubjectPredicate(
        zf.urn, images[0], lexicon.standard.dataStream))[0]
    with resolver.AFF4FactoryOpen(stream) as s:
        size = s.Size()
        out = {}
        for n in plan:
            want = min(chunk, size - n * chunk)
            if want <= 0:
                continue
            s.SeekRead(n * chunk)
            data = s.Read(want)
            out[n] = hashlib.sha256(data).hexdigest()[:16] \
                if len(data) == want else "short:%d" % len(data)
print(json.dumps({"size": size, "digests": out}))
"""


def _pyaff4_python():
    """The interpreter that has pyaff4, or None."""
    for exe in (os.environ.get("STRATA_PYAFF4_PYTHON"), sys.executable):
        if not exe:
            continue
        try:
            done = subprocess.run([exe, "-c", "import pyaff4"],
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=120)
        except (OSError, subprocess.SubprocessError):
            continue
        if done.returncode == 0:
            return exe
    return None


def _pyaff4_available():
    if _pyaff4_python():
        return True, ""
    return False, ("needs pyaff4, in this Python or in the one "
                   "STRATA_PYAFF4_PYTHON names (see docs/CROSSCHECK.md)")


@reference("container", ("aff4",), "pyaff4", check=_pyaff4_available)
def _pyaff4(path, plan, chunk, key=None):
    import json
    done = subprocess.run(
        [_pyaff4_python(), "-c", PYAFF4_SCRIPT, path, str(chunk)],
        input=json.dumps(plan).encode(), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=3600)
    if done.returncode:
        raise Rejected(done.stderr.decode("utf-8", "replace").strip()
                       .splitlines()[-1][:200] if done.stderr else
                       "pyaff4 failed")
    got = json.loads(done.stdout.decode().strip().splitlines()[-1])
    return {"size": got["size"], "chunk": chunk,
            "digests": {int(k): v for k, v in got["digests"].items()}}


# -- encrypted volumes ----------------------------------------------------------
#
# Each is given Strata's view of the encrypted volume (a file object over the
# partition) and the secret, and reports the decrypted volume the way a disk
# is reported: its size and a digest of each chunk. A chunk a reader cannot
# read (the published test volumes are cut short, and some readers stop at
# the end of the file rather than at the end of the volume) is reported as
# short, so it is compared but cannot pass for agreement.

def _guarded(read_at):
    def read(offset, length):
        try:
            return read_at(offset, length)
        except Exception:                                   # noqa: BLE001
            return b""
    return read


@reference("decrypt", ("bitlocker", "luks"), "Dissect",
           modules=("dissect.fve",), hint="pip install dissect.fve")
def _dissect_fve(fileobj, unlock, plan, chunk):
    from dissect.fve.bde import bde
    from dissect.fve.luks import luks
    kind = unlock.get("kind")
    if unlock["format"] == "bitlocker":
        vol = bde.BDE(fileobj)
        if vol.decrypted:
            pass
        elif kind == "password":
            vol.unlock_with_passphrase(unlock["secret"])
        elif kind == "recovery":
            vol.unlock_with_recovery_password(unlock["secret"])
        elif kind == "bek":
            with open(unlock["bek_path"], "rb") as fh:
                vol.unlock_with_bek(fh)
        elif kind == "clear":
            vol.unlock_with_clear_key()
        else:
            raise Rejected("no way to give it a %s" % kind)
    else:
        vol = luks.LUKS(fileobj)
        vol.unlock_with_passphrase(_secret_bytes(unlock))
    stream = vol.open()

    def read_at(offset, length):
        stream.seek(offset)
        return stream.read(length)
    return lib.disk_observation(_guarded(read_at), stream.size, plan, chunk)


def _secret_bytes(unlock):
    if unlock.get("secret_hex"):
        return bytes.fromhex(unlock["secret_hex"])
    return unlock.get("secret", "").encode("utf-8")


def _libyal_volume(handle, plan, chunk):
    def read_at(offset, length):
        handle.seek_offset(offset, 0)
        return handle.read_buffer(length)
    return lib.disk_observation(_guarded(read_at), handle.get_size(), plan,
                                chunk)


@reference("decrypt", ("bitlocker",), "libbde", modules=("pybde",),
           hint="pip install libbde-python")
def _libbde(fileobj, unlock, plan, chunk):
    import pybde
    vol = pybde.volume()
    kind = unlock.get("kind")
    if kind == "password":
        vol.set_password(unlock["secret"])
    elif kind == "recovery":
        vol.set_recovery_password(unlock["secret"])
    elif kind == "bek":
        vol.read_startup_key(unlock["bek_path"])
    try:
        vol.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc).split(". ")[-1][:200] or "refused")
    try:
        if vol.is_locked() and not vol.unlock():
            raise Rejected("did not unlock")
        return _libyal_volume(vol, plan, chunk)
    finally:
        vol.close()


@reference("decrypt", ("luks",), "libluksde", modules=("pyluksde",),
           hint="pip install libluksde-python")
def _libluksde(fileobj, unlock, plan, chunk):
    import pyluksde
    vol = pyluksde.volume()
    secret = _secret_bytes(unlock)
    try:
        vol.set_password(secret.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Rejected("takes the passphrase only as text")
    try:
        vol.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc).split(". ")[0][:200] or "refused")
    try:
        if vol.is_locked() and not vol.unlock():
            raise Rejected("did not unlock")
        return _libyal_volume(vol, plan, chunk)
    finally:
        vol.close()


@reference("decrypt", ("filevault",), "libfvde", modules=("pyfvde",),
           hint="pip install libfvde-python")
def _libfvde(fileobj, unlock, plan, chunk):
    """libfvde's volume interface over a single-disk Core Storage volume:
    the logical volume's plaintext."""
    import pyfvde
    vol = pyfvde.volume()
    kind = unlock.get("kind")
    if unlock.get("wipekey_path"):
        vol.read_encrypted_root_plist(unlock["wipekey_path"])
    if kind == "recovery":
        vol.set_recovery_password(unlock["secret"])
    else:
        vol.set_password(unlock["secret"])
    try:
        vol.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc).split(". ")[0][:200] or "refused")
    try:
        if vol.is_locked() and not vol.unlock():
            raise Rejected("did not unlock")
        return _libyal_volume(vol, plan, chunk)
    finally:
        vol.close()


@reference("decrypt", ("bitlocker",), "dislocker", tools=("dislocker-file",),
           hint="apt-get install dislocker")
def _dislocker(fileobj, unlock, plan, chunk):
    out = tempfile.mkdtemp(prefix="crosscheck-dislocker-")
    try:
        enc = os.path.join(out, "volume")
        with open(enc, "wb") as fh:
            fileobj.seek(0)
            shutil.copyfileobj(fileobj, fh, 1 << 20)
        plain = os.path.join(out, "plain")
        kind = unlock.get("kind")
        cmd = ["dislocker-file", "-V", enc]
        if kind == "password":
            cmd.append("-u" + unlock["secret"])
        elif kind == "recovery":
            cmd.append("-p" + unlock["secret"])
        elif kind == "bek":
            cmd += ["-f", unlock["bek_path"]]
        elif kind == "clear":
            cmd.append("-c")
        cmd += ["--", plain]
        done = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=3600)
        if done.returncode or not os.path.exists(plain):
            lines = (done.stdout + done.stderr).decode(
                "utf-8", "replace").strip().splitlines()
            raise Rejected("exit status %d%s" % (
                done.returncode, (": " + lines[-1][-160:]) if lines else ""))
        return _raw(plain, plan, chunk)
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


class _Store(object):

    def __init__(self, record, store):
        self.record, self._store, self.size = record, store, store.get_size()

    def read_at(self, offset, length):
        self._store.seek_offset(offset, 0)
        out = b""
        while len(out) < length:
            data = self._store.read_buffer(length - len(out))
            if not data:
                break
            out += data
        return out


@reference("snapshots", ("ntfs",), "libvshadow", modules=("pyvshadow",),
           hint="pip install libvshadow-python")
def _libvshadow(fileobj):
    import pyvshadow
    if not pyvshadow.check_volume_signature_file_object(fileobj):
        return []
    volume = pyvshadow.volume()
    try:
        volume.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    out = []
    for s in volume.stores:
        out.append(_Store(
            {"id": s.identifier,
             "created": s.get_creation_time().isoformat() + "Z",
             "size": s.volume_size, "copy_id": s.copy_identifier,
             "copy_set_id": s.copy_set_identifier}, s))
    # the stores read through the volume, which must outlive them
    for s in out:
        s.volume = volume
    return out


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
            # It shows a NUL in a name as the character U+2400.
            return ((e.name or "").replace("\u2400", "\0") or e.name, kind,
                    e.size, _reader(e), streams,
                    list(e.sub_file_entries) if kind == "dir" else None)
        return _walk(volume.root_directory, hash_bytes, describe)
    finally:
        volume.close()


# -- classic HFS -----------------------------------------------------------------
# Neither libfshfs nor The Sleuth Kit reads the original HFS. Two readers that
# share no code with each other or with Strata do: hfsutils (Robert Leslie's
# libhfs and its command-line tools, packaged by Debian and Ubuntu) and machfs
# (Elliot Nunn's pure-Python HFS library). Names are compared as macOS shows
# them, with a "/" in a name as ":".

def _hfs_name(raw):
    return raw.decode("mac_roman").replace("/", ":")


def _spill(fileobj, folder):
    """The volume as a file in `folder`, for a reader that wants a path."""
    path = os.path.join(folder, "volume.hfs")
    fileobj.seek(0)
    with open(path, "wb") as out:
        shutil.copyfileobj(fileobj, out, 1 << 20)
    return path


def _macbinary_forks(blob):
    """(data fork, resource fork) of a MacBinary file, as hcopy -m writes."""
    if len(blob) < 128:
        raise ValueError("MacBinary header is cut short")
    dlen = int.from_bytes(blob[83:87], "big")
    rlen = int.from_bytes(blob[87:91], "big")
    rsrc_at = 128 + -(-dlen // 128) * 128
    return blob[128:128 + dlen], blob[rsrc_at:rsrc_at + rlen]


@reference("fs", ("hfs",), "hfsutils", tools=("hmount", "hls", "hcopy"),
           hint="apt install hfsutils")
def _hfsutils(fileobj, hash_bytes):
    import re
    line_re = re.compile(rb"^\s*(\d+) ([df]).*?"
                         rb"[A-Z][a-z]{2} [ \d]\d (?: \d{4}|\d\d:\d\d) (.*)$")
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, LC_ALL="C")
        image = _spill(fileobj, home)

        def run(*args):
            got = subprocess.run(list(args), env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, timeout=300)
            if got.returncode:
                raise Rejected((got.stderr or b"").decode(
                    "utf-8", "replace").strip()[:240])
            return got.stdout

        run("hmount", image)
        try:
            out, stack = [], [(b":", "")]
            while stack and len(out) < MAX_ENTRIES:
                where, base = stack.pop()
                for line in run("hls", "-lai", where).splitlines():
                    m = line_re.match(line)
                    if not m:
                        continue
                    raw, kind = m.group(3), m.group(2)
                    path = base + "/" + _hfs_name(raw)
                    target = where + raw
                    if kind == b"d":
                        out.append(lib.entry_observation(path, "dir"))
                        stack.append((target + b":", path))
                        continue
                    data, rsrc = _macbinary_forks(run("hcopy", "-m", target, "-"))
                    streams = {}
                    if rsrc:
                        streams["rsrc"] = (len(rsrc), lib.sha(rsrc[:hash_bytes]))
                    out.append(lib.entry_observation(
                        path, "file", len(data), lib.sha(data[:hash_bytes]),
                        streams))
        finally:
            subprocess.run(["humount"], env=env, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    out.sort(key=lambda e: e["path"])
    return out


@reference("fs", ("hfs",), "machfs", modules=("machfs",),
           hint="pip install machfs")
def _machfs(fileobj, hash_bytes):
    import machfs
    fileobj.seek(0)
    volume = machfs.Volume()
    try:
        volume.read(fileobj.read())
    except Exception as exc:                               # noqa: BLE001
        raise Rejected(("%s: %s" % (type(exc).__name__, exc))[:240])
    out, stack = [], [("", volume)]
    while stack and len(out) < MAX_ENTRIES:
        base, folder = stack.pop()
        for name, item in folder.items():
            path = base + "/" + name.replace("/", ":")
            if isinstance(item, machfs.Folder):
                out.append(lib.entry_observation(path, "dir"))
                stack.append((path, item))
                continue
            streams = {}
            if item.rsrc:
                streams["rsrc"] = (len(item.rsrc),
                                   lib.sha(bytes(item.rsrc[:hash_bytes])))
            out.append(lib.entry_observation(
                path, "file", len(item.data),
                lib.sha(bytes(item.data[:hash_bytes])), streams))
    out.sort(key=lambda e: e["path"])
    return out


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
def _libfsapfs(fileobj, hash_bytes, unlock=None, volume=0):
    """One volume of the container, by its number: the first, which is the
    one Strata shows for the partition itself, unless another is asked for.
    Unlocked with the password or recovery key in `unlock` when it is
    encrypted."""
    import pyfsapfs
    container = pyfsapfs.container()
    try:
        container.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    try:
        if container.number_of_volumes <= volume:
            raise Rejected("the container has %d volumes"
                           % container.number_of_volumes)
        volume = container.get_volume(volume)
        if volume.is_locked() and unlock:
            if unlock.get("kind") == "recovery":
                volume.set_recovery_password(unlock.get("secret", ""))
            else:
                volume.set_password(unlock.get("secret", ""))
            try:
                volume.unlock()
            except OSError as exc:
                raise Rejected(str(exc).split(". ")[0][:240])
        if volume.is_locked():
            raise Rejected("the volume is encrypted")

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


@reference("volumes", ("apm",), "libvsapm", modules=("pyvsapm",),
           hint="pip install libvsapm-python")
def _libvsapm(fileobj):
    import pyvsapm
    volume = pyvsapm.volume()
    try:
        volume.open_file_object(fileobj)
    except OSError as exc:
        raise Rejected(str(exc)[:240])
    try:
        # libvsapm lists free space (Apple_Free) as partitions too, and
        # leaves out the map's own entry; Strata shows free space as gaps.
        return [{"offset": p.volume_offset, "size": p.size}
                for p in volume.partitions
                if p.type_string != "Apple_Free"]
    finally:
        volume.close()


@reference("volumes", ("mbr", "gpt", "apm"), "sleuthkit", modules=("pytsk3",),
           hint="pip install pytsk3")
def _tsk_volumes(fileobj):
    import pytsk3
    try:
        vs = pytsk3.Volume_Info(_tsk_image(fileobj))
    except (IOError, OSError) as exc:
        raise Rejected(str(exc).strip()[:240])
    block = vs.info.block_size
    # An Apple Partition Map's own entry is marked allocated when its status
    # says so; it is the table, not a partition, and is compared as such.
    return [{"offset": p.start * block, "size": p.len * block}
            for p in vs
            if int(p.flags) & int(pytsk3.TSK_VS_PART_FLAG_ALLOC)
            and p.desc != b"Apple_partition_map"]
