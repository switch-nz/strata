#!/usr/bin/env python3
"""Check what Strata reads from APFS and HFS+ volumes against what macOS itself
reads from them. Runs on a Mac, as root (sudo), so that nothing on the volumes
is out of reach:

    sudo python3 tests/crosscheck_macos.py [--results FILE] [--keep DIR]

It makes disk images, has macOS write to the volumes on them (files of every
shape: cloned, exchanged with another, with holes, in many pieces, compressed,
hard-linked, with extended attributes and resource forks, with odd names and
times), and attaches each image again read-only. What macOS then lists and
reads is the reference; the raw bytes of the same attached disk are what Strata
is given. Compared: every path, kind, size, owner, mode and time, the SHA-256
of every content, read whole, in ranges and from the places Strata gives for
it, link targets, and extended attributes."""
import argparse
import base64
import ctypes
import datetime
import errno
import fcntl
import hashlib
import os
import plistlib
import random
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_decmpfs as dc  # noqa: E402
from engine import ewf, filesearch, lzbitmap, volume  # noqa: E402
from engine.fs import apfskeys  # noqa: E402
from engine.fs.ntfs import open_fs  # noqa: E402

MIB = 1 << 20
PASSPHRASE = "strata known state"
libc = None
SHOWN = 40


class Check:
    def __init__(self):
        self.rows, self.shown = {}, {}

    def add(self, area, what, good, detail=""):
        row = self.rows.setdefault((area, what), [0, 0, []])
        row[0 if good else 1] += 1
        if not good:
            row[2].append(detail)
            if len(row[2]) <= SHOWN:
                print("DIFFER %s, %s: %s" % (area, what, detail), flush=True)

    @property
    def failed(self):
        return sum(r[1] for r in self.rows.values())


def run(*argv, **kw):
    done = subprocess.run(argv, capture_output=True, **kw)
    if done.returncode:
        raise RuntimeError("%s: %s" % (" ".join(argv[:4]), (
            done.stderr or done.stdout).decode("utf-8", "replace").strip()))
    return done.stdout


# -- macOS calls that Python lacks -------------------------------------------

def _path(p):
    return os.fsencode(p)


def _done(got, path):
    if got < 0:
        n = ctypes.get_errno()
        raise OSError(n, os.strerror(n), path)
    return got


def set_xattr(path, name, value):
    _done(libc.setxattr(_path(path), name.encode(), value, len(value), 0, 1),
          path)


def xattrs(path):
    """{name: value} as macOS gives them, on the link itself."""
    n = libc.listxattr(_path(path), None, 0, 1)
    if n < 0 and ctypes.get_errno() in (errno.EPERM, errno.ENOTSUP):
        return {}
    buf = ctypes.create_string_buffer(_done(n, path) or 1)
    n = _done(libc.listxattr(_path(path), buf, n, 1), path)
    out = {}
    for name in buf.raw[:n].split(b"\0"):
        if name:
            size = _done(libc.getxattr(_path(path), name, None, 0, 0, 1),
                         path)
            val = ctypes.create_string_buffer(size or 1)
            size = _done(libc.getxattr(_path(path), name, val, size, 0, 1),
                         path)
            out[name.decode()] = val.raw[:size]
    return out


LZBITMAP = 0x702                # COMPRESSION_LZBITMAP, since macOS 13


def apple_codec(call, data, room):
    """What Apple's own compression library makes of `data`."""
    lib = ctypes.CDLL("/usr/lib/libcompression.dylib")
    fn = getattr(lib, call)
    fn.restype = ctypes.c_size_t
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                   ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
    out = ctypes.create_string_buffer(room)
    n = fn(out, room, data, len(data), None, LZBITMAP)
    return out.raw[:n]


def apple_lzbitmap(data):
    got = apple_codec("compression_encode_buffer", data, 2 * len(data) + 4096)
    if not got:
        raise RuntimeError("macOS did not compress %d bytes" % len(data))
    return got


def lzbitmap_file(path, kind, data):
    """`data` as a file that macOS decompresses when it is read."""
    blocks = [apple_lzbitmap(b) for b in dc.split(data)]
    with open(path, "wb"):
        pass
    value = dc.header(kind, len(data)) + (blocks[0] if kind == 13 else b"")
    values = [("com.apple.decmpfs", value)]
    if kind == 14:
        values.append(("com.apple.ResourceFork", dc.lzvn_fork(blocks)))
    for name, value in values:          # 0x21: this link, and its own data
        _done(libc.setxattr(_path(path), name.encode(), value, len(value), 0,
                            0x21), path)
    os.chflags(path, stat.UF_COMPRESSED)
    try:
        with open(path, "rb") as fh:
            if fh.read() != data:
                raise RuntimeError("macOS reads something else")
    except (OSError, RuntimeError):
        os.unlink(path)
        raise


def lzbitmap_streams(c):
    """Streams that macOS writes, read by Strata."""
    rng = random.Random(11)
    with open(__file__, "rb") as fh:
        text = fh.read()
    for n in range(400):
        size = rng.choice((1, 7, 8, 9, 100, 4000, 32768, 32769, 65536,
                           rng.randrange(1, 200000)))
        start = rng.randrange(len(text))
        data = rng.choice((
            lambda: ((text[start:] + text) * 9)[:size],
            lambda: bytes(size), lambda: rng.randbytes(size),
            lambda: bytes(rng.choices(b"ab  ", k=size)),
            lambda: (rng.randbytes(rng.randrange(1, 400)) * size)[:size]))()
        stream = apple_lzbitmap(data)
        try:
            got = lzbitmap.decode(stream, size)
        except lzbitmap.LzbitmapError as exc:
            got = str(exc)
        c.add("LZBITMAP", "written by macOS, read by Strata", got == data,
              "%d bytes: %s; %s" % (
                  size, got if isinstance(got, str) else "other bytes",
                  stream[:300].hex()))
    print("LZBITMAP of 300 bytes of this script, twice, and 99 zeros:",
          apple_lzbitmap(text[:300] * 2 + bytes(99)).hex())


def clone(a, b):
    _done(libc.clonefile(_path(a), _path(b), 0), b)


def exchange(a, b):
    _done(libc.renamex_np(_path(a), _path(b), 2), a)


def punch(path, at, length):
    with open(path, "r+b") as fh:
        fcntl.fcntl(fh.fileno(), 99, struct.pack("=IIqq", 0, 0, at, length))


# -- the disks ---------------------------------------------------------------

class Attached:
    def __init__(self, path, *how):
        got = plistlib.loads(run("hdiutil", "attach", "-plist", "-owners",
                                 "on", *how, path))
        rows = got["system-entities"]
        self.whole = min((e["dev-entry"] for e in rows), key=len)
        # An APFS container is a second disk, made up from the first.
        self.mounts = {e["mount-point"]: e["dev-entry"] for e in rows
                       if e.get("mount-point")}
        self.container = next((
            e["dev-entry"] for e in rows if e.get("content-hint") ==
            "EF57347C-0000-11AA-AA11-00306543ECAC"), None)

    def detach(self):
        for n in range(8):
            try:
                run("hdiutil", "detach", self.whole)
                return
            except RuntimeError as exc:
                last = exc
                time.sleep(1 + n)
        print("detached by force: %s" % last)
        run("hdiutil", "detach", "-force", self.whole)


NAMES = ["plain.txt", "UPPER and lower.TXT", "caf\u00e9 (one character)",
         "cafe\u0301 (two)", "\u65e5\u672c\u8a9e.txt", "\U0001f600 face",
         "with/slash".replace("/", ":"), "a" * 255, ".hidden", "tab\there",
         "\ud55c\uae00", "trailing space ", "new\nline"]


def fill(root, seed, apfs):
    """Write files of every shape below `root`."""
    rng = random.Random(seed)

    def path(*parts):
        p = os.path.join(root, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        return p

    def write(name, data):
        with open(path(name), "wb") as fh:
            fh.write(data)
        return path(name)

    def attempt(what, call):
        try:
            call()
        except (OSError, RuntimeError) as exc:
            print("not made here: %s (%s)" % (what, exc))

    for i, name in enumerate(NAMES):
        attempt("name %r" % name, lambda: write(
            "names/" + name, b"%d %s" % (i, os.fsencode(name))))
    for size in (0, 1, 511, 4095, 4096, 4097, 70000, 3 * MIB + 5):
        write("sizes/%d" % size, rng.randbytes(size))
    deep = "deep" + "/d" * 40
    write(deep + "/end", b"the end")

    # Files that grow in turn, so that each lies in many pieces.
    handles = [open(path("pieces/%d" % i), "wb") for i in range(6)]
    for _ in range(60):
        for fh in handles:
            fh.write(rng.randbytes(4096 * rng.randrange(1, 4)))
            fh.flush()
            os.fsync(fh.fileno())
    for fh in handles:
        fh.close()

    # Holes: in front, in the middle and at the end.
    with open(path("holes/sparse"), "wb") as fh:
        for at in (5 * MIB, 9 * MIB + 100):
            fh.seek(at)
            fh.write(rng.randbytes(10000))
        fh.truncate(12 * MIB)
    write("holes/grown", rng.randbytes(5000))
    os.truncate(path("holes/grown"), 300000)
    write("holes/cut", rng.randbytes(300000))
    os.truncate(path("holes/cut"), 5000)
    write("holes/cut and grown", rng.randbytes(300000))
    os.truncate(path("holes/cut and grown"), 5000)
    os.truncate(path("holes/cut and grown"), 200000)
    write("holes/punched", rng.randbytes(MIB))
    attempt("a punched hole", lambda: punch(
        path("holes/punched"), 65536 * 4, 65536 * 5))

    # Links.
    write("links/first", b"three names")
    os.link(path("links/first"), path("links/second"))
    os.link(path("links/first"), path("links/elsewhere/third"))
    os.symlink("first", path("links/relative"))
    os.symlink("/no/such/place", path("links/broken"))
    os.symlink("x" * 900, path("links/long"))
    write("links/gone", b"one of two names was removed")
    os.link(path("links/gone"), path("links/left"))
    os.unlink(path("links/gone"))

    # Extended attributes, small enough to be kept inline and not.
    f = write("xattrs/file", b"has attributes")
    for size in (0, 5, 128, 3800, 3804, 3805, 5000, 100000):
        attempt("an attribute of %d bytes" % size, lambda: set_xattr(
            f, "nz.test.%d" % size, rng.randbytes(size)))
    set_xattr(f, "com.apple.quarantine", b"0083;5991b778;Safari;")
    g = write("xattrs/forks", b"data fork")
    for name, size in (("forks", 700), ("large fork", 400000)):
        write("xattrs/" + name, b"data fork")
        set_xattr(path("xattrs/" + name), "com.apple.ResourceFork",
                  rng.randbytes(size))
    set_xattr(g, "com.apple.FinderInfo", b"TEXTttxt" + bytes(24))
    os.symlink("file", path("xattrs/link"))
    set_xattr(path("xattrs/link"), "nz.test.link", b"on a link")
    os.makedirs(path("xattrs/folder/in"))
    set_xattr(path("xattrs/folder"), "nz.test.folder", b"on a folder")

    # Compressed as macOS does it.
    source = tempfile.mkdtemp()
    for name, data in (
            ("small", b"text " * 50), ("text", b"some more text. " * 20000),
            ("mixed", b"".join(rng.randbytes(9000) + b"z" * 90000
                               for _ in range(12))),
            ("noise", rng.randbytes(200000)), ("empty", b"")):
        with open(os.path.join(source, name), "wb") as fh:
            fh.write(data)
    attempt("compressed files", lambda: run(
        "ditto", "--hfsCompression", source, path("compressed")))
    shutil.rmtree(source)
    long = b"".join(rng.randbytes(900) + b"text %d " % n * 2000
                    for n in range(9))
    for name, kind, data in (("held in the attribute", 13, b"words " * 900),
                             ("one block", 14, long[:60000]),
                             ("blocks", 14, long)):
        write("lzbitmap/other", b"")
        attempt("LZBITMAP, " + name, lambda: lzbitmap_file(
            path("lzbitmap/" + name), kind, data))

    # Modes, owners, flags, times.
    for mode in (0o000, 0o600, 0o755, 0o4755, 0o1777):
        os.chmod(write("modes/%04o" % mode, b"m"), mode)
    os.chown(write("modes/owned", b"o"), 501, 20)
    os.chown(write("modes/large ids", b"o"), 4000000000, 3999999999)
    os.chflags(write("modes/hidden", b"h"), stat.UF_HIDDEN)
    os.mkfifo(path("modes/fifo"))
    for name, when in (("1970", 0), ("1999", 915148800.123456),
                       ("2038", 2147483648 + 77), ("2100", 4102444800.5)):
        os.utime(write("times/" + name, b"t"), (when, when + 1))
    attempt("a time before 1970", lambda: os.utime(
        write("times/1960", b"t"), (-315619200, -315619200)))

    # Many names in one folder, some of them gone again, some renamed.
    for i in range(1500):
        write("many/file %04d" % i, b"%d" % i)
    for i in range(0, 1500, 3):
        os.unlink(path("many/file %04d" % i))
    for i in range(1, 1500, 30):
        os.rename(path("many/file %04d" % i), path("many/was %d" % i))
    write("changed", rng.randbytes(50000))
    with open(path("changed"), "r+b") as fh:
        fh.seek(20000)
        fh.write(rng.randbytes(9000))

    if apfs:
        a = write("clones/a", rng.randbytes(300000))
        clone(a, path("clones/a, the same"))
        clone(a, path("clones/a, changed"))
        with open(path("clones/a, changed"), "r+b") as fh:
            fh.seek(100000)
            fh.write(rng.randbytes(50000))
        clone(a, path("clones/a, longer"))
        with open(path("clones/a, longer"), "ab") as fh:
            fh.write(rng.randbytes(70000))
        b = write("clones/b", rng.randbytes(90000))
        clone(b, path("clones/b, original gone"))
        os.unlink(b)
        c = write("clones/c", rng.randbytes(90000))
        clone(c, path("clones/c, original changed"))
        with open(c, "r+b") as fh:
            fh.write(rng.randbytes(9000))
        clone(path("xattrs"), path("clones/folder"))
        write("exchange/one", b"1" * 10000)
        write("exchange/two", rng.randbytes(20000))
        attempt("exchanged names", lambda: exchange(
            path("exchange/one"), path("exchange/two")))


# -- what macOS reads --------------------------------------------------------

def digest(fh):
    got = hashlib.sha256()
    for data in iter(lambda: fh.read(MIB), b""):
        got.update(data)
    return got.hexdigest()


def listing(root):
    out = {}
    for base, folders, files in os.walk(root):
        for name in folders + files:
            full = os.path.join(base, name)
            st = os.lstat(full)
            row = {"st": st, "xattrs": xattrs(full)}
            if stat.S_ISLNK(st.st_mode):
                row["target"] = os.fsencode(os.readlink(full))
            elif stat.S_ISREG(st.st_mode):
                with open(full, "rb") as fh:
                    row["sha256"] = digest(fh)
            out["/" + os.path.relpath(full, root)] = row
    return out


# -- what Strata reads -------------------------------------------------------

PRIVATE = ("\0\0\0\0HFS+ Private Data", ".HFS+ Private Directory Data\r",
           ".journal", ".journal_info_block")
OWN_XATTRS = {"com.apple.fs.symlink", "com.apple.decmpfs",
              "com.apple.system.Security"}


def walk(fs, node=None, path="/", depth=0):
    for e in fs.listdir(fs.root_node if node is None else node, path):
        if path == "/" and e["name"] in PRIVATE or e.get("deleted") \
                or e.get("made"):
            continue
        yield path.rstrip("/") + "/" + e["name"], e
        if e["is_dir"] and depth < 100:
            for x in walk(fs, e.get("oid") or e.get("cnid"),
                          path.rstrip("/") + "/" + e["name"], depth + 1):
                yield x


def delete(root):
    """Files written, given time to reach the disk, and deleted. Returns
    {path: digest} of those."""
    os.makedirs(os.path.join(root, "gone/folder"))
    rng, out = random.Random(9), {}
    for i in range(40):
        name = "gone/%sfile %d" % ("folder/" if i % 2 else "", i)
        data = rng.randbytes(rng.randrange(1, 60000))
        with open(os.path.join(root, name), "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        out["/" + name] = hashlib.sha256(data).hexdigest()
    run("sync")
    time.sleep(8)
    for name in out:
        if "folder" not in name:
            os.unlink(root + name)
    shutil.rmtree(os.path.join(root, "gone/folder"))
    run("sync")
    return out


def compare_deleted(c, area, fs, gone, hfs):
    found = {e["path"]: e for e in filesearch.collect(fs, fs.root_node)
             if e.get("deleted")}
    print("%s: %d deleted files and folders are listed" % (area, len(found)))
    for path, digest_was in gone.items():
        e = found.get(path)
        c.add(area, "deleted files listed", e is not None, repr(path))
        if e is None:
            continue
        text = fs.stat(e)["recovery"]
        try:
            same = hashlib.sha256(fs.read_file(e)).hexdigest() == digest_was
        except ValueError as exc:
            c.add(area, "deleted files refused with a reason", True)
            print("%s: %r is refused: %s" % (area, path, exc))
            continue
        c.add(area, "deleted files' contents, or that they are replaced",
              same or ("have been given to something else" if hfs
                       else "blocks are in use now") in text,
              "%r %s" % (path, text))


def moment(ns, seconds):
    t = datetime.datetime(1970, 1, 1) + datetime.timedelta(
        microseconds=ns // 1000)
    return (t.replace(microsecond=0) if seconds else t).isoformat() + "Z"


PASSWORD = "a password for the test"


def key_records(fs):
    """The small fields of the records an encrypted APFS volume keeps its
    keys in, which Apple does not describe: how a key made from the password
    alone differs from one tied to a Mac's chip has to be read off them."""
    if not hasattr(fs, "keybag_users"):
        return
    def items(blob, path=""):
        for tag, val in apfskeys._der(blob):
            at = "%s/%x" % (path, tag)
            if tag in (0x30, 0xA3):
                yield from items(val, at)
            else:
                yield at, val
    ident = bytes.fromhex(fs.c.nx["uuid"])
    bag = apfskeys.read_keybag(fs.source, fs.block_size,
                               *fs.c.nx["keylocker"][:2], ident,
                               apfskeys.KEYBAG_CONTAINER)
    own = [e for e in bag if e.uuid.bytes == bytes.fromhex(fs.uuid)]
    at = struct.unpack_from("<QQ", [e for e in own if e.tag == 3][0].data)
    keys = apfskeys.read_keybag(fs.source, fs.block_size, *at,
                                bytes.fromhex(fs.uuid),
                                apfskeys.KEYBAG_VOLUME)
    for kind, some in (("volume", [e for e in own if e.tag == 2]),
                       ("user", [e for e in keys if e.tag == 3])):
        for e in some:
            yield "%s %s" % (kind, " ".join(
                "%s:%d:%s" % (path, len(val), val[:24].hex())
                for path, val in items(e.data)))


def opened(img, layout, part):
    fs = open_fs(volume.region(img, layout, part))
    if getattr(fs, "encrypted", False):
        got = fs.unlock(PASSWORD)
        if not got["unlocked"]:
            raise RuntimeError("not unlocked: %s" % got["reason"])
        for line in key_records(fs):
            print("key record:", line, flush=True)
    return fs


def compare(c, area, img, layout, part, truth, hfs, ignore=()):
    at = part["offset"]
    fs = opened(img, layout, part)
    found = {}
    for path, e in walk(fs):
        if ignore and path.startswith(ignore):
            continue
        c.add(area, "each path once", path not in found, repr(path))
        found[path] = e
    for path in sorted(set(truth) - set(found)):
        c.add(area, "paths macOS lists", False, repr(path))
    for path in sorted(set(found) - set(truth)):
        c.add(area, "no other paths", False, repr(path))
    for path in sorted(set(found) & set(truth)):
        one(c, area, img, layout, at, fs, path, found[path], truth[path], hfs)
    info = fs.info()
    odd = [f for f in info.get("findings", ()) if "case-sensitive" not in f]
    c.add(area, "nothing reported wrong", not odd, "; ".join(odd))
    c.add(area, "not called damaged", not info["damage"],
          "; ".join(info["damage"]))
    if not hfs:
        files = sum(not stat.S_ISDIR(r["st"].st_mode)
                    and not stat.S_ISLNK(r["st"].st_mode) for r in
                    truth.values())
        print("%s: %s files and %s folders counted by the volume; %d files "
              "listed" % (area, info["files"], info["directories"], files))


def one(c, area, img, layout, at, fs, path, e, row, hfs):
    st, name = row["st"], repr(path)
    c.add(area, "paths macOS lists", True)
    c.add(area, "folders", e["is_dir"] == stat.S_ISDIR(st.st_mode), name)
    if stat.S_ISREG(st.st_mode):
        c.add(area, "sizes", e["size"] == st.st_size,
              "%s: %s, not %d" % (name, e["size"], st.st_size))
    info = fs.stat(e)
    mode = info.get("mode", e.get("mode"))
    mode = int(mode, 8) if isinstance(mode, str) else mode
    if mode is None:
        c.add(area, "modes and owners", False, "%s: none given" % name)
    else:
        got = (mode, info.get("uid", e.get("uid")),
               info.get("gid", e.get("gid")))
        c.add(area, "modes and owners",
              got == (st.st_mode, st.st_uid, st.st_gid), "%s: %s, not %s" % (
                  name, got, (oct(st.st_mode), st.st_uid, st.st_gid)))
    for key, ns in (("modified", st.st_mtime_ns),
                    ("changed" if not hfs else "attr_modified",
                     st.st_ctime_ns), ("accessed", st.st_atime_ns),
                    ("created", round(st.st_birthtime * 1e6) * 1000)):
        want = moment(ns, hfs)
        # The birth time comes as a floating point number: to 1 microsecond.
        near = key == "created" and not hfs and e.get(key) in (
            moment(ns - 1000, hfs), moment(ns + 1000, hfs),
            want[:-1] + ".000000Z")
        if want.startswith("1970-01-01T00:00:00") and (
                e.get(key) is None or hfs and e[key] < want):
            # A time of zero is none to Strata. On HFS+, macOS gives any time
            # before 1970 as 1970; Strata, what the volume holds.
            c.add(area, "times that macOS gives as 1970", True)
            continue
        c.add(area, "times", e.get(key) == want or near,
              "%s, %s: %s, not %s" % (name, key, e.get(key), want))
    if stat.S_ISLNK(st.st_mode):
        c.add(area, "links known as links", e.get("type") == "symlink", name)
        c.add(area, "targets of links", target(fs, e, info) == row["target"],
              "%s: %r" % (name, target(fs, e, info)))
    if "sha256" in row:
        content(c, area, img, layout, at, fs, name, e, info, row, st)
    want = dict(row["xattrs"])
    if hfs:
        want.pop("com.apple.FinderInfo", None)
        fork = want.pop("com.apple.ResourceFork", b"")
        c.add(area, "resource forks", fs.read_file(e, stream="rsrc") == fork
              if fork else not e.get("resource_size")
              or bool(e.get("compression")), name)
    got = {x["name"]: x for x in info.get("xattrs") or []}
    for key in set(got) - set(want) - OWN_XATTRS:
        if not (key == "com.apple.ResourceFork" and e.get("compression")):
            c.add(area, "extended attributes", False,
                  "%s has %s, which macOS does not list" % (name, key))
    for key, value in want.items():
        x = got.get(key)
        c.add(area, "extended attributes",
              x is not None and x.get("size") == len(value)
              and (x.get("value") is None
                   or base64.b64decode(x["value"]) == value),
              "%s, %s of %d bytes: %s" % (name, key, len(value), x and {
                  k: str(v)[:60] for k, v in x.items()}))


def target(fs, e, info):
    for x in info.get("xattrs") or []:
        if x["name"] == "com.apple.fs.symlink" and x.get("value"):
            return base64.b64decode(x["value"]).rstrip(b"\0")
    return fs.read_file(e)


def content(c, area, img, layout, at, fs, name, e, info, row, st):
    data = fs.read_file(e)
    c.add(area, "contents", hashlib.sha256(data).hexdigest() == row["sha256"],
          "%s: %d bytes read of %d" % (name, len(data), st.st_size))
    rng = random.Random(name)
    good = True
    for _ in range(4):
        a = rng.randrange(st.st_size + 1)
        n = rng.randrange(1, 100000)
        good &= fs.read_range(e, a, n) == data[a:a + n]
    c.add(area, "contents read in ranges", good, name)
    if e.get("compression") or not st.st_size \
            or getattr(fs, "encrypted", False):
        return
    out = bytearray()
    for r in volume.place_runs(layout, at, info.get("runs") or []):
        n = r.get("used", r["length"])
        out += bytes(n) if r.get("sparse") else img.read_at(r["absolute"], n)
    out += bytes(max(0, st.st_size - len(out)))
    c.add(area, "contents from the places given",
          hashlib.sha256(bytes(out[:st.st_size])).hexdigest()
          == row["sha256"], name)


# -- the run -----------------------------------------------------------------

def one_disk(c, tmp, keep, title, kind, layout_name="GPTSPUD", more=()):
    """`more`: further volumes in the container, as (name, kind) or (name,
    kind, True) for an encrypted one. It takes 512 MB for each. Files are
    deleted on the encrypted one, or else on the first."""
    locked = [m[0] for m in more if len(m) > 2]
    emptied = (locked or [title])[0]
    hfs = "HFS" in kind
    image = os.path.join(tmp, title.replace(" ", "-") + ".sparseimage")
    run("hdiutil", "create", "-size", "2g" if more else "160m", "-fs", kind,
        "-volname", title, "-layout", layout_name, "-type", "SPARSE", image)
    disk = Attached(image)
    try:
        roots = [(title, next(iter(disk.mounts)))]
        for name, how in (m[:2] for m in more):
            container = run("diskutil", "info", "-plist", roots[0][1])
            container = plistlib.loads(container)[
                "APFSContainerReference"]
            run("diskutil", "apfs", "addVolume", container, how, name,
                *(["-passphrase", PASSWORD] if name in locked else []))
            roots.append((name, "/Volumes/" + name))
        for n, (_name, root) in enumerate(roots):
            run("mdutil", "-i", "off", root)
            fill(root, n + 1, not hfs)
        run("sync")
        gone = delete(dict(roots)[emptied])
    finally:
        disk.detach()
    disk = Attached(image, "-readonly")
    raw = os.path.join(tmp, "raw")
    try:
        truths = []
        for name, root in roots:
            if name in locked:
                info = plistlib.loads(run("diskutil", "apfs", "list",
                                          "-plist"))
                run("diskutil", "apfs", "unlockVolume", [
                    v["DeviceIdentifier"] for k in info["Containers"]
                    for v in k["Volumes"] if v["Name"] == name][0],
                    "-passphrase", PASSWORD)
            got = plistlib.loads(run("diskutil", "info", "-plist", root))
            truths.append((name, listing(root), got))
        # Block for block, from the disk the image is attached as.
        run("dd", "if=" + disk.whole.replace("/dev/disk", "/dev/rdisk"),
            "of=" + raw, "bs=1m")
    finally:
        disk.detach()
    img = ewf.open_image(raw)
    layout = volume.scan(img)
    for name, truth, got in truths:
        part = [p for p in layout["partitions"] if p.get("detected")
                and name in (p.get("label"), p.get("name"))]
        area = "%s (%s)" % (name, got.get("FilesystemUserVisibleName")
                            or kind)
        c.add(area, "the volume is listed", len(part) == 1,
              str([(p["slot"], p.get("label")) for p in
                   layout["partitions"]]))
        if part:
            compare(c, area, img, layout, part[0], truth, hfs)
            if part[0]["label"] == emptied or hfs:
                compare_deleted(c, area, opened(img, layout, part[0]),
                                gone, hfs)
    img.close()
    if keep:
        shutil.copy(raw, os.path.join(keep, title + ".raw"))
    os.unlink(raw)


def settle(fh):
    """What macOS does for a program that wants its data to be safe: the
    changes are then in the journal, and in their places only later."""
    fcntl.fcntl(fh.fileno(), 51)                    # F_FULLFSYNC


def in_use(c, tmp, keep, title, kind):
    """Copies of a disk while macOS writes to it. Strata reads each; macOS
    then mounts it, which replays the journal, and says what it holds."""
    image = os.path.join(tmp, "use.dmg")
    run("hdiutil", "create", "-size", "120m", "-fs", kind, "-volname", title,
        "-layout", "GPTSPUD", "-type", "UDIF", image)
    disk = Attached(image, "-nobrowse")
    copies = []
    try:
        root = next(iter(disk.mounts))
        run("mdutil", "-i", "off", root)
        rng = random.Random(77)
        for n in range(6):
            folder = os.path.join(root, "round %d" % n)
            os.makedirs(folder + "/below")
            for i in range(60):
                with open("%s/%sfile %d" % (folder, "below/" if i % 3 else "",
                                            i), "wb") as fh:
                    fh.write(rng.randbytes(rng.randrange(0, 9000)))
                    if not i % 20:
                        settle(fh)
            if n:
                last = os.path.join(root, "round %d" % (n - 1))
                for i in range(0, 60, 3):
                    os.unlink("%s/file %d" % (last, i))
                os.rename(last + "/below", last + "/renamed")
                set_xattr(last, "com.example.round", b"%d" % n * 30)
            with open(os.path.join(root, "last %d" % n), "wb") as fh:
                fh.write(b"%d" % n * 5000)
                settle(fh)
            copies.append(os.path.join(tmp, "use-%d.dmg" % n))
            shutil.copyfile(image, copies[-1])
            time.sleep(n % 3)
    finally:
        disk.detach()
    area, waited, before = title + " (copied in use)", 0, 0
    system = ("/.fseventsd", "/.Trashes", "/.Spotlight-V100", "/.DS_Store",
              "/.TemporaryItems")
    for copy in copies:
        img = ewf.open_image(copy)
        layout = volume.scan(img)
        part = [p for p in layout["partitions"] if "HFS" in
                (p.get("detected") or "")][0]
        fs = opened(img, layout, part)
        print("%s: %s; %s" % (area, fs.replayed, part.get("note")))
        # What was seen before Strata replayed journals.
        fs.journal_place = lambda: (0, 0)
        fs.__init__(fs.disk)
        try:
            plain = {p for p, _e in walk(fs)}
        except (ValueError, struct.error):
            plain = set()
        del fs.journal_place
        fs.__init__(fs.disk)
        if fs.replayed:
            waited += 1
            c.add(area, "journals replayed whole", bool(
                fs.replayed["blocks"]) and not fs.replayed["damaged"],
                str(fs.replayed))
            before += len(plain ^ {p for p, _e in walk(fs)})
        theirs = copy + ".mounted.dmg"
        shutil.copyfile(copy, theirs)
        Attached(theirs, "-nobrowse", "-noverify").detach()
        disk = Attached(theirs, "-readonly", "-nobrowse", "-noverify")
        try:
            truth = {p: r for p, r in listing(next(iter(disk.mounts))).items()
                     if not p.startswith(system)}
        finally:
            disk.detach()
        compare(c, area, img, layout, part, truth, True, system)
        img.close()
        if keep:
            shutil.copy(copy, keep)
        os.unlink(theirs)
        os.unlink(copy)
    os.unlink(image)
    print("%s: %d of %d copies had changes waiting; without the journal %d "
          "paths would be wrong" % (area, waited, len(copies), before))
    c.add(area, "copies with changes waiting in the journal", waited > 0)


def report(c):
    out = ["# macOS volumes: comparison results", "",
           "`tests/crosscheck_macos.py`; macOS %s."
           % run("sw_vers", "-productVersion").decode().strip(), "",
           "| Volume | Compared | Agree | Differ |", "|---|---|---|---|"]
    for (area, what), (good, bad, _d) in sorted(c.rows.items()):
        out.append("| %s | %s | %d | %d |" % (area, what, good, bad))
    if c.failed:
        out += ["", "## Differences", ""]
        for (area, what), row in sorted(c.rows.items()):
            out += ["- %s, %s: %s" % (area, what, d) for d in row[2][:SHOWN]]
    return "\n".join(out) + "\n"


def main():
    global libc
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results")
    ap.add_argument("--keep")
    args = ap.parse_args()
    if sys.platform != "darwin" or os.geteuid():
        sys.exit("Run this on a Mac, with sudo.")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.getxattr.restype = libc.listxattr.restype = ctypes.c_ssize_t
    libc.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                              ctypes.c_void_p, ctypes.c_size_t,
                              ctypes.c_uint32, ctypes.c_int]
    libc.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                              ctypes.c_char_p, ctypes.c_size_t,
                              ctypes.c_uint32, ctypes.c_int]
    libc.listxattr.argtypes = [ctypes.c_char_p, ctypes.c_void_p,
                               ctypes.c_size_t, ctypes.c_int]
    if args.keep:
        os.makedirs(args.keep, exist_ok=True)
    c = Check()
    tmp = tempfile.mkdtemp(prefix="strata-macos-")
    try:
        try:
            lzbitmap_streams(c)
        except (OSError, AttributeError, RuntimeError) as exc:
            c.add("LZBITMAP", "compared", False, str(exc))
        for job in (("Mac first", "APFS", "GPTSPUD",
                     (("Mac second", "APFS"),
                      ("Mac third", "Case-sensitive APFS"))),
                    ("Mac open", "APFS", "GPTSPUD",
                     (("Mac secret", "APFS", True),)),
                    ("Mac case", "Case-sensitive APFS"),
                    ("Mac plus", "HFS+J"),
                    ("Mac plus case", "Case-sensitive Journaled HFS+")):
            try:
                one_disk(c, tmp, args.keep, *job)
            except RuntimeError as exc:
                c.add(job[0], "made and read", False, str(exc))
        for title, kind in (("Mac busy", "HFS+J"),
                            ("Mac busy case", "Case-sensitive Journaled HFS+")
                            ):
            try:
                in_use(c, tmp, args.keep, title, kind)
            except RuntimeError as exc:
                c.add(title, "made and read", False, str(exc))
    finally:
        shutil.rmtree(tmp, True)
    text = report(c)
    print(text)
    if args.results:
        with open(args.results, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
