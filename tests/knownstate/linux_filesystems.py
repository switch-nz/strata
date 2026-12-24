#!/usr/bin/env python3
"""Writes known files, links, timestamps and deletions to ext4, ext3, ext2,
XFS and Btrfs volumes, and makes LUKS volumes with known passphrases, using
Linux's own tools; records what Linux itself reports about them. The output
is the sample for tests/crosscheck_knownlinux.py.

Run as root, ONLY on a throwaway Linux virtual machine, with e2fsprogs,
xfsprogs, btrfs-progs, cryptsetup, acl and attr installed:

    python3 linux_filesystems.py OUT [--more | --crashed | --folders]

It works on image files under OUT through loop devices and touches no disk
of the machine. For each volume, in order:

  1. The image is filled with a stale pattern before it is formatted, so
     blocks a file never wrote hold something other than zeros.
  2. The files are written. Each one's content is made from a random marker.
  3. The volume is unmounted and mounted read-only, and every file about to
     be deleted is recorded: content hash, times, inode, and which blocks it
     is in (FIEMAP).
  4. Some are deleted, new files are written, and the rest are deleted.
  5. The volume is unmounted, mounted read-only again and every file left is
     recorded. Reading cannot change the volume after this.
  6. It is unmounted and hashed.

One more ext4 volume is stopped as if power was lost, with its last changes
only in the journal.

--more makes a second set instead: XFS version 4 and with other block sizes,
Btrfs with every block kept twice, small tree blocks and compression, many
deletions from a large folder, and an XFS and a Btrfs volume stopped as if
power was lost.

Nothing is sent anywhere.
"""

import base64
import ctypes
import fcntl
import hashlib
import json
import os
import random
import re
import socket
import stat
import struct
import subprocess
import sys
import time

MB = 1 << 20
libc = ctypes.CDLL(None, use_errno=True)


def run(*args, data=None):
    p = subprocess.run(args, input=data, capture_output=True)
    if p.returncode:
        raise SystemExit("%s failed: %s" % (args, p.stderr.decode()))
    return p.stdout.decode()


# --- what Linux says about a file ---------------------------------------------

def statx(path):
    """statx(2) without following links: birth time and nanoseconds."""
    buf = ctypes.create_string_buffer(256)
    if libc.statx(-100, os.fsencode(path), 0x100, 0xFFF, buf) != 0:
        raise OSError(ctypes.get_errno(), "statx", path)
    r = buf.raw
    mask, _bs, _attr, nlink, uid, gid, mode = struct.unpack_from(
        "<IIQIIIH", r, 0)
    ino, size, blocks, _ = struct.unpack_from("<QQQQ", r, 32)

    def when(at):
        s, ns = struct.unpack_from("<qI", r, at)
        return [s, ns]
    out = {"inode": ino, "size": size, "mode": mode, "uid": uid, "gid": gid,
           "links": nlink, "sectors": blocks, "accessed": when(64),
           "created": when(80) if mask & 0x800 else None,
           "changed": when(96), "modified": when(112)}
    if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        out["rdev"] = list(struct.unpack_from("<II", r, 128))
    return out


def extents(path):
    """FIEMAP: [logical, physical, length, flags] in bytes, volume-relative."""
    out, start = [], 0
    with open(path, "rb") as fh:
        while True:
            head = struct.pack("<QQIIII", start, (1 << 64) - 1 - start,
                               1, 0, 256, 0)
            b = bytearray(head + bytes(256 * 56))
            fcntl.ioctl(fh, 0xC020660B, b)
            n = struct.unpack_from("<I", b, 20)[0]
            for i in range(n):
                lo, ph, ln, _, _, fl = struct.unpack_from(
                    "<QQQQQI", b, 32 + i * 56)
                out.append([lo, ph, ln, fl])
            if not n or out[-1][3] & 1:
                return out
            start = out[-1][0] + out[-1][2]


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(MB), b""):
            h.update(b)
    return h.hexdigest()


def record(root, path):
    """One file. Paths are hex as well as text: a Linux name is bytes."""
    rel = b"/" + os.path.relpath(path, root)
    t = {"path": rel.decode("utf-8", "replace"), "path_hex": rel.hex()}
    t.update(statx(path))
    kind = stat.S_IFMT(t["mode"])
    t["type"] = {stat.S_IFREG: "file", stat.S_IFDIR: "dir",
                 stat.S_IFLNK: "symlink", stat.S_IFCHR: "chardev",
                 stat.S_IFBLK: "blockdev", stat.S_IFIFO: "fifo",
                 stat.S_IFSOCK: "socket"}[kind]
    if t["type"] == "symlink":
        t["target_hex"] = os.readlink(path).hex()
    if t["type"] == "file":
        t["sha256"] = sha(path)
        t["extents"] = extents(path)
    if t["type"] in ("file", "dir"):
        t["xattrs"] = {
            n: base64.b64encode(os.getxattr(path, n)).decode()
            for n in os.listxattr(path)}
    return t


def record_all(root):
    root, out = os.fsencode(root), []
    for top, dirs, files in os.walk(root):
        for n in sorted(dirs + files):
            out.append(record(root, os.path.join(top, n)))
    return out


# --- content ------------------------------------------------------------------

class Maker:
    def __init__(self, marker, root):
        self.marker, self.root = marker, os.fsencode(root)

    def p(self, name):
        return os.path.join(
            self.root, name if isinstance(name, bytes) else name.encode())

    def data(self, name, size, at=0):
        """`size` bytes that name the file and the place in it."""
        tag = hashlib.sha256(self.marker.encode() + (
            name if isinstance(name, bytes) else name.encode())).hexdigest()
        out = b"".join(b"%s %s %010d\n" % (self.marker.encode(),
                                           tag[:24].encode(), i)
                       for i in range(at // 53, (at + size) // 53 + 1))
        return out[at % 53:at % 53 + size]

    def write(self, name, size, sync=False):
        with open(self.p(name), "wb") as fh:
            fh.write(self.data(name, size))
            if sync:
                fh.flush()
                os.fsync(fh.fileno())

    def write_at(self, name, spans, size=None):
        """Only these (offset, length) are written; the rest is a hole."""
        open(self.p(name), "ab").close()   # made if missing, never emptied
        with open(self.p(name), "r+b", buffering=0) as fh:
            fd = fh.fileno()
            for o, n in spans:
                os.pwrite(fd, self.data(name, n, o), o)
                os.fdatasync(fd)
            if size is not None:
                os.ftruncate(fd, size)


TIMES = {            # name -> seconds; .5 s and odd nanoseconds are added
    "1901-12-13": -2147483648, "1965-03-04": -152150400,
    "1969-12-31": -1, "1970-01-01": 0, "2001-09-09": 1000000000,
    "2038-01-19": 2147483647, "2038-01-20": 2147483648 + 86400,
    "2106-02-08": 4294967296 + 86400, "2300-01-01": 10413792000,
}


def populate(m, small, spread):
    """The live files. `small` leaves out what a small volume cannot hold;
    `spread` is the volume's block size."""
    B = spread
    for d in ("sizes", "names", "times", "links", "sparse", "special",
              "attributes", "owners", "deep", "many", "gone", "gone/folder"):
        os.mkdir(m.p(d))
    for n in (0, 1, 59, 60, 61, 100, 160, 1000, B - 1, B, B + 1, 12 * B,
              12 * B + 1, 100000, (3 if small else 9) * MB + 123):
        m.write("sizes/%d.bin" % n, n)
    # In pieces: two files written a block at a time, in turns.
    for i in range(60):
        for name in ("sizes/turns-a.bin", "sizes/turns-b.bin"):
            m.write_at(name, [(i * B, B)])
    names = ["a", "." + "hidden", "..double", " leading and trailing ",
             "UPPER.TXT", "upper.txt", "n" * 255, "\u00e9" * 127,
             "caf\u00e9-composed.txt", "cafe\u0301-decomposed.txt",
             "\u65e5\u672c\u8a9e\u306e\u540d\u524d.txt",
             "\u05e2\u05d1\u05e8\u05d9\u05ea.txt", "\U0001f9ea test.txt",
             "tab\there", "line\nbreak", "back\\slash", "quote\"'`$&;.txt",
             "colon:star*question?.txt", b"latin1-\xe9\xff.txt",
             "te rerenga k\u014drero.txt"]
    for n in names:
        n = n if isinstance(n, bytes) else n.encode()
        m.write(b"names/" + n, 200)
    # Holes at the start, in the middle, at the end, whole, and many.
    m.write_at("sparse/start.bin", [(40 * B, 5000)])
    m.write_at("sparse/middle.bin", [(0, 5000), (300 * B, 5000)])
    m.write_at("sparse/end.bin", [(0, 5000)], 100 * B)
    m.write_at("sparse/whole.bin", [], 1000000)
    m.write_at("sparse/many.bin", [(i * 3 * B, B) for i in range(700)])
    m.write_at("sparse/far.bin", [(0, 100), (2 * (B // 4) * B, 7000),
                                  ((B // 4) ** 2 * B // (1 if B < 4096 else 64)
                                   + 20 * B, 7000)])
    # Links.
    m.write("links/one.txt", 3000)
    os.link(m.p("links/one.txt"), m.p("links/two.txt"))
    os.link(m.p("links/one.txt"), m.p("names/three.txt"))
    for name, to in (("short", "one.txt"), ("dangling", "/no/such/file"),
                     ("folder", "../deep"), ("len59", "x" * 59),
                     ("len60", "y" * 60), ("len900", "z/" * 450),
                     ("unicode", "\u65e5\u672c/\u00e9")):
        os.symlink(to.encode(), m.p("links/" + name))
    # Not files.
    os.mkfifo(m.p("special/fifo"), 0o640)
    os.mknod(m.p("special/chardev"), stat.S_IFCHR | 0o600, os.makedev(1, 3))
    os.mknod(m.p("special/blockdev"), stat.S_IFBLK | 0o660,
             os.makedev(259, 70000))
    s = socket.socket(socket.AF_UNIX)
    here = os.getcwd()
    os.chdir(m.p("special"))
    s.bind("socket")
    os.chdir(here)
    s.close()
    # Owners past 65535 and every permission bit.
    for uid, gid, mode in ((1000, 1000, 0o644), (70000, 90000, 0o4755),
                           (4294967294, 65536, 0o2711), (0, 0, 0o1777),
                           (33, 33, 0), (12, 34, 0o6640)):
        n = "owners/%d-%d-%04o" % (uid, gid, mode)
        m.write(n, 50)
        os.chown(m.p(n), uid, gid)
        os.chmod(m.p(n), mode)
    # Extended attributes, an ACL and a capability.
    m.write("attributes/small.txt", 100)
    os.setxattr(m.p("attributes/small.txt"), "user.known",
                m.marker.encode())
    os.setxattr(m.p("attributes/small.txt"), "user.empty", b"")
    m.write("attributes/large.txt", 100)
    for i in range(3):
        os.setxattr(m.p("attributes/large.txt"), "user.part%d" % i,
                    m.data("xattr%d" % i, 200))
    m.write("attributes/acl.txt", 100)
    run("setfacl", "-m", "u:1000:rw,g:33:r", os.fsdecode(
        m.p("attributes/acl.txt")))
    run("setfacl", "-d", "-m", "u:1000:rwx", os.fsdecode(m.p("attributes")))
    m.write("attributes/cap.bin", 100)
    run("setcap", "cap_net_raw+ep", os.fsdecode(m.p("attributes/cap.bin")))
    # A deep path, and a folder too big for one block.
    at = "deep"
    for i in range(30):
        at += "/level%02d" % i
        os.mkdir(m.p(at))
    m.write(at + "/bottom.txt", 777)
    for i in range(300 if small else 2500):
        m.write("many/entry-%05d-%s" % (i, "abcdefghij"[:i % 11]), i % 70)
    # Times last, as everything above changes them.
    for name, sec in TIMES.items():
        for frac, tag in ((0, ""), (500000000, "-half"), (123456789, "-ns")):
            n = "times/%s%s.txt" % (name, tag)
            m.write(n, 30)
            os.utime(m.p(n), ns=(sec * 10 ** 9 + frac,
                                 sec * 10 ** 9 + frac))


GONE = [("gone/tiny.txt", 40), ("gone/small.txt", 3000),
        ("gone/medium.bin", 100000), ("gone/large.bin", 2 * MB + 77),
        ("gone/folder/inside.txt", 5000), ("gone/folder/inside2.txt", 90000),
        ("gone/late.txt", 7000), ("gone/reused.bin", 400000)]


def delete(m, B, fs):
    """Two rounds of deletions with writes between them. Returns the names
    in the order they went."""
    order = ["gone/tiny.txt", "gone/reused.bin", "gone/large.bin",
             "gone/pieces.bin"]
    for n in order:
        os.unlink(m.p(n))
    os.sync()
    for i in range(6):
        m.write("gone/after-%d.bin" % i, 150000, True)
    late = ["gone/folder/inside.txt", "gone/folder/inside2.txt",
            "gone/folder", "gone/small.txt", "gone/medium.bin",
            "gone/late.txt", "gone/link"]
    for n in late:
        (os.rmdir if n == "gone/folder" else os.unlink)(m.p(n))
    os.rename(m.p("gone/before-rename.txt"), m.p("gone/after-rename.txt"))
    os.truncate(m.p("gone/shortened.bin"), 5000)
    os.sync()
    return order + late


# --- volumes --------------------------------------------------------------------

VOLUMES = [
    # name, MB, mkfs, small, block size, options
    ("ext4", 96, ["mkfs.ext4", "-q", "-b", "4096", "-E",
                  "nodiscard"], False, 4096, "loop"),
    ("ext4-inline", 48, ["mkfs.ext4", "-q", "-b", "1024", "-E", "nodiscard",
                         "-O", "inline_data"], True, 1024, "loop"),
    ("ext3", 48, ["mkfs.ext3", "-q", "-b", "1024", "-E", "nodiscard"],
     True, 1024, "loop"),
    ("ext2", 48, ["mkfs.ext2", "-q", "-b", "1024", "-I", "128", "-E",
                  "nodiscard"], True, 1024, "loop"),
    ("xfs", 300, ["mkfs.xfs", "-q", "-K"], False, 4096, "loop"),
    ("btrfs", 200, ["mkfs.btrfs", "-q", "-K"], False, 4096, "loop"),
]


MORE = [
    ("ext4-more", 96, ["mkfs.ext4", "-q", "-b", "4096", "-E", "nodiscard"],
     False, 4096, "loop"),
    ("xfs-more", 300, ["mkfs.xfs", "-q", "-K"], False, 4096, "loop"),
    ("xfs-v4", 300, ["mkfs.xfs", "-q", "-K", "-m",
                     "crc=0,finobt=0,rmapbt=0,reflink=0"],
     False, 4096, "loop"),
    ("xfs-small", 300, ["mkfs.xfs", "-q", "-K", "-b", "size=1024", "-n",
                        "size=8192", "-m", "bigtime=0"], False, 1024, "loop"),
    ("btrfs-dup", 300, ["mkfs.btrfs", "-q", "-K", "-m", "dup", "-d", "dup",
                        "-n", "4096", "--csum", "xxhash"],
     False, 4096, "loop"),
    ("btrfs-packed", 300, ["mkfs.btrfs", "-q", "-K"], False, 4096,
     "loop,compress-force=zstd"),
]


def stale(path, size, marker):
    line = (b"STALE %s " % marker.encode()).ljust(64, b"~")
    with open(path, "wb") as fh:
        for _ in range(size // MB):
            fh.write(line * (MB // 64))


def make_volume(out, marker, name, mb, mkfs, small, B, opts, more=False):
    img, mnt = os.path.join(out, name + ".img"), "/mnt/" + name
    os.makedirs(mnt, exist_ok=True)
    stale(img, mb * MB, marker)
    label = ("known-" + name)[:12]
    run(*mkfs, "-L", label, img)

    def mount(ro):
        run("mount", "-o", opts + (",ro" if ro else ""), img, mnt)

    mount(False)
    m = Maker(marker, mnt)
    began = time.time_ns()
    if not small or name == "ext4-inline":
        # Preallocated and never written: must read as zeros.
        with open(m.p("prealloc.bin"), "wb") as fh:
            fh.write(m.data("prealloc.bin", 10000))
            fh.flush()
            os.posix_fallocate(fh.fileno(), 0, 300000)
    populate(m, small, B)
    for n, size in GONE:
        m.write(n, size, True)
    for i in range(20):
        m.write_at("gone/pieces.bin", [(i * B, B)])
        m.write_at("gone/between.bin", [(i * B, B)])
    os.symlink("somewhere", m.p("gone/link"))
    m.write("gone/before-rename.txt", 4321)
    m.write("gone/shortened.bin", 200000)
    if name.startswith("btrfs"):
        run("btrfs", "subvolume", "create", mnt + "/subvolume")
        m.write("subvolume/inside.txt", 6000)
        run("btrfs", "subvolume", "snapshot", "-r", mnt + "/subvolume",
            mnt + "/snapshot")
        m.write("subvolume/after-snapshot.txt", 6000)
        for alg in ("zlib", "lzo", "zstd"):
            n = "packed-%s.txt" % alg
            open(m.p(n), "wb").close()
            run("btrfs", "property", "set", mnt + "/" + n, "compression", alg)
            m.write_at(n, [(0, 400000)])
    if name == "xfs" or name == "xfs-more":
        run("cp", "--reflink=always", mnt + "/sizes/100000.bin",
            mnt + "/sizes/reflink.bin")
    run("umount", mnt)
    mount(True)
    before = {t["path"]: t for t in record_all(mnt)}
    run("umount", mnt)
    mount(False)
    start = time.time_ns()
    order = delete(m, B, name)
    if more:
        # From a folder too large to be kept in its inode, and then a whole
        # tree of folders.
        for i in range(3, 2500, 7):
            n = "many/entry-%05d-%s" % (i, "abcdefghij"[:i % 11])
            os.unlink(m.p(n))
            order.append(n)
        for i in range(60):
            m.write("many/later-%d" % i, 100 + i)
        for top, dirs, files in os.walk(m.p("deep"), topdown=False):
            for n in files + dirs:
                at = os.path.join(top, n)
                (os.rmdir if n in dirs else os.unlink)(at)
                order.append(os.fsdecode(os.path.relpath(at, m.root)))
        os.sync()
    end = time.time_ns()
    run("umount", mnt)
    mount(True)
    files = record_all(mnt)
    root = statx(mnt)
    run("umount", mnt)
    gone = []
    for n in order:
        t = dict(before["/" + n])
        t["deleted_between"] = [start, end]
        gone.append(t)
    vol = {"name": name, "image": name + ".img", "label": label,
           "block_size": B, "mkfs": " ".join(mkfs), "sha256": sha(img),
           "written_from": began, "root": root, "files": files,
           "deleted": gone, "before": {
               n: before["/gone/" + n] for n in
               ("before-rename.txt", "shortened.bin")}}
    if name.startswith("ext"):
        dump = subprocess.run(["dumpe2fs", "-h", img], capture_output=True)
        vol["superblock"] = dict(
            [x.strip() for x in line.split(":", 1)]
            for line in dump.stdout.decode("utf-8", "replace").splitlines()
            if ":" in line)
        r = subprocess.run(["e2fsck", "-fn", img], capture_output=True)
        vol["fsck"] = [r.returncode, r.stdout.decode("utf-8", "replace")]
    vol["uuid"] = run("blkid", "-p", "-s", "UUID", "-o", "value", img).strip()
    print(name, len(files), "files,", len(gone), "deleted", flush=True)
    return vol


# With --folders: volumes where small folders change a lot.

FOLDERS = [
    ("xfs-folders", 300, ["mkfs.xfs", "-q", "-K"], 60),
    ("xfs-folders-v4", 300, ["mkfs.xfs", "-q", "-K", "-m",
                             "crc=0,finobt=0,rmapbt=0,reflink=0,bigtime=0,"
                             "inobtcount=0"], 60),
    ("xfs-folders-small", 300, ["mkfs.xfs", "-q", "-K", "-b", "size=1024",
                                "-n", "size=4096"], 60),
    # A log so short that most of what was in it has been written over.
    ("xfs-folders-short", 300, ["mkfs.xfs", "--unsupported", "-q", "-K", "-l",
                                "size=13m"], 500),
]


def make_folders(out, marker, name, size, mkfs, rounds):
    """Files in twelve folders are made, changed, renamed, moved, replaced
    and deleted. Each one that goes is recorded just before."""
    img, mnt = os.path.join(out, name + ".img"), "/mnt/known"
    with open(img, "wb") as fh:
        fh.truncate(size * MB)
    label = "K" + marker[:6]
    run(*(mkfs + ["-L", label, img]))
    os.makedirs(mnt, exist_ok=True)
    run("mount", "-o", "loop", img, mnt)
    rng, m, gone, moved = random.Random(name + marker), Maker(marker, mnt), \
        [], []
    root, here, count, began = os.fsencode(mnt), {}, 0, time.time_ns()
    for i in range(12):
        os.mkdir(m.p("d%02d" % i))
        here["d%02d" % i] = []

    def go(path, act):
        t = record(root, m.p(path))
        start = time.time_ns()
        act(m.p(path))
        t["deleted_between"] = [start, time.time_ns()]
        gone.append(t)

    for r in range(rounds):
        for _ in range(4):                      # new files, or new content
            d = rng.choice(sorted(here))
            if len(here[d]) > 9:
                continue
            count += 1
            n = "%s/%s%d" % (d, rng.choice(["a", "file-", "Bericht \u00fc ",
                                            "long-" + "n" * 30]), count)
            kind = rng.randrange(10)
            if kind == 0:
                os.symlink(b"to/" + n.encode(), m.p(n))
            elif kind == 1:
                os.mkdir(m.p(n))
                for i in range(rng.randrange(4)):
                    m.write("%s/in%d" % (n, i), rng.randrange(9000))
            elif kind == 2 and here[d]:
                old = rng.choice(here[d])
                if os.path.isdir(m.p(old)) or os.path.islink(m.p(old)):
                    continue
                os.link(m.p(old), m.p(n))
            else:
                m.write(n, rng.choice([0, 9, 700, 5000, 70000, 300000]))
                os.chown(m.p(n), rng.randrange(70000), 100)
                os.chmod(m.p(n), rng.choice([0o600, 0o644, 0o755]))
            here[d].append(n)
        os.sync()
        for _ in range(4):
            d = rng.choice(sorted(here))
            if not here[d]:
                continue
            old = here[d].pop(rng.randrange(len(here[d])))
            count, kind = count + 1, rng.randrange(8)
            to = "%s/r%d" % (d if kind == 0 else rng.choice(sorted(here)),
                             count)
            if kind < 2 and not os.path.isdir(m.p(old)):
                moved.append({"path": "/" + old,
                              "inode": os.lstat(m.p(old)).st_ino})
                os.rename(m.p(old), m.p(to))
                here[to[:3]].append(to)
            elif kind == 2 and here[d]:         # one takes another's name
                over = here[d][-1]
                if os.path.isdir(m.p(old)) or os.path.isdir(m.p(over)) or \
                        os.lstat(m.p(old)).st_ino == \
                        os.lstat(m.p(over)).st_ino:
                    here[d].append(old)
                    continue
                moved.append({"path": "/" + old,
                              "inode": os.lstat(m.p(old)).st_ino})
                go(over, lambda p: os.rename(m.p(old), p))
            elif os.path.isdir(m.p(old)):
                for x in sorted(os.listdir(m.p(old))):
                    go(old + "/" + x.decode(), os.unlink)
                go(old, os.rmdir)
            else:
                go(old, os.unlink)
        if r % 3:
            os.sync()
    run("umount", mnt)
    run("mount", "-o", "loop,ro", img, mnt)
    vol = {"name": name, "image": name + ".img", "label": label,
           "block_size": os.statvfs(mnt).f_bsize, "mkfs": " ".join(mkfs),
           "written_from": began, "root": statx(mnt),
           "files": record_all(mnt), "deleted": [], "went": gone,
           "moved": moved}
    run("umount", mnt)
    vol["sha256"] = sha(img)
    vol["uuid"] = run("blkid", "-p", "-s", "UUID", "-o", "value", img).strip()
    print(name, len(vol["files"]), "files,", len(gone), "deleted", flush=True)
    return vol


# With --crashed: volumes that lost power in the middle of a lot of work.
CRASHED = [
    # name, MB, mkfs, options
    ("ext4-busy", 96, ["mkfs.ext4", "-q", "-b", "4096", "-E", "nodiscard"],
     "loop"),
    ("xfs-busy", 300, ["mkfs.xfs", "-q", "-K"], "loop"),
    ("xfs-busy-v4", 300, ["mkfs.xfs", "-q", "-K", "-m",
                          "crc=0,finobt=0,rmapbt=0,reflink=0"], "loop"),
    ("xfs-busy-small", 300, ["mkfs.xfs", "-q", "-K", "-b", "size=1024", "-n",
                             "size=8192", "-m", "bigtime=0", "-i",
                             "nrext64=0"], "loop,logbsize=256k"),
    # A log that is written round more than once.
    ("xfs-wrapped", 300, ["mkfs.xfs", "--unsupported", "-q", "-K", "-l",
                          "size=16m"], "loop"),
    ("btrfs-busy", 300, ["mkfs.btrfs", "-q", "-K"], "loop,commit=300"),
    ("btrfs-busy-packed", 300, ["mkfs.btrfs", "-q", "-K", "-n", "4096"],
     "loop,commit=300,compress-force=zstd"),
]


def busy(m, name, seed, steps, sync):
    """Changes of every kind, chosen by `seed`. `sync` is how many in a
    hundred are followed by making the file or its folder safe."""
    import random
    rnd = random.Random(seed)
    B = 4096

    def files(kind="files"):
        out = []
        for top, dirs, names in os.walk(m.p("work")):
            out += [os.path.relpath(os.path.join(top, n), m.root)
                    for n in (dirs if kind == "dirs" else names)]
        return sorted(out)

    def safe(path):
        fd = os.open(m.p(path), os.O_RDONLY | os.O_NOFOLLOW)
        os.fsync(fd)
        os.close(fd)

    for i in range(steps):
        names = files()
        dirs = files("dirs") or [b"work"]
        what = rnd.randrange(17)
        at = rnd.choice(names) if names else b"work/none"
        folder = rnd.choice(dirs + [b"work"])
        new = folder + b"/%s-%d-%s" % (name.encode(), i, b"n" * rnd.choice(
            (0, 3, 40, 150)))
        plain = os.path.isfile(m.p(at)) and not os.path.islink(m.p(at))
        done = None
        if what < 3:
            m.write(new, rnd.choice((0, 30, 900, 5000, 70000, 400000)))
            done = new
        elif what == 3:
            os.mkdir(m.p(new))
            done = new
        elif what == 4 and names:
            os.unlink(m.p(at))
            done = os.path.dirname(at)
        elif what == 5 and names:
            os.rename(m.p(at), m.p(new))
            done = new
        elif what == 6 and len(names) > 1:
            os.rename(m.p(at), m.p(rnd.choice(names)))
            done = os.path.dirname(at)
        elif what == 7 and names:
            os.link(m.p(at), m.p(new), follow_symlinks=False)
            done = new
        elif what == 8:
            os.symlink(b"to/" + b"x" * rnd.choice((5, 100, 700)), m.p(new))
            done = os.path.dirname(new)
        elif what == 9 and plain:
            os.truncate(m.p(at), rnd.choice((0, 10, 4096, 30000, 123456)))
            done = at
        elif what == 10 and plain:
            m.write_at(at, [(rnd.randrange(60) * B, rnd.choice(
                (100, B, 5 * B))) for _ in range(3)])
            done = at
        elif what == 11 and plain:
            for n in range(rnd.choice((1, 2, 9))):
                os.setxattr(m.p(at), "user.x%d" % rnd.randrange(12),
                            m.data("x%d" % i, rnd.choice((5, 60, 700))))
            done = at
        elif what == 12 and plain and os.listxattr(m.p(at)):
            os.removexattr(m.p(at), rnd.choice(sorted(os.listxattr(m.p(at)))))
            done = at
        elif what == 13 and plain:
            os.chmod(m.p(at), rnd.choice((0o600, 0o755, 0o4711)))
            os.chown(m.p(at), rnd.randrange(70000), rnd.randrange(70000))
            done = at
        elif what == 14 and plain and os.path.getsize(m.p(at)) > 3 * B:
            run("fallocate", "--punch-hole", "--offset", str(B), "--length",
                str(B), os.fsdecode(m.p(at)))
            done = at
        elif what == 15 and plain:
            # Space for a file that is made longer without being written.
            fd = os.open(m.p(at), os.O_RDWR)
            os.posix_fallocate(fd, 0, 200000)
            os.close(fd)
            done = at
        elif what == 16:
            for d in reversed(dirs):
                try:
                    os.rmdir(m.p(d))
                    done = os.path.dirname(d)
                    break
                except OSError:
                    pass
        if done is not None and rnd.randrange(100) < sync and \
                not os.path.islink(m.p(done)):
            safe(done)


def make_busy(out, marker, name, mb, mkfs, opts):
    def before(m):
        os.mkdir(m.p("work"))
        for i in range(700):
            m.write("work/first-%04d-%s" % (i, "abcdefghij"[:i % 11]),
                    i * 37 % 9000)
        for i in range(400):
            for n in ("one", "two"):
                m.write_at("work/%s.bin" % n, [(i * 2 * 4096, 4096)])
        busy(m, "early", 1, 300, 20)

    def after(m):
        busy(m, "late", 2, 900, 25)
        if name == "xfs-wrapped":
            for i in range(6000):
                n = "work/turn-%d" % i
                m.write(n, 100)
                os.rename(m.p(n), m.p(n + "-moved"))
                os.unlink(m.p(n + "-moved"))
            busy(m, "last", 3, 300, 25)
        # Folders with a change that is never made safe.
        busy(m, "lost", 4, 40, 0)

    return make_crashed(out, marker, name.split("-")[0], name, mb,
                        mkfs, opts, before, after)


def make_crashed(out, marker, fs="ext4", name=None, mb=None, mkfs=None,
                 opts="loop", before=None, after=None):
    """A volume that stopped the way it does when power is lost: the last
    changes are in its journal or log and not yet in their places. What
    Linux shows of it, once it has replayed that, is taken from a copy."""
    name, B = name or fs + "-crashed", 1024 if "small" in str(name) else 4096
    mb = mb or (48 if fs == "ext4" else 300)
    img, mnt = os.path.join(out, name + ".img"), "/mnt/" + name
    os.makedirs(mnt, exist_ok=True)
    stale(img, mb * MB, marker)
    run(*mkfs or {"ext4": ["mkfs.ext4", "-q", "-b", "4096", "-E", "nodiscard"],
          "xfs": ["mkfs.xfs", "-q", "-K"],
          "btrfs": ["mkfs.btrfs", "-q", "-K"]}[fs], "-L", "known-crash", img)
    run("mount", "-o", opts, img, mnt)
    m = Maker(marker, mnt)
    if before:
        before(m)
    else:
        os.mkdir(m.p("before"))
        for i in range(20):
            m.write("before/%d.bin" % i, 1000 * i + 1)
    run("umount", mnt)
    run("mount", "-o", opts, img, mnt)
    if after:
        after(m)
    else:
        os.mkdir(m.p("after"))
        for i in range(20):
            m.write("after/%d.bin" % i, 3000 * i + 1, True)
            os.rename(m.p("before/%d.bin" % i), m.p("before/new-%d.bin" % i))
        os.unlink(m.p("before/new-7.bin"))
        fd = os.open(mnt, os.O_RDONLY)
        os.fsync(fd)
        os.close(fd)
    fd = os.open(mnt, os.O_RDONLY)
    if fs != "btrfs":
        # EXT4_IOC_SHUTDOWN, which XFS has too: flush the journal and
        # nothing else. Btrfs has none, but writes no more until its next
        # commit, up to 30 seconds away.
        fcntl.ioctl(fd, 0x8004587D, struct.pack("<I", 1))
    os.close(fd)
    # Copied before it is unmounted, which would write the rest out.
    copy = "/root/crashed-copy.img"
    run("cp", "--sparse=never", img, copy)
    run("umount", mnt)
    os.replace(copy, img)
    run("cp", img, copy)
    run("mount", "-o", "loop,noatime", copy, mnt)
    files, root = record_all(mnt), statx(mnt)
    run("umount", mnt)
    os.unlink(copy)
    print(name, len(files), "files", flush=True)
    return {"name": name, "image": name + ".img", "label": "known-crash",
            "block_size": B, "sha256": sha(img), "root": root,
            "files": files, "deleted": [],
            "uuid": run("blkid", "-p", "-s", "UUID", "-o", "value",
                        img).strip()}


# --- LUKS -----------------------------------------------------------------------

FAST = ["--pbkdf-memory", "65536", "--pbkdf-parallel", "2",
        "--pbkdf-force-iterations", "4"]
PASS = "correct horse battery"
LUKS = [
    # name, luksFormat options, passphrases (first one formats)
    ("luks2-default", [], [PASS]),
    ("luks2-argon2id", FAST, [PASS]),
    ("luks2-argon2i", ["--pbkdf", "argon2i"] + FAST, [PASS]),
    ("luks2-pbkdf2", ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations",
                      "100000"], [PASS, "second passphrase", "third"]),
    ("luks2-sector4096", ["--sector-size", "4096"] + FAST, [PASS]),
    ("luks2-aes128", ["--key-size", "256", "--hash", "sha512"] + FAST,
     [PASS]),
    ("luks2-cbc-essiv", ["--cipher", "aes-cbc-essiv:sha256", "--key-size",
                         "256"] + FAST, [PASS]),
    ("luks2-unicode", FAST, ["p\u0101\u014d\u65e5\u672c \U0001f511"]),
    ("luks2-keyfile", FAST, [bytes(range(256)) * 2]),
    ("luks2-serpent", ["--cipher", "serpent-xts-plain64"] + FAST, [PASS]),
    ("luks2-integrity", ["--integrity", "hmac-sha256"] + FAST, [PASS]),
    ("luks2-reencrypt", ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations",
                         "100000"], [PASS]),
    ("luks1", ["--type", "luks1", "--pbkdf-force-iterations", "100000"],
     [PASS]),
]


def make_luks(out, marker, name, options, phrases):
    img, mnt = os.path.join(out, name + ".img"), "/mnt/luks"
    os.makedirs(mnt, exist_ok=True)
    with open(img, "wb") as fh:
        fh.truncate((8 if name == "luks1" else 24) * MB)
    raw = [p if isinstance(p, bytes) else p.encode() for p in phrases]
    typ = [] if name == "luks1" else ["--type", "luks2"]
    run("cryptsetup", "-q", "luksFormat", *typ, *options, "--label" if typ
        else "--batch-mode", *(["known"] if typ else []), "--key-file", "-",
        img, data=raw[0])
    for i, extra in enumerate(raw[1:]):
        kf = "/run/known-key"
        with open(kf, "wb") as fh:
            fh.write(raw[0])
        run("cryptsetup", "-q", "luksAddKey", "--pbkdf", "pbkdf2",
            "--pbkdf-force-iterations", "100000", "--key-file", kf, img, "-",
            data=extra)
        os.unlink(kf)
    run("cryptsetup", "open", "--key-file", "-", img, "known", data=raw[0])
    dev = "/dev/mapper/known"
    run("mkfs.ext4", "-q", "-L", "inside", dev)
    run("mount", dev, mnt)
    m = Maker(marker, mnt)
    m.write("secret.txt", 5000)
    m.write("larger.bin", 700000)
    run("umount", mnt)
    run("mount", "-o", "ro", dev, mnt)
    files = [t for t in record_all(mnt) if t["type"] == "file"]
    run("umount", mnt)
    plain, size = sha(dev), int(run("blockdev", "--getsize64", dev))
    table = run("dmsetup", "table", "known").split()
    key = None
    if len(phrases[0]) and "integrity" not in name:
        key = re.sub(r"\s", "", run(
            "cryptsetup", "-q", "luksDump", "--dump-volume-key", "--key-file",
            "-", img, data=raw[0]).split("MK dump:")[1]
            if "MK dump:" in run(
                "cryptsetup", "-q", "luksDump", "--dump-volume-key",
                "--key-file", "-", img, data=raw[0]) else "")
    run("cryptsetup", "close", "known")
    if name == "luks2-reencrypt":       # started, and never finished
        run("cryptsetup", "-q", "reencrypt", "--init-only", "--key-file",
            "-", img, data=raw[0])
    v = {"name": name, "image": name + ".img", "sha256": sha(img),
         "options": options, "passphrases_hex": [p.hex() for p in raw],
         "volume_key": key, "plain_sha256": plain, "plain_size": size,
         "dm_table": table, "files": files,
         "uuid": run("cryptsetup", "luksUUID", img).strip(),
         "dump": run("cryptsetup", "luksDump", img)}
    print(name, size, "bytes inside", flush=True)
    return v


def main():
    more = sys.argv[2:] == ["--more"]
    crashed = sys.argv[2:] == ["--crashed"]
    folders = sys.argv[2:] == ["--folders"]
    if os.geteuid() or len(sys.argv) != 2 + (more or crashed or folders):
        raise SystemExit(__doc__)
    out = os.path.abspath(sys.argv[1])
    os.makedirs(out)
    marker = os.urandom(8).hex()
    os.umask(0o022)
    truth = {
        "marker": marker, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                   time.gmtime()),
        "os": dict(x.split("=", 1) for x in open("/etc/os-release").read()
                   .replace('"', "").splitlines() if "=" in x)["PRETTY_NAME"],
        "kernel": os.uname().release,
        "tools": {"e2fsprogs": subprocess.run(
            ["mke2fs", "-V"], capture_output=True).stderr.decode()
            .splitlines()[0],
            "xfsprogs": run("mkfs.xfs", "-V").strip(),
            "btrfs-progs": run("mkfs.btrfs", "--version").splitlines()[0],
            "cryptsetup": run("cryptsetup", "--version").strip()}}
    if folders:
        truth["volumes"] = [make_folders(out, marker, *v) for v in FOLDERS]
    elif crashed:
        truth["volumes"] = [make_busy(out, marker, *v) for v in CRASHED]
    else:
        truth["volumes"] = [make_volume(out, marker, *v, more=more)
                            for v in (MORE if more else VOLUMES)]
        for fs in ("xfs", "btrfs") if more else ("ext4",):
            truth["volumes"].append(make_crashed(out, marker, fs))
    truth["luks"] = [] if more or crashed or folders else [make_luks(out, marker, *v) for v in LUKS]
    truth["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(out, "ground-truth.json"), "w") as fh:
        json.dump(truth, fh, indent=1)


if __name__ == "__main__":
    main()
