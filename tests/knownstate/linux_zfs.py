#!/usr/bin/env python3
"""Makes ZFS pools with known files in them, using OpenZFS itself, and records
what Linux reports about them. The output is the sample for
tests/crosscheck_knownzfs.py.

Run as root, ONLY on a throwaway Linux virtual machine, with OpenZFS (on
Debian: zfs-dkms and zfsutils-linux from contrib), acl, attr and fdisk
installed, and linux_filesystems.py beside this file:

    python3 linux_zfs.py OUT [--gone | --disks | --locked | --log]

It works on image files under OUT and touches no disk of the machine. For
each pool, in order: the images are filled with a stale pattern; the pool and
its datasets are made, one for each way of packing and each checksum; files
are written, a snapshot is taken, and some are changed and deleted; the pool
is exported, imported read-only, and every file in every dataset and snapshot
is recorded; it is exported again, zdb says where each block is, and the
images are hashed. The last pool is stopped as if power was lost.

--gone makes pools with deletions instead. Files, folders, a dataset and a
snapshot are recorded and then deleted at different times, with other work in
between, as ZFS keeps a way into its last states only.

--disks makes pools of several devices, whose images are all kept.

--locked makes pools with encrypted datasets. The passphrases and keys are
made up here, and recorded.

--log makes pools that are stopped while changes of every kind are only in
their log. The files are recorded as they were then, and as they are once
Linux has replayed the log.

Nothing is sent anywhere.
"""

import ctypes
import fcntl
import json
import os
import re
import struct
import subprocess
import sys
import time

import linux_filesystems as known
from linux_filesystems import MB, Maker, libc, record, run, sha, stale, statx

known.extents = lambda path: []         # ZFS has no FIEMAP: zdb is asked


def mounts():
    out = {}
    for line in open("/proc/mounts"):
        dev, where, kind = line.split()[:3]
        if kind == "zfs":
            out[where.encode().decode("unicode_escape")] = dev
    return out


def record_pool(root, snaps):
    """Every file in the pool, snapshots too, with the dataset it is in."""
    out = []
    tops = [root] + [os.path.join(root, s) for s in snaps]
    for top in tops:
        os.listdir(top)                 # a snapshot is mounted when it is used
        for at, dirs, files in os.walk(os.fsencode(top)):
            for n in sorted(dirs + files):
                out.append(record(os.fsencode(root), os.path.join(at, n)))
    where = mounts()
    for t in out:
        at = os.path.join(root, os.fsdecode(bytes.fromhex(t["path_hex"])[1:]))
        while at not in where:
            at = os.path.dirname(at)
        t["dataset"] = where[at]
    return out


def places(folder, dataset):
    """{object: [[number, device, address, kept in the pointer]]} by zdb."""
    text = subprocess.run(["zdb", "-e", "-p", folder, "-ddddd", dataset],
                          capture_output=True).stdout.decode("utf-8",
                                                             "replace")
    out, now, wait, here = {}, None, False, False
    for line in text.splitlines():
        # For the first dataset zdb goes on to every other one.
        if line.startswith("Dataset "):
            here, now = line.split(" [")[0] == "Dataset " + dataset, None
        elif not here:
            continue
        elif line.lstrip().startswith("Object  lvl"):
            wait = True
        elif wait:
            now, wait = out.setdefault(int(line.split()[0]), []), False
        else:
            m = re.match(r"\s*([0-9a-f]+)\s+L0 (EMBEDDED|(\d+):([0-9a-f]+):"
                         r"(?!0 ))", line)      # one of no size is a hole
            if m and now is not None:
                now.append([int(m.group(1), 16), int(m.group(3) or 0),
                            int(m.group(4) or "0", 16),
                            m.group(2) == "EMBEDDED"])
    return out


def some(m, folder):
    """A few files of each kind, for a dataset with an option to test."""
    p = folder + "/" if folder else ""
    for n in (0, 1, 60, 111, 112, 113, 511, 512, 513, 4096, 5000, 131072,
              131073, 700001):
        m.write(p + "text-%d.txt" % n, n)
    with open(m.p(p + "random.bin"), "wb") as fh:
        fh.write(os.urandom(300000))
    with open(m.p(p + "zeros.bin"), "wb") as fh:
        fh.write(bytes(300000))
    with open(m.p(p + "runs.bin"), "wb") as fh:
        for i in range(3000):
            fh.write(bytes([i & 255]) * (i % 90) + bytes(i * 7 % 200))
    m.write_at(p + "holes.bin", [(0, 5000), (900000, 5000)], 2000000)
    os.mkdir(m.p(p + "folder"))
    m.write(p + "folder/inside.txt", 1234)
    os.symlink("folder/inside.txt", m.p(p + "link"))
    os.setxattr(m.p(p + "text-60.txt"), "user.known", m.marker.encode())
    os.setxattr(m.p(p + "text-60.txt"), "user.long", b"v" * 3000)


def typed(key):
    """A key as it is given on standard input."""
    data = bytes.fromhex(key["key"])
    return data if key["format"] == "raw" else data + b"\n"


def import_(folder, pool, *opts, keys=()):
    run("zpool", "import", "-N", "-d", folder, "-o", "cachefile=none", "-R",
        "/mnt/" + pool, *opts, pool)
    for k in keys:
        run("zfs", "load-key", "-L", "prompt", k["dataset"], data=typed(k))
    run("zfs", "mount", "-a")


def finish(out, pool, folder, images, extra):
    """Records an exported pool as Linux shows it."""
    root = "/mnt/" + pool
    import_(folder, pool, "-o", "readonly=on", keys=extra.get("keys", ()))
    if extra.get("keys"):
        run("udevadm", "settle")
    rows = [line.split("\t") for line in run(
        "zfs", "list", "-Hp", "-t", "all", "-r", "-o",
        "name,type,creation,referenced,mountpoint,guid", pool).splitlines()]
    where = {v: k for k, v in mounts().items()}
    snaps = []
    for name, kind, *_ in rows:
        if kind == "snapshot" and name.split("@")[0] in where:
            fs, snap = name.split("@")
            snaps.append(os.path.relpath(where[fs] + "/.zfs/snapshot/" + snap,
                                         root))
    files = record_pool(root, snaps)
    volumes = {n: sha("/dev/zvol/" + n) for n, kind, *_ in rows
               if kind == "volume"}
    status = dict(line.split("\t") for line in run(
        "zpool", "get", "-Hp", "-o", "property,value",
        "guid,ashift", pool).splitlines())
    top = statx(root)
    run("zpool", "export", pool)
    # Found by going through every block, not from the pool's record of it.
    walked = subprocess.run(["zdb", "-e", "-p", folder, "-b", pool],
                            capture_output=True).stdout.decode()
    # When the two are not the same zdb gives the second one as well.
    found = re.search(r"!= alloc (\d+)", walked) or \
        re.search(r"bp allocated:\s*(\d+)", walked)
    status["allocated"] = int(found.group(1)) if found else None
    status["zdb"] = walked
    at = {n: places(folder, n) for n in {t["dataset"] for t in files}}
    for t in files:
        if t["type"] == "file":
            t["places"] = at[t["dataset"]].get(t["inode"], [])
    v = {"name": pool, "images": [os.path.basename(i) for i in images],
         "sha256": [sha(i) for i in images], "root": top, "files": files,
         "datasets": [dict(zip(("name", "type", "creation", "referenced",
                                "mountpoint", "guid"), r)) for r in rows],
         "volumes": volumes, "status": status}
    v.update(extra)
    print(pool, len(files), "files", flush=True)
    return v


def images(out, marker, pool, count, mb):
    folder = os.path.join(out, "." + pool)
    os.makedirs(folder)
    names = []
    for i in range(count):
        at = os.path.join(folder, "%s-%d.img" % (pool, i))
        stale(at, mb * MB, marker)
        names.append(at)
    return folder, names


def move(out, names):
    for n in names:
        os.replace(n, os.path.join(out, os.path.basename(n)))


def create(pool, *args, data=None):
    run("zpool", "create", "-f", "-o", "cachefile=none", "-R", "/mnt/" + pool,
        "-O", "mountpoint=/", "-O", "acltype=posixacl", *args,
        data=data)


def make_single(out, marker):
    pool = "zfs-single"
    folder, names = images(out, marker, pool, 1, 400)
    create(pool, "-o", "ashift=12", pool, names[0])
    m = Maker(marker, "/mnt/" + pool)
    known.populate(m, False, 4096)
    for n, opts in (
            ("lzjb", ["compression=lzjb"]), ("gzip", ["compression=gzip-9"]),
            ("zle", ["compression=zle"]), ("lz4", ["compression=lz4"]),
            ("zstd", ["compression=zstd"]),
            ("zstd-19", ["compression=zstd-19", "recordsize=1M"]),
            ("zstd-fast", ["compression=zstd-fast-10"]),
            ("off", ["compression=off"]),
            ("fletcher2", ["checksum=fletcher2"]),
            ("sha256", ["checksum=sha256"]),
            ("sha512", ["checksum=sha512"]), ("skein", ["checksum=skein"]),
            ("edonr", ["checksum=edonr"]), ("blake3", ["checksum=blake3"]),
            ("small", ["recordsize=512", "compression=off"]),
            ("large", ["recordsize=16M", "compression=lz4"]),
            ("copies", ["copies=2", "dedup=sha256"]),
            ("xattr-dir", ["xattr=dir"]),
            ("dnodes", ["dnodesize=auto", "xattr=sa"]),
            ("folded", ["casesensitivity=insensitive",
                        "normalization=formD"]),
            ("moved", ["mountpoint=/elsewhere/deep"]),
            ("version4", ["version=4"])):
        run("zfs", "create", *sum((["-o", o] for o in opts), []),
            pool + "/" + n)
        some(m, "elsewhere/deep" if n == "moved" else n)
    # A dataset in a dataset, a folder it is mounted over that has a file,
    # and one that is encrypted.
    run("zfs", "create", pool + "/lz4/below")
    some(m, "lz4/below")
    run("zfs", "create", "-o", "encryption=on", "-o", "keyformat=passphrase",
        "-o", "keylocation=prompt", pool + "/secret",
        data=b"correct horse battery\n" * 2)
    m.write("secret/hidden.txt", 5000)
    run("zfs", "create", "-V", "16M", pool + "/disk")
    run("udevadm", "settle")
    run("mkfs.ext4", "-q", "-L", "in-zvol", "/dev/zvol/%s/disk" % pool)
    # Snapshots, and changes after them.
    m.write("changed.txt", 200000)
    run("zfs", "snapshot", "-r", pool + "@first")
    m.write_at("changed.txt", [(131072, 40), (300000, 5000)])
    for i in range(0, 2500, 3):
        os.unlink(m.p("many/entry-%05d-%s" % (i, "abcdefghij"[:i % 11])))
    os.unlink(m.p("sizes/100000.bin"))
    os.rename(m.p("links/one.txt"), m.p("links/renamed.txt"))
    m.write("lz4/later.txt", 9000)
    os.unlink(m.p("lz4/text-5000.txt"))
    run("zfs", "snapshot", pool + "/lz4@second")
    run("zfs", "clone", pool + "/lz4@first", pool + "/clone")
    m.write("clone/new.txt", 3000)
    run("zpool", "export", pool)
    v = finish(out, pool, folder, names, {"ashift": 12})
    move(out, names)
    return v


def make_mirror(out, marker):
    pool = "zfs-mirror"
    folder, names = images(out, marker, pool, 2, 200)
    create(pool, "-o", "ashift=9", "-O", "compression=off", pool, "mirror",
           *names)
    m = Maker(marker, "/mnt/" + pool)
    known.populate(m, False, 4096)
    run("zfs", "create", "-o", "atime=off", pool + "/child")
    some(m, "child")
    run("zpool", "export", pool)
    v = finish(out, pool, folder, names, {"ashift": 9})
    move(out, names)
    return v


def make_old(out, marker):
    """The oldest form still in use, on a partition: a pool of version 28,
    with file systems of version 4."""
    pool = "zfs-old"
    folder, names = images(out, marker, pool, 1, 200)
    run("sfdisk", "-q", names[0], data=b"label: gpt\nstart=2048, type="
        b"6A898CC3-1DD2-11B2-99A6-080020736631\n")
    loop = run("losetup", "-fP", "--show", names[0]).strip()
    run("udevadm", "settle")
    create(pool, "-o", "version=28", "-O", "version=4", "-o", "ashift=9",
           "-O", "compression=lzjb", pool, loop + "p1")
    m = Maker(marker, "/mnt/" + pool)
    known.populate(m, False, 4096)
    run("zfs", "create", pool + "/child")
    some(m, "child")
    run("zfs", "snapshot", pool + "/child@old")
    run("zpool", "export", pool)
    link = "/run/known-zfs-old"
    os.makedirs(link, exist_ok=True)
    if not os.path.islink(link + "/disk"):
        os.symlink(loop + "p1", link + "/disk")
    v = finish(out, pool, link, names, {"ashift": 9, "partition": MB})
    os.unlink(link + "/disk")
    run("losetup", "-d", loop)
    v["sha256"] = [sha(names[0])]
    move(out, names)
    return v


def make_pieces(out, marker):
    """Blocks in pieces, as in a pool with no long stretch of free space."""
    pool = "zfs-pieces"
    folder, names = images(out, marker, pool, 1, 200)
    base = "/sys/module/zfs/parameters/metaslab_force_ganging"
    before = {}
    for name, value in ((base, "4096"), (base + "_pct", "60")):
        if os.path.exists(name):
            before[name] = open(name).read()
            open(name, "w").write(value)
    create(pool, "-o", "ashift=9", pool, names[0])
    m = Maker(marker, "/mnt/" + pool)
    some(m, "")
    m.write("large.bin", 5 * MB)
    run("zfs", "create", "-o", "compression=off", pool + "/plain")
    some(m, "plain")
    run("zpool", "export", pool)
    for name, value in before.items():
        open(name, "w").write(value)
    v = finish(out, pool, folder, names, {"ashift": 9, "in_pieces": True})
    move(out, names)
    return v


def make_spread(out, marker, kind):
    """What one device is not enough to read."""
    pool = "zfs-" + (kind or "stripe")
    folder, names = images(out, marker, pool, 3 if kind else 2, 80)
    create(pool, "-o", "ashift=12", pool, *([kind] if kind else []), *names)
    some(Maker(marker, "/mnt/" + pool), "")
    run("zpool", "export", pool)
    v = finish(out, pool, folder, names, {"ashift": 12, "spread": True})
    for n in names[1:]:
        os.unlink(n)
    v["images"], v["sha256"] = v["images"][:1], v["sha256"][:1]
    move(out, names[:1])
    return v


def make_crashed(out, marker):
    """Stopped with files that are only in the log."""
    pool = "zfs-crashed"
    folder, names = images(out, marker, pool, 1, 200)
    create(pool, "-o", "ashift=12", "-O", "atime=off", pool, names[0])
    m = Maker(marker, "/mnt/" + pool)
    some(m, "")
    run("zpool", "sync", pool)
    files = record_pool("/mnt/" + pool, [])
    # From here only what is made safe is written, and only to the log.
    run("zpool", "freeze", pool)
    for i in range(20):
        m.write("late-%d.bin" % i, 3000 * i + 1, True)
    run("cp", "--sparse=never", names[0], names[0] + ".copy")
    subprocess.run(["zpool", "export", "-f", pool])
    os.replace(names[0] + ".copy", names[0])
    kept = names[0] + ".kept"
    run("cp", names[0], kept)
    import_(folder, pool, "-f")
    late = sorted(n for n in os.listdir("/mnt/" + pool)
                  if n.startswith("late-"))
    run("zpool", "export", pool)
    os.replace(kept, names[0])
    print(pool, len(files), "files,", len(late), "in the log", flush=True)
    v = {"name": pool, "images": [os.path.basename(names[0])],
         "sha256": [sha(names[0])], "files": files, "late": late,
         "crashed": True, "ashift": 12, "datasets": [], "volumes": {}}
    move(out, names)
    return v


def make_gone(out, marker, pool, ashift, rounds, opts):
    folder, names = images(out, marker, pool, 1, 300)
    root = "/mnt/" + pool
    create(pool, "-o", "ashift=%d" % ashift, "-O", "atime=off", *opts, pool,
           names[0])
    m = Maker(marker, root)
    gone = []

    def forget(paths, how):
        """Records these and what is in them, and then lets `how` remove
        them."""
        run("zpool", "sync", pool)
        found = []
        for p in paths:
            at = os.fsencode(os.path.join(root, p))
            found.append(record(os.fsencode(root), at))
            for top, dirs, files in os.walk(at):
                if not os.path.islink(at):
                    found += [record(os.fsencode(root), os.path.join(top, n))
                              for n in sorted(dirs + files)]
        start = time.time_ns()
        how()
        run("zpool", "sync", pool)
        for t in found:
            t["deleted_between"] = [start, time.time_ns()]
            t["states_later"] = 0
        gone.extend(found)

    def busy(n):
        """Ordinary work, a state of the pool at a time."""
        for i in range(n):
            for k in range(25):
                m.write("work/%d.txt" % (k * 7 % 40), 100 + 997 * k + i)
            m.write("work/grows.bin", 40000 * (i % 9))
            run("zpool", "sync", pool)
            for t in gone:
                t["states_later"] += 1

    os.mkdir(m.p("work"))
    run("zfs", "create", pool + "/data")
    for i in range(400):
        m.write("data/keep-%d.txt" % i, i * 50)
    for r in range(rounds):
        base = "data/round-%d" % r
        os.mkdir(m.p(base))
        for n in (0, 50, 3000, 131072, 400000):
            m.write(base + "/size-%d.bin" % n, n)
        with open(m.p(base + "/random.bin"), "wb") as fh:
            fh.write(os.urandom(200000))
        os.symlink("size-50.bin", m.p(base + "/link"))
        os.link(m.p(base + "/size-3000.bin"), m.p(base + "/second.bin"))
        os.setxattr(m.p(base + "/size-50.bin"), "user.known", b"round %d" % r)
        os.mkdir(m.p(base + "/folder"))
        m.write(base + "/folder/inside.txt", 700 + r)
        m.write(base + "/stays.txt", 10)
        m.write(base + "/before-rename.txt", 10)
        busy(3)
        forget([base + "/size-0.bin", base + "/size-50.bin",
                base + "/size-131072.bin", base + "/random.bin",
                base + "/link"], lambda: [os.unlink(m.p(base + n)) for n in (
                    "/size-0.bin", "/size-50.bin", "/size-131072.bin",
                    "/random.bin", "/link")])
        busy(1)
        # One of two names, and a new name, which is no deletion.
        forget([base + "/second.bin"],
               lambda: os.unlink(m.p(base + "/second.bin")))
        os.rename(m.p(base + "/before-rename.txt"),
                  m.p(base + "/after-rename.txt"))
        forget([base + "/folder", base + "/size-3000.bin"], lambda: [
            os.unlink(m.p(base + "/folder/inside.txt")),
            os.rmdir(m.p(base + "/folder")),
            os.unlink(m.p(base + "/size-3000.bin"))])
        # Written over by a rename, and an object number used again.
        m.write(base + "/new.bin", 5000)
        forget([base + "/size-400000.bin"], lambda: os.rename(
            m.p(base + "/new.bin"), m.p(base + "/size-400000.bin")))
        busy(5)
    m.write("large.bin", 20 * MB)
    forget(["large.bin"], lambda: os.unlink(m.p("large.bin")))
    run("zfs", "create", pool + "/data/sub")
    some(m, "data/sub")
    run("zfs", "snapshot", pool + "/data/sub@one")
    run("zfs", "snapshot", pool + "/data@kept")
    m.write("data/in-snapshot.txt", 9000)
    run("zfs", "snapshot", pool + "/data@removed")
    forget(["data/in-snapshot.txt"],
           lambda: os.unlink(m.p("data/in-snapshot.txt")))
    run("zfs", "destroy", pool + "/data@removed")
    run("zpool", "sync", pool)
    sub = root + "/data/sub"
    lost = record_pool(sub, [])
    run("zfs", "destroy", "-r", pool + "/data/sub")
    run("zpool", "sync", pool)
    run("zpool", "export", pool)
    v = finish(out, pool, folder, names, {
        "ashift": ashift, "deleted": gone, "lost_dataset": lost,
        "lost_snapshot": "/data/.zfs/snapshot/removed"})
    move(out, names)
    print(len(gone), "deleted", flush=True)
    return v


def make_disks(out, marker, pool, count, mb, ashift, layout, opts=(),
               then=None, lacks=(), refused=()):
    """A pool of several devices, all kept. `layout` has the numbers of the
    images. `lacks` are the sets of them it can be read without, and
    `refused` those it cannot."""
    folder, names = images(out, marker, pool, count, mb)
    create(pool, "-o", "ashift=%d" % ashift, "-O", "atime=off", *opts, pool,
           *[names[x] if isinstance(x, int) else x for x in layout])
    m = Maker(marker, "/mnt/" + pool)
    some(m, "")
    for n, o in (("off", "compression=off"), ("large", "recordsize=1M"),
                 ("small", "recordsize=4k"), ("copies", "copies=2")):
        run("zfs", "create", "-o", o, pool + "/" + n)
        some(m, n)
    with open(m.p("off/big.bin"), "wb") as fh:
        for _ in range(6):
            fh.write(os.urandom(MB))
    for i in range(300):
        m.write("off/many-%d.txt" % i, i * 37)
    if then:
        then(m, pool, names)
    run("zfs", "snapshot", pool + "/off@kept")
    os.unlink(m.p("off/random.bin"))
    gone = []
    for i in range(12):
        name = "off/gone-%d.bin" % i
        m.write(name, i * 9000)
        run("zpool", "sync", pool)
        gone.append(record(os.fsencode(m.root), os.fsencode(m.p(name))))
        start = time.time_ns()
        os.unlink(m.p(name))
        run("zpool", "sync", pool)
        gone[-1]["deleted_between"] = [start, time.time_ns()]
        gone[-1]["states_later"] = 12 - i
    run("zpool", "export", pool)
    v = finish(out, pool, folder, names, {
        "ashift": ashift, "disks": True, "lacks": [list(x) for x in lacks],
        "refused_without": [list(x) for x in refused], "deleted": gone})
    move(out, names)
    return v


def key_for(keys, dataset, form, secret=None, option="-o"):
    """Options for a new encrypted dataset and what to give the command on
    its standard input, which is the key. It is noted in `keys`."""
    if form == "raw":
        data = os.urandom(32)
    elif form == "hex":
        data = os.urandom(32).hex().encode()
    else:
        data = secret.encode()
    keys.append({"dataset": dataset, "format": form, "key": data.hex()})
    return [option, "keyformat=" + form, option, "keylocation=prompt"], \
        typed(keys[-1])


def deletions(m, pool, folder, count):
    gone = []
    for i in range(count):
        name = "%s/gone-%d.bin" % (folder, i)
        m.write(name, i * 9000)
        run("zpool", "sync", pool)
        gone.append(record(os.fsencode(m.root), os.fsencode(m.p(name))))
        start = time.time_ns()
        os.unlink(m.p(name))
        run("zpool", "sync", pool)
        gone[-1]["deleted_between"] = [start, time.time_ns()]
        gone[-1]["states_later"] = count - i
    return gone


def make_locked(out, marker):
    """Encrypted datasets of every cipher and form of key, beside one that
    is not, with one that was made from an encrypted copy."""
    pool, keys = "locked", []
    folder, names = images(out, marker, pool, 1, 500)
    create(pool, "-o", "ashift=12", pool, names[0])
    m = Maker(marker, "/mnt/" + pool)
    m.write("open.txt", 5000)
    pass_ = "correct horse battery " + marker
    for n, cipher, form, secret, opts in (
            ("words", "aes-256-gcm", "passphrase", pass_, []),
            ("same-words", "aes-256-ccm", "passphrase", pass_,
             ["-o", "compression=off"]),
            ("accents", "aes-192-gcm", "passphrase", "p\u00e4ssw\u00f6rd " +
             marker, ["-o", "pbkdf2iters=100000", "-o", "dnodesize=auto",
                      "-o", "xattr=sa"]),
            ("hex", "aes-192-ccm", "hex", None,
             ["-o", "compression=zstd", "-o", "recordsize=1M"]),
            ("raw", "aes-128-ccm", "raw", None,
             ["-o", "recordsize=4k", "-o", "checksum=sha256"]),
            ("raw-gcm", "aes-128-gcm", "raw", None,
             ["-o", "compression=gzip", "-o", "checksum=blake3",
              "-o", "copies=2"])):
        how, key = key_for(keys, pool + "/" + n, form, secret)
        run("zfs", "create", "-o", "encryption=" + cipher, *opts, *how,
            pool + "/" + n, data=key)
        some(m, n)
    # Below an encrypted dataset: with its key, with one of its own, a
    # volume, a clone, and one whose passphrase was changed.
    run("zfs", "create", pool + "/words/below")
    some(m, "words/below")
    how, key = key_for(keys, pool + "/words/own", "passphrase",
                       "another one " + marker)
    run("zfs", "create", *how, pool + "/words/own", data=key)
    some(m, "words/own")
    run("zfs", "create", "-V", "16M", pool + "/words/disk")
    run("udevadm", "settle")
    run("mkfs.ext4", "-q", "-L", "in-zvol",
        "/dev/zvol/%s/words/disk" % pool)
    for i in range(1500):
        m.write("words/many-%d.txt" % i, i)
    m.write("words/large.bin", 5 * MB)
    m.write("words/changed.txt", 200000)
    run("zfs", "snapshot", pool + "/words@first")
    m.write_at("words/changed.txt", [(131072, 40), (300000, 5000)])
    run("zfs", "clone", pool + "/words@first", pool + "/words/clone")
    m.write("words/clone/new.txt", 3000)
    how, key = key_for([], pool + "/rekeyed", "passphrase", "the first one")
    run("zfs", "create", "-o", "encryption=on", *how, pool + "/rekeyed",
        data=key)
    some(m, "rekeyed")
    how, key = key_for(keys, pool + "/rekeyed", "passphrase",
                       "the second one " + marker)
    run("zfs", "change-key", *how, pool + "/rekeyed", data=key)
    # As a backup is made without the key being there.
    raw = subprocess.run(["zfs", "send", "-w", pool + "/words@first"],
                         stdout=subprocess.PIPE, check=True).stdout
    run("zfs", "receive", "-u", pool + "/received", data=raw)
    keys.append(dict(keys[0], dataset=pool + "/received"))
    # Mounted once, for there to be a folder for it.
    run("zfs", "load-key", "-L", "prompt", pool + "/received",
        data=typed(keys[-1]))
    run("zfs", "mount", pool + "/received")
    gone = deletions(m, pool, "words", 8)
    run("zpool", "export", pool)
    v = finish(out, pool, folder, names, {"ashift": 12, "keys": keys,
                                          "deleted": gone})
    move(out, names)
    return v


def make_locked_whole(out, marker):
    """The whole of a pool is encrypted, in RAID-Z."""
    pool, keys = "locked-z1", []
    folder, names = images(out, marker, pool, 3, 100)
    how, key = key_for(keys, pool, "passphrase", "all of it " + marker, "-O")
    create(pool, "-o", "ashift=12", "-O", "encryption=on", *how,
           pool, "raidz1", *names, data=key)
    m = Maker(marker, "/mnt/" + pool)
    known.populate(m, False, 4096)
    run("zfs", "create", pool + "/child")
    some(m, "child")
    run("zfs", "snapshot", "-r", pool + "@first")
    os.unlink(m.p("child/text-5000.txt"))
    gone = deletions(m, pool, "child", 6)
    run("zpool", "export", pool)
    v = finish(out, pool, folder, names, {
        "ashift": 12, "disks": True, "lacks": [[1]], "refused_without": [],
        "keys": keys, "deleted": gone})
    move(out, names)
    return v


def late_changes(m, f):
    """Changes of each kind, in the folder `f`. Everything here is only in
    the log, as the pool no longer writes anything else."""
    p = f + "/" if f else ""
    for i in range(12):
        m.write(p + "late-%d.bin" % i, 3000 * i + 1, True)
    # Large enough for the log to only point at the content.
    m.write(p + "late-large.bin", 3 * MB + 77, True)
    m.write_at(p + "late-holes.bin", [(500000, 700), (2000000, 100000)],
               3000000)
    for i in range(300):
        m.write(p + "many/late-%d.txt" % i, i * 7)
    os.mkdir(m.p(p + "late-folder"), 0o750)
    os.mkdir(m.p(p + "late-folder/deeper"))
    m.write(p + "late-folder/deeper/file.txt", 5000)
    os.symlink("late-folder/deeper/file.txt", m.p(p + "late-link"))
    os.link(m.p(p + "text-513.txt"), m.p(p + "late-folder/second-name"))
    os.mkfifo(m.p(p + "late-fifo"))
    # Files that were there: written into, made longer and shorter.
    m.write_at(p + "text-131073.txt", [(100, 50), (131000, 300)])
    m.write_at(p + "random.bin", [(131072, 131072)])
    m.write_at(p + "holes.bin", [(400000, 10)])
    with open(m.p(p + "text-5000.txt"), "ab") as fh:
        fh.write(b"added at the end\n" * 9)
    os.truncate(m.p(p + "text-700001.txt"), 200001)
    os.truncate(m.p(p + "text-4096.txt"), 1000)
    os.truncate(m.p(p + "text-4096.txt"), 9000)
    os.truncate(m.p(p + "text-60.txt"), 0)
    run("fallocate", "-p", "-o", "10000", "-l", "150000",
        os.fsdecode(m.p(p + "runs.bin")))
    # Names and what is said of a file.
    os.rename(m.p(p + "text-111.txt"), m.p(p + "renamed.txt"))
    os.rename(m.p(p + "text-112.txt"), m.p(p + "text-113.txt"))
    os.rename(m.p(p + "folder"), m.p(p + "late-folder/moved"))
    m.write(p + "late-folder/moved/new.txt", 700)
    os.chmod(m.p(p + "text-511.txt"), 0o4700)
    os.chown(m.p(p + "text-512.txt"), 1234, 5678)
    os.utime(m.p(p + "text-1.txt"), ns=(1111111111 * 10**9 + 5,
                                        1222222222 * 10**9 + 7))
    os.setxattr(m.p(p + "zeros.bin"), "user.late", m.marker.encode())
    os.setxattr(m.p(p + "late-3.bin"), "user.late", b"w" * 5000)
    os.removexattr(m.p(p + "with-attribute"), "user.gone")
    # Blocks that two files share, and two names that change places.
    run("cp", "--reflink=always", os.fsdecode(m.p(p + "text-131072.txt")),
        os.fsdecode(m.p(p + "late-clone.bin")))
    m.write_at(p + "late-clone.bin", [(5000, 60)])
    if libc.syscall(316, -100, m.p(p + "text-0.txt"), -100,
                    m.p(p + "late-folder/deeper"), 2):  # renameat2, x86-64
        raise OSError(ctypes.get_errno(), "renameat2")


def late_removals(m, f):
    """What is deleted then: files that were there, one that was only ever
    in the log, and a folder."""
    p, out = f + "/" if f else "", []
    m.write(p + "late-gone.bin", 40000, True)
    for name in ("removed.bin", "removed-large.bin", "late-gone.bin",
                 "removed-folder/inside.txt", "removed-folder"):
        out.append(record(os.fsencode(m.root), os.fsencode(m.p(p + name))))
        (os.rmdir if name == "removed-folder" else os.unlink)(m.p(p + name))
    # A name that is used again.
    out.append(record(os.fsencode(m.root), os.fsencode(m.p(p + "again.txt"))))
    os.unlink(m.p(p + "again.txt"))
    m.write(p + "again.txt", 321)
    return out


def make_logged(out, marker, pool, disks, layout, options=(), lock=None):
    keys, folder, names = [], *images(out, marker, pool, disks, 220)
    create(pool, "-o", "ashift=12", "-O", "atime=off", pool,
           *[names[x] if isinstance(x, int) else x for x in layout])
    m, tops = Maker(marker, "/mnt/" + pool), []
    for n, opts in options:
        how, key = key_for(keys, pool + "/" + n, "passphrase",
                           lock + marker) if lock else ([], None)
        run("zfs", "create", *sum((["-o", o] for o in opts), []), *how,
            pool + "/" + n, data=key)
        tops.append(n)
    for f in tops:
        some(m, f)
        os.mkdir(m.p(f + "/many"))
        os.mkdir(m.p(f + "/removed-folder"))
        m.write(f + "/removed-folder/inside.txt", 2000)
        m.write(f + "/removed.bin", 70000)
        m.write(f + "/removed-large.bin", 2 * MB)
        m.write(f + "/again.txt", 1000)
        m.write(f + "/with-attribute", 10)
        os.setxattr(m.p(f + "/with-attribute"), "user.gone", b"1")
    disk = pool + "/" + tops[0] + "/disk"
    run("zfs", "create", "-V", "16M", disk)
    run("udevadm", "settle")
    # In the log, and then in the pool too: this is not to be done twice.
    # Kept open: ZFS starts its count of records again when a volume is
    # closed, and only waits for the pool to be written if that can be.
    volume_fd = os.open("/dev/zvol/" + disk, os.O_RDWR)

    def in_volume(spans):
        for at, n in spans:
            os.pwrite(volume_fd, m.data("disk", n, at), at)
        os.fsync(volume_fd)

    in_volume([(0, 65536)])
    for f in tops:
        m.write(f + "/both.bin", 9000, True)
        os.rename(m.p(f + "/both.bin"), m.p(f + "/both-renamed.bin"))
        m.write(f + "/both.bin", 90, True)
    run("zpool", "sync", pool)
    run("zpool", "freeze", pool)
    gone = []
    for f in tops:
        late_changes(m, f)
        gone += late_removals(m, f)
    in_volume([(8192, 4096), (1 << 20, 199680)])
    fcntl.ioctl(volume_fd, 0x1277, struct.pack("<QQ", 32768, 16384))
    in_volume([(3 << 20, 512)])
    for f in tops:
        fd = os.open(m.p(f), os.O_RDONLY)
        run("sync", "-f", os.fsdecode(m.p(f)))
        os.close(fd)
    live = record_pool("/mnt/" + pool, [])
    volume = sha("/dev/zvol/" + disk)
    for n in names:
        run("cp", "--sparse=never", n, n + ".copy")
    os.close(volume_fd)
    subprocess.run(["zpool", "export", "-f", pool])
    for n in names:
        os.replace(n + ".copy", n)
        run("cp", n, n + ".kept")
    kept = {n: n + ".kept" for n in names}
    aside = os.path.join(out, ".kept-" + pool)
    os.makedirs(aside)
    for n, k in kept.items():
        os.replace(k, os.path.join(aside, os.path.basename(n)))
    import_(folder, pool, "-f", keys=keys)
    run("udevadm", "settle")
    files = record_pool("/mnt/" + pool, [])
    volumes = {disk: sha("/dev/zvol/" + disk)}
    run("zpool", "export", pool)
    for n in names:
        os.replace(os.path.join(aside, os.path.basename(n)), n)
    os.rmdir(aside)
    print(pool, len(live), "files,", len(files), "once replayed", flush=True)
    v = {"name": pool, "images": [os.path.basename(n) for n in names],
         "sha256": [sha(n) for n in names], "live": live, "files": files,
         "logged": True, "ashift": 12, "datasets": [], "volumes": volumes,
         "live_volumes": {disk: volume}, "deleted_in_log": gone,
         "keys": keys, "log": subprocess.run(
             ["zdb", "-e", "-p", folder, "-iiii", pool],
             capture_output=True).stdout.decode("utf-8", "replace")}
    move(out, names)
    return v


def widen(m, pool, names):
    """A device more in the RAID-Z group, and files from after it."""
    run("zpool", "attach", pool, "raidz2-0", names[-1])
    run("zpool", "wait", "-t", "raidz_expand", pool)
    run("zfs", "create", "-o", "compression=off", pool + "/after")
    some(m, "after")
    with open(m.p("after/big.bin"), "wb") as fh:
        for _ in range(4):
            fh.write(os.urandom(MB))


def in_pieces(m, pool, names):
    """Blocks that are in pieces."""
    base = "/sys/module/zfs/parameters/metaslab_force_ganging"
    was = open(base).read(), open(base + "_pct").read()
    open(base, "w").write("8192")
    open(base + "_pct", "w").write("60")
    run("zfs", "create", "-o", "compression=off", pool + "/pieces")
    some(m, "pieces")
    run("zpool", "sync", pool)
    open(base, "w").write(was[0])
    open(base + "_pct", "w").write(was[1])


def make_all_disks():
    def of(*a, **k):
        return lambda out, marker: make_disks(out, marker, *a, **k)
    return (
        of("disks-stripe", 3, 100, 12, [0, 1, 2], refused=[[1]]),
        of("disks-mirrors", 7, 100, 9, [
            "mirror", 0, 1, "mirror", 2, 3, "log", 4, "cache", 5, "spare", 6],
           lacks=[[0], [1, 2, 4, 5, 6]]),
        of("disks-z1", 4, 100, 12, ["raidz1", 0, 1, 2, 3],
           lacks=[[0], [1], [2], [3]], refused=[[0, 2]]),
        of("disks-z1-small", 5, 100, 9, ["raidz1", 4, 2, 0, 1, 3],
           then=in_pieces, lacks=[[0], [4]]),
        of("disks-z2", 5, 100, 9, ["raidz2", 0, 1, 2, 3, 4],
           lacks=[[1], [0, 1], [2, 4], [3, 0]]),
        of("disks-z3", 7, 100, 12, ["raidz3", 0, 1, 2, 3, 4, 5, 6],
           then=in_pieces, lacks=[[6], [0, 1, 2], [1, 3, 5], [4, 5, 6]]),
        of("disks-two-z1", 6, 100, 12, ["raidz1", 0, 1, 2, "raidz1", 3, 4, 5],
           lacks=[[1, 5]], refused=[[3, 4]]),
        of("disks-widened", 5, 100, 12, ["raidz2", 0, 1, 2, 3], then=widen,
           lacks=[[4], [0], [1, 2], [0, 4]]))


def much(m, pool, names):
    """More than fits in one group of a dRAID, so that blocks go on in the
    next. It packs well, which keeps the sample small."""
    run("zfs", "create", "-o", "compression=off", "-o", "recordsize=1M",
        pool + "/much")
    for i in range(8):
        line = ("%s %d much\n" % (m.marker, i)).encode()
        with open(m.p("much/%d.txt" % i), "wb") as fh:
            fh.write((line * (10 * MB // len(line) + 1))[
                :10 * MB - i * 70001])


def spared(m, pool, names):
    """One disk fails, and the spare that is spread over the others takes its
    place. More is written after that."""
    much(m, pool, names)
    run("zpool", "offline", "-f", pool, names[2])
    run("zpool", "replace", "-w", pool, names[2], "draid1-0-0")
    run("zfs", "create", pool + "/after")
    some(m, "after")


def make_all_draid():
    def of(*a, **k):
        return lambda out, marker: make_disks(out, marker, *a, **k)
    return (
        of("spread-one", 5, 170, 12, ["draid1:2d:5c", 0, 1, 2, 3, 4],
           then=much, lacks=[[0], [4]], refused=[[1, 3]]),
        of("spread-two", 7, 170, 9, ["draid2:3d:7c:1s", 0, 1, 2, 3, 4, 5, 6],
           then=much, lacks=[[2], [0, 1], [3, 6]], refused=[[1, 2, 3]]),
        of("spread-three", 8, 110, 12, [
            "draid3:4d:8c:1s", 7, 6, 5, 4, 3, 2, 1, 0],
           then=in_pieces, lacks=[[1, 2, 3], [0, 7]]),
        of("spread-spare", 6, 140, 12, ["draid1:3d:6c:1s", 0, 1, 2, 3, 4, 5],
           then=spared, lacks=[[2], [2, 4], [5]]))


LOGGED = (
    ("log-one", 1, [0], [
        ("plain", ["xattr=sa"]), ("small", ["recordsize=4k", "xattr=dir"]),
        ("pointed", ["logbias=throughput", "compression=zstd"])]),
    ("log-z1", 4, ["raidz1", 0, 1, 2, "log", 3], [
        ("plain", ["xattr=sa", "recordsize=1M"])]),
    ("log-locked", 1, [0], [
        ("gcm", ["encryption=aes-256-gcm", "xattr=sa"]),
        ("ccm", ["encryption=aes-128-ccm", "logbias=throughput"])],
     "the log is locked too "))


def main():
    gone = sys.argv[2:] == ["--gone"]
    disks = sys.argv[2:] == ["--disks"]
    locked = sys.argv[2:] == ["--locked"]
    log = sys.argv[2:] == ["--log"]
    draid = sys.argv[2:] == ["--draid"]
    if os.geteuid() or len(sys.argv) != 2 + (
            gone + disks + locked + log + draid):
        raise SystemExit(__doc__)
    out = os.path.abspath(sys.argv[1])
    os.makedirs(out)
    marker = os.urandom(8).hex()
    os.umask(0o022)
    run("modprobe", "zfs")
    truth = {
        "marker": marker, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                   time.gmtime()),
        "os": dict(x.split("=", 1) for x in open("/etc/os-release").read()
                   .replace('"', "").splitlines() if "=" in x)["PRETTY_NAME"],
        "kernel": os.uname().release,
        "zfs": run("zfs", "version").split()[0], "pools": []}
    for make in (make_locked, make_locked_whole) if locked else \
            make_all_draid() if draid else make_all_disks() if disks else [
                lambda *a, v=v: make_logged(*a, *v) for v in LOGGED] \
            if log else [lambda *a, v=v: make_gone(*a, *v) for v in (
            ("zfs-gone", 12, 8, []),
            ("zfs-gone-small", 9, 12, ["-O", "compression=off"]),
            ("zfs-gone-old", 9, 4, ["-o", "version=28", "-O", "version=4"]))
            ] if gone else (make_single, make_mirror, make_old,
                            make_pieces,
                            lambda *a: make_spread(*a, None),
                            lambda *a: make_spread(*a, "raidz"),
                            make_crashed):
        truth["pools"].append(make(out, marker))
        with open(os.path.join(out, "ground-truth.json"), "w") as fh:
            json.dump(truth, fh, indent=1)
    for n in os.listdir(out):
        if n.startswith("."):
            os.rmdir(os.path.join(out, n))


if __name__ == "__main__":
    main()
