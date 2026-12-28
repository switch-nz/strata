#!/usr/bin/env python3
"""UFS volumes made by FreeBSD, read by Strata.

`make` boots FreeBSD's own published disk image in QEMU with empty disks
beside it. There FreeBSD (tests/ufsboot/run.sh) makes UFS1 and UFS2 volumes of
several block sizes, on a whole disk, in GPT and in a BSD partition table
inside a slice, puts files on them, deletes some and takes snapshots. It
writes down what it says itself of every file. Two of the volumes are still
mounted when the machine is switched off.

`check` opens the disks with Strata and compares names, types, sizes,
permissions, owners, links, flags, times, extended attributes and the SHA-256
of all content, and looks for the names that were deleted.

    python3 tests/crosscheck_ufs.py make --image FreeBSD-amd64-ufs.raw --out DIR
    python3 tests/crosscheck_ufs.py check DIR [--results FILE]
    python3 tests/crosscheck_ufs.py tree FOLDER IMAGE [IMAGE..]

`tree` compares volumes that makefs made of a folder with that folder, for
the byte order that FreeBSD on a PC does not write.

`make` needs qemu-system-x86_64, OVMF, sfdisk and mtools, and changes the
image: the console is set to the serial port, in its EFI partition."""

import argparse
import base64
import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf, volume  # noqa: E402
from engine.fs import ntfs, ufs  # noqa: E402

DISKS = {"plain": 300, "slices": 520, "gpt": 400, "snapshots": 300,
         "first": 300}
# Volume: (disk, slot, name it goes by, still mounted at the end)
VOLUMES = {
    "plain": ("plain", None, "UFS2", False),
    "old": ("slices", "MBR 1, a", "UFS1", False),
    "journaled": ("slices", "MBR 1, d", "UFS2", True),
    "big": ("gpt", "GPT 1", "UFS2", True),
    "snapshots": ("snapshots", None, "UFS2", False),
}


# -- making them ---------------------------------------------------------------

def make(image, out):
    os.makedirs(out)
    table = json.loads(subprocess.run(
        ["sfdisk", "-J", image], stdout=subprocess.PIPE,
        check=True).stdout.decode())["partitiontable"]
    esp = [p["start"] for p in table["partitions"]
           if p["type"].upper().startswith("C12A7328")]
    if esp:
        serial_console(image, esp[0], out)
    swap = os.path.join(out, "swap.raw")
    with open(swap, "wb") as fh:
        with tarfile.open(fileobj=fh, mode="w") as tar:
            tar.add(os.path.join(HERE, "ufsboot", "run.sh"), "run.sh")
        fh.truncate(64 << 20)
    args = ["qemu-system-x86_64", "-m", "2048", "-smp", "2", "-nographic",
            "-no-reboot", "-net", "none"]
    if esp:
        args += ["-bios", "/usr/share/ovmf/OVMF.fd"]
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        # An old system stops when a newer processor has more to save than it
        # made room for.
        args += ["-enable-kvm", "-cpu", "host" if esp else "host,xsave=off"]
    paths = [image, swap]
    for name, size in DISKS.items():
        paths.append(os.path.join(out, name + ".raw"))
        with open(paths[-1], "wb") as fh:
            fh.truncate(size << 20)
    for path in paths:
        args += ["-drive", "if=virtio,format=raw,cache=unsafe,file=" + path]
    # An older system starts from a BIOS, which copies its screen to the
    # serial port until the kernel runs.
    talk(args, (() if esp else (
        (b"Autoboot", "3", 300),
        (b"OK", "set boot_serial=YES", 60),
        (b"OK", "set boot_multicons=YES", 60),
        (b"OK", "set console=comconsole", 60),
        (b"OK", "boot", 60))) + (
        (b"login:", "root", 900),
        (b"# ", "exec /bin/sh", 60),
        (b"# ", "mkdir /w && tar -C /w -xf /dev/vtbd1 && "
                "sh /w/run.sh /w/truth; echo ended-$?", 60),
        (b"ended-0", "tar -C /w -b 64 -cf /dev/vtbd1 truth; sync; "
                     "echo written-$?", 3000),
        (b"written-0", None, 300)))
    with tarfile.open(swap) as tar:
        for m in tar:
            if m.isfile() and os.path.dirname(m.name) in ("truth", "./truth"):
                with open(os.path.join(out, os.path.basename(m.name)),
                          "wb") as fh:
                    shutil.copyfileobj(tar.extractfile(m), fh)
    os.unlink(swap)


def serial_console(image, start, out):
    """Have the loader in the EFI partition talk on the serial port."""
    env = os.path.join(out, "loader.env")
    with open(env, "w") as fh:
        fh.write("boot_multicons=YES\nboot_serial=YES\nconsole=comconsole\n"
                 "autoboot_delay=2\n")
    where = "%s@@%d" % (image, start * 512)
    subprocess.run(["mmd", "-D", "s", "-i", where, "::/EFI/FREEBSD"],
                   stdin=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", where, env,
                    "::/EFI/FREEBSD/loader.env"], check=True)


def talk(args, steps, who="FreeBSD"):
    """Start the machine, go through `steps` on its serial console, and pull
    the plug. Each is (what to wait for, what to type then or what makes it
    from all that was said, seconds). Bytes are keys without a RETURN."""
    vm = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)
    seen = bytearray()

    def listen():
        for data in iter(lambda: os.read(vm.stdout.fileno(), 4096), b""):
            seen.extend(data)
            sys.stdout.write(data.decode("ascii", "replace"))
            sys.stdout.flush()
    threading.Thread(target=listen, daemon=True).start()
    at = 0
    try:
        for wait, text, limit in steps:
            end = time.time() + limit
            while seen.find(wait, at) < 0:
                if vm.poll() is not None or time.time() > end \
                        or b"ended-1" in seen:
                    raise SystemExit("\n%s never said %r" % (who, wait))
                time.sleep(0.2)
            at = seen.find(wait, at) + len(wait)
            if text is not None:
                time.sleep(1)
                if callable(text):
                    text = text(bytes(seen))
                at = len(seen)
                keys = text if isinstance(text, bytes) \
                    else text.encode() + b"\n"
                for n in range(len(keys)):  # the loader misses fast typing
                    vm.stdin.write(keys[n:n + 1])
                    vm.stdin.flush()
                    time.sleep(0.05)
    finally:
        vm.kill()
        vm.wait()


# -- comparing -----------------------------------------------------------------

class Tally(object):
    def __init__(self, who="FreeBSD"):
        self.agree, self.bad, self.who = 0, [], who

    def same(self, what, ours, theirs):
        if ours == theirs:
            self.agree += 1
        else:
            self.bad.append("%s: Strata %s, %s %s" % (
                what, str(ours)[:200], self.who, str(theirs)[:200]))


def lines(folder, name):
    with open(os.path.join(folder, name), encoding="utf-8") as fh:
        return [x for x in fh.read().split("\n") if x]


def moment(text):
    if text is None:
        return None
    base, _, rest = text.rstrip("Z").partition(".")
    when = datetime.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
    when -= datetime.datetime(1970, 1, 1)
    return (when.days * 86400 + when.seconds) * 10 ** 6 \
        + int((rest + "000000")[:6])


def digest(fs, e):
    h, at = hashlib.sha256(), 0
    while at < e["size"]:
        data = fs.read_range(e, at, min(1 << 22, e["size"] - at))
        if not data:
            break
        h.update(data)
        at += len(data)
    return h.hexdigest()


def walk(fs):
    there, gone, stack = {}, [], [(None, "/")]
    while stack:
        node, path = stack.pop()
        for e in fs.listdir(node, path):
            if e["deleted"]:
                gone.append(e["path"].strip("/"))
                continue
            there[e["path"].strip("/")] = e
            if e["is_dir"]:
                stack.append((e["inode"], e["path"]))
    return there, gone


def compare(fs, folder, name, two, t):
    """Everything FreeBSD said under `name` of the volume `fs`."""
    there, gone = walk(fs)
    want = set()
    for line in lines(folder, name + ".stat"):
        num, mode, links, uid, gid, size, changed, made, flags, path = \
            line.split("|", 9)
        path = path[2:]
        # The journal is in use while the volume is mounted, and the folder
        # of a snapshot is written to when it is taken.
        if not path or path.startswith(".snap") or path == ".sujournal":
            continue
        want.add(path)
        e = there.get(path)
        what = name + ": " + path
        if e is None:
            t.bad.append(what + ": not listed")
            continue
        for field, value in (("inode", int(num)), ("links", int(links)),
                             ("uid", int(uid)), ("gid", int(gid))):
            t.same(what + ": " + field, e[field], value)
        # FreeBSD puts a sign for an access list after the permissions.
        t.same(what + ": mode", e["mode"][:10], mode.strip()[:10])
        if e["type"] != "dir":
            t.same(what + ": size", e["size"], int(size))
        for field, value in (("modified", changed), ("created", made)):
            if field == "created" and not two:
                continue
            whole, part = value.split(".")
            sign = -1 if whole.startswith("-") else 1
            micro = sign * (abs(int(whole)) * 10 ** 6 + int(part[:6]))
            # FreeBSD reads the four bytes of UFS1 without a sign since January
            # 2025 (commit 1111a44301da), so that its dates reach to 2106.
            # Earlier releases and other systems give a date before 1970.
            if not two and micro >= 10 ** 6 << 31 and moment(e[field]) < 0:
                micro -= 10 ** 6 << 32
            t.same(what + ": " + field, moment(e[field]), micro)
        t.same(what + ": flags", int(fs.stat(e)["flags"].split()[0].strip(
            ",:"), 16) if fs.stat(e).get("flags") else 0, int(flags))
    for path in sorted(set(there) - want):
        if not path.startswith(".snap") and path != ".sujournal":
            t.bad.append("%s: %s: only in Strata" % (name, path))
    for line in lines(folder, name + ".sha256"):
        value, path = line.split(" ", 1)
        path = path[2:]
        if path in there and path != ".sujournal":
            t.same("%s: %s: content" % (name, path),
                   digest(fs, there[path]), value)
    for line in lines(folder, name + ".links"):
        path, target = line[2:].split("|", 1)
        if path in there:
            t.same("%s: %s: target" % (name, path),
                   fs.read_file(there[path]).decode(), target)
    attrs = {}
    for line in lines(folder, name + ".attrs"):
        path, key, value = line.split("|")
        attrs.setdefault(path, {})[key.replace("?", " ")] = value
    for path in ("size1023", "size1024", "deep"):
        if path in there:
            t.same("%s: %s: attributes" % (name, path), {
                a["name"]: base64.b64decode(a["value"]).hex()
                for a in fs.stat(there[path]).get("xattrs") or []},
                attrs.get(path, {}))
    t.same(name + ": damage", fs.damage_texts(), [])
    return there, gone


class Whole(object):
    """A file on a volume, as a disk."""
    bytes_per_sector = 512

    def __init__(self, fs, entry):
        self.fs, self.entry, self.size = fs, entry, entry["size"]

    def read_at(self, offset, length):
        length = min(length, self.size - offset)
        return self.fs.read_range(self.entry, offset, length) \
            if length > 0 else b""


def differing(folder, ours, block):
    """Which blocks of a snapshot FreeBSD reads otherwise."""
    with open(os.path.join(folder, "first.raw"), "rb") as fh:
        for n in range(ours.size // block):
            a, b = ours.read_at(n * block, block), fh.read(block)
            if a != b:
                print("block %d: %s, not %s" % (
                    n, a.strip(b"\0")[:24].hex() or "zeros",
                    b.strip(b"\0")[:24].hex() or "zeros"))


def check(folder, results):
    out = []

    def say(line=""):
        print(line)
        out.append(line)
    say("| Volume | What it is | Things that agree | Differ | "
        "Deleted names listed |")
    say("|---|---|---:|---:|---|")
    bad, total = [], 0
    notes = {}
    for name, (disk, slot, kind, mounted) in VOLUMES.items():
        img = ewf.open_image(os.path.join(folder, disk + ".raw"))
        layout = volume.scan(img)
        part = [p for p in layout["partitions"] if p.get("detected")
                and (slot is None or p["slot"] == slot)]
        if not part:
            raise SystemExit("%s: not found: %s" % (name, layout))
        t = Tally()
        t.same(name + ": kind", part[0]["detected"], kind)
        notes[name] = part[0].get("note")
        t.same(name + ": said to be left mounted",
               "not unmounted" in (notes[name] or ""), mounted)
        fs = ntfs.open_fs(volume.region(img, layout, part[0]))
        there, gone = compare(fs, folder, name, kind == "UFS2", t)
        removed = lines(folder, name + ".gone")
        listed = sum(1 for n in removed if n in gone)
        say("| %s | %s, blocks of %d bytes | %d | %d | %d of %d |" % (
            name, kind, fs.sb.block, t.agree, len(t.bad), listed,
            len(removed)))
        total += t.agree
        bad += t.bad
        if name != "snapshots":
            continue
        for line in lines(folder, "snapshots.after"):
            cells = line.split(" ", 1)
            if len(cells) < 2 or "/.snap/" not in line:
                continue
            snap = cells[1].rsplit("/", 1)[1]
            e = there[".snap/" + snap]
            t = Tally()
            t.same(snap + ": all of it", digest(fs, e), cells[0])
            inner = ufs.UfsFS(Whole(fs, e))
            if t.bad and snap == "first":
                differing(folder, Whole(fs, e), fs.sb.block)
            compare(inner, folder, snap, True, t)
            say("| snapshot %s | the volume in the snapshot file | %d | %d "
                "| |" % (snap, t.agree, len(t.bad)))
            total += t.agree
            bad += t.bad
    say()
    say("%d things agree, %d differ." % (total, len(bad)))
    for name, note in notes.items():
        print("%s: %s" % (name, note))
    for line in bad[:80]:
        print("DIFF " + ascii(line))
    if results:
        with open(results, "w", encoding="utf-8") as fh:
            fh.write("# UFS volumes made by FreeBSD\n\nWritten by "
                     "`tests/crosscheck_ufs.py`. System: `%s`.\n\n%s\n" % (
                         lines(folder, "uname")[0], "\n".join(out)))
    return 1 if bad else 0


def tree(folder, images):
    """Volumes that makefs made of `folder`, against the folder."""
    bad = 0
    for path in images:
        fs = ntfs.open_fs(ewf.open_image(path))
        there, gone = walk(fs)
        t, want = Tally(), set()
        for base, dirs, files in os.walk(folder):
            for n in dirs + files:
                full = os.path.join(base, n)
                name = os.path.relpath(full, folder)
                want.add(name)
                st, e = os.lstat(full), there.get(name)
                if e is None:
                    t.bad.append(name + ": not listed")
                    continue
                t.same(name + ": mode", e["mode"], stat.filemode(st.st_mode))
                t.same(name + ": owner", (e["uid"], e["gid"]),
                       (st.st_uid, st.st_gid))
                t.same(name + ": modified", moment(e["modified"])
                       // 10 ** 6, st.st_mtime_ns // 10 ** 9)
                if os.path.islink(full):
                    t.same(name + ": target", fs.read_file(e),
                           os.fsencode(os.readlink(full)))
                elif os.path.isfile(full):
                    with open(full, "rb") as fh:
                        data = fh.read()
                    t.same(name + ": size", e["size"], len(data))
                    t.same(name + ": links", e["links"], st.st_nlink)
                    t.same(name + ": content", digest(fs, e),
                           hashlib.sha256(data).hexdigest())
        t.same("names", sorted(there), sorted(want))
        t.same("deleted names", gone, [])
        t.same("damage", fs.damage_texts(), [])
        print("%s: %s, %s, blocks of %d: %d agree, %d differ" % (
            os.path.basename(path), fs.name,
            "big-endian" if fs.sb.order == ">" else "little-endian",
            fs.sb.block, t.agree, len(t.bad)))
        for line in t.bad[:20]:
            print("DIFF " + ascii(line))
        bad += len(t.bad)
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="what", required=True)
    m = sub.add_parser("make")
    m.add_argument("--image", required=True)
    m.add_argument("--out", required=True)
    c = sub.add_parser("check")
    c.add_argument("dir")
    c.add_argument("--results")
    m = sub.add_parser("tree")
    m.add_argument("folder")
    m.add_argument("images", nargs="+")
    a = ap.parse_args(argv)
    if a.what == "make":
        make(a.image, a.out)
        return 0
    if a.what == "tree":
        return tree(a.folder, a.images)
    return check(a.dir, a.results)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
