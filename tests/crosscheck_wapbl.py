#!/usr/bin/env python3
"""UFS volumes of NetBSD whose last changes are in the journal, read by Strata.

`make` boots NetBSD's own published live image in QEMU with empty disks beside
it. There NetBSD (tests/wapblboot/run.sh) makes UFS volumes with its journal
("mount -o log"), puts files on them, changes them, and the machine is switched
off at once. It is then started again, mounts the disks as they were left, and
writes down what it says of every file. The second time nothing is written to
the disks: they stay as the first left them.

`check` opens the disks with Strata and compares names, types, sizes,
permissions, owners, links, flags, times, extended attributes and the SHA-256
of all content. It also counts what would be wrong without the journal.

    python3 tests/crosscheck_wapbl.py make --image NetBSD-amd64-live.img \\
        --out DIR
    python3 tests/crosscheck_wapbl.py check DIR [--results FILE]
"""

import argparse
import os
import re
import shutil
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import crosscheck_ufs as base  # noqa: E402
from engine import ewf, volume  # noqa: E402
from engine.fs import ntfs, ufs  # noqa: E402

# Name: (megabytes, kind, what it is, whether it was still mounted)
VOLUMES = {
    "old": (300, "UFS1", "blocks of 8192 bytes", True),
    "new": (300, "UFS2", "blocks of 16384 bytes", True),
    "attributes": (300, "UFS2", "NetBSD 10's form with extended attributes, "
                   "blocks of 32768 bytes", True),
    "end": (300, "UFS2", "journal after the end of the volume", True),
    "closed": (300, "UFS2", "unmounted", False),
}


def prompt(seen):
    """The number of the menu's line for the loader's own prompt."""
    return re.findall(rb"(\d+)\. Drop to boot prompt", seen)[-1].decode()


def boot(image, out, what, keep):
    swap = os.path.join(out, "swap.raw")
    with open(swap, "wb") as fh:
        with tarfile.open(fileobj=fh, mode="w") as tar:
            tar.add(os.path.join(HERE, "wapblboot", "run.sh"), "run.sh")
        fh.truncate(64 << 20)
    args = ["qemu-system-x86_64", "-m", "2048", "-smp", "2", "-nographic",
            "-no-reboot", "-net", "none", "-device", "qemu-xhci",
            "-drive", "if=none,id=stick,format=raw,snapshot=on,file=" + image,
            "-device", "usb-storage,drive=stick,bootindex=0"]
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        # NetBSD 10.1 has no room for the registers of the newest processors.
        args += ["-enable-kvm", "-cpu", "host,xsave=off"]
    for path in [swap] + [os.path.join(out, n + ".raw") for n in VOLUMES]:
        args += ["-drive", "if=virtio,format=raw,cache=unsafe,snapshot=%s,"
                 "id=%s,file=%s" % ("on" if keep and path != swap else "off",
                                    os.path.basename(path)[:-4], path)]
    # In QEMU's own console, which Ctrl-A and C lead to and back from.
    slow = ((b"slow_the_disks", b"\x01c", 900),) + tuple(
        (b"(qemu)", "block_set_io_throttle %s 0 0 0 0 0 20" % n, 30)
        for n, v in VOLUMES.items() if v[3]) + (
        (b"(qemu)", b"\x01c", 30), (b"", "go", 30))
    base.talk(args, (
        (b"SPACE to stop", b" ", 300),
        (b"Option: [", prompt, 60),
        (b"> ", "consdev com0", 60),
        (b"> ", "boot netbsd -s", 60),
        (b"RETURN for /bin/sh", "", 900),
        (b"# ", "export PATH=/bin:/sbin:/usr/bin:/usr/sbin", 60),
        (b"# ", "mount -t tmpfs tmpfs /mnt && mkdir /mnt/dev && cd /mnt/dev "
                "&& sh /dev/MAKEDEV ld0 ld1 ld2 ld3 ld4 ld5; ls | wc", 60),
        (b"# ", "cd /mnt && tar -xf dev/rld0d run.sh && "
                "sh run.sh %s /mnt/truth; echo ended-$?" % what, 120)) + (
            () if keep else slow) + (
        (b"ended-0", None, 3000),), "NetBSD")
    if what == "say":
        with tarfile.open(swap) as tar:
            for m in tar:
                if m.isfile() and m.name.startswith("truth/"):
                    with open(os.path.join(out, os.path.basename(m.name)),
                              "wb") as fh:
                        shutil.copyfileobj(tar.extractfile(m), fh)
    os.unlink(swap)


def make(image, out):
    os.makedirs(out)
    for name, (size, _, _, _) in VOLUMES.items():
        with open(os.path.join(out, name + ".raw"), "wb") as fh:
            fh.truncate(size << 20)
    boot(image, out, "make", False)
    boot(image, out, "say", True)


class Without(object):
    """A volume that does not say it has a journal."""

    def __init__(self, source):
        self.source, self.size = source, source.size
        self.bytes_per_sector = 512
        self.at = ufs.find(source)[1] + 864

    def read_at(self, offset, length):
        raw = bytearray(self.source.read_at(offset, length))
        if offset <= self.at < offset + len(raw):
            raw[self.at - offset] = 0
        return bytes(raw)


def same(a, b):
    return all(a.get(k) == b.get(k) for k in (
        "inode", "type", "size", "links", "mode", "uid", "gid", "modified",
        "created"))


def check(folder, results):
    out, bad, total, mattered = [], [], 0, 0

    def say(line=""):
        print(line)
        out.append(line)
    say("| Volume | What it is | Records waiting | Things that agree | Differ "
        "| Paths wrong without the journal |")
    say("|---|---|---:|---:|---:|---:|")
    for name, (_, kind, text, mounted) in VOLUMES.items():
        img = ewf.open_image(os.path.join(folder, name + ".raw"))
        layout = volume.scan(img)
        part = [p for p in layout["partitions"] if p.get("detected")]
        if not part:
            raise SystemExit("%s: not found: %s" % (name, layout))
        t = base.Tally("NetBSD")
        t.same(name + ": kind", part[0]["detected"], kind)
        source = volume.region(img, layout, part[0])
        fs = ntfs.open_fs(source)
        t.same(name + ": changes waiting", bool(fs.replayed), mounted)
        there, _ = base.compare(fs, folder, name, kind == "UFS2", t)
        plain, _ = base.walk(ufs.UfsFS(Without(source)))
        wrong = sum(1 for p in set(there) | set(plain)
                    if not same(there.get(p) or {}, plain.get(p) or {}))
        mattered += wrong
        a, b = (set(base.lines(folder, name + end))
                for end in (".stat", ".readonly.stat"))
        if a != b:
            print("%s: NetBSD itself lists %d paths otherwise when it mounts "
                  "the volume read-only" % (name, len(b - a)))
        say("| %s | %s, %s | %d | %d | %d | %d |" % (
            name, kind, text, (fs.replayed or {}).get("records", 0), t.agree,
            len(t.bad), wrong))
        print("%s: %s; %s" % (name, part[0].get("note"), fs.replayed))
        total += t.agree
        bad += t.bad
    if not mattered:
        bad.append("the journal made no difference on any volume")
    say()
    say("%d things agree, %d differ." % (total, len(bad)))
    for line in bad[:80]:
        print("DIFF " + ascii(line))
    if results:
        with open(results, "w", encoding="utf-8") as fh:
            fh.write("# UFS volumes with NetBSD's journal\n\nWritten by "
                     "`tests/crosscheck_wapbl.py`. System: `%s`.\n\n%s\n" % (
                         base.lines(folder, "uname")[0], "\n".join(out)))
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
    a = ap.parse_args(argv)
    if a.what == "make":
        make(a.image, a.out)
        return 0
    return check(a.dir, a.results)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
