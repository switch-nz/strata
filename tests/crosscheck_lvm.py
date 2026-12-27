"""Check what Strata reads from LVM2 disks against what Linux read from them.

A distribution's kernel is booted in QEMU with six empty disks. Linux's own
LVM makes volumes of each kind on them (tests/lvmboot/init), files are put on
the volumes, and the machine writes to its console the digest of every volume
and file as it reads them, and where LVM says each volume lies.

    python tests/crosscheck_lvm.py make --kernel linux-image-X.deb \\
        --modules linux-modules-X.deb [--modules linux-modules-extra-X.deb] \\
        --out DIR
    python tests/crosscheck_lvm.py check DIR [--results FILE]

`make` needs qemu-system-x86_64, a static busybox, cpio, zstd, dpkg-deb, and
LVM, cryptsetup, mke2fs and thin_check as installed here, which run in the
machine. Nothing here touches evidence.
"""

import argparse
import glob
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import (ewf, luks, mdraid, nodes, raid, together,  # noqa: E402
                    volume)  # noqa: E402
from engine.fs import ntfs  # noqa: E402
import crosscheck_knownstate  # noqa: E402

DISKS = "abcdef"
# Each encrypted by itself: a volume group over two, a Btrfs volume over two.
# Of vg6 only the first disk is.
ENCRYPTED = {"vg5": "gh", "spread": "ij", "vg6": "kl"}
PLAIN = "l"
SIZES = {"a": 512, "f": 256, "i": 256, "j": 256}  # MB; others 128
PASSWORD = "known-lvm"                          # what lvmboot/init uses
# In the order they are loaded: each after the ones it uses.
MODULES = ("libcrc32c", "raid6_pq", "xor", "async_tx", "async_memcpy",
           "async_xor", "async_pq", "async_raid6_recov", "raid1", "raid10",
           "raid0",
           "raid456", "dm-bufio", "dm-log", "dm-region-hash", "dm-mirror",
           "dm-raid", "dm-bio-prison", "dm-persistent-data", "dm-thin-pool",
           "dm-snapshot", "dm-crypt", "blake2b_generic", "btrfs")
LVM_COMMANDS = ("pvcreate", "vgcreate", "lvcreate", "lvextend", "lvremove",
                "lvchange", "lvconvert",
                "vgchange")
LVM_CONF = ('devices { scan="/dev" use_devicesfile=0 '
            'obtain_device_list_from_udev=0 } '
            'global { cache_check_executable="" } '
            'activation { udev_sync=0 udev_rules=0 monitoring=0 }\n')

# Volumes Strata must not read, and a word of the reason it must give.
REFUSED = {"vg4/full": "no longer valid"}
ELSEWHERE = {"d": ("vg3/across", "vg3/there"), "e": ("vg3/across", "vg3/here")}


# --- making the disks ------------------------------------------------------------

def add_program(root, name):
    path = os.path.realpath(shutil.which(name))
    shutil.copy(path, root + "/usr/sbin/" + name)
    out = subprocess.run(["ldd", path], capture_output=True, text=True).stdout
    for word in out.split():
        if word.startswith("/"):
            os.makedirs(root + os.path.dirname(word), exist_ok=True)
            shutil.copy(word, root + word)


def add_modules(debs, work, root, wanted):
    for deb in debs:
        subprocess.run(["dpkg-deb", "-x", deb, work + "/mods"], check=True)
    names = []
    for m in wanted:
        path = (glob.glob(work + "/mods/**/" + m + ".ko*", recursive=True)
                + glob.glob(work + "/mods/**/" + m.replace("-", "_") + ".ko*",
                            recursive=True))
        if not path:
            continue                    # built into this kernel
        names.append(m + ".ko")
        to = root + "/modules/" + names[-1]
        if path[0].endswith(".zst"):
            subprocess.run(["zstd", "-dqf", path[0], "-o", to], check=True)
        else:
            shutil.copy(path[0], to)
    with open(root + "/modules/order", "w") as fh:
        fh.write("\n".join(names) + "\n")


def make(kernel, modules, out):
    def prepare(d, fh):
        fh.truncate(SIZES.get(d, 128) << 20)
        if d == "a":
            fh.write(two_partitions(SIZES["a"] << 11))

    boot(kernel, modules, out, "lvmboot",
         DISKS + "".join(ENCRYPTED.values()), prepare, MODULES,
         ["mkfs.btrfs", "btrfs"])
    truth(out)


def boot(kernel, modules, out, name, disks, prepare, wanted, programs=(),
         timeout=600):
    """Boot the kernel with the init of tests/`name` and one drive for each
    of `disks`, which `prepare` writes first."""
    os.makedirs(out)
    work = tempfile.mkdtemp()
    try:
        subprocess.run(["dpkg-deb", "-x", kernel, work + "/deb"], check=True)
        root = work + "/root"
        for d in ("bin", "sbin", "usr/sbin", "modules", "etc/lvm", "proc",
                  "sys", "dev"):
            os.makedirs(os.path.join(root, d))
        shutil.copy(shutil.which("busybox"), root + "/bin/busybox")
        shutil.copy(HERE + "/%s/init" % name, root + "/init")
        os.chmod(root + "/init", 0o700)
        for program in ("lvm", "mke2fs", "cryptsetup",
                        "thin_check") + tuple(programs):
            add_program(root, program)
        for command in LVM_COMMANDS:
            os.symlink("lvm", root + "/usr/sbin/" + command)
        shutil.copy("/etc/mke2fs.conf", root + "/etc/mke2fs.conf")
        with open(root + "/etc/lvm/lvm.conf", "w") as fh:
            fh.write(LVM_CONF)
        add_modules(modules, work, root, wanted)
        names = "\n".join(os.path.relpath(os.path.join(d, f), root)
                          for d, ds, fs in os.walk(root) for f in ds + fs)
        with open(work + "/initrd", "wb") as fh:
            subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=root,
                           input=names.encode(), stdout=fh, check=True)
        drives = []
        for d in disks:
            path = os.path.join(os.path.abspath(out), d + ".raw")
            with open(path, "wb") as fh:
                prepare(d, fh)
            drives += ["-drive", "file=%s,format=raw,if=virtio" % path]
        try:
            subprocess.run(
                ["qemu-system-x86_64", "-cpu", "max,la57=off", "-m", "1024",
                 "-smp", "2", "-display", "none", "-no-reboot", "-nic", "none",
                 "-kernel", glob.glob(work + "/deb/boot/vmlinuz*")[0], "-initrd",
                 work + "/initrd", "-append",
                 "console=ttyS0 rdinit=/init quiet panic=1", "-serial",
                 "file:" + os.path.abspath(out) + "/console.txt", "-monitor",
                 "none"] + drives, stdin=subprocess.DEVNULL, check=True,
                timeout=timeout)
        except subprocess.TimeoutExpired:
            # What it was doing when it stopped answering.
            with open(out + "/console.txt", errors="replace") as fh:
                print("The machine did not finish. Its last words:\n" +
                      "".join(fh.readlines()[-40:]), file=sys.stderr)
            raise
    finally:
        shutil.rmtree(work)


def two_partitions(sectors):
    mbr = bytearray(512)
    half = sectors // 2
    for i, (start, count) in enumerate(((2048, half),
                                        (half + 4096, half - 4096))):
        struct.pack_into("<8B2I", mbr, 446 + 16 * i, 0, 0, 0, 0, 0x8E, 0, 0,
                         0, start, count)
    mbr[510:] = b"\x55\xAA"
    return bytes(mbr)


# --- checking --------------------------------------------------------------------

def read_line(t, x):
    kind, _, rest = x.partition(" ")
    if kind == "VOLUME":
        name, size, digest = rest.split()
        t["volumes"][name] = (int(size), digest)
    elif kind == "FILE":
        name, path, digest = rest.split()
        t["files"].setdefault(name, {})[path] = digest
    elif kind == "REMOVED":
        name, path = rest.split()
        t["files"][name][path] = None
    elif kind == "SEGMENT":
        name, typ, start, count, where = rest.split("|")
        t["segments"].setdefault(name, []).append(
            (typ, int(start), int(count), where))


def truth(folder):
    """What the machine wrote: volumes, files, and where LVM put them."""
    t = {"volumes": {}, "files": {}, "segments": {}}
    with open(folder + "/console.txt", errors="replace") as fh:
        lines = fh.read().replace("\r", "").split("\n")
    # What the command said comes after the line.
    wrong = [y for n, x in enumerate(lines) if x.startswith(
        ("FAILED", "NOT LOADED")) for y in lines[n:n + 4]]
    if wrong or "TRUTH-END" not in lines:
        raise SystemExit("The machine did not finish cleanly:\n" +
                         "\n".join(wrong or lines[-40:]))
    for x in lines:
        try:
            read_line(t, x)
        except (KeyError, ValueError):
            raise SystemExit("The machine wrote a line that is not one of "
                             "its own:\n%r" % x)
    return t


def digest(reader):
    h = hashlib.sha256()
    for at in range(0, reader.size, 1 << 20):
        h.update(reader.read_at(at, 1 << 20))
    return h.hexdigest()


class Check(crosscheck_knownstate.Check):

    def add(self, area, name, item, good, detail=""):
        self(area, "%s: %s" % (name, item), bool(good), detail)

    def eq(self, area, name, item, got, want):
        self.add(area, name, item, got == want,
                 "Strata %r, Linux %r" % (got, want))


class Decrypted(object):
    bytes_per_sector = 512

    def __init__(self, vault):
        self.vault = vault
        self.size = vault.plaintext_size

    def read_at(self, offset, length):
        if offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        lo = offset // 4096 * 4096
        hi = -(-(offset + length) // 4096) * 4096
        return self.vault.read(lo, hi - lo)[offset - lo:][:length]


def files(fs, node, path=""):
    for e in fs.listdir(node):
        if e["name"] in (".", "..", "lost+found"):
            continue
        name = path + e["name"]
        if e.get("is_dir"):
            for got in files(fs, nodes.node_of(e), name + "/"):
                yield got
        elif not e.get("deleted"):
            yield name, e


def check_disk(c, folder, d, t):
    image = ewf.open_image("%s/%s.raw" % (folder, d))
    layout = volume.scan(image)
    source = image
    if d == "c":
        part = layout["partitions"][0]
        c.eq("encrypted disk", d, "is seen as LUKS", part["detected"], "LUKS")
        vault = luks.Luks(image, image.size)
        got = vault.unlock(PASSWORD)
        c.eq("encrypted disk", d, "unlocks", got["unlocked"], True)
        source = Decrypted(vault)
        volume.unlocked(layout, part["offset"], vault)
        volume.open_lvm(source, layout, part, vault.payload_offset)
    group = {"a": "vg0", "b": "vg1", "c": "vg2",
             "f": "vg4"}.get(d, "vg3")
    shown = {p["slot"]: p for p in layout["partitions"]
             if p["type"] == "Logical volume"}
    notes = " ".join(p.get("note") or "" for p in layout["partitions"])
    elsewhere = ELSEWHERE.get(d, ())
    want = {n for n in t["volumes"] if n.startswith(group + "/")
            and n not in REFUSED and n not in elsewhere}
    c.eq("volumes", d, "listed", sorted(shown), sorted(want))
    for name in sorted(REFUSED):
        if name.startswith(group + "/"):
            c.add("volumes not read", name, "is named with the reason",
                  name in notes and REFUSED[name] in notes, notes)
    for name in elsewhere:
        c.add("volumes not read", name, "is said to be partly elsewhere",
              "%s (a part of it is on a disk that is not" % name in notes,
              notes)
    for name in sorted(want & set(shown)):
        p = shown[name]
        r = volume.region(source, layout, p)
        size, sha = t["volumes"][name]
        c.eq("contents", name, "size", r.size, size)
        c.eq("contents", name, "SHA-256", digest(r), sha)
        if name not in t["files"]:
            continue
        fs = ntfs.open_fs(r)
        got = {}
        for path, e in files(fs, fs.root_node):
            data = fs.read_file(e)
            got[path] = hashlib.sha256(data).hexdigest()
            runs = volume.place_runs(layout, p["offset"],
                                     fs.stat(e).get("runs") or [])
            skip = 0 if source is image else vault.payload_offset
            raw = b"".join(source.read_at(x["absolute"] - skip, x["length"])
                           for x in runs if x.get("absolute") is not None)
            c.eq("positions", name, path + ": bytes at the place given",
                 hashlib.sha256(raw[:len(data)]).hexdigest(), got[path])
        for path, sha in sorted(t["files"][name].items()):
            c.eq("files", name, path, got.get(path), sha)
    # Everything on the disk is under one entry, and only one.
    if d != "c":
        spans = []
        for p in layout["partitions"]:
            # What a snapshot or thin volume reads is in its store or pool.
            if not p.get("container") and not p.get("shared"):
                r = layout.regions.get(p["offset"])
                spans += volume.spans(r) if r else \
                    [(p["offset"], p["offset"] + p["size"])]
        spans.sort()
        twice = [a for a, b in zip(spans, spans[1:]) if a[1] > b[0]]
        c.eq("coverage", d, "nothing listed twice", twice, [])
        lost = sum(max(0, b[0] - a[1]) for a, b in zip(spans, spans[1:]))
        c.eq("coverage", d, "bytes under no entry, but for the first sector "
             "of each partition", lost, 1024 if d == "a" else 0)


def check_group(c, folder, t):
    """The volume group over two disks, from the images of both."""
    paths = ["%s/%s.raw" % (folder, d) for d in "eadf"]
    got = mdraid.look(paths)
    c.eq("two disks together", "vg3", "found on the disks",
         [s["title"] for s in got["sets"]],
         ["LVM volume group vg3, over 2 disks"])
    image = raid.RaidImage(got["sets"][0]["definition"])
    layout = volume.scan(image)
    shown = {p["slot"]: p for p in layout["partitions"]
             if p["type"] == "Logical volume"}
    c.eq("two disks together", "vg3", "volumes listed", sorted(shown),
         sorted(n for n in t["volumes"] if n.startswith("vg3/")))
    for name, p in sorted(shown.items()):
        r = volume.region(image, layout, p)
        size, sha = t["volumes"][name]
        c.eq("two disks together", name, "size", r.size, size)
        c.eq("two disks together", name, "SHA-256", digest(r), sha)
        fs = ntfs.open_fs(r)
        got = {}
        for path, e in files(fs, fs.root_node):
            data = fs.read_file(e)
            got[path] = hashlib.sha256(data).hexdigest()
            raw = b"".join(image.read_at(x["absolute"], x["length"])
                           for x in volume.place_runs(
                               layout, p["offset"],
                               fs.stat(e).get("runs") or []))
            c.eq("two disks together", name, path + ": bytes at the place "
                 "given", hashlib.sha256(raw[:len(data)]).hexdigest(),
                 got[path])
        for path, sha in sorted(t["files"][name].items()):
            c.eq("two disks together", name, path, got.get(path), sha)


def check_encrypted(c, folder, t, name, disks):
    """What is spread over disks that are each encrypted, or some of them,
    from the images of all of them, unlocked one after another."""
    some = [d for d in disks if d in PLAIN]
    area = "disks of which some are encrypted" if some else \
        "encrypted disks together"
    look = mdraid.look(["%s/%s.raw" % (folder, d) for d in disks])
    c.eq(area, name, "offered to be opened as one",
         [s["title"] for s in look["sets"]][-1:],
         ["1 disk with encrypted volumes and 1 with part of a volume whose "
          "other disks were not found" if some else
          "2 disks with encrypted volumes"])
    image = raid.RaidImage(look["sets"][-1]["definition"])
    layout = volume.scan(image)
    vaults, inners = {}, []
    if some:
        c.eq(area, name, "volumes listed before",
             [p["slot"] for p in layout["partitions"]
              if p["type"] == "Logical volume"], ["vg6/open"])
    for part in [p for p in layout["partitions"]
                 if p["detected"] == "LUKS" or not some]:
        c.eq(area, name, "is seen as LUKS", part["detected"], "LUKS")
        vault = luks.Luks(volume.region(image, layout, part), part["size"])
        c.eq(area, name, "unlocks", vault.unlock(PASSWORD)["unlocked"], True)
        volume.unlocked(layout, part["offset"], vault)
        vaults[part["offset"]] = vault
        inners.append(together.Inner(layout, part, Decrypted(vault)))
    inners += together.not_encrypted(layout)
    c.eq(area, name, "found to belong together",
         together.of_one_group(inners, inners[0]), inners)
    c.eq(area, name, "disks", len(inners), len(disks))
    together.open_all(layout, inners)

    def stored(at, length):
        base = max(i.offset for i in inners if i.offset <= at)
        if base not in vaults:
            return image.read_at(at, length)
        return vaults[base].read(at - base - vaults[base].payload_offset,
                                 length)

    shown = {p["slot"] if p["type"] == "Logical volume" else p["label"]: p
             for p in layout["partitions"]
             if p["type"] in ("Logical volume", "Btrfs volume")}
    want = [n for n in t["files"] if n.split("/")[0] == name]
    c.eq(area, name, "volumes listed", sorted(shown), sorted(want))
    for title in sorted(set(want) & set(shown)):
        p = shown[title]
        r = volume.region(image, layout, p)
        if title in t["volumes"]:
            c.eq(area, title, "size", r.size, t["volumes"][title][0])
            c.eq(area, title, "SHA-256", digest(r), t["volumes"][title][1])
        fs = ntfs.open_fs(r)
        got = {}
        for path, e in files(fs, fs.root_node):
            data = fs.read_file(e)
            got[path] = hashlib.sha256(data).hexdigest()
            runs = volume.place_runs(layout, p["offset"],
                                     fs.stat(e).get("runs") or [])
            raw = b"".join(stored(x["absolute"], x["length"]) for x in runs)
            c.eq(area, title, path + ": bytes at the place given",
                 hashlib.sha256(raw[:len(data)]).hexdigest(), got[path])
        for path, sha in sorted(t["files"][title].items()):
            c.eq(area, title, path, got.get(path), sha)
    image.close()


def write_results(path, c, t):
    lines = ["# LVM2 disks made by Linux: results", "",
             "Generated by `tests/crosscheck_lvm.py`: volumes made by Linux's "
             "own LVM in a virtual machine, and what Strata reads from the "
             "disks against the digests Linux gave of each volume and file.",
             "", "| Area | Agree | Differ |", "|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d |" % (a, rs.count(True),
                                           rs.count(False)))
    lines += ["", "| Volume | Bytes | Made of |", "|---|---|---|"]
    for name, (size, _) in sorted(t["volumes"].items()):
        lines.append("| %s | %d | %s |" % (name, size, "; ".join(
            "%s, %d extents%s" % (typ, count, " on " + where if where else "")
            for typ, _, count, where in t["segments"][name])))
    lines += [""] + ["- DIFFERS %s: %s: %s" % (r[0], r[1], r[3])
                     for r in c.rows if not r[2]]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines).rstrip("\n") + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="what", required=True)
    m = sub.add_parser("make")
    m.add_argument("--kernel", required=True)
    m.add_argument("--modules", action="append", required=True)
    m.add_argument("--out", required=True)
    k = sub.add_parser("check")
    k.add_argument("folder")
    k.add_argument("--results")
    args = ap.parse_args(argv)
    if args.what == "make":
        make(args.kernel, args.modules, args.out)
        return 0
    t = truth(args.folder)
    c = Check()
    for d in DISKS:
        check_disk(c, args.folder, d, t)
    check_group(c, args.folder, t)
    for name, disks in ENCRYPTED.items():
        check_encrypted(c, args.folder, t, name, disks)
    print("%d checks agree, %d differ" % (sum(1 for r in c.rows if r[2]),
                                          len(c.failed)))
    for area, item, good, detail in c.failed[:40]:
        print("  DIFF %s %s: %s" % (area, item, str(detail)[:300]))
    if args.results:
        write_results(args.results, c, t)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
