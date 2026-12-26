#!/usr/bin/env python3
"""EROFS volumes, read by Strata and by Linux.

`make` has mkfs.erofs make volumes of one folder in every form it knows, and
boots a Linux kernel in QEMU that mounts them and writes down what it reads.
`check` compares that with what Strata reads: names, inode numbers, types,
permissions, sizes, times, owners, links, extended attributes and the SHA-256
of all content. A volume with MicroLZMA, which Ubuntu's kernel cannot read, is
compared with what fsck.erofs unpacks from it, without its attributes.

    crosscheck_erofs.py make --kernel K.deb --modules M.deb... --out DIR
    crosscheck_erofs.py check DIR [--results FILE]

`make` must run as root, for the owners and attributes. It needs erofs-utils,
attr, and what tests/crosscheck_lvm.py needs."""

import argparse
import base64
import hashlib
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import crosscheck_lvm as lvmcheck  # noqa: E402
from engine import ewf, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402

MODULES = ["libcrc32c", "crc32c_generic", "erofs"]
# Name: (what it is, options). Compact indexes of blocks under 4096 bytes are
# left out: mkfs.erofs 1.7.1 writes ones that its own fsck.erofs refuses.
VOLUMES = {
    "plain": ("not compressed", []),
    "small": ("not compressed, blocks of 1024 bytes", ["-b1024"]),
    "wide": ("not compressed, no ends in inodes",
             ["-Eforce-inode-extended,noinline_data"]),
    "chunks": ("in chunks of 64 KB", ["--chunksize=65536"]),
    "indexed": ("in chunks of 4 KB, with long entries",
                ["--chunksize=4096", "-Eforce-chunk-indexes"]),
    "lz4": ("LZ4", ["-zlz4"]),
    "lz4long": ("LZ4, the older index", ["-zlz4", "-Elegacy-compress"]),
    "lz4small": ("LZ4, the older index, blocks of 1024 bytes",
                 ["-b1024", "-zlz4", "-Elegacy-compress"]),
    "lz4big": ("LZ4 in up to 64 KB", ["-zlz4hc,9", "-C65536"]),
    "lzma": ("MicroLZMA in up to 32 KB", ["-zlzma", "-C32768"]),
    "deflate": ("DEFLATE in up to 16 KB", ["-zdeflate", "-C16384"]),
    "both": ("LZ4 and DEFLATE", ["-zlz4hc:deflate", "-C65536"]),
    "ends": ("LZ4, ends inline", ["-zlz4", "-Eztailpacking"]),
    "together": ("LZ4, ends packed together, parts shared",
                 ["-zlz4hc", "-C65536", "-Efragments,dedupe,ztailpacking"]),
    "hidden": ("DEFLATE, whole files packed together, parts shared",
               ["-zdeflate", "-C65536", "-Eall-fragments,dedupe"]),
    "names": ("LZ4, long attribute names",
              ["-zlz4", "--xattr-prefix=trusted.long"]),
    "onetime": ("LZ4, no times of their own",
                ["-zlz4", "--ignore-mtime"]),
}
# Ubuntu's kernel does not have this method. fsck.erofs unpacks these.
BY_FSCK = ("lzma",)


def files(top):
    """A folder with what each form has to deal with."""
    r = random.Random(5)
    os.makedirs(top + "/sub/deep")
    os.makedirs(top + "/many")

    def noise(n):
        return r.getrandbits(8 * n).to_bytes(n, "little") if n else b""

    def text(n):
        words = [bytes(r.choice(b"abcdefgh ") for _ in range(
            r.randint(2, 9))) for _ in range(300)]
        out = bytearray()
        while len(out) < n:
            out += r.choice(words) + b" "
        return bytes(out[:n])

    def put(name, data):
        with open(os.path.join(top, name), "wb") as fh:
            fh.write(data)
    for n in (0, 1, 100, 4095, 4096, 4097, 8192, 12345, 65536, 200000):
        put("text%d" % n, text(n))
        put("rand%d" % n, noise(n))
    mix = b"".join(text(r.randint(1, 30000)) if r.random() < .6
                   else noise(r.randint(1, 20000)) for _ in range(200))
    put("sub/mixed", mix)
    put("sub/again", mix[:1000000])
    put("sub/shifted", b"xyz" + mix[300000:1500000])
    put("sub/zeros", bytes(5000000))
    put("sub/large", text(9000000))
    with open(top + "/sub/holes", "wb") as fh:
        fh.seek(3000000)
        fh.write(b"end")
        fh.seek(9000000)
        fh.write(text(70000))
    for i in range(900):
        put("many/a file with number %d" % i, text(r.randint(1, 3000)))
    os.symlink("../text100", top + "/sub/deep/link")
    os.symlink("x" * 300, top + "/longlink")
    os.link(top + "/text100", top + "/sub/hard")
    os.mkfifo(top + "/pipe")
    put("n" * 250, b"b")
    put("\u00e9\u65e5\u672c", b"a")
    os.chmod(top + "/text1", 0o4751)
    os.chown(top + "/text100", 1234, 70000)
    for i in range(6):
        os.setxattr(top + "/text4096", b"user.k%d" % i, b"value" * i)
    for name in ("/text8192", "/sub", "/text4097"):
        os.setxattr(top + name, b"user.k1", b"value")
    os.setxattr(top + "/sub", b"trusted.long.prefix.name", b"v" * 600)
    os.utime(top + "/text4095", ns=(0, 981173106123456789))


def make(kernel, modules, out):
    os.makedirs(out)
    work = tempfile.mkdtemp()
    files(work + "/tree")

    def prepare(d, fh):
        if d == "plan":
            fh.write("".join("%s vd%s\n" % (n, letter) for n, letter in zip(
                VOLUMES, "bcdefghijklmnopqrstuvwxyz")
                if n not in BY_FSCK).encode().ljust(65536, b"\0"))
            return
        subprocess.run(["mkfs.erofs", "-L" + d] + VOLUMES[d][1]
                       + [fh.name, work + "/tree"], check=True,
                       stdout=subprocess.DEVNULL)
        if d in BY_FSCK:
            unpacked(fh.name, work + "/" + d, out + "/%s.txt" % d)
    try:
        lvmcheck.boot(kernel, modules, out + "/vm", "erofsboot",
                      ("plan",) + tuple(VOLUMES), prepare, MODULES,
                      ("getfattr",), 1500)
    finally:
        shutil.rmtree(work)
    truth(out)


def unpacked(image, folder, listing):
    """Writes down what fsck.erofs unpacks, as the virtual machine does."""
    subprocess.run(["fsck.erofs", "--extract=" + folder, "--preserve", image],
                   check=True, stdout=subprocess.DEVNULL)
    with open(listing, "w", encoding="utf-8",
              errors="surrogateescape") as out:
        for base, dirs, names in os.walk(folder):
            for name in dirs + names:
                path = os.path.join(base, name)
                st, content = os.lstat(path), "-"
                if stat.S_ISLNK(st.st_mode):
                    content = os.readlink(path)
                elif stat.S_ISREG(st.st_mode):
                    with open(path, "rb") as fh:
                        content = hashlib.sha256(fh.read()).hexdigest()
                out.write("|".join(map(str, (
                    "-", "%x" % st.st_mode, st.st_size, int(st.st_mtime),
                    st.st_uid, st.st_gid, st.st_nlink, content,
                    os.path.relpath(path, folder)))) + "\n")


def listed(path):
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        rows = [x.rstrip("\n").split("|", 8) for x in fh]
    return {row[8]: row[:8] for row in rows}


def truth(out):
    with open(out + "/vm/console.txt", "rb") as fh:
        text = fh.read().replace(b"\r", b"").decode("utf-8",
                                                    "surrogateescape")
    if "TRUTH-END" not in text or "FAILED" in text or "NOT LOADED" in text:
        sys.exit("the virtual machine did not finish cleanly:\n" +
                 text[-1500:])
    here, attrs, name = {}, {}, None
    for x in text.split("\n"):
        if x.startswith("ENTRY "):
            volume_name, rest = x[6:].split("|", 1)
            row = rest.split("|", 8)
            here.setdefault(volume_name, {})[row[8]] = row[:8]
        elif x.startswith("ATTR "):
            volume_name, rest = x[5:].split("|", 1)
            if rest.startswith("# file: "):
                name = re.sub(r"\\(\d{3})", lambda m: chr(int(m.group(1), 8)),
                              rest[8:])
                name = name.encode("latin-1", "surrogateescape").decode()
            else:
                key, value = rest.split("=", 1)
                attrs.setdefault(volume_name, {}).setdefault(name, {})[
                    key] = value[2:]
    for name in BY_FSCK:
        here[name] = listed(out + "/%s.txt" % name)
    return here, attrs


def digest(fs, e):
    h, at = hashlib.sha256(), 0
    while at < e["size"]:
        data = fs.read_range(e, at, min(1 << 20, e["size"] - at))
        if not data:
            break
        h.update(data)
        at += len(data)
    return h.hexdigest()


def seconds(text):
    import datetime
    return int((datetime.datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")
                - datetime.datetime(1970, 1, 1)).total_seconds())


def against(name, fs, rows, attrs, who):
    """(files and folders, things that agree, [what differs]) of what `fs` has
    and what `who` read. A row of fsck.erofs has "-" for the inode number, and
    no attributes; it loses the set-user-ID bit when it sets the owner."""
    agree, wrong = 0, []

    def same(which, ours, theirs):
        nonlocal agree
        if ours == theirs:
            agree += 1
        else:
            wrong.append("%s: %s: Strata %s, %s %s" % (
                name, which, str(ours)[:150], who, str(theirs)[:150]))
    want, stack, seen = dict(rows), [(None, "/")], 0
    while stack:
        node, path = stack.pop()
        for e in fs.listdir(node, path):
            p, seen = e["path"][1:], seen + 1
            if e["is_dir"]:
                stack.append((e["inode"], e["path"]))
            row = want.pop(p, None)
            if row is None:
                wrong.append("%s: %s: only in Strata" % (name, p))
                continue
            num, mode, size, when, uid, gid, links, content = row
            mode = int(mode, 16)
            if num == "-":
                same(p + ": mode", e["mode"].lower().replace("s", "x"),
                     stat.filemode(mode & 0o171777).lower())
            else:
                same(p + ": mode", e["mode"], stat.filemode(mode))
                same(p + ": inode", e["inode"], int(num))
                same(p + ": attributes", {
                    a["name"]: base64.b64decode(a["value"]).hex()
                    for a in fs.stat(e).get("xattrs", ())}, attrs.get(p, {}))
            same(p + ": owner", (e["uid"], e["gid"]), (int(uid), int(gid)))
            if not (num == "-" and e["is_dir"]):
                same(p + ": links", e["links"], int(links))
            same(p + ": time", seconds(e["modified"]), int(when))
            if e["type"] in ("file", "symlink"):
                same(p + ": size", e["size"], int(size))
                same(p + ": content", digest(fs, e) if e["type"] == "file"
                     else fs.read_file(e).decode(), content)
    wrong += ["%s: %s: not listed" % (name, p) for p in want]
    same("damage", fs.damage_texts(), [])
    return seen, agree, wrong


def check(out, results):
    here, attrs = truth(out)
    rows = ["| Volume | What it is | Compared with | Files and folders | "
            "Things that agree | Differ |", "|---|---|---|---:|---:|---:|"]
    total, bad = 0, []
    for name, (what, _) in VOLUMES.items():
        img = ewf.open_image(os.path.join(out, "vm", name + ".raw"))
        layout = volume.scan(img)
        part = layout["partitions"][0]
        if (part.get("detected"), part.get("label")) != ("EROFS", name):
            bad.append("%s: listed as %s" % (name, part))
        who = "fsck.erofs" if name in BY_FSCK else "Linux"
        seen, agree, wrong = against(
            name, ntfs.open_fs(volume.region(img, layout, part)), here[name],
            attrs.get(name, {}), who)
        rows.append("| %s | %s | %s | %d | %d | %d |" % (
            name, what, who, seen, agree, len(wrong)))
        total += agree
        bad += wrong
    rows += ["", "%d things agree, %d differ." % (total, len(bad))]
    print("\n".join(rows))
    for line in bad[:60]:
        print("DIFF " + ascii(line))
    if results:
        with open(results, "w", encoding="utf-8") as fh:
            fh.write("# EROFS volumes against Linux\n\nWritten by "
                     "`tests/crosscheck_erofs.py`. The volumes were made by "
                     "mkfs.erofs and read by Linux's own driver, and by "
                     "fsck.erofs where that has no reader.\n\n%s\n"
                     % "\n".join(rows))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="what", required=True)
    m = sub.add_parser("make")
    m.add_argument("--kernel", required=True)
    m.add_argument("--modules", action="append", required=True)
    m.add_argument("--out", required=True)
    c = sub.add_parser("check")
    c.add_argument("dir")
    c.add_argument("--results")
    args = ap.parse_args()
    if args.what == "make":
        make(args.kernel, args.modules, os.path.abspath(args.out))
        return 0
    return check(args.dir, args.results)


if __name__ == "__main__":
    sys.exit(main())
