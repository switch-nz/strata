#!/usr/bin/env python3
"""Compare Strata with the tools that make Apple's disk images and Android's
sparse images.

    crosscheck_apple.py [--hdiutil] [--samples DIR] [--keep DIR]
                        [--results FILE]

`--hdiutil` (macOS): hdiutil makes images of every kind, macOS writes to those
that can be written to, and reads each back through its own driver; Strata must
read the same bytes. Without it, on Linux: img2simg makes Android sparse images
and simg2img reads ones the test builds; `--samples` holds a sparse image of
the dfVFS project, which is compared with the library libmodi. `--keep` leaves
the smaller images hdiutil made in a folder."""
import argparse
import ctypes
import hashlib
import os
import plistlib
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_sparse as build  # noqa: E402
from engine import ewf  # noqa: E402

MIB = 1 << 20


class Check:
    def __init__(self):
        self.rows = []

    def add(self, area, item, good, detail=""):
        self.rows.append((area, item, bool(good), detail))
        print("%-5s %s: %s %s" % ("ok" if good else "DIFFER", area, item,
                                  "" if good else detail), flush=True)


def run(*argv, said=None):
    done = subprocess.run(argv, capture_output=True, input=said)
    if done.returncode:
        raise RuntimeError("%s: %s" % (" ".join(argv[:3]), done.stderr.decode(
            "utf-8", "replace").strip()))
    return done.stdout


def digest(read, size):
    got = hashlib.sha256()
    for at in range(0, size, 4 * MIB):
        got.update(read(at, min(4 * MIB, size - at)))
    return got.hexdigest()


def compare(c, area, item, path, size, want, findings=(), checksums=False,
            password=None):
    try:
        img = ewf.open_image(path, password)
    except Exception as exc:
        c.add(area, item, False, "not opened: %s" % exc)
        return
    try:
        c.add(area, item + ", size", img.size == size,
              "%d, not %d" % (img.size, size))
        c.add(area, item + ", every byte",
              digest(img.read_at, img.size) == want, "content differs")
        odd = [f for f in img.info()["findings"]
               if not any(t in f for t in findings)]
        c.add(area, item + ", nothing reported wrong", not odd,
              "; ".join(odd))
        if checksums:
            note = img.verify()["note"]
            c.add(area, item + ", stored checksums",
                  note.startswith("All "), note)
    finally:
        img.close()


# -- Android ----------------------------------------------------------------

def android(c, tmp):
    rng = random.Random(1)
    for block in (1024, 4096, 65536):
        raw = os.path.join(tmp, "raw")
        with open(raw, "wb") as fh:
            for _ in range(300):
                kind = rng.randrange(4)
                n = block * rng.randrange(1, 5)
                fh.write(bytes(n) if kind == 0 else
                         rng.randbytes(4) * (n // 4) if kind == 1 else
                         rng.randbytes(n))
        size = os.path.getsize(raw)
        with open(raw, "rb") as fh:
            want = hashlib.sha256(fh.read()).hexdigest()
        out = os.path.join(tmp, "made.simg")
        run("img2simg", raw, out, str(block))
        compare(c, "Android, made by img2simg", "%d-byte blocks" % block, out,
                size, want, ["unspecified"])
    for i in range(10):
        chunks = []
        for _ in range(40):
            kind = rng.choice((build.RAW, build.FILL, build.DONT_CARE))
            n = rng.randrange(1, 6)
            chunks.append((kind, n, {
                build.RAW: rng.randbytes(n * 4096),
                build.FILL: rng.randbytes(4)}.get(kind, b"")))
        chunks.append((build.CRC, 0, b""))
        data, _disk = build.android(chunks)
        path, out = os.path.join(tmp, "b.simg"), os.path.join(tmp, "b.raw")
        with open(path, "wb") as fh:
            fh.write(data)
        run("simg2img", path, out)
        with open(out, "rb") as fh:
            disk = fh.read()
        # simg2img leaves the end of the file out if it is left out.
        disk += bytes(sum(n for _k, n, _d in chunks) * 4096 - len(disk))
        compare(c, "Android, read by simg2img", "image %d" % (i + 1), path,
                len(disk), hashlib.sha256(disk).hexdigest(), ["unspecified"])


def android_parts(c, tmp):
    """Images split for flashing by simg2simg, against simg2img's reading of
    all the parts, and of all but one."""
    rng = random.Random(2)
    for i, name in enumerate(("super.img_sparsechunk", "system.img", "p")):
        d = os.path.join(tmp, "parts%d" % i)
        os.makedirs(d)
        chunks = []
        for _ in range(400):
            kind = rng.choice((build.RAW, build.RAW, build.FILL,
                               build.DONT_CARE))
            n = rng.randrange(1, 40)
            chunks.append((kind, n, {
                build.RAW: rng.randbytes(n * 4096),
                build.FILL: rng.randbytes(4)}.get(kind, b"")))
        chunks.append((build.RAW, 1, rng.randbytes(4096)))
        whole = os.path.join(tmp, "whole.simg")
        with open(whole, "wb") as fh:
            fh.write(build.android(chunks)[0])
        run("simg2simg", whole, os.path.join(d, name), str(1500000 + i * 77777))
        parts = sorted(os.listdir(d), key=lambda n: int(n.split(".")[-1]))
        size = sum(n for _k, n, _d in chunks) * 4096
        for gone in (None, parts[len(parts) // 2]):
            if gone:
                os.remove(os.path.join(d, gone))
                parts.remove(gone)
            out = os.path.join(tmp, "joined.raw")
            run("simg2img", *([os.path.join(d, n) for n in parts] + [out]))
            with open(out, "rb") as fh:
                disk = fh.read()
            os.remove(out)
            for first in (parts[0], parts[-1]):
                compare(c, "Android, split by simg2simg",
                        "%s, %d parts%s, from %s" % (
                            name, len(parts), ", one gone" if gone else "",
                            first), os.path.join(d, first), size,
                        hashlib.sha256(disk).hexdigest(),
                        ["missing", "unspecified"] if gone
                        else ["unspecified"])


def samples(c, folder):
    import pymodi
    path = os.path.join(folder, "hfsplus.sparseimage")
    ref = pymodi.handle()
    ref.open(path)
    size = ref.get_media_size()
    compare(c, "Apple, dfVFS sample read by libmodi", "hfsplus.sparseimage",
            path, size, hashlib.sha256(ref.read_buffer(size)).hexdigest())
    path = os.path.join(folder, "hfsplus_zlib.dmg")
    ref = pymodi.handle()
    ref.open(path)
    size = ref.get_media_size()
    compare(c, "Apple, dfVFS sample read by libmodi", "hfsplus_zlib.dmg",
            path, size, hashlib.sha256(ref.read_buffer(size)).hexdigest(),
            ["unused space"], checksums=True)


# -- Apple ------------------------------------------------------------------

class Attached:
    """An image attached by macOS, without mounting what is on it."""

    def __init__(self, path, *how, said=None):
        if path.endswith(".asif"):
            # hdiutil does not know this format; diskutil does.
            only = ("--readOnly",) if "-readonly" in how else ()
            got = run("diskutil", "image", "attach", "--noMount", *only,
                      path).decode()
            names = re.findall(r"/dev/disk\d+", got)
            if not names:
                raise RuntimeError("attached as what? %r" % got)
        else:
            got = plistlib.loads(run(
                "hdiutil", "attach", "-nomount", "-plist", *how,
                *(("-stdinpass",) if said else ()), path, said=said))
            names = [e["dev-entry"] for e in got["system-entities"]]
        self.whole = min(names, key=len)
        self.raw = self.whole.replace("/dev/disk", "/dev/rdisk")

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        for _ in range(5):
            try:
                run("hdiutil", "detach", self.whole)
                return
            except RuntimeError:
                run("sync")
        run("hdiutil", "detach", "-force", self.whole)

    def size(self):
        got = plistlib.loads(run("diskutil", "info", "-plist", self.whole))
        return got.get("TotalSize") or got["Size"]


def as_macos_reads(path, said=None):
    """(size, SHA-256) of the disk in an image, read by macOS."""
    with Attached(path, "-readonly", "-noverify", said=said) as disk:
        size = disk.size()
        fd = os.open(disk.raw, os.O_RDONLY)
        try:
            return size, digest(lambda at, n: os.pread(fd, n, at), size)
        finally:
            os.close(fd)


def discard(fd, at, length):
    """DKIOCUNMAP: tell the disk that these bytes are not needed."""
    import fcntl
    extent = ctypes.create_string_buffer(struct.pack("=QQ", at, length), 16)
    fcntl.ioctl(fd, 0x8010641F, struct.pack("=QII", ctypes.addressof(extent),
                                            1, 0))


def scatter(path, places, seed, sizes=(4096,), discards=(), said=None):
    rng = random.Random(seed)
    with Attached(path, said=said) as disk:
        fd = os.open(disk.raw, os.O_RDWR)
        try:
            for at in places:
                os.pwrite(fd, rng.randbytes(rng.choice(sizes)), at)
            for at, length in discards:
                discard(fd, at, length)
        finally:
            os.close(fd)


def growing(c, tmp, keep):
    rng = random.Random(7)
    for kind, end in (("SPARSE", ".sparseimage"),
                      ("SPARSEBUNDLE", ".sparsebundle")):
        for name, mib, bands in (("small", 40, 9), ("large", 2600, 2200)):
            path = os.path.join(tmp, name + end)
            run("hdiutil", "create", "-type", kind, "-size", "%dm" % mib,
                "-layout", "NONE", path)
            places = [n * MIB + 4096 * rng.randrange(256)
                      for n in rng.sample(range(mib), bands)]
            scatter(path, places, mib)
            size, want = as_macos_reads(path)
            compare(c, "Apple, written and read by macOS", name + end, path,
                    size, want)
            if keep and name == "small":
                (shutil.copytree if os.path.isdir(path) else shutil.copy)(
                    path, os.path.join(keep, name + end))
    img = ewf.open_image(os.path.join(tmp, "large.sparseimage"))
    c.add("Apple, written and read by macOS",
          "large.sparseimage has more than one list of bands",
          img.nodes > 1, "%d" % img.nodes)
    img.close()


def newest(c, tmp, keep):
    """ASIF, which macOS makes from version 26 on."""
    rng = random.Random(11)
    for name, mib in (("small", 40), ("large", 200000)):
        path = os.path.join(tmp, name + ".asif")
        try:
            run("diskutil", "image", "create", "blank", "--format", "ASIF",
                "--size", "%dm" % mib, "--fs", "None", path)
        except RuntimeError as exc:
            print("not made here: ASIF (%s)" % exc)
            return
        places = [n * MIB + 4096 * rng.randrange(200)
                  for n in rng.sample(range(mib - 2), 20)] + [0]
        scatter(path, places, mib, (512, 4096, 65536, 1536 * 1024))
        size, want = as_macos_reads(path)
        compare(c, "Apple, written and read by macOS", name + ".asif", path,
                size, want)
        area = "Apple, written and read by macOS"
        try:
            scatter(path, (), 0, discards=[
                (places[-1], MIB), (places[0] // MIB * MIB, 2 * MIB),
                (places[1] // MIB * MIB, 512 * 1024)])
        except (OSError, RuntimeError) as exc:
            print("nothing discarded: %s" % exc)
        else:
            size, want = as_macos_reads(path)
            compare(c, area, name + ".asif after discarding", path, size,
                    want, ["discarded"])
        if keep and name == "small":
            shutil.copy(path, os.path.join(keep, name + ".asif"))


def fixed(c, tmp, keep):
    folder = os.path.join(tmp, "files")
    os.mkdir(folder)
    rng = random.Random(3)
    for i in range(60):
        with open(os.path.join(folder, "f%02d" % i), "wb") as fh:
            fh.write(rng.randbytes(rng.randrange(60000)) if i % 3 else
                     b"%d and again " % i * rng.randrange(9000))
    first = os.path.join(tmp, "first.dmg")
    run("hdiutil", "create", "-srcfolder", folder, "-fs", "HFS+", "-format",
        "UDRW", "-volname", "Known", "-size", "24m", first)
    for fmt in ("UDRW", "UDRO", "UDCO", "UDZO", "UDBZ", "ULFO", "ULMO",
                "UDSP", "UDSB"):
        path = os.path.join(tmp, "as-" + fmt)
        try:
            run("hdiutil", "convert", first, "-format", fmt, "-o", path)
        except RuntimeError as exc:
            print("not made here: %s (%s)" % (fmt, exc))
            continue
        path = [os.path.join(tmp, n) for n in os.listdir(tmp)
                if n.startswith("as-" + fmt)][0]
        size, want = as_macos_reads(path)
        compare(c, "Apple, made and read by macOS", fmt, path, size, want,
                ["unused space"],
                checksums=fmt not in ("UDRW", "UDSP", "UDSB"))
        if keep and os.path.isfile(path):
            shutil.copy(path, os.path.join(keep, os.path.basename(path)))
    parts = os.path.join(tmp, "parts")
    os.mkdir(parts)
    source = os.path.join(tmp, "as-UDZO.dmg")
    try:
        run("hdiutil", "segment", "-segmentCount", "3", "-o",
            os.path.join(parts, "set"), source)
    except RuntimeError as exc:
        print("not made here: segments (%s)" % exc)
        return
    size, want = as_macos_reads(source)
    print("parts:", sorted(os.listdir(parts)))
    compare(c, "Apple, made and read by macOS", "UDZO in several files",
            os.path.join(parts, "set.dmg"), size, want, ["unused space"],
            checksums=True)
    if keep:
        shutil.copytree(parts, os.path.join(keep, "parts"))


def encrypted(c, tmp, keep):
    """Each kind of image, encrypted, with a password that is not ASCII."""
    area = "Apple, encrypted by macOS"
    password = "Known st\u00e4te"
    said = password.encode("utf-8")
    rng = random.Random(5)
    for bits in (128, 256):
        how = ("-encryption", "AES-%d" % bits, "-stdinpass")
        made = []
        for kind, end in (("UDIF", ".dmg"), ("SPARSE", ".sparseimage"),
                          ("SPARSEBUNDLE", ".sparsebundle")):
            path = os.path.join(tmp, "secret%d%s" % (bits, end))
            run("hdiutil", "create", "-type", kind, "-size", "40m", "-layout",
                "NONE", *how, path, said=said)
            places = [n * MIB + 4096 * rng.randrange(256)
                      for n in rng.sample(range(40), 12)]
            scatter(path, places, bits, (4096, 65536), said=said)
            made.append((kind, path))
        for fmt in ("UDZO", "ULFO"):
            path = os.path.join(tmp, "secret%d-%s.dmg" % (bits, fmt))
            run("hdiutil", "convert", os.path.join(tmp, "first.dmg"),
                "-format", fmt, *how, "-o", path, said=said)
            made.append((fmt, path))
        for kind, path in made:
            name = "%s, AES-%d" % (kind, bits)
            size, want = as_macos_reads(path, said)
            for wrong in (None, "known st\u00e4te"):
                try:
                    ewf.open_image(path, wrong).close()
                    good = False
                except ewf.PasswordNeeded:
                    good = True
                except ewf.UnsupportedContainer as exc:
                    print("%s: %s" % (name, exc))
                    good = False
                c.add(area, "%s, %s" % (name, "a wrong password" if wrong
                                        else "no password"), good)
            compare(c, area, name, path, size, want, ["unused space"],
                    password=password)


def report(c, versions):
    out = ["# Apple and Android disk images: comparison results", "",
           "`tests/crosscheck_apple.py`; %s." % ", ".join(versions), "",
           "| Images | Checks | Agree | Differ |", "|---|---|---|---|"]
    for area in sorted({r[0] for r in c.rows}):
        rows = [r for r in c.rows if r[0] == area]
        good = sum(r[2] for r in rows)
        out.append("| %s | %d | %d | %d |" % (area, len(rows), good,
                                              len(rows) - good))
    bad = [r for r in c.rows if not r[2]]
    if bad:
        out += ["", "## Differences", ""]
        out += ["- %s, %s: %s" % (a, i, d) for a, i, _g, d in bad]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--hdiutil", action="store_true")
    ap.add_argument("--samples")
    ap.add_argument("--keep")
    ap.add_argument("--results")
    args = ap.parse_args()
    c = Check()
    tmp = tempfile.mkdtemp(prefix="strata-apple-")
    versions = []
    try:
        if args.hdiutil:
            if args.keep:
                os.makedirs(args.keep, exist_ok=True)
            versions = ["macOS " + run("sw_vers", "-productVersion")
                        .decode().strip()]
            for part in (growing, newest, fixed, encrypted):
                try:
                    part(c, tmp, args.keep)
                except (OSError, RuntimeError) as exc:
                    c.add("The run", part.__name__, False, str(exc))
                    print(subprocess.run(
                        ["diskutil", "image", "attach", "--help"],
                        capture_output=True).stdout.decode()
                        if part is newest else "")
        else:
            versions = []
            if args.samples:
                import pymodi
                versions.append("libmodi " + pymodi.get_version())
                samples(c, args.samples)
            android(c, tmp)
            android_parts(c, tmp)
            versions.append("img2simg and simg2img from "
                            "android-sdk-libsparse-utils")
    finally:
        shutil.rmtree(tmp, True)
    text = report(c, versions)
    print(text)
    if args.results:
        with open(args.results, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if not c.rows or any(not r[2] for r in c.rows) else 0


if __name__ == "__main__":
    sys.exit(main())
