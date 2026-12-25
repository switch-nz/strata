#!/usr/bin/env python3
"""Compare Strata with Linux on disc images (ISO 9660, Joliet, Rock Ridge).

    crosscheck_iso.py make --kernel K.deb --modules M.deb... --out DIR
    crosscheck_iso.py check DIR [--results FILE]

`make` writes disc images with genisoimage and xorriso: every kind of names,
files left out of one tree, several sessions, compressed files, one that also
has a partition table. It then boots a kernel from Ubuntu's own packages in
QEMU, where Linux's isofs mounts each tree of each image, and writes down what
it reads. `check` reads the same trees with Strata and compares every name,
size, time, mode and digest."""
import argparse
import hashlib
import os
import random
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import crosscheck_lvm as lvmcheck  # noqa: E402
from engine import ewf, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402

MODULES = ("cdrom", "isofs")
IMAGES = ("rock", "joliet", "plain", "multi", "grown", "zisofs", "hybrid")
SECTOR = 2048


# --- making the discs ------------------------------------------------------------

def write(path, content, when):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(content)
    os.utime(path, (when, when))


def files(root):
    r = random.Random(9660)
    when = 1700000001
    for name, size in (
            ("readme.txt", 5000), ("a long name with spaces.txt", 2048),
            ("empty", 0), ("one", 1), ("folder/inside.bin", 70001),
            ("folder/" + "n" * 200 + ".dat", 300),
            ("notes.tar.gz", 4097), ("no extension.", 10),
            ("left out of joliet.doc", 9000), ("left out of rock.doc", 9100),
            ("\u0101\u014d\u6587\u4ef6.txt", 123), ("later removed.jpg", 30000),
            ("later changed.txt", 4000),
            ("1/2/3/4/5/6/7/8/9/10/deep.txt", 77)):
        when += 86400 * 3 + 7
        write(os.path.join(root, name), r.randbytes(size)
              if hasattr(r, "randbytes") else
              bytes(r.getrandbits(8) for _ in range(size)), when)
    for n in range(300):
        write(os.path.join(root, "many/file %03d.txt" % n), b"%d\n" % n, when)
    os.symlink("../folder/inside.bin", root + "/many/link")
    os.symlink("/etc/" + "/".join("part%d" % n for n in range(60)),
               root + "/many/long link")
    os.chmod(root + "/one", 0o700)
    for d, _ds, _fs in os.walk(root):
        os.utime(d, (when, when))


def discs(out):
    work = tempfile.mkdtemp()
    env = dict(os.environ, LC_ALL="C.UTF-8", TZ="Pacific/Auckland")

    def run(*args):
        subprocess.run(args, check=True, env=env, cwd=work,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        files(work + "/a")
        shutil.copytree(work + "/a", work + "/b", symlinks=True)
        os.unlink(work + "/b/later removed.jpg")
        write(work + "/b/later changed.txt", b"changed\n", 1750000000)
        write(work + "/b/folder/new.txt", b"new\n", 1750000000)
        write(work + "/boot.img", bytes(range(256)) * 8, 1750000000)
        # A link that takes two records: Linux gives up on the name of one that
        # genisoimage wrote, and genisoimage on a disc that has one.
        for d in "ab":
            shutil.move(work + "/%s/many/long link" % d, work + "/" + d + "l")
        geniso = ["genisoimage", "-quiet", "-input-charset", "utf-8", "-D"]
        to = os.path.join(os.path.abspath(out), "%s.iso")
        run(*geniso, "-R", "-J", "-joliet-long", "-V", "ROCK",
            "-hide", "left out of rock.doc",
            "-hide-joliet", "left out of joliet.doc", "-o", to % "rock", "a")
        run(*geniso, "-J", "-joliet-long", "-V", "JOLIET", "-hide",
            "left out of rock.doc", "-hide-joliet", "left out of joliet.doc",
            "-o", to % "joliet", "a")
        run(*geniso, "-l", "-V", "PLAIN", "-o", to % "plain", "a")
        # A CD written to twice: the second session follows the first after
        # the gap that a drive leaves.
        run(*geniso, "-R", "-V", "FIRST", "-o", to % "multi", "a")
        at = os.path.getsize(to % "multi") // SECTOR + 11400
        run(*geniso, "-R", "-V", "SECOND", "-C", "0,%d" % at, "-M",
            to % "multi", "-m", "later removed.jpg", "-o", "second", "b")
        with open(to % "multi", "r+b") as fh, \
                open(work + "/second", "rb") as more:
            fh.seek(at * SECTOR)
            shutil.copyfileobj(more, fh)
        for d in "ab":
            shutil.move(work + "/" + d + "l", work + "/%s/many/long link" % d)
        # A file or DVD that was added to: the first session's descriptors
        # are written over.
        run("xorriso", "-as", "mkisofs", "-R", "-J", "-joliet-long", "-V",
            "GROWN", "-o", to % "grown", "a")
        run("xorriso", "-dev", to % "grown", "-update_r", "b", "/", "-commit")
        run("xorriso", "-outdev", to % "zisofs", "-volid", "ZISOFS", "-map",
            "a", "/", "-set_filter_r", "--zisofs", "/", "--", "-commit")
        run("xorriso", "-as", "mkisofs", "-R", "-J", "-joliet-long", "-V",
            "HYBRID", "-append_partition", "2", "0xef", "boot.img",
            "-appended_part_as_gpt", "-partition_offset", "16", "-o",
            to % "hybrid", "a")
        return at
    except subprocess.CalledProcessError as exc:
        sys.exit("%s\n%s" % (exc, exc.stderr.decode("utf-8", "replace")))
    finally:
        shutil.rmtree(work)


def plan(second):
    """(name, image, mount options): one line for each tree."""
    raw = "norock,nojoliet"         # as Linux shows these: in lower case
    out = []
    for image in IMAGES:
        out.append((image + "/shown", image, "session=0,sbsector=%d" % second
                    if image == "multi" else raw if image == "plain"
                    else "defaults"))
        if image not in ("multi", "plain"):
            out.append((image + "/short", image, raw))
        if image in ("rock", "hybrid"):
            out.append((image + "/joliet", image, "norock,iocharset=utf8"))
    out.append(("multi/first", "multi", "defaults"))
    return out


def make(kernel, modules, out):
    os.makedirs(out + "/discs")
    second = discs(out + "/discs")
    lines = []
    for name, image, options in plan(second):
        options = options.replace("defaults", "map=off,iocharset=utf8")
        if "sbsector" in options:
            options = options.split(",")[1] + ",map=off"
        lines.append("%s vd%s %s" % (name, "bcdefgh"[IMAGES.index(image)],
                                     options))

    def prepare(d, fh):
        if d == "a":
            fh.write(("\n".join(lines) + "\n").encode().ljust(65536, b"\0"))
            return
        with open("%s/discs/%s.iso" % (out, d), "rb") as src:
            shutil.copyfileobj(src, fh)
        fh.write(bytes(-fh.tell() % 4096))

    lvmcheck.boot(kernel, modules, out + "/vm", "isoboot", ("a",) + IMAGES,
                  prepare, MODULES)
    truth(out)


def truth(out):
    with open(out + "/vm/console.txt", encoding="utf-8",
              errors="surrogateescape") as fh:
        text = fh.read().replace("\r", "")
    if "TRUTH-END" not in text or "FAILED" in text or "NOT LOADED" in text:
        sys.exit("the virtual machine did not finish cleanly:\n" +
                 text[-1500:])
    trees = {}
    for x in text.split("\n"):
        if x.startswith("ENTRY "):
            tree, mode, size, when, uid, gid, digest, name = \
                x[6:].split("|", 7)
            trees.setdefault(tree, {})[name] = (
                int(mode, 16), int(size), int(when), int(uid), int(gid),
                digest)
    return trees


# --- checking --------------------------------------------------------------------

def listing(fs, node=None, path="/"):
    out = {}
    for e in fs.listdir(node if node is not None else fs.root_node, path):
        out[e["path"].lstrip("/")] = e
        if e["is_dir"]:
            out.update(listing(fs, e["oid"], e["path"]))
    return out


def seconds(text):
    import calendar
    import time
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def check_tree(c, name, fs, got, want, rock):
    if not rock:                    # Linux leaves out a dot at the end
        got = {p.rstrip("."): e for p, e in got.items()}
    c.eq("names", name, "every name", sorted(got), sorted(want))
    for path in sorted(set(got) & set(want)):
        e, (mode, size, when, uid, gid, digest) = got[path], want[path]
        what = "%s: %s" % (name, path[:60])
        c.eq("times", name, what, seconds(e["modified"]), when)
        if rock:
            c.eq("owners and modes", name, what,
                 (e["mode"], e["uid"], e["gid"]),
                 (stat.filemode(mode), uid, gid))
        if stat.S_ISLNK(mode):
            c.eq("links", name, what, e["link_target"], digest)
        elif stat.S_ISREG(mode):
            data = fs.read_file(e)
            c.eq("contents", name, what,
                 (e["size"], len(data), hashlib.sha256(data).hexdigest()),
                 (size, size, digest))
            c.eq("contents", name, what + ", in part",
                 fs.read_range(e, 1000, 3000), data[1000:4000])
            bare = e["oid"]
            c.eq("contents", name, what + ", by its handle",
                 fs.read_file({"oid": bare}) == data, True)


def check(out):
    c, trees = lvmcheck.Check(), truth(out)
    for image in IMAGES:
        img = ewf.RawImage("%s/discs/%s.iso" % (out, image))
        layout = volume.scan(img)
        parts = [p for p in layout["partitions"]
                 if p.get("detected") == "ISO 9660"]
        c.eq("discs", image, "one disc", len(parts), 1)
        c.eq("discs", image, "its label", parts[0]["label"],
             "SECOND" if image == "multi" else image.upper())
        fs = ntfs.open_fs(volume.region(img, layout, parts[0]))
        whole = listing(fs)
        own = {p: e for p, e in whole.items() if p.startswith("$")}
        shown = {p: e for p, e in whole.items() if p not in own}
        rock = image not in ("joliet", "plain")
        if image == "plain":
            shown = {p.lower(): e for p, e in shown.items()}
        check_tree(c, image + "/shown", fs, shown, trees[image + "/shown"],
                   rock)
        # What Strata adds: exactly the data that Linux finds in another tree
        # and not in the one shown.
        here = {v[5] for v in trees[image + "/shown"].values()}
        added = {hashlib.sha256(fs.read_file(e)).hexdigest()
                 for e in own.values() if not e["is_dir"]}
        others = {}
        for name, tree in trees.items():
            if name.startswith(image + "/"):
                others.update((v[5], p) for p, v in tree.items()
                              if stat.S_ISREG(v[0]) and v[1])
        if image == "grown":        # no descriptor leads to it any more
            others.update((v[5], p) for p, v in trees["hybrid/shown"].items()
                          if stat.S_ISREG(v[0]) and v[1])
        c.eq("only in another tree", image, "files", sorted(added),
             sorted(set(others) - here))
        # The other trees, each as if it were the only one.
        for kind in ("short", "joliet"):
            name = "%s/%s" % (image, kind)
            if name not in trees:
                continue
            alone = ntfs.open_fs(volume.region(img, layout, parts[0]))
            t = [t for t in alone.sessions[-1]
                 if t.joliet == (kind == "joliet")][0]
            t.skip = None               # without Rock Ridge
            got = {p.lstrip("/"): e for e, p in alone._walk(t)}
            if kind == "short":
                got = {p.lower(): e for p, e in got.items()}
            check_tree(c, name, alone, got, trees[name], False)
    return c, trees


def write_results(path, c, what="Disc images", how=(
        "`tests/crosscheck_iso.py`: disc images written by genisoimage and "
        "xorriso, each tree of names mounted by Linux in a virtual machine")):
    lines = ["# %s read by Linux: results" % what, "",
             "Generated by %s, against what Strata reads." % how, "",
             "| Area | Agree | Differ |", "|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows if r[2] is not None):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d |" % (a, rs.count(True),
                                           rs.count(False)))
    lines += [""] + ["- DIFFERS %s: %s: %s" % (r[0], r[1], r[3])
                     for r in c.rows if r[2] is False]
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
        make(args.kernel, args.modules, os.path.abspath(args.out))
        return 0
    c, _trees = check(os.path.abspath(args.folder))
    print("%d checks agree, %d differ" % (sum(1 for r in c.rows if r[2]),
                                          len(c.failed)))
    for area, item, good, detail in c.failed[:40]:
        print("  DIFF %s %s: %s" % (area, item, str(detail)[:400]))
    if args.results:
        write_results(args.results, c)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
