#!/usr/bin/env python3
"""Compare Strata with Linux on UDF volumes.

    crosscheck_udf.py make --kernel K.deb --modules M.deb... --out DIR
    crosscheck_udf.py check DIR [--results FILE]

`make` formats volumes for each kind of medium with mkudffs, and writes DVD
images with genisoimage. It boots a kernel
from Ubuntu's own packages in QEMU, where Linux's udf driver writes, changes
and deletes files, and writes down what it then reads. Discs that were written once, in parts, are built here, and Linux
reads each earlier state of them too. `check` reads the
volumes with Strata and compares every name, size, time, mode and digest."""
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

import crosscheck_iso as isocheck  # noqa: E402
import crosscheck_lvm as lvmcheck  # noqa: E402
import imagebuild_udf  # noqa: E402
from engine import ewf, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402

MODULES = ("cdrom", "crc-itu-t", "udf")
# (name, block size, mkudffs options)
VOLUMES = (
    ("stick", 512, ["--media-type=hd", "--udfrev=2.01"]),
    ("disk4k", 4096, ["--media-type=hd", "--udfrev=2.01"]),
    ("dvdram", 2048, ["--media-type=dvdram", "--udfrev=1.02"]),
    ("dvdrw", 2048, ["--media-type=dvdrw", "--udfrev=2.00"]),
    ("cdrw", 2048, ["--media-type=cdrw", "--udfrev=1.50"]),
    ("shortad", 2048, ["--media-type=hd", "--udfrev=1.50", "--ad=short",
                       "--noefe"]),
    ("longad", 2048, ["--media-type=hd", "--udfrev=2.01", "--ad=long"]),
)
READ_ONLY = ("bridge",)
NAMES = tuple(v[0] for v in VOLUMES) + READ_ONLY
# Discs written once, in parts, built here. Linux reads each state of them by
# being told where the disc ended then.
ONCE = {"once": False, "once150": True}
STATES = 6


def states():
    """The trees of a disc after each time it was written to."""
    rng, out, tree = random.Random(12), [], {}
    for n in range(STATES):
        tree = dict(tree)
        for i in range(4):
            tree["file %d.%d" % (n, i)] = rng.randbytes(rng.randrange(20000))
        tree["changed.txt"] = b"state %d" % n
        folder = dict(tree.get("folder", {}))
        folder["new in %d" % n] = rng.randbytes(3000)
        deeper = dict(folder.get("deeper", {}))
        deeper["at %d" % n] = b"%d" % n * 2500
        if n > 1:
            del tree["file %d.1" % (n - 2)], deeper["at %d" % (n - 2)]
            tree["renamed %d" % n] = tree.pop("file %d.2" % (n - 1))
        if n == 4:
            del folder["new in 0"]
        folder["deeper"] = deeper
        tree["folder"] = folder
        if n in (1, 2):
            tree["for a while"] = tree.get("for a while") or {
                "a": b"a" * 5000, "b": b"b"}
        else:
            tree.pop("for a while", None)
        out.append(tree)
    return out


def make(kernel, modules, out):
    os.makedirs(out)
    work, lines = tempfile.mkdtemp(), []
    letters = "bcdefghijklmnop"
    for (name, block, options), d in zip(VOLUMES, letters):
        lines.append("%s vd%s write bs=%d" % (name, d, block))
    for name, d in zip(READ_ONLY, letters[len(VOLUMES):]):
        lines.append("%s vd%s read bs=2048" % (name, d))
    discs = {}
    for (name, old), d in zip(ONCE.items(), letters[len(NAMES):]):
        discs[name], tables = imagebuild_udf.written_once(states(), old)
        for n, at in enumerate(tables):
            lines.append("%s-%d vd%s read bs=2048,lastblock=%d" % (
                name, n, d, imagebuild_udf.START + at))

    def prepare(d, fh):
        if d == "plan":
            fh.write(("\n".join(lines) + "\n").encode().ljust(65536, b"\0"))
            return
        if d in discs:
            fh.write(discs[d])
            return
        if d == "bridge":
            isocheck.files(work + "/a")
            subprocess.run(["genisoimage", "-quiet", "-input-charset",
                            "utf-8", "-udf", "-R", "-J", "-joliet-long",
                            "-D", "-V", "BRIDGE", "-o", work + "/iso",
                            work + "/a"], check=True,
                           env=dict(os.environ, LC_ALL="C.UTF-8"))
            with open(work + "/iso", "rb") as src:
                shutil.copyfileobj(src, fh)
            return
        _name, block, options = [v for v in VOLUMES if v[0] == d][0]
        fh.truncate(48 << 20)
        fh.flush()
        subprocess.run(["mkudffs", "--utf8", "--label=" + d.upper(),
                        "--blocksize=%d" % block] + options + [fh.name],
                       check=True, stdout=subprocess.DEVNULL)

    try:
        lvmcheck.boot(kernel, modules, out + "/vm", "udfboot",
                      ("plan",) + NAMES + tuple(ONCE), prepare, MODULES)
    finally:
        shutil.rmtree(work)
    truth(out)


def truth(out):
    with open(out + "/vm/console.txt", encoding="utf-8",
              errors="surrogateescape") as fh:
        text = fh.read().replace("\r", "")
    if "TRUTH-END" not in text or "FAILED" in text or "NOT LOADED" in text:
        sys.exit("the virtual machine did not finish cleanly:\n" +
                 text[-1500:])
    here, gone = {}, {}
    for x in text.split("\n"):
        if x.startswith("ENTRY "):
            tree, mode, size, when, uid, gid, links, digest, name = \
                x[6:].split("|", 8)
            here.setdefault(tree, {})[name] = (
                int(mode, 16), int(size), int(when), int(uid), int(gid),
                int(links), digest)
        elif x.startswith("GONE "):
            tree, size, digest, name = x[5:].split("|", 3)
            gone.setdefault(tree, {})[name] = (int(size), digest)
    return here, gone


def listing(fs, node, path="/"):
    out = []
    for e in fs.listdir(node, path):
        out.append(e)
        if e["is_dir"]:
            out.extend(listing(fs, e["inode"], e["path"]))
    return out


def check(out):
    c, (here, gone) = lvmcheck.Check(), truth(out)
    for name in NAMES:
        img = ewf.RawImage("%s/vm/%s.raw" % (out, name))
        layout = volume.scan(img)
        part, = [p for p in layout["partitions"] if p.get("detected")]
        c.eq("volumes", name, "kind", part["detected"], "UDF")
        c.eq("volumes", name, "label", part["label"], name.upper())
        fs = ntfs.open_fs(volume.region(img, layout, part))
        c.eq("volumes", name, "nothing to report", fs.findings, [])
        found = listing(fs, fs.root_node)
        live = {e["path"][1:]: e for e in found if not e["deleted"]
                and not e.get("virtual")
                and "hidden" not in e["attributes"]}
        want = here[name]
        c.eq("names", name, "every name", sorted(live), sorted(
            n for n in want if n != "lost+found"))
        used = []
        for path in sorted(set(live) & set(want)):
            e, (mode, size, when, uid, gid, links, digest) = live[path], \
                want[path]
            what = path[:60]
            c.eq("times", name, what,
                 isocheck.seconds(e["modified"][:19] + "Z"), when)
            c.eq("owners and modes", name, what,
                 (e["mode"], e["uid"], e["gid"]) if e["uid"] < 1 << 31 else
                 e["mode"], (stat.filemode(mode), uid, gid)
                 if e["uid"] < 1 << 31 else stat.filemode(mode))
            if stat.S_ISLNK(mode):
                c.eq("links", name, what, e["link_target"], digest)
            elif stat.S_ISREG(mode):
                data = fs.read_file(e)
                c.eq("contents", name, what,
                     (e["size"], hashlib.sha256(data).hexdigest()),
                     (size, digest))
                c.eq("contents", name, what + ", in part",
                     fs.read_range(e, 1000, 9000), data[1000:10000])
                runs = fs.runs(e)
                used += [(r["offset"], r["offset"] + r["length"], e["inode"])
                         for r in runs if not r["sparse"]]
                raw = b"".join(bytes(r["used"]) if r["sparse"] else
                               img.read_at(part["offset"] + r["offset"],
                                           r["used"])
                               for r in fs.stat(e).get("runs", ()))
                c.eq("places in the image", name, what,
                     raw.ljust(size, b"\0") == data, True)
        used = sorted(set(used))
        c.eq("places in the image", name, "no two files share a block",
             [a for a, b in zip(used, used[1:]) if a[1] > b[0]], [])
        left = {e["path"][1:]: e for e in found if e["deleted"]}
        for path, (size, digest) in gone.get(name, {}).items():
            e = left.get(path)
            c.eq("deleted files", name, path + " is listed", e is not None,
                 True)
            if e is not None and e["size"]:
                c.eq("deleted files", name, path + " size", e["size"], size)
                c.note("deleted, content", "%s: %s" % (name, path), "whole"
                       if hashlib.sha256(fs.read_file(e)).hexdigest() ==
                       digest else "written over")
            elif e is not None:
                c.note("deleted, content", "%s: %s" % (name, path),
                       "only the name")
    for name in ONCE:
        check_states(c, name, "%s/vm/%s.raw" % (out, name), here)
    return c


def check_states(c, name, path, here):
    """Every file Linux finds in a state of the disc is in what Strata lists
    for that state, or a later one has it the same; and the other way round.
    """
    fs = ntfs.open_fs(ewf.RawImage(path))
    c.eq("volumes", name, "nothing to report", fs.findings, [])
    c.eq("volumes", name, "states", fs.info()["states"], STATES)
    found = {e["path"]: e for e in listing(fs, fs.root_node)}
    prefix = "/$Earlier states of the disc/"
    then = [{} for _ in range(STATES)]
    for p, e in found.items():
        n = STATES - 1
        if p.startswith(prefix):
            back, _, p = p[len(prefix):].partition("/")
            n -= int(back.split()[0])
        if p.strip("/") and not e.get("virtual"):
            then[n][p.strip("/")] = e
    for n in range(STATES):
        want = here["%s-%d" % (name, n)]
        later = [here["%s-%d" % (name, k)] for k in range(n + 1, STATES)]
        for what, row in sorted(want.items()):
            item = "%s, state %d" % (name, n)
            e = then[n].get(what)
            if e is None:
                c.eq("earlier states", item, what + " is in a later one",
                     n < STATES - 1 and any(what in x for x in later)
                     and (stat.S_ISDIR(row[0]) or
                          any(x.get(what) == row for x in later)), True)
            elif stat.S_ISREG(row[0]):
                c.eq("earlier states", item, what, (
                    e["size"], isocheck.seconds(e["modified"][:19] + "Z"),
                    hashlib.sha256(fs.read_file(e)).hexdigest(),
                    e["deleted"]), (row[1], row[2], row[6], n < STATES - 1))
        c.eq("earlier states", "%s, state %d" % (name, n), "nothing else",
             sorted(set(then[n]) - set(want)), [])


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
    c = check(os.path.abspath(args.folder))
    print("%d checks agree, %d differ" % (sum(1 for r in c.rows if r[2]),
                                          len(c.failed)))
    for area, item, good, detail in c.failed[:40]:
        print("  DIFF %s %s: %s" % (area, item, str(detail)[:400]))
    for area, item, good, detail in c.rows:
        if good is None:
            print("  %s %s: %s" % (area, item, detail))
    if args.results:
        isocheck.write_results(args.results, c, "UDF volumes", (
            "`tests/crosscheck_udf.py`: UDF volumes that Linux's own driver "
            "wrote, changed and deleted files on in a virtual machine"))
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
