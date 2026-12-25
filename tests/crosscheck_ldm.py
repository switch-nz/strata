"""Check what Strata reads from Windows dynamic disks against libldm and Linux.

The disks were made by Windows Server 2003 R2 and 2008 R2 and are part of
libldm's own tests: two groups, 19 disks in all, with a volume of every kind.
A distribution's kernel is booted in QEMU with a copy of each; libldm puts the
volumes together on Linux's device mapper (tests/ldmboot/init), and the
machine writes the digest of every volume, and of every file Linux's NTFS
driver finds on it, to its console.

    python tests/crosscheck_ldm.py make --kernel linux-image-X.deb \\
        --modules linux-modules-X.deb [--modules linux-modules-extra-X.deb] \\
        --samples ldm-data.tar.xz --out DIR
    python tests/crosscheck_ldm.py check DIR [--results FILE]

`make` needs what tests/crosscheck_lvm.py does, and ldmtool. The images in DIR
are the samples as they came; the machine writes only to copies. Nothing here
touches evidence.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import crosscheck_lvm as lvmcheck                              # noqa: E402
from engine import ewf, mdraid, raid, volume                  # noqa: E402
from engine.fs import ntfs                                     # noqa: E402

SHA256 = "981e7e2c39baf7351faf44b88f0b17941cad3e0255f734ce255295e722d2d7d9"
MODULES = ("libcrc32c", "raid6_pq", "xor", "async_tx", "async_memcpy",
           "async_xor", "async_pq", "async_raid6_recov", "raid1", "raid10",
           "raid456", "dm-raid", "ntfs3")
GROUPS = ("2003r2", "2008r2")
# In the order tests/ldmboot/init expects them.
LETTERS = "abcdefghijklmnopqrs"
KINDS = {"simple": "Simple volume", "spanned": "Spanned volume",
         "striped": "Striped volume", "mirrored": "Mirrored volume",
         "RAID5": "RAID 5 volume"}


def images(folder):
    names = sorted(n for n in os.listdir(folder + "/disks"))
    return [os.path.join(folder, "disks", n) for n in names]


def ldmtool(paths, *words):
    args = ["ldmtool"]
    for p in paths:
        args += ["-d", p]
    out = subprocess.run(args + list(words), stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, check=True).stdout
    return json.loads(out)


def make(kernel, modules, samples, out):
    with open(samples, "rb") as fh:
        got = hashlib.sha256(fh.read()).hexdigest()
    if got != SHA256:
        raise SystemExit("%s is not the file expected: %s" % (samples, got))
    out = os.path.abspath(out)
    os.makedirs(out + "/disks")
    with tarfile.open(samples) as tar:
        for m in tar:
            if not re.match(r"ldm-[a-z0-9]+-[a-z0-9]+-\d\.img$", m.name) \
                    or not m.isfile():
                raise SystemExit("Not expected in the samples: " + m.name)
            with open(out + "/disks/" + m.name, "wb") as fh:
                shutil.copyfileobj(tar.extractfile(m), fh)
    paths = images(out)
    if len(paths) != len(LETTERS):
        raise SystemExit("%d disks, not %d" % (len(paths), len(LETTERS)))

    def prepare(d, fh):
        with open(paths[LETTERS.index(d)], "rb") as src:
            shutil.copyfileobj(src, fh)

    lvmcheck.boot(kernel, modules, out + "/linux", "ldmboot", LETTERS, prepare,
                  MODULES, ["ldmtool"])
    # What the database says, as libldm reads it.
    said = {}
    for g in GROUPS:
        here = [p for p in paths if g in p]
        guid = ldmtool(here, "scan")[0]
        group = ldmtool(here, "show", "diskgroup", guid)
        group["volumes"] = [ldmtool(here, "show", "volume", guid, v)
                            for v in group["volumes"]]
        for v in group["volumes"]:
            v["partitions"] = [ldmtool(here, "show", "partition", guid, p)
                               for p in v["partitions"]]
        said[g] = group
    with open(out + "/libldm.json", "w") as fh:
        json.dump(said, fh, indent=1, sort_keys=True)
    truth(out)


def truth(folder):
    t = lvmcheck.truth(folder + "/linux")
    t["files"] = {}
    with open(folder + "/linux/console.txt", errors="replace") as fh:
        for x in fh.read().replace("\r", "").split("\n"):
            if x.startswith("NTFSFILE "):
                _, name, sha, path = x.split(" ", 3)
                t["files"].setdefault(name, {})[path] = sha
    with open(folder + "/libldm.json") as fh:
        t["libldm"] = json.load(fh)
    return t


def volumes(img):
    """{name: (entry, reader)} of the dynamic volumes listed in an image."""
    layout = volume.scan(img)
    return {p["name"].split(" (")[0]: (p, volume.region(img, layout, p))
            for p in layout["partitions"]
            if p.get("ldm") and p["offset"] in layout.regions}, layout


def same_as_linux(c, area, name, reader, t, key):
    size, sha = t["volumes"][key]
    c.eq(area, name, "size", reader.size, size)
    c.eq(area, name, "SHA-256", lvmcheck.digest(reader), sha)
    fs = ntfs.open_fs(reader)
    got = {path: hashlib.sha256(fs.read_file(e)).hexdigest()
           for path, e in lvmcheck.files(fs, fs.root_node)}
    for path, want in sorted(t["files"].get(key, {}).items()):
        c.eq(area, name, path, got.get(path), want)


def check(folder):
    t = truth(folder)
    c = lvmcheck.Check()
    paths = images(folder)
    for g in GROUPS:
        here = [p for p in paths if g in p]
        said = t["libldm"][g]
        keys = {v["name"]: "ldm_vol_%s_%s" % (said["name"], v["name"])
                for v in said["volumes"]}
        look = mdraid.look(here[::-1])
        c.eq("the disks", g, "what Strata cannot say of them",
             look["notes"], [])
        c.eq("the disks", g, "groups found", [s["title"] for s in look["sets"]],
             ["Windows dynamic disks %s, %d disks" % (
                 said["name"], len(said["disks"]))])
        c.eq("the disks", g, "disks missing", look["sets"][0]["notes"], [])
        img = raid.RaidImage(look["sets"][0]["definition"])
        got, layout = volumes(img)
        c.eq("the disks", g, "volumes", sorted(got), sorted(keys))
        spans = sorted((p["offset"], p["offset"] + p["size"])
                       for p in layout["partitions"]
                       if p["offset"] not in layout.regions)
        c.eq("the disks", g, "nothing listed twice",
             [a for a, b in zip(spans, spans[1:]) if a[1] > b[0]], [])
        for v in said["volumes"]:
            name = "%s %s" % (g, v["name"])
            p, reader = got[v["name"]]
            c.eq("the volumes, as libldm says", name, "kind", p["type"],
                 KINDS[v["type"]])
            c.eq("the volumes, as libldm says", name, "size",
                 p["size"] // 512, v["size"])
            c.eq("the volumes, as libldm says", name, "drive letter",
                 p["slot"], "%s (%s)" % (v["name"], v["hint"]))
            c.eq("the volumes, as libldm says", name, "chunk size",
                 getattr(reader, "chunk", 0) // 512, v["chunk-size"])
            c.eq("the volumes, as libldm says", name, "disks",
                 re.findall(r"Disk\d+", (p["note"] or "").split(
                     "in that order")[0])[:len(v["partitions"])]
                 if v["type"] not in ("simple", "mirrored") else
                 [x["disk"] for x in v["partitions"]],
                 [x["disk"] for x in v["partitions"]])
            same_as_linux(c, "the volumes, as Linux reads them", name, reader,
                          t, keys[v["name"]])
        img.close()

        # With a disk missing: every volume that can still be read is as it
        # was, and no other is listed as if it could.
        for out in here:
            some = [p for p in here if p != out]
            look = mdraid.look(some)
            img = raid.RaidImage(look["sets"][0]["definition"])
            got, layout = volumes(img)
            one = ewf.open_image(out)
            alone, _ = volumes(one)
            name = os.path.basename(out)
            gone = re.search(r"\((Disk\d+)\)", " ".join(
                volume.scan(one)["findings"])).group(1)
            want = [v["name"] for v in said["volumes"]
                    if v["type"] in ("mirrored", "RAID5") or gone not in
                    [x["disk"] for x in v["partitions"]]]
            c.eq("a disk missing", name, "volumes that can be read",
                 sorted(got), sorted(want))
            for v in said["volumes"]:
                if gone in [x["disk"] for x in v["partitions"]] \
                        and v["name"] in got:
                    same_as_linux(c, "a disk missing", "%s, without %s" % (
                        v["name"], name), got[v["name"]][1], t,
                        keys[v["name"]])
            # And the missing one by itself.
            want = [v["name"] for v in said["volumes"]
                    if {x["disk"] for x in v["partitions"]} == {gone}
                    or v["type"] == "mirrored" and gone in
                    [x["disk"] for x in v["partitions"]]]
            c.eq("one disk by itself", name, "volumes that can be read",
                 sorted(alone), sorted(want))
            for n in want:
                same_as_linux(c, "one disk by itself", "%s on %s" % (n, name),
                              alone[n][1], t, keys[n])
            one.close()
            img.close()
    return c, t


def write_results(path, c, t):
    lines = ["# Windows dynamic disks: results", "",
             "Generated by `tests/crosscheck_ldm.py`: 19 disks made by "
             "Windows Server 2003 R2 and 2008 R2 (from libldm's own tests), "
             "read by Strata and, in a virtual machine, by Linux with "
             "libldm.", "", "| Area | Agree | Differ |", "|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d |" % (a, rs.count(True),
                                           rs.count(False)))
    lines += ["", "| Volume | Kind | Bytes | Files compared |",
              "|---|---|---|---|"]
    for g in GROUPS:
        for v in t["libldm"][g]["volumes"]:
            key = "ldm_vol_%s_%s" % (t["libldm"][g]["name"], v["name"])
            lines.append("| %s, %s | %s over %d disks | %d | %d |" % (
                g, v["name"], v["type"], len(v["partitions"]),
                t["volumes"][key][0], len(t["files"].get(key, {}))))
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
    m.add_argument("--samples", required=True)
    m.add_argument("--out", required=True)
    k = sub.add_parser("check")
    k.add_argument("folder")
    k.add_argument("--results")
    args = ap.parse_args(argv)
    if args.what == "make":
        make(args.kernel, args.modules, args.samples, args.out)
        return 0
    c, t = check(os.path.abspath(args.folder))
    print("%d checks agree, %d differ" % (sum(1 for r in c.rows if r[2]),
                                          len(c.failed)))
    for area, item, good, detail in c.failed[:40]:
        print("  DIFF %s %s: %s" % (area, item, str(detail)[:300]))
    if args.results:
        write_results(args.results, c, t)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
