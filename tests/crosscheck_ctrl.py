"""Check what Strata reads from disks with the records of hardware RAID
controllers, DDF and Intel's, against what Linux read.

A distribution's kernel is booted in QEMU with empty disks. Linux's mdadm can
write both kinds of records, and does so here (tests/ctrlboot/init); files are
put on the sets and the machine writes to its console the digest of every set
and file as it reads them. The records are mdadm's: disks that a controller
itself wrote are not checked by this.

    python tests/crosscheck_ctrl.py make --kernel linux-image-X.deb \\
        --modules linux-modules-X.deb [--modules linux-modules-extra-X.deb] \\
        --out DIR
    python tests/crosscheck_ctrl.py check DIR [--results FILE]

`make` needs what tests/crosscheck_md.py does. Nothing here touches evidence.
"""

import argparse
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import crosscheck_lvm as lvmcheck                              # noqa: E402
import crosscheck_md as mdcheck                                # noqa: E402
from engine import mdraid, raid, volume                       # noqa: E402

DISKS = "abcdefghijklm"
GROUPS = ("abcd", "ef", "ghi", "jklm")
SIZE_MB = {"a": 320, "e": 80}


def size_of(disk):
    return SIZE_MB["a" if disk in GROUPS[0] else "e"] << 20


def truth(folder):
    t = lvmcheck.truth(folder)
    t["members"] = {}
    with open(folder + "/console.txt", errors="replace") as fh:
        for x in fh.read().replace("\r", "").split("\n"):
            if x.startswith("MEMBERS "):
                words = x.split()
                t["members"][words[1]] = [w[7] for w in words[2:]]
    return t


def make(kernel, modules, out):
    lvmcheck.boot(kernel, modules, out, "ctrlboot", DISKS,
                  lambda d, fh: fh.truncate(size_of(d)), mdcheck.MODULES,
                  ["mdadm", "mdmon"])
    truth(out)


def check(folder):
    t = truth(folder)
    c = lvmcheck.Check()
    images = {d: mdcheck.Image("%s/%s.raw" % (folder, d)) for d in DISKS}
    where = {im.path: d for d, im in images.items()}

    def opener(path):
        return images[where[path]]

    def sets(disks):
        got = mdraid.look([images[d].path for d in disks], opener)
        return {s["title"].split(" set ", 1)[1].split(" of ")[0]: s
                for s in got["sets"]}, got["notes"]

    def contents(area, name, s):
        c.add(area, name, "is put together", s["definition"],
              " ".join(s["notes"]))
        if not s["definition"]:
            return None
        r = raid.RaidImage(s["definition"], opener)
        size, sha = t["volumes"][name]
        c.eq(area, name, "size", r.size, size)
        c.eq(area, name, "SHA-256", lvmcheck.digest(r), sha)
        return r

    order = random.Random(1)
    refused = 0
    for group in GROUPS:
        disks = list(group)
        order.shuffle(disks)
        got, notes = sets(disks)
        want = [n for n, m in t["members"].items() if m[0] in group]
        c.eq("sets", group, "found", sorted(got), sorted(want))
        c.eq("sets", group, "nothing else said", notes, [])
        kind = "DDF" if group == "abcd" else "Intel"
        for name in want:
            if name not in got:
                continue
            r = contents(kind, name, got[name])
            if r is None:
                continue
            if name not in ("i-ten", "i-mirror"):   # copies are alike
                c.eq(kind, name, "members in order",
                     [where[m["path"]] for m in got[name]["definition"][
                         "members"]], t["members"][name])
            mdcheck.check_files(c, name, r, t)
            r.check_consistency()
            if r.consistency["kind"] == "parity":
                c.eq(kind, name, "rows whose parity does not match",
                     r.consistency["rows_inconsistent"], 0)
            elif r.consistency["kind"]:
                c.eq(kind, name, "copies that differ",
                     r.consistency["differing_ranges"], 0)
        # With any one of the disks missing.
        for gone in group:
            got, _ = sets([d for d in disks if d != gone])
            for name in want:
                left = gone not in t["members"][name]
                if name not in got:
                    c.add("one disk missing", name, "is found without "
                          + gone, False, "not found")
                    continue
                s = got[name]
                if kind == "Intel" and not s["definition"] and \
                        "Assemble the set by hand" in s["notes"][-1]:
                    refused += 1    # with a disk less, orders can look alike
                    continue
                if "stripe" not in name or left:
                    contents("one disk missing", name, s)
                else:
                    c.eq("one disk missing", name, "is not made up without "
                         + gone, s["definition"], None)
        # A disk by itself says what it is from.
        for d in group:
            said = " ".join(volume.scan(images[d]).get("findings") or [])
            c.add("one disk", d, "says whose records it has", (
                "DDF" if kind == "DDF" else "Intel") in said, said)
    t["refused"] = refused
    return c, t


def write_results(path, c, t):
    lines = ["# RAID sets with controllers' records: results", "",
             "Generated by `tests/crosscheck_ctrl.py`: sets with DDF and Intel "
             "records that Linux's mdadm wrote in a virtual machine, put "
             "together by Strata from the disks, against the digests Linux "
             "gave. The records are mdadm's, not a controller's own.", "",
             "| Area | Agree | Differ |", "|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d |" % (a, rs.count(True),
                                           rs.count(False)))
    lines += ["", "With one disk missing the order of the disks of an Intel "
              "set could not be told in %d cases, and Strata said so."
              % t["refused"]]
    lines += ["", "| Set | Bytes | Disks |", "|---|---|---|"]
    for name, members in t["members"].items():
        lines.append("| %s | %d | %d |" % (name, t["volumes"][name][0],
                                           len(members)))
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
