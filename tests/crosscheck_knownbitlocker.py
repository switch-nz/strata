"""Check what Strata reads from BitLocker volumes against what Windows itself
read from them once unlocked: the sample made by tests/knownstate/bitlocker.ps1
on a throwaway Windows 11 machine (see tests/knownstate/README.md).

For each volume: it is recognised, with its kind of encryption and the ways
to unlock it that Windows lists; every key Windows accepts opens it, a wrong
one does not; the whole volume, read from start to end, is what Windows read,
MiB by MiB; and every file is there with the content Windows read.

    python tests/crosscheck_knownbitlocker.py --sample DIR [--only NAME]

Without the native sidecar this takes long: about 4 minutes for each 72 MiB.
"""

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import bitlocker, ewf, filesearch, server, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402
from crosscheck_knownstate import Check  # noqa: E402

KINDS = {2: "keyfile", 3: "recovery", 8: "password"}
METHODS = {3: 0x8002, 4: 0x8003, 6: 0x8004, 7: 0x8005}
MIB = 1 << 20


def files_of(vault, size):
    """{path: SHA-256} of the live files, through Strata's file systems."""
    fs = ntfs.open_fs(server.DecryptedReader(vault, size)
                      if isinstance(vault, bitlocker.BitLocker) else vault)
    out = {}
    for e in filesearch.collect(fs, fs.root_node, path="/"):
        if e.get("is_dir") or e.get("deleted"):
            continue
        data = fs.read_file(e, None) if e.get("size") else b""
        out[e["path"]] = hashlib.sha256(data).hexdigest()
    return out


def fresh(src, size):
    return bitlocker.BitLocker(src, size)


def check_volume(c, sample, v):
    a = v["name"]
    if not c(a, "made", v["ok"], v.get("error", "")):
        return
    img = ewf.open_image(os.path.join(sample, v["name"] + ".vhd"))
    parts = [p for p in volume.scan(img)["partitions"]
             if p["offset"] == v["partition"]]
    if not c(a, "partition", len(parts) == 1, "%r" % parts):
        return
    p = parts[0]
    c(a, "size", p["size"] == v["size"], "%r, Windows %r" % (
        p["size"], v["size"]))
    src = ewf.OffsetReader(img, p["offset"], p["size"])
    off = v["conversion"] == 0
    if off:
        # Windows takes everything of BitLocker off the volume.
        plain = src
        c(a, "not taken for BitLocker", not bitlocker.looks_like_bitlocker(
            src.read_at(0, 512)), "it is")
    else:
        b = fresh(src, p["size"])
        info = b.info()
        c(a, "recognised", info["valid"], "%r" % info)
        c(a, "encryption", b.method == METHODS[v["method"]],
          "%r" % info["encryption"])
        want = {x["id"].strip("{}").lower(): KINDS[x["type"]]
                for x in v["protectors"]}
        have = {x["guid"].lower(): x["kind"] for x in info["protectors"]}
        c(a, "ways to unlock", {g: k for g, k in have.items()
                                if k != "none"} == want,
          "Strata %r, Windows %r" % (have, want))
        # Windows also calls protection off while a volume is only partly
        # encrypted, but then keeps no key in the clear.
        open_to_all = v["protection"] == 0 and v["conversion"] == 1
        c(a, "a key in the clear", ("none" in have.values()) == open_to_all,
          "Strata %r, Windows %r" % (have, v["protection"]))
        ways = []
        if v.get("number"):
            ways.append(("number", dict(secret=v["number"])))
        if v.get("word"):
            ways.append(("word", dict(secret=v["word"])))
        if v.get("file"):
            with open(os.path.join(sample, v["file"]), "rb") as f:
                ways.append(("file", dict(secret="", bek_key=bitlocker
                                          .parse_bek_file(f.read()))))
        if open_to_all:
            ways.append(("no key", dict(secret="")))
        keys = set()
        for name, how in ways:
            b = fresh(src, p["size"])
            got = b.unlock(**how)
            c(a, "opens with " + name, got["unlocked"] and got["verified"],
              "%r %r" % (got, b.findings))
            keys.add(b.fvek)
            if got["unlocked"]:
                plain = b
        c(a, "the same key each way", len(keys) == 1, "%d" % len(keys))
        if not open_to_all:
            wrong = [v["old_word"]] if v.get("old_word") else []
            for w in wrong + ["not the word"]:
                got = fresh(src, p["size"]).unlock(w)
                c(a, "does not open with %s" % (
                    "the old word" if w in wrong else "a wrong word"),
                  not got["unlocked"], "%r" % got)
        if not plain.unlocked:
            return
    read = plain.read_at if off else plain.read
    bad = []
    for n, want in enumerate(v["mib"]):
        size = min(MIB, v["size"] - n * MIB)
        if hashlib.sha256(read(n * MIB, size)).hexdigest() != want:
            bad.append(n)
        else:
            c(a, "MiB %d" % n, True)
    c(a, "whole volume", not bad, "%d of %d MiB differ: %r" % (
        len(bad), len(v["mib"]), bad[:20]))
    have = files_of(plain, p["size"])
    for f in v["files"]:
        c(a, f["path"], have.get(f["path"]) == f["sha256"],
          "Strata %r" % have.get(f["path"]))


def check_sample(sample, only=None):
    with open(os.path.join(sample, "bitlocker.json"), encoding="utf-8") as f:
        t = json.load(f)
    c = Check()
    for v in t["volumes"]:
        if only and v["name"] not in only.split(","):
            continue
        try:
            check_volume(c, sample, v)
        except Exception as e:
            c(v["name"], "read", False, "%s: %s" % (type(e).__name__, e))
    return t, c


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sample", required=True)
    ap.add_argument("--only")
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    t, c = check_sample(args.sample, args.only)
    print("Windows %s %s (marker %s): %d checks agree, %d differ" % (
        t["edition"], t["build"], t["marker"],
        sum(1 for r in c.rows if r[2]), len(c.failed)))
    for area in dict.fromkeys(r[0] for r in c.rows):
        rows = [r for r in c.rows if r[0] == area]
        print("  %-15s %d agree" % (area, sum(1 for r in rows if r[2])))
        for _a, item, good, detail in rows:
            if not good:
                print("    DIFF %s: %s" % (item, str(detail)[:500]))
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
