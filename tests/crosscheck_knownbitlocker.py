"""Check what Strata reads from BitLocker volumes against what Windows itself
read from them once unlocked: the sample made by tests/knownstate/bitlocker.ps1
on a throwaway Windows 11 machine (see tests/knownstate/README.md).

For each volume: it is recognised, with its kind of encryption and the ways
to unlock it that Windows lists; every key Windows accepts opens it, a wrong
one does not; the whole volume, read from start to end, is what Windows read,
MiB by MiB; and every file is there with the content Windows read.

Each encrypted volume is also read with its first sector lost, with one that
points to the wrong places, and with the first copy of its metadata damaged.

With --auto the sample is that of bitlocker_auto.ps1: data volumes opened
with the keys Windows keeps for them on the system drive.

    python tests/crosscheck_knownbitlocker.py --sample DIR [--only NAME]
    python tests/crosscheck_knownbitlocker.py --auto DIR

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

from engine import (bitlocker, ewf, filesearch, headers, reglog,  # noqa: E402
                    registry, server, volume)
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


class Damaged:
    """The volume with some bytes of it read as others."""

    bytes_per_sector = 512

    def __init__(self, src, size, patches):
        self.src, self.size, self.patches = src, size, patches

    def read_at(self, offset, length):
        out = bytearray(self.src.read_at(offset, length))
        for at, raw in self.patches:
            for n, b in enumerate(raw):
                if offset <= at + n < offset + len(out):
                    out[at + n - offset] = b
        return bytes(out)


def check_damaged(c, sample, v):
    """The same volume with its first sector lost, pointing to the wrong
    places, or with the first copy of its metadata damaged: it still opens,
    and reads as Windows read it."""
    if not v["ok"] or v["conversion"] == 0:
        return
    img = ewf.open_image(os.path.join(sample, v["name"] + ".vhd"))
    size = v["size"]
    src = ewf.OffsetReader(img, v["partition"], size)
    first = fresh(src, size).metadata_offsets[0]
    byte = src.read_at(first + 300, 1)[0]
    how = dict(secret=v.get("number") or v.get("word") or "")
    if not how["secret"]:
        with open(os.path.join(sample, v["file"]), "rb") as f:
            how["bek_key"] = bitlocker.parse_bek_file(f.read())
    for name, patches, says in (
            ("first sector lost", [(0, bytes(512))], None),
            ("first sector points elsewhere",
             [(0xB0, b"\0\0\1\0\0\0\0\0" * 3)], "found by its signature"),
            ("first metadata damaged", [(first + 300, bytes([byte ^ 1]))],
             "Metadata copy 2 was used")):
        a = "%s, %s" % (v["name"], name)
        bad = Damaged(src, size, patches)
        if says is None:
            bad = headers.restore(bad)
            if not c(a, "recognised", bad is not None):
                continue
        b = fresh(bad, size)
        if says:
            c(a, "says so", any(says in f for f in b.findings),
              "%r" % b.findings)
        got = b.unlock(**how)
        if not c(a, "opens", got["unlocked"] and got["verified"],
                 "%r %r" % (got, b.findings)):
            continue
        count = len(v["mib"])
        for n in sorted({0, 1, count // 5, count // 3, count // 2,
                         count * 2 // 3, count - 1}):
            data = b.read(n * MIB, min(MIB, size - n * MIB))
            c(a, "MiB %d" % n,
              hashlib.sha256(data).hexdigest() == v["mib"][n], "differs")


def check_sample(sample, only=None):
    with open(os.path.join(sample, "bitlocker.json"), encoding="utf-8") as f:
        t = json.load(f)
    c = Check()
    for v in t["volumes"]:
        if only and v["name"] not in only.split(","):
            continue
        try:
            check_volume(c, sample, v)
            check_damaged(c, sample, v)
        except Exception as e:
            c(v["name"], "read", False, "%s: %s" % (type(e).__name__, e))
    return t, c


class Parts:
    """The system volume with only the parts the sample has."""

    def __init__(self, sample, size):
        self.size = size
        with open(os.path.join(sample, "system.json"),
                  encoding="utf-8") as f:
            parts = json.load(f)
        with open(os.path.join(sample, "system.bin"), "rb") as f:
            self.parts = [(p["offset"], f.read(p["size"])) for p in parts]

    def read_at(self, offset, length):
        for at, data in self.parts:
            if at <= offset < at + len(data):
                return data[offset - at:offset - at + length]
        return bytes(max(0, min(length, self.size - offset)))


def check_auto(sample):
    with open(os.path.join(sample, "auto.json"), encoding="utf-8-sig") as f:
        t = json.load(f)
    c = Check()

    def read(name):
        path = os.path.join(sample, name)
        if not os.path.exists(path):
            return None
        with open(path, "rb") as f:
            return f.read()
    system = bitlocker.BitLocker(Parts(sample, t["system"]["size"]),
                                 t["system"]["size"])
    a = "system drive"
    c(a, "a wrong number does not open it", not system.unlock(
        t["volumes"][0]["number"])["unlocked"])
    got = system.unlock(t["system"]["number"])
    c(a, "opens with its number", got["unlocked"] and got["verified"],
      "%r %r" % (got, system.findings))
    c(a, "key for data drives", bool(system.auto_unlock_key))
    data = read("SYSTEM")
    seqs = reglog.hive_sequences(data)
    if seqs and seqs[0] != seqs[1]:
        logs = [read(n) for n in ("SYSTEM.LOG1", "SYSTEM.LOG2")]
        data = reglog.recover(data, [x for x in logs if x])[0] or data
    entries = bitlocker.auto_unlock_entries(
        registry.open_hive(data, "SYSTEM"))
    want = {v["auto_id"].strip("{}").lower() for v in t["volumes"]
            if v["enabled"]}
    c(a, "drives it keeps keys for", {str(e["protector"])
                                      for e in entries} == want,
      "Strata %r, Windows %r" % ([str(e["protector"]) for e in entries],
                                 want))
    for v in t["volumes"]:
        a = v["name"]
        img = ewf.open_image(os.path.join(sample, v["name"] + ".vhd"))
        p = [p for p in volume.scan(img)["partitions"]
             if p["offset"] == v["partition"]][0]
        b = fresh(ewf.OffsetReader(img, p["offset"], p["size"]), p["size"])
        mine = b.auto_unlock_match(entries)
        c(a, "has a key there", bool(mine) == v["enabled"],
          "Strata %r, Windows %r" % (bool(mine), v["enabled"]))
        c(a, "Windows opens it by itself", v["opened"] == v["enabled"])
        if mine:
            key = b.open_auto_unlock_entry(mine[0], system)
            got = b.unlock("", bek_key=key)
            c(a, "opens with that key", got["unlocked"] and got["verified"],
              "%r" % got)
            fvek = b.fvek
        n = fresh(ewf.OffsetReader(img, p["offset"], p["size"]), p["size"])
        c(a, "opens with its number", n.unlock(v["number"])["unlocked"])
        if mine:
            c(a, "the same key each way", fvek == n.fvek)
        have = files_of(b if mine else n, p["size"])
        for f in v["files"]:
            c(a, f["path"], have.get(f["path"]) == f["sha256"],
              "Strata %r" % have.get(f["path"]))
    t.update(edition="", marker=t["made"])
    return t, c


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sample")
    ap.add_argument("--auto")
    ap.add_argument("--only")
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    if not (args.sample or args.auto):
        ap.error("give --sample or --auto")
    t, c = (check_auto(args.auto) if args.auto
            else check_sample(args.sample, args.only))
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
