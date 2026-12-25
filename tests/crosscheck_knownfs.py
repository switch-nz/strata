"""Check what Strata reads from NTFS, exFAT and FAT32 disks against what
Windows itself said was on them: the sample made by
tests/knownstate/filesystems.ps1 on a throwaway Windows machine (three disk
images and ground-truth.json; see tests/knownstate/README.md).

The reference is the machine, not another tool: names, sizes, times,
attributes, streams, content hashes and cluster positions were taken through
Windows' own calls from the disks mounted read-only, right before they were
imaged.

Checked, for each volume:

- the listing: every path Windows listed is on Strata's list, not marked
  deleted, with the same size, folder flag and attributes, and Strata lists
  nothing else as live (its own metadata files apart);
- content: the SHA-256 of what Strata reads equals that of what Windows
  read, for files and for every alternate data stream, read whole and in
  ranges;
- position: the clusters Strata gives are the ones Windows gave;
- times: to the microsecond on NTFS (100 ns there, which Strata cuts), and
  to the second on exFAT and FAT32. FAT32 keeps local time with no zone and
  no time of day for the last access, so it is compared as that;
- deletions: a file deleted during the run was recorded first, with the
  clusters it was in. Those clusters are read straight from the image, not
  through Strata's file system code: while they still hold the file, Strata
  must list it as deleted, by name and size, and return its content. One
  whose clusters have been written over since is noted, not counted;
- NTFS: the change journal's records, the Recycle Bin, file numbers.

    python tests/crosscheck_knownfs.py --sample DIR \\
        [--results docs/CROSSCHECK-KNOWNFS-RESULTS.md]
"""

import argparse
import csv
import datetime
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, recyclebin, usnjrnl, volume  # noqa: E402
from engine.fs import ntfs, wof  # noqa: E402
from engine.nodes import node_of  # noqa: E402
from crosscheck_knownstate import Check, sha256  # noqa: E402

EPOCH = datetime.datetime(1601, 1, 1)
ATTRS = {1: "read-only", 2: "hidden", 4: "system"}
ENCRYPTED = 0x4000


def digest(data):
    return hashlib.sha256(data).hexdigest()


def moment(ticks):
    return EPOCH + datetime.timedelta(microseconds=ticks // 10)


def parse(text):
    return datetime.datetime.fromisoformat(text.rstrip("Z")) if text else None


def walk(fs, node, path="/", seen=None, deleted=False):
    """Every entry Strata lists below `node`, as (path, entry)."""
    seen = set() if seen is None else seen
    for e in fs.listdir(node, path):
        full = path.rstrip("/") + "/" + e["name"]
        yield full, e
        key = node_of(e)
        if e["is_dir"] and key not in seen and key not in (None, 0):
            seen.add(key)
            for x in walk(fs, key, full, seen):
                yield x


def expected_runs(t, vol):
    """Windows' extents as (offset, length) in the volume, holes left out,
    neighbours joined."""
    size, base = vol["cluster_size"], vol["pointer_base_sectors"] * 512
    out = []
    for _vcn, count, lcn in t["extents"]:
        if lcn < 0:
            continue
        at = base + lcn * size
        if out and out[-1][0] + out[-1][1] == at:
            out[-1][1] += count * size
        else:
            out.append([at, count * size])
    return [tuple(r) for r in out]


def strata_runs(info):
    out = []
    for r in info.get("runs") or []:
        if r.get("sparse"):
            continue
        if out and out[-1][0] + out[-1][1] == r["offset"]:
            out[-1][1] += r["length"]
        else:
            out.append([r["offset"], r["length"]])
    return [tuple(r) for r in out]


def in_ranges(fs, e, size, **kw):
    """The file read a piece at a time, from uneven offsets."""
    out, at = b"", 0
    while at < size:
        got = fs.read_range(e, at, min(77777, size - at), **kw)
        if not got:
            break
        out += got
        at += len(got)
    return out


def check_content(c, area, label, fs, e, size, want, **kw):
    try:
        data = fs.read_file(e, None, **kw)
        ranged = in_ranges(fs, e, size, **kw)
    except Exception as exc:
        c(area, label, False, "%s: %s" % (type(exc).__name__, exc))
        return
    if digest(data) != want:
        zeros = data.count(0) == len(data)
        c(area, label, False, "content differs: %d bytes%s, Windows read %d"
          % (len(data), ", all zeros" if zeros and data else "", size))
    else:
        c(area, label, ranged == data, "read in ranges it differs")


def check_times(c, area, t, e, vol):
    fs = vol["filesystem"]
    names = [("created", "created"), ("modified", "modified"),
             ("accessed", "accessed")]
    if fs == "NTFS":
        names.append(("changed", "mft_modified"))
    for ours, theirs in names:
        want, got = moment(t[ours]), parse(e.get(theirs))
        if fs == "FAT32":
            want += datetime.timedelta(minutes=vol["bias_minutes"])
            if ours == "accessed":
                want = want.replace(hour=0, minute=0, second=0)
        if fs != "NTFS":
            want = want.replace(microsecond=0)
            got = got and got.replace(microsecond=0)
        c(area + " times", "%s %s" % (t["path"], ours), want == got,
          "Windows %s, Strata %s" % (want, got))


def check_live(c, vol, fs, listed):
    name = vol["filesystem"]
    by_path = {}
    for p, e in listed:
        if not e["deleted"]:
            by_path.setdefault(p, []).append(e)
    known = set()
    for t in vol["files"]:
        path = t["path"].replace("\\", "/")
        known.add(path)
        hits = by_path.get(path, [])
        if not c(name + " listing", path, len(hits) == 1,
                 "listed %d times" % len(hits)):
            continue
        e = hits[0]
        reparse = t["reparse_tag"]
        size = e.get("size") or 0
        c(name + " sizes", path, e["is_dir"] == t["dir"]
          and (t["dir"] or reparse or size == t["size"]),
          "Windows %d, Strata %d" % (t["size"], size))
        if name == "NTFS":
            c("NTFS file numbers", path,
              e["mft"] == int(t["file_id"]) & 0xFFFFFFFFFFFF,
              "Windows %d, Strata %d"
              % (int(t["file_id"]) & 0xFFFFFFFFFFFF, e["mft"]))
        else:
            want = {n for bit, n in ATTRS.items() if t["attributes"] & bit}
            got = set(e["attributes"]) & set(ATTRS.values())
            c(name + " attributes", path, got == want,
              "Windows %s, Strata %s" % (sorted(want), sorted(got)))
        check_times(c, name, t, e, vol)
        if name == "NTFS":
            want = {s["name"]: s["size"] for s in t["streams"]}
            # Windows hides the stream a Compact OS file's content is in.
            got = {s["name"]: s["size"] for s in fs.streams(e) if s["name"]
                   and not (s["name"] == wof.STREAM
                            and fs.stat(e).get("compact_os"))}
            c("NTFS streams", path, got == want, "Windows %s, Strata %s"
              % (want, got)) if want or got else None
            for s in t["streams"]:
                if s["name"] in got:
                    check_content(c, "NTFS stream content",
                                  path + ":" + s["name"], fs, e, s["size"],
                                  s["sha256"], stream=s["name"])
        if t["dir"] or t["sha256"] is None:
            continue
        info = fs.stat(e)
        if t["attributes"] & ENCRYPTED:
            c("NTFS content", path + " (EFS)", "encrypted" in
              (info.get("note") or ""), "not said to be encrypted")
            continue
        check_content(c, name + " content", path, fs, e, t["size"],
                      t["sha256"])
        want, got = expected_runs(t, vol), strata_runs(info)
        c(name + " positions", path, want == got,
          "Windows %s, Strata %s" % (want[:4], got[:4]))
    extra = [p for p in by_path if p not in known
             and not p.startswith("/System Volume Information")
             and not (name == "NTFS" and (
                 by_path[p][0]["mft"] < 16 or p.startswith("/$Extend/")))]
    for p in extra:
        c(name + " listing", p, False, "Windows does not list it")


def lost_letter(t):
    """The name as FAT leaves it: deleting overwrites the first byte of the
    short entry, and a name that fits one has no other."""
    leaf = t["path"].rsplit("\\", 1)[1]
    base, _, ext = leaf.partition(".")
    fits = leaf.isascii() and 0 < len(base) <= 8 and len(ext) <= 3 and \
        "." not in ext and not set(leaf) & set(" +,;=[]") and \
        base in (base.lower(), base.upper()) and \
        ext in (ext.lower(), ext.upper())
    return "_" + leaf[1:] if fits else leaf


def check_deleted(c, vol, part, fs, listed):
    name = vol["filesystem"]
    area = name + " deleted files"
    gone = [(p, e) for p, e in listed if e["deleted"]]
    truth = {t["path"]: t for t in vol["deleted"]}
    now = [r for t in vol["files"] for r in expected_runs(t, vol)]

    def reused(t):
        return any(o < at + n and at < o + m for o, m in now
                   for at, n in expected_runs(t, vol))

    def shown(t):
        """The paths Strata can be expected to give, folders included.
        Windows does not always write out that a folder was emptied before
        it was deleted, so on FAT what was in one may have its name whole."""
        up, leaf = t["path"].rsplit("\\", 1)
        leaves = [leaf]
        if name == "FAT32":
            leaves = [lost_letter(t)] + ([leaf] if up in truth else [])
        ups = shown(truth[up]) if up in truth else [up.replace("\\", "/")]
        return ["%s/%s" % (u, x) for u in ups for x in leaves]

    for t in vol["deleted"]:
        path = t["path"].replace("\\", "/")
        want = expected_runs(t, vol)
        if name == "NTFS":
            number = int(t["file_id"]) & 0xFFFFFFFFFFFF
            sequence = int(t["file_id"]) >> 48
            rec = fs.record(number)
            # The number goes up by one when the record is let go.
            if rec is None or rec.in_use or rec.sequence != sequence + 1:
                c.note(area, path, "its file record has been used again")
                continue
            hits = [(p, e) for p, e in gone if e["mft"] == number]
        else:
            # What says a file was there is in its folder's clusters.
            up = truth.get(t["path"].rsplit("\\", 1)[0])
            if up is not None and reused(up):
                c.note(area, path, "its folder's clusters have been written "
                       "over")
                continue
            if t["dir"] and reused(t):
                c.note(area, path, "its clusters have been written over")
                continue
            hits = [(p, e) for p, e in gone if p in shown(t)
                    and fs.cluster_offset(e["start_cluster"]) == want[0][0]]
        there = b"".join(part.read_at(o, n) for o, n in want)
        whole = not t["dir"] and digest(there[:t["size"]]) == t["sha256"]
        packed = bool(t["attributes"] & 0x800)
        resident = name == "NTFS" and not t["extents"]
        if not (t["dir"] or whole or packed or resident):
            c.note(area, path, "its clusters have been written over")
            continue
        if not c(area, path, len(hits) >= 1, "not listed as deleted, as %s "
                 "in the clusters Windows gave" % shown(t)[0]):
            continue
        p, e = hits[0]
        c(area, path + " (place)", p in shown(t), "listed as " + p)
        if t["dir"]:
            continue
        c(area, path + " (size)", e["size"] == t["size"],
          "Windows %d, Strata %d" % (t["size"], e["size"]))
        if name == "FAT32" and len(want) > 1:
            # Which clusters came after the first is not recorded anywhere
            # once the file is deleted. Strata must say what it does.
            c(area, path + " (warning)", "belong to other files"
              in (fs.stat(e).get("recovery") or ""), "no warning that it was "
              "in pieces")
            continue
        check_content(c, name + " deleted content", path, fs, e, t["size"],
                      t["sha256"])
        for s in t["streams"]:
            check_content(c, name + " deleted content", path + ":" + s["name"],
                          fs, e, s["size"], s["sha256"], stream=s["name"])


def check_journal(c, vol, fs):
    """Windows' own listing of the change journal (fsutil, CSV)."""
    lines = vol.get("usn") or []
    head = next((i for i, x in enumerate(lines) if x.startswith("Usn,")),
                None)
    if head is None:
        c.note("NTFS change journal", "all", "Windows' listing is missing")
        return
    want = {int(r["Usn"]): r for r in csv.DictReader(lines[head:])
            if (r["Usn"] or "").isdigit()}
    found = usnjrnl.find(fs)
    got = {r["usn"]: r for r in usnjrnl.read(fs, found[1])[0]} if found else {}
    c("NTFS change journal", "records", set(want) == set(got),
      "Windows %d, Strata %d" % (len(want), len(got)))
    for usn, r in want.items():
        g = got.get(usn)
        if g is None:
            continue
        reason = int(r["Reason #"], 16)
        number = int(r["File ID"], 16) & 0xFFFFFFFFFFFF
        # fsutil writes names in the console's code page, with the nearest
        # letter for what is not in it, so only plain ones can be compared.
        plain = g["name"].isascii()
        c("NTFS change journal", "record %d" % usn,
          g["reason_raw"] == reason and g["mft"] == number
          and (not plain or g["name"] == r["File name"]),
          "Windows %s, Strata %s" % (r, g))


def check_recycled(c, vol, fs):
    if not vol["recycled"]:
        return
    items = recyclebin.scan(fs, fs.listdir, fs.root_node)["items"]
    for t in vol["recycled"]:
        hit = [i for i in items if i.get("original_path") == t["original"]]
        if not c("NTFS Recycle Bin", t["original"], len(hit) == 1,
                 "found %d times" % len(hit)):
            continue
        at = parse(hit[0].get("deleted_at"))
        c("NTFS Recycle Bin", "size and time", hit[0].get("size") == t["size"]
          and at is not None
          and moment(t["after"]) <= at <= moment(t["before"]),
          "%s" % hit[0])


def check_sample(folder, only=None):
    with open(os.path.join(folder, "ground-truth.json"),
              encoding="utf-8-sig") as fh:
        truth = json.load(fh)
    c = Check()
    for vol in truth["volumes"]:
        name = vol["filesystem"]
        if only and name != only:
            continue
        path = os.path.join(folder, vol["image"])
        if sha256(path) != vol["image_sha256"]:
            raise SystemExit("%s is not the image the machine made." % path)
        img = ewf.open_image(path)
        parts = [p for p in volume.scan(img)["partitions"]
                 if p["offset"] == vol["partition_offset"]]
        if not c(name + " volume", "partition", len(parts) == 1,
                 "not found at %d" % vol["partition_offset"]):
            continue
        part = ewf.OffsetReader(img, parts[0]["offset"], parts[0]["size"])
        fs = ntfs.open_fs(part)
        info = fs.info()
        c(name + " volume", "type, label and cluster size",
          (info["type"], info["label"].strip(), info["cluster_size"]) ==
          (name, vol["label"], vol["cluster_size"]), "%s" % info)
        listed = list(walk(fs, fs.root_node))
        check_live(c, vol, fs, listed)
        check_deleted(c, vol, part, fs, listed)
        said = fs.info()["damage"]
        c(name + " volume", "not called damaged", not said, "%s" % said)
        if name == "NTFS":
            check_journal(c, vol, fs)
            check_recycled(c, vol, fs)
    return truth, c


def write_results(path, truth, c):
    o = truth["os"]
    lines = [
        "# Known-state file system check results", "",
        "Generated by `tests/crosscheck_knownfs.py`: what Strata reads from "
        "NTFS, exFAT and FAT32 disks against what Windows itself reported "
        "about them just before they were imaged "
        "(`tests/knownstate/filesystems.ps1`).", "",
        "Sample: %s, version %s.%s, marker `%s`, made %s." % (
            o["caption"], o["version"], o["revision"], truth["marker"],
            truth["finished"]), "",
        "| Area | Agree | Differ | Noted, not counted |", "|---|---|---|---|"]
    areas = list(dict.fromkeys(r[0] for r in c.rows))
    for a in areas:
        rs = [r for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d | %d |" % (
            a, sum(1 for r in rs if r[2]),
            sum(1 for r in rs if r[2] is False),
            sum(1 for r in rs if r[2] is None)))
    bad = [r for r in c.rows if not r[2]]
    if bad:
        lines += ["", "## Differences, and what is noted but not counted", ""]
        lines += ["- %s: %s %s: %s" % ("noted" if r[2] is None else "DIFFERS",
                                       r[0], r[1], r[3]) for r in bad]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sample", required=True)
    ap.add_argument("--results")
    ap.add_argument("--only", help="one volume: NTFS, exFAT or FAT32")
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    truth, c = check_sample(args.sample, args.only)
    print("%s (marker %s): %d checks agree, %d differ, %d noted" % (
        truth["os"]["caption"], truth["marker"],
        sum(1 for r in c.rows if r[2]), len(c.failed),
        sum(1 for r in c.rows if r[2] is None)))
    for area, item, good, detail in c.rows:
        if not good:
            print("  %s %s: %s %s" % ("NOTED" if good is None else "DIFF",
                                      area, item, detail[:300]))
    if args.results:
        write_results(args.results, truth, c)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
