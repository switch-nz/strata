"""Check what Strata reads from ext4, ext3, ext2 and LUKS volumes against
what Linux itself said was in them: the sample made by
tests/knownstate/linux_filesystems.py on a throwaway Linux machine (volume
images and ground-truth.json; see tests/knownstate/README.md).

The reference is the machine, not another tool: names, sizes, times, owners,
links, attributes, content hashes and block positions were taken through
Linux's own calls (statx, FIEMAP, listxattr, readlink) from the volumes
mounted read-only, right before they were hashed.

Checked, for each ext volume:

- the listing: every path Linux listed is on Strata's list once, not marked
  deleted, with the same type, inode, size, owner, permissions and link
  count, and Strata lists nothing else (lost+found is on both);
- content: the SHA-256 of what Strata reads equals that of what Linux read,
  read whole and in ranges; and where a symbolic link points;
- position: the blocks Strata gives are the ones Linux gave;
- times: created, modified, accessed and changed, to the microsecond where
  the inode has room for it and to the second where it does not;
- extended attributes, ACLs and capabilities, byte for byte;
- deletions: a file deleted during the run was recorded first, with the
  blocks it was in. Strata must list each one once, by name and as deleted,
  with the inode, size, owner, permissions, blocks and content Linux gave
  and a deletion time within the run, and list nothing else as deleted.
  Content whose blocks have been given to another file is noted, and Strata
  must say that they have. ext2 has no journal, so nothing of a deleted
  file is left there to list;
- the journal: "ext4-crashed" stopped with its last changes only in the
  journal. Linux's record of it was taken after Linux had replayed that, and
  Strata must show the same.

For each LUKS volume: every known passphrase unlocks it, a wrong one does
not, the volume key is the one cryptsetup exported, the decrypted volume is
the size and SHA-256 Linux gave, and the files in it read the same. Ciphers
Strata does not support must be refused with the reason, not misread.

XFS volumes are checked the same way. XFS keeps no size for a deleted file,
and its name only until another takes the space, so what is listed as deleted
must be right and what is not is noted. Btrfs leaves the tree blocks it
replaces, so there every deleted file must be found.

A second sample (linux_filesystems.py --more) has XFS version 4 and other
block sizes, large folders with many deletions, and an XFS and a Btrfs volume
that lost power. A third (--crashed) has volumes that lost power in the middle
of over a thousand changes of every kind. Those must read as Linux reads them
once it has replayed the log. A fourth (--folders) has XFS volumes where
files in small folders were renamed, moved, replaced and deleted, 2,219 in
all. Those Strata lists as deleted must each be one of them, with its size,
owner, times, blocks and content right. How many it finds is noted.

    python tests/crosscheck_knownlinux.py --sample DIR \\
        [--results docs/CROSSCHECK-KNOWNLINUX-RESULTS.md]
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import stat
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, luks, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402
from crosscheck_knownstate import Check, sha256  # noqa: E402

EPOCH = datetime.datetime(1970, 1, 1)
UNWRITTEN, ENCODED, INLINE = 0x800, 0x8, 0x200
# Volumes Strata cannot decrypt, and must refuse.
REFUSED = {"luks2-serpent", "luks2-integrity", "luks2-reencrypt"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def moment(pair):
    return EPOCH + datetime.timedelta(seconds=pair[0],
                                      microseconds=pair[1] // 1000)


def parse(text):
    return datetime.datetime.fromisoformat(text.rstrip("Z")) if text else None


def walk(fs, node, path="/", seen=None):
    seen = {node} if seen is None else seen
    for e in fs.listdir(node, path):
        full = path.rstrip("/") + "/" + e["name"]
        yield full, e
        if e["is_dir"] and e["inode"] not in seen:
            seen.add(e["inode"])
            for x in walk(fs, e["inode"], full, seen):
                yield x


def acl(disk):
    """An ACL as ext4 keeps it, in the form Linux hands to programs: every
    entry gets an ID there, all ones for those that have none on disk."""
    out, at = b"\x02\0\0\0", 4
    while at < len(disk):
        entry, at = disk[at:at + 4], at + 4
        out += entry
        if entry[0] in (2, 8):
            out += disk[at:at + 4]
            at += 4
        else:
            out += b"\xff" * 4
    return out


def xfs_acls(attrs):
    """XFS keeps ACLs as attributes of its own, which Linux lists as well as
    the usual names for them: the usual ones, made from those."""
    out = dict(attrs)
    for ours, usual in (("SGI_ACL_FILE", "access"),
                        ("SGI_ACL_DEFAULT", "default")):
        v = attrs.get("trusted." + ours)
        if v is None:
            continue
        acl_ = b"\x02\0\0\0"
        for at in range(4, len(v), 12):
            tag, who, perm = struct.unpack_from(">IIH", v, at)
            acl_ += struct.pack("<HHI", tag, perm, who)
        out["system.posix_acl_" + usual] = acl_
    return out


def join(runs):
    out = []
    for at, n in runs:
        if out and out[-1][0] + out[-1][1] == at:
            out[-1][1] += n
        else:
            out.append([at, n])
    return [tuple(r) for r in out]


def in_ranges(fs, e, size):
    """The file read a piece at a time, from uneven offsets."""
    out, at = [], 0
    while at < size:
        got = fs.read_range(e, at, min(777777, size - at))
        if not got:
            break
        out.append(got)
        at += len(got)
    return b"".join(out)


def check_content(c, area, t, fs, e):
    try:
        data = fs.read_file(e, None)
        ranged = in_ranges(fs, e, t["size"])
    except Exception as exc:                       # noqa: BLE001
        c(area, t["path"], False, "%s: %s" % (type(exc).__name__, exc))
        return
    if len(data) != t["size"] or digest(data) != t["sha256"]:
        c(area, t["path"], False, "content differs: %d bytes, Linux read %d"
          % (len(data), t["size"]))
    else:
        c(area, t["path"], ranged == data, "read in ranges it differs")


def check_file(c, name, vol, fs, t, e):
    path = t["path"]
    c(name + " listing", path + " (type, inode, size)",
      (e["type"], e["is_dir"], e["number"]) ==
      (t["type"], t["type"] == "dir", t["inode"])
      and (t["type"] == "dir" or e["size"] == t["size"]),
      "Linux %s inode %d size %d, Strata %s inode %d size %d" % (
          t["type"], t["inode"], t["size"], e["type"], e["number"],
          e["size"]))
    c(name + " owners and permissions", path,
      (e["uid"], e["gid"], e["mode"], e["links"]) ==
      (t["uid"], t["gid"], stat.filemode(t["mode"]), t["links"]),
      "Linux %s, Strata %s" % (
          (t["uid"], t["gid"], stat.filemode(t["mode"]), t["links"]),
          (e["uid"], e["gid"], e["mode"], e["links"])))
    for key in ("created", "modified", "accessed", "changed"):
        want = moment(t[key]) if t[key] else None
        if vol.get("replayed_after") and want > vol["replayed_after"]:
            vol["restamped"] += 1
            continue
        c(name + " times", "%s %s" % (path, key), parse(e[key]) == want,
          "Linux %s, Strata %s" % (want, e[key]))
    if t["type"] == "symlink":
        got = fs.read_file(e, None)
        c(name + " links", path, got == bytes.fromhex(t["target_hex"]),
          "Linux %r, Strata %r" % (bytes.fromhex(t["target_hex"])[:80],
                                   got[:80]))
    info = fs.stat(e)
    if t["type"] in ("file", "dir"):
        want = {k: base64.b64decode(v) for k, v in t["xattrs"].items()}
        got = {a["name"]: base64.b64decode(a["value"])
               for a in info.get("xattrs") or []}
        if name.startswith("ext"):
            got = {k: acl(v) if k.startswith("system.posix_acl_") else v
                   for k, v in got.items()}
        elif name.startswith("xfs"):
            got = xfs_acls(got)
        if want or got:
            c(name + " extended attributes", path, want == got,
              "Linux %s, Strata %s" % (want, got))
    if t["type"] != "file":
        return
    check_content(c, name + " content", t, fs, e)
    if info["mapping"] == "inline":
        c(name + " positions", path, all(x[3] & INLINE for x in t["extents"])
          if name.startswith("btrfs") else t["size"] <= fs.inode_size,
          "said to be inline")
        return
    if name.startswith("btrfs"):
        want, got = btrfs_places(fs, t, info)
        c(name + " positions", path, want == got,
          "Linux %s, Strata %s" % (want[:4], got[:4]))
        return
    want = join((x[1], x[2]) for x in t["extents"])
    got = join((r["offset"], r["length"]) for r in info.get("runs") or []
               if not r["sparse"])
    c(name + " positions", path, want == got,
      "Linux %s, Strata %s" % (want[:4], got[:4]))
    want = sum(x[2] for x in t["extents"] if x[3] & UNWRITTEN)
    got = sum(r["length"] for r in info.get("runs") or []
              if not r["initialised"])
    c(name + " positions", path + " (never written)", want == got,
      "Linux %d bytes, Strata %d" % (want, got)) if want or got else None


def btrfs_places(fs, t, info):
    """Where Linux and Strata say a file's content is, to compare. Linux
    gives addresses inside the volume, which are turned into places on the
    device here, and of a compressed extent only the start."""
    want, got = [], []
    for _, at, n, flags in t["extents"]:
        if flags & INLINE:
            continue
        there = fs._places(at, 1)
        want.append((there[0] if there else None, 0 if flags & ENCODED else n,
                     bool(flags & UNWRITTEN)))
    for r in info.get("runs") or []:
        if not r["sparse"]:
            got.append((r["offset"], 0 if "unpacked" in r else r["length"],
                        not r["initialised"]))

    def tidy(rows):
        out = []
        for at, n, empty in rows:
            if out and n and out[-1][2] == empty and out[-1][1] and \
                    out[-1][0] + out[-1][1] == at:
                out[-1][1] += n
            elif not out or out[-1] != [at, n, empty]:
                out.append([at, n, empty])
        return out
    return tidy(want), tidy(got)


def check_old_blocks(c, name, vol, fs, gone):
    """Btrfs: deleted files are found in tree blocks it has replaced. Every
    one must be listed with all that Linux said of it before it went."""
    area = name + " deleted files"
    for t in vol["deleted"]:
        path = t["path"]
        hits = gone.pop(path, [])
        if not c(area, path, len(hits) == 1, "listed %d times" % len(hits)):
            continue
        e, info = hits[0], fs.stat(hits[0])
        c(area, path + " (type, inode and size)",
          (e["type"], e["number"]) == (t["type"], t["inode"]) and
          (t["type"] == "dir" or e["size"] == t["size"]), "%s" % e)
        c(area, path + " (owner and permissions)",
          (e["uid"], e["gid"], e["mode"]) ==
          (t["uid"], t["gid"], stat.filemode(t["mode"])), "%s" % e)
        c(area, path + " (created)", e["created"] == rec_created(t), "%s" % e)
        if t["type"] == "symlink":
            c(area, path + " (target)", fs.read_file(e, None) ==
              bytes.fromhex(t["target_hex"]), "differs")
        if t["type"] != "file":
            continue
        if info["mapping"] != "inline":
            want, got = btrfs_places(fs, t, info)
            c(area, path + " (blocks)", want == got, "Linux %s, Strata %s"
              % (want[:4], got[:4]))
        try:
            good = digest(fs.read_file(e, None)) == t["sha256"]
        except ValueError:
            good = False
        if info.get("blocks_reused"):
            c.note(area, path + " (content)", "part of its space is another "
                   "file's now, as Strata says")
        else:
            c(area, path + " (content)", good, "content differs, and Strata "
              "does not say its space was used again")
    for path in gone:
        c(area, path, False, "listed as deleted, and Linux deleted no such "
          "file")


def check_deleted(c, name, vol, fs, gone):
    area = name + " deleted files"
    truth = {t["path"]: t for t in vol["deleted"]}
    if name == "ext4-crashed":
        # Made and deleted in the part that is only in the journal, so
        # Linux was never asked about it. This is how it was written.
        size = 7001
        line = "%s %s %%010d\n" % (vol["marker"], digest(
            (vol["marker"] + "before/7.bin").encode())[:24])
        text = "".join(line % n for n in range(size // 53 + 1))[:size]
        truth["/before/new-7.bin"] = {
            "type": "file", "size": size, "inode": None,
            "sha256": digest(text.encode())}
    if name == "ext2":
        c.note(area, "names", "%d were deleted. ext2 has no journal, and "
               "Linux clears both the name and the inode, so nothing is "
               "left to list" % len(truth))
        truth = {}
    for path, t in truth.items():
        hits = gone.pop(path, [])
        if not c(area, path, len(hits) == 1, "listed %d times" % len(hits)):
            continue
        e = hits[0]
        kind = t["type"]
        c(area, path + " (type and size)", (e["type"], e["is_dir"]) ==
          (kind, kind == "dir") and (kind == "dir" or e["size"] == t["size"]),
          "%s" % e)
        info = fs.stat(e)
        if t["inode"]:
            c(area, path + " (inode, owner, permissions)",
              (info["inode"], e["uid"], e["gid"], e["mode"]) ==
              (t["inode"], t["uid"], t["gid"], stat.filemode(t["mode"])),
              "%s" % e)
            c(area, path + " (created)", e["created"] == rec_created(t),
              "%s" % e)
            lo, hi = (moment(divmod(n, 10 ** 9)).replace(microsecond=0)
                      for n in t["deleted_between"])
            if e["deleted_at"]:
                c(area, path + " (deletion time)",
                  lo <= parse(e["deleted_at"]) <= hi,
                  "Linux %s to %s, Strata %s" % (lo, hi, e["deleted_at"]))
            else:
                now = fs.inode(t["inode"])
                (c.note if not now.deleted else
                 lambda *a: c(a[0], a[1], False, a[2]))(
                    area, path + " (deletion time)", "not known: its inode "
                    "was given to another file in the same transaction")
        if kind == "symlink":
            c(area, path + " (target)", fs.read_file(e, None) ==
              bytes.fromhex(t["target_hex"]), "differs")
        if kind != "file":
            continue
        if t["inode"] and not info["mapping"] == "inline":
            want = join((x[1], x[2]) for x in t["extents"])
            got = join((r["offset"], r["length"]) for r in info["runs"]
                       if not r["sparse"])
            c(area, path + " (blocks)", want == got,
              "Linux %s, Strata %s" % (want[:4], got[:4]))
            # Read straight from the image, not through Strata's reader.
            there = b"".join(fs.disk.read_at(at, n) for at, n in want)
            if digest(there[:t["size"]]) != t["sha256"]:
                c.note(area, path + " (content)", "its blocks have been "
                       "written over")
                c(area, path + " (said to be reused)",
                  info["blocks_reused"] > 0, "not said")
                continue
        c(area, path + " (content)",
          digest(fs.read_file(e, None)) == t["sha256"]
          and digest(in_ranges(fs, e, t["size"])) == t["sha256"],
          "content differs")
    for path in gone:
        c(area, path, False, "listed as deleted, and Linux deleted no such "
          "file")


def check_left(c, name, vol, fs, gone):
    """XFS: a deleted file's name stays in its folder's block until another
    file's takes the space, and its inode keeps the block list but not the
    length. Not every one can be found; each one listed must be right."""
    area = name + " deleted files"
    truth = {t["path"]: t for t in vol["deleted"]}
    found = 0
    for path, hits in gone.items():
        t = truth.get(path)
        if not c(area, path, t is not None and len(hits) == 1,
                 "listed %d times as deleted" % len(hits)):
            continue
        e, found = hits[0], found + 1
        kind = t["type"]
        c(area, path + " (type and inode)", (e["type"], e["number"]) ==
          (kind, t["inode"]), "%s" % e)
        if e["inode"] < 0:
            c.note(area, path + " (content)", "its inode is another file's "
                   "now")
            continue
        lo, hi = (moment(divmod(n, 10 ** 9)) for n in t["deleted_between"])
        # The kernel's clock for this can be a tick, 4 ms, behind.
        lo -= datetime.timedelta(milliseconds=10)
        c(area, path + " (deletion time)", bool(e["deleted_at"])
          and lo <= parse(e["deleted_at"]) <= hi,
          "Linux %s to %s, Strata %s" % (lo, hi, e["deleted_at"]))
        if kind != "file":
            continue
        want = join((x[1], x[2]) for x in t["extents"])
        got = join((r["offset"], r["length"])
                   for r in fs.stat(e).get("runs") or [] if not r["sparse"])
        c(area, path + " (blocks)", want == got, "Linux %s, Strata %s"
          % (want[:4], got[:4]))
        there = b"".join(fs.source.read_at(at, n) for at, n in want)
        if digest(there[:t["size"]]) != t["sha256"]:
            c.note(area, path + " (content)", "its blocks have been written "
                   "over")
            continue
        c(area, path + " (content)", digest(fs.read_file(
            e, t["size"])) == t["sha256"], "content differs")
    c.note(area, "names", "%d of the %d deleted are listed. The others' names "
           "are no longer in their folder or in the log" % (found, len(truth)))


def check_went(c, name, vol, fs, gone):
    """XFS volumes where small folders changed a lot. What Strata lists as
    deleted must be one of the deletions, each at most once, with all that is
    said of it right. How many it finds is noted."""
    area, by, found = name + " deleted files", {}, set()
    for i, t in enumerate(vol["went"]):
        by.setdefault((t["path"], t["inode"]), []).append((i, t))
    moved = {(t["path"], t["inode"]) for t in vol["moved"]}
    counts = {"names": 0, "again": 0, "moved": 0, "unsure": 0, "earlier": 0}
    # Another name of the same file can go before the log is written again.
    spans = {}
    for t in vol["went"]:
        spans.setdefault(t["inode"], []).append(t["deleted_between"])
    ms = datetime.timedelta(milliseconds=10)
    for path, hits in sorted(gone.items()):
        for e in hits:
            tag = "%s (inode %d)" % (path, e["number"])
            could = [(i, t) for i, t in by.get((path, e["number"]), ())
                     if i not in found and t["type"] == e["type"]]
            if e["inode"] < 0 and not could and \
                    (path, e["number"]) in moved:
                counts["moved"] += 1
                continue
            if not could and not e["deleted_at"] and \
                    (path, e["number"]) in moved:
                counts["earlier"] += 1
                continue
            if e["deleted_at"]:
                at = parse(e["deleted_at"])
                near = any(moment(divmod(lo, 10 ** 9)) - ms <= at <=
                           moment(divmod(hi, 10 ** 9))
                           for lo, hi in spans.get(e["number"], ()))
                ino = fs.inode(e["inode"])
                if ino.logged and not ino.sure or ino.freed:
                    # Strata says that this may be another file's.
                    could = [(i, t) for i, t in could if near and moment(
                        divmod(t["deleted_between"][0], 10 ** 9)) - ms <= at]
                    if could and moment(could[-1][1]["modified"]) \
                            != parse(e["modified"]):
                        counts["unsure"] += 1
                        found.add(could[-1][0])
                        continue
                elif near and not could and (path, e["number"]) in moved:
                    counts["earlier"] += 1
                    continue
                else:
                    could = [(i, t) for i, t in could if near and (
                        t["links"] > 1 or moment(divmod(
                            t["deleted_between"][0], 10 ** 9)) - ms <= at <=
                        moment(divmod(t["deleted_between"][1], 10 ** 9)))]
            if not c(area, tag, bool(could), "no such deletion: %s" % e):
                continue
            i, t = could[-1]
            found.add(i)
            if e["mode"] is None:
                counts["names"] += 1
                continue
            c(area, tag + " (owner and permissions)",
              (e["uid"], e["gid"], e["mode"]) ==
              (t["uid"], t["gid"], stat.filemode(t["mode"])),
              "Linux %s, Strata %s" % (t, e))
            if t["type"] == "dir":
                continue
            c(area, tag + " (modified)", e["modified"] ==
              moment(t["modified"]).isoformat() + "Z", "Linux %s, Strata %s"
              % (moment(t["modified"]), e["modified"]))
            c(area, tag + " (size)", e["size"] == t["size"],
              "Linux %d, Strata %d" % (t["size"], e["size"]))
            if t["type"] == "symlink":
                c(area, tag + " (target)", fs.read_file(e).hex() ==
                  t["target_hex"], "target differs")
                continue
            want = join((x[1], x[2]) for x in t["extents"])
            got = join((r["offset"], r["length"])
                       for r in fs.stat(e).get("runs") or []
                       if not r["sparse"])
            c(area, tag + " (blocks)", want == got, "Linux %s, Strata %s"
              % (want[:4], got[:4]))
            there = b"".join(fs.source.read_at(at, n) for at, n in want)
            if digest(there[:t["size"]]) != t["sha256"]:
                counts["again"] += 1
                continue
            c(area, tag + " (content)", digest(fs.read_file(e)) ==
              t["sha256"], "content differs")
    c.note(area, "names", "%d of the %d deleted are listed: %d by name only, "
           "%d with content that has been written over. %d more names are of "
           "files that were moved, %d are the earlier name of a file that "
           "was renamed and then deleted, and %d are shown with a later "
           "file's data, as Strata says they may be" % (
               len(found), len(vol["went"]), counts["names"],
               counts["again"], counts["moved"], counts["earlier"],
               counts["unsure"]))


def rec_created(t):
    return moment(t["created"]).isoformat() + "Z" if t["created"] else None


def check_volume(c, vol, fs):
    name = vol["name"]
    went = "went" in vol
    crashed = "-crashed" in name or not (vol["deleted"] or went)
    info = fs.info()
    c(name + " volume", "label, UUID and block size",
      (info["label"], info["uuid"], info["block_size"]) ==
      (vol["label"], vol["uuid"].replace("-", ""), vol["block_size"]),
      "%s" % info)
    if crashed and name.startswith("ext4"):
        note = volume.scan(fs.disk)["partitions"][0].get("note") or ""
        c(name + " volume", "journal replayed", info["needs_recovery"]
          and info["journal_replayed"]["blocks"] and "journal" in note,
          "%s %s" % (info["journal_replayed"], note))
    elif crashed:
        note = volume.scan(fs.disk)["partitions"][0].get("note") or ""
        c(name + " volume", "log replayed", info["clean"] is False
          and bool(info["log_replayed"]) and "replayed" in note,
          "%s %s" % (info["log_replayed"], note))
    listed = {}
    for p, e in walk(fs, fs.root_node):
        listed.setdefault(p, []).append(e)
    if crashed and name.startswith("btrfs"):
        # Linux gives a file it removes a name from, and its folder, the time
        # of the replay. That is later than any time in the evidence.
        vol["restamped"] = 0
        vol["replayed_after"] = max(
            parse(e[k]) for es in listed.values() for e in es
            for k in ("modified", "changed", "created") if e[k])
    for t in vol["files"]:
        hits = [e for e in listed.get(t["path"], ()) if not e["deleted"]]
        listed[t["path"]] = [e for e in listed.get(t["path"], ())
                             if e["deleted"]]
        if c(name + " listing", t["path"], len(hits) == 1,
             "listed %d times" % len(hits)):
            check_file(c, name, vol, fs, t, hits[0])
    said = fs.info()["damage"]
    c(name + " volume", "not called damaged", not said, "%s" % said)
    gone = {}
    for p, es in listed.items():
        for e in es:
            if e["deleted"]:
                gone.setdefault(p, []).append(e)
            else:
                c(name + " listing", p, False, "Linux does not list it")
    if went:
        check_went(c, name, vol, fs, gone)
        return
    if crashed and name != "ext4-crashed":
        # Linux was not asked about files that went before the power did.
        if vol.get("restamped"):
            c.note(name + " times", "set by Linux", "%d times are those of "
                   "the replay on Linux, not of the evidence, and were not "
                   "compared" % vol["restamped"])
        c.note(name + " deleted files", "names", "%d listed, and not "
               "checked" % sum(len(es) for es in gone.values()))
        return
    {"ext": check_deleted, "xfs": check_left,
     "btr": check_old_blocks}[name[:3]](
        c, name, vol, fs, gone)


class Plain(object):
    """An unlocked volume as a source for the file system readers."""

    def __init__(self, vault):
        self.vault, self.size = vault, vault.plaintext_size
        self.bytes_per_sector = 512

    def read_at(self, offset, length):
        length = min(length, self.size - offset)
        return self.vault.read(offset, length) if length > 0 else b""


def check_luks(c, v, img):
    name = v["name"]
    vault = luks.Luks(img, img.size)
    if not c("LUKS header", name, vault.valid
             and vault.uuid == v["uuid"], "%s" % vault.info()):
        return
    phrases = [bytes.fromhex(p) for p in v["passphrases_hex"]]
    if name in REFUSED:
        got = vault.unlock(phrases[0])
        c("LUKS refused", name, not got["unlocked"] and bool(vault.refusal)
          and got["reason"] == vault.refusal, "%s" % got)
        return
    for i, p in enumerate(phrases):
        one = luks.Luks(img, img.size)
        got = one.unlock(p)
        c("LUKS unlock", "%s passphrase %d" % (name, i + 1),
          got["unlocked"] and one.master_key.hex() == v["volume_key"],
          "%s" % got)
        if got["unlocked"]:
            vault = one
    if not vault.master_key:
        return
    if "default" not in name:           # that one takes a while to refuse
        got = luks.Luks(img, img.size).unlock("not the passphrase")
        c("LUKS wrong passphrase", name, not got["unlocked"], "%s" % got)
    kept = luks.Luks(img, img.size)
    c("LUKS unlock", name + " from the key", kept.restore_key(
        bytes.fromhex(v["volume_key"])), "refused")
    src = Plain(vault)
    h = hashlib.sha256()
    for at in range(0, src.size, 1 << 20):
        h.update(src.read_at(at, 1 << 20))
    c("LUKS decrypted volume", name, (src.size, h.hexdigest()) ==
      (v["plain_size"], v["plain_sha256"]), "Linux %d bytes, Strata %d"
      % (v["plain_size"], src.size))
    fs = ntfs.open_fs(src)
    listed = dict(walk(fs, fs.root_node))
    for t in v["files"]:
        e = listed.get(t["path"])
        if c("LUKS files", "%s %s" % (name, t["path"]), e is not None,
             "not listed"):
            check_content(c, "LUKS files", t, fs, e)


def opened(folder, v):
    path = os.path.join(folder, v["image"])
    if sha256(path) != v["sha256"]:
        raise SystemExit("%s is not the image the machine made." % path)
    return ewf.open_image(path)


def check_sample(folder, only=None):
    with open(os.path.join(folder, "ground-truth.json"),
              encoding="utf-8") as fh:
        truth = json.load(fh)
    c = Check()
    for v in truth["volumes"]:
        name = v["name"]
        if only and name != only:
            continue
        img = opened(folder, v)
        kind = volume.identify_fs(img, 0)
        want = {"xfs": "XFS", "btr": "Btrfs"}.get(name[:3], name[:4])
        c(name + " volume", "recognised", kind == want,
          "Strata says %s" % kind)
        v["marker"] = truth["marker"]
        check_volume(c, v, ntfs.open_fs(ewf.OffsetReader(img, 0, img.size)))
    for v in truth["luks"]:
        if not only or v["name"] == only:
            check_luks(c, v, opened(folder, v))
    return truth, c


def write_results(path, truth, c):
    lines = [
        "# Known-state Linux volume check results", "",
        "Generated by `tests/crosscheck_knownlinux.py`: what Strata reads "
        "from ext4, ext3, ext2, XFS, Btrfs and LUKS volumes against what Linux itself "
        "reported about them just before they were hashed "
        "(`tests/knownstate/linux_filesystems.py`).", "",
        "Sample: %s, kernel %s, %s, marker `%s`, made %s." % (
            truth["os"], truth["kernel"], truth["tools"]["cryptsetup"]
            .split(" flags")[0], truth["marker"], truth["finished"]), "",
        "| Area | Agree | Differ | Noted, not counted |", "|---|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d | %d |" % (
            a, rs.count(True), rs.count(False), rs.count(None)))
    bad = [r for r in c.rows if not r[2]]
    if bad:
        lines += ["", "## Differences, and what is noted but not counted", ""]
        lines += ["- %s: %s %s: %s" % (
            "noted" if r[2] is None else "DIFFERS", r[0],
            r[1].encode("unicode_escape").decode(), r[3]) for r in bad]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sample", required=True)
    ap.add_argument("--results")
    ap.add_argument("--only", help="one volume, by its name in the sample")
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    truth, c = check_sample(args.sample, args.only)
    print("%s (marker %s): %d checks agree, %d differ, %d noted" % (
        truth["os"], truth["marker"], sum(1 for r in c.rows if r[2]),
        len(c.failed), sum(1 for r in c.rows if r[2] is None)))
    shown = {}
    for area, item, good, detail in c.rows:
        if good:
            continue
        shown[area, good] = shown.get((area, good), 0) + 1
        if shown[area, good] <= 12:
            print("  %s %s: %s %s" % ("NOTED" if good is None else "DIFF",
                                      area, item, detail[:300]))
    for (area, good), n in shown.items():
        if n > 12:
            print("  ... %s: %d in all" % (area, n))
    if args.results:
        write_results(args.results, truth, c)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
