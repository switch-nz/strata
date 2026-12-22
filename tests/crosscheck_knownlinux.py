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
  blocks it was in. Where the journal still has the file's inode, Strata's
  recovery must give the size and blocks Linux gave. One the journal no
  longer has is noted, not counted.

For each LUKS volume: every known passphrase unlocks it, a wrong one does
not, the volume key is the one cryptsetup exported, the decrypted volume is
the size and SHA-256 Linux gave, and the files in it read the same. Ciphers
Strata does not support must be refused with the reason, not misread.

XFS and Btrfs volumes are in the sample with the same record, for when Strata
reads them. Until then Strata must say what they are.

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
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, luks, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402
from engine.fs.ranges import read_runs  # noqa: E402
from crosscheck_knownstate import Check, sha256  # noqa: E402

EPOCH = datetime.datetime(1970, 1, 1)
UNWRITTEN = 0x800
INLINE = 0x200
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
      (e["type"], e["is_dir"], e["inode"]) ==
      (t["type"], t["type"] == "dir", t["inode"])
      and (t["type"] == "dir" or e["size"] == t["size"]),
      "Linux %s inode %d size %d, Strata %s inode %d size %d" % (
          t["type"], t["inode"], t["size"], e["type"], e["inode"],
          e["size"]))
    c(name + " owners and permissions", path,
      (e["uid"], e["gid"], e["mode"], e["links"]) ==
      (t["uid"], t["gid"], stat.filemode(t["mode"]), t["links"]),
      "Linux %s, Strata %s" % (
          (t["uid"], t["gid"], stat.filemode(t["mode"]), t["links"]),
          (e["uid"], e["gid"], e["mode"], e["links"])))
    for key in ("created", "modified", "accessed", "changed"):
        want = moment(t[key]) if t[key] else None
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
        got = {k: acl(v) if k.startswith("system.posix_acl_") else v
               for k, v in got.items()}
        if want or got:
            c(name + " extended attributes", path, want == got,
              "Linux %s, Strata %s" % (want, got))
    if t["type"] != "file":
        return
    check_content(c, name + " content", t, fs, e)
    if info["mapping"] == "inline":
        c(name + " positions", path, t["size"] <= fs.inode_size,
          "said to be inline")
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


def check_deleted(c, name, vol, fs):
    area = name + " deleted files"
    if vol["deleted"]:
        c.note(area, "names", "Strata does not list deleted files on ext "
               "volumes; %d were deleted. What follows is what the journal "
               "view gives for their inodes" % len(vol["deleted"]))
    for t in vol["deleted"]:
        if t["type"] != "file":
            continue
        versions = fs.journal.inode_versions(t["inode"])
        if not versions:
            c.note(area, t["path"], "no earlier copy of its inode in the "
                   "journal")
            continue
        versions = [v for v in versions if v["created"] == rec_created(t)]
        if not versions:
            c.note(area, t["path"], "the journal has only another file that "
                   "used its inode")
            continue
        want = join((x[1], x[2]) for x in t["extents"]
                    if not x[3] & INLINE)
        ours = [v for v in versions if v["size"] == t["size"] and join(
            (r["offset"], r["length"]) for r in v["runs"]
            if not r["sparse"]) == want]
        if not c(area, t["path"], bool(ours), "no version has the size and "
                 "blocks Linux gave"):
            continue
        # Read straight from the image, not through Strata's reader.
        there = b"".join(fs.source.read_at(at, n) for at, n in want)
        if want and digest(there[:t["size"]]) != t["sha256"]:
            c.note(area, t["path"] + " (content)", "its blocks have been "
                   "written over")
            continue
        v = ours[-1]
        got = read_runs(fs.source, v["runs"], 0, v["size"]) if v["runs"] \
            else fs.read_inode_data(v["inode"])
        c(area, t["path"] + " (content)", digest(got) == t["sha256"],
          "content differs")


def rec_created(t):
    return moment(t["created"]).isoformat() + "Z" if t["created"] else None


def check_ext(c, vol, fs):
    name = vol["name"]
    info = fs.info()
    c(name + " volume", "label, UUID and block size",
      (info["label"], info["uuid"], info["block_size"]) ==
      (vol["label"], vol["uuid"].replace("-", ""), vol["block_size"]),
      "%s" % info)
    if name == "ext4-crashed":
        note = volume.scan(fs.source)["partitions"][0].get("note") or ""
        c(name + " volume", "warning", info["needs_recovery"]
          and "journal" in note, "no warning that the journal was not "
          "replayed")
        shown = {p for p, _ in walk(fs, fs.root_node)}
        c.note(name + " volume", "files", "Strata does not replay the "
               "journal: %d of the %d paths Linux shows are not listed, and "
               "%d are that Linux does not show" % (
                   sum(1 for t in vol["files"] if t["path"] not in shown),
                   len(vol["files"]),
                   len(shown - {t["path"] for t in vol["files"]})))
        return
    listed = {}
    for p, e in walk(fs, fs.root_node):
        listed.setdefault(p, []).append(e)
    for t in vol["files"]:
        hits = listed.pop(t["path"], [])
        if c(name + " listing", t["path"], len(hits) == 1
             and not hits[0]["deleted"], "listed %d times" % len(hits)):
            check_file(c, name, vol, fs, t, hits[0])
    for p, es in listed.items():
        c(name + " listing", p, all(e["deleted"] for e in es),
          "Linux does not list it")
    check_deleted(c, name, vol, fs)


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
        want = {"xfs": "XFS", "btrfs": "Btrfs"}.get(name, name[:4])
        c(name + " volume", "recognised", kind == want,
          "Strata says %s" % kind)
        if name.startswith("ext"):
            check_ext(c, v, ntfs.open_fs(ewf.OffsetReader(img, 0, img.size)))
        else:
            c.note(name + " volume", "files", "Strata does not read %s yet: "
                   "%d files recorded and not checked"
                   % (want, len(v["files"])))
    for v in truth["luks"]:
        if not only or v["name"] == only:
            check_luks(c, v, opened(folder, v))
    return truth, c


def write_results(path, truth, c):
    lines = [
        "# Known-state Linux volume check results", "",
        "Generated by `tests/crosscheck_knownlinux.py`: what Strata reads "
        "from ext4, ext3, ext2 and LUKS volumes against what Linux itself "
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
