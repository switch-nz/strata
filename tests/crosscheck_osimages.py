"""Whole operating system disks, read by Strata, by the operating system's own
file system driver and by other tools, file by file.

The images are what distributions publish for virtual machines: a real
installation, made by the distribution's own tools, with tens of thousands of
files. tests/crosscheck_known*.py checks what can happen to a file on volumes
made for it; this checks that nothing on an ordinary disk is read wrongly.

    python tests/crosscheck_osimages.py mount DIR[=PATH] [DIR[=PATH]..] OUT.json
        what Linux says of a mounted volume (as root, read-only). A ZFS
        dataset is mounted by itself: PATH is where the pool has it
    PYTHON tests/crosscheck_osimages.py dissect RAW OFFSET OUT.json
        what Dissect says of the volume at OFFSET; PYTHON has it
    python tests/crosscheck_osimages.py check IMAGE KIND REF.json [REF.json..]
        Strata's reading of the largest volume of KIND in IMAGE, against each

For every file, folder and link: type, size, permissions, owner, time of last
change, the SHA-256 of the content, a link's target and, where the reference
gives them, extended attributes. Prints how many agree and each that does
not."""

import base64
import collections
import concurrent.futures
import hashlib
import json
import os
import stat
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KINDS = {stat.S_IFREG: "file", stat.S_IFDIR: "dir", stat.S_IFLNK: "symlink"}
FIELDS = ("type", "size", "mode", "uid", "gid", "modified", "content",
          "xattrs")


def row(st_mode, size, uid, gid, mtime_ns, content, xattrs=None):
    kind = KINDS.get(stat.S_IFMT(st_mode), "other")
    return {"type": kind, "size": size if kind == "file" else None,
            "mode": stat.filemode(st_mode), "uid": uid, "gid": gid,
            "modified": mtime_ns // 1000, "content": content,
            "xattrs": xattrs}


def digest(read):
    h = hashlib.sha256()
    for data in iter(lambda: read(1 << 20), b""):
        h.update(data)
    return h.hexdigest()


# -- the references ------------------------------------------------------------

def from_mount(top, under=""):
    out = {}
    stack = [top]
    while stack:
        path = stack.pop()
        st = os.lstat(path)
        name = os.fsencode(path)[len(os.fsencode(top)):].decode(
            "utf-8", "surrogateescape")
        name = under + name or "/"
        content = None
        if stat.S_ISREG(st.st_mode):
            with open(path, "rb", buffering=0) as fh:
                content = digest(fh.read)
        elif stat.S_ISLNK(st.st_mode):
            content = os.fsencode(os.readlink(path)).hex()
        elif stat.S_ISDIR(st.st_mode):
            stack += [os.path.join(path, n) for n in os.listdir(path)]
        attrs = {}
        if not stat.S_ISLNK(st.st_mode):
            for n in os.listxattr(path, follow_symlinks=False):
                attrs[n] = base64.b64encode(os.getxattr(
                    path, n, follow_symlinks=False)).decode()
        out[name] = row(st.st_mode, st.st_size, st.st_uid, st.st_gid,
                        st.st_mtime_ns, content, attrs)
    return out


def from_dissect(raw, offset):
    from dissect.target import filesystem
    from dissect.util.stream import RangeStream

    fh = open(raw, "rb")
    fh.seek(0, 2)
    fs = filesystem.open(RangeStream(fh, offset, fh.tell() - offset))
    if fs.__type__ == "btrfs":          # the top, not the default subvolume
        fs = fs.open_subvolume(subvolid=5)
    out, stack = {}, [("/", fs.get("/"))]
    while stack:
        name, e = stack.pop()
        try:
            st = e.lstat()
        except Exception as exc:                   # noqa: BLE001
            out[name] = {"failed": type(exc).__name__}
            continue
        content = None
        if stat.S_ISREG(st.st_mode):
            try:
                with e.open() as f:
                    content = digest(f.read)
            except Exception as exc:               # noqa: BLE001
                content = "Dissect cannot read it: " + type(exc).__name__
        elif stat.S_ISLNK(st.st_mode):
            content = os.fsencode(e.readlink()).hex()
        elif stat.S_ISDIR(st.st_mode):
            stack += [(name.rstrip("/") + "/" + x.name, x.get())
                      for x in e.scandir() if x.name not in (".", "..")]
        out[name] = row(st.st_mode, st.st_size, st.st_uid, st.st_gid,
                        st.st_mtime_ns, content)
    return out


# -- Strata --------------------------------------------------------------------

def from_strata(path, kind):
    """Its reading, by as many processes as there are processors: each lists
    everything and reads its share."""
    n = os.cpu_count() or 1
    with concurrent.futures.ProcessPoolExecutor(n) as pool:
        parts = list(pool.map(share, [path] * n, [kind] * n, range(n),
                              [n] * n))
    out = {}
    for got, deleted, info in parts:
        out.update(got)
    return out, deleted, info


def share(path, kind, nth, of):
    sys.path.insert(0, os.path.dirname(HERE))
    sys.path.insert(0, HERE)
    import crosscheck_knownlinux as known
    from engine import ewf, volume
    from engine.fs import ntfs

    img = ewf.open_image(path)
    found = [p for p in volume.scan(img)["partitions"]
             if (p.get("detected") or "").startswith(kind)]
    if not found:
        raise SystemExit("no volume of %s in %s: %s" % (
            kind, path, volume.scan(img)["partitions"]))
    part = max(found, key=lambda p: p["size"])
    fs = ntfs.open_fs(ewf.OffsetReader(img, part["offset"], part["size"]))
    out, deleted = {}, 0
    epoch = known.EPOCH
    for i, (name, e) in enumerate(known.walk(fs, fs.root_node)):
        if e["deleted"]:
            deleted += 1
            continue
        if i % of != nth:
            continue
        attrs = {a["name"]: base64.b64decode(a["value"])
                 for a in fs.stat(e).get("xattrs") or []}
        if kind == "XFS":
            attrs = known.xfs_acls(attrs)
        content = None
        if e["type"] == "file":
            h, at = hashlib.sha256(), 0
            while at < e["size"]:
                data = fs.read_range(e, at, min(1 << 22, e["size"] - at))
                if not data:
                    break
                h.update(data)
                at += len(data)
            content = h.hexdigest()
        elif e["type"] == "symlink":
            content = fs.read_file(e, None).hex()
        when = known.parse(e["modified"])
        if when is not None:
            when -= epoch
            when = (when.days * 86400 + when.seconds) * 10 ** 6 \
                + when.microseconds
        out[name] = {
            "type": e["type"] if e["type"] in KINDS.values() else "other",
            "size": e["size"] if e["type"] == "file" else None,
            "mode": e.get("mode"), "uid": e.get("uid"), "gid": e.get("gid"),
            "modified": when, "content": content,
            # Linux does not give the ones on UFS.
            "xattrs": None if kind == "UFS" else {
                k: base64.b64encode(v).decode()
                for k, v in attrs.items()}
            if e["type"] in ("file", "dir") else {}}
    return out, deleted, fs.info()


ONLY_ISO = "/$Only in the ISO 9660 names"    # Strata's folder for what UDF lacks


def compare(ours, theirs):
    """(things that agree, [what does not])."""
    ours = {n: v for n, v in ours.items() if not n.startswith(ONLY_ISO)}
    # Strata shows bytes that are not UTF-8 as the replacement character.
    theirs = {n.encode("utf-8", "surrogateescape").decode(
        "utf-8", "replace"): v for n, v in theirs.items()}
    same, bad, skipped = 0, [], collections.Counter()
    for name in sorted(set(ours) | set(theirs)):
        if name == "/":
            continue
        a, b = ours.get(name), theirs.get(name)
        if a is None or b is None:
            bad.append("%s: %s" % (name, "only in the reference" if a is None
                                   else "only in Strata"))
            continue
        if "failed" in b:
            # Dissect alone: Linux's own driver reads every one.
            skipped["anything (the reference fails)"] += 1
            continue
        for f in FIELDS:
            if f == "xattrs" and b[f] is None or a[f] is None:
                if a[f] != b[f]:
                    skipped[f] += 1
                continue
            # UDF has a number for "no owner recorded"; Linux gives "nobody".
            if a[f] == b[f] or f in ("uid", "gid") and (
                    a[f], b[f]) == (0xFFFFFFFF, 65534):
                same += 1
            else:
                bad.append("%s: %s: Strata %s, reference %s" % (
                    name, f, str(a[f])[:200], str(b[f])[:200]))
    return same, bad, skipped


def main(argv):
    if argv[0] in ("mount", "dissect"):
        if argv[0] == "dissect":
            got = from_dissect(argv[1], int(argv[2]))
        else:
            got = {}
            for arg in argv[1:-1]:
                got.update(from_mount(*arg.split("=")))
        with open(argv[-1], "w", encoding="ascii") as fh:
            json.dump(got, fh)
        print("%d entries" % len(got))
        return 0
    ours, deleted, info = from_strata(argv[1], argv[2])
    print("%s: %d entries, %d deleted names, damage: %s" % (
        os.path.basename(argv[1]), len(ours), deleted,
        info.get("damage") or "none"))
    failed = 0
    for path in argv[3:]:
        with open(path, encoding="ascii") as fh:
            theirs = json.load(fh)
        mine = ours
        if argv[2] == "UFS" and all((v.get("modified") or 0) % 10 ** 6 == 0
                                    for v in theirs.values()):
            # Linux gives whole seconds for UFS1, which has nanoseconds.
            mine = {n: dict(v, modified=(v["modified"] or 0)
                             // 10 ** 6 * 10 ** 6)
                    for n, v in ours.items()}
        same, bad, skipped = compare(mine, theirs)
        print("%s: %d things agree, %d differ" % (
            os.path.basename(path), same, len(bad)))
        if skipped:
            print("  only one side has: " + ", ".join(
                "%s of %d" % x for x in sorted(skipped.items())))
        for line in bad[:60]:
            print("  DIFF " + ascii(line))
        failed += len(bad)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
