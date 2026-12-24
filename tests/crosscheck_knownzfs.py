"""Check what Strata reads from ZFS pools against what Linux itself said was
in them: the samples made by tests/knownstate/linux_zfs.py on a throwaway Linux
machine with OpenZFS (pool images and ground-truth.json).

The reference is the machine: names, sizes, times, owners, links, attributes
and content hashes were taken through Linux's own calls from the pools
imported read-only, right before the images were hashed. ZFS does not tell
programs where a file is, so the positions are from its own tool, zdb.

Checked: every path in every dataset and snapshot is listed once and nothing
else is; type, object number, size, owner, permissions, links, times,
attributes, link targets; content whole and in ranges; the place of each
block; the space in use; the list of datasets and snapshots; both sides of a
mirror; and that a pool that needs more devices, an encrypted dataset and
files that are only in the log are said to be so.

A second sample (linux_zfs.py --gone) has deletions. ZFS keeps the way into
its last states only, so not every deleted file can be found. Each one that is
listed must be one Linux deleted, with all that Linux recorded of it before,
and its content must be exactly what it was or be refused, with Strata having
said which. How many were found is noted, by how long before the end they went.

    python tests/crosscheck_knownzfs.py --sample DIR \\
        [--results docs/CROSSCHECK-KNOWNZFS-RESULTS.md]
"""

import argparse
import base64
import json
import os
import stat
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, raid, volume  # noqa: E402
from engine.fs import ntfs, zfs  # noqa: E402
from crosscheck_knownlinux import (check_content, digest,  # noqa: E402
                                   moment, parse, walk)
from crosscheck_knownstate import Check, sha256  # noqa: E402

START = 4 << 20


def access(raw):
    """[(type, flags, rights, who)] from an access list in the form NFS sends
    it in."""
    out = []
    for i in range(struct.unpack_from(">I", raw or bytes(8), 4)[0]):
        kind, flags, special, mask, who = struct.unpack_from(
            ">5I", raw, 8 + i * 20)
        out.append((("allow", "deny", "audit", "alarm")[kind],
                    flags & ~0x40, mask, {
            1: "owner", 2: "group", 3: "everyone"}[who] if special else
            "%s %d" % ("group" if flags & 0x40 else "user", who)))
    return out


def written(text):
    """The same from what FreeBSD's getfacl prints."""
    out = []
    for line in (text or "").split():
        who, rights, flags, kind = line.rsplit(":", 3)
        out.append((
            kind,
            sum(1 << "fdinSF?I".index(x) for x in flags if x != "-"),
            sum(1 << "rwpRWxDaA???????dcCos".index(x) for x in rights
                if x != "-"), who.rstrip("@").replace(":", " ")))
    return out


def check_file(c, name, pool, fs, t, e):
    path = t["path"]
    size = 0 if t["type"] == "dir" else t["size"]
    want = t["type"], t["inode"], size
    c(name + " listing", path + " (type, object, size)",
      (e["type"], e["number"], e["size"]) == want,
      "System %s, Strata %s" % (want, (e["type"], e["number"], e["size"])))
    want = t["uid"], t["gid"], stat.filemode(t["mode"]), t["links"]
    got = e["uid"], e["gid"], e["mode"], e["links"]
    c(name + " owners and permissions", path, want == got,
      "System %s, Strata %s" % (want, got))
    for key in ("created", "modified", "accessed", "changed"):
        if t[key]:
            c(name + " times", "%s %s" % (path, key),
              parse(e[key]) == moment(t[key]),
              "System %s, Strata %s" % (moment(t[key]), e[key]))
    if t["type"] == "symlink":
        c(name + " links", path, fs.read_file(e) ==
          bytes.fromhex(t["target_hex"]), "differs")
    info = fs.stat(e)
    if t["type"] in ("file", "dir"):
        want = {k: base64.b64decode(v) for k, v in (t.get("xattrs") or {}).items()}
        # Not an attribute on the disk: TrueNAS gives the access list so.
        acl = access(want.pop("system.nfs4_acl_xdr", None)) or \
            written(t.get("acl"))
        if acl or info.get("access"):
            c(name + " access lists", path, acl == [
                (a["type"], a["flags"] & ~0x40, a["mask"], a["who"])
                for a in info.get("access") or []], "System %s, Strata %s" % (
                    acl, info.get("access")))
        got = {a["name"]: base64.b64decode(a["value"])
               for a in info.get("xattrs") or []}
        for a in info.get("xattrs") or []:
            if a["truncated"] and len(want.get(a["name"], b"")) == a["size"]:
                want[a["name"]] = want[a["name"]][:len(got[a["name"]])]
        if want or got:
            c(name + " extended attributes", path, want == got,
              "System %s, Strata %s" % (want, got))
    if t["type"] != "file":
        return
    if pool.get("spread"):
        try:
            data = fs.read_file(e)
        except ValueError as exc:
            c(name + " content", path + " (refused)", "another device" in
              str(exc), str(exc))
            pool["refused"] = pool.get("refused", 0) + 1
            return
        c(name + " content", path, digest(data) == t["sha256"], "differs")
        return
    check_content(c, name + " content", t, fs, e)
    if "places" not in t or pool.get("in_pieces"):
        return
    disks = fs.pool.disks
    if disks and any(g.striped for g in disks.groups.values()):
        return                  # an address there is of a row of devices
    want = [(disks.groups[n].base if disks else START) + at
            for _, n, at, kept in t["places"] if not kept]
    have = [(r["offset"], r["offset"] + r["length"])
            for r in info.get("runs") or [] if not r["sparse"]]
    missing = [at for at in want
               if not any(a <= at < b for a, b in have)]
    kept = sum(1 for p in t["places"] if p[3])
    c(name + " positions", path, not missing and bool(want) == bool(have)
      and (info["mapping"] == "inline") == bool(kept and not want),
      "zdb %s, Strata %s" % (missing[:4], have[:4]))


def check_gone(c, name, pool, fs, gone):
    """What is listed as deleted, against what was recorded before it was."""
    area = name + " deleted files"
    truth = {t["path"]: t for t in pool["deleted"]}
    if pool.get("disks"):               # deleted, and in the snapshot
        gone.pop("/share/text-5000.txt" if pool.get("in_use") else
                 "/off/random.bin", None)
    if pool.get("keys"):                # the same
        gone.pop("/child/text-5000.txt", None)
    numbered = {(t["path"].rsplit("/", 1)[0], t["inode"]): t
                for t in pool["deleted"]}
    under = {}
    for t in pool.get("lost_dataset", ()):
        under["/data/sub" + t["path"]] = t
    found, whole, sub, free = {}, 0, [0, 0], 0
    for path, hits in gone.items():
        if path in ("/data/sub", pool.get("lost_snapshot")):
            c(area, path + " (destroyed)", len(hits) == 1 and
              hits[0]["type"] == "dir", "%s" % hits)
            continue
        if path.startswith("/data/sub/.zfs") or \
                path.startswith(pool.get("lost_snapshot", "/data/sub/.zfs")
                                + "/"):
            continue                    # compared as the dataset's own
        t = truth.get(path) or under.get(path)
        if "(name not found) object " in path:
            c.note(area, path, "found without its name")
            t = numbered.get((path.rsplit("/", 1)[0],
                              int(path.rsplit(" ", 1)[1])))
            path = t["path"] if t else path
        if not c(area, path, t is not None and len(hits) == 1,
                 "listed %d times, and the system deleted %s" % (
                     len(hits), "it" if t else "no such file")):
            continue
        e = hits[0]
        info = fs.stat(e)
        want = (t["type"], t["inode"], 0 if t["type"] == "dir" else
                t["size"], t["uid"], t["gid"], stat.filemode(t["mode"]))
        got = tuple(e[k] for k in ("type", "number", "size", "uid", "gid",
                                   "mode"))
        c(area, path + " (type, object, size, owner, permissions)",
          want == got, "System %s, Strata %s" % (want, got))
        for key in ("created", "modified"):
            if t["type"] == "dir" and key == "modified":
                continue                # emptied before it went
            c(area, "%s %s" % (path, key), not t[key] or
              parse(e[key]) == moment(t[key]), "System %s, Strata %s" % (
                  moment(t[key]), e[key]))
        if path in truth:
            found[path] = True
            text = info.get("recovery", "")
            lo, hi = (moment(divmod(n, 10 ** 9)) for n in
                      t["deleted_between"])
            times = [parse(x.rstrip(".")) for x in text.replace(
                ",", "").split() if x[:2] == "20" and "T" in x]
            free += "free space" in text
            c(area, path + " (when)", "free space" in text and not times or
              len(times) == 2 and times[0] <= hi
              and times[1] >= lo.replace(microsecond=0),
              "System %s to %s, Strata %s" % (lo, hi, text))
        if t["type"] == "symlink":
            c(area, path + " (target)", fs.read_file(e) ==
              bytes.fromhex(t["target_hex"]), "differs")
        if t["type"] != "file":
            continue
        said = "exactly as it was" in info.get("recovery", "") or \
            not t["size"]
        try:
            good = digest(fs.read_file(e)) == t["sha256"]
        except ValueError:
            good = None
        whole += bool(good)
        if path in under:
            sub[0] += 1
            sub[1] += bool(good)
        c(area, path + " (content)", good if said else good is None or good,
          "said to be whole: %s, reads right: %s" % (said, good))
    path = pool.get("lost_snapshot", "") + "/in-snapshot.txt"
    if "lost_snapshot" in pool and c(area, path, len(gone.get(path, ())) == 1, "not listed"):
        try:
            good = digest(fs.read_file(gone[path][0])) == truth[
                "/data/in-snapshot.txt"]["sha256"]
        except ValueError:
            good = True                 # refused
        c(area, path + " (content)", good, "differs")
    rows = {}
    for t in pool["deleted"]:
        n = t["states_later"]
        n = "0 to 9" if n < 10 else "10 to 29" if n < 30 else "30 or more"
        row = rows.setdefault(n, [0, 0])
        row[0] += t["path"] in found
        row[1] += 1
    for n, (a, b) in sorted(rows.items()):
        c.note(area, "found", "%d of %d that went %s rounds of work before "
               "the end" % (a, b, n))
    c.note(area, "free space", "%d of those are from there" % free)
    c.note(area, "content", "%d files read back whole, of which %d of %d "
           "are from the destroyed dataset" % (whole, sub[1], sub[0]))


def check_keys(c, name, pool, source):
    """Locked first, then with each key, and each opens only its own."""
    area = name + " encryption"
    vault = zfs.open_vault(source)
    fs = vault.filesystem
    c(area, "locked at first", fs.locked and not vault.unlocked, "")
    shut = {d["name"]: d["mountpoint"] for d in fs.info()["datasets"]
            if d["locked"]}
    c(area, "datasets", set(shut) == {
        d["name"] for d in pool["datasets"] if d["type"] != "snapshot" and any(
            (d["name"] + "/").startswith(k["dataset"] + "/")
            for k in pool["keys"])}, "%s" % sorted(shut))
    secret = {t["path"] for t in pool["files"]
              if t["dataset"].split("@")[0] in shut}
    seen = secret & {p for p, _ in walk(fs, fs.root_node)}
    tops = {"/" + "/".join(n.split("/")[1:]) for n in shut}
    c(area, "no names while locked", not {
        p for p in seen if p not in tops and "/.zfs" not in p},
      "%s" % sorted(seen)[:5])
    r = vault.unlock("not the passphrase")
    c(area, "a wrong passphrase", not r["unlocked"] and not vault.unlocked,
      "%s" % r)
    done = set()
    for k in pool["keys"]:
        if k["dataset"] in done:
            continue
        data = bytes.fromhex(k["key"])
        # A key file where it is one, and a passphrase as it is typed.
        r = vault.unlock(None, bek_key=data) if k["format"] != "passphrase" \
            else vault.unlock(data.decode())
        want = {x["dataset"] for x in pool["keys"] if x["key"] == k["key"]}
        done |= want
        c(area, "%s, with a %s" % (k["dataset"], k["format"]),
          r["unlocked"] and set(r["still_locked"]) == {
              x["dataset"] for x in pool["keys"]} - done, "%s" % r)
    c(area, "all open", not vault.filesystem.locked, "")
    return vault.filesystem


def check_pool(c, pool, img, base, label):
    name = pool["name"] + label
    parts = volume.scan(img)["partitions"]
    part = next((p for p in parts if p["offset"] == base), parts[0])
    c(name + " pool", "found", (part["detected"], part["offset"],
                                part["label"]) == ("ZFS", base, pool["name"]),
      "%s" % part)
    source = ewf.OffsetReader(img, base, part["size"])
    fs = check_keys(c, name, pool, source) if pool.get("keys") else \
        ntfs.open_fs(source)
    note = part.get("note") or ""
    info = fs.info()
    if pool.get("spread"):
        c(name + " pool", "said to be one of several", "spread over" in note,
          note)
    listed = {}
    for p, e in walk(fs, fs.root_node):
        listed.setdefault(p, []).append(e)
    if pool.get("crashed"):
        c(name + " pool", "the log is said to be replayed",
          info["clean"] is False and not info["log_waiting"] and
          list(info["log_replayed"]) == [pool["name"]]
          and "replayed the log" in note, "%s %s" % (info, note))
        shown = {p for p in listed if p.startswith("/late-")}
        c(name + " log", "names", shown == {"/" + n for n in pool["late"]},
          "System %s, Strata %s" % (pool["late"], sorted(shown)))
        for p in shown:
            e = listed.pop(p)[0]
            c(name + " log", p + " length", e["size"] == 3000 * int(
                p[6:].split(".")[0]) + 1, "%d" % e["size"])
    else:
        # A NAS that is switched off does not export its pools.
        c(name + " pool", "in use" if pool.get("in_use") else "exported",
          info["clean"] is not bool(pool.get("in_use")) and
          not info["log_waiting"] and
          bool(note) == bool(pool.get("spread") or fs.pool.disks and
                             fs.pool.disks.findings), note)
        want = pool["status"]
        c(name + " pool", "name, number and sector", (
            info["label"], info["uuid"], info["block_size"]) == (
            pool["name"], want["guid"], 1 << pool["ashift"]), "%s" % info)
        if not pool.get("spread"):
            got = sum(b - a for a, b in fs.allocated_extents()) - START
            c(name + " pool", "space in use", got == want["allocated"],
              "zdb %s, Strata %d" % (want["allocated"], got))
        got = {}
        for d in info["datasets"]:
            got[d["name"]] = d
            for s in d["snapshots"]:
                got["%s@%s" % (d["name"], s["name"])] = s
        c(name + " datasets", "names", set(got) == {
            d["name"] for d in pool["datasets"]}, "%s" % sorted(got))
        for d in pool["datasets"]:
            g = got.get(d["name"])
            when = moment([int(d["creation"]), 0]).isoformat() + "Z"
            if g:
                c(name + " datasets", d["name"], (
                    g["created"], g["referenced"]) == (
                    when, int(d["referenced"])), "System %s, Strata %s" % (
                    d, g))
    # Linux shows a dataset where it is mounted, Strata under its parent.
    for t in pool["files"]:
        path = t["path"]
        if path.startswith("/elsewhere/deep"):
            path = "/moved" + path[15:]
        elif path == "/elsewhere":
            continue
        t = dict(t, path=path)
        hits = [e for e in listed.get(path, ()) if not e["deleted"]]
        listed[path] = [e for e in listed.get(path, ()) if e["deleted"]]
        if path == "/secret":
            c(name + " encryption", path, len(hits) == 1 and "encrypted" in
              fs.stat(hits[0]).get("note", ""), "not said to be encrypted")
            continue
        if path.startswith("/secret/"):
            c(name + " encryption", path, not hits, "listed")
            continue
        if c(name + " listing", path, len(hits) == 1,
             "listed %d times" % len(hits)):
            check_file(c, name, pool, fs, t, hits[0])
    # The NAS's own datasets, which it does not mount where the others are.
    own = tuple("/" + n.split("/", 1)[1] for n in pool.get("not_mounted", ()))
    if own:
        c.note(name + " listing", "the system's own datasets", "%d files, "
               "not compared" % len([p for p in listed if p.startswith(own)]))
        listed = {p: es for p, es in listed.items() if not p.startswith(own)}
    for vol, want in (pool.get("volumes") or {}).items():
        path = "/" + vol.split("/", 1)[1]
        hits = listed.pop(path, [])
        c(name + " volumes", path, len(hits) == 1 and digest(
            fs.read_file(hits[0])) == want, "content differs")
    gone = {p: [e for e in es if e["deleted"]] for p, es in listed.items()
            if any(e["deleted"] for e in es)}
    if pool.get("deleted"):
        check_gone(c, name, pool, fs, gone)
    elif gone:
        c.note(name + " deleted files", "names", "%d listed, and not checked"
               % len(gone))
    for p, es in listed.items():
        if all(e["deleted"] for e in es):
            continue
        if p.split("/")[-1] in (".zfs", "snapshot") or \
                p.split("/")[-2] == "snapshot":
            continue            # the folders snapshots are shown in
        if p in ("/elsewhere", "/elsewhere/deep"):
            continue
        c(name + " listing", p, False, "the system does not list it")
    if pool.get("refused"):
        c.note(name + " content", "files", "%d need the other devices, as "
               "Strata says" % pool["refused"])


def check_logged(c, pool, paths):
    """A pool whose last changes are only in its log. Linux's own account is
    of the files as they were then, and as they are once it has replayed the
    log."""
    name = pool["name"]
    image = ewf.open_image(paths[0]) if len(paths) == 1 else raid.RaidImage({
        "name": name, "level": "zfs",
        "members": [{"path": p, "offset": None} for p in paths]})
    note = volume.scan(image)["partitions"][0].get("note") or ""
    if pool.get("keys"):
        vault = zfs.open_vault(image)
        shut = {k["dataset"] for k in pool["keys"]}
        c(name + " pool", "locked datasets have something in the log",
          set(vault.filesystem.waiting()) - set((pool.get("volumes") or {})) == shut and
          "locked" in note, "%s %s" % (vault.filesystem.waiting(), note))
        for k in pool["keys"]:
            vault.unlock(bytes.fromhex(k["key"]).decode())
        fs = vault.filesystem
    else:
        fs = ntfs.open_fs(image)
        c(name + " pool", "the log is said to be replayed",
          "replayed the log" in note, note)
        if len(paths) > 1:              # the last one is for the log
            less = raid.RaidImage({
                "name": name, "level": "zfs", "members": [
                    {"path": p, "offset": None} for p in paths[:-1]]})
            note = volume.scan(less)["partitions"][0].get("note") or ""
            c(name + " pool", "without the log's own device, that is said",
              "is on a device that is not here" in note, note)
    info = fs.info()
    c(name + " pool", "all of the log is read", info["clean"] is False and
      not info["log_waiting"] and not info["log_skipped"],
      "%s %s" % (info["log_waiting"], info["log_skipped"]))
    listed, gone = {}, {}
    for p, e in walk(fs, fs.root_node):
        (gone if e["deleted"] else listed).setdefault(p, []).append(e)
    live = {t["path"]: t for t in pool["live"]}
    for t in pool["files"]:
        path, then = t["path"], live[t["path"]]
        hits = listed.pop(path, [])
        if not c(name + " listing", path, len(hits) == 1,
                 "listed %d times" % len(hits)):
            continue
        e = hits[0]
        # The log has no time for what it says was written.
        known = dict(t, created=then["created"], modified=0, accessed=0,
                     changed=0)
        known.pop("places", None)
        check_file(c, name, pool, fs, known, e)
        said = "log" in fs.stat(e).get("note", "")
        for key in ("modified", "accessed", "changed"):
            got, want = e[key] and parse(e[key]), moment(then[key])
            c(name + " times", "%s %s" % (path, key),
              (got is None or got <= want) if said else got == want,
              "System %s, Strata %s" % (want, e[key]))
        if t["type"] == "file":
            c(name + " content", path + " as it was", digest(
                fs.read_file(e)) == then["sha256"], "differs")
    for p in listed:
        if p.split("/")[-1] not in (".zfs", "snapshot") and \
                p[1:] not in {v.split("/", 1)[1] for v in (pool.get("volumes") or {})}:
            c(name + " listing", p, False, "the system does not list it")
    for vol, want in (pool.get("volumes") or {}).items():
        hits = listed.get("/" + vol.split("/", 1)[1], [])
        c(name + " volumes", vol, len(hits) == 1 and digest(
            fs.read_file(hits[0])) == want, "content differs")
    for t in pool["deleted_in_log"]:
        hits = [e for e in gone.get(t["path"], ()) if
                e["type"] == t["type"] and "log" in
                fs.stat(e).get("recovery", "")]
        if c(name + " deleted files", t["path"], len(hits) == 1,
             "listed %d times" % len(hits)) and t["type"] == "file":
            c(name + " deleted files", t["path"] + " content", digest(
                fs.read_file(hits[0])) == t["sha256"], "differs")


def check_disks(c, pool, paths):
    """A pool of several devices: with all of them, in another order, and
    with some missing."""
    def put_together(which):
        return raid.RaidImage({"name": pool["name"], "level": "zfs",
                               "members": [{"path": paths[i], "offset": None}
                                           for i in which]})

    every = list(range(len(paths)))
    check_pool(c, pool, put_together(every), 0, "")
    truth = {t["path"]: t for t in pool["files"] if t["type"] == "file"}
    for lacks, fine in [(x, True) for x in pool["lacks"]] + [
            (x, False) for x in pool["refused_without"]]:
        area = "%s without %s" % (pool["name"], ", ".join(
            str(i + 1) for i in lacks))
        got = {"right": 0, "refused": 0}
        try:
            image = put_together([i for i in reversed(every)
                                  if i not in lacks])
            c(area, "missing devices are named", any(
                "missing" in f or "not here" in f or "are here" in f
                for f in image.findings) or lacks == [4, 5, 6] or
              set(lacks) <= {4, 5, 6}, "%s" % image.findings)
            if pool.get("keys"):
                vault = zfs.open_vault(image)
                for k in pool["keys"]:
                    vault.unlock(None, bek_key=bytes.fromhex(k["key"]))
                fs = vault.filesystem
            else:
                fs = ntfs.open_fs(image)
            listed = {p: e for p, e in walk(fs, fs.root_node)
                      if not e["deleted"]}
        except (ValueError, raid.RaidError) as exc:
            c(area, "is refused only if it must be", not fine, str(exc))
            c.note(area, "opening", "refused: %s" % exc)
            continue
        if fine:
            c(area, "names", {p for p in truth} <= set(listed), "%s" % [
                p for p in truth if p not in listed][:5])
        for path, t in truth.items():
            if path not in listed:
                continue
            try:
                good = digest(fs.read_file(listed[path])) == t["sha256"]
                got["right"] += good
            except ValueError as exc:
                good = not fine
                got["refused"] += 1
                if fine:
                    c(area, path, False, str(exc))
                    continue
            c(area, path, good, "differs")
        if not fine:
            c.note(area, "content", "%(right)d files read, and %(refused)d "
                   "refused" % got)


def check_sample(folder, only=None):
    with open(os.path.join(folder, "ground-truth.json"),
              encoding="utf-8") as fh:
        truth = json.load(fh)
    c = Check()
    for pool in truth["pools"]:
        if only and pool["name"] != only:
            continue
        if pool.get("disks") or pool.get("logged"):
            paths = [os.path.join(folder, i) for i in pool["images"]]
            for path, want in zip(paths, pool["sha256"]):
                if sha256(path) != want:
                    raise SystemExit("%s is not the image the machine made."
                                     % path)
            (check_logged if pool.get("logged") else check_disks)(
                c, pool, paths)
            continue
        for i, image in enumerate(pool["images"]):
            label = " (side %d)" % (i + 1) if len(pool["images"]) > 1 else ""
            path = os.path.join(folder, image)
            if sha256(path) != pool["sha256"][i]:
                raise SystemExit("%s is not the image the machine made."
                                 % path)
            img = ewf.open_image(path)
            if pool["name"] != "zfs-raidz":
                check_pool(c, pool, img, pool.get("partition", 0), label)
                continue
            try:
                ntfs.open_fs(img)
                got = "opened"
            except ValueError as exc:
                got = str(exc)
            note = volume.scan(img)["partitions"][0].get("note") or ""
            c("zfs-raidz pool", "refused, with the reason",
              "RAID-Z" in got and "RAID-Z" in note, got)
    return truth, c


def write_results(path, truth, c):
    lines = [
        "# Known-state ZFS check results", "",
        "Generated by `tests/crosscheck_knownzfs.py`: what Strata reads from "
        "ZFS pools against what %s itself reported about them just before "
        "they were hashed (`tests/knownstate/%s`)." % (
            ("FreeBSD", "freebsd_zfs.lua") if truth.get("system") == "FreeBSD"
            else ("TrueNAS", "truenas_zfs.py")
            if truth["os"].startswith("TrueNAS")
            else ("Linux", "linux_zfs.py")), "",
        "Sample: %s, kernel %s, %s, marker `%s`, made %s." % (
            truth["os"], truth["kernel"], truth["zfs"], truth["marker"],
            truth["started"]), "",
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
    ap.add_argument("--only", help="one pool, by its name in the sample")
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
