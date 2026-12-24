#!/usr/bin/env python3
"""Has TrueNAS make ZFS pools with known files in them, and records what it
reports about them. The output is part of a sample for
tests/crosscheck_knownzfs.py.

The pools and datasets are made through TrueNAS's own management service, as
its web interface makes them, so partitions, options, access lists and the
system's own datasets are those of a NAS. The disks are then taken as they
are when the machine is shut down: such a pool was never exported.

Run as root, ONLY on a throwaway TrueNAS virtual machine, with linux_zfs.py
and linux_filesystems.py beside this file. It writes over the five disks it
is given:

    python3 truenas_zfs.py make STATE sdb sdc sdd sde sdf

Then shut the machine down, take the five disks out, start it, put them back
in while it runs, and record what is on them, which changes nothing there:

    python3 truenas_zfs.py record STATE OUT
"""

import json
import os
import subprocess
import sys
import time

import linux_filesystems as known
import linux_zfs as zfs
from linux_filesystems import Maker, run

POOLS = {"tank": ("RAIDZ1", 3), "vault": ("MIRROR", 2)}


def ask(method, *args):
    """Of the management service. Its longer work is a job to wait for."""
    job = ["-j"] if method in ("pool.create", "pool.dataset.export_key") \
        else []
    out = run("midclt", "call", *job, method, *[json.dumps(a) for a in args])
    try:
        return json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return out


def make(state, disks):
    marker = os.urandom(8).hex()
    tank, vault = disks[:3], disks[3:]
    data = lambda kind, names: {"data": [{"type": kind, "disks": names}]}
    ask("pool.create", {"name": "tank", "topology": data("RAIDZ1", tank)})
    ask("pool.create", {
        "name": "vault", "topology": data("MIRROR", vault),
        "encryption": True, "encryption_options": {"generate_key": True}})
    phrase = "correct horse battery " + marker
    for d in ({"name": "tank/share", "share_type": "SMB"},
              {"name": "tank/generic", "share_type": "GENERIC"},
              {"name": "tank/packed", "compression": "ZSTD-19",
               "recordsize": "1M"},
              {"name": "tank/off", "compression": "OFF", "atime": "OFF"},
              {"name": "tank/disk", "type": "VOLUME", "volsize": 16 << 20,
               "volblocksize": "16K"},
              {"name": "vault/child"},
              {"name": "vault/locked", "inherit_encryption": False,
               "encryption": True,
               "encryption_options": {"passphrase": phrase}}):
        ask("pool.dataset.create", d)
    out = {"marker": marker, "keys": [
        {"dataset": "vault", "format": "hex", "key": run(
            "midclt", "call", "pool.dataset.query", '[["id","=","vault"]]',
            '{"get": true, "select": ["id", "encryption_root"]}') and
         ask("pool.dataset.export_key", "vault").strip().encode().hex()},
        {"dataset": "vault/locked", "format": "passphrase",
         "key": phrase.encode().hex()}]}
    t, v = Maker(marker, "/mnt/tank"), Maker(marker, "/mnt/vault")
    known.populate(t, False, 4096)
    for m, names in ((t, ("share", "generic", "packed", "off")),
                     (v, ("", "child", "locked"))):
        for n in names:
            zfs.some(m, n)
    run("mkfs.ext4", "-q", "-L", "in-zvol", "/dev/zvol/tank/disk")
    t.write("off/changed.txt", 200000)
    ask("pool.snapshot.create", {"dataset": "tank", "name": "auto-first",
                                 "recursive": True})
    t.write_at("off/changed.txt", [(131072, 40), (300000, 5000)])
    os.unlink(t.p("share/text-5000.txt"))
    out["gone"] = {"tank": zfs.deletions(t, "tank", "off", 12),
                   "vault": zfs.deletions(v, "vault", "child", 6)}
    out["system"] = ask("systemdataset.config")
    out["version"] = ask("system.version").strip()
    out["started"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(state, "w") as fh:
        json.dump(out, fh, indent=1)
    os.sync()


def import_(folder, pool, *opts, keys=()):
    """Where TrueNAS has it, with the system's own datasets beside it."""
    run("zpool", "import", "-f", "-N", "-d", folder, "-o", "cachefile=none",
        "-R", "/mnt", *opts, pool)
    for k in keys:
        run("zfs", "load-key", "-L", "prompt", k["dataset"],
            data=zfs.typed(k))
    for line in run("zfs", "list", "-Hr", "-t", "filesystem", "-o",
                    "name,mountpoint", pool).splitlines():
        name, at = line.split("\t")
        if at.startswith("/"):
            run("zfs", "mount", name)


def record(state, out):
    with open(state) as fh:
        made = json.load(fh)
    os.makedirs(out)
    zfs.import_ = import_
    truth = {"marker": made["marker"], "started": made["started"],
             "os": made["version"],
             "kernel": os.uname().release,
             "zfs": run("zfs", "version").split()[0], "pools": []}
    for pool, (_, count) in POOLS.items():
        extra = {"ashift": 12, "disks": True, "in_use": True,
                 "lacks": [[i] for i in range(count)],
                 "refused_without": [], "deleted": made["gone"][pool]}
        if pool == "vault":
            extra["keys"] = made["keys"]
        v = zfs.finish(out, pool, "/dev", [], extra)
        v["not_mounted"] = [d["name"] for d in v["datasets"]
                            if d["mountpoint"] == "legacy"]
        truth["pools"].append(v)
    truth["parts"] = run("lsblk", "-Jbo",
                         "NAME,SIZE,START,PARTTYPE,PARTLABEL,PARTUUID")
    with open(os.path.join(out, "ground-truth.json"), "w") as fh:
        json.dump(truth, fh, indent=1)


if __name__ == "__main__":
    if os.geteuid() or len(sys.argv) not in (4, 8):
        raise SystemExit(__doc__)
    os.umask(0o022)
    if sys.argv[1] == "make" and len(sys.argv) == 8:
        make(sys.argv[2], sys.argv[3:])
    elif sys.argv[1] == "record" and len(sys.argv) == 4:
        record(sys.argv[2], os.path.abspath(sys.argv[3]))
    else:
        raise SystemExit(__doc__)
