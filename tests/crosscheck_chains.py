#!/usr/bin/env python3
"""Compare Strata with QEMU, VirtualBox and other readers on the snapshots of
virtual machines.

    crosscheck_chains.py [--virtualbox] [--samples DIR] [--results FILE]

Each case is a chain of virtual disks, every one but the first holding only
what changed from the one before it. The programs make them and write to them,
and read each disk of the chain back whole. Strata must read the same bytes
from each, and so must a disk of the chain whose parent it finds by itself.
`--virtualbox` adds disks that VirtualBox makes, through its web service.
`--samples` is a folder with the differencing disks of the dfVFS project,
which Windows made; those are compared with the libraries libvhdi and
dissect.hypervisor, and with VirtualBox."""
import argparse
import base64
import hashlib
import html
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_vhdx  # noqa: E402
import imagebuild_vmdk  # noqa: E402
from engine import ewf, raid, vhdx  # noqa: E402

MIB = 1 << 20
STEP = 4 * MIB


class Check:
    def __init__(self):
        self.rows = []

    def add(self, area, item, good, detail=""):
        self.rows.append((area, item, bool(good), detail))

    @property
    def failed(self):
        return [r for r in self.rows if not r[2]]


def compare(c, area, item, path, raw, parents, snapshot=None, password=None):
    """Strata's reading of `path` against the raw file `raw`: every byte, the
    same at positions that do not start on a boundary, and the parents it
    found."""
    try:
        img = ewf.open_image(path, password) if snapshot is None else \
            raid.RaidImage(raid.clean_definition(
                {"name": item[:80], "level": "snapshot", "snapshot": snapshot,
                 "members": [{"path": path}]}))
    except Exception as exc:
        c.add(area, item, False, "not opened: %s" % exc)
        return
    try:
        size = os.path.getsize(raw)
        c.add(area, item + ": size", img.size == size,
              "%d, not %d" % (img.size, size))
        first = None
        with open(raw, "rb") as fh:
            at = 0
            while at < size and first is None:
                want = fh.read(STEP)
                got = img.read_at(at, len(want))
                if got != want:
                    first = at + next(
                        (i for i in range(min(len(got), len(want)))
                         if got[i] != want[i]), min(len(got), len(want)))
                at += len(want)
            c.add(area, item + ": content", first is None,
                  "first difference at %s" % first)
            r = random.Random(size)
            bad = []
            for _ in range(200):
                at, n = r.randrange(size), r.randrange(1, 200000)
                fh.seek(at)
                if img.read_at(at, n) != fh.read(n):
                    bad.append((at, n))
            c.add(area, item + ": reads at odd places", not bad, bad[:3])
        got = [os.path.basename(p) for p in getattr(img, "parent_paths", list)()
               if os.path.basename(p) in parents]
        c.add(area, item + ": parents", got == parents,
              "%s, not %s" % (got, parents))
    finally:
        img.close()


# --- QEMU ---------------------------------------------------------------------

def run(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def qemu_write(path, fmt, r, size, writes, zero=0):
    """`writes` random writes of whole sectors, some of them zeros."""
    cmds = []
    for n in range(writes):
        length = r.choice((512, 1024, 4096, 65536, 70144, 300032))
        at = r.randrange((size - length) // 512) * 512
        cmds += ["-c", "write -P %d %d %d" % (r.randrange(1, 256), at, length)]
        if n < zero:
            at = r.randrange((size - 262144) // 65536) * 65536
            cmds += ["-c", "write -z %d 131072" % at]
    run("qemu-io", "-f", fmt, *(cmds + [path]))


def qemu_raw(path, fmt, out):
    run("qemu-img", "convert", "-f", fmt, "-O", "raw", path, out)


def kept_inside(c, folder):
    """Snapshots kept inside a QCOW2, each against QEMU's reading of it."""
    area = "Snapshots inside a QCOW2, by QEMU"
    size = 32 * MIB
    for seed, (name, opts, backed, grows) in enumerate((
            ("version 3", ["compat=1.1"], False, True),
            ("version 2", ["compat=0.10"], False, False),
            ("small clusters", ["cluster_size=512"], False, False),
            ("over a backing file", ["compat=1.1"], True, False)), 60):
        d = folder("inside, " + name)
        r = random.Random(seed)
        disk = os.path.join(d, "disk.qcow2")
        cmd = ["qemu-img", "create", "-q", "-f", "qcow2"]
        for o in opts:
            cmd += ["-o", o]
        if backed:
            base = os.path.join(d, "base.qcow2")
            run("qemu-img", "create", "-q", "-f", "qcow2", base, str(size))
            qemu_write(base, "qcow2", r, size, 60)
            cmd += ["-b", "base.qcow2", "-F", "qcow2"]
        run(*(cmd + [disk, str(size)]))
        names = ["first", "", "third \u00e9t\u00e9", "after growing"]
        for n, label in enumerate(names):
            qemu_write(disk, "qcow2", r, size, 40, 5)
            if n == 3 and grows:
                run("qemu-img", "resize", "-q", "-f", "qcow2", disk,
                    str(size + 5 * MIB))
            run("qemu-img", "snapshot", "-c", label or "x", disk)
        run("qemu-img", "snapshot", "-d", "x", disk)
        qemu_write(disk, "qcow2", r, size, 40, 5)
        listed = json.loads(subprocess.check_output(
            ["qemu-img", "info", "--output=json", disk]))["snapshots"]
        img = ewf.open_image(disk)
        got = [(s["id"], s["name"], s["taken"], s["memory"])
               for s in img.info()["snapshots"]]
        img.close()
        want = [(s["id"], s["name"], time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(s["date-sec"])),
            s["vm-state-size"]) for s in listed]
        c.add(area, name + ": the list", got == want,
              "%s, not %s" % (got, want))
        raw = os.path.join(d, "raw")
        parents = ["base.qcow2"] if backed else []
        for s in listed:
            # A copy put back to it: `convert -l` gives every snapshot the
            # size the disk has now.
            back = os.path.join(d, "back.qcow2")
            shutil.copyfile(disk, back)
            run("qemu-img", "snapshot", "-a", s["id"], back)
            qemu_raw(back, "qcow2", raw)
            compare(c, area, "%s, %s" % (name, s["name"]), disk, raw,
                    parents, s["id"])
        qemu_raw(disk, "qcow2", raw)
        compare(c, area, name + ", now", disk, raw, parents)
        os.remove(raw)


PASSWORD = "crosscheck-qcow2"


def ways_to_store(c, folder):
    """The ways a QCOW2 can keep its clusters: in parts, compressed with
    Zstandard, in a file of their own, and encrypted."""
    area = "Ways a QCOW2 can store its clusters, by QEMU"
    size = 48 * MIB
    secret = ["--object", "secret,id=s,data=" + PASSWORD]
    luks = ["encrypt.format=luks", "encrypt.key-secret=s",
            "encrypt.iter-time=50"]
    parts, own = "extended_l2=on", "data_file=data.raw"
    cases = [
        ("in parts", [parts]),
        ("in parts of large clusters", [parts, "cluster_size=2M"]),
        ("in parts of the smallest clusters", [parts, "cluster_size=16k"]),
        ("Zstandard", ["compression_type=zstd"]),
        ("Zstandard, in parts", ["compression_type=zstd", parts]),
        ("a file of their own", [own]),
        ("a raw file of their own", [own, "data_file_raw=on"]),
        ("a file of their own, in parts", [own, parts]),
        ("LUKS", luks),
        ("LUKS, small clusters", luks + ["cluster_size=512"]),
        ("LUKS, in parts", luks + [parts]),
        ("LUKS, a file of their own", luks + [own]),
        ("LUKS, AES-128 in CBC with ESSIV", luks + [
            "encrypt.cipher-alg=aes-128", "encrypt.cipher-mode=cbc",
            "encrypt.ivgen-alg=essiv", "encrypt.ivgen-hash-alg=sha256",
            "encrypt.hash-alg=sha1"]),
        ("the older encryption", ["encrypt.format=aes",
                                  "encrypt.key-secret=s"])]
    for seed, (name, opts) in enumerate(cases, 80):
        locked = any(o.startswith("encrypt") for o in opts)
        password = PASSWORD if locked else None
        # Each alone, and again under a disk of the same kind.
        for deep in range(1 if own in opts else 2):
            d = folder("stored, %s, %d" % (name, deep))
            r = random.Random(seed * 10 + deep)
            below = []
            for n in range(deep + 1):
                disk = os.path.join(d, "disk%d.qcow2" % n)
                cmd = ["qemu-img", "create", "-q"] + secret + ["-f", "qcow2"]
                for o in opts:
                    # QEMU looks for it from where it is run, not beside.
                    cmd += ["-o", o if o != own else "data_file=" +
                            os.path.join(d, "data.raw").replace(",", ",,")]
                if below:
                    # Its size is given: it is not asked of a locked disk.
                    cmd += ["-u", "-b", os.path.basename(below[0]), "-F",
                            "qcow2"]
                subprocess.run(cmd + [disk, str(size)], check=True,
                               stdout=subprocess.DEVNULL)

                def image(path):
                    out = "driver=qcow2,file.filename=" + path.replace(
                        ",", ",,")
                    if locked:
                        out += ",encrypt.key-secret=s"
                        if below:
                            out += ",backing.encrypt.key-secret=s"
                    return out
                cmds = []
                for _ in range(120 if not n else 60):
                    length = r.choice((512, 1024, 4096, 65536, 70144, 300032))
                    at = r.randrange((size - length) // 512) * 512
                    kind = r.randrange(10)
                    cmds += ["-c", ("write -z %d %d" % (at, length)
                                    if not kind else "discard %d %d" % (
                                        at, length) if kind == 1 else
                                    "write -P %d %d %d" % (
                                        r.randrange(1, 256), at, length))]
                if "compression_type=zstd" in opts:
                    # First: a cluster already stored cannot be compressed.
                    big = 65536
                    cmds = [w for at in r.sample(range(size // big), 150)
                            for w in ("-c", "write -c -P %d %d %d" % (
                                r.randrange(1, 256), at * big, big))] + cmds
                run("qemu-io", *(secret + cmds + ["--image-opts",
                                                  image(disk)]))
                below.insert(0, disk)
            raw = os.path.join(d, "raw")
            below.pop(0)
            run("qemu-img", "convert", *(secret + [
                "--image-opts", image(disk), "-O", "raw", raw]))
            label = name + (", over another" if deep else "")
            compare(c, area, label, disk, raw,
                    [os.path.basename(p) for p in below], password=password)
            for given in (None, "not it") if locked else ():
                if given and "older" in name:
                    continue            # nothing says that one is wrong
                try:
                    ewf.open_image(disk, given).close()
                    got = "opened"
                except ewf.PasswordNeeded as exc:
                    got = "wrong" if exc.wrong else "needed"
                want = "wrong" if given else "needed"
                c.add(area, label + ": password " + want, got == want, got)
            os.remove(raw)
    # Data that QEMU itself compresses, which is not all one byte.
    r = random.Random(99)
    d = folder("stored, converted")
    raw = os.path.join(d, "raw")
    with open(raw, "wb") as fh:
        words = [b"%d " % r.randrange(5000) for _ in range(4000)]
        for n in range(size // MIB):
            piece = b"".join(r.choices(words, k=MIB // 4))[:MIB]
            fh.write(piece.ljust(MIB, b"\0") if n % 5 else r.getrandbits(
                8 * MIB).to_bytes(MIB, "little"))
    for name, opts in (("in clusters", "cluster_size=64k"),
                       ("in large clusters", "cluster_size=2M"),
                       ("in parts", "extended_l2=on")):
        disk = os.path.join(d, name + ".qcow2")
        run("qemu-img", "convert", "-c", "-f", "raw", "-O", "qcow2", "-o",
            "compression_type=zstd," + opts, raw, disk)
        compare(c, area, "a whole disk in Zstandard, " + name, disk, raw, [])


def qemu_cases(c, work):
    size = 48 * MIB

    def folder(name):
        d = os.path.join(work, name)
        os.makedirs(d)
        return d

    def chain(area, name, formats, seed, options=(), size=size, bigger=0):
        """`formats`: (format, [creation options]) of each disk."""
        d = folder(name)
        r = random.Random(seed)
        below = []
        for i, (fmt, opts) in enumerate(formats):
            path = os.path.join(d, "disk%d.%s" % (i, fmt))
            cmd = ["qemu-img", "create", "-q", "-f", fmt]
            for o in opts:
                cmd += ["-o", o]
            if below:
                cmd += ["-b", os.path.basename(below[0][0]),
                        "-F", below[0][1]]
            cmd.append(path)
            if not below or (bigger and fmt == "qcow2"):
                cmd.append(str(size + i * bigger))
            run(*cmd)
            qemu_write(path, fmt, r, size, 40 if below else 120,
                       6 if fmt == "qcow2" else 0)
            below.insert(0, (path, fmt))
        for i, (path, fmt) in enumerate(below):
            raw = os.path.join(d, "raw")
            qemu_raw(path, fmt, raw)
            compare(c, area, "%s, disk %d" % (name, len(below) - i), path,
                    raw, [os.path.basename(p) for p, _ in below[i + 1:]])
            os.remove(raw)

    v2, v3 = ("qcow2", ["compat=0.10"]), ("qcow2", ["compat=1.1"])
    q = "QCOW2 with backing files, by QEMU"
    chain(q, "over raw", [("raw", []), v3], 1)
    chain(q, "four deep", [v3, v3, v2, v3], 2)
    chain(q, "small clusters", [("qcow2", ["cluster_size=4096"]),
                                ("qcow2", ["cluster_size=512"]), v3], 3)
    chain(q, "growing", [v3, v3, v3], 4, bigger=3 * MIB + 512)
    chain(q, "over VMDK", [("vmdk", []), v3], 5)
    chain(q, "over VDI", [("vdi", []), v3], 6)
    chain(q, "over VHDX", [("vhdx", []), v3], 7)
    chain(q, "over VHD", [("vpc", []), v3], 8)
    # A raw backing file whose content looks like a QCOW2 is still raw.
    d = folder("raw that looks like another disk")
    inner = os.path.join(d, "base.img")
    run("qemu-img", "create", "-q", "-f", "qcow2", inner, "1M")
    top = os.path.join(d, "top.qcow2")
    run("qemu-img", "create", "-q", "-f", "qcow2", "-b", "base.img", "-F",
        "raw", top)
    qemu_raw(top, "qcow2", os.path.join(d, "raw"))
    compare(c, q, "raw that looks like QCOW2", top, os.path.join(d, "raw"),
            ["base.img"])
    # A backing file recorded as a description, as libvirt and others do.
    d = folder("described")
    base = os.path.join(d, "base.qcow2")
    run("qemu-img", "create", "-q", "-f", "qcow2", base, "8M")
    qemu_write(base, "qcow2", random.Random(9), 8 * MIB, 20)
    top = os.path.join(d, "top.qcow2")
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
        'json:{"driver":"qcow2","file":{"driver":"file","filename":"%s"}}'
        % base, top)
    qemu_write(top, "qcow2", random.Random(10), 8 * MIB, 10)
    qemu_raw(top, "qcow2", os.path.join(d, "raw"))
    compare(c, q, "described in JSON", top, os.path.join(d, "raw"),
            ["base.qcow2"])

    kept_inside(c, folder)
    ways_to_store(c, folder)
    m = "VMDK snapshots and split disks, by QEMU"

    def vm(sub, *more):
        return ("vmdk", ["subformat=" + sub] + list(more))
    chain(m, "one file", [vm("monolithicSparse")] * 3, 20)
    chain(m, "zeroed grains",
          [vm("monolithicSparse", "zeroed_grain=on")] * 2, 21)
    chain(m, "flat", [vm("monolithicFlat"), vm("monolithicSparse")], 22)
    # A compressed disk, as in an exported machine, with a snapshot over it.
    d = folder("stream")
    plain, base, top = (os.path.join(d, n) for n in (
        "plain.vmdk", "disk.vmdk", "disk-000001.vmdk"))
    run("qemu-img", "create", "-q", "-f", "vmdk", plain, str(size))
    qemu_write(plain, "vmdk", random.Random(26), size, 100)
    run("qemu-img", "convert", "-O", "vmdk", "-o", "subformat=streamOptimized",
        plain, base)
    run("qemu-img", "create", "-q", "-f", "vmdk", "-F", "vmdk", "-b",
        "disk.vmdk", top)
    qemu_write(top, "vmdk", random.Random(27), size, 30)
    qemu_raw(top, "vmdk", os.path.join(d, "raw"))
    compare(c, m, "over a compressed disk", top, os.path.join(d, "raw"),
            ["disk.vmdk"])
    big = 2047 * MIB * 2 + 300 * MIB
    chain(m, "split", [vm("twoGbMaxExtentSparse")] * 3, 23, size=big)
    chain(m, "split flat",
          [vm("twoGbMaxExtentFlat"), vm("twoGbMaxExtentSparse")], 24,
          size=2047 * MIB + 5 * MIB)
    # What ESX writes. QEMU reads these but cannot make them.
    r = random.Random(25)
    for kind in ("VMFSSPARSE", "SESPARSE"):
        d = folder("esx " + kind)
        sectors = 40000 * 8
        base = os.path.join(d, "disk.vmdk")
        with open(os.path.join(d, "disk-flat.vmdk"), "wb") as fh:
            fh.write(b"".join(r.getrandbits(8 * MIB).to_bytes(MIB, "little")
                              for _ in range(sectors * 512 // MIB))
                     .ljust(sectors * 512, b"\x5a"))
        with open(base, "wb") as fh:
            fh.write(imagebuild_vmdk.text_descriptor(
                [(sectors, "VMFS", "disk-flat.vmdk")], "vmfs", cid="0a0b0c0d"))
        name = "disk-000001-%s.vmdk" % (
            "delta" if kind == "VMFSSPARSE" else "sesparse")
        if kind == "VMFSSPARSE":
            data = imagebuild_vmdk.build_cow(
                sectors, {r.randrange(sectors): r.getrandbits(4096).to_bytes(
                    512, "little") for _ in range(3000)})
        else:
            picks = r.sample(range(sectors // 8), 6000)
            data = imagebuild_vmdk.build_sesparse(
                sectors, {g: r.getrandbits(32768).to_bytes(4096, "little")
                          for g in picks[:5000]},
                zero=picks[5000:5500], unmapped=picks[5500:])
        with open(os.path.join(d, name), "wb") as fh:
            fh.write(data)
        top = os.path.join(d, "disk-000001.vmdk")
        with open(top, "wb") as fh:
            fh.write(imagebuild_vmdk.text_descriptor(
                [(sectors, kind, name)],
                "vmfsSparse" if kind == "VMFSSPARSE" else "seSparse",
                cid="11111111", parent="0a0b0c0d", parent_name="disk.vmdk"))
        qemu_raw(top, "vmdk", os.path.join(d, "raw"))
        compare(c, "ESX snapshots made by the test, read by QEMU", kind, top,
                os.path.join(d, "raw"), ["disk.vmdk", "disk-flat.vmdk"])


def log_cases(c, work, samples):
    """VHDX disks copied while in use: QEMU applies their log to a copy."""
    area = "VHDX with changes left in its log, by QEMU"

    def repaired(path, item):
        d = os.path.dirname(path)
        fixed = os.path.join(d, "fixed.vhdx")
        shutil.copy(path, fixed)
        run("qemu-img", "check", "-q", "-r", "all", fixed)
        qemu_raw(fixed, "vhdx", os.path.join(d, "raw"))
        img = ewf.open_image(path)
        note = " ".join(img.findings)
        img.close()
        c.add(area, item + ": says that a log was applied",
              "applied in memory" in note, note)
        compare(c, area, item, path, os.path.join(d, "raw"), [])
    for seed in (70, 71, 72):
        d = os.path.join(work, "log %d" % seed)
        os.makedirs(d)
        path = os.path.join(d, "disk.vhdx")
        r = random.Random(seed)
        run("qemu-img", "create", "-q", "-f", "vhdx", "-o", "block_size=1M",
            path, "64M")
        qemu_write(path, "vhdx", r, 20 * MIB, 10)
        with open(path, "rb") as fh:
            before = fh.read()
        qemu_write(path, "vhdx", random.Random(seed + 100), 64 * MIB, 1)
        run("qemu-io", "-f", "vhdx", "-c",
            "write -P 77 %dM 300k" % r.randrange(30, 60), path)
        # QEMU has written the change to the table to its log, then to the
        # table, and then marked the log as empty. Take the last two steps
        # back, as if the power had failed before them.
        with open(path, "rb") as fh:
            after = bytearray(fh.read())
            live = vhdx._headers(fh)[0]
        ring = bytes(after[live["log_offset"]:live["log_offset"]
                           + live["log_length"]])
        live["log_guid"] = uuid.UUID(bytes_le=ring[32:48])
        for at in vhdx.HEADER_OFFSETS:
            head = bytearray(after[at:at + 4096])
            head[48:64] = ring[32:48]
            after[at:at + 4096] = imagebuild_vhdx._with_crc(head)
        run_ = vhdx.active_log(ring, live["log_guid"].bytes_le)
        c.add(area, "%d: the log has entries" % seed, bool(run_))
        for entry in run_:
            for where, what in vhdx._log_changes(entry):
                n = what if isinstance(what, int) else len(what)
                after[where:where + n] = before[where:where + n].ljust(
                    n, b"\0")
        with open(path, "wb") as fh:
            fh.write(after)
        repaired(path, "write %d" % seed)
    sample = samples and os.path.join(samples, "iotest-dirtylog-10G-4M.vhdx")
    if sample and os.path.exists(sample):
        d = os.path.join(work, "log sample")
        os.makedirs(d)
        shutil.copy(sample, d)
        repaired(os.path.join(d, os.path.basename(sample)), "QEMU's sample")


# --- VirtualBox -----------------------------------------------------------------

class VirtualBox:
    """As much of VirtualBox's web service as making and reading disks
    takes."""

    PORT = 18083

    def __init__(self, home):
        self.env = dict(os.environ, HOME=home,
                        VBOX_USER_HOME=os.path.join(home, "settings"))
        os.makedirs(self.env["VBOX_USER_HOME"], exist_ok=True)
        subprocess.run(["VBoxManage", "setproperty", "websrvauthlibrary",
                        "null"], env=self.env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.server = subprocess.Popen(
            ["vboxwebsrv", "--host", "127.0.0.1", "--port", str(self.PORT)],
            env=self.env, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                self.box = self.call("IWebsessionManager_logon", username="",
                                     password="")
                return
            except (OSError, RuntimeError):
                time.sleep(1)
        raise RuntimeError("VirtualBox's web service does not answer")

    def stop(self):
        self.server.terminate()
        self.server.wait()

    def call(self, name, **kw):
        def tag(k, v):
            if isinstance(v, (list, tuple)):
                return "".join(tag(k, i) for i in v)
            if isinstance(v, bool):
                v = str(v).lower()
            if isinstance(v, bytes):
                v = base64.b64encode(v).decode()
            return "<%s>%s</%s>" % (k, html.escape(str(v)), k)
        body = ('<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e='
                '"http://schemas.xmlsoap.org/soap/envelope/" xmlns:v='
                '"http://www.virtualbox.org/"><e:Body><v:%s>%s</v:%s>'
                '</e:Body></e:Envelope>'
                % (name, "".join(tag(k, v) for k, v in kw.items()), name))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            "http://127.0.0.1:%d/" % self.PORT, body.encode(),
            {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '""'})
        try:
            with opener.open(req) as fh:
                text = fh.read().decode()
        except urllib.error.HTTPError as exc:
            text = exc.read().decode("utf-8", "replace")
            m = re.search("<faultstring>(.*?)</faultstring>", text, re.S)
            raise RuntimeError("%s: %s" % (name, m.group(1) if m else text))
        got = re.findall("<returnval[^>]*>(.*?)</returnval>", text, re.S)
        return html.unescape(got[0]) if len(got) == 1 else got

    def wait(self, progress):
        self.call("IProgress_waitForCompletion", _this=progress, timeout=-1)
        if int(self.call("IProgress_getResultCode", _this=progress)):
            raise RuntimeError(self.call(
                "IVirtualBoxErrorInfo_getText", _this=self.call(
                    "IProgress_getErrorInfo", _this=progress)))

    def open(self, path):
        return self.call("IVirtualBox_openMedium", _this=self.box,
                         location=path, deviceType="HardDisk",
                         accessMode="ReadWrite", forceNewUuid=False)

    def _new(self, fmt, path):
        return self.call("IVirtualBox_createMedium", _this=self.box,
                         format=fmt, location=path, accessMode="ReadWrite",
                         aDeviceTypeType="HardDisk")

    def create(self, fmt, path, size, variant):
        m = self._new(fmt, path)
        self.wait(self.call("IMedium_createBaseStorage", _this=m,
                            logicalSize=size, variant=variant))
        return m

    def child(self, parent, fmt, path, variant):
        m = self._new(fmt, path)
        self.wait(self.call("IMedium_createDiffStorage", _this=parent,
                            target=m, variant=variant))
        return m

    def write(self, medium, items):
        io = self.call("IMedium_openForIO", _this=medium, writable=True,
                       password="")
        for at, data in items:
            while data:
                n = int(self.call("IMediumIO_write", _this=io, offset=at,
                                  data=data[:65536]))
                at, data = at + n, data[n:]
        self.call("IMediumIO_close", _this=io)

    def read(self, medium, out):
        size = int(self.call("IMedium_getLogicalSize", _this=medium))
        io = self.call("IMedium_openForIO", _this=medium, writable=False,
                       password="")
        with open(out, "wb") as fh:
            at = 0
            while at < size:
                fh.write(base64.b64decode(self.call(
                    "IMediumIO_read", _this=io, offset=at,
                    size=min(1 << 18, size - at))))
                at = fh.tell()
        self.call("IMediumIO_close", _this=io)


def virtualbox_cases(c, box, work):
    size = 24 * MIB
    for fmt, ending, variants, seed in (
            ("VDI", "vdi", ("Standard", "Fixed"), 40),
            ("VMDK", "vmdk", ("Standard", "Fixed", "VmdkSplit2G"), 50),
            ("VHD", "vhd", ("Standard", "Fixed"), 60)):
        for variant in variants:
            seed += 1
            r = random.Random(seed)

            def writes(n):
                out = []
                for _ in range(n):
                    length = r.choice((512, 4096, 65536, 100352))
                    at = r.randrange((size - length) // 512) * 512
                    out.append((at, r.choice((b"", b"\0"))[:1] * length
                                or r.getrandbits(8 * length).to_bytes(
                                    length, "little")))
                return out
            area = "%s snapshots, by VirtualBox" % fmt
            d = os.path.join(work, "vbox %s %s" % (fmt, variant))
            # As VirtualBox lays a machine out: the snapshots have a folder
            # of their own, under the one with the first disk.
            os.makedirs(os.path.join(d, "Snapshots"))
            names = ["disk." + ending] + [
                os.path.join("Snapshots", "{%d}.%s" % (n, ending))
                for n in (1, 2)]
            kind = [variant] if variant != "VmdkSplit2G" else \
                ["Standard", variant]
            media = [box.create(fmt, os.path.join(d, names[0]), size, kind)]
            box.write(media[0], writes(80))
            for name in names[1:]:
                media.append(box.child(media[-1], fmt, os.path.join(d, name),
                                       ["Diff"]))
                box.write(media[-1], writes(25))
            raw = os.path.join(d, "raw")
            for i in reversed(range(3)):
                box.read(media[i], raw)
                compare(c, area, "%s, disk %d" % (variant, i + 1),
                        os.path.join(d, names[i]), raw,
                        [os.path.basename(n) for n in reversed(names[:i])])


# --- disks Windows made ---------------------------------------------------------

def sample_cases(c, folder, box, work):
    import pyvhdi
    from pathlib import Path
    from dissect.hypervisor.disk.vhdx import VHDX
    area = "Differencing disks of Windows"

    def digest(data):
        return hashlib.sha256(data).hexdigest()
    for name in ("ntfs", "fat"):
        for ending in ("vhdx", "vhd"):
            top = os.path.join(folder, "%s-differential.%s" % (name, ending))
            base = os.path.join(folder, "%s-parent.%s" % (name, ending))
            for path in (top, base):
                item = os.path.basename(path)
                img = ewf.open_image(path)
                data = img.read_at(0, img.size)
                img.close()
                refs = {}
                f = pyvhdi.file()
                f.open(path)
                if path == top:
                    p = pyvhdi.file()
                    p.open(base)
                    f.set_parent(p)
                refs["libvhdi"] = f.read(f.get_media_size())
                if ending == "vhdx":
                    v = VHDX(Path(path))
                    refs["dissect.hypervisor"] = v.read(v.size)
                elif box is not None:
                    d = os.path.join(work, "windows " + name)
                    os.makedirs(d, exist_ok=True)
                    for n in (base, top):
                        shutil.copy(n, d)
                    box.open(os.path.join(d, os.path.basename(base)))
                    raw = os.path.join(d, "raw")
                    box.read(box.open(os.path.join(d, item)), raw)
                    with open(raw, "rb") as fh:
                        refs["VirtualBox"] = fh.read()
                for who, want in refs.items():
                    bad = [s for s in range(0, max(len(data), len(want)), 512)
                           if data[s:s + 512] != want[s:s + 512]]
                    if who == "libvhdi" and item == "fat-differential.vhd" \
                            and bad == [186 * 512] \
                            and data == refs.get("VirtualBox", data):
                        # libvhdi gives zeros for one sector that the disk's
                        # bitmap leaves to the parent, whose bytes VirtualBox
                        # and Strata give.
                        c.add(area, "%s against %s, but for sector 186"
                              % (item, who), True)
                        continue
                    c.add(area, "%s against %s" % (item, who), not bad,
                          "differs at %s" % bad[:5])


def write_results(path, c):
    lines = ["# Snapshots of virtual machines read by other programs: results",
             "",
             "Generated by `tests/crosscheck_chains.py`: chains of virtual "
             "disks, each holding only what changed from the one before it, "
             "read whole by the program named and by Strata.", "",
             "| Area | Agree | Differ |", "|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d |" % (a, rs.count(True),
                                           rs.count(False)))
    lines += [""] + ["- DIFFERS %s: %s: %s" % (r[0], r[1], r[3])
                     for r in c.failed]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines).rstrip("\n") + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--virtualbox", action="store_true")
    ap.add_argument("--samples")
    ap.add_argument("--results")
    args = ap.parse_args(argv)
    c = Check()
    work = os.path.realpath(tempfile.mkdtemp(prefix="strata-chains-"))
    box = None
    try:
        log_cases(c, work, args.samples)
        qemu_cases(c, work)
        if args.virtualbox:
            box = VirtualBox(work)
            virtualbox_cases(c, box, work)
        if args.samples:
            sample_cases(c, args.samples, box, work)
    finally:
        if box is not None:
            box.stop()
        shutil.rmtree(work, ignore_errors=True)
    print("%d checks agree, %d differ" % (len(c.rows) - len(c.failed),
                                          len(c.failed)))
    for area, item, _good, detail in c.failed[:40]:
        print("  DIFF %s %s: %s" % (area, item, str(detail)[:400]))
    if args.results:
        write_results(args.results, c)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
