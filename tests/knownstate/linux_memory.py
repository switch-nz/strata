#!/usr/bin/env python3
"""Puts a throwaway Linux machine into a known state, records what Linux
itself reports about it, and captures its memory with LiME. The output is
the sample for tests/crosscheck_knownlinuxmem.py.

Run as root, ONLY on a throwaway virtual machine made for this: the memory
image holds everything on the machine. It needs LiME built for the running
kernel, cryptsetup and e2fsprogs:

    python3 linux_memory.py LIME.ko OUT

In order:

  1. Makes a random marker that names everything below.
  2. Makes three LUKS2 volumes with different ciphers, opens and mounts them,
     and records the volume keys cryptsetup exports.
  3. Starts a helper process with a known command line, environment and open
     file, a TCP connection to itself, and pages of known content locked in
     memory, whose physical addresses it reads from /proc/self/pagemap.
  4. Hashes the kernel's code and read-only data page by page, by physical
     address, through /proc/kcore.
  5. Records the memory map, kernel version, processes, modules, sockets,
     symbols and type information. Strata does not read most of these yet;
     they are kept so the sample can check it when it does.
  6. Loads LiME, which writes the image and its own SHA-256 of it.
  7. Does 3's addresses and 4 again, and keeps what did not change.

Nothing is sent anywhere.
"""

import glob
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

PAGE = 4096
PAGES = 512


def run(*args, data=None):
    p = subprocess.run(args, input=data, capture_output=True)
    if p.returncode:
        raise SystemExit("%s failed: %s" % (args, p.stderr.decode()))
    return p.stdout.decode()


def text(path):
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8", "replace")


def now():
    return time.time()


def page_content(marker, i):
    line = b"STRATA-KNOWN-PAGE %s %06d|" % (marker.encode(), i)
    return (line * (PAGE // len(line) + 1))[:PAGE]


# --- the helper ---------------------------------------------------------------

def helper(marker, folder):
    """Runs until its standard input closes. Writes one line of JSON, the
    physical address of each known page, every time it is sent a line."""
    import ctypes
    import mmap
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl(15, ("known-" + marker[:8]).encode())
    held = open(os.path.join(folder, "held-open.txt"), "rb")
    area = mmap.mmap(-1, PAGES * PAGE, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    for i in range(PAGES):
        area[i * PAGE:(i + 1) * PAGE] = page_content(marker, i)
    at = ctypes.addressof(ctypes.c_char.from_buffer(area))
    if libc.mlock(ctypes.c_void_p(at), ctypes.c_size_t(PAGES * PAGE)):
        raise OSError(ctypes.get_errno(), "mlock")
    server = socket.create_server(("127.0.0.1", 0))
    client = socket.create_connection(server.getsockname())
    peer, _ = server.accept()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    for _line in sys.stdin:
        with open("/proc/self/pagemap", "rb") as fh:
            fh.seek(at // PAGE * 8)
            frames = struct.unpack("<%dQ" % PAGES, fh.read(PAGES * 8))
        print(json.dumps({
            "pid": os.getpid(), "virtual": at,
            "physical": [(f & ((1 << 55) - 1)) * PAGE if f >> 63 else None
                         for f in frames],
            "listen": server.getsockname(), "client": client.getsockname(),
            "udp": udp.getsockname(), "held": held.name}), flush=True)


# --- the kernel's own pages -----------------------------------------------------

def kernel_pages():
    """{physical address: SHA-256} of the kernel's code and read-only data,
    read through /proc/kcore, whose program headers give both addresses."""
    want = []
    for line in text("/proc/iomem").splitlines():
        m = re.match(r"\s+([0-9a-f]+)-([0-9a-f]+) : Kernel (code|rodata)",
                     line)
        if m:
            want.append((int(m[1], 16), int(m[2], 16) + 1))
    out = {}
    with open("/proc/kcore", "rb", buffering=0) as fh:
        head = fh.read(64)
        off, = struct.unpack_from("<Q", head, 32)
        size, count = struct.unpack_from("<HH", head, 54)
        fh.seek(off)
        table = fh.read(size * count)
        loads = []
        for i in range(count):
            kind, _f, at, va, pa, length = struct.unpack_from(
                "<IIQQQQ", table, i * size)
            if kind == 1 and pa != (1 << 64) - 1:
                loads.append((pa, length, at, va))
        for start, end in want:
            for pa, length, at, va in loads:
                if pa <= start and end <= pa + length:
                    fh.seek(at + start - pa)
                    left = end - start
                    data = b""
                    while left > 0:
                        got = fh.read(min(left, 1 << 20))
                        if not got:
                            break
                        data += got
                        left -= len(got)
                    for i in range(0, len(data) - PAGE + 1, PAGE):
                        out["0x%x" % (start + i)] = hashlib.sha256(
                            data[i:i + PAGE]).hexdigest()
                    break
    return out


# --- what the machine says about itself -------------------------------------------

def processes():
    out = []
    for d in sorted(glob.glob("/proc/[0-9]*"), key=lambda p: int(p[6:])):
        try:
            stat = text(d + "/stat")
            rest = stat[stat.rindex(")") + 2:].split()
            status = dict(x.split(":\t", 1) for x in
                          text(d + "/status").splitlines() if ":\t" in x)
            p = {"pid": int(d[6:]), "name": text(d + "/comm").rstrip("\n"),
                 "state": rest[0], "parent": int(rest[1]),
                 "start_ticks": int(rest[19]), "threads": int(rest[17]),
                 "uid": status["Uid"].split(), "gid": status["Gid"].split(),
                 "command": text(d + "/cmdline").split("\0")[:-1]}
            try:
                p["exe"] = os.readlink(d + "/exe")
            except OSError:
                p["exe"] = None             # a kernel thread
            out.append(p)
        except (OSError, ValueError):
            pass
    return out


VOLUMES = [("aes256-xts", ["--cipher", "aes-xts-plain64", "--key-size", "512",
                           "--sector-size", "4096"]),
           ("aes128-xts", ["--cipher", "aes-xts-plain64", "--key-size", "256",
                           "--sector-size", "512"]),
           ("aes256-cbc", ["--cipher", "aes-cbc-essiv:sha256", "--key-size",
                           "256", "--sector-size", "512"])]


def make_volume(out, marker, name, options):
    img, mapped = os.path.join(out, name + ".img"), "known-" + name
    phrase = ("known %s %s" % (marker, name)).encode()
    with open(img, "wb") as fh:
        fh.truncate(24 << 20)
    run("cryptsetup", "-q", "luksFormat", "--type", "luks2", "--pbkdf",
        "pbkdf2", "--pbkdf-force-iterations", "100000", *options,
        "--key-file", "-", img, data=phrase)
    dump = run("cryptsetup", "-q", "luksDump", "--dump-volume-key",
               "--key-file", "-", img, data=phrase)
    run("cryptsetup", "open", "--key-file", "-", img, mapped, data=phrase)
    run("mkfs.ext4", "-q", "/dev/mapper/" + mapped)
    os.makedirs("/mnt/" + mapped, exist_ok=True)
    run("mount", "/dev/mapper/" + mapped, "/mnt/" + mapped)
    body = ("%s inside %s\n" % (marker, name)).encode() * 200
    with open("/mnt/%s/secret.txt" % mapped, "wb") as fh:
        fh.write(body)
    os.sync()
    return {"name": name, "image": name + ".img", "mapped": mapped,
            "passphrase": phrase.decode(),
            "volume_key": re.sub(r"\s", "", dump.split("MK dump:")[1]),
            "files": {"/secret.txt": hashlib.sha256(body).hexdigest()}}


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--helper":
        return helper(sys.argv[2], sys.argv[3])
    if os.geteuid() or len(sys.argv) != 3:
        raise SystemExit(__doc__)
    lime, out = map(os.path.abspath, sys.argv[1:])
    os.makedirs(out)
    marker = os.urandom(8).hex()
    volumes = [make_volume(out, marker, *v) for v in VOLUMES]
    folder = "/root/known-" + marker
    os.makedirs(folder)
    with open(folder + "/held-open.txt", "w") as fh:
        fh.write("%s held open\n" % marker * 100)
    p = subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "--helper", marker,
         folder], stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=folder,
        env=dict(os.environ, STRATA_KNOWN="value-" + marker))

    def ask():
        p.stdin.write(b"\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())

    os.sync()
    time.sleep(1)
    first, pages = ask(), kernel_pages()
    truth = {
        "marker": marker,
        "os": re.search('PRETTY_NAME="(.*)"', text("/etc/os-release"))[1],
        "version": text("/proc/version").rstrip("\n"),
        "release": os.uname().release, "machine": os.uname().machine,
        "command_line": text("/proc/cmdline").rstrip("\n"),
        "iomem": text("/proc/iomem"), "meminfo": text("/proc/meminfo"),
        "boot_id": text("/proc/sys/kernel/random/boot_id").strip(),
        "vmcoreinfo": text("/sys/kernel/vmcoreinfo").split(),
        "processes": processes(), "modules": text("/proc/modules"),
        "tcp": text("/proc/net/tcp"), "udp": text("/proc/net/udp"),
        "mounts": text("/proc/self/mountinfo"),
        "helper": dict(first, page_count=PAGES, page_size=PAGE,
                       maps=text("/proc/%d/maps" % first["pid"]),
                       command=text("/proc/%d/cmdline" % first["pid"])
                       .split("\0")[:-1],
                       environment="STRATA_KNOWN=value-" + marker),
        "volumes": volumes, "lime": os.path.basename(lime),
        "lime_sha256": hashlib.sha256(open(lime, "rb").read()).hexdigest()}
    shutil.copy("/proc/kallsyms", out + "/kallsyms.txt")
    shutil.copy("/sys/kernel/btf/vmlinux", out + "/vmlinux.btf")
    image = out + "/memory.lime"
    truth["capture_started"] = now()
    run("insmod", lime, "path=" + image, "format=lime", "digest=sha256")
    truth["capture_finished"] = now()
    run("rmmod", "lime")
    second, again = ask(), kernel_pages()
    truth["helper"]["physical"] = [
        a if a == b else None
        for a, b in zip(first["physical"], second["physical"])]
    truth["kernel_pages"] = {k: v for k, v in pages.items()
                             if again.get(k) == v}
    truth["kernel_pages_changed"] = len(pages) - len(truth["kernel_pages"])
    p.stdin.close()
    p.wait()
    for v in volumes:
        run("umount", "/mnt/" + v["mapped"])
        run("cryptsetup", "close", v["mapped"])
        v["sha256"] = hashlib.sha256(
            open(os.path.join(out, v["image"]), "rb").read()).hexdigest()
    with open(image + ".sha256") as fh:
        truth["lime_digest"] = fh.read().split()[0]
    with open(out + "/ground-truth.json", "w") as fh:
        json.dump(truth, fh, indent=1)
    print("marker", marker, "pages", len(truth["kernel_pages"]), "changed",
          truth["kernel_pages_changed"])


if __name__ == "__main__":
    main()
