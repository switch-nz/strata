"""Check what Strata reads from a LiME memory image of a Linux machine
against what the machine itself reported: the sample made by
tests/knownstate/linux_memory.py on a throwaway Linux machine
(memory.lime, three encrypted volumes and ground-truth.json; see
tests/knownstate/README.md).

Checked:

- the image: its SHA-256 is the one LiME computed as it wrote it, Strata
  reads it as LiME, and its ranges are the RAM the kernel's own memory map
  (/proc/iomem) lists, no more and no less;
- addresses: pages of known content the helper process had locked in memory
  are at the physical addresses Linux gave (/proc/self/pagemap), and every
  page of the kernel's code and read-only data hashes to what Linux read at
  that address (/proc/kcore);
- identification: Linux, with the kernel version string of /proc/version;
- keys: the AES keys of the three LUKS2 volumes that were open are found in
  memory, unlock those volumes, and the known file in each reads right.

- the kernel: its release, and the address of every symbol it listed
  (/proc/kallsyms), out of its own symbol table in the image;
- processes: each one Linux listed (/proc) just before the capture, with its
  parent, users, start, command line and program, and the helper's
  environment. LiME took seconds, and the machine ran on: what had ended by
  then, and the state of what was running, is noted and not counted.

Strata does not read Linux modules or sockets yet. The sample records them
for when it does, and the results say so.

    python tests/crosscheck_knownlinuxmem.py --sample DIR \\
        [--results docs/CROSSCHECK-KNOWNLINUXMEM-RESULTS.md]
"""

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import (ewf, linuxmem, linuxproc, luks, memimage,  # noqa: E402
                    memkeys, memvirt)
from engine.fs import ntfs  # noqa: E402
from crosscheck_knownstate import Check, sha256  # noqa: E402
from crosscheck_knownlinux import Plain, walk  # noqa: E402
from crosscheck_linuxboot import same_name  # noqa: E402

PAGE = 4096


def page_content(marker, i):
    line = b"STRATA-KNOWN-PAGE %s %06d|" % (marker.encode(), i)
    return (line * (PAGE // len(line) + 1))[:PAGE]


def ram(iomem):
    """[(start, length)] of the top-level "System RAM" lines."""
    return [(int(a, 16), int(b, 16) + 1 - int(a, 16)) for a, b in re.findall(
        r"^([0-9a-f]+)-([0-9a-f]+) : System RAM$", iomem, re.M)]


def check_volume(c, folder, v, keys):
    path = os.path.join(folder, v["image"])
    if sha256(path) != v["sha256"]:
        raise SystemExit("%s is not the image the machine made." % path)
    img = ewf.open_image(path)
    vault = luks.Luks(img, img.size)
    used = memkeys.try_keys(vault, "luks", keys)
    if not c("Volume keys", v["name"], used is not None
             and vault.master_key.hex() == v["volume_key"],
             "no key found in memory unlocks it"):
        return
    fs = ntfs.open_fs(Plain(vault))
    listed = dict(walk(fs, fs.root_node))
    for name, want in v["files"].items():
        e = listed.get(name)
        c("Volume keys", v["name"] + name, e is not None and hashlib.sha256(
            fs.read_file(e, None)).hexdigest() == want, "content differs")


def check_symbols(c, folder, kernel):
    """Every symbol of the kernel itself in /proc/kallsyms (modules' have
    their module's name after them)."""
    want = {}
    with open(os.path.join(folder, "kallsyms.txt")) as fh:
        for line in fh:
            va, _kind, name = line.rstrip("\n").split(" ", 2)
            if "\t" not in name:
                want.setdefault(name, set()).add(int(va, 16))
    bad = [n for n, vas in want.items() if kernel.symbols.get(n) != (
        list(vas)[0] if len(vas) == 1 else None)]
    c("Kernel", "%d symbols" % len(want), len(want) > 100000 and not bad,
      "%d differ: %s" % (len(bad), bad[:5]))


def check_processes(c, img, truth):
    r = linuxproc.processes(img)
    for f in r["findings"]:
        c.note("Processes", "Strata says", f)
    listed = {p["pid"]: p for p in r["processes"] if p["on_list"]}
    ended = {p["pid"] for p in r["processes"] if p["ended"]}
    taken = truth["capture_started"]
    boot = datetime.strptime(r["boot_time"][:19], "%Y-%m-%dT%H:%M:%S") \
        .replace(tzinfo=timezone.utc).timestamp()
    c("Processes", "start of the machine", 0 < taken - boot < 3600,
      r["boot_time"])
    for q in truth["processes"]:
        p, what = listed.get(q["pid"]), "PID %d (%s) " % (q["pid"], q["name"])
        if p is None and q["pid"] in ended:
            c.note("Processes", what, "it had ended when the list was "
                   "captured")
            continue
        if not c("Processes", what + "listed", p is not None, "it is not"):
            continue
        ids = [str(p[f]) for f in ("uid", "euid", "suid", "fsuid")], [
            str(p[f]) for f in ("gid", "egid", "sgid", "fsgid")]
        c("Processes", what + "name", same_name(q["name"], p["name"]),
          p["name"])
        c("Processes", what + "parent, threads and users",
          (q["parent"], q["threads"], q["uid"], q["gid"]) ==
          (p["ppid"], p["threads"]) + ids, "Strata %s" % p)
        at = datetime.strptime(p["created"][:19], "%Y-%m-%dT%H:%M:%S") \
            .replace(tzinfo=timezone.utc).timestamp()
        c("Processes", what + "start", abs(
            at - boot - q["start_ticks"] / 100) <= 1, p["created"])
        if p["state"] != q["state"]:
            c.note("Processes", what + "state", "%s, then %s" % (
                q["state"], p["state"]))
        d = linuxproc.details(img, int(p["task"], 16))
        c("Process details", what + "command line",
          (d["arguments"] or []) == q["command"], "%s" % d["arguments"])
        c("Process details", what + "program", d["exe"] == q["exe"],
          "%s" % d["exe"])
        if q["pid"] == truth["helper"]["pid"]:
            name, _, value = truth["helper"]["environment"].partition("=")
            c("Process details", what + "environment", [name, value] in (
                d["environment"] or []), "%s" % d["environment"])


def check_sample(folder):
    with open(os.path.join(folder, "ground-truth.json"),
              encoding="utf-8") as fh:
        truth = json.load(fh)
    c = Check()
    path = os.path.join(folder, "memory.lime")
    c("Image", "SHA-256", sha256(path) == truth["lime_digest"],
      "not what LiME computed as it wrote it")
    img = ewf.open_image(path)
    c("Image", "format", isinstance(img, memimage.LimeImage)
      and not img.findings, "%s %s" % (type(img).__name__, img.findings))
    want, got = ram(truth["iomem"]), [tuple(r) for r in img.runs_present()]
    c("Image", "ranges", want == got, "Linux %s, Strata %s" % (want, got))

    h = truth["helper"]
    for i, at in enumerate(h["physical"]):
        if at is None:
            c.note("Known pages", "page %d" % i, "it moved in the capture")
            continue
        c("Known pages", "page %d at 0x%x" % (i, at), img.read_at(at, PAGE)
          == page_content(truth["marker"], i), "other content there")
    for at, digest in truth["kernel_pages"].items():
        c("Kernel pages", at, hashlib.sha256(
            img.read_at(int(at, 16), PAGE)).hexdigest() == digest,
          "other content there")

    ident = memvirt.identify(img)
    c("Identification", "operating system", ident["os"] == "Linux",
      "%s" % ident["os"])
    c("Identification", "kernel version", truth["version"] in
      (ident.get("linux_banners") or []), "Linux %r, Strata %s" % (
          truth["version"], ident.get("linux_banners")))

    kernel = linuxmem.attach(img)
    if c("Kernel", "release", kernel is not None and
         kernel.release == truth["release"], "Strata %s" % (
             kernel and kernel.release)) and \
            c("Kernel", "symbols and types", not kernel.load().why_not,
              "%s" % kernel.why_not):
        check_symbols(c, folder, kernel)
        check_processes(c, img, truth)

    keys = memkeys.find_keys(img)
    for v in truth["volumes"]:
        check_volume(c, folder, v, keys)
    c.note("Not read yet", "Linux modules and sockets",
           "%d modules and the helper's sockets are recorded in the sample "
           "and not checked" % len(truth["modules"].splitlines()))
    return truth, c


def write_results(path, truth, c):
    lines = [
        "# Known-state Linux memory check results", "",
        "Generated by `tests/crosscheck_knownlinuxmem.py`: what Strata reads "
        "from a LiME image of a Linux machine against what the machine "
        "itself reported (`tests/knownstate/linux_memory.py`).", "",
        "Sample: %s, kernel %s, %s, marker `%s`." % (
            truth["os"], truth["release"], truth["machine"],
            truth["marker"]), "",
        "| Area | Agree | Differ | Noted, not counted |", "|---|---|---|---|"]
    for a in dict.fromkeys(r[0] for r in c.rows):
        rs = [r[2] for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d | %d |" % (
            a, rs.count(True), rs.count(False), rs.count(None)))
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
    args = ap.parse_args(argv)
    truth, c = check_sample(args.sample)
    print("%s, kernel %s (marker %s): %d checks agree, %d differ, %d noted"
          % (truth["os"], truth["release"], truth["marker"],
             sum(1 for r in c.rows if r[2]), len(c.failed),
             sum(1 for r in c.rows if r[2] is None)))
    for area, item, good, detail in [r for r in c.rows if not r[2]][:40]:
        print("  %s %s: %s %s" % ("NOTED" if good is None else "DIFF", area,
                                  item, detail[:400]))
    if args.results:
        write_results(args.results, truth, c)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
