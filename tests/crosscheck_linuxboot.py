"""Check what Strata reads from the memory of Linux kernels started for the
purpose against what those kernels said about themselves, and against
Volatility 3.

A distribution's kernel package is booted in QEMU with a small known set of
processes (tests/linuxboot/), which writes what Linux reports about each one
to its console. The machine is then stopped and its memory saved, so the
image is of one moment, and the record is of a few seconds before it.

    python tests/crosscheck_linuxboot.py boot --kernel linux-image-X.deb \\
        --out DIR [--cpu max]
    python tests/crosscheck_linuxboot.py check DIR [DIR ...] \\
        [--results docs/CROSSCHECK-LINUXBOOT-RESULTS.md]

`boot` needs qemu-system-x86_64, a static busybox, gcc, cpio and dpkg-deb.
With `--cpu max` the machine has five-level page tables. `check` compares
with Volatility too where DIR/isf holds symbols for the kernel (dwarf2json
from its debug package) and STRATA_VOL_PYTHON names a Python that has
Volatility 3. Nothing here touches evidence.
"""

import argparse
import datetime
import glob
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent import futures

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, linuxmem, linuxproc  # noqa: E402
from crosscheck_knownstate import Check  # noqa: E402

MEMORY = 512
LOW48 = (1 << 48) - 1


# --- making the image ------------------------------------------------------------

def boot(deb, out, cpu, timeout=600):
    os.makedirs(out)
    work = tempfile.mkdtemp()
    try:
        subprocess.run(["dpkg-deb", "-x", deb, work + "/deb"], check=True)
        kernel = glob.glob(work + "/deb/boot/vmlinuz*")[0]
        root = work + "/root"
        for d in ("bin", "proc", "sys", "tmp", "dev"):
            os.makedirs(os.path.join(root, d))
        shutil.copy(shutil.which("busybox"), root + "/bin/busybox")
        shutil.copy(HERE + "/linuxboot/init", root + "/init")
        os.chmod(root + "/init", 0o700)
        subprocess.run(["gcc", "-static", "-O1", "-pthread", "-o",
                        root + "/known", HERE + "/linuxboot/known.c"],
                       check=True)
        names = "\n".join(os.path.relpath(os.path.join(d, f), root)
                          for d, ds, fs in os.walk(root) for f in ds + fs)
        with open(work + "/initrd", "wb") as fh:
            subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=root,
                           input=names.encode(), stdout=fh, check=True)
        console = os.path.abspath(out) + "/console.txt"
        control = work + "/qmp"
        vm = subprocess.Popen(
            ["qemu-system-x86_64", "-cpu", cpu, "-m", str(MEMORY), "-smp",
             "2", "-display", "none", "-no-reboot", "-nic", "none",
             "-kernel", kernel, "-initrd", work + "/initrd", "-append",
             "console=ttyS0 rdinit=/init quiet panic=1", "-serial",
             "file:" + console, "-monitor", "none", "-qmp",
             "unix:%s,server,nowait" % control], stdin=subprocess.DEVNULL)
        try:
            stop = time.time() + timeout
            while True:
                time.sleep(1)
                if os.path.exists(console):
                    with open(console, "rb") as fh:
                        if b"\nTRUTH-END" in fh.read():
                            break
                if vm.poll() is not None or time.time() > stop:
                    with open(console, errors="replace") as fh:
                        raise SystemExit("The kernel did not start:\n"
                                         + fh.read()[-4000:])
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(control)
                talk = s.makefile("rw")
                talk.readline()
                for name, args in (
                        ("qmp_capabilities", {}), ("stop", {}),
                        ("pmemsave", {
                            "val": 0, "size": MEMORY << 20, "filename":
                            os.path.abspath(out) + "/memory.mem"})):
                    talk.write(json.dumps({"execute": name,
                                           "arguments": args}) + "\n")
                    talk.flush()
                    while True:
                        r = json.loads(talk.readline())
                        if "error" in r:
                            raise SystemExit("%s: %s" % (name, r["error"]))
                        if "return" in r:
                            break
        finally:
            vm.kill()
            vm.wait()
    finally:
        shutil.rmtree(work)


def read_truth(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    body = text.split("TRUTH-START", 1)[1].split("TRUTH-END")[0]
    t = {"processes": {}, "symbols": {}, "net": {}, "modules": []}
    p = None
    for line in body.replace("\r", "").splitlines():
        word, _, rest = line.partition(" ")
        if word == "P":
            p = t["processes"].setdefault(int(rest), {"fd": {}, "maps": []})
        elif word == "SYM":
            va, _kind, name = rest.split()
            t["symbols"][name] = int(va, 16)
        elif word == "NET":
            kind, _, row = rest.partition(" ")
            t["net"].setdefault(kind, []).append(row)
        elif word == "MODULE":
            t["modules"].append(rest)
        elif word in ("VERSION", "SYMCOUNT", "BTIME", "NOW"):
            t[word.lower()] = rest
        elif line[:4] in ("Uid:", "Gid:"):
            p[line[:3]] = [int(v) for v in line[4:].split()]
        elif word == "fd":
            n, _, what = rest.partition(" ")
            p["fd"][int(n)] = what
        elif word == "maps":
            p["maps"].append(rest)
        elif p is not None:
            p[word] = rest
    return t


# --- against Linux itself -----------------------------------------------------------

def same_name(want, got):
    """/proc adds what a worker thread is doing to its name ("-events", or
    "+" while it does it), and before 6.10 or so gave only 15 characters
    where the kernel keeps the whole name."""
    return want == got or (got.startswith("kworker/") and (
        want.startswith((got + "-", got + "+")) or want == got[:15]))


def check_processes(c, phys, truth, listing):
    listed = {p["pid"]: p for p in listing["processes"] if p["on_list"]}
    btime = int(truth["btime"].split()[1])
    for pid, q in sorted(truth["processes"].items()):
        p = listed.get(pid)
        if not c("Processes", "PID %d listed" % pid, p is not None,
                 "%s is not listed" % q.get("comm")):
            continue
        stat = q["stat"][q["stat"].rindex(")") + 2:].split()
        what = "PID %d (%s) " % (pid, q["comm"])
        c("Processes", what + "name", same_name(q["comm"], p["name"]),
          "Strata %s" % p["name"])
        c("Processes", what + "parent", p["ppid"] == int(stat[1]),
          "Linux %s, Strata %s" % (stat[1], p["ppid"]))
        c("Processes", what + "threads", p["threads"] ==
          (len(q["tasks"].split()) or 1), "Strata %s" % p["threads"])
        # Between the two a process that works can start or stop doing so.
        if p["state"] != stat[0] and "R" in (p["state"], stat[0]):
            c.note("Processes", what + "state", "%s, then %s" % (
                stat[0], p["state"]))
        else:
            c("Processes", what + "state", p["state"] == stat[0],
              "Linux %s, Strata %s" % (stat[0], p["state"]))
        c("Processes", what + "users", q["Uid"] == [
            p[f] for f in ("uid", "euid", "suid", "fsuid")] and q["Gid"] == [
            p[f] for f in ("gid", "egid", "sgid", "fsgid")], "Strata %s" % p)
        # Linux gives whole seconds for when it started.
        at = datetime.datetime.strptime(
            p["created"][:-1].ljust(26, "0") if "." in p["created"] else
            p["created"][:-1] + ".000000", "%Y-%m-%dT%H:%M:%S.%f").replace(
            tzinfo=datetime.timezone.utc).timestamp()
        since = at - btime - int(stat[19]) / 100
        c("Processes", what + "start", 0 <= since < 1.02,
          "%.2f s from Linux's" % since)
        d = linuxproc.details(phys, int(p["task"], 16))
        args = b"" if d["arguments"] is None else b"\0".join(
            a.encode() for a in d["arguments"]) + b"\0"
        want = bytes.fromhex(q["cmdline"])
        c("Process details", what + "command line",
          want.rstrip(b"\0") == args.rstrip(b"\0"),
          "Linux %r, Strata %r" % (want, args))
        env = b"".join(b"=".join(v.encode() for v in e) + b"\0"
                       for e in d["environment"] or [])
        c("Process details", what + "environment",
          bytes.fromhex(q["environ"]) == env, "Strata %r" % env)
        c("Process details", what + "program", (q["exe"] or None) == d["exe"],
          "Linux %s, Strata %s" % (q["exe"], d["exe"]))
        c("Process details", what + "folder", (q["cwd"] or None) == d["cwd"],
          "Linux %s, Strata %s" % (q["cwd"], d["cwd"]))
    for pid in sorted(set(listed) - set(truth["processes"])):
        c.note("Processes", "PID %d (%s)" % (pid, listed[pid]["name"]),
               "started after Linux was asked")


def check_symbols(c, kernel, truth):
    c("Kernel", "symbols", kernel.symbols.count == int(truth["symcount"]),
      "Linux %s, Strata %d" % (truth["symcount"], kernel.symbols.count))
    for name, va in truth["symbols"].items():
        c("Kernel", name, kernel.symbols.get(name) == va, "Strata %s"
          % kernel.symbols.get(name))


def check_no_access(c, folder, phys, listing):
    """A page Linux still holds for a process that has no access to it."""
    with open(folder + "/console.txt", errors="replace") as fh:
        m = re.search(r"NOACCESS (\d+) ([0-9a-f]+)", fh.read())
    p = [p for p in listing["processes"] if p["pid"] == int(m.group(1))][0]
    k = linuxmem.attach(phys)
    mm = k.value(int(p["task"], 16), "task_struct", "mm")
    user = k.user(k.value(mm, "mm_struct", "pgd"))
    c("Kernel", "page without access", user.read(int(m.group(2), 16), 26)[0]
      == b"known page without access\0", "not read")


# --- against Volatility ----------------------------------------------------------------

def volatility(folder, plugin):
    out = subprocess.run(
        [os.path.join(os.path.dirname(os.environ["STRATA_VOL_PYTHON"]),
                      "vol"), "-q", "--offline", "-r",
         "json", "-s", os.path.join(folder, "isf"), "-f",
         os.path.join(folder, "memory.mem"), "linux." + plugin],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if out.returncode:
        raise SystemExit("Volatility's %s failed: %s" % (
            plugin, out.stderr.decode()[-2000:]))
    return json.loads(out.stdout)


PLUGINS = ("pslist.PsList", "pidhashtable.PIDHashTable", "psscan.PsScan",
           "psaux.PsAux", "envars.Envars")


def check_volatility(c, folder, phys, listing):
    area = "Volatility"
    with futures.ThreadPoolExecutor(4) as pool:
        vol = dict(zip(PLUGINS, pool.map(
            lambda p: volatility(folder, p), PLUGINS)))
    rows = {int(p["task"], 16) & LOW48: p for p in listing["processes"]}
    theirs = {v["OFFSET (V)"] & LOW48: v
              for v in vol["pslist.PsList"]}
    mine = {va for va, p in rows.items() if p["on_list"]}
    ended = {va for va in mine - set(theirs) if rows[va]["state"] == "Z"}
    if ended:
        c.note(area, "task list", "Volatility leaves out processes that have "
               "ended and wait for their parent (zombies); Linux lists them, "
               "and so does Strata: PID %s" % ", ".join(
                   str(rows[a]["pid"]) for a in sorted(ended)))
    c(area, "task list", set(theirs) == mine - ended, "only Volatility: %s, only "
      "Strata: %s" % ([theirs[a]["COMM"] for a in set(theirs) - mine],
                      [rows[a]["name"] for a in mine - set(theirs)]))
    fields = (("PID", "pid"), ("PPID", "ppid"), ("UID", "uid"),
              ("GID", "gid"), ("EUID", "euid"), ("EGID", "egid"))
    for va, v in theirs.items():
        p = rows.get(va)
        if p is None:
            continue
        c(area, "PID %d" % v["PID"], p["name"][:15] == v["COMM"][:15] and all(
            v[a] == p[b] for a, b in fields), "%s, Strata %s" % (v, p))
    hashed = {v["OFFSET"] & LOW48
              for v in vol["pidhashtable.PIDHashTable"]
              if v["PID"] == v["TID"]}
    table = {va for va, p in rows.items() if p["in_table"]}
    c(area, "PID table", hashed == table, "%d, Strata %d" % (
        len(hashed), len(table)))
    found = {v["OFFSET (P)"] for v in vol["psscan.PsScan"]
             if v["PID"] == v["TID"]}
    ours = {int(p["physical"], 16) for p in listing["processes"]
            if p["in_scan"]}
    c(area, "scan", found == ours, "only Volatility: %s, only Strata: %s" % (
        sorted(found - ours), sorted(ours - found)))
    args = {v["PID"]: v["ARGS"] for v in vol["psaux.PsAux"]}
    env = {}
    for v in vol["envars.Envars"]:
        env.setdefault(v["PID"], []).append([v["KEY"], v["VALUE"]])
    for va in sorted(mine):
        p = rows[va]
        d = linuxproc.details(phys, int(p["task"], 16))
        what = "PID %d " % p["pid"]
        if d.get("renamed_itself"):
            c.note(area, what + "command line", "the process wrote over its "
                   "arguments; Strata gives what Linux itself gives then, "
                   "which goes on into the environment, and Volatility stops "
                   "at the arguments")
        elif d["arguments"] is not None:
            c(area, what + "command line", " ".join(d["arguments"])
              == args.get(p["pid"]), "%r, Strata %r" % (
                  args.get(p["pid"]), d["arguments"]))
        c(area, what + "environment", (d["environment"] or [])
          == env.get(p["pid"], []), "%s" % env.get(p["pid"]))


# --- putting it together ----------------------------------------------------------------

def check_sample(folder):
    truth = read_truth(folder + "/console.txt")
    c = Check()
    phys = ewf.open_image(folder + "/memory.mem")
    kernel = linuxmem.attach(phys)
    if not c("Kernel", "identified", kernel is not None, "it was not"):
        return truth, None, c
    c("Kernel", "release", truth["version"].split()[2] == kernel.release,
      "Strata %s" % kernel.release)
    if kernel.load().why_not:
        want = "__start_BTF" not in truth["symbols"]
        c("Kernel", "refused, having no type information", want and
          "without type information" in kernel.why_not, kernel.why_not)
        check_symbols(c, kernel, truth)
        return truth, kernel, c
    check_symbols(c, kernel, truth)
    listing = linuxproc.processes(phys)
    for f in listing["findings"]:
        c.note("Findings", "Strata says", f)
    check_processes(c, phys, truth, listing)
    check_no_access(c, folder, phys, listing)
    if os.path.isdir(folder + "/isf") and "STRATA_VOL_PYTHON" in os.environ:
        check_volatility(c, folder, phys, listing)
    return truth, kernel, c


def write_results(path, samples):
    lines = [
        "# Linux kernels started for the check: results", "",
        "Generated by `tests/crosscheck_linuxboot.py`: kernels from their "
        "distribution's packages, booted in QEMU with known processes, and "
        "what Strata reads from their memory against what Linux itself said "
        "a few seconds before. Rows named Volatility compare with "
        "Volatility 3, given the symbols of the kernel's debug package.", ""]
    for truth, kernel, c in samples:
        lines += ["## " + (kernel.release if kernel else truth["version"]),
                  "", "%s page tables. %s" % (
                      "Five-level" if kernel and kernel.paging.five
                      else "Four-level", truth["version"]), "",
                  "| Area | Agree | Differ | Noted, not counted |",
                  "|---|---|---|---|"]
        for a in dict.fromkeys(r[0] for r in c.rows):
            rs = [r[2] for r in c.rows if r[0] == a]
            lines.append("| %s | %d | %d | %d |" % (
                a, rs.count(True), rs.count(False), rs.count(None)))
        lines += [""] + ["- %s: %s %s: %s" % (
            "noted" if r[2] is None else "DIFFERS", r[0], r[1], r[3])
            for r in c.rows if not r[2]] + [""]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines).rstrip("\n") + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="what", required=True)
    b = sub.add_parser("boot")
    b.add_argument("--kernel", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--cpu", default="max,la57=off")
    k = sub.add_parser("check")
    k.add_argument("samples", nargs="+")
    k.add_argument("--results")
    args = ap.parse_args(argv)
    if args.what == "boot":
        boot(args.kernel, args.out, args.cpu)
        return 0
    samples = [check_sample(s) for s in args.samples]
    for truth, kernel, c in samples:
        print("%s: %d checks agree, %d differ, %d noted" % (
            truth["version"][:60], sum(1 for r in c.rows if r[2]),
            len(c.failed), sum(1 for r in c.rows if r[2] is None)))
        for area, item, good, detail in [r for r in c.rows if not r[2]][:40]:
            print("  %s %s: %s %s" % ("NOTED" if good is None else "DIFF",
                                      area, item, detail[:300]))
    if args.results:
        write_results(args.results, samples)
    return 1 if any(c.failed for _t, _k, c in samples) else 0


if __name__ == "__main__":
    sys.exit(main())
