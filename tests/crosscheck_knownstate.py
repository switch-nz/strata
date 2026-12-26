"""Check what Strata reads from a memory image against what the machine
itself said was true when it was captured: the sample made by
tests/knownstate/capture.ps1 on a throwaway Windows machine (memory.mem,
ground-truth.json, SHA256SUMS.txt; see tests/knownstate/README.md).

Unlike the cross-checks against Volatility, the reference here is the
machine: Windows' own process list, command lines and network table taken
just before and just after the capture, and the files, registry values,
memory regions, connections and environment the script itself created,
named with a random marker so nothing found can have come from elsewhere.

Checked:

- the kernel build and Windows build number;
- processes: every process Windows listed both before and after the
  capture (same PID and creation time) must be on Strata's list with the
  same name (as the kernel keeps it: the first characters, one fewer than
  the build's ImageFileName field holds, as the field ends in a NUL), parent
  PID and creation time (to the second); a process seen only before or
  only after may or may not be there. Windows lists the memory compression
  process as "Memory Compression"; its kernel name is "MemCompression";
- command lines: the same processes' command lines, where Strata could
  read them (a page not in memory is reported, not counted). Windows
  reports a command line only up to its first NUL; Strata keeps what the
  kernel holds after it, which is noted, not counted;
- the helpers: their environment variables, loaded modules (base and
  name), the file the child holds open (a File handle ending in its
  path), the child's read-write-execute region at its address with the
  known pattern and flagged as possible injected code, the read-write
  region's marker string;
- files: the three files the script wrote, where Strata finds them in
  memory: every range read from memory must hold the file's bytes (the
  two text files are rebuilt from the marker; the random file is
  compared by SHA-256 only when all of it is in memory); a file not in
  memory is noted, not counted;
- registry: the marker key and its three values in the user's hive as
  the kernel held it;
- compressed memory: where Strata's store table (engine/storetables.json,
  not from Microsoft's symbols) has this kernel build, the store must be
  found, owned by the process Windows listed as Memory Compression, and
  the user pages read through it must match the counts pinned in
  STORE_PINNED (a self-check: Windows reports nothing about what it
  compressed, so the pages' contents have no ground truth). Every check
  above is made with the store attached, as the app reads the image;
- page files and the pager: a hibernated machine's sample carries its
  page files, which are read beside the image (each matched to the
  kernel's own list of page files). The pager helper's numbered pages
  (capture.ps1, Fill) are all read, from memory or the page file, and
  every page read must hold exactly what the helper wrote;
- with --image hiberfil.sys, the hibernation file is checked against the
  same record. It was written just after the record was taken, so a
  process off the list that the scan still finds (it ended in between)
  is noted, not counted;
- network: the listener, the established connection and the UDP socket
  with their owners, and every socket Windows listed both before and
  after the capture (owner, addresses, ports, state, creation time to the
  second), where Strata has a table for this tcpip.sys build (otherwise
  reported as not read, not counted).

    python tests/crosscheck_knownstate.py --sample DIR \\
        [--results docs/CROSSCHECK-KNOWNSTATE-RESULTS.md]
"""

import argparse
import datetime
import hashlib
import json
import ntpath
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import (ewf, kernelsyms, memfiles, memhandle,  # noqa: E402
                    memmod, memnet, memproc, memreg, memstore, memvad,
                    memvirt, registry)


# Store pages in the sample's user space, read, and not read by reason,
# per kernel build. On the Windows 11 26300 sample nearly all pages not
# read belong to MsMpEng.exe and most have the newest keys (18,000 and
# up), as if Windows compressed and freed them while the 30-second capture
# ran: the store's records and regions for them read as free or empty.
# Page tables of five processes held code or text by then; until Strata left
# them out, 205 more "store pages" came from reading those as page tables.
STORE_PINNED = {
    "ntkrnlmp.pdb/C29EBFB06B78B3C020DCA66D99713F9E1": {
        "store_pages": 12889, "read": 8940,
        "not_read": {"key": 1868, "region": 783, "record": 743,
                     "decompress": 335, "resident": 220}},
}


# Names Windows' own process list gives that are not the kernel's.
KERNEL_NAMES = {"Memory Compression": "MemCompression"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 22), b""):
            h.update(block)
    return h.hexdigest()


def when(text):
    if not text:
        return None
    text = text.rstrip("Z")
    if "+" in text[10:]:
        text = text[:10] + text[10:].split("+")[0]
    if "." in text:
        head, frac = text.split(".", 1)
        text = head + "." + frac[:6]
    try:
        return datetime.datetime.fromisoformat(text)
    except ValueError:
        return None


def same_second(a, b):
    a, b = when(a), when(b)
    return a is not None and b is not None and \
        abs((a - b).total_seconds()) < 1.0


class Check:
    def __init__(self):
        self.rows = []          # (area, item, ok, detail)

    def __call__(self, area, item, ok, detail=""):
        self.rows.append((area, item, ok, detail))
        return ok

    def note(self, area, item, detail):
        self.rows.append((area, item, None, detail))

    @property
    def failed(self):
        return [r for r in self.rows if r[2] is False]


def known_text(path, marker):
    """The bytes capture.ps1 wrote to its text files (ASCII, CRLF)."""
    name = path.rsplit("\\", 1)[-1]
    for letter, times in (("A", 50), ("B", 2000)):
        if name == "known-%s-%s.txt" % (marker, letter.lower()):
            return ("Strata known-state file %s, marker %s.\r\n"
                    % (letter, marker)).encode("ascii") * times
    return None


def check_files(c, img, ident, layout, truth, procs):
    found = memfiles.cached_files(img, ident, layout, procs)["files"]
    for f in truth["files"]:
        tail = f["path"].split(":", 1)[-1].lower()
        short = f["path"].rsplit("\\", 1)[-1]
        hits = [x for x in found if (x.get("name") or "").lower()
                .endswith(tail) and any(s["kind"] == "data"
                                        for s in x["sections"])]
        if not hits:
            c.note("files", short, "not in memory as a file section")
            continue
        want = known_text(f["path"], truth["marker"])
        got = memfiles.read_section(img, ident, layout,
                                    hits[0]["file_object"], "data")
        if got is None:
            c.note("files", short, "section not readable")
            continue
        data, have, _name = got
        size = f["size"]
        ranges = [(o, min(n, size - o)) for o, n in have if o < size]
        if want is not None:
            bad = [o for o, n in ranges if data[o:o + n] != want[o:o + n]]
            c("files", "%s: %d of %d bytes in memory match" % (
                short, sum(n for _, n in ranges), size), not bad,
              "differ at %s" % ", ".join("0x%X" % o for o in bad[:8]))
        elif sum(n for _, n in ranges) == size:
            c("files", "%s: all %d bytes in memory, SHA-256" % (short, size),
              hashlib.sha256(data[:size]).hexdigest() == f["sha256"].lower())
        else:
            c.note("files", short, "%d of %d bytes in memory; its content "
                   "is random, so only a whole copy can be checked" % (
                       sum(n for _, n in ranges), size))


STATE_NAMES = {"Listen": "LISTENING", "Established": "ESTABLISHED",
               "TimeWait": "TIME_WAIT", "CloseWait": "CLOSE_WAIT",
               "SynSent": "SYN_SENT", "SynReceived": "SYN_RCVD",
               "FinWait1": "FIN_WAIT1", "FinWait2": "FIN_WAIT2",
               "Closing": "CLOSING", "LastAck": "LAST_ACK"}


def check_store(c, img, ident, layout, truth, procs):
    key = ident["kernel"]["symbol_key"]
    if key not in memstore.load_table().get("builds", {}):
        c.note("compressed store", "pages compressed in memory",
               "this kernel build is not in Strata's store table")
        return
    store = memstore.Store(img, ident, layout, procs)
    if truth.get("memory_compression") is False:
        # Windows said memory compression was off: no store to find.
        c("compressed store", "none, as Windows reported memory "
          "compression off", store.why_not is not None and
          "virtual store" in store.why_not, store.why_not or "found")
        return
    if not c("compressed store", "found for this build",
             store.why_not is None, store.why_not or ""):
        return
    memstore.attach(img, store)
    mc = [p["pid"] for p in truth["processes_after"]
          if p["name"] == "Memory Compression"]
    c("compressed store", "owned by Memory Compression (PID %s)" %
      (mc[0] if mc else "?"), mc == [store.owner_pid],
      "Strata: PID %s" % store.owner_pid)
    got = {"store_pages": 0, "read": 0, "not_read": {}}
    for p in procs:
        pg = memvirt.Paging(img, int(p["dtb"], 16), ident["mode"])
        for va, where, n, state in pg.walk(0, 1 << 47):
            if state != "compressed":
                continue
            got["store_pages"] += 1
            reason, _ = store._read(where[1])
            if reason:
                got["not_read"][reason] = got["not_read"].get(reason, 0) + 1
            else:
                got["read"] += 1
    want = STORE_PINNED.get(key)
    c("compressed store (self-check)", "user pages read: %d of %d" % (
        got["read"], got["store_pages"]), got == want,
      "%r, pinned %r" % (got, want))
    for reason, n in sorted(got["not_read"].items()):
        c.note("compressed store", "%d pages not read" % n,
               memstore.REASONS[reason])


class _PageFile:
    """A page file the sample holds, read by offset."""

    def __init__(self, path):
        self._fh = open(path, "rb")
        self.size = os.fstat(self._fh.fileno()).st_size

    def read_at(self, offset, n):
        self._fh.seek(offset)
        return self._fh.read(n)


def kernel_pagefiles(img, ident, layout):
    """{page file number: file name} of the real page files, as the
    kernel's own list names them."""
    types = layout["types"]
    f = types["_MMPAGING_FILE"]["fields"]
    us = types["_UNICODE_STRING"]["fields"]
    k = memvirt.Paging(img, int(ident["dtb"], 16), ident["mode"])
    at = ident["kernel"]["base"] + layout["symbols"]["MiSystemPartition"] \
        + types["_MI_PARTITION"]["fields"]["Vp"]["offset"] \
        + types["_MI_VISIBLE_PARTITION"]["fields"]["PagingFile"]["offset"]
    raw = k.read_present(at, 16 * 8) or bytes(128)
    out = {}
    for i in range(16):
        p = int.from_bytes(raw[i * 8:i * 8 + 8], "little")
        word = p and k.read_present(p + f["PageFileNumber"]["offset"], 4)
        if not word:
            continue
        word = int.from_bytes(word, "little")
        if (word >> f["VirtualStorePagefile"]["bits"][0]) & 1:
            continue
        num = (word >> f["PageFileNumber"]["bits"][0]) & \
            ((1 << f["PageFileNumber"]["bits"][1]) - 1)
        name = p + f["PageFileName"]["offset"]
        head = k.read_present(name, 16)
        if head is None:
            continue
        length = int.from_bytes(head[us["Length"]["offset"]:][:2], "little")
        buf = int.from_bytes(head[us["Buffer"]["offset"]:][:8], "little")
        text = k.read_present(buf, length) if length else None
        if text is not None:
            out[num] = text.decode("utf-16-le", "replace")
    return out


def attach_pagefiles(c, sample, img, ident, layout, truth):
    """Read the sample's page files beside the image (a hibernated
    machine's sample has them), each matched by name to the kernel's own
    list of page files."""
    have = {n.lower(): os.path.join(sample, n) for n in os.listdir(sample)
            if n.lower() in ("pagefile.sys", "swapfile.sys")}
    if not have:
        return
    names = kernel_pagefiles(img, ident, layout)
    if len(names) < len(have):
        # The names are in paged pool, which a hibernated machine may have
        # left in the page file itself. Then the page file Windows reported
        # is the one of its size (in MB); the swap file is the other one.
        import crosscheck_store
        sizes = crosscheck_store.pagefile_sizes(img, ident, layout)
        names = {}
        for p in truth.get("page_files") or []:
            nums = [n for n, size in sizes.items()
                    if size == p.get("allocated_mb", -1) * 256]
            if len(nums) == 1:
                names[nums[0]] = p["path"]
        rest = [n for n in sizes if n not in names]
        if len(rest) == 1:
            names[rest[0]] = "swapfile.sys"
    files = {}
    for name, path in sorted(have.items()):
        nums = [n for n, full in names.items()
                if ntpath.basename(full).lower() == name]
        if c("page files", "%s is in the kernel's list of page files" %
             name, len(nums) == 1, "the kernel's list: %r" % names):
            files[nums[0]] = _PageFile(path)
    pf = memvirt.PageFiles(files, layout,
                           memvirt.invalid_pte_mask(img, ident, layout))
    if c("page files", "read with this build's layout", not pf.why_not,
         pf.why_not or ""):
        memvirt.attach_pagefiles(img, pf)


def pager_page(marker, n):
    """Page n of the pager helper (capture.ps1, Fill): its label padded
    with '#' to 64 bytes, then to 2,048 bytes a xorshift64 sequence started
    from n + 1, then zeros."""
    out = bytearray(("STRATA-PAGE-%s-%d" % (marker, n)).ljust(64, "#")
                    .encode("ascii"))
    x = n + 1
    M = (1 << 64) - 1
    while len(out) < 2048:
        x ^= (x << 13) & M
        x ^= x >> 7
        x ^= (x << 17) & M
        out += x.to_bytes(8, "little")
    return bytes(out) + bytes(memvirt.PAGE - 2048)


def check_pager(c, img, ident, truth, listed):
    """Every page of the pager helper that Strata reads, from memory or
    the page file, must hold exactly what the helper wrote there."""
    h = truth["helpers"].get("pager")
    if not h:
        return
    p = listed.get(h["pid"])
    if not c("pager", "PID %d listed" % h["pid"], p is not None):
        return
    paging = memvirt.Paging(img, int(p["dtb"], 16), ident["mode"])
    base = int(h["base"], 16)
    where = {}
    wrong = []
    for va, at, n, state in paging.walk(base, base + h["pages"] *
                                        memvirt.PAGE):
        for k in range(0, n, memvirt.PAGE):
            where[va + k] = state
    got = {}
    for i in range(h["pages"]):
        va = base + i * memvirt.PAGE
        state = where.get(va, "not mapped")
        data = paging.read_present(va, memvirt.PAGE)
        key = state if data is not None else "%s, not read" % state
        got[key] = got.get(key, 0) + 1
        if data is not None and data != pager_page(truth["marker"], i):
            wrong.append(i)
    c("pager", "every page read holds what the helper wrote (%s)" % ", ".join(
        "%s %d" % kv for kv in sorted(got.items())), not wrong,
      "%d pages differ, the first page %s" % (len(wrong), wrong[:1]))
    read = sum(v for k, v in got.items() if not k.endswith("not read"))
    c.note("pager", "%d of %d pages read" % (read, h["pages"]),
           ", ".join("%s: %d" % kv for kv in sorted(got.items())))


def check_network(c, rows, truth, later=False):
    """Every socket Windows listed both before and after the capture.

    With later (a hibernation file, written after the record), a socket
    not found is noted: a program can close its sockets as Windows
    prepares to hibernate."""
    def key(x):
        return (x["protocol"], x["local_address"], x["local_port"],
                x.get("remote_address"), x.get("remote_port"),
                x.get("state"), x["pid"])
    after = {key(x) for x in truth["network_after"]}
    for w in truth["network_before"]:
        if key(w) not in after:
            continue
        item = "%s %s:%s %s by PID %s" % (
            w["protocol"], w["local_address"], w["local_port"],
            w.get("state") or "", w["pid"])
        if w.get("state") == "Bound":
            c.note("network", item, "Windows' own report lists a "
                   "connection's local port again as a Bound row; Strata "
                   "lists the connection itself, not a second row")
            continue
        state = STATE_NAMES.get(w.get("state")) if w["protocol"] == "TCP" \
            else None
        match = [x for x in rows
                 if x["protocol"].startswith(w["protocol"])
                 and x["pid"] == w["pid"]
                 and x["local_port"] == w["local_port"]
                 and x["local_address"] == w["local_address"]
                 and x.get("state") == state
                 and (state != "ESTABLISHED" or
                      (x["remote_address"] == w["remote_address"] and
                       x["remote_port"] == w["remote_port"]))]
        if not match and later:
            c.note("network", item, "not in the hibernation file: most "
                   "likely closed after Windows' record was taken, as the "
                   "machine prepared to hibernate")
            continue
        if c("network", item, bool(match), "not found"):
            c("network", item + " created", any(
                same_second(x["created"], w["created"]) for x in match),
              "%s vs %s" % ([x["created"] for x in match], w["created"]))


def check_sample(sample, image=None):
    with open(os.path.join(sample, "ground-truth.json"), encoding="utf-8-sig") \
            as fh:
        truth = json.load(fh)
    name = os.path.basename(image) if image else "memory.mem"
    image = image or os.path.join(sample, name)
    c = Check()
    c.image = name
    sums = os.path.join(sample, "SHA256SUMS.txt")
    if os.path.exists(sums):
        with open(sums) as fh:
            want = dict(reversed(line.split()) for line in fh if line.strip())
        if name in want:
            c("sample", "%s SHA-256" % name,
              sha256(image) == want[name].lower())
    M = truth["marker"]
    img = ewf.open_image(image)
    ident = memvirt.identify(img)
    k = ident.get("kernel") or {}
    c("kernel", "Windows found", ident.get("os") == "Windows",
      ident.get("os") or "not identified")
    if not k:
        return truth, c, None
    try:
        layout = kernelsyms.lookup(k)
    except kernelsyms.KernelTableError as exc:
        c("kernel", "structure layout for %s" % k["symbol_key"], False,
          exc.message)
        return truth, c, k["symbol_key"]
    memvirt.attach_layout(img, ident, layout)
    build = str(truth["os"]["build"])
    ver = ident.get("windows_version") or ""
    got = re.search(r"build (\d+)", ver)
    c("kernel", "Windows build %s" % build,
      got is not None and got.group(1) == build, ver)

    field = layout["types"]["_EPROCESS"]["fields"]["ImageFileName"]
    keep = field["size"] - 1
    r = memproc.processes(img, ident, layout)
    listed = {p["pid"]: p for p in r["processes"] if p["on_list"]}
    attach_pagefiles(c, sample, img, ident, layout, truth)
    check_store(c, img, ident, layout, truth, list(listed.values()))
    check_pager(c, img, ident, truth, listed)
    before = {(p["pid"], p["created"]): p for p in truth["processes_before"]}
    after = {(p["pid"], p["created"]): p for p in truth["processes_after"]}
    stable = [before[key] for key in before if key in after]
    # The image was written after Windows' record (a hibernation file).
    later = bool(getattr(img, "header_builds", None))
    for p in stable:
        if p["pid"] in (0,):
            continue                    # the idle process has no object
        s = listed.get(p["pid"])
        item = "PID %d %s" % (p["pid"], p["name"])
        if s is None and later and any(
                x["pid"] == p["pid"] and not x["on_list"]
                for x in r["processes"]):
            # A hibernation file is written after the record was taken:
            # a process that ended in between is off the list, its object
            # still found by the scan.
            c.note("processes", item, "off the list when the machine "
                   "hibernated, found by the scan: it ended after Windows' "
                   "record was taken")
            continue
        if not c("processes", item, s is not None, "not on the list"
                 if s is None else ""):
            continue
        want = KERNEL_NAMES.get(p["name"], p["name"])[:keep]
        c("processes", item + " name", (s["name"] or "") == want,
          "%r vs %r" % (s["name"], want))
        if p["pid"] != 4:
            c("processes", item + " parent", s["ppid"] == p["ppid"],
              "%s vs %s" % (s["ppid"], p["ppid"]))
            if p.get("created"):
                c("processes", item + " created",
                  same_second(s["created"], p["created"]),
                  "%s vs %s" % (s["created"], p["created"]))
        if p.get("command_line") is not None:
            got = memmod.process_parameters(img, ident, layout, s)
            if "unavailable" in got or got.get("command_line") is None:
                c.note("command lines", item, got.get("unavailable") or
                       "not readable")
            else:
                line = got["command_line"]
                c("command lines", item, line.split("\x00")[0] ==
                  p["command_line"], "%r vs %r" % (line, p["command_line"]))
                if "\x00" in line:
                    c.note("command lines", item + " after the NUL",
                           "Strata also shows %r, after a NUL Windows' own "
                           "report stops at" % line.split("\x00", 1)[1])

    h = truth["helpers"]
    for role in ("parent", "child"):
        pid = h[role]["pid"]
        s = listed.get(pid)
        if not c("helpers", "%s PID %d listed" % (role, pid), s is not None):
            continue
        env = memmod.process_environment(img, ident, layout, s)
        got = dict(env.get("variables") or [])
        for name, value in h[role]["environment"].items():
            c("helpers", "%s environment %s" % (role, name),
              got.get(name) == value, repr(got.get(name)))
        mods = memmod.process_dlls(img, ident, layout, s).get("dlls") or []
        have = {(int(m["base"], 16) if isinstance(m["base"], str)
                 else m["base"], (m.get("name") or "").lower())
                for m in mods if m.get("base") is not None}
        for m in truth["modules"][role]:
            c("modules", "%s %s at %s" % (role, m["name"], m["base"]),
              (int(m["base"], 16), m["name"].lower()) in have)
    child = listed.get(h["child"]["pid"])
    if child is not None:
        hs = memhandle.process_handles(img, ident, layout, child)
        tail = h["child"]["open_file"].split(":", 1)[-1].lower()
        c("handles", "child holds %s open" % h["child"]["open_file"],
          any(x["type"] == "File" and (x.get("name") or "").lower()
              .endswith(tail) for x in hs.get("handles", [])))
        regs = memvad.process_regions(img, ident, layout, child)
        rwx = int(h["child"]["rwx_region"], 16)
        reg = next((g for g in regs["regions"]
                    if int(g["start"], 16) == rwx), None)
        if c("regions", "child RWX region at 0x%X" % rwx, reg is not None):
            c("regions", "its protection", reg["protection"] ==
              "PAGE_EXECUTE_READWRITE", reg["protection"])
            c("regions", "flagged as possible injected code",
              any(int(g["start"], 16) == rwx for g in regs["suspicious"]))
        paging = memvirt.Paging(img, int(child["dtb"], 16), ident["mode"])
        data = paging.read_present(rwx, 64)
        c("regions", "known pattern in the RWX region", data is not None
          and data == h["child"]["rwx_pattern"].encode("ascii"),
          "not in memory" if data is None else repr(data[:32]))
        rw = int(h["child"]["rw_region"], 16)
        want = h["child"]["rw_string_utf16"].encode("utf-16-le")
        data = paging.read_present(rw, len(want))
        c("regions", "marker string in the RW region", data == want,
          "not in memory" if data is None else repr(data))

    check_files(c, img, ident, layout, truth,
                [p for p in r["processes"] if p["on_list"]])

    reg = truth["registry"]
    hl = memreg.hive_list(img, ident, layout)
    sid = reg["user_sid"].lower()
    users = [x for x in hl["hives"] if x.get("name") and
             "ntuser.dat" in x["name"].lower() and sid in x["name"].lower()]
    if not users:
        users = [x for x in hl["hives"] if x.get("name") and
                 "ntuser.dat" in x["name"].lower()]
    found = None
    for x in users:
        out = memreg.read_hive(img, ident, layout, x["cmhive"])
        hive = registry.Hive(out["data"], x["cmhive"],
                             root_offset=out["root_cell"],
                             root_source=out.get("root_source"),
                             missing=out["missing"], volatile=out["volatile"],
                             volatile_missing=out["volatile_missing"])
        if not hive.valid:
            continue
        key = hive.open_path("Software\\StrataKnown\\" + M)
        if key:
            found = {v["name"]: v for v in hive.values(key)}
            break
    if c("registry", reg["key"], found is not None):
        vals = reg["values"]
        c("registry", "KnownString", (found.get("KnownString") or {})
          .get("value") == vals["KnownString"])
        c("registry", "KnownDword", (found.get("KnownDword") or {})
          .get("value") == vals["KnownDword"])
        got = (found.get("KnownBinary") or {}).get("value")
        if isinstance(got, (bytes, bytearray)):
            got = bytes(got).hex()
        elif isinstance(got, str):      # shown as hex bytes, "4F 58 ..."
            got = got.replace(" ", "").lower()
        c("registry", "KnownBinary", got == vals["KnownBinary"], repr(got))

    net = memnet.connections(img, ident, layout)
    if net.get("unavailable") or not net.get("connections"):
        c.note("network", "connections", net.get("unavailable") or
               "no table for this tcpip.sys build")
    else:
        rows = net["connections"]
        port = h["tcp"]["listen_port"]

        def has(proto, pid, **kw):
            return any(x["protocol"].startswith(proto) and x["pid"] == pid
                       and all(x.get(k) == v for k, v in kw.items())
                       for x in rows)
        c("network", "listener 127.0.0.1:%d by the parent" % port,
          has("TCP", h["parent"]["pid"], local_port=port,
              state="LISTENING"))
        conn = dict(remote_port=port,
                    local_port=h["tcp"]["child_local_port"])
        listed_conn = any(
            x["pid"] == h["child"]["pid"] and x.get("remote_port") == port
            for x in truth["network_before"] + truth["network_after"])
        if not listed_conn and has("TCP", h["child"]["pid"], **conn):
            # Windows' own report lists no connection from the child, so
            # it had closed before the record was taken; Strata finds it
            # in the state it ended in.
            c.note("network", "child's connection to it", "closed before "
                   "Windows' record was taken (the record lists none); "
                   "Strata finds it, state %s" % ", ".join(sorted(
                       {str(x.get("state")) for x in rows
                        if x["pid"] == h["child"]["pid"]
                        and x.get("remote_port") == port})))
        else:
            c("network", "child's connection to it",
              has("TCP", h["child"]["pid"], state="ESTABLISHED", **conn))
        c("network", "UDP %d by the child" % h["udp_port"],
          has("UDP", h["child"]["pid"], local_port=h["udp_port"]))
        check_network(c, rows, truth, later)
    return truth, c, k["symbol_key"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sample", required=True)
    ap.add_argument("--image", help="the memory image to check, if not "
                    "the sample's memory.mem (e.g. its hiberfil.sys)")
    ap.add_argument("--results")
    args = ap.parse_args(argv)
    truth, c, key = check_sample(args.sample, args.image)
    ok = sum(1 for r in c.rows if r[2])
    print("%s (%s, marker %s): %d checks agree, %d differ, %d noted" % (
        truth["os"]["caption"], key, truth["marker"], ok, len(c.failed),
        sum(1 for r in c.rows if r[2] is None)))
    for area, item, good, detail in c.rows:
        if not good:
            print("  %s %s: %s %s" % ("NOTED" if good is None else "DIFF",
                                      area, item, detail))
    if args.results:
        write_results(args.results, truth, c, key)
    return 1 if c.failed else 0


def write_results(path, truth, c, key):
    o = truth["os"]
    lines = [
        "# Known-state check results", "",
        "Generated by `tests/crosscheck_knownstate.py`: what Strata reads "
        "from a memory image against what the machine itself reported "
        "when it was captured (`tests/knownstate/capture.ps1`).", "",
        "Sample: %s, version %s (build %s, %s), kernel `%s`, marker `%s`, "
        "captured %s to %s with %s." % (
            o["caption"], o["version"], o["build"], o["architecture"], key,
            truth["marker"], truth["capture"]["started"],
            truth["capture"]["finished"], truth["capture"]["tool"]), ""]
    if getattr(c, "image", "memory.mem") != "memory.mem":
        lines += [
            "Image read: `%s`, which the machine wrote when it hibernated "
            "just after Windows' record was taken, with its page files "
            "beside it. A process that ended in between is noted, not "
            "counted." % c.image, ""]
    lines += [
        "| Area | Agree | Differ | Noted, not counted |", "|---|---|---|---|"]
    areas = []
    for r in c.rows:
        if r[0] not in areas:
            areas.append(r[0])
    for a in areas:
        rs = [r for r in c.rows if r[0] == a]
        lines.append("| %s | %d | %d | %d |" % (
            a, sum(1 for r in rs if r[2]), sum(1 for r in rs if r[2] is False),
            sum(1 for r in rs if r[2] is None)))
    bad = [r for r in c.rows if not r[2]]
    if bad:
        lines += ["", "## Differences, and what is noted but not counted",
                  ""]
        lines += ["- %s: %s %s: %s" % ("noted" if r[2] is None
                                       else "DIFFERS", r[0], r[1], r[3])
                  for r in bad]
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
