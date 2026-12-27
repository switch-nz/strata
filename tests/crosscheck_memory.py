"""Memory image containers, cross-checked: Strata's engine/memimage.py
against Volatility 3's physical layers on public memory images, on images
derived from them, and on deliberately damaged copies.

For every scenario both readers open the same file:

  * Strata, through engine.ewf.open_image(): open or refuse, the runs of
    physical memory it places, the SHA-256 of every captured byte in address
    order, 64 bytes either side of every run boundary, and its findings;
  * Volatility 3 (tests/crosscheck_memory_vol.py under STRATA_VOL_PYTHON):
    the layer its own stackers put on the file, and the same three things.

A row is a DISAGREEMENT when the two place memory differently (other runs,
other bytes in them, other bytes at an edge) on an image both accept, or
when Strata accepts damage silently (no refusal, no finding). Understood
disagreements are listed in KNOWN with their reason; a new one fails the
run (exit 1), and so does a KNOWN entry that no longer fires.

Public images (download, decompress, put in one folder, pass --images):

  volatility3-test-data v0.0.1 release (github.com/volatilityfoundation/
  volatility3-test-data/releases/tag/v0.0.1):
    win-10_19041-2025_03.dmp      gunzip; 64-bit bitmap crash dump
    win-xp-laptop-2005-06-25.img  gunzip; raw
    linux-sample-1.bin            gunzip; raw
  Digital Corpora, 2009-M57-Patents scenario (digitalcorpora.s3.amazonaws.com/
  corpora/scenarios/2009-m57-patents/ram/):
    jo-2009-12-11.winddramimage   unzip; 32-bit complete crash dump (XP)
    terry-2009-12-07.winddramimage  unzip; 32-bit complete crash dump (Vista)
  Digital Corpora, 2019 Narcos scenario (corpora/scenarios/2019-narcos/):
    narcos-1-2019-02-17.raw       the parts Narcos-Mem-1.001 to .003 joined;
                                  raw, from a Windows 10 PC with UEFI; its
                                  tool left out 0xC0000000 to 0xFFFFFFFF, so
                                  fetch_zip_member.py also writes a padded
                                  copy for Volatility
    narcos-2-2019-02-17.raw,      the same of two other PCs (builds 17134 and
    narcos-3-2019-02-17.raw       16299)

Their SHA-256 values are pinned in PUBLIC; a file that differs is reported
and skipped. Derived and damaged images are built from linux-sample-1.bin
into a private temporary directory (or from a synthetic pattern when that
image is absent), with tests/imagebuild_memory.py.

  python tests/crosscheck_memory.py --images DIR [--only GLOB] [--json OUT]

Reference: pip install volatility3 into any Python >= 3.8 and set
STRATA_VOL_PYTHON to it. Without it the run is skipped (exit 0)."""

import argparse
import collections
import fnmatch
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import ewf as ewf_engine                              # noqa: E402
import imagebuild_memory as build                                 # noqa: E402

PAGE = 0x1000
MiB = 1 << 20

PUBLIC = {
    "win-10_19041-2025_03.dmp":
        "ef92b50aa2ba2f830e3f816eb55ed8d15b0658fdfff0ab7af8adb68f2c8da460",
    "win-xp-laptop-2005-06-25.img":
        "c4aeeb1b461378eef796944884d1d60adaa99cbae4d035923c144b08deee1e6e",
    "linux-sample-1.bin":
        "8ce57b7c7b423173ce970fe8f51e7016c04ef1b4a5f73d5c5f1001d5c18780bc",
    "terry-2009-12-07.winddramimage":
        "41b1d9311ef9890acc4be5a91885cb984ff72171f041b4e276d1b2491053215b",
    "jo-2009-12-11.winddramimage":
        "e5f7c65339c2fef679b375f0175e9bb9c5c4bacbf452737de19e1629d93c58c9",
    "narcos-1-2019-02-17.raw":
        "ff056b73ceca017128789940066dc492fb623906d4a040965cba44f021d40694",
    "narcos-2-2019-02-17.raw":
        "bf88389a70a952a29cdac04766eb2fe2474fa08006b11b34b1fdf99a50cdd972",
    "narcos-3-2019-02-17.raw":
        "c39e1043e55b170bd0eb8b7906d3fcaa7e485c7cb8609458f0ebf355994a1188",
}

# scenario -> why the readers differ there. Each must still fire.
KNOWN = {}


# --- the two readers ----------------------------------------------------------

def strata_read(path):
    try:
        img = ewf_engine.open_image(path)
    except ewf_engine.UnsupportedContainer as exc:
        return {"refused": str(exc)}
    try:
        if not getattr(img, "memory", False):
            return {"refused": "opened as %s, not memory"
                    % img.info().get("format")}
        info = img.info()
        segments = [[p, n] for p, _, n in img.runs]
        h = hashlib.sha256()
        total = 0
        for start, length in segments:
            pos = start
            while pos < start + length:
                n = min(1 << 22, start + length - pos)
                d = img.read_at(pos, n)
                h.update(d)
                total += len(d)
                pos += n
        edges = hashlib.sha256()
        top = segments[-1][0] + segments[-1][1] if segments else 0
        for start, length in segments:
            for at in (start, start + length):
                lo, hi = max(0, at - 64), min(top, at + 64)
                edges.update(img.read_at(lo, hi - lo))
        return {"format": info["format"], "segments": segments,
                "address_space": img.size,
                "mapped_sha256": h.hexdigest(), "mapped_bytes": total,
                "edges_sha256": edges.hexdigest(),
                "details": info["memory"]["details"],
                "findings": info["findings"]}
    finally:
        img.close()


def for_reference(path):
    """The image as the reference gets it: beside one whose capture tool
    left out a range of addresses, a copy that has zeros there
    (fetch_zip_member.py)."""
    return path + ".padded" if os.path.exists(path + ".padded") else path


def as_padded(s, v):
    """Volatility's account of the copy with zeros in the gap, as it would
    be of the image itself: the gap is not a run there."""
    if "refused" in s or "refused" in v or len(v["segments"]) != 1 or \
            v["segments"][0] != [0, s["address_space"]]:
        return v
    return dict(v, segments=s["segments"],
                mapped_sha256=s["mapped_sha256"]
                if v["mapped_sha256"] == s["padded_sha256"] else "differs",
                edges_sha256=s["edges_sha256"])


def vol_read(python, path):
    try:
        r = subprocess.run([python, "-I", os.path.join(
            HERE, "crosscheck_memory_vol.py"), path],
            capture_output=True, text=True, timeout=3600)
    except subprocess.TimeoutExpired:
        return {"refused": "timed out"}
    if r.returncode:
        tail = (r.stderr.strip().splitlines() or ["exit %d" % r.returncode])
        return {"refused": "crashed: " + tail[-1][:300]}
    return json.loads(r.stdout)


# --- judging -------------------------------------------------------------------

def judge(name, s, v, damaged):
    """(code, note). AGREE, AGREE-REFUSED, FLAGGED (damage reported, the
    readers may differ), DISAGREE, SILENT (damage accepted without a word)."""
    s_open = "refused" not in s
    if damaged:
        if not s_open:
            return "FLAGGED", "Strata refused: " + s["refused"]
        if s.get("findings"):
            return "FLAGGED", "Strata opened with %d finding(s)" % len(
                s["findings"])
        return "SILENT", "damaged image opened without a finding"
    if not s_open and "refused" in v:
        return "AGREE-REFUSED", ""
    if not s_open:
        return "DISAGREE", "Strata refused, Volatility read %s" % v.get(
            "layer")
    if "refused" in v:
        return "DISAGREE", "Volatility refused: " + v["refused"]
    diffs = []
    if [list(x) for x in v["segments"]] != s["segments"]:
        diffs.append("runs differ (%d vs %d)" % (len(s["segments"]),
                                                  len(v["segments"])))
    if v["mapped_sha256"] != s["mapped_sha256"]:
        diffs.append("captured bytes differ")
    if v["edges_sha256"] != s["edges_sha256"]:
        diffs.append("bytes at run edges differ")
    if v.get("dtb") and v["dtb"] != s["details"].get(
            "directory_table_base"):
        diffs.append("DTB %s vs %s" % (s["details"].get(
            "directory_table_base"), v["dtb"]))
    return ("DISAGREE", "; ".join(diffs)) if diffs else ("AGREE", "")


# --- virtual memory and the kernel -----------------------------------------

def random_mapped(paging, rng, count):
    """`count` virtual addresses, each found by descending from the top
    table through randomly chosen entries that point somewhere (valid or in
    transition), so large pages, transition entries and every level are
    sampled in proportion to how the tables branch, not to address order."""
    from engine import memvirt
    lo, hi = memvirt.kernel_range(paging.mode)
    out = []
    tries = 0
    while len(out) < count and tries < count * 20:
        tries += 1
        base, prefix = paging.top, 0
        for depth, (shift, bits, large_ok) in enumerate(paging.levels):
            table = paging._table(base)
            if table is None:
                break
            first = max(0, (lo - prefix) >> shift) if lo > prefix else 0
            last = min((1 << bits) - 1, ((hi - 1) - prefix) >> shift)
            n = len(table) // paging.width
            entries = struct.unpack("<%d%s" % (n, paging.fmt[1]), table)
            live = [i for i in range(first, last + 1)
                    if paging._next(entries[i])]
            if not live:
                break
            i = rng.choice(live)
            prefix += i << shift
            e = entries[i]
            final = depth == len(paging.levels) - 1
            if final or (large_ok and e & 1 and e & 0x80):
                out.append(paging.canonical(
                    prefix + rng.randrange(0, 1 << shift, PAGE)))
                break
            base = paging._next(e)[0]
    return out


def through_uniform_table(paging, va):
    """True when translating `va` passes through a table whose entries are
    all the same value. Windows 10 and later map unused stretches of kernel
    space that way; Volatility treats such a table as absent (a scanning
    shortcut its intel.py documents), while the processor, and Strata,
    follow it."""
    base = paging.top
    for depth, (shift, bits, large_ok) in enumerate(paging.levels):
        table = paging._table(base)
        if table is None:
            return False
        if table == table[:paging.width] * (len(table) // paging.width):
            return True
        index = (va >> shift) & ((1 << bits) - 1)
        e = struct.unpack_from(paging.fmt, table, index * paging.width)[0]
        nxt = paging._next(e)
        if nxt is None or depth == len(paging.levels) - 1 or \
                (large_ok and e & 1 and e & 0x80):
            return False
        base = nxt[0]
    return False


def through_transition_bit7(paging, va):
    """True when translating `va` passes, above the last level, through an
    entry in transition with bit 7 set. In a valid entry bit 7 is the
    large-page bit; in a transition entry it is part of the protection
    field (MM_READWRITE is 4 there, which sets it), so the entry still
    points at a page table. Volatility reads it as a large page."""
    base = paging.top
    last = len(paging.levels) - 1
    for depth, (shift, bits, large_ok) in enumerate(paging.levels):
        table = paging._table(base)
        if table is None:
            return False
        index = (va >> shift) & ((1 << bits) - 1)
        e = struct.unpack_from(paging.fmt, table, index * paging.width)[0]
        nxt = paging._next(e)
        if nxt is None or depth == last:
            return False
        if large_ok and not e & 1 and e & 0x80:
            return True
        if large_ok and e & 1 and e & 0x80:
            return False
        base = nxt[0]
    return False


def virtual_check(name, path, python, rng, extra_vas=()):
    """Strata's identification (page table base, kernel) against what
    Volatility's own automagic settles on, and the translation of kernel
    addresses through the page table base Strata chose, read by both."""
    from engine import memvirt
    img = ewf_engine.open_image(path)
    try:
        ident = memvirt.identify(img)
        row = {"strata": {k: ident.get(k) for k in
                          ("os", "mode", "dtb", "dtb_source",
                           "windows_version", "findings")}}
        kernel = ident.get("kernel")
        if kernel:
            row["strata"]["kernel"] = {
                "base": "0x%X" % kernel["base"], "pdb": kernel["pdb"],
                "guid": kernel["guid"], "age": kernel["age"]}
        if ident.get("os") != "Windows" or not kernel:
            return row
        paging = memvirt.Paging(img, int(ident["dtb"], 16), ident["mode"])
        vas = [kernel["base"] + i for i in range(
            0, kernel["size_of_image"], PAGE)]
        vas.append(memvirt.KUSER[ident["mode"]])
        vas += [paging.canonical(va) for va in extra_vas]
        vas += random_mapped(paging, rng, 3000)
        lo, hi = memvirt.kernel_range(ident["mode"])
        vas += [paging.canonical(rng.randrange(lo, hi) & ~0xFFF)
                for _ in range(2000)]
        mine = []
        states = collections.Counter()
        for va in vas:
            try:
                pa, _, state = paging.translate(va)
                mine.append("0x%X" % pa)
                states[state] += 1
            except memvirt.Unavailable:
                mine.append("unavailable")
        row["strata"]["sampled"] = len(vas)
        row["strata"]["states"] = dict(states)
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False) as fh:
            fh.write("\n".join("%X" % (va & 0xFFFFFFFFFFFFFFFF)
                               for va in vas))
            listing = fh.name
        try:
            r = subprocess.run([python, "-I", os.path.join(
                HERE, "crosscheck_memory_vol.py"), for_reference(path), "--virtual",
                listing, ident["dtb"], ident["mode"]],
                capture_output=True, text=True, timeout=7200)
        finally:
            os.unlink(listing)
        if r.returncode:
            row["volatility"] = {"refused": (r.stderr.strip().splitlines()
                                             or ["?"])[-1][:300]}
            return row
        v = json.loads(r.stdout)
        theirs = v.pop("translations", [])
        row["volatility"] = v
        diff, uniform, trans_ps = [], 0, 0
        for va, a, b in zip(vas, mine, theirs):
            if a == b:
                continue
            if b == "unavailable" and through_uniform_table(paging, va):
                uniform += 1
                continue
            if through_transition_bit7(paging, va):
                trans_ps += 1
                continue
            diff.append((hex(va), a, b))
        row["translation_disagreements"] = len(diff)
        row["translation_examples"] = diff[:12]
        row["uniform_table_skips"] = uniform
        row["transition_bit7"] = trans_ps
        return row
    finally:
        img.close()


def judge_virtual(row):
    s, v = row["strata"], row.get("volatility")
    if s.get("os") != "Windows":
        return "NOT-WINDOWS", s.get("os") or "unidentified"
    if not v or "refused" in v:
        return "DISAGREE", "Volatility: %s" % (v or {}).get("refused")
    diffs = []
    vk, sk = v.get("kernel") or {}, s.get("kernel") or {}
    for k in ("base", "pdb", "guid", "age"):
        if str(vk.get(k)).lower() != str(sk.get(k)).lower():
            diffs.append("kernel %s %s vs %s" % (k, sk.get(k), vk.get(k)))
    if row.get("translation_disagreements"):
        diffs.append("%d of %d translations differ" % (
            row["translation_disagreements"], s["sampled"]))
    if diffs:
        return "DISAGREE", "; ".join(diffs)
    note = "kernel %s/%s%X; %d translations agree (%s)" % (
        sk["pdb"], sk["guid"], sk["age"],
        s["sampled"] - row.get("uniform_table_skips", 0) -
        row.get("transition_bit7", 0),
        ", ".join("%s %d" % kv for kv in sorted(s["states"].items())))
    if row.get("transition_bit7"):
        note += "; %d resolve through a page table in transition, which " \
                "Volatility reads as a large page" % row["transition_bit7"]
        code = "KNOWN"
    else:
        code = "AGREE"
    if row.get("uniform_table_skips"):
        note += "; %d more resolve through a uniform table Volatility " \
                "skips by design" % row["uniform_table_skips"]
    return code, note


# --- scenarios -------------------------------------------------------------------

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 22), b""):
            h.update(block)
    return h.hexdigest()


def sha256_space(path):
    """Of the whole address space as Strata reads it, gaps as zeros."""
    img, h = ewf_engine.open_image(path), hashlib.sha256()
    try:
        for at in range(0, img.size, 1 << 22):
            h.update(img.read_at(at, 1 << 22))
    finally:
        img.close()
    return h.hexdigest()


def source_memory(images):
    """read(address, n) over linux-sample-1.bin, or over a synthetic
    pattern (every 8 bytes its own address) when that image is absent."""
    path = os.path.join(images or "", "linux-sample-1.bin")
    if images and os.path.exists(path):
        size = os.path.getsize(path)
        fh = open(path, "rb")

        def read(at, n):
            fh.seek(at)
            return fh.read(n).ljust(n, b"\0")
        return read, size, "linux-sample-1.bin"
    size = 64 * MiB

    def read(at, n):
        first = at - at % 8
        words = b"".join(struct.pack("<Q", a) for a in
                         range(first, at + n + 8, 8))
        return words[at - first:at - first + n]
    return read, size, "synthetic pattern"


def derived(tmp, read, size):
    """(name, path, damaged) for every image built from `read`."""
    low = (0, 0x9F000)
    high = (0x100000, size - 0x100000 - 0x200000)
    sparse = [(a, 0x100000) for a in range(0x200000, size - 0x400000,
                                            0x300000)]
    out = []

    def add(name, damaged, fn, *a, **kw):
        path = os.path.join(tmp, name)
        fn(path, read, *a, **kw)
        out.append((name, path, damaged))

    add("lime-e820.lime", False, build.write_lime, [low, high])
    add("lime-sparse.lime", False, build.write_lime, sparse)
    add("complete64.dmp", False, build.write_complete_dump,
        [(0x1000, 0x9E000), high], wide=True)
    add("complete32.dmp", False, build.write_complete_dump,
        [(0x1000, 0x9E000), high], wide=False)
    bits = size // PAGE
    add("bitmap64-full.dmp", False, build.write_bitmap_dump, sparse, bits,
        wide=True)
    add("bitmap32-kernel.dmp", False, build.write_bitmap_dump, sparse, bits,
        wide=False, kernel=True)
    # Pages scattered so most bitmap bytes are neither empty nor full.
    scattered = [(a, PAGE) for a in range(0, 8 * MiB, 3 * PAGE)] + \
        [(8 * MiB + a, 2 * PAGE) for a in range(0, 4 * MiB, 7 * PAGE)]
    add("bitmap64-scattered.dmp", False, build.write_bitmap_dump, scattered,
        bits, wide=True)
    add("bitmap64-oddbits.dmp", False, build.write_bitmap_dump,
        [(0x1000, 0x5000)], 23, wide=True)
    add("bitmap64-trailing.dmp", False, build.write_bitmap_dump, sparse,
        bits, wide=True, trailing=b"\xAB" * 5000)
    # Damaged copies.
    add("complete64-truncated.dmp", True, build.write_complete_dump,
        [(0x1000, 0x9E000), (0x100000, 16 * MiB)], wide=True,
        truncate=0x2000 + 0x9E000 + 8 * MiB + 100)
    add("bitmap64-truncated.dmp", True, build.write_bitmap_dump, sparse[:8],
        bits, wide=True, truncate=0x4000 + 3 * MiB)
    add("bitmap64-pagecount.dmp", True, build.write_bitmap_dump, sparse[:8],
        bits, wide=True, pages=5)
    add("complete32-pagecount.dmp", True, build.write_complete_dump,
        [(0x1000, 0x9E000)], wide=False, pages=7)
    add("lime-overlap.lime", True, build.write_lime,
        [(0, 2 * MiB), (MiB, 2 * MiB)])
    add("lime-trailing.lime", True, build.write_lime, [(0, 2 * MiB)],
        trailing=b"not a header, just bytes" * 10)
    add("lime-version2.lime", True, build.write_lime, [(0, MiB)], version=2)
    path = os.path.join(tmp, "kernel-type2.dmp")
    build.write_complete_dump(path, read, [(0x1000, 0x9E000)], wide=True)
    with open(path, "r+b") as fh:
        fh.seek(0xF98)
        fh.write(struct.pack("<I", 2))
    out.append(("kernel-type2.dmp", path, True))
    path = os.path.join(tmp, "complete64-runs-overflow.dmp")
    build.write_complete_dump(path, read, [(0x1000, 0x9E000)], wide=True)
    with open(path, "r+b") as fh:
        fh.seek(0x88)
        fh.write(struct.pack("<I", 4000))
    out.append(("complete64-runs-overflow.dmp", path, True))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--images", help="folder holding the public images")
    ap.add_argument("--only", help="glob over scenario names")
    ap.add_argument("--json", help="write every result here")
    ap.add_argument("-v", action="store_true")
    ap.add_argument("--skip-virtual", action="store_true",
                    help="containers only")
    a = ap.parse_args()
    python = os.environ.get("STRATA_VOL_PYTHON")
    if not python:
        print("STRATA_VOL_PYTHON is not set; skipped.")
        return 0
    tmp = tempfile.mkdtemp(prefix="strata-memxc-")
    rows, failed = [], False
    try:
        scenarios = []
        for name, digest in PUBLIC.items():
            path = os.path.join(a.images or "", name)
            if not (a.images and os.path.exists(path)):
                print("absent: %s" % name)
                continue
            if a.only and not fnmatch.fnmatch(name, a.only):
                continue
            got = sha256_file(path)
            if got != digest:
                print("SHA-256 of %s is %s, not the pinned %s; skipped."
                      % (name, got, digest))
                failed = True
                continue
            scenarios.append((name, path, False))
        read, size, source = source_memory(a.images)
        print("derived images built from %s" % source)
        scenarios += [s for s in derived(tmp, read, size)
                      if not a.only or fnmatch.fnmatch(s[0], a.only)]
        for name, path, damaged in scenarios:
            s = strata_read(path)
            v = vol_read(python, for_reference(path))
            if for_reference(path) != path:
                s["padded_sha256"] = sha256_space(path)
                v = as_padded(s, v)
            code, note = judge(name, s, v, damaged)
            if name in KNOWN and code == "DISAGREE":
                code, note = "KNOWN", KNOWN[name]
            elif name in KNOWN:
                code, note = "STALE", "listed in KNOWN but now " + code
            if code in ("DISAGREE", "SILENT", "STALE"):
                failed = True
            rows.append({"scenario": name, "damaged": damaged,
                         "code": code, "note": note,
                         "strata": s, "volatility": v})
            print("%-30s %-13s %s" % (name, code, note))
            if a.v:
                print("   strata:", json.dumps(
                    {k: s.get(k) for k in ("format", "refused",
                                           "mapped_bytes", "findings")}))
                print("   volatility:", json.dumps(
                    {k: v.get(k) for k in ("layer", "refused",
                                           "mapped_bytes", "errors")}))
        if not a.skip_virtual:
            print("virtual memory and kernel identification:")
            rng = random.Random(64)
            for name in PUBLIC:
                path = os.path.join(a.images or "", name)
                if not (a.images and os.path.exists(path)) or \
                        (a.only and not fnmatch.fnmatch(name, a.only)):
                    continue
                row = virtual_check(name, path, python, rng)
                code, note = judge_virtual(row)
                key = "virtual:" + name
                if key in KNOWN and code == "DISAGREE":
                    code, note = "KNOWN", KNOWN[key]
                elif key in KNOWN:
                    code, note = "STALE", "listed in KNOWN but now " + code
                if code in ("DISAGREE", "STALE"):
                    failed = True
                row.update(scenario=key, code=code, note=note)
                rows.append(row)
                print("%-30s %-13s %s" % (name, code, note))
                if a.v:
                    print("   ", json.dumps(row)[:2000])
            # Page tables built entry by entry (tests/imagebuild_memory.py):
            # every mode, large pages, transition pages and page tables,
            # and each kind of entry that holds no page.
            for mode in ("x64", "pae", "x86"):
                name = "paged-%s.lime" % mode
                if a.only and not fnmatch.fnmatch(name, a.only):
                    continue
                paged, _, _ = build.windows_like(mode)
                path = os.path.join(tmp, name)
                build.write_lime(path, bytes(paged.mem),
                                 [(0, len(paged.mem))])
                row = virtual_check(name, path, python, rng,
                                    sorted(paged.expect))
                code, note = judge_virtual(row)
                key = "virtual:" + name
                if key in KNOWN and code == "DISAGREE":
                    code, note = "KNOWN", KNOWN[key]
                elif key in KNOWN:
                    code, note = "STALE", "listed in KNOWN but now " + code
                if code in ("DISAGREE", "STALE"):
                    failed = True
                row.update(scenario=key, code=code, note=note)
                rows.append(row)
                print("%-30s %-13s %s" % (name, code, note))
                if a.v:
                    print("   ", json.dumps(row)[:2500])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(rows, fh, indent=1)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
