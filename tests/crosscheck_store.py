"""Self-check of Strata's compressed store reader (engine/memstore.py),
and of how it decodes Windows 10 page file entries (engine/memvirt.py
PageFiles), on the public memory images tests/crosscheck_memory.py pins.

No reference tool reads Windows' compressed store offline from the same
images, so this is a consistency check, not a comparison: every user page
whose entry names the store is read through the store, and the run fails
when

- an image whose kernel build is in engine/storetables.json gives no
  store, or reads no page;
- a page is not read for a reason other than "not in the store's index"
  or "compressed data itself not in memory" (a store owned by another
  process, another algorithm, an unreadable record or region, or data
  that does not decompress to exactly 4096 bytes all point at a wrong
  offset);
- the counts differ from the ones pinned in EXPECTED (a change in what is
  read, either way, needs a look before the pin moves);
- on a build that sets the kernel's invalid-entry mask in entries for
  pages not in memory, a page file entry decodes to a page past the end
  of that page file as the kernel itself records its size (the page
  files are not public, so their contents cannot be checked).

    python tests/crosscheck_store.py --images DIR [--results FILE]
"""

import argparse
import os
import struct
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memproc, memstore, memvirt  # noqa: E402
import crosscheck_memory  # noqa: E402
import crosscheck_processes as cp  # noqa: E402

ALLOWED = {"key", "resident"}
USER_TOP = 1 << 47     # x64 user addresses (the only mode in the table)
# Pages in the store, then read / not read by reason, per image.
EXPECTED = {
    "win-10_19041-2025_03.dmp": {
        "store_pages": 128214, "read": 73607,
        "not_read": {"key": 111, "resident": 54496},
        "pagefile_pages": {0: 60289, 1: 444}},
}


class _Sized:
    """Stands in for a page file of the size the kernel records: the
    entries are decoded and counted, the (zero) bytes are not checked."""

    def __init__(self, pages):
        self.size = pages * memvirt.PAGE

    def read_at(self, offset, n):
        return bytes(n)


def pagefile_sizes(img, ident, layout):
    """{page file number: size in pages} for the real page files, as the
    kernel records them (MiSystemPartition's visible partition)."""
    types = layout["types"]
    f = types["_MMPAGING_FILE"]["fields"]
    k = memvirt.Paging(img, int(ident["dtb"], 16), ident["mode"])
    at = ident["kernel"]["base"] + layout["symbols"]["MiSystemPartition"] \
        + types["_MI_PARTITION"]["fields"]["Vp"]["offset"] \
        + types["_MI_VISIBLE_PARTITION"]["fields"]["PagingFile"]["offset"]
    raw = k.read_present(at, 16 * 8)
    out = {}
    for i in range(16):
        p = struct.unpack_from("<Q", raw, i * 8)[0]
        if not p:
            continue
        word = struct.unpack("<I", k.read_present(
            p + f["PageFileNumber"]["offset"], 4))[0]
        if (word >> f["VirtualStorePagefile"]["bits"][0]) & 1:
            continue
        num = (word >> f["PageFileNumber"]["bits"][0]) & \
            ((1 << f["PageFileNumber"]["bits"][1]) - 1)
        # 64 bits on Windows 10, 32 on Windows 11 24H2.
        size = f["Size"].get("size", 8)
        out[num] = struct.unpack("<Q" if size == 8 else "<I", k.read_present(
            p + f["Size"]["offset"], size))[0]
    return out


def check(path):
    img = ewf.open_image(path)
    try:
        ident = memvirt.identify(img)
        if ident.get("os") != "Windows" or not ident.get("kernel"):
            return None
        key = ident["kernel"]["symbol_key"]
        layout = kernelsyms.lookup(ident["kernel"])
        procs = memproc.active_processes(img, ident, layout)["processes"]
        store = memstore.Store(img, ident, layout, procs)
        row = {"kernel": ident["kernel"], "key": key,
               "why_not": store.why_not, "store_pages": 0, "read": 0,
               "not_read": Counter()}
        if store.why_not:
            return row
        memstore.attach(img, store)
        mask = memvirt.invalid_pte_mask(img, ident, layout)
        sizes = pagefile_sizes(img, ident, layout)
        pf = memvirt.PageFiles({n: _Sized(sz) for n, sz in sizes.items()},
                               layout, mask)
        row["pagefile_pages"] = Counter()
        row["pagefile_sizes"] = sizes
        row["past_end"] = 0
        for p in procs:
            pg = memvirt.Paging(img, int(p["dtb"], 16), ident["mode"],
                                pagefiles=pf)
            for va, where, n, state in pg.walk(0, USER_TOP):
                if state == "pagefile":
                    # Runs of pages next to each other come as one.
                    row["pagefile_pages"][where[1]] += n // memvirt.PAGE
                    if (where[2] + n - 1) // memvirt.PAGE >= \
                            sizes[where[1]]:
                        row["past_end"] += 1
                    continue
                if state != "compressed":
                    continue
                row["store_pages"] += 1
                reason, _ = store._read(where[1])
                if reason:
                    row["not_read"][reason] += 1
                else:
                    row["read"] += 1
        row["summary"] = store.summary()
        return row
    finally:
        img.close()


def judge(name, row):
    if row is None:
        return []
    bad = []
    in_table = row.get("key") in memstore.load_table().get("builds", {})
    if row["why_not"]:
        if in_table:
            bad.append("store not read: %s" % row["why_not"])
        return bad
    if not row["read"]:
        bad.append("no page read from the store")
    for reason, n in sorted(row["not_read"].items()):
        if reason not in ALLOWED:
            bad.append("%d pages not read: %s" % (n, memstore.REASONS[reason]))
    want = EXPECTED.get(name)
    got = {"store_pages": row["store_pages"], "read": row["read"],
           "not_read": dict(row["not_read"]),
           "pagefile_pages": dict(row["pagefile_pages"])}
    if row["past_end"]:
        bad.append("%d page file entries decode past the end of their "
                   "page file" % row["past_end"])
    if want is not None and got != want:
        bad.append("counts %r differ from the pinned %r" % (got, want))
    if want is None:
        bad.append("store read but no counts pinned for this image")
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--images", required=True)
    ap.add_argument("--results")
    args = ap.parse_args(argv)
    failed = False
    rows = []
    for name, digest in crosscheck_memory.PUBLIC.items():
        path = os.path.join(args.images, name)
        if not os.path.exists(path):
            print("%s: not present, skipped" % name)
            continue
        if cp.sha256(path) != digest:
            print("%s: SHA-256 differs from the pinned value, skipped" % name)
            failed = True
            continue
        t = time.time()
        try:
            row = check(path)
            bad = judge(name, row)
        except Exception as exc:    # recorded in the results, then failed
            row, bad = {}, ["could not be checked: %s: %s"
                            % (type(exc).__name__, exc)]
        if row is None:
            print("%s: not Windows, skipped" % name)
            continue
        failed |= bool(bad)
        row.update(image=name, problems=bad, seconds=time.time() - t)
        rows.append(row)
        if row.get("why_not"):
            print("%s: store not read: %s" % (name, row["why_not"]))
        else:
            print("%s: %d store pages, %d read, not read %s; page file "
                  "pages %s, sizes %s (%.0f s)" % (
                      name, row.get("store_pages", 0), row.get("read", 0),
                      dict(row.get("not_read", {})),
                      dict(row.get("pagefile_pages", {})),
                      row.get("pagefile_sizes"), row["seconds"]))
        for b in bad:
            print("  PROBLEM: " + b)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def write_results(path, rows):
    out = ["# Compressed store and page file entries self-check", "",
           "Generated by `tests/crosscheck_store.py` on the public memory "
           "images pinned in `tests/crosscheck_memory.py`. No reference "
           "tool reads Windows' compressed store offline, so this checks "
           "Strata against itself: every page must decompress to exactly "
           "4096 bytes from a store owned by MemCompression, and the "
           "counts must match the pinned ones. Page file entries (on "
           "builds that set the kernel's invalid-entry mask in them) must "
           "decode to pages inside their page file, as the kernel records "
           "its size; the page files themselves are not public.", "",
           "Label Strata shows with these pages: " + memstore.LABEL, "",
           "| Image | Store | Pages in the store | Read | Not read | "
           "Page file entries (pages / file size) | Problems |",
           "|---|---|---|---|---|---|---|"]
    for r in rows:
        if r.get("why_not"):
            store, nr = "not read: " + r["why_not"], "-"
        else:
            store = "page file %s" % r.get("summary", {}).get(
                "store_page_file", "-")
            nr = "; ".join("%d %s" % (n, memstore.REASONS[k]) for k, n in
                           sorted(r.get("not_read", {}).items())) or "0"
        pfs = "; ".join(
            "page file %d: %d / %d" % (n, c, r["pagefile_sizes"].get(n, 0))
            for n, c in sorted(r.get("pagefile_pages", {}).items())) or "-"
        out.append("| %s | %s | %d | %d | %s | %s | %s |" % (
            r["image"], store, r.get("store_pages", 0), r.get("read", 0),
            nr, pfs, "; ".join(r["problems"]) or "none"))
    out.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out))


if __name__ == "__main__":
    sys.exit(main())
