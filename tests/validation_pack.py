#!/usr/bin/env python3
"""Write the test-data appendix of an examiner validation pack.

The validation pack for each release (docs/validation/) lists every test
image and artefact file the cross-checks read, with the hash it is checked
against before use, so an examiner can obtain the same files and re-run the
same checks. This script writes that list from the cross-check manifests,
so the pack cannot drift from what the harness actually reads:

    python3 tests/validation_pack.py > docs/validation/0.10.0-test-data.md
    python3 tests/validation_pack.py --check docs/validation/0.10.0-test-data.md

--check exits 1 if the file differs from what the manifests give now.
Standard library only; nothing is downloaded.
"""

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

PUBLIC = os.path.join(HERE, "crosscheck_public.json")
CARVE = os.path.join(HERE, "crosscheck_carve.json")
ARTEFACTS = os.path.join(HERE, "crosscheck_artefacts.json")
BASELINES = [
    os.path.join(HERE, "crosscheck_baseline.json"),
    os.path.join(HERE, "crosscheck_public_baseline.json"),
    os.path.join(HERE, "crosscheck_carve_baseline.json"),
    os.path.join(HERE, "crosscheck_artefacts_baseline.json"),
]


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 16), b""):
            h.update(block)
    return h.hexdigest()


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def _size(n):
    if n is None:
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1000.0
    return ""


def _secret(unlock):
    parts = []
    for u in unlock or []:
        kind = u.get("kind")
        if kind == "clear":
            parts.append("none (clear key)")
        elif kind == "bek":
            parts.append("key file `%s` (sha256 `%s`)" % (
                u["bek"]["url"].rsplit("/", 1)[-1], u["bek"]["sha256"]))
        elif "secret_hex" in u:
            parts.append("%s, hex `%s`" % (kind, u["secret_hex"]))
        else:
            parts.append("%s `%s`" % (kind, u.get("secret", "")))
    return "; ".join(parts)


def _image_rows(images):
    rows = []
    for img in images:
        flags = []
        if img.get("large"):
            flags.append("large")
        if img.get("slow"):
            flags.append("slow")
        files = ["[%s](%s)<br>sha256 `%s`" % (
            img["url"].rsplit("/", 1)[-1], img["url"], img["sha256"])]
        for seg in img.get("segments", []):
            files.append("[%s](%s)<br>sha256 `%s`" % (
                seg["url"].rsplit("/", 1)[-1], seg["url"], seg["sha256"]))
        if img.get("member"):
            files.append("zip member `%s`<br>sha256 `%s`" % (
                img["member"], img["member_sha256"]))
        elif img.get("gzip") and img.get("member_sha256"):
            files.append("decompressed<br>sha256 `%s`" % img["member_sha256"])
        rows.append((img["id"] + (" (%s)" % ", ".join(flags) if flags else ""),
                     "<br>".join(files), _size(img.get("bytes")),
                     img.get("exercises", ""), _secret(img.get("unlock"))))
    return rows


def _table(header, rows):
    out = ["| " + " | ".join(header) + " |",
           "|" + "---|" * len(header)]
    for r in rows:
        out.append("| " + " | ".join(_cell(c) for c in r) + " |")
    return out


# Where each public memory image comes from (the Kernel symbols workflow
# downloads them the same way). Hashes are pinned in crosscheck_memory.PUBLIC.
_VOL_DATA = ("https://github.com/volatilityfoundation/volatility3-test-data/"
             "releases/download/v0.0.1/")
_M57_RAM = ("https://digitalcorpora.s3.amazonaws.com/corpora/scenarios/"
            "2009-m57-patents/ram/")
MEMORY_SOURCES = {
    "win-10_19041-2025_03.dmp": (
        _VOL_DATA + "win-10_19041-2025_03.dmp.gz", "gunzip",
        "64-bit bitmap crash dump, Windows 10 build 19041"),
    "win-xp-laptop-2005-06-25.img": (
        _VOL_DATA + "win-xp-laptop-2005-06-25.img.gz", "gunzip",
        "raw memory, Windows XP"),
    "linux-sample-1.bin": (
        _VOL_DATA + "linux-sample-1.bin.gz", "gunzip",
        "raw memory, Linux (container layer only)"),
    "jo-2009-12-11.winddramimage": (
        _M57_RAM + "jo-2009-12-11.winddramimage.zip", "unzip",
        "32-bit complete crash dump, Windows XP"),
    "terry-2009-12-07.winddramimage": (
        _M57_RAM + "terry-2009-12-07.winddramimage.zip", "unzip",
        "32-bit complete crash dump, Windows Vista SP2"),
    "narcos-1-2019-02-17.raw": (
        "https://digitalcorpora.s3.amazonaws.com/corpora/scenarios/"
        "2019-narcos/Narcos-1.zip",
        "`Narcos-Mem-1.001` to `.003` joined",
        "raw memory, Windows 10 build 17763 on a PC with UEFI"),
    "narcos-2-2019-02-17.raw": (
        "https://digitalcorpora.s3.amazonaws.com/corpora/scenarios/"
        "2019-narcos/Narcos-2.zip",
        "`Narcos-Mem-2.001` to `.003` joined",
        "raw memory, Windows 10 build 17134 on a PC with UEFI"),
    "narcos-3-2019-02-17.raw": (
        "https://digitalcorpora.s3.amazonaws.com/corpora/scenarios/"
        "2019-narcos/Narcos-3.zip",
        "`Narcos-Mem-3.001` to `.003` joined",
        "raw memory, Windows 10 build 16299 on a PC with UEFI"),
}


def render():
    from engine import version
    public = _load(PUBLIC)
    carve = _load(CARVE)
    artefacts = _load(ARTEFACTS)

    out = [
        "# Test data for the Strata %s cross-checks" % version.__version__,
        "",
        "Written by `tests/validation_pack.py` from the cross-check manifests;",
        "do not edit by hand. Every file below is published for testing",
        "forensic tools. The cross-check harness downloads each one and",
        "refuses to use it unless its sha256 matches the value listed here,",
        "so a run on another machine reads byte-identical data.",
        "",
        "## Manifests",
        "",
        "The harness reads these files; their sha256 identifies the exact",
        "test set and the accepted differences of this release.",
        "",
    ]
    rows = []
    for path in [PUBLIC, CARVE, ARTEFACTS] + BASELINES:
        rows.append(("`tests/%s`" % os.path.basename(path),
                     "`%s`" % _sha256_file(path)))
    out += _table(["File", "sha256"], rows)

    imgs = public["images"]
    out += [
        "",
        "## Disk images and volumes (`--public`)",
        "",
        "%d images. Images marked `large` run only when named; images" % len(imgs),
        "marked `slow` are left out by `--quick`. Secrets are the published",
        "test secrets of each volume.",
        "",
    ]
    out += _table(["Image", "Files and sha256", "Download", "What it exercises",
                   "Test secret"], _image_rows(imgs))

    cimgs = carve["images"]
    out += [
        "",
        "## Carving images (`--carve`)",
        "",
        "%d images. Where the image's author published an answer key, every" % len(cimgs),
        "file in it is listed with the MD5 the author gave.",
        "",
    ]
    out += _table(["Image", "Files and sha256", "Download", "What it exercises",
                   "Test secret"], _image_rows(cimgs))
    for img in cimgs:
        key = img.get("answer_key")
        if not key:
            continue
        out += ["", "Answer key for `%s`:" % img["id"], ""]
        out += _table(["File", "Offset", "Size", "MD5", "Note"],
                      [(k["name"], k.get("offset", ""), k.get("size", ""),
                        "`%s`" % k["md5"], k.get("note", ""))
                       for k in key])

    srcs = artefacts["sources"]
    total = sum(len(s["files"]) for s in srcs)
    out += [
        "",
        "## Artefact files (`--artefacts`)",
        "",
        "%d files from %d repositories, each fetched at the commit listed" % (total, len(srcs)),
        "from raw.githubusercontent.com and checked against its sha256",
        "(listed under each source).",
        "",
    ]
    out += _table(
        ["Source", "Repository at commit", "Licence", "Kind", "Files",
         "What it exercises"],
        [(s["id"], "[%s@%s](https://github.com/%s/tree/%s)" % (
            s["repo"], s["commit"][:12], s["repo"], s["commit"]),
          s.get("license", ""), s["kind"], len(s["files"]),
          s.get("exercises", ""))
         for s in srcs])
    for s in srcs:
        out += ["", "<details><summary>%s: %d files</summary>" % (
            s["id"], len(s["files"])), ""]
        out += _table(["Path in %s" % s["repo"], "sha256"],
                      [("`%s`" % p, "`%s`" % h)
                       for p, h in sorted(s["files"].items())])
        out += ["", "</details>"]

    import crosscheck_memory
    mem = crosscheck_memory.PUBLIC
    out += [
        "",
        "## Memory images (memory cross-checks)",
        "",
        "%d images. `tests/crosscheck_memory.py` refuses any whose sha256" % len(mem),
        "differs from the value listed here; the process, module, handle,",
        "hive, region, file and network cross-checks read the same files",
        "(downloaded by `.github/workflows/kernel-symbols.yml`).",
        "",
    ]
    out += _table(["Image", "Download", "Then", "What it is", "sha256 of the image"],
                  [("`%s`" % name, "[%s](%s)" % (MEMORY_SOURCES[name][0].rsplit("/", 1)[1],
                                                 MEMORY_SOURCES[name][0]),
                    MEMORY_SOURCES[name][1], MEMORY_SOURCES[name][2],
                    "`%s`" % digest)
                   for name, digest in mem.items()])
    out.append("")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--check", metavar="FILE",
                    help="exit 1 if FILE differs from what would be written")
    args = ap.parse_args(argv)
    text = render()
    if args.check:
        with open(args.check, encoding="utf-8") as f:
            if f.read() != text:
                print("%s is out of date: run tests/validation_pack.py > %s"
                      % (args.check, args.check), file=sys.stderr)
                return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
