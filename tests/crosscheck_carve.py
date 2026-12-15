"""Carving, cross-checked: Strata's carver against PhotoRec, Foremost and
Scalpel over the published carving test images of crosscheck_carve.json.

Carvers disagree by design (each has its own signatures and its own idea of
where a file ends), so this is not a byte-for-byte comparison. Two things
are checked:

  * the answer key. Where the image's author published the files on it, with
    their MD5s, every file Strata does not recover exactly is a difference,
    and the report says which of the other carvers did recover it.
  * what the others found. A file another carver recovers from a start
    offset that no Strata hit starts at, or covers, is a difference against
    that carver: either Strata lacks a signature, or refused a file whose
    structure it could not follow.

Each carver gets the raw image (an E01 is expanded once, through Strata's
EWF reader, whose output the container cross-check compares with libewf's)
and scans 512-byte sector starts, their default. The tools are used as an
examiner would run them: PhotoRec with every file type on, Foremost with its
built-in and packaged rules, Scalpel with the rules of
crosscheck_scalpel.conf (its packaged examples, switched on)."""

import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

import crosscheck_public as public

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "crosscheck_carve.json")
SCALPEL_CONF = os.path.join(HERE, "crosscheck_scalpel.conf")
SECTOR = 512


class Case(public.Image):

    def __init__(self, entry):
        public.Image.__init__(self, entry)
        self.key = entry.get("answer_key", [])
        self.raw = bool(entry.get("raw", True))


def cases(patterns=None, manifest=MANIFEST):
    import fnmatch
    with open(manifest, encoding="utf-8") as fh:
        listed = [Case(e) for e in json.load(fh)["images"]]
    if not patterns:
        return listed
    return [c for c in listed
            if any(fnmatch.fnmatchcase(c.id, w)
                   or fnmatch.fnmatchcase(c.entry["id"], w)
                   for w in patterns)]


def raw_path(case, cache, log=print):
    """The image as one raw file. An EWF image is expanded beside its
    download the first time, through Strata's reader."""
    path = public.fetch(case, cache, log)
    if case.raw:
        return path
    out = os.path.join(cache, "extracted", case.entry["id"], "image.raw")
    if os.path.exists(out) and os.path.getmtime(out) >= os.path.getmtime(path):
        return out
    import crosscheck_strata as ours
    os.makedirs(os.path.dirname(out), exist_ok=True)
    img = ours.open_image(path)
    try:
        with open(out + ".part", "wb") as fh:
            pos = 0
            while pos < img.size:
                block = img.read_at(pos, min(8 << 20, img.size - pos))
                if not block:
                    raise ValueError("short read at %d" % pos)
                fh.write(block)
                pos += len(block)
    finally:
        img.close()
    os.replace(out + ".part", out)
    return out


def _md5_file(path):
    h = hashlib.md5()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _hit(offset, length, md5, ext):
    return {"offset": offset, "length": length, "md5": md5,
            "ext": ext.lower()}


# -- the carvers ---------------------------------------------------------------

class _File(object):

    def __init__(self, path):
        self.fh = open(path, "rb")
        self.size = os.path.getsize(path)

    def read_at(self, pos, n):
        self.fh.seek(pos)
        return self.fh.read(n)

    def close(self):
        self.fh.close()


def strata(path, work):
    from engine import carve
    src = _File(path)
    try:
        out = []
        for h in carve.carve(src, alignment=SECTOR):
            runs = h.get("fragments") or [(h["offset"], h["length"])]
            md5 = hashlib.md5()
            for at, n in runs:
                md5.update(src.read_at(at, n))
            hit = _hit(h["offset"], h["length"], md5.hexdigest(), h["ext"])
            if h.get("partial"):
                hit["partial"] = h["partial"]["reason"]
            out.append(hit)
        return out
    finally:
        src.close()


def photorec(path, work):
    out_dir = os.path.join(work, "photorec")
    os.makedirs(out_dir)
    subprocess.run(
        ["photorec", "/log", "/d", os.path.join(out_dir, "r"), "/cmd",
         path, "partition_none,fileopt,everything,enable,search"],
        cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=3600, check=False)
    out = []
    for report in glob.glob(os.path.join(out_dir, "r*", "report.xml")):
        folder = os.path.dirname(report)
        root = ET.parse(report).getroot()
        for fo in root.iter():
            if not fo.tag.endswith("fileobject"):
                continue
            name = size = start = None
            for child in fo.iter():
                tag = child.tag.rsplit("}", 1)[-1]
                if tag == "filename":
                    name = child.text
                elif tag == "filesize":
                    size = int(child.text)
                elif tag == "byte_run" and start is None:
                    start = int(child.get("img_offset"))
            if name is None or start is None:
                continue
            base = os.path.basename(name)
            if base.startswith("t"):
                continue                 # a thumbnail it took out of a file
            f = os.path.join(folder, base)
            if not os.path.exists(f):
                continue
            out.append(_hit(start, size, _md5_file(f),
                            base.rsplit(".", 1)[-1]))
    return out


AUDIT_FOREMOST = re.compile(
    r"^\d+:\s+(\S+)\s+.*?\s(\d+)\s*(?:\(.*\))?\s*$")


def foremost(path, work):
    out_dir = os.path.join(work, "foremost")
    subprocess.run(["foremost", "-Q", "-i", path, "-o", out_dir],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=3600, check=False)
    out = []
    with open(os.path.join(out_dir, "audit.txt"), errors="replace") as fh:
        for line in fh:
            m = AUDIT_FOREMOST.match(line.strip())
            if not m:
                continue
            name, offset = m.group(1), int(m.group(2))
            ext = name.rsplit(".", 1)[-1]
            f = os.path.join(out_dir, ext, name)
            if os.path.exists(f):
                out.append(_hit(offset, os.path.getsize(f), _md5_file(f),
                                ext))
    return out


AUDIT_SCALPEL = re.compile(r"^(\S+\.\w+)\s+(\d+)\s+(YES|NO)\s+(\d+)\s")


def scalpel(path, work):
    out_dir = os.path.join(work, "scalpel")
    subprocess.run(["scalpel", "-c", SCALPEL_CONF, "-o", out_dir, path],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=3600, check=False)
    out = []
    with open(os.path.join(out_dir, "audit.txt"), errors="replace") as fh:
        for line in fh:
            m = AUDIT_SCALPEL.match(line.strip())
            if not m:
                continue
            name, offset = m.group(1), int(m.group(2))
            found = glob.glob(os.path.join(out_dir, "*", name))
            if found:
                out.append(_hit(offset, os.path.getsize(found[0]),
                                _md5_file(found[0]), name.rsplit(".", 1)[-1]))
    return out


class Carver(object):

    def __init__(self, name, program, run):
        self.name, self.program, self.run = name, program, run

    def available(self):
        if shutil.which(self.program):
            return True, ""
        return False, "%s is not installed" % self.program


CARVERS = [
    Carver("PhotoRec", "photorec", photorec),
    Carver("Foremost", "foremost", foremost),
    Carver("Scalpel", "scalpel", scalpel),
]


def run_carver(fn, path):
    with tempfile.TemporaryDirectory(prefix="carve-") as work:
        return fn(path, work)


# -- comparing -----------------------------------------------------------------

def missed_by(ours, theirs):
    """Hits of another carver that no Strata hit starts at or covers."""
    spans = sorted((h["offset"], h["offset"] + h["length"]) for h in ours)
    starts = set(h["offset"] for h in ours)
    out = []
    for h in theirs:
        at = h["offset"]
        if at in starts or any(lo <= at < hi for lo, hi in spans):
            continue
        out.append(h)
    return out


def answer_key(case, results):
    """For each published file: which carvers recovered it exactly (by
    MD5), and what Strata has at its offset otherwise."""
    rows = []
    for f in case.key:
        exact = [name for name, hits in results.items()
                 if hits is not None and any(h["md5"] == f["md5"]
                                              for h in hits)]
        at = [h for h in results.get("Strata") or ()
              if h["offset"] == f["offset"]]
        rows.append({"file": f, "exact": exact, "strata_at": at})
    return rows
