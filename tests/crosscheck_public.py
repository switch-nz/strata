"""The public corpus: disk images published for testing forensic tools,
listed in crosscheck_public.json with where to get them and their sha256.

Nothing here is evidence. The images are downloaded once into a cache folder
(default: crosscheck-cache/, which git ignores), checked against the listed
digest before every use, and a zip member is extracted beside its zip and
checked the same way. A download that does not match is deleted, never used."""

import fnmatch
import hashlib
import json
import os
import shutil
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "crosscheck_public.json")


class Image(object):

    def __init__(self, entry):
        self.entry = entry
        self.id = "public:" + entry["id"]
        self.url = entry["url"]
        self.exercises = entry.get("exercises", "")


def images(patterns=None, manifest=MANIFEST):
    with open(manifest, encoding="utf-8") as fh:
        listed = [Image(e) for e in json.load(fh)["images"]]
    if not patterns:
        return listed
    return [i for i in listed
            if any(fnmatch.fnmatchcase(i.id, w)
                   or fnmatch.fnmatchcase(i.entry["id"], w)
                   for w in patterns)]


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _download(url, dest, want, log):
    part = dest + ".part"
    log("  fetching %s" % url)
    with urllib.request.urlopen(url, timeout=120) as r, \
            open(part, "wb") as out:
        shutil.copyfileobj(r, out, 1 << 20)
    got = _sha256(part)
    if got != want:
        os.remove(part)
        raise ValueError("%s: sha256 %s, expected %s" % (url, got, want))
    os.replace(part, dest)


def fetch(image, cache, log=print):
    """The local path of `image`, downloading and extracting it into `cache`
    if it is not there; its digest is checked either way."""
    e = image.entry
    rel = e["url"].split("/corpora/drives/", 1)[-1].replace("/", os.sep)
    path = os.path.join(cache, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path) or _sha256(path) != e["sha256"]:
        _download(e["url"], path, e["sha256"], log)
    member = e.get("member")
    if not member:
        return path
    out = os.path.join(cache, "extracted", e["id"],
                       os.path.basename(member))
    if not os.path.exists(out) or _sha256(out) != e["member_sha256"]:
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with zipfile.ZipFile(path) as z, z.open(member) as src, \
                open(out + ".part", "wb") as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        if _sha256(out + ".part") != e["member_sha256"]:
            os.remove(out + ".part")
            raise ValueError("%s in %s does not match its digest"
                             % (member, e["url"]))
        os.replace(out + ".part", out)
    return out
