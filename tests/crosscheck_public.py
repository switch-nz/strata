"""The public corpus: disk images published for testing forensic tools,
listed in crosscheck_public.json with where to get them and their sha256.

Nothing here is evidence. The images are downloaded once into a cache folder
(default: crosscheck-cache/, which git ignores), checked against the listed
digest before every use, and a zip member or a gzipped file is extracted
beside it and checked the same way. A download that does not match is
deleted, never used.

An entry may also list more segments of the same image (E02, ...), how to
unlock an encrypted volume in it (the published test password, recovery
password or startup key file), a chunk budget for an image too big to read
whole, `large` for one that is gigabytes, and `slow` for one that takes many
minutes to read whatever its size (a LUKS2 volume whose key is derived with
Argon2id, which Strata computes in pure Python). Large images are left out of
a run unless a pattern names them; slow ones are left out of a quick run
(--quick, as on pull requests) unless a pattern names them."""

import fnmatch
import gzip
import hashlib
import json
import os
import shutil
import urllib.parse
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
        self.large = bool(entry.get("large"))
        self.slow = bool(entry.get("slow"))
        self.chunks = entry.get("chunks")


def images(patterns=None, manifest=MANIFEST, quick=False):
    with open(manifest, encoding="utf-8") as fh:
        listed = [Image(e) for e in json.load(fh)["images"]]
    if not patterns:
        return [i for i in listed
                if not i.large and not (quick and i.slow)]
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


def _cache_path(url, cache):
    parts = urllib.parse.urlsplit(url)
    path = parts.path
    if "/corpora/drives/" in path:
        rel = path.split("/corpora/drives/", 1)[-1]
    elif parts.hostname == "raw.githubusercontent.com":
        rel = "github/" + path.lstrip("/")
    else:
        rel = "other/" + path.rsplit("/", 1)[-1]
    # a name from the manifest never leaves the cache folder
    rel = "/".join(p for p in rel.split("/") if p not in ("", ".", ".."))
    return os.path.join(cache, rel.replace("/", os.sep))


def _fetch_one(url, want, cache, log):
    path = _cache_path(url, cache)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path) or _sha256(path) != want:
        _download(url, path, want, log)
    return path


def fetch(image, cache, log=print):
    """The local path of `image`, downloading and extracting it into `cache`
    if it is not there; its digest is checked either way."""
    e = image.entry
    path = _fetch_one(e["url"], e["sha256"], cache, log)
    for seg in e.get("segments", ()):
        got = _fetch_one(seg["url"], seg["sha256"], cache, log)
        if os.path.dirname(got) != os.path.dirname(path):
            raise ValueError("segment %s is not beside %s" % (
                seg["url"], e["url"]))
    member = e.get("member")
    if e.get("gzip"):
        name = os.path.basename(path)
        member = name[:-3] if name.endswith(".gz") else name + ".raw"
    if not member:
        return path
    out = os.path.join(cache, "extracted", e["id"],
                       os.path.basename(member))
    if not os.path.exists(out) or _sha256(out) != e["member_sha256"]:
        os.makedirs(os.path.dirname(out), exist_ok=True)
        if e.get("gzip"):
            with gzip.open(path) as src, open(out + ".part", "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        else:
            with zipfile.ZipFile(path) as z, z.open(member) as src, \
                    open(out + ".part", "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        if _sha256(out + ".part") != e["member_sha256"]:
            os.remove(out + ".part")
            raise ValueError("%s in %s does not match its digest"
                             % (member, e["url"]))
        os.replace(out + ".part", out)
    return out


def unlocks(image, cache, log=print):
    """How to unlock the encrypted volumes in `image`: a list of
    {"kind", "secret" | "secret_hex" | "bek_path", "offset"?, "name"?}, the
    startup key files fetched and checked like the images."""
    out = []
    for u in image.entry.get("unlock", ()):
        u = dict(u)
        bek = u.pop("bek", None)
        if bek:
            u["bek_path"] = _fetch_one(bek["url"], bek["sha256"], cache, log)
        out.append(u)
    return out
