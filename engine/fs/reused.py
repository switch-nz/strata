"""Whether the space a deleted file was in is an existing file's now.

A deleted file's record goes on saying where its content was after that space
was given to something else. What is read there then is the other file's. Where
all of it is, `refuse` raises, so that no view, hash, export or search gives
the other file's content under the deleted file's name. What is only partly
another file's is still read, with the warning that `stat` has for it.

Nothing is refused on a mark in the table of used clusters alone: that table
can be out of date on a volume that was in use when it was copied. It must be
known which existing file or folder has the space.
"""

import bisect
import threading

from ..text import t as _t

KEPT = 4096         # answers kept for each volume
_LOCK = threading.RLock()


class AnothersContent(ValueError):
    """All of the space of a deleted file is another file's now."""

    def __init__(self, owner):
        self.owner = owner
        super().__init__(_t("fs.reused.by", self.owner) if owner
                         else _t("fs.reused"))


class Owners:
    """The space of existing files and folders: which one has a place."""

    def __init__(self, spans):
        self.spans = sorted(spans, key=lambda x: x[:2])
        self.starts = [x[0] for x in self.spans]
        # Where the longest reach so far ends: files can share space.
        self.reach, end = [], 0
        for a, b, _who in self.spans:
            end = max(end, b)
            self.reach.append(end)

    def covering(self, start, end):
        """Who has each part of (start, end), or None if a part is free."""
        out, at = [], start
        while at < end:
            i = bisect.bisect_right(self.starts, at) - 1
            while i >= 0 and self.reach[i] > at and self.spans[i][1] <= at:
                i -= 1
            if i < 0 or self.spans[i][1] <= at:
                return None
            out.append(self.spans[i][2])
            at = self.spans[i][1]
        return out


def whole(fs, entry, stream=""):
    """The AnothersContent to raise for a deleted file, or None. Never fails:
    what cannot be looked up is not said to be another file's."""
    # Where nothing is said of it, the file system looks at the record.
    if entry.get("is_dir") or not entry.get("deleted", True):
        return None
    look = getattr(fs, "taken_by", None)
    if look is None:
        return None
    kept = fs.__dict__.setdefault("_reused_kept", {})
    key = tuple(str(entry.get(k)) for k in (
        "id", "mft", "inode", "cnid", "start_cluster", "size", "path"))
    key += (stream,)
    if key in kept:
        return kept[key]
    # One at a time: what is asked meanwhile must wait for the answer, and
    # not be read as if there were none.
    with _LOCK:
        if key not in kept:
            try:
                got = look(entry, stream)
            except Exception:
                got = None
            if len(kept) >= KEPT:
                kept.clear()
            kept[key] = got
            return got
        return kept[key]


def refuse(fs, entry, stream=""):
    got = whole(fs, entry, stream)
    if got is not None:
        raise AnothersContent(got.owner)


def tell(fs, entry, info, found=""):
    """Say it in a deleted file's details, in the place of the general
    warning, which is about what may be. `found` is what to keep of the
    text: how the file was found."""
    got = whole(fs, entry, info.get("stream") or "")
    if got is not None:
        info["recovery"] = " ".join(
            x for x in (found, _t("fs.reused.stat", got)) if x)
        info["content_reused"] = got.owner or True
        info.pop("slack", None)         # what is there is the other's


def by_place(fs, runs, spans, mine=lambda who: False):
    """AnothersContent if existing files have all of `runs`. `spans` makes
    [(start, end, who)] for the volume, once. `mine` says of one whether it
    is the deleted file itself under another name."""
    runs = [r for r in runs if not r.get("sparse")
            and r.get("offset") is not None and r["length"] > 0]
    if not runs:
        return None
    owners = fs.__dict__.get("_owners")
    if owners is None:
        owners = fs._owners = Owners(spans())
    found = []
    for r in runs:
        got = owners.covering(r["offset"], r["offset"] + r["length"])
        if got is None:
            return None
        found += got
    if any(mine(who) for who in found):
        return None
    return AnothersContent(name_of(found[0]))


def name_of(who):
    return who.get("path") or "" if isinstance(who, dict) else who


def listed(fs, chain):
    """The spans of a FAT or exFAT volume's existing files and folders, by
    walking its folders. `chain(entry)` gives the clusters of one."""
    out, seen = [], set()
    root = {"path": "/", "is_dir": True, "start_cluster": fs.root_cluster}
    stack = [(0, "/")]
    out += _spans(fs, chain(root), root)
    while stack:
        cluster, path = stack.pop()
        if cluster in seen:
            continue
        seen.add(cluster)
        try:
            entries = fs.listdir(cluster, path)
        except Exception:
            continue
        for e in entries:
            if e["deleted"] or not e["start_cluster"]:
                continue
            if e["is_dir"]:
                stack.append((e["start_cluster"], e["path"]))
            out += _spans(fs, chain(e), e)
    return out


def _spans(fs, clusters, who):
    out, first, last = [], None, None
    for c in clusters:
        if last is not None and c == last + 1:
            last = c
            continue
        if first is not None:
            out.append((first, last))
        first = last = c
    if first is not None:
        out.append((first, last))
    return [(fs.cluster_offset(a), fs.cluster_offset(b) + fs.cluster_size,
             who) for a, b in out]


def moved(entry):
    """Moving a file on FAT or exFAT writes it a new entry in the other
    folder and marks the old one deleted. Both have the same start and the
    same dates, and the content is that file's own. An entry that has no
    dates, as when only its place was kept, is held to have the same if it
    has the same size."""
    dates = [k for k in ("created", "modified") if entry.get(k)]

    def same(who):
        return isinstance(who, dict) and not who.get("is_dir") and \
            who.get("start_cluster") == entry.get("start_cluster") and (
                any(who.get(k) == entry[k] for k in dates) if dates
                else who.get("size") == entry.get("size"))
    return same
