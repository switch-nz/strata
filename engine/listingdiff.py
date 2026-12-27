"""Compare two filesearch listings per path.

Issue #74: diff two images, or two snapshots of one volume. Both sides are
listings as produced by engine.filesearch.collect() over the respective
filesystem handles; the comparison is keyed by PATH, not by filesystem node,
because node identity (MFT record / inode) is stable within an image but not
across acquisitions of the same volume into another image (ROADMAP debt note).
Node numbers are carried in the entries but never used to decide "changed".

No ordering is assumed: FAT listdir does not sort, and NTFS sorts folders
first, so entries are keyed by path here.
"""

_FIELDS = ("size", "modified", "created", "accessed", "deleted")


def _key(e, ignore_case):
    path = e.get("path") or "/" + (e.get("name") or "")
    return path.casefold() if ignore_case else path


def _fields(e):
    return {f: e.get(f) for f in _FIELDS}


def _differs(a, b):
    for f in _FIELDS:
        if a.get(f) != b.get(f):
            return True
    return False


def _by_path(entries, fold):
    out = {}
    for e in entries:
        out.setdefault(_key(e, fold), []).append(e)
    return out


def _pairs(a, b):
    """What to compare at one path, as (entry of a or None, entry of b or
    None). Deleted files often have the path of one that is there, or of each
    other: what is the same on both sides belongs together, then the files that
    are there, then what is left, in the order it is listed."""
    if len(a) == len(b) == 1:
        return [(a[0], b[0])]
    left, out = list(b), []
    rest = []
    for x in a:
        y = next((y for y in left if not _differs(x, y)), None)
        if y is None:
            rest.append(x)
        else:
            left.remove(y)
            out.append((x, y))
    rest.sort(key=lambda e: bool(e.get("deleted")))
    left.sort(key=lambda e: bool(e.get("deleted")))
    for n in range(max(len(rest), len(left))):
        out.append((rest[n] if n < len(rest) else None,
                    left[n] if n < len(left) else None))
    return out


def compare(entries_a, entries_b, ignore_case=False, ignore_case_a=None,
            ignore_case_b=None):
    """Compare two filesearch listings per path.

    entries_*: lists of entry dicts as produced by filesearch.collect()
    (fields used: path, name, size, modified, created, accessed, deleted;
    is_dir rows are compared on presence + times like files).

    ignore_case applies to both sides when ignore_case_a/ignore_case_b are
    not given. Pass those two separately when the sides come from different
    filesystems (e.g. ext4 vs NTFS): each side's own listing is only ever
    folded by its OWN flag, so a case-sensitive side keeps two paths that
    differ only in case as two distinct entries instead of one flag from
    the other side silently collapsing (and dropping) one of them.

    Returns:
      {"added":    [row...],   # only in b;  row = {"path", "b": fields}
       "removed":  [row...],   # only in a;  row = {"path", "a": fields}
       "changed":  [row...],   # in both, differs; row = {"path", "a": f, "b": f}
       "unchanged_count": N,
       "compared": N}           # rows, of which a path can have several
    where fields = {"size", "modified", "created", "accessed", "deleted"}.
    Rows sorted by path. mft/inode/oid are NOT compared (they differ across
    acquisitions -- ROADMAP debt note). A row is "changed" iff any compared
    field differs; node-only differences are ignored by design. Missing
    timestamps (None) compare as equal to None, different from a value.
    """
    fold_a = ignore_case if ignore_case_a is None else ignore_case_a
    fold_b = ignore_case if ignore_case_b is None else ignore_case_b
    a, b = _by_path(entries_a, fold_a), _by_path(entries_b, fold_b)
    added, removed, changed = [], [], []
    unchanged = compared = 0
    for k in sorted(set(a) | set(b)):
        for ea, eb in _pairs(a.get(k, []), b.get(k, [])):
            compared += 1
            if eb is None:
                removed.append({"path": _key(ea, False), "a": _fields(ea)})
            elif ea is None:
                added.append({"path": _key(eb, False), "b": _fields(eb)})
            elif _differs(ea, eb):
                changed.append({"path": _key(ea, False),
                                "a": _fields(ea), "b": _fields(eb)})
            else:
                unchanged += 1
    return {"added": added, "removed": removed, "changed": changed,
            "unchanged_count": unchanged, "compared": compared}
