"""The handle a filesystem reader gives each entry it lists.

Every reader names an entry by one field of its own: the MFT record number
(NTFS), the inode (ext), the object ID (APFS, and logical evidence), the
catalog node ID (HFS+) or the first cluster (FAT and exFAT). Anything that
goes on to list a folder, open a file by handle, key a tag or a hash, or
cross-reference an entry has to pick whichever one is there. That choice was
once written out at each place that made it, and HFS+ was left out of most of
them: its folders were never descended into and nothing keyed on its entries
could be kept. It is made here, once."""

KEYS = ("mft", "inode", "oid", "cnid", "start_cluster")


def node_of(entry):
    """The entry's handle, or None if it has none."""
    for key in KEYS:
        value = entry.get(key)
        if value is not None:
            return value
    return None


def node_key(entry):
    """The handle as a string, for keying; None if the entry has none.

    A first cluster is a place and not a file: on FAT and exFAT a deleted file
    and the one that has its place now both have it, and all empty files have
    cluster 0. So there the place of the entry itself is in the key as well."""
    value = node_of(entry)
    if value is None:
        return None
    if entry.get("id") is not None and all(
            entry.get(k) is None for k in KEYS if k != "start_cluster"):
        return "%s@%s" % (value, entry["id"])
    return str(value)


def handle_of(key):
    """The handle in a key as text: what is before the "@"."""
    return None if key is None else str(key).split("@", 1)[0]


def kept_for(row, entry):
    """Whether something kept in a case, with its key in `node`, is about this
    entry. Cases from before keys had an entry's own place in them have the
    bare handle, and so has an entry made from one; then the path has to fit,
    and both be deleted or both not."""
    key, kept = node_key(entry), row.get("node")
    if key is None or kept is None:
        return False
    if key == kept:
        return True
    return (("@" in key) != ("@" in kept)
            and handle_of(key) == handle_of(kept)
            and row.get("path") == entry.get("path")
            and bool(row.get("deleted")) == bool(entry.get("deleted")))


def lookup(kept, entry):
    """What is kept about an entry in {key: row}, or None."""
    key = node_key(entry)
    for k in (key, handle_of(key)):
        row = kept.get(k)
        if row is not None and kept_for(dict(row, node=k), entry):
            return row
    return None
