"""Disks that hold only what changed from another disk: finding the disk
they were made from.

Snapshots of virtual machines are kept so by every maker: VMware (VMDK),
Hyper-V (VHD and VHDX), VirtualBox (VDI) and QEMU (QCOW2). Each file names
its parent, and most also hold an identifier the parent must have. What the
file says about where its parent is was written by whoever made the image,
so only a plain file name is ever taken from it, and it is looked for only
in the folder of the file itself, plus the folder above when the file is in
one called "Snapshots", where VirtualBox puts them. A crafted disk must not
lead the reader anywhere else on the examiner's machine.
"""

import os
import re

from .text import t as _t

MAX_CHAIN = 64
# A folder is not searched further than this for a disk known only by its
# identifier, or for disks made from the one that is open.
MAX_LOOK = 2000

BESIDE = "beside this file"
ABOVE = "in the folder above this one"


class ChainError(Exception):

    def __init__(self, message, advice=""):
        Exception.__init__(self, message)
        self.message = message
        self.advice = advice


def folders(path):
    """[(folder, where it is in words)] a parent of `path` may be in."""
    here = os.path.dirname(os.path.realpath(path))
    out = [(here, BESIDE)]
    if os.path.basename(here).lower() == "snapshots":
        up = os.path.dirname(here)
        if up and up != here:
            out.append((up, ABOVE))
    return out


def beside(folder, name):
    """The path of what is called `name` in `folder`; None if it is a link, or
    if the name leads anywhere else. What an image leads to, which nobody but
    the image named, is opened only by a path from here."""
    folder = os.path.realpath(folder)
    if not name or "\x00" in name \
            or os.path.split(os.path.normpath(os.path.join(folder, name))) \
            != (folder, name):
        return None
    real = os.path.realpath(os.path.join(folder, name))
    if not real.startswith(folder):
        return None
    # The case can differ from what was asked for, where that means nothing.
    if os.path.normcase(os.path.dirname(real)) != os.path.normcase(folder) \
            or os.path.basename(real).lower() != name.lower():
        return None
    return real


def last_name(text):
    """The file name at the end of a path written on any system, or ""."""
    name = (text or "").replace("\\", "/").split("/")[-1]
    # "C:base.vmdk" names a file on another drive, and "base:stream" part of
    # another file.
    if name in (".", "..") or "\x00" in name or ":" in name:
        return ""
    return name


def by_name(path, names):
    """(how it was found, path) of the places the file `path` may have its
    parent. `names` holds (where the name was read, name) pairs."""
    for how, text in names:
        name = last_name(text)
        if not name:
            continue
        for folder, where in folders(path):
            yield "%s, %s" % (how, where), folder, name


def names_in(folder):
    """The names in `folder`, in order."""
    from .ewf import matching
    return sorted(os.path.basename(p) for p in matching(
        folder, re.compile("")))


def listed(folder, endings):
    """The plain files of `folder` that end in one of `endings`, in order."""
    try:
        names = names_in(folder)
    except OSError:
        return []
    out = []
    for name in names:
        if not name.lower().endswith(endings):
            continue
        full = beside(folder, name)
        if full is None or not os.path.isfile(full):
            continue
        out.append(full)
        if len(out) >= MAX_LOOK:
            break
    return out


def by_identifier(path, endings, holds):
    """As by_name, for a disk that does not name its parent, only its
    identifier: the files for which `holds(path)` is true."""
    me = os.path.realpath(path)
    for folder, where in folders(path):
        for full in listed(folder, endings):
            if os.path.realpath(full) != me and holds(full):
                yield "its identifier, %s" % where, folder, \
                    os.path.basename(full)


def open_parent(what, kind, chain, candidates, opener, check, named):
    """(parent, how it was found) for a disk of the kind `what`, such as
    "differencing VHD".

    `chain` holds the real paths of the disks above this one, itself
    included. `opener(path, chain)` opens a candidate; it may raise any
    exception with a `message`. `check(parent)` gives None if this is the
    right one, else (the identifier it has, the one it should have).
    `named` is what the disk calls its parent."""
    if len(chain) >= MAX_CHAIN:
        raise ChainError(_t("chain.too_long") % (what, MAX_CHAIN))
    tried = set()
    problems = []
    for how, folder, name in candidates:
        if (folder, name) in tried:
            continue
        tried.add((folder, name))
        # A symbolic link is not followed: one named like the parent could
        # lead outside this folder.
        candidate = beside(folder, name)
        if candidate is None:
            problems.append(_t("chain.symlink") % name)
            continue
        # Only a regular file: a name written by whoever made the image must
        # not lead to a device or a pipe.
        if not os.path.isfile(candidate):
            continue
        if candidate in chain:
            raise ChainError(_t("chain.loop") % (what, candidate))
        try:
            parent = opener(candidate, chain)
        except Exception as exc:
            if isinstance(exc, MemoryError):
                raise
            # Say which file, and go on: another name the disk records may
            # be the right one.
            problems.append(_t("chain.open_failed") % (
                name, kind, getattr(exc, "message", None) or str(exc)))
            continue
        wrong = check(parent)
        if wrong is not None:
            parent.close()
            problems.append(_t("chain.mismatch") % ((name, what) + wrong))
            continue
        return parent, how
    if problems:
        raise ChainError(
            _t("chain.unusable") % (what, " ".join(problems)),
            "A disk of this kind is only meaningful over the exact parent it "
            "was made from; reading it over another would mix two disks' "
            "contents.")
    raise ChainError(
        _t("chain.not_found") % (what, named or "unnamed"),
        "Put the disk it was made from in the same folder as this file, "
        "under the name it was created with, and open this file again.")


class Child:
    """What the readers of such disks share. `parent` is None for a disk
    that stands by itself."""

    parent = None
    parent_how = None

    def _start_chain(self, path, chain):
        self._chain = tuple(chain or ()) + (os.path.realpath(path),)

    def _attach(self, parent, how):
        self.parent, self.parent_how = parent, how
        self.segment_paths = list(self.segment_paths) + parent.segment_paths

    def _compare_sizes(self):
        if self.parent.size != self.size:
            self.findings.append(
                "The parent disk is %d bytes and this one %d; sectors the "
                "parent does not hold read as zeros."
                % (self.parent.size, self.size))

    def _below(self, offset, length):
        """Bytes this disk does not hold: the parent's, or zeros."""
        if self.parent is None:
            return bytes(length)
        got = self.parent.read_at(offset, length)
        return got + bytes(length - len(got))

    def _close_parent(self):
        if self.parent is not None:
            self.parent.close()

    def parent_paths(self):
        """The files this one reads through, nearest first."""
        out, p = [], self.parent
        while p is not None:
            out += [p.path] + [s for s in getattr(p, "own_paths", ())
                               if s != p.path]
            p = getattr(p, "parent", None)
        return out

    def _parent_info(self, acquisition):
        """Add the parent to an info() acquisition; the findings that come
        with it."""
        if self.parent is None:
            return []
        acquisition["parent"] = self.parent.path
        acquisition["parent found by"] = self.parent_how
        info = self.parent.info()
        depth, p = 0, self.parent
        while p is not None:
            depth, p = depth + 1, getattr(p, "parent", None)
        if depth > 1:
            acquisition["disks read through"] = depth
        return ["Parent %s: %s" % (os.path.basename(self.parent.path), f)
                for f in info["findings"]]


def note_children(img, path, endings, made_from):
    """Say so when disks beside `path` hold later changes to it: opened
    alone, it is the disk as it was when the first of them was made.
    `made_from(other path)` is true for a disk made from this one."""
    here = os.path.dirname(os.path.realpath(path))
    me = os.path.realpath(path)
    found = []
    for folder in (here, beside(here, "Snapshots")):
        if folder is None:
            continue
        for full in listed(folder, endings):
            if os.path.realpath(full) == me:
                continue
            try:
                if made_from(full):
                    found.append(os.path.relpath(full, here))
            except Exception as exc:
                if isinstance(exc, MemoryError):
                    raise
    if found:
        shown = ", ".join(found[:5])
        if len(found) > 5:
            shown += " and %d more" % (len(found) - 5)
        img.findings.append(
            "Later changes to this disk are kept in another file: %s. What "
            "is shown here is the disk as it was before them. Open that file "
            "to see the later state." % shown
            if len(found) == 1 else
            "Later changes to this disk are kept in %d other files: %s. What "
            "is shown here is the disk as it was before them. Open the "
            "newest to see the latest state." % (len(found), shown))
