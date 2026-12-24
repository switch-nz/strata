"""The access lists ZFS keeps for a file, from the layout in OpenZFS's
zfs_acl.h: those of NFS version 4, which are close to Windows's. A NAS uses
them for Windows shares, and FreeBSD, illumos and macOS for every file. Linux
itself keeps its own kind as an extended attribute."""

import struct

TRIVIAL = 0x4               # in a file's flags: no more than its permissions
MOST = 1024

OWNER, GROUP, EVERYONE = 0x1000, 0x2000, 0x4000
TYPES = {0: "allow", 1: "deny", 2: "audit", 3: "alarm"}
FULL, MODIFY = 0x1F01FF, 0x1301FF
RIGHTS = [(0x1, "read"), (0x2, "write"), (0x4, "append"), (0x20, "execute"),
          (0x40, "delete inside"), (0x10000, "delete"),
          (0x80, "read attributes"), (0x100, "write attributes"),
          (0x8, "read named attributes"), (0x10, "write named attributes"),
          (0x20000, "read access list"), (0x40000, "change access list"),
          (0x80000, "take ownership"), (0x100000, "synchronise")]
FLAGS = [(0x1, "files inherit it"), (0x2, "folders inherit it"),
         (0x4, "one level only"), (0x8, "for what inherits it only"),
         (0x10, "when it succeeds"), (0x20, "when it fails"),
         (0x80, "inherited")]


def _words(value, table):
    out = [word for bit, word in table if value & bit]
    rest = value & ~sum(bit for bit, _ in table)
    return ", ".join(out + (["0x%X" % rest] if rest else []))


def entries(raw, count):
    """[{"type", "who", "rights", "applies", "mask", "flags"}], in the order
    they count in. ValueError if they do not fit in what is there."""
    out, at = [], 0
    for _ in range(min(count, MOST)):
        if at + 8 > len(raw):
            raise ValueError("A ZFS access list is cut short.")
        kind, flags, mask = struct.unpack_from("<HHI", raw, at)
        at += 8
        who = {OWNER: "owner", GROUP: "group", EVERYONE: "everyone"}.get(
            flags & (OWNER | GROUP | EVERYONE)) if kind < 2 else None
        if who:
            pass            # only these are without a number
        else:
            # Four kinds more, for directory services, have two GUIDs here.
            size = 40 if 5 <= kind <= 8 else 8
            if at + size > len(raw):
                raise ValueError("A ZFS access list is cut short.")
            number, domain = struct.unpack_from("<II", raw, at)
            at += size
            who = "%s %d%s" % ("group" if flags & 0x40 else "user", number,
                               " of domain %d" % domain if domain else "")
        out.append({
            "type": TYPES.get(kind, "type %d" % kind), "who": who,
            "rights": "full control" if mask == FULL else "modify"
            if mask == MODIFY else _words(mask, RIGHTS) or "nothing",
            "applies": _words(flags & 0xBF, FLAGS), "mask": mask,
            "flags": flags & 0xFF})
    return out
