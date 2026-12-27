"""Linux's own records of what happened on a computer, which Strata does not
read.

Nothing here reads them. It says that they are there, so that an examiner who
sees no shortcuts, event logs or recycle bin on a Linux volume knows that the
volume has records of its own to be read with another tool.

Only fixed places are looked in, so it costs a few folder listings and not a
walk of the volume.
"""

from .nodes import node_of

# What the records are, and where they are kept from the root of the system.
# A name ending in * is any name that starts so: logs are kept as syslog,
# syslog.1, syslog.2.gz.
_SYSTEM = (
    ("journal", "var/log/journal", "*"),
    ("logs", "var/log", ("syslog*", "messages*", "auth.log*", "secure*",
                         "kern.log*")),
    ("logins", "var/log", ("wtmp*", "btmp*", "lastlog*")),
    ("packages", "var/log", ("dpkg.log*", "dnf.log*", "dnf.rpm.log*",
                             "yum.log*", "pacman.log*")),
    ("packages", "var/log/apt", ("history.log*",)),
    ("scheduled", "etc", ("crontab",)),
    ("scheduled", "var/spool/cron", ("root",)),
    ("scheduled", "var/spool/cron/crontabs", "*"),
    ("networks", "etc/NetworkManager/system-connections", "*"),
)
# The same, from each user's home folder.
_HOME = (
    ("shell", "", (".bash_history", ".zsh_history", ".histfile")),
    ("shell", ".local/share/fish", ("fish_history",)),
    ("recent", ".local/share", ("recently-used.xbel",)),
    ("trash", ".local/share/Trash/info", "*"),
    ("ssh", ".ssh", ("known_hosts*", "authorized_keys*")),
)
# In the order to list them.
KINDS = ("journal", "logs", "logins", "shell", "trash", "recent", "ssh",
         "scheduled", "packages", "networks")


def _named(name, wanted):
    return wanted == "*" or any(
        name.startswith(w[:-1]) if w.endswith("*") else name == w
        for w in wanted)


class _Tree:
    """Folders by path, each listed once. A folder that is not there, or
    cannot be read, is empty."""

    def __init__(self, fs, root):
        self.fs = fs
        self.kept = {"": self._list(root, "/")}

    def _list(self, node, path):
        try:
            return [e for e in self.fs.listdir(node, path)
                    if not e.get("deleted")]
        except Exception:
            return []

    def ls(self, path):
        if path not in self.kept:
            above, _, name = path.rpartition("/")
            self.kept[path] = next(
                (self._list(node_of(e), e.get("path") or "/" + path)
                 for e in self.ls(above)
                 if e.get("is_dir") and e.get("name") == name), [])
        return self.kept[path]


def linux(fs, root):
    """The records found: [{"kind", "count", "paths"}], `paths` the first few.
    A volume that holds only /home, with a folder for each user at its root,
    is looked in as well."""
    tree = _Tree(fs, root)
    top = {e.get("name") for e in tree.ls("") if e.get("is_dir")}
    # macOS keeps shell histories and some of these logs too.
    if {"System", "Library"} <= top:
        return []

    look = list(_SYSTEM)
    homes = ["home/" + e["name"] for e in tree.ls("home") if e.get("is_dir")]
    if "root" in top:
        homes.append("root")
    if "etc" not in top and "home" not in top:
        homes += sorted(n for n in top if n)
    for home in homes:
        look += [(kind, home + "/" + folder if folder else home, wanted)
                 for kind, folder, wanted in _HOME]

    found = {}
    for kind, folder, wanted in look:
        for e in tree.ls(folder):
            name = e.get("name") or ""
            if _named(name, wanted) and (e.get("is_dir") or e.get("size")):
                found.setdefault(kind, set()).add("/%s/%s" % (folder, name))
    return [{"kind": k, "count": len(found[k]), "paths": sorted(found[k])[:5]}
            for k in KINDS if k in found]
