"""Linux's and macOS's own records of what happened on a computer: which are
there.

Nothing here reads them. It says that they are there, so that an examiner who
sees no shortcuts, event logs or recycle bin on such a volume knows that the
volume has records of its own. Those of the kind "read" have a view of their
own in Strata; the others are to be read with another tool.

Only fixed places are looked in, so it costs a few folder listings and not a
walk of the volume.
"""

from .nodes import node_of

# What the records are, and where they are kept from the root of the system.
# A name ending in * is any name that starts so: logs are kept as syslog,
# syslog.1, syslog.2.gz.
_SYSTEM = (
    # Read under "Linux logs": the Events view, which an examiner used to
    # Windows opens first, points there.
    ("read", "var/log/journal", "*"),
    ("read", "var/log", ("syslog*", "messages*", "auth.log*", "secure*",
                         "kern.log*")),
    ("packages", "var/log", ("dpkg.log*", "dnf.log*", "dnf.rpm.log*",
                             "yum.log*", "pacman.log*")),
    ("packages", "var/log/apt", ("history.log*",)),
    ("scheduled", "etc", ("crontab", "anacrontab")),
    ("scheduled", "etc/cron.d", "*"),
    ("scheduled", "etc/cron.hourly", "*"),
    ("scheduled", "etc/cron.daily", "*"),
    ("scheduled", "etc/cron.weekly", "*"),
    ("scheduled", "etc/cron.monthly", "*"),
    ("scheduled", "var/spool/cron", ("root",)),
    ("scheduled", "var/spool/cron/crontabs", "*"),
    ("starts", "etc/systemd/system", "*"),
    ("starts", "usr/lib/systemd/system", "*"),
    ("starts", "lib/systemd/system", "*"),
    ("starts", "etc", ("rc.local",)),
    ("starts", "etc/init.d", "*"),
    ("starts", "etc/xdg/autostart", "*"),
    ("networks", "etc/NetworkManager/system-connections", "*"),
)
# The same, from each user's home folder.
_HOME = (
    ("recent", ".local/share", ("recently-used.xbel",)),
    ("trash", ".local/share/Trash/info", "*"),
    ("ssh", ".ssh", ("known_hosts*", "authorized_keys*")),
    ("starts", ".config/autostart", "*"),
    ("starts", ".config/systemd/user", "*"),
)

# The same on a Mac: on its only volume, or on the Data volume of a newer one.
_MAC_SYSTEM = (
    ("signins", "private/var/log/asl", "*"),
    ("signins", "private/var/audit", "*"),
    ("unified", "private/var/db/diagnostics/Persist", "*"),
    ("unified", "private/var/db/diagnostics/Special", "*"),
    ("changes", ".fseventsd", "*"),
    ("privacy", "Library/Application Support/com.apple.TCC", ("TCC.db",)),
    ("location", "private/var/db/locationd", ("clients.plist",)),
    ("scheduled", "private/etc", ("crontab",)),
    ("scheduled", "private/var/at/tabs", "*"),
    ("packages", "Library/Receipts", ("InstallHistory.plist",)),
    ("networks", "Library/Preferences",
     ("com.apple.wifi.known-networks.plist",)),
    ("networks", "Library/Preferences/SystemConfiguration",
     ("com.apple.airport.preferences.plist",)),
)
_MAC_HOME = (
    ("trash", ".Trash", "*"),
    ("recent", "Library/Application Support/com.apple.sharedfilelist", "*"),
    ("downloads", "Library/Preferences",
     ("com.apple.LaunchServices.QuarantineEventsV2",)),
    ("privacy", "Library/Application Support/com.apple.TCC", ("TCC.db",)),
    ("ssh", ".ssh", ("known_hosts*", "authorized_keys*")),
)
# In the order to list them.
KINDS = ("read", "signins", "unified", "privacy", "location", "trash",
         "recent", "downloads", "ssh", "scheduled", "starts", "changes",
         "packages", "networks")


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

    look = _SYSTEM
    homes = ["home/" + e["name"] for e in tree.ls("home") if e.get("is_dir")]
    if "root" in top:
        homes.append("root")
    if "etc" not in top and "home" not in top:
        homes += sorted(n for n in top if n)
    return _look(tree, look, homes, _HOME)


def mac(fs, root):
    """The same of a volume with the files of macOS."""
    tree = _Tree(fs, root)
    top = {e.get("name") for e in tree.ls("") if e.get("is_dir")}
    if not {"private", "Library"} <= top and "Users" not in top:
        return []
    homes = ["Users/" + e["name"] for e in tree.ls("Users")
             if e.get("is_dir")] + ["private/var/root"]
    return _look(tree, _MAC_SYSTEM, homes, _MAC_HOME)


def _look(tree, places, homes, in_home):
    look = list(places)
    for home in homes:
        look += [(kind, home + "/" + folder if folder else home, wanted)
                 for kind, folder, wanted in in_home]
    found = {}
    for kind, folder, wanted in look:
        for e in tree.ls(folder):
            name = e.get("name") or ""
            # .placeholder keeps an empty folder, .DS_Store is the Finder's.
            if name in (".placeholder", ".DS_Store"):
                continue
            if _named(name, wanted) and (e.get("is_dir") or e.get("size")):
                found.setdefault(kind, set()).add("/%s/%s" % (folder, name))
    return [{"kind": k, "count": len(found[k]), "paths": sorted(found[k])[:5]}
            for k in KINDS if k in found]
