"""Linux's own records, which are named because Strata does not read them."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import unread                                       # noqa: E402


class Fs:
    """A file system out of paths; one that ends in / is an empty folder."""

    def __init__(self, *paths, empty=(), deleted=()):
        self.empty, self.deleted = empty, deleted
        self.tree, self.listed = {}, 0
        for p in paths:
            parts = p.split("/")
            for i in range(1, len(parts) + 1):
                if parts[i - 1]:
                    self.tree.setdefault("/".join(parts[:i - 1]), {})[
                        parts[i - 1]] = i < len(parts)

    def listdir(self, node, path="/"):
        self.listed += 1
        at = "" if node == 2 else node
        return [{"name": n, "inode": (at + "/" + n).lstrip("/"),
                 "path": "/" + (at + "/" + n).lstrip("/"), "is_dir": d,
                 "size": 0 if n in self.empty else 9,
                 "deleted": n in self.deleted}
                for n, d in self.tree.get(at, {}).items()]


def found(fs):
    return {x["kind"]: x["paths"] for x in unread.linux(fs, 2)}


class Linux(unittest.TestCase):
    def test_what_is_there_is_named(self):
        fs = Fs("etc/crontab", "var/log/syslog", "var/log/syslog.2.gz",
                "var/log/wtmp", "var/log/btmp", "var/log/other.log",
                "var/log/journal/0a/system.journal", "root/.bash_history",
                "home/ann/.local/share/Trash/info/a.trashinfo",
                "home/ann/.ssh/known_hosts", "home/ann/notes",
                empty=("btmp",))
        self.assertEqual(found(fs), {
            "journal": ["/var/log/journal/0a"],
            "logs": ["/var/log/syslog", "/var/log/syslog.2.gz"],
            "logins": ["/var/log/wtmp"],
            "shell": ["/root/.bash_history"],
            "trash": ["/home/ann/.local/share/Trash/info/a.trashinfo"],
            "ssh": ["/home/ann/.ssh/known_hosts"],
            "scheduled": ["/etc/crontab"]})

    def test_a_volume_of_home_folders(self):
        self.assertEqual(found(Fs("ann/.zsh_history", "lost+found/")),
                         {"shell": ["/ann/.zsh_history"]})

    def test_nothing_to_say(self):
        for fs in (Fs("photos/a.jpg"), Fs("var/log/syslog",
                                          deleted=("syslog",)),
                   Fs("System/x", "Library/x", "root/.zsh_history")):
            self.assertEqual(found(fs), {})

    def test_many_are_counted_and_a_few_named(self):
        got, = unread.linux(
            Fs(*("var/log/syslog.%d" % i for i in range(9))), 2)
        self.assertEqual((got["count"], len(got["paths"])), (9, 5))

    def test_a_folder_is_listed_once(self):
        fs = Fs("var/log/syslog", "etc/crontab")
        unread.linux(fs, 2)
        self.assertLessEqual(fs.listed, 4)

    def test_a_folder_that_cannot_be_read(self):
        class Broken(Fs):
            def listdir(self, node, path="/"):
                if path == "/var/log":
                    raise ValueError("damaged")
                return super().listdir(node, path)
        self.assertEqual(found(Broken("var/log/syslog", "etc/crontab")),
                         {"scheduled": ["/etc/crontab"]})


if __name__ == "__main__":
    unittest.main()
