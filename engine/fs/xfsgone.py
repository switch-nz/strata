"""What the XFS log still says about files that were deleted.

The log is a ring, and what is in it stays there after it has been written
to its place, until the ring comes round. Each checkpoint has whole inodes,
and a small folder is kept in its inode, names and all. So the difference
between two forms of a folder is the names that went, and the last form of a
file before it went has its size, owner, times and block list.

A file is told from a later one with the same inode by its generation, which
goes up when an inode is freed."""

import struct

from . import xlog

LOGGED = 1 << 52                # node numbers of files known from the log
MAX_LOG = 256 << 20             # as much of it as is read, the newest
MAX_FILES = 200000
NEXT = 0xFFFFFFFF


class Gone(object):
    """A name that went from a folder."""

    def __init__(self, name, num, kind, generation, when):
        self.name, self.num, self.kind = name, num, kind
        self.generation, self.when = generation, when
        self.node = None        # of the file as it was, if that is known

    # `when` is None if the log does not say: the file has other names left,
    # or its inode was another file's before the log was written again.


class History(object):
    def __init__(self, fs):
        self.fs = fs
        self.names = {}         # (folder, generation) -> [Gone]
        self.files = []         # the inodes as they were, by node
        self.whole = True       # False when there was more than is read
        self._now = {}          # inode -> its newest form so far
        self._was = {}          # (inode, generation) -> the last with a name
        self._freed = {}        # (inode, generation) -> when
        self._small = {}        # (folder, generation) -> {(name, inode): ..}
        self._nodes = {}
        self._known_by = {}     # (inode, generation) -> [(folder, name)]
        log = fs.log()
        last = log.last() if log is not None else None
        if last is None:
            return
        for items in log.history(last, MAX_LOG):
            self._checkpoint(log, items)
            if len(self._was) > MAX_FILES:
                self.whole = False
                break
        self.whole = self.whole and not log.more
        self._finish()
        del self._now, self._small

    # --- reading the log ----------------------------------------------------------

    def _checkpoint(self, log, items):
        """One transaction in the log, which has all that was changed since
        the one before it."""
        links, folders = {}, []
        for item in items:
            num = log.inode_number(item)
            if num is None or self.fs.inode_offset(num) is None:
                continue
            old = self._now.get(num)
            new = log.merge_inode(item, old.raw if old is not None else
                                  bytes(self.fs.inode_size))
            if new is None:
                continue
            new = self.fs.form(num, new, log.has_content(item))
            same = old is not None and old.generation == new.generation
            new.known = new.known or same and old.known and \
                old.format == new.format
            links[num] = old.links if same else None
            if old is not None and not same and not old.freed:
                self._freed.setdefault((num, old.generation), None)
            if new.freed:
                self._freed[num, new.generation - 1 & NEXT] = new.ctime
            elif not new.links:
                self._freed.setdefault((num, new.generation), new.ctime)
            else:
                self._was[num, new.generation] = new
            self._now[num] = new
            if new.is_dir and new.format == 1 and log.has_content(item):
                folders.append(new)
        for ino in folders:
            self._folder(ino, links)

    def _folder(self, ino, links):
        """A folder that is in its inode, as it is now."""
        key, now = (ino.num, ino.generation), {}
        was = self._small.get(key, {})
        for name, num, kind in self.fs.names_in(ino):
            child = self._now.get(num)
            now[name, num] = was.get((name, num)) or (
                kind, child.generation if child is not None and
                not child.freed else None)
        self._small[key] = now
        for (name, num), (kind, gen) in was.items():
            if (name, num) in now:
                continue
            child = self._now.get(num)
            if gen is None and child is not None:
                gen = child.generation - child.freed & NEXT
            if child is not None and not child.freed and \
                    child.generation == gen and child.links and (
                        child.is_dir or links.get(num) is None or
                        child.links >= links[num]):
                continue                # it only has another name now
            self._add(key, name, num, kind, gen)

    def _add(self, key, name, num, kind, gen):
        self.names.setdefault(key, []).append(Gone(
            name, num, kind, gen, self._freed.get((num, gen))))

    def _finish(self):
        """Names a folder had when it was last in the log and does not have
        now: it was deleted with all that was in it, or grew, and is then not
        in the log as a whole."""
        told = {(g.num, g.generation) for rows in self.names.values()
                for g in rows}
        for key, names in self._small.items():
            ino = self.fs.inode(key[0])
            there = ()
            if ino is not None and ino.generation == key[1] and ino.is_dir:
                if ino.format == 1:
                    continue
                there = {(n, num) for n, num, _ in self.fs.names_in(ino)}
            for (name, num), (kind, gen) in names.items():
                if (name, num) not in there and (
                        not there or (num, gen) not in told) and \
                        (num, gen) in self._freed:
                    self._add(key, name, num, kind, gen)
        for key, rows in self.names.items():
            for g in rows:
                self._known_by.setdefault((g.num, g.generation), []).append(
                    (key, g.name))
        for rows in self.names.values():
            for g in rows:
                g.node = self.node(g.num, g.generation)

    # --- what it has ----------------------------------------------------------------

    def node(self, num, generation):
        """The node number of a file as it was, or None."""
        key = num, generation
        ino = self._was.get(key)
        if ino is None:
            return None
        if key not in self._nodes:
            now = self.fs.inode(num)
            if not ino.known and ino.format == 2 and now is not None and \
                    now.freed and now.generation - 1 & NEXT == generation:
                # The log has not its block list. The freed inode has.
                ino = self.fs.form(num, ino.raw[:self.fs.fork_at] +
                                   now.raw[self.fs.fork_at:], True)
            ino.known = ino.known and self.fs.listed(ino)
            ino.logged, ino.deleted = True, self._freed.get(key)
            ino.sure = self._sure(key)
            self._nodes[key] = LOGGED + len(self.files)
            self.files.append(ino)
        return self._nodes[key]

    def since_made(self, num, generation):
        """Whether the log has all that was in a folder since it was made: it
        also has the file that had the inode before."""
        before = num, generation - 1 & NEXT
        return before in self._freed or before in self._was

    def freed_as(self, ino):
        """The same for the last file an inode that is free now had."""
        return self.node(ino.num, ino.generation - 1 & NEXT)

    def named(self, num, generation):
        """[(folder, name)] that a deleted file is known by here."""
        return self._known_by.get((num, generation), ())

    def _sure(self, key):
        """Whether the log has a deleted file's name, and those of the
        deleted folders it was in up to one that is still there."""
        seen, todo = set(), [key]
        while todo:
            key = todo.pop()
            for folder, _ in self._known_by.get(key, ()):
                ino = self.fs.inode(folder[0])
                if ino is not None and ino.is_dir and \
                        ino.generation == folder[1]:
                    return True
                if folder not in seen:
                    seen.add(folder)
                    todo.append(folder)
        return False
