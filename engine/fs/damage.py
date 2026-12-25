"""What a file system reader could not read, kept to be told.

A reader that meets a damaged structure goes on without it, which is right,
but what it then lists is less than was there. Each such place is noted here
and shown with every listing of the volume and in the results of anything
that walked through it, so that a shorter listing is never taken for a whole
one."""

import threading

FIRST = 3           # places named in a sentence
MOST = 100000       # places remembered for each kind of damage


class Damage:
    def __init__(self):
        self._lock = threading.Lock()
        self._kinds = {}        # text -> {place: None}
        self._entries = {}      # entry id -> [text]

    def add(self, text, place="", entry=None):
        """Note damage. `text` is a whole sentence that says what is damaged
        and what that costs, the same for every place it happens in; `place`
        says where; `entry` is the id of the listed entry it belongs to."""
        with self._lock:
            places = self._kinds.setdefault(text, {})
            if len(places) < MOST:
                places[place] = None
            if entry is not None and (entry in self._entries
                                      or len(self._entries) < MOST):
                texts = self._entries.setdefault(entry, [])
                if text not in texts:
                    texts.append(text)

    def of(self, entry_id):
        """What is damaged in one listed entry."""
        with self._lock:
            return list(self._entries.get(entry_id, ()))

    def texts(self):
        """One sentence or two for each kind of damage."""
        with self._lock:
            kinds = [(t, len(p), [x for x in list(p)[:FIRST] if x])
                     for t, p in self._kinds.items()]
        out = []
        for text, count, first in kinds:
            if not first:
                out.append(text)
            elif count <= len(first):
                out.append("%s Where: %s." % (text, ", ".join(first)))
            else:
                out.append("%s In %s%d places, the first: %s." % (
                    text, "at least " if count >= MOST else "", count,
                    ", ".join(first)))
        return out

    def state(self):
        """All of it, as restore() takes it back."""
        with self._lock:
            return {"kinds": {t: list(p) for t, p in self._kinds.items()},
                    "entries": {k: list(t)
                                for k, t in self._entries.items()}}

    def restore(self, state):
        for text, places in state["kinds"].items():
            for place in places:
                self.add(text, place)
        with self._lock:
            for entry, texts in state["entries"].items():
                have = self._entries.setdefault(entry, [])
                have.extend(t for t in texts if t not in have)

    def __bool__(self):
        return bool(self._kinds)


def short_read(damage, entry, got, want):
    """Note that a file gave fewer bytes than its size says."""
    if got < want:
        damage.add(SHORT, entry.get("path") or entry.get("name") or "",
                   entry.get("id"))


SHORT = ("The content of a file ends before the size it is listed with: what "
         "says where the rest is is damaged, or lies outside the evidence.")

NO_RECORD = ("The folder has this name, but the record of the file itself, which says "
             "where its content is, is damaged or missing. What it holds cannot "
             "be told.")


def no_record(entry):
    """Refuse the content of a file that is listed by its name alone. Nothing
    of it can be read, and that is not the same as an empty file."""
    if not entry.get("deleted") and not entry.get("is_dir"):
        raise ValueError(NO_RECORD)
    return b""
