"""The Messages app's database on macOS and iOS: chat.db and sms.db, which
share one layout.

One row of `message` is a message, or something else the app shows between
messages: a reaction, a change to a group, the start of location sharing.
Text is in `text`, and from about 2022 often only in `attributedBody`, an
archive in the "typedstream" format whose first string is the text.

Times are nanoseconds since 2001 in UTC, and whole seconds before macOS 10.13
and iOS 11. Message numbers only go up, so a number that is missing was given
to a message that is gone."""
import datetime
import plistlib
import re

EPOCH = datetime.datetime(2001, 1, 1)

_FILE = re.compile(r"^(?P<home>.*)[\\/]Library[\\/]"
                   r"(?:Messages[\\/]chat|SMS[\\/]sms)\.db$", re.I)
# Conversations kept as files of their own, by iChat and by Messages.
_ARCHIVED = re.compile(r"[\\/](?:Messages[\\/]Archive|iChats)[\\/].*"
                       r"\.i?chat$", re.I)
_GUID = re.compile(r"^(?:[A-Za-z]+[_:][^/]*[_/])?"
                   r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}$", re.I)

REACTIONS = {2000: "loved", 2001: "liked", 2002: "disliked",
             2003: "laughed at", 2004: "emphasised", 2005: "questioned"}


def home_of(path):
    """The home folder a Messages database belongs to, or None when the path
    is not that of one."""
    m = _FILE.match(path or "")
    return m.group("home") if m else None


def place(path, home):
    """Where a file named in the database is on its volume. Its folder is
    written from the user's home, or as the device itself names it."""
    path = path or ""
    if path.startswith("~"):
        return home + path[1:]
    if path.startswith("/var/"):
        path = "/private" + path
    for users in ("/Users/", "/private/var/mobile"):
        at = home.find(users)
        if path.startswith(users) and at > 0:
            return home[:at] + path
    return path


def is_archived(path):
    return bool(_ARCHIVED.search(path or ""))


def when(v):
    """A time as the database keeps it, as text in UTC, or None."""
    if type(v) not in (int, float) or not v:
        return None
    try:
        micro = v // 1000 if type(v) is int and abs(v) > 10 ** 11 \
            else v * 10 ** 6
        return (EPOCH + datetime.timedelta(microseconds=micro)).isoformat() \
            + "Z"
    except (OverflowError, ValueError):
        return None


def archived_text(blob):
    """The text of an NSAttributedString in a typedstream archive, or None
    when it cannot be read."""
    if not isinstance(blob, bytes) or blob[2:13] != b"streamtyped":
        return None
    at = blob.find(b"NSString")
    at = blob.find(b"\x84\x01+", at) if at >= 0 else -1
    if at < 0:
        return None
    at += 3
    size = blob[at:at + 1]
    if size == b"\x81":
        size, at = blob[at + 1:at + 3], at + 3
    elif size == b"\x82":
        size, at = blob[at + 1:at + 5], at + 5
    else:
        at += 1
    n = int.from_bytes(size, "little")
    if len(blob) < at + n:
        return None
    try:
        return blob[at:at + n].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _rows(db, table):
    got = db.read_table(table, None)
    return got["rows"] if got else []


def _text(v):
    return v if isinstance(v, str) and v else None


def _number(v):
    return v if isinstance(v, int) else 0


def _summary(blob):
    try:
        got = plistlib.loads(blob)
    except Exception:       # a damaged one raises many kinds of error
        return {}
    return got if isinstance(got, dict) else {}


def _short(text, most=80):
    text = " ".join(text.replace("\ufffc", " ").split())
    return text if len(text) <= most else text[:most].rstrip() + "..."


def is_messages(db):
    return {"message", "handle", "chat"} <= {t["name"] for t in db.tables()}


class Reader:
    """A Messages database, with what its rows point to looked up."""

    def __init__(self, db):
        self.db = db
        self.handles = {h.get("ROWID"): _text(h.get("id"))
                        for h in _rows(db, "handle")}
        self.chats = {c.get("ROWID"): c for c in _rows(db, "chat")}
        self.people, self.chat_of, self.files_of = {}, {}, {}
        for j in _rows(db, "chat_handle_join"):
            name = self.handles.get(j.get("handle_id"))
            if name:
                self.people.setdefault(j.get("chat_id"), []).append(name)
        for j in _rows(db, "chat_message_join"):
            self.chat_of.setdefault(j.get("message_id"), []).append(
                j.get("chat_id"))
        self.removed = {j.get("message_id"): j
                        for j in _rows(db, "chat_recoverable_message_join")}
        self.parts = {}
        for p in _rows(db, "recoverable_message_part"):
            self.parts.setdefault(p.get("message_id"), []).append(p)
        attached = {a.get("ROWID"): a for a in _rows(db, "attachment")}
        for j in _rows(db, "message_attachment_join"):
            a = attached.get(j.get("attachment_id"))
            if a:
                self.files_of.setdefault(j.get("message_id"), []).append(a)
        self.rows = _rows(db, "message")
        self.by_guid = {m.get("guid"): m for m in self.rows}

    def text(self, m):
        """(the text of a message, whether there is text that cannot be
        read)."""
        got = _text(m.get("text"))
        if got is None and m.get("attributedBody"):
            got = archived_text(m["attributedBody"])
            return got or None, got is None
        return got, False

    def quoted(self, guid):
        m = self.by_guid.get(guid)
        if m is None:
            return "a message that is not in the database"
        text = self.text(m)[0]
        return "\u201c%s\u201d" % _short(text) if text and _short(text) else \
            "message %s" % m.get("ROWID")

    def event(self, m):
        """What a row that is not a message says, or None for a message."""
        kind = _number(m.get("item_type"))
        act = _number(m.get("group_action_type"))
        other = self.handles.get(m.get("other_handle")) or "someone"
        if not kind:
            return None
        if kind == 1 and act in (0, 1):
            return ("added %s to the conversation" if not act
                    else "removed %s from the conversation") % other
        if kind == 2:
            title = _text(m.get("group_title"))
            return "named the conversation \u201c%s\u201d" % title if title \
                else "took the name off the conversation"
        if kind == 3 and act in (0, 1, 2):
            return ("left the conversation", "changed the group's photo",
                    "removed the group's photo")[act]
        if kind == 4 and not act:
            return "stopped sharing their location" if m.get("share_status") \
                else "started sharing their location"
        return "an entry of a kind Strata does not know (type %s, action %s)" \
            % (kind, act)

    def reaction(self, m):
        """What a reaction says, or None for a row that is not one."""
        kind = _number(m.get("associated_message_type"))
        to = _text(m.get("associated_message_guid"))
        if kind < 1000 or not to:
            return None
        what = self.quoted(re.sub(r"^(?:p:\d+/|bp:)", "", to))
        if kind == 1000:
            return "put a sticker on %s" % what
        gone, base = 3000 <= kind < 4000, kind % 1000 + 2000
        if base == 2006:
            said = "reacted with %s to" % (
                _text(m.get("associated_message_emoji")) or "an emoji")
        elif base == 2007:
            said = "put a sticker on"
        else:
            said = REACTIONS.get(base)
        if said is None or not 2000 <= kind < 4000:
            return "a reaction of a kind Strata does not know (type %s) to " \
                "%s" % (kind, what)
        return ("took back: %s %s" if gone else "%s %s") % (said, what)

    def attachments(self, m):
        out = []
        for a in self.files_of.get(m.get("ROWID"), ()):
            path = _text(a.get("filename"))
            name = _text(a.get("transfer_name")) or \
                (re.split(r"[\\/]", path)[-1] if path else None)
            size = a.get("total_bytes")
            out.append({
                "name": name, "path": path, "type": _text(a.get("mime_type")),
                "bytes": size if type(size) is int and size > 0 else None,
                "preview": bool(a.get("hide_attachment"))})
        return out

    def message(self, m):
        number = m.get("ROWID")
        mine = bool(m.get("is_from_me"))
        text, unread = self.text(m)
        chats = [c for c in self.chat_of.get(number, ())]
        removed = self.removed.get(number)
        if not chats and removed:
            chats = [removed.get("chat_id")]
        event, reaction = self.event(m), self.reaction(m)
        notes, edits = [], []
        info = _summary(m["message_summary_info"]) \
            if m.get("message_summary_info") else {}
        history = info.get("ec")
        for part in (history.values() if isinstance(history, dict) else ()):
            versions = [v for v in part if isinstance(v, dict)] \
                if isinstance(part, list) else []
            for v in versions[:-1]:
                edits.append({"at": when(v.get("d")),
                              "text": archived_text(v.get("t"))})
        if unread:
            notes.append("its text is in a form Strata does not read")
        if info.get("rp") or m.get("date_retracted"):
            at = when(m.get("date_retracted") or m.get("date_edited"))
            notes.append("unsent by its sender%s: %s is no longer kept" % (
                ", at %s or before" % at if at else "",
                "part of it" if text else "what it said"))
        if _text(m.get("thread_originator_guid")):
            notes.append("reply to %s"
                         % self.quoted(m["thread_originator_guid"]))
        if m.get("error"):
            notes.append("marked with error %s%s" % (
                m["error"], ", so it may not have been sent" if mine else ""))
        app = _text(m.get("balloon_bundle_id"))
        if app and not app.endswith("URLBalloonProvider"):
            notes.append("made with %s, whose content is not shown here"
                         % app.rsplit(":", 1)[-1])
        for p in self.parts.get(number, ()):
            said = archived_text(p.get("part_text"))
            notes.append("part of it was deleted%s%s" % (
                " at %s" % when(p.get("delete_date"))
                if when(p.get("delete_date")) else "",
                ": \u201c%s\u201d" % said.replace("\ufffc", "")
                if said else ""))
        if not chats:
            notes.append("not in any conversation the app shows")
        first = self.chats.get(chats[0], {}) if chats else {}
        return {
            "id": number, "at": when(m.get("date")), "from_me": mine,
            "sender": None if mine else self.handles.get(m.get("handle_id")),
            "chat": _text(first.get("chat_identifier")),
            "chat_name": _text(first.get("display_name")),
            "people": self.people.get(chats[0], []) if chats else [],
            "kind": "event" if event else "reaction" if reaction
            else "message",
            "text": event or reaction or text, "edits": edits,
            "service": _text(m.get("service")),
            "own": _text(m.get("destination_caller_id")),
            "read_at": when(m.get("date_read")),
            "delivered_at": when(m.get("date_delivered")) if mine else None,
            "removed": bool(removed),
            "removed_at": when(removed.get("delete_date"))
            if removed else None,
            "attachments": self.attachments(m), "notes": notes}


def read(db):
    """{"messages", "findings"} of a Messages database, or None when it is
    not one."""
    if not is_messages(db):
        return None
    r = Reader(db)
    return {"messages": [r.message(m) for m in r.rows],
            "findings": _gone(db, r.rows)}


def _ranges(numbers):
    out = []
    for n in numbers:
        if out and out[-1][1] == n - 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def _gone(db, rows):
    """What the database says of messages it no longer has, as sentences."""
    out = []
    there = {m.get("ROWID") for m in rows}
    last = next((s.get("seq") for s in _rows(db, "sqlite_sequence")
                 if s.get("name") == "message"), None)
    if type(last) is int and 0 < last - len(there) and last < 1 << 32:
        missing = _ranges(n for n in range(1, last + 1) if n not in there)
        many = sum(b - a + 1 for a, b in missing)
        shown = ", ".join("%d" % a if a == b else "%d to %d" % (a, b)
                          for a, b in missing[:10])
        out.append(
            "Messages are numbered in the order they were added. Of the "
            "numbers 1 to %s, %s are not there (%s%s): those messages were "
            "deleted, or replaced when messages were synchronised."
            % (format(last, ","), format(many, ","), shown,
               " and more" if len(missing) > 10 else ""))
    noted = {t.get("guid") for name in ("deleted_messages",
                                        "sync_deleted_messages")
             for t in _rows(db, name)}
    if noted:
        out.append("The database notes %s deleted message%s, by an "
                   "identifier only." % (format(len(noted), ","),
                                         "s"[:len(noted) > 1]))
    return out


def recovered(db, limit=5000):
    """Messages left in the file that its tables no longer have."""
    if not is_messages(db):
        return []
    layout = next(t["layout"] for t in db.tables() if t["name"] == "message")
    names = layout["stored"]
    if "guid" not in names or "date" not in names:
        return []
    found = [(r["values"], r["rowid"], None, "deleted in the -wal file")
             for r in db.rows_before_wal() if r["table"] == "message"]
    found += [(r["values"], r.get("rowid"), r.get("page"), r.get("source"))
              for r in db.recover(limit=limit)["records"]
              if not r.get("table")]
    r = Reader(db)
    seen, out = set(r.by_guid), []
    for vals, number, page, source in found:
        # A row from before the last columns were added has fewer.
        if not 20 <= len(vals) <= len(names):
            continue
        m = dict(zip(names, vals))
        guid = m.get("guid")
        if not isinstance(guid, str) or not _GUID.match(guid) \
                or guid in seen or type(m.get("date")) is not int:
            continue
        seen.add(guid)
        m["ROWID"] = number
        got = r.message(m)
        got.update({"deleted": True, "page": page, "from": source})
        got["notes"] = [n for n in got["notes"]
                        if not n.startswith("not in any conversation")]
        if not got["from_me"] and got["sender"] is None and \
                m.get("handle_id"):
            got["notes"].append("its sender (number %s) is no longer in the "
                                "database" % m["handle_id"])
        out.append(got)
    return out
