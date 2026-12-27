"""The Messages app's database, on a small one laid out as macOS 13 and later
lay it out. Real ones are compared with other tools, and with what people are
known to have sent, by tests/crosscheck_macrecords.py."""
import os
import plistlib
import shutil
import sqlite3
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))

from crosscheck_knownartefacts import Strata                      # noqa: E402
from engine import applemessages, sqlitedb                        # noqa: E402

A, B = "+6421000001", "b@example.com"
GUID = "00000000-0000-0000-0000-%012d"


def archived(text):
    """An NSAttributedString as Messages keeps it, up to its text."""
    raw = text.encode("utf-8")
    size = bytes([len(raw)]) if len(raw) < 0x80 else \
        b"\x81" + len(raw).to_bytes(2, "little")
    return (b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x19"
            b"NSMutableAttributedString\x00\x84\x84\x12NSAttributedString\x00"
            b"\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x0fNSMutableString"
            b"\x01\x84\x84\x08NSString\x01\x95\x84\x01+" + size + raw
            + b"\x86\x84\x02iI\x01")


def at(minute):
    """A time of 2024-01-15, as the database keeps it."""
    return (727000000 + 60 * minute) * 10 ** 9 + 123456000


COLUMNS = ("text TEXT, handle_id INTEGER DEFAULT 0, attributedBody BLOB, "
           "service TEXT, error INTEGER DEFAULT 0, date INTEGER, "
           "date_read INTEGER, date_delivered INTEGER, is_from_me INTEGER "
           "DEFAULT 0, item_type INTEGER DEFAULT 0, other_handle INTEGER "
           "DEFAULT 0, group_title TEXT, group_action_type INTEGER DEFAULT 0, "
           "share_status INTEGER DEFAULT 0, associated_message_guid TEXT, "
           "associated_message_type INTEGER DEFAULT 0, balloon_bundle_id "
           "TEXT, message_summary_info BLOB, destination_caller_id TEXT, "
           "thread_originator_guid TEXT, date_retracted INTEGER, "
           "date_edited INTEGER, associated_message_emoji TEXT")


def build(path, rows=()):
    con = sqlite3.connect(path)
    con.executescript("""
    PRAGMA secure_delete=OFF;
    CREATE TABLE message (ROWID INTEGER PRIMARY KEY AUTOINCREMENT,
      guid TEXT UNIQUE NOT NULL, %s);
    CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT);
    CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT,
      chat_identifier TEXT, display_name TEXT);
    CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
    CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER,
      message_date INTEGER, PRIMARY KEY (chat_id, message_id));
    CREATE TABLE chat_recoverable_message_join (chat_id INTEGER,
      message_id INTEGER, delete_date INTEGER,
      PRIMARY KEY (chat_id, message_id));
    CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, guid TEXT,
      filename TEXT, mime_type TEXT, transfer_name TEXT, total_bytes INTEGER,
      hide_attachment INTEGER DEFAULT 0);
    CREATE TABLE message_attachment_join (message_id INTEGER,
      attachment_id INTEGER);
    CREATE TABLE deleted_messages (ROWID INTEGER PRIMARY KEY, guid TEXT);
    """ % COLUMNS)
    con.executemany("INSERT INTO handle VALUES (?,?,?)",
                    [(1, A, "SMS"), (2, B, "iMessage")])
    con.executemany("INSERT INTO chat VALUES (?,?,?,?)", [
        (1, "SMS;-;" + A, A, ""), (2, "iMessage;+;chat7", "chat7", "Trip")])
    con.executemany("INSERT INTO chat_handle_join VALUES (?,?)",
                    [(1, 1), (2, 1), (2, 2)])
    for chat, row in rows:
        add(con, chat, **row)
    con.commit()
    return con


def add(con, chat, **row):
    n = row.pop("n", None) or con.execute(
        "SELECT coalesce(max(ROWID),0)+1 FROM message").fetchone()[0]
    row = dict({"ROWID": n, "guid": GUID % n, "date": at(n),
                "service": "iMessage"}, **row)
    con.execute("INSERT INTO message (%s) VALUES (%s)" % (
        ",".join(row), ",".join("?" * len(row))), list(row.values()))
    if chat:
        con.execute("INSERT INTO chat_message_join VALUES (?,?,?)",
                    (chat, n, row["date"]))


def fuzz_seed():
    """A database with some of each kind of row, one of them deleted."""
    folder = tempfile.mkdtemp()
    try:
        path = os.path.join(folder, "chat.db")
        summary = plistlib.dumps({
            "ust": True, "rp": [1], "otr": {"0": {"lo": 0, "le": 3}},
            "ec": {"0": [{"d": 727000000.0, "t": archived("one")},
                         {"d": 727000060.0, "t": archived("two")}]}},
            fmt=plistlib.FMT_BINARY)
        con = build(path, [
            (1, {"text": "message %d of many" % n, "handle_id": 1})
            for n in range(1, 9)] + [
            (2, {"attributedBody": archived("two"), "handle_id": 2,
                 "message_summary_info": summary, "date_edited": at(3)}),
            (2, {"item_type": 1, "handle_id": 2, "other_handle": 1}),
            (2, {"associated_message_type": 2001, "handle_id": 2,
                 "associated_message_guid": "p:0/" + GUID % 9})])
        con.execute("DELETE FROM chat_message_join WHERE message_id=3")
        con.execute("DELETE FROM message WHERE ROWID=3")
        con.commit()
        con.close()
        with open(path, "rb") as f:
            return f.read()
    finally:
        shutil.rmtree(folder, True)


class Messages(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "chat.db")

    def open(self):
        with open(self.path, "rb") as f:
            return sqlitedb.open_db(f.read())

    def one(self, chat, **row):
        build(self.path, [(chat, row)]).close()
        return applemessages.read(self.open())["messages"][0]

    def test_a_message_in_each_direction(self):
        con = build(self.path, [
            (1, {"text": "hello", "handle_id": 1, "service": "SMS",
                 "date_read": at(9)}),
            (1, {"text": "hi", "handle_id": 1, "is_from_me": 1,
                 "date_delivered": at(3), "date_read": at(4),
                 "destination_caller_id": "+6421999"}),
            (2, {"text": "all", "handle_id": 2})])
        con.close()
        got = applemessages.read(self.open())
        self.assertEqual(got["findings"], [])
        a, b, c = got["messages"]
        self.assertEqual(
            (a["at"], a["sender"], a["from_me"], a["chat"], a["service"],
             a["text"], a["read_at"], a["delivered_at"]),
            ("2024-01-15T08:27:40.123456Z", A, False, A, "SMS", "hello",
             "2024-01-15T08:35:40.123456Z", None))
        self.assertEqual(
            (b["sender"], b["from_me"], b["own"], b["delivered_at"][11:16],
             b["read_at"][11:16]),
            (None, True, "+6421999", "08:29", "08:30"))
        self.assertEqual((c["chat_name"], c["people"], c["sender"]),
                         ("Trip", [A, B], B))

    def test_whole_seconds_of_older_systems(self):
        self.assertEqual(self.one(1, text="x", date=400000000)["at"],
                         "2013-09-04T15:06:40Z")

    def test_text_that_only_the_archive_has(self):
        for text in ("short \u2713", "long " * 100):
            m = self.one(1, handle_id=1, attributedBody=archived(text))
            self.assertEqual((m["text"], m["notes"]), (text, []))
            os.remove(self.path)
        m = self.one(1, handle_id=1, attributedBody=archived("cut")[:-9])
        self.assertIsNone(m["text"])
        self.assertIn("does not read", m["notes"][0])

    def test_edited_and_unsent(self):
        info = plistlib.dumps({"ep": [0], "otr": {"0": {"lo": 0, "le": 5}},
                               "ec": {"0": [
                                   {"d": 727000060.5, "t": archived("first")},
                                   {"d": 727000120.0, "t": archived("then")}]}},
                              fmt=plistlib.FMT_BINARY)
        m = self.one(1, text="then", handle_id=1, date_edited=at(2),
                     message_summary_info=info)
        self.assertEqual(m["edits"], [{"at": "2024-01-15T08:27:40.500000Z",
                                       "text": "first"}])
        os.remove(self.path)
        info = plistlib.dumps({"rp": [0]}, fmt=plistlib.FMT_BINARY)
        m = self.one(1, handle_id=1, date_edited=at(2),
                     message_summary_info=info)
        self.assertIsNone(m["text"])
        self.assertTrue(m["notes"][0].startswith("unsent by its sender"))

    def test_what_is_not_a_message(self):
        build(self.path, [
            (2, {"text": "the plan", "handle_id": 2}),
            (2, {"handle_id": 1, "associated_message_type": 2001,
                 "associated_message_guid": "p:0/" + GUID % 1,
                 "text": "Liked \u201cthe plan\u201d"}),
            (2, {"handle_id": 1, "associated_message_type": 3001,
                 "associated_message_guid": "bp:" + GUID % 1}),
            (2, {"handle_id": 1, "associated_message_type": 2006,
                 "associated_message_emoji": "\U0001f389",
                 "associated_message_guid": "p:0/" + GUID % 99}),
            (2, {"handle_id": 2, "item_type": 1, "other_handle": 1}),
            (2, {"handle_id": 2, "item_type": 2, "group_title": "Trip"}),
            (2, {"handle_id": 2, "item_type": 3}),
            (2, {"handle_id": 2, "item_type": 77}),
            (2, {"handle_id": 2, "text": "yes",
                 "thread_originator_guid": GUID % 1})]).close()
        got = applemessages.read(self.open())["messages"]
        self.assertEqual([(m["kind"], m["text"]) for m in got[1:8]], [
            ("reaction", "liked \u201cthe plan\u201d"),
            ("reaction", "took back: liked \u201cthe plan\u201d"),
            ("reaction", "reacted with \U0001f389 to a message that is not "
                         "in the database"),
            ("event", "added %s to the conversation" % A),
            ("event", "named the conversation \u201cTrip\u201d"),
            ("event", "left the conversation"),
            ("event", "an entry of a kind Strata does not know (type 77, "
                      "action 0)")])
        self.assertEqual(got[8]["notes"], ["reply to \u201cthe plan\u201d"])

    def test_deleted_messages(self):
        con = build(self.path, [
            (1, {"text": "message %d of many" % n, "handle_id": 1, "n": n})
            for n in range(1, 41)])
        con.execute("DELETE FROM chat_message_join WHERE message_id=7")
        con.execute("INSERT INTO chat_recoverable_message_join VALUES "
                    "(1, 7, ?)", (at(50),))
        for n in (3, 20, 21):
            con.execute("DELETE FROM chat_message_join WHERE message_id=?",
                        (n,))
            con.execute("DELETE FROM message WHERE ROWID=?", (n,))
        con.execute("INSERT INTO deleted_messages (guid) VALUES (?)",
                    (GUID % 3,))
        con.commit()
        con.close()
        db = self.open()
        got = applemessages.read(db)
        kept = [m for m in got["messages"] if m["removed"]]
        self.assertEqual([(m["id"], m["chat"], m["text"], m["removed_at"])
                          for m in kept], [(7, A, "message 7 of many",
                                            applemessages.when(at(50)))])
        self.assertIn("1 to 40, 3 are not there (3, 20 to 21)",
                      got["findings"][0])
        self.assertIn("1 deleted message,", got["findings"][1])
        back = applemessages.recovered(db)
        self.assertTrue(back)
        for m in back:
            self.assertIn(m["text"], ["message %d of many" % n
                                      for n in (3, 20, 21)])
            self.assertEqual((m["sender"], m["deleted"]), (A, True))

    def test_where_an_attached_file_is(self):
        place = applemessages.place
        self.assertEqual(place("~/Library/x", "/Users/a"),
                         "/Users/a/Library/x")
        self.assertEqual(place("/var/mobile/x", "/private/var/mobile"),
                         "/private/var/mobile/x")
        self.assertEqual(place("/Users/a/x", "/copy/Users/a"),
                         "/copy/Users/a/x")
        self.assertEqual(place(None, "/Users/a"), "")

    def test_on_a_volume(self):
        home = os.path.join(self.dir, "disk", "Users", "a", "Library",
                            "Messages")
        os.makedirs(os.path.join(home, "Attachments"))
        os.makedirs(os.path.join(home, "Archive", "2014-01-01"))
        self.path = os.path.join(home, "chat.db")
        con = build(self.path, [(1, {"text": "\ufffc", "handle_id": 1}),
                                (1, {"text": "b", "handle_id": 1})])
        for n, name in ((1, "here.jpg"), (2, "gone.jpg")):
            con.execute("INSERT INTO attachment VALUES (?,?,?,?,?,?,0)", (
                n, "g%d" % n, "~/Library/Messages/Attachments/" + name,
                "image/jpeg", name, 4))
            con.execute("INSERT INTO message_attachment_join VALUES (1, ?)",
                        (n,))
        con.commit()
        con.close()
        for name in (os.path.join("Attachments", "here.jpg"),
                     os.path.join("Archive", "2014-01-01", "B.ichat")):
            with open(os.path.join(home, name), "wb") as f:
                f.write(b"data")
        s = Strata(os.path.join(self.dir, "disk"))
        try:
            got = s.task("messages")
        finally:
            s.close()
        self.assertEqual([m["text"] for m in got["messages"]],
                         ["b", "\ufffc"])
        self.assertEqual([(a["name"], bool(a["entry"]))
                          for a in got["messages"][1]["attachments"]],
                         [("here.jpg", True), ("gone.jpg", False)])
        self.assertTrue(any("B.ichat" in f for f in got["findings"]))


if __name__ == "__main__":
    unittest.main()
