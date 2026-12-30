"""A Linux computer's own records: its journal, text logs, sign-ins and shell
histories."""

import bz2
import datetime
import gzip
import lzma
import os
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import journal, linuxlogs, logins, shellhist, syslogs  # noqa: E402
from crosscheck_knownartefacts import Strata                    # noqa: E402

BOOT = bytes(range(16))
START = 1650000000000000


def lz4(data):
    """One LZ4 block of literals only."""
    n = len(data) - 15
    return b"\xf0" + b"\xff" * (n // 255) + bytes([n % 255]) + data


def build(entries, compact=False, flags=0, damage=None, declared=None):
    """A journal as systemd lays it out: each field once, each entry pointing
    at its fields."""
    out, places = bytearray(256), {}

    def put(kind, body, flag=0):
        at = len(out)
        raw = struct.pack("<BB6xQ", kind, flag, 16 + len(body)) + body
        out.extend(raw + bytes(-len(raw) % 8))
        return at

    for n, fields in enumerate(entries):
        where = []
        for name, value in fields.items():
            raw = name.encode() + b"=" + value.encode()
            if raw not in places:
                stored, flag = raw, 0
                if len(raw) > 512:
                    flag = {journal.XZ: 1, journal.LZ4: 2}[
                        flags & (journal.XZ | journal.LZ4)]
                    stored = lzma.compress(raw) if flag == 1 else \
                        struct.pack("<Q", len(raw)) + lz4(raw)
                places[raw] = put(1, bytes(56 if compact else 48) + stored,
                                  flag)
            where.append(places[raw])
        items = b"".join(struct.pack("<L", x) if compact
                         else struct.pack("<2Q", x, 0) for x in where)
        put(3, struct.pack("<3Q", n + 1, START + n * 1000000, n) + BOOT
            + bytes(8) + items)
        if damage == n:
            out.extend(b"\xff" * 48)
    out[:8] = journal.SIGNATURE
    struct.pack_into("<L", out, 12, flags | (journal.COMPACT if compact
                                             else 0))
    out[40:56] = b"m" * 16
    struct.pack_into("<2Q", out, 88, 256, len(out) - 256)
    struct.pack_into("<Q", out, 152, len(entries) if declared is None
                     else declared)
    return bytes(out) + bytes(100000)


ENTRIES = [
    {"MESSAGE": "Accepted password for ann from 10.0.0.5 port 22 ssh2",
     "SYSLOG_IDENTIFIER": "sshd", "_PID": "41", "_HOSTNAME": "box"},
    {"MESSAGE": "long " * 400, "_COMM": "app", "_HOSTNAME": "box"},
    {"MESSAGE": "\u6771\u4eac", "_COMM": "app", "IGNORED": "x"},
]


class Journals(unittest.TestCase):
    def test_every_form(self):
        for flags in (journal.XZ, journal.LZ4):
            for compact in (False, True):
                j = journal.Journal(build(ENTRIES, compact, flags))
                got = list(j.entries())
                self.assertEqual([e.get("MESSAGE") for e in got],
                                 [e["MESSAGE"] for e in ENTRIES])
                self.assertEqual(got[0]["_PID"], "41")
                self.assertEqual(got[2]["realtime"], START + 2000000)
                self.assertNotIn("IGNORED", got[2])
                self.assertEqual((j.skipped, j.unreadable), (0, 0))

    def test_entries_after_damage(self):
        j = journal.Journal(build(ENTRIES, flags=journal.LZ4, damage=0))
        self.assertEqual(len(list(j.entries())), 3)
        self.assertEqual(j.skipped, 48)

    def test_what_is_not_a_journal(self):
        good = build(ENTRIES[:1])
        for bad in (b"", b"LPKSHHRH", bytes(5000),
                    good[:12] + b"\0\1\0\0" + good[16:],
                    good[:88] + b"\xff" * 8 + good[96:]):
            with self.assertRaises(journal.JournalError):
                journal.Journal(bad)

    def test_cut_anywhere(self):
        good = build(ENTRIES, flags=journal.LZ4)
        for n in range(journal.HEAD, 3200, 7):
            try:
                list(journal.Journal(good[:n]).entries())
            except journal.JournalError:
                pass


def utmp(kind, line="", user="", host="", sec=0, pid=1, addr=b"", large=False):
    form = logins._LARGE if large else logins._SMALL
    return form.pack(kind, pid, line.encode(), b"", user.encode(),
                     host.encode(), 0, 0, 0, sec, 5, addr.ljust(16, b"\0"))


class Logins(unittest.TestCase):
    def read(self, *rows):
        return logins.records(b"".join(rows))

    def test_both_sizes_of_record(self):
        for large in (False, True):
            rows, left, odd = self.read(
                utmp(2, "~", "reboot", "6.1.0", 1650000000, large=large),
                utmp(7, "pts/0", "ann", "10.0.0.5", 1650000100, 41,
                     bytes([10, 0, 0, 5]), large))
            self.assertEqual((len(rows), left, odd), (2, 0, 0))
            self.assertEqual(rows[1]["user"], "ann")
            self.assertEqual(rows[1]["address"], "10.0.0.5")
            self.assertEqual(rows[1]["time"], "2022-04-15T05:21:40.000005Z")

    def test_how_sessions_end(self):
        t = 1650000000
        rows, _, _ = self.read(
            utmp(2, "~", "reboot", "6.1", t),
            utmp(7, "tty1", "ann", "", t + 10),
            utmp(8, "tty1", "", "", t + 20),
            utmp(7, "tty1", "bob", "", t + 30),
            utmp(7, "tty1", "cat", "", t + 40),
            utmp(1, "~", "shutdown", "6.1", t + 50),
            utmp(2, "~", "reboot", "6.1", t + 60),
            utmp(7, "tty2", "dan", "", t + 70),
            utmp(2, "~", "reboot", "6.1", 3),
            utmp(7, "tty3", "eve", "", t + 90))
        got = [(x["user"], x["ended_by"], (x["end"] or "")[14:19])
               for x in logins.sessions(rows) if x["kind"] == "session"]
        self.assertEqual(got, [
            ("ann", "end", "20:20"), ("bob", "next", "20:40"),
            ("cat", "stop", "20:50"),
            # The computer started with its clock in 1970: no end is known.
            ("dan", "crash", ""), ("eve", None, "")])

    def test_damaged(self):
        good = utmp(7, "tty1", "ann", "", 1650000000)
        rows, left, odd = logins.records(
            good + b"\xff" * 384 + bytes(384) + good + b"tail")
        self.assertEqual((len(rows), left, odd), (2, 4, 1))

    def test_last_sign_ins(self):
        one = struct.pack("<I32s256s", 1650000000, b"pts/0", b"host")
        data = bytes(292 * 1000) + one + bytes(292 * 99000) + one
        reads = []

        def read_at(at, n):
            reads.append(n)
            return data[at:at + n]

        names = logins.accounts(b"root:x:0:0::/:\nann:x:1000:1::/:\n"
                                b"far:x:100001:1::/:\n")
        got = logins.last_seen(read_at, len(data), names)
        self.assertEqual([(r["uid"], r["user"], r["line"]) for r in got],
                         [(1000, "ann", "pts/0"), (100001, "far", "pts/0")])
        self.assertLess(sum(reads), 21 << 20)


class Shells(unittest.TestCase):
    def of(self, data, shell):
        return [(r["line"], r["command"], r.get("time"))
                for r in shellhist.commands(data, shell)]

    def test_bash(self):
        self.assertEqual(self.of(
            b"ls\n#1650000000\ncd /tmp\necho 1\n# not a time\n", "bash"), [
                (1, "ls", None), (3, "cd /tmp", "2022-04-15T05:20:00Z"),
                (4, "echo 1", None), (5, "# not a time", None)])

    def test_zsh(self):
        # zsh writes the last byte of "\u00e3" (0xa3) and others as two.
        self.assertEqual(self.of(
            b": 1650000000:5;for i\\\ndone\nplain\n: 1650000001:0;x \x83\xe3\n",
            "zsh"), [
                (1, "for i\ndone", "2022-04-15T05:20:00Z"),
                (3, "plain", None),
                (4, "x \\xc3", "2022-04-15T05:20:01Z")])

    def test_fish(self):
        self.assertEqual(self.of(
            b"- cmd: echo a\\nb\n  when: 1650000000\n  paths:\n    - x\n"
            b"- cmd: ls\n", "fish"), [
                (1, "echo a\nb", "2022-04-15T05:20:00Z"), (5, "ls", None)])

    def test_names(self):
        for name, shell in ((".bash_history", "bash"), ("history.txt", None),
                            (".bash_history-01234.tmp", "bash"),
                            (".zsh_history.new", "zsh"), ("fish_history",
                                                          "fish")):
            self.assertEqual(shellhist.shell_of(name), shell)


OLD = (b"Dec 30 23:59:59 box sshd[7]: Failed password for ann from ::1\n"
       b"Jan  2 00:00:01 box sudo:     ann : TTY=pts/0 ; PWD=/ ; USER=root ; "
       b"COMMAND=/bin/ls\n"
       b"Feb 14 16:30:14 box kernel: [    1.0] usb 1-1\n")


class TextLogs(unittest.TestCase):
    WHEN = datetime.datetime(2022, 2, 14, 16, 30, 14)

    def times(self, data, dated):
        return [r["time"] for r in syslogs.parse(data, dated)[0]]

    def test_years(self):
        self.assertEqual(self.times(OLD, self.WHEN), [
            "2021-12-30T23:59:59", "2022-01-02T00:00:01",
            "2022-02-14T16:30:14"])
        self.assertEqual(self.times(OLD, None), [None] * 3)
        # 29 February, in a file last written the year after.
        self.assertEqual(self.times(
            b"Feb 29 01:00:00 box a: b\n", datetime.datetime(2022, 1, 1)),
            ["2020-02-29T01:00:00"])
        # A clock that was set back is not a new year.
        self.assertEqual(self.times(
            b"Feb 14 10:00:00 box a: b\nFeb 14 09:00:00 box a: c\n",
            self.WHEN), ["2022-02-14T10:00:00", "2022-02-14T09:00:00"])
        # Nor is one set back over the new year.
        self.assertEqual(self.times(
            b"Jan  2 00:00:00 box a: b\nDec 30 00:00:00 box a: c\n"
            b"Jan  3 00:00:00 box a: d\n", self.WHEN),
            ["2022-01-02T00:00:00", "2021-12-30T00:00:00",
             "2022-01-03T00:00:00"])

    def test_a_log_that_says_a_part_twice(self):
        def lines(*days):
            return b"".join(b"Jan %2d 10:00:00 box a[%d]: b\n" % (d, d)
                            for d in days)

        def years(data, dated=self.WHEN):
            return [t[:4] for t in self.times(data, dated)]
        part = lines(1, 2, 3, 20)
        self.assertEqual(years(part * 3), ["2022"] * 12)
        # A stretch that shares nothing with the others, months from them if
        # it were of another year.
        self.assertEqual(years(lines(12, 15) + part + part), ["2022"] * 10)
        # One line that is the same in two years is chance.
        year = b"".join(b"%s 10 10:00:00 box a: b\n" % m.encode()
                        for m in ("Jan", "Apr", "Jul", "Oct", "Dec"))
        self.assertEqual(years(year + lines(9) + b"Jan 10 10:00:00 box a: b\n"),
                         ["2021"] * 5 + ["2022"] * 2)
        # Older lines added at the end, in a file that was last written when
        # the lines before them were: those are not of the year before.
        late = b"".join(b"Feb 10 13:30:0%d box a: %d\n" % (n, n)
                        for n in range(3))
        self.assertEqual(years(late + lines(5, 6, 7), datetime.datetime(
            2022, 2, 10, 13, 30, 5)), ["2022"] * 6)
        self.assertEqual(years(late + lines(5, 6, 7), datetime.datetime(
            2022, 1, 7, 10, 0, 1)), ["2021"] * 3 + ["2022"] * 3)
        # Two parts said twice, each of its own year.
        self.assertEqual(years(year + year + part + part),
                         ["2021"] * 10 + ["2022"] * 8)

    def test_the_newer_form(self):
        rows, other = syslogs.parse(
            b"2024-05-01T10:00:00.123456+02:00 box sshd[9]: hello\nnoise\n\0\0",
            None)
        self.assertEqual(rows[0]["time"], "2024-05-01T08:00:00.123456Z")
        self.assertEqual((rows[0]["program"], rows[0]["pid"],
                          rows[0]["text"], other), ("sshd", "9", "hello", 1))

    def test_compressed(self):
        for pack in (gzip.compress, lzma.compress, bz2.compress, bytes):
            self.assertEqual(syslogs.content(pack(OLD)), (OLD, None))
        two = gzip.compress(OLD) + gzip.compress(OLD)
        self.assertEqual(syslogs.content(two), (OLD * 2, None))
        # What comes before damage, or before the end of a cut file.
        long = b"".join(b"Feb 14 16:30:14 box a: %d\n" % (i * i)
                        for i in range(60000))
        for pack in (gzip.compress, lzma.compress, bz2.compress):
            raw = pack(long)
            at = len(raw) * 3 // 4
            for bad in (raw[:at], raw[:at] + bytes(64) + raw[at + 64:]):
                got, note = syslogs.content(bad)
                self.assertEqual(note, "part")
                self.assertTrue(got and long.startswith(got[:len(got) // 2]))
        self.assertEqual(syslogs.content(b"\x1f\x8b\x08\0junkjunkjunk")[1],
                         "damaged")

    def test_names(self):
        for name, yes in (("auth.log", 1), ("auth.log.2.gz", 1), ("secure", 1),
                          ("messages-20220201.xz", 1), ("syslog.txt", 0),
                          ("mysyslog", 0)):
            self.assertEqual(syslogs.is_log(name), bool(yes), name)

    def test_what_lines_are_about(self):
        for program, text, about in (
                ("sshd", "Accepted publickey for ann from ::1", "signin"),
                ("sshd", "Invalid user x from ::1", "failed"),
                ("sudo", "ann : TTY=x ; COMMAND=/bin/ls", "command"),
                ("useradd", "new user: name=eve", "account"),
                ("CRON", "session opened for user root by (uid=0)", None),
                ("app", "nothing", None)):
            self.assertEqual(syslogs.about(program, text), about, text)


class Together(unittest.TestCase):
    def sweep(self, zone=None, **more):
        j = build(ENTRIES, flags=journal.LZ4)
        files = [("auth.log", "/var/log/auth.log", "text",
                  lambda n: OLD, len(OLD), "2022-02-14T21:30:14Z", False),
                 ("system.journal", "/var/log/journal/a/system.journal",
                  "journal", lambda n: j, len(j), None, False),
                 ("system.journal", "/var/log/journal/a/system.journal",
                  "journal", lambda n: j, len(j), None, True),
                 ("bad.journal", "/x/bad.journal", "journal",
                  lambda n: b"zz", 2, None, True)]
        return linuxlogs.sweep(files, zone, **more)

    def test_one_list_by_time(self):
        got = self.sweep({"name": "X", "offset_minutes": -300})
        self.assertEqual([e["time"][:16] for e in got["events"]], [
            "2021-12-30T23:59", "2022-01-02T00:00", "2022-02-14T16:30",
            "2022-04-15T05:20", "2022-04-15T05:20", "2022-04-15T05:20"])
        self.assertEqual([e.get("about") for e in got["events"][:4]],
                         ["failed", "command", None, "signin"])
        self.assertTrue(got["guessed"])
        # The deleted copy adds nothing, and says so.
        self.assertEqual(got["logs"][2]["findings"], [("journal_again", 3)])
        self.assertIn("not a systemd journal", got["logs"][3]["error"])

    def test_entries_about_people_are_kept(self):
        got = self.sweep(max_events=1)
        self.assertEqual((got["total_events"], len(got["events"])), (6, 4))
        self.assertTrue(got["truncated"])


class OnAVolume(unittest.TestCase):
    """What the three views answer of a folder."""

    def ask(self, route, files):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for path, data in files.items():
            at = os.path.join(d, path)
            os.makedirs(os.path.dirname(at), exist_ok=True)
            with open(at, "wb") as f:
                f.write(data)
            os.utime(at, (1644856214, 1644856214))      # 14 February 2022
        s = Strata(d)
        try:
            return s.task(route)
        finally:
            s.close()

    def test_logs(self):
        got = self.ask("linuxlogs", {
            "var/log/auth.log": OLD,
            "var/log/journal/0a/system.journal":
                build(ENTRIES, flags=journal.LZ4),
            "var/log/dpkg.log": b"x\n", "var/log/wtmp": utmp(2),
            "home/ann/syslog": OLD})
        self.assertEqual(got["total_events"], 6)
        self.assertEqual([x["source"] for x in got["logs"]], [
            "/var/log/auth.log", "/var/log/journal/0a/system.journal"])
        self.assertEqual(got["logs"][0]["entry"]["name"], "auth.log")
        # The year is worked out, no zone was found, one file is not read.
        self.assertIn("time zone was not found", got["findings"][0])
        self.assertIn("one event to several logs", got["findings"][1])
        self.assertIn("dpkg.log", got["findings"][2])
        self.assertNotIn("wtmp", got["findings"][2])

    def test_sign_ins(self):
        t = 1650000000
        got = self.ask("logins", {
            # Older files come first, so a session can end in the next one.
            "var/log/wtmp.1": utmp(2, "~", "reboot", "5.1", t)
            + utmp(7, "tty1", "ann", "", t + 9),
            "var/log/wtmp": utmp(8, "tty1", "", "", t + 99) + b"tail",
            "var/log/btmp": utmp(6, "ssh:notty", "root", "10.0.0.9", t + 5),
            "var/log/lastlog": bytes(292 * 7) + struct.pack(
                "<I32s256s", t + 9, b"tty1", b""),
            "etc/passwd": b"ann:x:7:7::/home/ann:/bin/sh\n",
            "var/lib/wtmpdb/wtmp.db": b"SQLite"})
        self.assertEqual([(x["kind"], x.get("user"), x["source"][9:])
                          for x in got["items"]], [
            ("last", "ann", "lastlog"), ("session", "ann", "wtmp.1"),
            ("failed", "root", "btmp"), ("boot", None, "wtmp.1")])
        ended, = [x for x in got["items"] if x["kind"] == "session"]
        self.assertEqual((ended["ended_by"], ended["end"][:19]),
                         ("end", "2022-04-15T05:21:39"))
        self.assertIn("/var/log/wtmp: the last record is cut short",
                      got["findings"][0])
        self.assertIn("wtmp.db", got["findings"][1])

    def test_commands(self):
        got = self.ask("commands", {
            "root/.bash_history": b"#1650000000\nid\n",
            "home/ann/.zsh_history": b"ls\n",
            "home/bob/.bash_history": b"\0\1\2"})
        self.assertEqual([(x["command"], x.get("time"),
                           got["files"][x["file"]]["path"])
                          for x in got["items"]], [
            ("ls", None, "/home/ann/.zsh_history"),
            ("id", "2022-04-15T05:20:00Z", "/root/.bash_history")])
        self.assertIn("bob", got["findings"][0])


if __name__ == "__main__":
    unittest.main()
