"""The Mail screen over a whole volume: what could not be read is said."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ext4
from engine import server
import test_whole_volume_unlock as whole

MAIL = (b"From a@example.org Sat Jan  6 10:00:00 2024\n"
        b"From: a@example.org\nSubject: hello\n"
        b"Date: Sat, 06 Jan 2024 10:00:00 +0000\n\nText\n")


class Fs(object):
    name = "HFS+"

    def __init__(self, damaged):
        self.damaged = damaged

    def listdir(self, node, path):
        return [{"name": n, "path": "/" + n, "is_dir": False,
                 "size": len(MAIL), "cnid": 20 + i, "deleted": False}
                for i, n in enumerate(("Inbox", "letters"))]

    def read_file(self, entry, max_bytes=None):
        if entry["name"] in self.damaged:
            raise ValueError("a damaged file")
        return MAIL[:max_bytes]


class MailOnAVolume(unittest.TestCase):

    def mail(self, *damaged):
        t = whole.WholeVolume("task")
        t.data = imagebuild_ext4.build_ext4()
        t.open()
        self.addCleanup(t.doCleanups)
        with mock.patch.object(server.Session, "fs",
                               lambda self, part, **kw: Fs(damaged)):
            return t.task("/api/mail", {"part": 0})

    def test_a_file_that_cannot_be_read_is_not_passed_over_in_silence(self):
        r = self.mail("letters")
        self.assertEqual([s["path"] for s in r["stores"]], ["/Inbox"])
        self.assertEqual(r["findings"], [
            "1 file(s) could not be read, so whether they hold mail is not "
            "known. The first is /letters"])

    def test_nothing_is_said_when_all_was_read(self):
        r = self.mail()
        self.assertEqual((len(r["stores"]), r["count"], r["findings"]),
                         (2, 2, []))

    def test_the_files_of_outlook_express_are_named(self):
        with mock.patch.object(Fs, "read_file", lambda self, e, m=None: (
                b"\xcf\xad\x12\xfe\xc5\xfdto" + bytes(99))[:m]):
            r = self.mail()
        self.assertEqual((r["stores"], len(r["findings"])), ([], 1))
        self.assertIn("2 mail file(s) of Outlook Express", r["findings"][0])
        self.assertIn("/Inbox", r["findings"][0])


if __name__ == "__main__":
    unittest.main()
