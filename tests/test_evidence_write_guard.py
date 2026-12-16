"""Nothing Strata writes may land on evidence.

Exports, manifests, reports and case folders all take a destination the
examiner chooses. A destination that is an evidence file, one of its
segments, or inside an evidence folder is refused before anything is
opened for writing, and the evidence is left byte-identical.
"""

import hashlib
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

os.environ.setdefault("STRATA_CONFIG_DIR",
                      tempfile.mkdtemp(prefix="strata-cfg-"))

from engine import server                                          # noqa: E402


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class WriteGuard(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="strata-guard-")
        self.ev_dir = os.path.join(self.tmp, "evidence")
        os.makedirs(self.ev_dir)
        # A two-piece split raw set: the second piece is evidence too.
        self.piece1 = os.path.join(self.ev_dir, "disk.001")
        self.piece2 = os.path.join(self.ev_dir, "disk.002")
        with open(self.piece1, "wb") as fh:
            fh.write(b"\x11" * 4096)
        with open(self.piece2, "wb") as fh:
            fh.write(b"\x22" * 4096)
        self.folder = os.path.join(self.tmp, "loose")
        os.makedirs(os.path.join(self.folder, "sub"))
        with open(os.path.join(self.folder, "sub", "a.txt"), "wb") as fh:
            fh.write(b"hello")
        self.before = {p: sha(p) for p in (self.piece1, self.piece2)}
        self.case_path = os.path.join(self.tmp, "cases", "c.strata")
        self.s = server.Session()

    def tearDown(self):
        try:
            self.s.close_case()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def assertUntouched(self):
        for p, h in self.before.items():
            self.assertEqual(sha(p), h, p)

    def test_segment_and_symlink_refused(self):
        self.s.open(self.piece1, self.case_path)
        for dest in (self.piece1, self.piece2,
                     os.path.join(self.ev_dir, "x", "..", "disk.002")):
            with self.assertRaises(server.EvidenceWriteRefused):
                server._refuse_evidence_write(self.s, dest)
        if hasattr(os, "symlink"):
            link = os.path.join(self.tmp, "innocent.bin")
            try:
                os.symlink(self.piece2, link)
            except OSError:
                link = None
            if link:
                with self.assertRaises(server.EvidenceWriteRefused):
                    server._refuse_evidence_write(self.s, link)
        # Beside the evidence is not on it.
        server._refuse_evidence_write(
            self.s, os.path.join(self.ev_dir, "strata-export", "f.bin"))
        self.assertUntouched()

    def test_export_one_refuses_and_writes_nothing(self):
        self.s.open(self.piece1, self.case_path)

        class FakeFs:
            pass

        with self.assertRaises(server.EvidenceWriteRefused):
            server._export_one(FakeFs(), {"path": "/disk.002", "size": 1},
                               self.ev_dir, self.s, rel="disk.002",
                               manifest=False)
        self.assertUntouched()
        self.assertEqual(sorted(os.listdir(self.ev_dir)),
                         ["disk.001", "disk.002"])

    def test_manifest_into_evidence_folder_refused(self):
        self.s.open(self.folder, self.case_path, logical=True)
        with self.assertRaises(server.EvidenceWriteRefused):
            server._write_manifest(os.path.join(self.folder, "sub"), [],
                                   self.s)
        self.assertEqual(sorted(os.listdir(os.path.join(self.folder, "sub"))),
                         ["a.txt"])

    def test_recorded_but_closed_evidence_still_protected(self):
        self.s.open(self.piece1, self.case_path)
        self.s.close(self.s.active_id)
        self.assertFalse(self.s.items)
        with self.assertRaises(server.EvidenceWriteRefused):
            server._refuse_evidence_write(self.s, self.piece2)

    def test_case_inside_evidence_folder_refused(self):
        with self.assertRaises(server.EvidenceWriteRefused):
            self.s.open(self.folder,
                        os.path.join(self.folder, "sub", "c.strata"),
                        logical=True)
        self.assertEqual(sorted(os.listdir(os.path.join(self.folder, "sub"))),
                         ["a.txt"])

    def test_trailing_separator_keeps_default_case_outside(self):
        self.s.open(self.folder + os.sep, None, logical=True)
        case = os.path.abspath(self.s.case.path)
        self.assertEqual(case, os.path.abspath(self.folder) + ".strata")
        self.assertEqual(sorted(os.listdir(self.folder)), ["sub"])

    def test_case_cannot_be_an_evidence_file(self):
        self.s.open(self.piece1, self.case_path)
        with self.assertRaises(Exception):
            self.s.new_case(self.piece2)
        self.assertUntouched()

    def test_default_export_dir_is_in_the_case(self):
        self.s.open(self.piece1, self.case_path)
        self.assertEqual(server._default_export_dir(self.s),
                         os.path.join(self.case_path, "exports"))
        self.assertEqual(sorted(os.listdir(self.ev_dir)),
                         ["disk.001", "disk.002"])


class WindowsExportNames(unittest.TestCase):

    def test_names_windows_cannot_create_are_made_safe(self):
        self.assertEqual(
            server._windows_rel("image:Partition 1 [8 MB]:NONAME [FAT]/a?.txt"),
            "image_Partition 1 [8 MB]_NONAME [FAT]/a_.txt")
        self.assertEqual(server._windows_rel("dir./con.txt/x "),
                         "dir/_con.txt/x")
        self.assertEqual(server._windows_rel("ok/name.bin"), "ok/name.bin")


if __name__ == "__main__":
    unittest.main()
