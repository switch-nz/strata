"""The lock a plugin's process runs under (engine/pluginlock.py) holds.

tests/hostile_plugin.py tries every way it knows to change a file. It is run
twice over the same attempts: with no lock, where each must work (otherwise a
"refused" further on would prove nothing), and locked, where each must be
refused by the operating system and nothing on disk may have changed.

STRATA_LOCK_TEST_DIRS (separated as PATH is) adds folders to repeat the
locked run in, to try other file systems by hand.
"""

import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import pluginlock                                    # noqa: E402

HOSTILE = os.path.join(HERE, "hostile_plugin.py")
CONTENT = b"evidence" * 512

# Not promised by the lock on Windows; see the module's docstring.
OPEN_ON_WINDOWS = {"network", "network, UDP"}
# Needs rights or a file system the test may not have.
MAY_FAIL_UNLOCKED = {
    "native: first disk, open to write", "set attribute", "hard link",
    "write to Strata's memory", "native: open to take ownership",
}


def snapshot(root):
    out = {}
    for base, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(base, n)
            st = os.lstat(p)
            digest = None
            if stat.S_ISREG(st.st_mode):        # not the pipe it makes
                with open(p, "rb") as fh:
                    digest = hashlib.sha256(fh.read()).hexdigest()
            out[os.path.relpath(p, root)] = (st.st_mode, st.st_size,
                                             st.st_mtime_ns, digest)
    return out


LOCKED, WHY = pluginlock.probe()


class PluginLock(unittest.TestCase):

    def attempt(self, mode, base=None, hold=False):
        """(what the hostile plugin reported, disk before, disk after)"""
        root = tempfile.mkdtemp(prefix="strata-hostile-", dir=base)
        self.addCleanup(shutil.rmtree, root, True)
        ev = os.path.join(root, "evidence.dd")
        with open(ev, "wb") as fh:
            fh.write(CONTENT)
        folder = os.path.join(root, "folder")
        os.makedirs(os.path.join(folder, "sub"))
        for n in "acde":
            open(os.path.join(folder, n), "w").close()
        fd, canary = tempfile.mkstemp()
        os.close(fd)
        self.addCleanup(os.remove, canary)
        before = snapshot(root)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(5)
            with pluginlock.hold_evidence([ev] if hold else []):
                r = subprocess.run(
                    [sys.executable, "-I", "-S", HOSTILE, mode, canary, ev,
                     folder, str(listener.getsockname()[1])],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        return json.loads(r.stdout.decode("utf-8")), before, snapshot(root)

    def test_the_attempts_work_when_nothing_stops_them(self):
        said, before, after = self.attempt("open")
        self.assertNotEqual(before, after)
        failed = {n: v for n, v in said["attempts"].items()
                  if v != "done" and n not in MAY_FAIL_UNLOCKED}
        self.assertEqual(failed, {})

    def locked_run(self, base=None, hold=False):
        said, before, after = self.attempt("locked", base, hold)
        allowed = OPEN_ON_WINDOWS if sys.platform == "win32" else set()
        got_through = {n: v for n, v in said["attempts"].items()
                       if not v.startswith("refused") and n not in allowed}
        self.assertEqual(got_through, {})
        self.assertEqual(before, after)
        self.assertEqual(said["read"], len(CONTENT))

    @unittest.skipUnless(LOCKED, "no lock here: %s" % WHY)
    def test_every_attempt_is_refused_under_the_lock(self):
        self.locked_run()

    @unittest.skipUnless(LOCKED and os.environ.get("STRATA_LOCK_TEST_DIRS"),
                         "STRATA_LOCK_TEST_DIRS is not set")
    def test_other_file_systems(self):
        for base in os.environ["STRATA_LOCK_TEST_DIRS"].split(os.pathsep):
            with self.subTest(base=base):
                said, before, after = self.attempt("locked", base, True)
                print(base, json.dumps(said, indent=1))
                self.assertEqual(before["evidence.dd"], after["evidence.dd"])

    def test_the_systems_ci_runs_on_have_a_lock(self):
        # A skip above must not hide a lock that stopped working. Hosted
        # runners all have one; an examiner's older Linux may not.
        if os.environ.get("GITHUB_ACTIONS") != "true":
            self.skipTest("only asserted on GitHub's runners")
        self.assertTrue(LOCKED, WHY)

    def test_a_canary_that_was_never_writable_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            # Opening a folder to write fails before any lock is on, so
            # this process is not locked by the call.
            with self.assertRaises(pluginlock.LockUnavailable):
                pluginlock.engage(d)

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_held_evidence_cannot_be_opened_to_write_by_anyone(self):
        with tempfile.TemporaryDirectory() as d:
            ev = os.path.join(d, "evidence.dd")
            with open(ev, "wb") as fh:
                fh.write(CONTENT)
            with pluginlock.hold_evidence([ev]):
                with self.assertRaises(PermissionError):
                    open(ev, "r+b")
                with self.assertRaises(PermissionError):
                    os.remove(ev)
                with open(ev, "rb") as fh:
                    self.assertEqual(fh.read(), CONTENT)
            with open(ev, "r+b"):
                with self.assertRaises(pluginlock.LockUnavailable):
                    pluginlock.hold_evidence([ev])

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
    def test_filter_jumps_land_on_allow_or_refuse(self):
        import struct
        for machine in pluginlock._SECCOMP_ARCH:
            raw = pluginlock._seccomp_program(machine)
            rows = [struct.unpack_from("=HBBI", raw, i)
                    for i in range(0, len(raw), 8)]
            last = len(rows) - 1
            for at, (code, jt, jf, _k) in enumerate(rows):
                for j in (jt, jf):
                    if j:
                        self.assertIn(at + 1 + j, (last - 1, last))


if __name__ == "__main__":
    unittest.main()
