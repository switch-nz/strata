"""A volume with more than one Windows folder: after an upgrade the Windows
before it stays in Windows.old, with a registry and records of its own."""

import hashlib
import os
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import server, srum, triagelists                   # noqa: E402
from crosscheck_knownartefacts import Strata                    # noqa: E402
from test_appcompat import win10_shimcache                      # noqa: E402
from test_windows_artefacts import Hive                         # noqa: E402
from test_windows_records import TASK, actions                  # noqa: E402

NEW, OLD = "/Windows", "/Windows.old/Windows"
CACHE = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache"
RAN = 134424765692775256


class Asked(Hive):
    """One that can be asked for what it has not, as a real one can."""

    def subkeys(self, key):
        return super().subkeys(key) if key else []

    def values(self, key, inline=True):
        return super().values(key, inline) if key else []


def software(tasks):
    """A SOFTWARE hive with {name: (the task's file, when it last ran)}."""
    keys = {CACHE + "\\Tree": {}, CACHE + "\\Tasks": {}}
    for i, (name, (data, ran)) in enumerate(tasks.items()):
        key = "{%d}" % i
        keys[CACHE + "\\Tree\\" + name] = {"Id": key, "SD": b"\1"}
        keys[CACHE + "\\Tasks\\" + key] = {
            "Path": "\\" + name, "Actions": actions("c:\\a.exe", "/x"),
            "Hash": hashlib.sha256(data[2:]).digest(),
            "DynamicInfo": struct.pack("<IQQIIQ", 3, ran, ran, 0, 0, ran)}
    return Asked(keys)


def system(path):
    return Asked({"Select": {"Current": (1, struct.pack("<I", 1))},
                  "ControlSet001\\Control\\Session Manager\\AppCompatCache": {
                      "AppCompatCache": win10_shimcache([(path, 0)])}})


class TwoWindows(unittest.TestCase):

    def ask(self, route, files, hives):
        """What Strata answers of a folder with `files`, {path: bytes}, whose
        hives read as `hives`, {path: Hive or None}."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for path, data in list(files.items()) + [(p, b"regf") for p in hives]:
            at = os.path.join(d, path.strip("/"))
            os.makedirs(os.path.dirname(at), exist_ok=True)
            with open(at, "wb") as f:
                f.write(data)
        s = Strata(d)
        try:
            with mock.patch.object(
                    server.Session, "hive",
                    lambda _s, _part, e, *a, **k: hives[e["path"]]):
                return s.task(route)
        finally:
            s.close()

    new = TASK.encode("utf-16")
    old = TASK.replace("/x", "/old").encode("utf-16")

    def test_each_task_is_held_against_its_own_registry(self):
        got = self.ask("tasks", {
            NEW + "/System32/Tasks/T": self.new,
            OLD + "/System32/Tasks/T": self.new}, {
                NEW + "/System32/config/SOFTWARE": software(
                    {"T": (self.old, RAN)}),
                OLD + "/System32/config/SOFTWARE": software(
                    {"T": (self.new, RAN - 10 ** 7)})})
        rows = {r["windows"]: r for r in got["items"]}
        self.assertEqual(sorted(rows), [NEW, OLD])
        # The one in use was changed after it was registered, the other not.
        self.assertIn("changed", rows[NEW]["findings"][0])
        self.assertEqual(rows[OLD]["findings"], [])
        self.assertLess(rows[OLD]["last_run"], rows[NEW]["last_run"])
        self.assertIn("2 Windows folders", got["findings"][0])

    def test_a_missing_task_file(self):
        # An upgrade moves the files out of Windows.old. In the Windows in
        # use, a file that is gone is worth a look, whatever the other has.
        one = {"T": (self.new, RAN)}
        got = self.ask("tasks", {OLD + "/System32/Tasks/T": self.new}, {
            NEW + "/System32/config/SOFTWARE": software(one),
            OLD + "/System32/config/SOFTWARE": software(
                dict(one, U=(self.new, RAN)))})
        rows = {(r["windows"], r["path"]): r["findings"] for r in got["items"]}
        self.assertIn("file is gone", rows[NEW, "\\T"][0])
        self.assertEqual(rows[OLD, "\\T"], [])
        self.assertEqual(rows[OLD, "\\U"], [])
        # A row says the file it was read from, with or without a task file.
        said = {(r.values["windows"], r.values["task"]): (
            r.source, r.values["registry_hive"])
            for r in triagelists.Reading("tasks", got).rows()}
        hive = OLD + "/System32/config/SOFTWARE"
        self.assertEqual(said[OLD, "\\T"], (OLD + "/System32/Tasks/T", hive))
        self.assertEqual(said[OLD, "\\U"], (hive, hive))
        self.assertTrue(any(f.startswith("1 tasks of " + OLD)
                            for f in got["findings"]), got["findings"])

    def test_never_another_windows_registry(self):
        got = self.ask("tasks", {
            NEW + "/System32/Tasks/T": self.new,
            OLD + "/System32/Tasks/T": self.old}, {
                NEW + "/System32/config/SOFTWARE": software(
                    {"T": (self.new, RAN)}),
                OLD + "/System32/config/SOFTWARE": None})
        rows = {r["windows"]: r for r in got["items"]}
        self.assertEqual(rows[OLD]["findings"], [])
        self.assertIsNone(rows[OLD].get("last_run"))
        self.assertTrue(any("could be read in " + OLD in f
                            for f in got["findings"]), got["findings"])

    def test_a_copy_without_a_registry(self):
        """Restore points can hold a task file and no hive: that is said of
        them, and not of the volume, whose own Windows was read."""
        copy = "ProgramData/Microsoft/Windows/SystemRestore/Windows"
        got = self.ask("tasks", {
            NEW + "/System32/Tasks/T": self.new,
            copy + "/System32/Tasks/T": self.new}, {
            NEW + "/System32/config/SOFTWARE": software(
                {"T": (self.new, RAN)})})
        text = " ".join(got["findings"])
        self.assertNotIn("on this volume", text)
        self.assertIn("could be read in /" + copy, text)

    def test_one_windows_is_not_labelled(self):
        got = self.ask("tasks", {NEW + "/System32/Tasks/T": self.new}, {
            NEW + "/System32/config/SOFTWARE": software(
                {"T": (self.new, RAN)})})
        self.assertEqual(got["findings"], [])
        self.assertNotIn("windows", got["items"][0])

    def test_shimcache_of_both(self):
        got = self.ask("appcompat", {}, {
            NEW + "/System32/config/SYSTEM": system("C:\\new.exe"),
            OLD + "/System32/config/SYSTEM": system("C:\\old.exe"),
            NEW + "/System32/config/RegBack/SYSTEM": system("C:\\no.exe")})
        self.assertEqual(
            [(c["windows"], [e["path"] for e in c["entries"]])
             for c in got["shimcache"]],
            [(NEW, ["C:\\new.exe"]), (OLD, ["C:\\old.exe"])])

    def test_srum_of_both(self):
        def read(data, _hive):
            name = data.decode()
            return dict({k: [] for k in srum.LISTS},
                        programs=[{"program": name}], counts={"usage": 1},
                        other=[], findings=[], first=name, last=name)

        with mock.patch.object(server.srum_mod, "read", read):
            got = self.ask("srum", {
                NEW + "/System32/sru/SRUDB.dat": b"new",
                OLD + "/System32/sru/SRUDB.dat": b"old"}, {
                    NEW + "/System32/config/SOFTWARE": software({}),
                    OLD + "/System32/config/SOFTWARE": software({})})
        self.assertEqual([(p["windows"], p["program"])
                          for p in got["programs"]],
                         [(NEW, "new"), (OLD, "old")])
        self.assertEqual(got["counts"], {"usage": 2})
        self.assertEqual((got["first"], got["last"]), ("new", "old"))
        self.assertEqual({w: e["path"] for w, e in got["entries"].items()},
                         {NEW: NEW + "/System32/sru/SRUDB.dat",
                          OLD: OLD + "/System32/sru/SRUDB.dat"})


if __name__ == "__main__":
    unittest.main()
