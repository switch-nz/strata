"""What the known-state check of Windows' own records found wrong
(December 2026, tests/crosscheck_knownartefacts.py), with bytes as that
machine wrote them."""

import os
import shutil
import struct
import sys
import tempfile
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import appcompat, lnk, regreport, server, shellbags  # noqa: E402
import imagebuild_registry as build                              # noqa: E402
from crosscheck_knownartefacts import Strata                     # noqa: E402

FT = 134424765692775256
FT_ISO = "2026-12-23T05:16:09.277525Z"


class Hive:
    """A registry hive given as {key path: {value name: data}}. Data is
    bytes, or (what the reader decodes, bytes)."""

    dirty = False

    def __init__(self, keys):
        self.keys = {}
        for path, vals in keys.items():
            parts = path.split("\\")
            for n in range(1, len(parts) + 1):
                self.keys.setdefault("\\".join(parts[:n]), {})
            self.keys[path] = vals
        self.order = list(self.keys)
        self.lost = {}

    def lost_note(self):
        return None

    def _key(self, path):
        return {"name": path.rsplit("\\", 1)[-1], "path": path,
                "offset": self.order.index(path), "modified": FT_ISO}

    def open_path(self, path):
        for k in self.keys:
            if k.lower() == path.lower():
                return self._key(k)
        return None

    def root(self):
        return {"name": "", "path": "", "offset": -1}

    def subkeys(self, key):
        head = key["path"] + "\\" if key["path"] else ""
        return [self._key(k) for k in self.keys if k.startswith(head)
                and k != key["path"] and "\\" not in k[len(head):]]

    def values(self, key, inline=True):
        out = []
        for name, data in self.keys.get(key["path"], {}).items():
            shown, raw = data if isinstance(data, tuple) else (data, data)
            row = {"name": name or "(Default)", "value": shown,
                   "offset": raw}
            if name == "" and isinstance(shown, int):
                row["type_id"] = shown
            out.append(row)
        return out

    def value_bytes(self, offset):
        return offset


def rows(hive, name, section):
    got = regreport.report(hive, name)
    s = [x for x in got["sections"] if x["id"] == section][0]
    assert "error" not in s, s
    return s["rows"]


class Shellbags(unittest.TestCase):

    # C:\StrataKnown, modified 2026-12-23 05:04:26, created 2026-12-22
    # 10:54:24, all as Windows 11 wrote it.
    FOLDER = bytes.fromhex(
        "60 00 31 00 00 00 00 00 97 5d 8d 28 10 00 53 54 52 41 54 41 7e 31"
        "00 00 48 00 09 00 04 00 ef be 96 5d cc 56 97 5d 8d 28 2e 00 00 00"
        "02 5a 02 00 00 00 03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
        "69 33 57 00 53 00 74 00 72 00 61 00 74 00 61 00 4b 00 6e 00 6f 00"
        "77 00 6e 00 00 00 18 00 00 00")
    DRIVE = bytes.fromhex(
        "55001f002f0010b7a6f519002f463a5c" + "00" * 71)

    def test_dates_are_read_date_first(self):
        got = shellbags.parse_shell_item(self.FOLDER)
        self.assertEqual(
            (got["name"], got["modified"], got["created"], got["accessed"]),
            ("StrataKnown", "2026-12-23T05:04:26", "2026-12-22T10:54:24",
             "2026-12-23T05:04:26"))

    def test_a_removable_drive_is_named(self):
        got = shellbags.parse_shell_item(self.DRIVE)
        self.assertEqual((got["kind"], got["name"]), ("volume", "F:\\"))

    def test_a_drive_adds_no_second_backslash(self):
        bag = shellbags.BAG_PATHS[1]
        h = Hive({bag: {"0": self.DRIVE}, bag + "\\0": {"0": self.FOLDER},
                  bag + "\\0\\0": {}})
        self.assertEqual([e["path"] for e in shellbags.parse(h)["entries"]],
                         ["F:\\", "F:\\StrataKnown"])

    def times(self, order):
        """Two folders in a drive, and one in the first, each key with a time
        of its own."""
        bag = shellbags.BAG_PATHS[1]
        h = Hive({bag: {"0": self.DRIVE, "MRUListEx": order(0)},
                  bag + "\\0": {"0": self.FOLDER, "1": self.FOLDER,
                               "MRUListEx": order(1, 0)},
                  bag + "\\0\\0": {"0": self.FOLDER, "MRUListEx": order(0)},
                  bag + "\\0\\0\\0": {}, bag + "\\0\\1": {}})
        made = h._key
        h._key = lambda p: dict(made(p), modified="time of %s" % p[len(bag):])
        return [(e["depth"], e["last_opened"], e["key_written"])
                for e in shellbags.parse(h)["entries"]]

    def test_only_the_latest_folder_has_a_time(self):
        # A folder's own key is written when a folder inside it is opened, so
        # that time must not be given as its own.
        got = self.times(lambda *n: struct.pack(
            "<%dI" % (len(n) + 1), *n, 0xFFFFFFFF))
        self.assertEqual(got, [
            (0, "time of ", "time of \\0"),
            (1, None, "time of \\0\\0"),
            (2, "time of \\0\\0", "time of \\0\\0\\0"),
            (1, "time of \\0", "time of \\0\\1")])

    def test_no_order_no_time(self):
        for raw in (b"", b"\1", b"\xff\xff\xff\xff"):
            got = self.times(lambda *n: raw)
            self.assertEqual([g[1] for g in got], [None] * 4)
            self.assertTrue(all(g[2] for g in got))


def link(info, extra=b""):
    head = bytearray(0x4C)
    struct.pack_into("<I", head, 0, 0x4C)
    head[4:20] = uuid.UUID("00021401-0000-0000-c000-000000000046").bytes_le
    struct.pack_into("<I", head, 20, 0x02)
    return bytes(head) + info + extra + b"\0" * 4


class Shortcuts(unittest.TestCase):

    SHARE = b"\\\\SERVER\\files\0"

    def info(self, suffix):
        net = struct.pack("<IIIII", 20 + len(self.SHARE), 0, 20, 0, 0) \
            + self.SHARE
        body = net + suffix + b"\0"
        return struct.pack("<IIIIIII", 0x1C + len(body), 0x1C, 2, 0, 0, 0x1C,
                           0x1C + len(net)) + body

    def test_a_target_on_a_share_is_given_whole(self):
        got = lnk.parse(link(self.info(b"cases\\one.docx")))
        self.assertEqual(got["target_path"],
                         "\\\\SERVER\\files\\cases\\one.docx")
        self.assertEqual(lnk.parse(link(self.info(b"")))["target_path"],
                         "\\\\SERVER\\files")

    def test_only_a_known_folder_block_gives_a_known_folder(self):
        ident = uuid.UUID("374de290-123f-4565-9164-39c4925e467b")
        known = struct.pack("<II", 0x1C, 0xA000000B) + ident.bytes_le \
            + b"\0" * 4
        item_list = struct.pack("<II", 0x1C, 0xA000000C) + b"\x14\0\x1f\x58" \
            + b"\1" * 16
        got = lnk.parse(link(self.info(b"a"), known))
        self.assertEqual(got["known_folder"], str(ident))
        got = lnk.parse(link(self.info(b"a"), item_list))
        self.assertNotIn("known_folder", got)


class Amcache(unittest.TestCase):

    def test_an_entry_without_a_name_gets_the_keys(self):
        top = "Root\\InventoryApplicationFile\\"
        sha = "7a4278d0c91f91784415d6b4906b5a97d2f83d80"
        got = appcompat.parse_amcache(Hive({
            top + "a-name-far-longe|45f7bcc51e66ea": {"FileId": "0000" + sha},
            top + "sc.exe|1f": {"FileId": "0000" + sha},
            top + "whole.exe|2": {"Name": "Whole.exe",
                                  "LowerCaseLongPath": "c:\\whole.exe"}}))
        self.assertEqual([(f["name"], f["sha1"]) for f in got["files"]],
                         [("a-name-far-longe\u2026", sha), ("sc.exe", sha),
                          ("Whole.exe", None)])
        self.assertTrue(got["findings"][0].startswith("2 of the files"))


class RegistryReport(unittest.TestCase):

    def test_usb_dates_and_made_up_serials(self):
        base = "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_A&Prod_B\\"
        date = "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\"
        old = struct.pack("<Q", FT - 10 ** 7)
        got = rows(Hive({
            base + "6&36787cab&0": {"FriendlyName": "One", "DeviceDesc":
                                    "@disk.inf,%disk_devdesc%;Disk drive"},
            base + "6&36787cab&0" + date + "0065": {"": old},
            base + "6&36787cab&0" + date + "0066": {"": struct.pack("<Q", FT)},
            base + "AA0001&0": {}}), "SYSTEM", "usb")
        self.assertEqual(
            [(r["serial"], r["first_seen"], r["last_connected"],
              r["last_removed"], r["note"]) for r in got],
            [(None, "2026-12-23T05:16:08.277525Z", FT_ISO, None,
              "Disk drive"), ("AA0001", None, None, None, None)])
        # Windows 7: only the first date, a level further down.
        got = rows(Hive({
            base + "AA0002&0": {},
            base + "AA0002&0" + date + "00000065\\00000000": {"Data": old}}),
            "SYSTEM", "usb")
        self.assertEqual(
            [(r["first_seen"], r["last_connected"]) for r in got],
            [("2026-12-23T05:16:08.277525Z", None)])

    def test_time_zone_and_gpt_drive(self):
        ident = uuid.uuid4()
        h = Hive({
            "ControlSet001\\Control\\TimeZoneInformation": {
                "TimeZoneKeyName": "Newfoundland Standard Time\0junk",
                "ActiveTimeBias": 210},
            "MountedDevices": {
                "\\DosDevices\\C:": b"DMIO:ID:" + ident.bytes_le}})
        got = {r["item"]: r["value"] for r in rows(h, "SYSTEM", "identity")}
        self.assertEqual(got["Time zone"], "Newfoundland Standard Time")
        self.assertEqual(got["Offset from UTC"], "-03:30")
        self.assertEqual(rows(h, "SYSTEM", "mounted")[0]["target"],
                         "GPT partition {%s}" % ident)

    def test_windows_11_is_called_that(self):
        key = "Microsoft\\Windows NT\\CurrentVersion"
        for build, want in (("26300", "Windows 11 Pro"),
                            ("19045", "Windows 10 Pro")):
            got = rows(Hive({key: {"ProductName": "Windows 10 Pro",
                                   "CurrentBuild": build}}), "SOFTWARE", "os")
            self.assertEqual(got[0]["value"], want)
            self.assertEqual({tuple(r) for r in got}, {tuple(got[0])})

    def test_32_bit_and_per_user_programs(self):
        cv = "Microsoft\\Windows\\CurrentVersion\\"
        got = rows(Hive({"WOW6432Node\\" + cv + "Run": {"a": "a.exe"},
                         cv + "Run": {"": "", "b": "b.exe"}}),
                   "SOFTWARE", "autoruns")
        self.assertEqual([(r["where"], r["name"]) for r in got],
                         [("Run", "b"), ("Run (32-bit)", "a")])
        got = rows(Hive({"Software\\" + cv + "Uninstall\\x": {
            "DisplayName": "Mine"}}), "NTUSER.DAT", "user_installed")
        self.assertEqual(got[0]["program"], "Mine")

    def test_what_the_user_ran(self):
        ex = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
        ua = bytearray(72)
        struct.pack_into("<III", ua, 4, 5, 9, 61000)
        struct.pack_into("<Q", ua, 60, FT)
        got = rows(Hive({
            ex + "RunMRU": {"a": "first\\1", "MRUList": "ba",
                            "b": "second\\1"},
            ex + "UserAssist\\{X}\\Count": {
                "P:\\hv.rkr": bytes(ua), "HRZR_PGYFRFFVBA": b"\1" * 1612}}),
            "NTUSER.DAT", "activity")
        self.assertEqual(
            [(r["entry"], r["last_time"], r["runs"], r["seconds_in_use"])
             for r in got],
            [("second", FT_ISO, None, None), ("first", None, None, None),
             ("C:\\ui.exe", FT_ISO, 5, 61)])

    def test_what_the_user_ran_on_windows_xp(self):
        # XP marks each program with UEME_RUN...; the bare marks are totals.
        def made(runs, when=FT):
            return struct.pack("<IIQ", 1, runs, when)
        names = {"UEME_RUNPATH": made(90), "UEME_RUNPATH:C:\\a.exe": made(9),
                 "UEME_RUNPIDL:%csidl2%\\A.lnk": made(6),
                 "UEME_RUNCPL:desk.cpl": made(2, 0),
                 "UEME_UITOOLBAR:0x1,120": made(8),
                 "UEME_CTLCUACount:ctor": made(2)}
        got = rows(Hive({
            "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
            "UserAssist\\{X}\\Count": {regreport._rot13(n): v
                                      for n, v in names.items()}}),
            "NTUSER.DAT", "activity")
        self.assertEqual(
            [(r["kind"], r["entry"], r["last_time"], r["runs"]) for r in got],
            [("Program run (UserAssist)", "C:\\a.exe", FT_ISO, 4),
             ("Shortcut used (UserAssist)", "%csidl2%\\A.lnk", FT_ISO, 1),
             ("Control Panel opened (UserAssist)", "desk.cpl", None, 0)])

    def test_accounts(self):
        f = bytearray(80)
        struct.pack_into("<Q", f, 0x08, FT)
        struct.pack_into("<I", f, 0x30, 1001)
        struct.pack_into("<H", f, 0x38, 0x11)
        struct.pack_into("<H", f, 0x42, 3)
        users = "SAM\\Domains\\Account\\Users\\"
        got = rows(Hive({users + "Names\\tester": {"": 1001},
                         users + "000003E9": {"F": bytes(f)}}),
                   "SAM", "accounts")
        self.assertEqual(got, [{
            "user": "tester", "rid": 1001, "logon_count": 3,
            "last_logon": FT_ISO, "password_set": None,
            "last_failed_logon": None, "disabled": True}])


class Route(unittest.TestCase):

    def test_the_shortcut_scan_answers(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "a.lnk"), "wb") as f:
            f.write(link(Shortcuts().info(b"b.txt")))
        s = Strata(d)
        try:
            got = s.call("GET", "lnk", part=0)
        finally:
            s.close()
        self.assertEqual([i["target_path"] for i in got["items"]],
                         ["\\\\SERVER\\files\\b.txt"])

    def test_history_that_is_not_read_is_pointed_out(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for name in ("Local Settings/History/History.IE5/index.dat",
                     "Local Settings/History/History.IE5/MSHist01/index.dat",
                     "Temp/index.dat"):
            path = os.path.join(d, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(b"Client UrlCache MMF Ver 5.2")
        s = Strata(d)
        try:
            got = s.task("browser")
        finally:
            s.close()
        self.assertEqual(len(got["findings"]), 1)
        self.assertIn("has 2 files of it", got["findings"][0])
        self.assertIn("History.IE5", got["findings"][0])

    def test_logs_are_found_by_path_where_entries_name_no_parent(self):
        stale, log, _bins = build.build_dirty_pair()
        files = {"NTUSER.DAT": stale, "ntuser.dat.LOG1": log}

        class Folder:
            name, root_node = "folder", 1

            def listdir(self, node=1, path="/"):
                if node == 1:
                    return [{"name": "a", "is_dir": True, "oid": 2,
                             "path": "/a"}]
                return [{"name": n, "is_dir": False, "oid": 3 + i,
                         "path": "/a/" + n, "size": len(d)}
                        for i, (n, d) in enumerate(files.items())]

            def read_file(self, entry, max_bytes=None, stream=""):
                return files[entry["name"]]

        entry = Folder().listdir(2)[0]
        new, report = server.Session()._replay(Folder(), entry, stale)
        self.assertTrue(report["recovered"], report)
        self.assertNotEqual(new, stale)


if __name__ == "__main__":
    unittest.main()
