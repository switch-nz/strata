"""Shell items that a comparison with RegRipper and Eric Zimmerman's RECmd on
public registry hives found unread or misread (December 2026). The items are
made here, laid out as Windows writes them."""

import os
import struct
import sys
import unittest
import uuid
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import shellbags                                     # noqa: E402
from engine.shellfolders import NAMES                            # noqa: E402
from test_windows_artefacts import FT, Hive, rows                # noqa: E402

# 2026-12-23 05:04:26 as a shell item keeps it, date first
DOS = struct.pack("<HH", 0x5D97, 0x288D)
WHEN = "2026-12-23T05:04:26"
READ = shellbags.parse_shell_item
ARCHIVE = {"kind": "file", "name": "a.zip"}


def z(text):
    return text.encode("utf-16-le") + b"\0\0"


def item(kind, body):
    return struct.pack("<HB", len(body) + 3, kind) + body


def guid(text):
    return uuid.UUID(text).bytes_le


def entry(name, short="SHORT~1", kind=0x31):
    head = b"\0" + b"\0" * 4 + DOS + struct.pack("<H", 0x10)
    head += short.encode() + b"\0"
    if len(head) % 2 == 0:              # the block starts at an even place
        head += b"\0"
    block = struct.pack("<HI", 9, 0xBEEF0004) + DOS + DOS + b"\x2e\0"
    block += b"\0" * (2 + 8 + 8 + 2 + 4 + 4) + z(name) + b"\0\0"
    return item(kind, head + struct.pack("<H", len(block) + 2) + block)


def wrapped(kind, inner, folder, after=b""):
    return item(kind, b"\0" + struct.pack("<H", len(inner)) + inner
                + shellbags.DELEGATE + guid(folder) + after)


def store(group, *props):
    body = b"1SPS" + guid(group)
    for number, text in props:
        value = b"\x1f\0\0\0" + struct.pack("<I", len(text) + 1) + z(text)
        if isinstance(number, str):
            head = struct.pack("<I", len(z(number))) + b"\0" + z(number)
        else:
            head = struct.pack("<I", number) + b"\0"
        body += struct.pack("<I", len(head) + len(value) + 4) + head + value
    body += b"\0" * 4
    return struct.pack("<I", len(body) + 4) + body


def zipped(name, when="N/A"):
    body = bytearray(92 - 3)
    body[36 - 3:36 - 3 + len(z(when))] = z(when)
    struct.pack_into("<II", body, 84 - 3, len(name), 0)
    return bytes(body) + z(name) + z("")


class Names(unittest.TestCase):

    def test_folder_names_in_any_script(self):
        for name in ("Rapport", "\u4e2d\u6587\u6587\u4ef6\u5939",
                     "\u5199\u771f 2013", "\u0e40\u0e14\u0e47\u0e01"):
            got = READ(entry(name))
            self.assertEqual((got["kind"], got["name"], got["modified"]),
                             ("directory", name, WHEN))

    def test_text_that_is_none_is_not_a_name(self):
        self.assertEqual(READ(entry("\x01\x02\x03"))["name"], "SHORT~1")

    def test_a_folder_in_a_zip_file(self):
        # The type byte is left over from something else.
        for left_over in (0x00, 0x1F, 0x2F, 0x3A, 0x42, 0x61, 0xE0):
            got = READ(item(left_over, zipped("inner")), ARCHIVE)
            self.assertEqual((got["kind"], got["name"]),
                             ("folder in an archive", "inner"))
            self.assertNotIn("listed_time", got)
        got = READ(item(0, zipped("a", "06/15/2021  18:24:28")), got)
        self.assertEqual(got["listed_time"], "06/15/2021  18:24:28")

    def test_a_folder_in_a_zip_file_on_windows_xp(self):
        body = bytearray(68 - 3)
        body[24 - 3:24 - 3 + 32] = z("11/26/04  21:00")
        struct.pack_into("<II", body, 60 - 3, 5, 0)
        got = READ(item(8, bytes(body) + z("inner") + z("")), ARCHIVE)
        self.assertEqual((got["name"], got["listed_time"]),
                         ("inner", "11/26/04  21:00"))

    def test_an_ordinary_folder_under_a_file_stays_one(self):
        self.assertEqual(READ(entry("plain"), ARCHIVE)["kind"], "directory")

    def test_shared_documents_on_windows_xp(self):
        # The items My Computer has on the domexusers and jean public disks.
        users = "59031a47-3f72-44a7-89c5-5595fe6b30ee"
        computer = {"kind": "special folder", "guid":
                    "20d04fe0-3aea-1069-a2d8-08002b30309d"}
        def made(kind, name=b"\0" * 4):
            return item(0x2E, b"\0" + struct.pack("<HI", 12, kind)[:6]
                        + name + shellbags.DELEGATE + guid(users))
        self.assertEqual(READ(made(0), computer)["name"], "Shared Documents")
        self.assertEqual(READ(made(2, z("sam")), computer)["name"],
                         "sam's Documents")
        self.assertEqual(READ(made(2, z("sam")))["name"], "sam")

    def test_a_control_panel_page_on_windows_xp(self):
        got = READ(item(0x70, b"\0" + guid(
            "7007acc7-3202-11d1-aad2-00805fc1270e")))
        self.assertEqual((got["kind"], got["name"]),
                         ("control panel", "Network Connections"))

    def test_an_ftp_site_and_a_folder_on_it(self):
        def part(text):
            raw = text.encode() + b"\0"
            raw += b"\0" * (-len(raw) % 4)
            return struct.pack("<I", len(raw)) + raw
        data = b"\0" * 36 + part("ftp.example.org") + part("ann") + part("")
        site = READ(item(0x61, b"\x03" + struct.pack("<H", len(data)) + data
                         + b"ftp\0"))
        self.assertEqual((site["kind"], site["name"]),
                         ("uri", "ftp://ann@ftp.example.org"))
        body = bytearray(38 - 3)
        struct.pack_into("<Q", body, 22 - 3, FT)
        got = READ(item(0, bytes(body) + b"debian\0\0" + z("debian")), site)
        self.assertEqual((got["kind"], got["name"], got["modified"]),
                         ("folder on a site", "debian", "2026-12-23T05:16:09"))

    def test_a_phone_and_a_folder_on_it(self):
        phone = struct.pack("<I", 0x08312006) + b"\0" * 20
        phone += struct.pack("<II", 6, 1) + b"\0\0" + z("Phone") + z("")
        got = READ(wrapped(0x2E, phone,
                           "35786d3c-b075-49b9-88dd-029876e11c01"))
        self.assertEqual((got["kind"], got["name"]), ("device", "Phone"))
        body = bytearray(74 - 3)
        struct.pack_into("<I", body, 6 - 3, 0x07192006)
        struct.pack_into("<QQ", body, 26 - 3, FT, FT)
        struct.pack_into("<III", body, 62 - 3, 1, 5, 1)
        got = READ(item(0, bytes(body) + z("") + z("DCIM") + z("")))
        self.assertEqual((got["kind"], got["name"], got["modified"]),
                         ("folder on a device", "DCIM", "2026-12-23T05:16:09"))

    def test_a_folder_in_the_users_own(self):
        inner = struct.pack("<I", 0x46534643) + item(
            0x31, b"\0" * 5 + DOS + struct.pack("<H", 0x10) + b"APPDATA\0")
        after = entry("AppData")
        after = after[after.index(b"\x04\x00\xef\xbe") - 4:]
        got = READ(wrapped(0x74, inner,
                           "dffacdc5-679f-4156-8947-c5c76bc0b67f", after))
        self.assertEqual(
            (got["kind"], got["name"], got["modified"], got["created"]),
            ("directory", "AppData", WHEN, WHEN))

    def test_a_search_holds_the_drive_it_was_made_in(self):
        # The wrapping of the drive must not be taken for that of the search.
        drive = wrapped(0x1F, struct.pack("<IH", 0xF5A6B710, 25)
                        + b"\x2fD:\\\0" + b"\0" * 20,
                        "f5fb2c77-0e2f-4a16-a381-3e560c68bc83")
        self.assertEqual(READ(drive)["name"], "D:\\")
        title = "Search Results in Reports"
        got = READ(wrapped(
            0x1F, struct.pack("<IHH", 0x23A3DFD5, 0, 4) + b"\0" * 4 + drive
            + store(shellbags.NAMED_PROPERTIES,
                    ("AutolistCacheKey", title + "0")),
            shellbags.SEARCH_FOLDER))
        self.assertEqual((got["kind"], got["name"]), ("search", title))

    def test_a_folder_named_by_its_properties(self):
        got = READ(item(0, b"\0\0\0" + struct.pack("<I", 0x10141981) + store(
            "b725f130-47ef-101a-a5f1-02608c9eebac", (4, "Folder"),
            (10, "Season one"))))
        self.assertEqual((got["kind"], got["name"]),
                         ("virtual folder", "Season one"))

    def test_the_control_panel(self):
        got = READ(item(0x71, b"\x80" + b"\0" * 10 + guid(
            "bb06c0e4-d293-4f75-8a90-cb05b6477eee")))
        self.assertEqual((got["kind"], got["name"]),
                         ("control panel", "System"))
        got = READ(item(1, b"\0" + struct.pack("<II", 0x39DE2184, 5)))
        self.assertEqual(got["name"], "System and Security")

    def test_names_windows_itself_records(self):
        # As in the registry of a machine with Dropbox.
        self.assertEqual(NAMES["e31ea727-12ed-4702-820c-4b6445f28e1a"],
                         "Dropbox")
        for gid, name in NAMES.items():
            self.assertEqual(gid, str(uuid.UUID(gid)))
            self.assertTrue(name.strip() == name and name, gid)

    def test_damaged_items_are_read_without_error(self):
        whole = [entry("abc"), item(0, zipped("abc")),
                 wrapped(0x74, b"CFSF" + b"\x20\0" * 4, shellbags.SEARCH_FOLDER)]
        for raw in whole:
            for n in range(len(raw)):
                for above in (None, ARCHIVE, {"kind": "uri"}):
                    READ(raw[:n], above)


class Places(unittest.TestCase):

    XP = shellbags.BAG_PATHS[0]
    OLD = shellbags.BAG_PATHS[1]

    def test_windows_xp_keeps_them_in_two_places(self):
        self.assertIn("ShellNoRoam", self.XP)
        h = Hive({self.XP: {"0": entry("local")}, self.XP + "\\0": {},
                  self.OLD: {"0": entry("remote")}, self.OLD + "\\0": {}})
        self.assertEqual([e["name"] for e in shellbags.parse(h)["entries"]],
                         ["local", "remote"])

    def test_a_folder_whose_own_key_is_gone(self):
        h = Hive({self.OLD: {"0": entry("here"), "1": entry("gone"),
                             "MRUListEx": struct.pack("<3I", 1, 0, 2**32 - 1)},
                  self.OLD + "\\0": {}})
        got = shellbags.parse(h)["entries"]
        self.assertEqual(
            [(e["name"], bool(e["last_opened"]), bool(e["key_written"]))
             for e in got], [("here", False, True), ("gone", True, False)])

    def test_a_share_is_not_shown_under_its_computer_twice(self):
        with mock.patch.object(shellbags, "parse_shell_item", lambda b, p: {
                "name": b.decode(), "kind": "network"}):
            h = Hive({self.OLD: {"0": b"Network"},
                      self.OLD + "\\0": {"0": b"10.0.0.8"},
                      self.OLD + "\\0\\0": {"0": b"\\\\10.0.0.8\\share"},
                      self.OLD + "\\0\\0\\0": {"0": b"folder"},
                      self.OLD + "\\0\\0\\0\\0": {}})
            got = [e["path"] for e in shellbags.parse(h)["entries"]]
        self.assertEqual(got, [
            "Network", "Network\\10.0.0.8", "\\\\10.0.0.8\\share",
            "\\\\10.0.0.8\\share\\folder"])

    def test_a_folder_a_program_named(self):
        gid = "{4a8fcd9f-623c-4283-96f0-10f41846a98a}"
        root = item(0x1F, b"\x42" + guid(gid))
        h = Hive({self.OLD: {"0": root}, self.OLD + "\\0": {},
                  "CLSID\\" + gid: {"": "Box Sync"}})
        self.assertEqual(shellbags.parse(h)["entries"][0]["name"], "Box Sync")
        del h.keys["CLSID\\" + gid][""]
        self.assertEqual(shellbags.parse(h)["entries"][0]["name"], gid)


class RegistryReport(unittest.TestCase):

    def test_the_case_of_a_value_name_does_not_count(self):
        at = "ControlSet001\\Services\\Tcpip\\Parameters"
        for name in ("Hostname", "HostName", "HOSTNAME"):
            got = {r["item"]: r["value"] for r in
                   rows(Hive({at: {name: "pc-1"}}), "SYSTEM", "identity")}
            self.assertEqual(got.get("Hostname"), "pc-1", name)

    def test_an_encrypted_volume_that_was_opened(self):
        for text in (b"TrueCryptVolumeT", b"VeraCryptVolumeT"):
            got = rows(Hive({"MountedDevices": {"\\DosDevices\\T:": text}}),
                       "SYSTEM", "mounted")
            self.assertEqual(got[0]["target"], text.decode())


if __name__ == "__main__":
    unittest.main()
