"""Programs that start by themselves on a Mac."""
import os
import plistlib
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import autostart  # noqa: E402

UID = plistlib.UID
DB = "/private/var/db/"
BTM = DB + "com.apple.backgroundtaskmanagement/BackgroundItems-v%d.btm"
ALICE = "11111111-2222-3333-4444-555555555555"
EVERYONE = "FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE"


class Keyed:
    """Writes an archive the way NSKeyedArchiver does."""

    def __init__(self):
        self.objects = ["$null"]

    def add(self, v):
        if v is None:
            return UID(0)
        if isinstance(v, dict) and "$" not in v:
            v = {"NS.keys": [self.add(k) for k in v],
                 "NS.objects": [self.add(x) for x in v.values()]}
        elif isinstance(v, dict):
            v = {k: x if isinstance(x, (int, float)) else self.add(x)
                 for k, x in v.items() if k != "$"}
        elif isinstance(v, list):
            v = {"NS.objects": [self.add(x) for x in v]}
        self.objects.append(v)
        return UID(len(self.objects) - 1)

    def data(self, top):
        return plistlib.dumps({
            "$version": 100000, "$archiver": "NSKeyedArchiver",
            "$top": top, "$objects": self.objects}, fmt=plistlib.FMT_BINARY)


def record(identifier, kind, state, **more):
    return dict({"$": 1, "identifier": identifier, "type": kind,
                 "disposition": state, "name": None, "url": None}, **more)


def btm(version=16, **users):
    k = Keyed()
    store = k.add({"$": 1, "itemsByUserIdentifier": users["users"]})
    return k.data({"version": version, "store": store})


def bookmark(parts, name):
    """An Apple bookmark with a path and a name."""
    body, at = b"\0\0\0\0", []

    def put(kind, raw):
        nonlocal body
        here = len(body)
        body += struct.pack("<II", len(raw), kind) + raw
        body += b"\0" * (-len(body) % 4)
        return here
    for p in parts:
        at.append(put(0x101, p.encode()))
    path = put(0x601, struct.pack("<%dI" % len(at), *at))
    name = put(0x101, name.encode())
    toc = len(body)
    body = struct.pack("<I", toc) + body[4:]
    body += struct.pack("<IIIII", 24, 0xFFFFFFFE, 1, 0, 2)
    body += struct.pack("<III", 0x1004, path, 0)
    body += struct.pack("<III", 0xF017, name, 0)
    return b"book" + struct.pack("<III", 16 + len(body), 0x10040000, 16) + body


def alias(path, name):
    wide = struct.pack(">H", len(name)) + name.encode("utf-16-be")
    raw = path.encode()
    tags = struct.pack(">HH", 14, len(wide)) + wide
    tags += struct.pack(">HH", 18, len(raw)) + raw + b"\0" * (len(raw) & 1)
    tags += struct.pack(">HH", 19, 1) + b"/\0" + b"\xff\xff\0\0"
    return struct.pack(">IHH", 0, 58 + len(tags), 3) + b"\0" * 50 + tags


def fuzz_seed():
    return btm(users={EVERYONE: [
        record("Unknown Developer", 0x20, 2),
        record("8.a", 0x10010, 3, name="tool", developerName="Example Inc",
               url={"$": 1, "NS.base": None, "NS.relative":
                    "file:///Library/LaunchDaemons/a.plist"})]})


def together(files):
    out = []
    for path, data in files.items():
        gone = path.startswith("!")
        kind, m = autostart.classify(path.lstrip("!"))
        out.append((path.lstrip("!"), kind, m, data if isinstance(data, bytes)
                    else plistlib.dumps(data), gone))
    return autostart.together(out)


class TestAutostart(unittest.TestCase):

    def test_which_files_count(self):
        def kind(path):
            got = autostart.classify(path)
            return got and got[0]
        for path in ("/Library/LaunchDaemons/a.plist",
                     "/System/Library/LaunchAgents/a.plist",
                     "/Library/Apple/System/Library/LaunchDaemons/a.plist",
                     "/Users/al/Library/LaunchAgents/a.plist",
                     "/private/var/root/Library/LaunchAgents/a.plist",
                     "/Backups/Mac/Data/Library/LaunchAgents/a.plist"):
            self.assertEqual(kind(path), "launch", path)
        for path in ("/Users/al/Library/LaunchDaemons/a.plist",
                     "/Library/LaunchDaemons/._a.plist",
                     "/Library/LaunchDaemons/off/a.plist",
                     "/Applications/A.app/Contents/Library/LaunchAgents/a.plist",
                     "/x/RuntimeRoot/System/Library/LaunchDaemons/a.plist"):
            self.assertIsNone(kind(path), path)

    def test_when_a_program_starts(self):
        def at(**d):
            return [w["at"] for w in autostart.launch(
                dict(d, Label="x"))["when"]]
        self.assertEqual(at(RunAtLoad=True, KeepAlive=True),
                         ["load", "always"])
        self.assertEqual(at(KeepAlive={"Crashed": True}), ["conditions"])
        self.assertEqual(at(OnDemand=False), ["always"])
        self.assertEqual(at(OnDemand=False, KeepAlive=False), ["demand"])
        self.assertEqual(at(RunAtLoad=False), ["demand"])
        got = autostart.launch({
            "Label": "x", "ProgramArguments": ["/bin/sh", "-c", "y"],
            "StartInterval": 60, "WatchPaths": ["/tmp"],
            "StartCalendarInterval": {"Hour": 0, "Minute": 5}})
        self.assertEqual(got["program"], "/bin/sh")
        self.assertEqual(got["when"], [
            {"at": "interval", "seconds": 60},
            {"at": "calendar", "times": [{"hour": 0, "minute": 5}]},
            {"at": "changed", "what": "/tmp"}])
        self.assertIsNone(autostart.launch({"Other": 1}))

    def test_a_list_apple_reads_and_strict_xml_does_not(self):
        data = plistlib.dumps({"Label": "x"}).replace(
            b"<dict>", b"<dict><!-- cupsd -- on demand -->")
        self.assertEqual(autostart.plist(data), {"Label": "x"})
        self.assertIsNone(autostart.plist(b"no list"))

    def test_launchds_own_lists_win(self):
        got = together({
            "/Library/LaunchDaemons/a.plist": {"Label": "a", "Disabled": True},
            "/Library/LaunchAgents/b.plist": {"Label": "b"},
            DB + "com.apple.xpc.launchd/disabled.plist": {"a": False,
                                                          "b": True},
            DB + "com.apple.xpc.launchd/disabled.501.plist": {"a": True,
                                                              "b": True},
            DB + "dslocal/nodes/Default/users/al.plist": {
                "name": ["al"], "uid": ["501"], "generateduid": [ALICE]}})
        a, b = got["items"]
        self.assertTrue(a["off"])
        self.assertEqual(a["states"], [
            {"by": "launchd", "off": False, "user": None}])
        self.assertEqual(b["states"], [
            {"by": "launchd", "off": True, "user": "al"}])

    def test_a_setting_without_a_file(self):
        got = together({
            DB + "com.apple.xpc.launchd/disabled.plist": {"gone": False},
            DB + "com.apple.xpc.launchd/disabled.501.plist": {"gone": True}})
        self.assertEqual([(x["kind"], x["name"], x["states"])
                          for x in got["items"]], [("setting", "gone", [
                              {"by": "launchd", "off": False, "user": None},
                              {"by": "launchd", "off": True,
                               "user": "501"}])])
        self.assertEqual(got["unread"], [])

    def test_the_older_kind_of_launchds_list(self):
        got = together({
            "/Library/LaunchDaemons/a.plist": {"Label": "a"},
            DB + "launchd.db/com.apple.launchd/overrides.plist": {
                "a": {"Disabled": True}}})
        self.assertTrue(got["items"][0]["states"][0]["off"])

    def test_background_items(self):
        data = btm(users={
            EVERYONE: [
                record("Unknown Developer", 0x20, 2),
                record("8.a", 0x10010, 3, name="tool", container="Unknown "
                       "Developer", developerName="Example Inc",
                       url={"$": 1, "NS.base": None,
                            "NS.relative": "file:///Library/LaunchDaemons/"
                                           "a%20b.plist"}),
                record("8.gone", 0x10010, 0, name="gone",
                       url="file:///Library/LaunchDaemons/gone.plist")],
            ALICE: [
                record("2.app", 0x2, 0xb, name="App",
                       url="file:///Applications/App.app/"),
                record("4.helper", 0x4, 1, name="Helper", container="2.app",
                       url={"$": 1, "NS.base": "file:///Applications/App.app/",
                            "NS.relative": "Contents/Helper.app/"})]})
        got = together({
            "/Library/LaunchDaemons/a b.plist": {"Label": "a"},
            BTM % 13: btm(13, users={ALICE: [record("2.old", 0x2, 3)]}),
            BTM % 16: data})
        items = {x["name"]: x for x in got["items"]}
        self.assertEqual(sorted(items), ["App", "Helper", "a", "gone"])
        self.assertEqual(items["a"]["developer"], "Example Inc")
        self.assertEqual(items["a"]["states"], [
            {"by": "macos", "off": False, "enabled": True, "allowed": True,
             "notified": False, "user": None}])
        self.assertTrue(items["gone"]["missing"])
        self.assertTrue(items["gone"]["states"][0]["off"])
        self.assertEqual(items["App"]["file"], "/Applications/App.app")
        self.assertEqual(items["App"]["user"], ALICE)
        self.assertEqual(items["Helper"]["file"],
                         "/Applications/App.app/Contents/Helper.app")
        self.assertEqual(items["Helper"]["container"], "App")
        self.assertTrue(items["Helper"]["states"][0]["off"])
        self.assertEqual(got["notes"], [("older", BTM % 13, BTM % 16)])

    def test_a_version_not_checked_is_named(self):
        got = together({BTM % 99: btm(99, users={ALICE: []})})
        self.assertEqual(got["notes"], [("version", BTM % 99, 99)])

    def test_login_items(self):
        k = Keyed()
        root = k.add({"version": 2, "backgroundItems": {
            "$": 1, "allContainers": [{
                "$": 1, "internalItems": {"$": 1, "$0": 5, "$1": {
                    "$": 1, "hidden": True, "bookmark": {
                        "$": 1, "data": bookmark(
                            ["Applications", "New.app"], "New")}},
                    "$2": None}}]}})
        got = together({
            "/Users/al/Library/Application Support/com.apple."
            "backgroundtaskmanagementagent/backgrounditems.btm":
                k.data({"root": root}),
            "/Users/al/Library/Preferences/com.apple.loginitems.plist": {
                "SessionItems": {"CustomListItems": [
                    {"Name": "Old", "Alias": alias("Applications/Old.app",
                                                   "Old.app")}]}},
            "/Users/bo/Library/Preferences/com.apple.loginitems.plist": {
                "SessionItems": {"CustomListItems": [{"Icon": b""}]}}})
        new, old = got["items"]
        self.assertEqual((new["name"], new["program"], new["hidden"],
                          new["earlier"], new["user"]),
                         ("New", "/Applications/New.app", True, False, "al"))
        self.assertEqual((old["name"], old["program"], old["earlier"]),
                         ("Old", "/Applications/Old.app", True))
        self.assertEqual(got["unread"], ["/Users/bo/Library/Preferences/"
                                         "com.apple.loginitems.plist"])

    def test_deleted_and_unread_files(self):
        got = together({
            "!/Library/LaunchDaemons/a.plist": {"Label": "a"},
            "!/Library/LaunchDaemons/b.plist": b"\0" * 50,
            "!" + DB + "com.apple.xpc.launchd/disabled.plist": {"a": True},
            "/Library/LaunchDaemons/c.plist": b"bplist00\0",
            BTM % 16: b"bplist00\0",
            "/System/Library/LaunchDaemons/limits.plist": {"Version": 4},
            DB + "launchd.db/com.apple.launchd/overrides.plist": b"",
            "/private/var/at/tabs/root": b""})
        self.assertEqual([(x["name"], x["deleted"], x["states"])
                          for x in got["items"]], [("a", True, [])])
        self.assertEqual(got["unread"],
                         ["/Library/LaunchDaemons/c.plist", BTM % 16])
        self.assertEqual(got["other"], ["/private/var/at/tabs/root"])


if __name__ == "__main__":
    unittest.main()
