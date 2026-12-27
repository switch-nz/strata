"""What people did on a Windows computer, cross-checked: the registry report,
scheduled tasks, last runs, camera and microphone use, shellbags, SRUM and
browser history as Strata reads them, against tools other people wrote.

  * Registry report, scheduled tasks, last runs (BAM), and camera and
    microphone use: RECmd and its plugins.
  * Shellbags: RegRipper for UsrClass.dat, Dissect for Windows XP.
  * SRUM: Dissect. Chrome history, downloads and cookies: Dissect.
    Firefox history: SQLite itself.

The evidence is public. The hives are the ones tests/crosscheck_artefacts.json
lists; the disks are Digital Corpora's: Lone Wolf, Narcos and the desktop of
Magnet's 2019 contest (all Windows 10), nps-2008-jean and nps-2009-domexusers
(both Windows XP), of which only the files needed are copied
(tests/crosscheck_activity_fetch.py).

    python tests/crosscheck_activity.py --disks DIR --recmd RECmd.dll \\
        --regripper DIR --dissect DIR [--results FILE]

--disks holds a folder for each disk, --regripper the checkout of RegRipper,
--dissect the folder target-query is in. Every difference must have its reason
in EXPLAINED, or the check fails. Some of the hives are real people's: a
difference is printed, but the results file has numbers only."""

import argparse
import codecs
import collections
import concurrent.futures
import csv
import datetime
import glob
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import crosscheck_artefacts as artefacts                       # noqa: E402
from crosscheck_knownartefacts import Strata                   # noqa: E402
from engine import bam, capability, registry, regreport        # noqa: E402
from engine import schedtasks, shellbags                       # noqa: E402

DISKS = {"lonewolf": "Lone Wolf (Windows 10)", "jean": "jean (Windows XP)",
         "domexusers": "domexusers (Windows XP)",
         "narcos": "Narcos (Windows 10)",
         "magnet2019": "Magnet 2019 (Windows 10)"}
CV = "Microsoft\\Windows\\CurrentVersion\\"
NT = "Microsoft\\Windows NT\\CurrentVersion"
RUN = ("Run", "RunOnce", "RunServices", "RunServicesOnce")
# hive, key, with the keys in it
KEYS = [
    ("SYSTEM", "Select", 0),
    ("SYSTEM", "ControlSet*\\Control\\ComputerName\\ComputerName", 0),
    ("SYSTEM", "ControlSet*\\Services\\Tcpip\\Parameters", 0),
    ("SYSTEM", "ControlSet*\\Control\\TimeZoneInformation", 0),
    ("SYSTEM", "ControlSet*\\Control\\Windows", 0),
    ("SYSTEM", "ControlSet*\\Enum\\USBSTOR", 1),
    ("SYSTEM", "MountedDevices", 0),
    ("SOFTWARE", NT, 0),
    ("SOFTWARE", NT + "\\NetworkList", 1),
    ("SOFTWARE", NT + "\\Schedule\\TaskCache\\Tasks", 1),
    ("SOFTWARE", CV + "Uninstall", 1),
    ("SOFTWARE", "WOW6432Node\\" + CV + "Uninstall", 1),
    ("NTUSER", "Software\\" + CV + "Uninstall", 1),
    ("NTUSER", "Software\\" + CV + "Explorer\\RunMRU", 0),
    ("NTUSER", "Software\\" + CV + "Explorer\\TypedPaths", 0),
    ("NTUSER", "Software\\Microsoft\\Internet Explorer\\TypedURLs", 0),
    ("NTUSER", "Software\\" + CV + "Explorer\\UserAssist", 1),
    ("NTUSER", "Software\\" + CV + "Explorer\\RecentDocs", 1),
    ("SAM", "SAM\\Domains\\Account\\Users", 1),
    ("SYSTEM", "ControlSet*\\Services\\bam\\UserSettings", 1),
    ("SYSTEM", "ControlSet*\\Services\\bam\\State\\UserSettings", 1),
    ("SYSTEM", "ControlSet*\\Services\\dam\\UserSettings", 1),
    ("SYSTEM", "ControlSet*\\Services\\dam\\State\\UserSettings", 1),
    ("SOFTWARE", capability.STORE, 1),
    ("NTUSER", "Software\\" + capability.STORE, 1),
] + [(hive, top + CV + r, 0) for r in RUN for hive, top in (
    ("SOFTWARE", ""), ("SOFTWARE", "WOW6432Node\\"), ("NTUSER", "Software\\"))]

DAMAGED = ("The hive is damaged. RECmd stops there; Strata reads the keys it "
           "can still reach.")
PART = ("The hive is only the Software part of a user's hive, so its keys are "
        "not where a user's hive has them. RECmd allows for that.")
UNKNOWN = ("RegRipper does not know items of type 0x39, and shows the dates of "
           "the item before.")
# (what is compared, the hive, a test of the row, the side it is on): why
EXPLAINED = [
    ("USB devices", "*", lambda r: True, "both",
     "RECmd takes the device's name from FriendlyName only, and leaves it "
     "empty when there is none; Strata then gives the device's own name."),
    ("Computer", "regipy/SYSTEM.xz", lambda r: r[0] == "Time zone", "both",
     "RECmd shows what was left over after the end of the name."),
    ("Mounted devices", "ez-registry/SYSTEM", lambda r: r[1] == "disk"
     or r[1].startswith("TrueCrypt"), "both",
     "RECmd does not name the volumes of TrueCrypt."),
    ("Shellbags, dates", "*", lambda r: r[2] and not r[3], "both",
     "RegRipper gives no date for folders on FTP sites and a few others."),
    ("Shellbags, dates", "ez-registry/UsrClass BEEF000E.dat",
     lambda r: r[0] == "\\22", "both", UNKNOWN),
    ("Shellbags, folder names", "ez-registry/UsrClass BEEF000E.dat",
     lambda r: r[3] == "unknown type (0x39)", "both", UNKNOWN),
    ("Shellbags, folder names", "*", lambda r: not r[2].isascii(), "both",
     "RegRipper loses characters that are not in the Latin alphabet."),
    ("Shellbags, folder names", "*", lambda r: r[1] == "folder in an archive",
     "both", "RegRipper gives the folder above it in the ZIP file."),
    ("Shellbags, folder names", "*", lambda r: r[1:4] in (
        ("volume", "d:", "explorer"), ("volume", "e:", "explorer")), "both",
     "RegRipper does not know the form Windows 10 keeps this drive in."),
    ("Mounted devices", "narcos/Windows/System32/config/SYSTEM",
     lambda r: r[1] == "disk" or r[1].startswith("TrueCrypt"), "both",
     "RECmd does not name the volumes of TrueCrypt."),
] + [(what, hive, lambda r: True, side, why) for hive, side, why, whats in (
    ("ez-registry/SAMBadHBinHeader", "Strata", DAMAGED, ("Accounts",)),
    ("regipy/corrupted_system_hive.xz", "Strata", DAMAGED,
     ("Computer", "Mounted devices")),
    ("regipy/ntuser_software_partial.xz", "the other", PART,
     ("Installed programs", "Start-up programs", "Typed into Explorer")))
    for what in whats]


# -- the shape both sides are put in ------------------------------------------

def when(text):
    """A time to the microsecond, as both write it."""
    if not text:
        return None
    text = text.rstrip("Z").replace(" ", "T")[:26]
    return (text if "." in text else text + ".").ljust(26, "0")


def second(text):
    """A time to the nearest second: Dissect's are up to 1 us early."""
    if not text:
        return ""
    t = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    return (t.replace(tzinfo=None) + datetime.timedelta(
        microseconds=2)).isoformat()[:19]


def rot13(text):
    return codecs.decode(text, "rot13")


def rows_of(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


class Check:

    def __init__(self):
        self.same = collections.Counter()
        self.explained = collections.Counter()
        self.failed = []

    def compare(self, what, where, ours, theirs):
        a, b = collections.Counter(ours), collections.Counter(theirs)
        self.same[what] += sum((a & b).values())
        for side, rows in (("Strata", a - b), ("the other", b - a)):
            for row, n in rows.items():
                reason = next((e[4] for e in EXPLAINED if e[0] == what
                               and e[1] in ("*", where)
                               and e[3] in ("both", side) and e[2](row)),
                              None)
                if reason:
                    self.explained[what, reason] += n
                else:
                    self.failed.append((what, where, side, row, n))


# -- registry report and scheduled tasks ---------------------------------------

def recmd(dll, folder, out):
    """Runs RECmd over `folder`: {hive: ({key: {value: row}}, {plugin:
    rows})}."""
    batch = os.path.join(out, "strata.reb")
    with open(batch, "w", encoding="utf-8") as fh:
        fh.write("Description: Strata\nAuthor: Strata\nVersion: 1\n"
                 "Id: 5a5e6f0e-7d0c-4a4e-9f43-6d6f1f2f7a01\nKeys:\n")
        # A hive whose kind RECmd cannot tell is OTHER to it.
        for hive, key, deep in KEYS + [("OTHER",) + k[1:] for k in KEYS]:
            fh.write("    -\n        Description: d\n        HiveType: %s\n"
                     "        Category: c\n        KeyPath: %s\n"
                     "        Recursive: %s\n        Comment: \"c\"\n" % (
                         hive, key, "true" if deep else "false"))
    subprocess.run(["dotnet", dll, "-d", folder, "--bn", batch, "--nl",
                    "--recover", "false", "--co", "false", "--csv", out],
                   check=True, stdout=subprocess.DEVNULL, timeout=900)
    got = collections.defaultdict(lambda: (
        collections.defaultdict(dict), collections.defaultdict(list)))
    seen = set()
    for path in glob.glob(out + "/**/*_Output.csv", recursive=True):
        for r in rows_of(path):
            values, plugins = got[r["HivePath"]]
            detail = r["PluginDetailFile"]
            if not detail:
                key = r["KeyPath"].partition("\\")[2].lower()
                values[key][r["ValueName"].lower()] = r["ValueData"]
            elif (r["HivePath"], detail) not in seen:
                seen.add((r["HivePath"], detail))
                name = re.search(r"\d{14}_([A-Za-z0-9]+)_", detail).group(1)
                for d in rows_of(detail):
                    # The same row comes once for each key of the batch.
                    one = (r["HivePath"], name) + tuple(d.values())
                    if one not in seen:
                        seen.add(one)
                        plugins[name].append(d)
    return got


def clean(text):
    return (text or "").rstrip("\0")


def check_system(c, name, rep, values, plugins):
    current = "ControlSet%03d" % int(
        values["select"].get("current") or 1)

    def value(key, item):
        return values[(current + key).lower()].get(item.lower())

    def here(r):
        return r["BatchKeyPath"].partition("\\")[2].lower().startswith(
            current.lower() + "\\")

    ours = {r["item"]: r["value"] for r in rep["identity"]}
    zone = {r["ValueName"]: r["ValueData"]
            for r in plugins["TimeZoneInfo"] if here(r)}
    theirs = {
        "Computer name": value("\\Control\\ComputerName\\ComputerName",
                               "ComputerName"),
        "Hostname": value("\\Services\\Tcpip\\Parameters", "Hostname"),
        "Domain": value("\\Services\\Tcpip\\Parameters", "Domain"),
        "Current control set": current,
        "Time zone": zone.get("TimeZoneKeyName") or zone.get("StandardName")}
    if zone.get("ActiveTimeBias"):
        bias = int(zone["ActiveTimeBias"])
        theirs["Offset from UTC"] = "%s%02d:%02d" % (
            "-" if bias > 0 else "+", abs(bias) // 60, abs(bias) % 60)
    down = value("\\Control\\Windows", "ShutdownTime")
    if re.match(r"([0-9A-F]{2}-){7}", down or ""):
        ft = struct.unpack("<Q", bytes.fromhex(down.replace("-", ""))[:8])[0]
        theirs["Last shutdown"] = when((datetime.datetime(
            1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)
        ).isoformat(timespec="microseconds"))
        ours["Last shutdown"] = when(ours.get("Last shutdown"))
    else:                               # RECmd says only "(Binary data)"
        ours.pop("Last shutdown", None)
    c.compare("Computer", name, ours.items(),
              [(k, v) for k, v in theirs.items() if v])
    usb = [r for r in plugins["USBSTOR"] if here(r)]
    c.compare("USB devices", name,
              [(r["device"], r["instance_id"], r["vendor_id"],
                when(r["first_seen"])) for r in rep["usb"]],
              [(clean(r["DeviceName"]), r["SerialNumber"],
                r["BatchKeyPath"].split("\\")[-1],
                when(r["FirstInstalled"])) for r in usb])
    c.compare("USB devices, last times", name,
              [(r["instance_id"], when(r["last_connected"]),
                when(r["last_removed"])) for r in rep["usb"]],
              [(r["SerialNumber"], when(r["LastConnected"]),
                when(r["LastRemoved"])) for r in usb])

    def target(data):
        gpt = re.match(r".*DMIO:ID: ([0-9A-F-]+)", data)
        if gpt:
            return "GPT partition {%s}" % uuid.UUID(
                bytes_le=bytes.fromhex(gpt.group(1).replace("-", "")))
        return data if data[:1] in ("\\", "_") else "disk"

    c.compare("Mounted devices", name,
              [(r["mount"], "disk" if (r["target"] or "").startswith(
                  "disk sig") else r["target"] or "") for r in rep["mounted"]],
              [(r["DeviceName"], target(r["DeviceData"]))
               for r in plugins["MountedDevices"]])


def check_software(c, name, rep, values, plugins):
    os_values = values[NT.lower()]
    theirs = [(shown, os_values.get(v.lower())) for shown, v in (
        ("Product", "ProductName"), ("Edition", "EditionID"),
        ("Release", "DisplayVersion"), ("Build", "CurrentBuild"),
        ("Build number", "CurrentBuildNumber"), ("UBR", "UBR"),
        ("Registered owner", "RegisteredOwner"),
        ("Registered organisation", "RegisteredOrganization"),
        ("Product ID", "ProductId"), ("System root", "SystemRoot"))]
    if (os_values.get("installdate") or "").isdigit():
        theirs.append(("Installed", (datetime.datetime(
            1970, 1, 1) + datetime.timedelta(seconds=int(
                os_values["installdate"]))).isoformat() + "Z"))
    c.compare("Windows version", name,
              [(r["item"], str(r["value"])) for r in rep["os"]
               if r["item"] != "Installed (precise)"],
              [x for x in theirs if x[1]])
    c.compare("Networks", name,
              [(r["network"], (r["created"] or "")[:19],
                (r["last_connected"] or "")[:19], str(bool(r["managed"])))
               for r in rep["networks"]],
              [(r["NetworkName"], r["FirstConnectLOCAL"][:19].replace(
                  " ", "T"), r["LastConnectedLOCAL"][:19].replace(" ", "T"),
                r["Managed"]) for r in plugins["KnownNetworks"]])


def check_programs(c, name, rep, user, values, plugins):
    c.compare("Installed programs", name,
              [tuple(r[k] or "" for k in (
                  "program", "version", "publisher", "installed"))
               for r in rep["user_installed" if user else "installed"]],
              [tuple(clean(r[k]) for k in (
                  "DisplayName", "DisplayVersion", "Publisher",
                  "InstallDate"))
               for r in plugins["UnInstall"] if r["DisplayName"]])
    theirs = []
    for key, found in values.items():
        m = re.match(r"(?:software\\|(wow6432node\\))?microsoft\\windows\\"
                     r"currentversion\\(%s)$" % "|".join(RUN), key, re.I)
        if m:
            theirs += [(m.group(2) + (" (32-bit)" if m.group(1) else ""),
                        value, data) for value, data in found.items()
                       if value not in ("", "(default)")]
    c.compare("Start-up programs", name,
              [(r["where"].lower(), r["name"].lower(), r["command"])
               for r in rep["user_autoruns" if user else "autoruns"]], theirs)


def used(text):
    m = re.match(r"(\d+)d, (\d+)h, (\d+)m, (\d+)s", text or "")
    if not m:
        return None
    d, h, mi, s = map(int, m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + s


def user_assist(rows):
    for r in rows:
        name = rot13(r["BatchValueName"])
        runs, last = int(r["RunCounter"]), when(r["LastExecuted"])
        if not name.startswith("UEME_"):
            yield name, runs, last, used(r["FocusTime"])
        elif re.match("UEME_RUN[A-Z]+:.", name):
            # Windows XP: the count starts at 5, which RECmd leaves in.
            yield name.split(":", 1)[1], max(runs - 5, 0), last, None


def check_user(c, name, rep, values, plugins):
    kinds = collections.defaultdict(list)
    for r in rep["activity"]:
        kinds[r["kind"]].append(r)
    c.compare("Run dialog", name,
              [(i, r["entry"], when(r["last_time"]))
               for i, r in enumerate(kinds["Run dialog"])],
              [(int(r["MruPosition"]), r["Executable"], when(r["OpenedOn"]))
               for r in plugins["RunMRU"]])
    c.compare("Typed addresses", name,
              [r["entry"] for r in kinds["Typed URL"]],
              [r["Url"] for r in plugins["TypedURLs"]])
    c.compare("Typed into Explorer", name,
              [r["entry"] for r in kinds["Typed into Explorer"]],
              [data for key, found in values.items()
               if key.endswith("\\typedpaths")
               for value, data in found.items()
               if value not in ("", "(default)")])
    c.compare("Programs run (UserAssist)", name,
              [(r["entry"], r["runs"], when(r["last_time"]),
                r["seconds_in_use"]) for kind, rows in kinds.items()
               if "UserAssist" in kind for r in rows],
              user_assist(plugins["UserAssist"]))
    place, ours = collections.Counter(), []
    for r in rep["recent"]:
        ours.append((r["type"], r["document"], place[r["type"]],
                     when(r["last_time"])))
        place[r["type"]] += 1
    c.compare("Recent documents", name, ours,
              [("(all)" if r["Extension"] == "RecentDocs" else r["Extension"],
                r["TargetName"], int(r["MruPosition"]), when(r["OpenedOn"]))
               for r in plugins["RecentDocs"]])


def check_accounts(c, name, rep, plugins):
    c.compare("Accounts", name,
              [(r["user"], r["rid"], r["logon_count"], when(r["last_logon"]),
                when(r["password_set"]), when(r["last_failed_logon"]),
                str(r["disabled"])) for r in rep["accounts"]],
              [(r["UserName"], int(r["UserId"]), int(r["TotalLoginCount"]),
                when(r["LastLoginTime"]), when(r["LastPasswordChange"]),
                when(r["LastIncorrectPassword"]), r["AccountDisabled"])
               for r in plugins["UserAccounts"]])


def check_tasks(c, name, hive, plugins):
    c.compare("Scheduled tasks", name,
              [(r["path"], r["id"], when(r.get("created")),
                when(r.get("last_run")), when(r.get("last_completed")),
                r.get("last_result") or 0)
               for r in schedtasks.from_registry(hive).values()
               if not r.get("record_missing")],
              [(r["Path"] or r["KeyName"], r["KeyName"],
                when(r["CreatedOn"]), when(r["LastStart"]),
                when(r["LastStop"]),
                int(r["LastActionResult"] or 0) & 0xFFFFFFFF)
               for r in plugins["TaskCache"]])


def check_registry(c, hives, theirs):
    n = 0
    for name, path in sorted(hives.items()):
        with open(path, "rb") as fh:
            hive = registry.Hive(fh.read())
        report = regreport.report(hive, os.path.basename(path))
        if report["kind"] not in (regreport.SYSTEM, regreport.SOFTWARE,
                                  regreport.NTUSER, regreport.SAM):
            continue
        n += 1
        rep = {s["id"]: s["rows"] for s in report["sections"]}
        values, plugins = theirs[path]
        if report["kind"] == regreport.SYSTEM:
            check_system(c, name, rep, values, plugins)
            check_last_runs(c, name, hive, values, plugins)
        elif report["kind"] == regreport.SAM:
            check_accounts(c, name, rep, plugins)
        else:
            user = report["kind"] == regreport.NTUSER
            check_programs(c, name, rep, user, values, plugins)
            check_access(c, name, hive, values)
            if user:
                check_user(c, name, rep, values, plugins)
            else:
                check_software(c, name, rep, values, plugins)
                check_tasks(c, name, hive, plugins)
    return n


def check_last_runs(c, name, hive, values, plugins):
    current = "\\controlset%03d\\" % int(values.get("select", {}).get(
        "current") or 1)
    c.compare("Last runs (BAM)", name,
              [(r["user_id"], r["program"], when(r["last_run"]))
               for r in bam.from_system(hive)],
              [(r["BatchKeyPath"].rsplit("\\", 1)[-1], r["Program"],
                when(r["ExecutionTime"])) for r in plugins["BamDam"]
               if current in r["BatchKeyPath"].lower()])


def check_access(c, name, hive, values):
    theirs = []
    for key, found in values.items():
        what, _, program = key.partition("\\consentstore\\")[2].partition("\\")
        inside = program.startswith("nonpackaged\\")
        used = [int(found.get("lastusedtime" + n) or 0) for n in ("start",
                                                                  "stop")]
        # The key above the programs is the switch for all of them together.
        if program not in ("", "nonpackaged") and ("value" in found or "lastusedtimestart" in found):
            theirs.append((
                what, program.replace("nonpackaged\\", "").replace("#", "\\"),
                not inside, found.get("value"),
                *(when(capability.appcompat.filetime(t)) for t in used)))
    c.compare("Camera, microphone and other access", name,
              [({"camera": "webcam"}.get(r["what"], r["what"]).lower(),
                r["program"].lower(), r["package"], r["permission"],
                when(r["started"]), when(r["stopped"]))
               for r in capability.from_hive(hive)], theirs)


# -- shellbags ----------------------------------------------------------------

def slots(hive, key, path=""):
    """Where each folder shellbags.parse lists is kept, in its order."""
    keys = {k["name"]: k for k in hive.subkeys(key)}
    values = [v["name"] for v in hive.values(key, inline=False)]
    for n in list(keys) + [v for v in values if v not in keys]:
        if n.isdigit():
            yield path + "\\" + n
            if n in keys:
                yield from slots(hive, keys[n], path + "\\" + n)


def bags(path):
    with open(path, "rb") as fh:
        hive = registry.Hive(fh.read())
    entries, at = shellbags.parse(hive)["entries"], []
    for root in shellbags.BAG_PATHS:
        key = hive.open_path(root)
        if key:
            at += [(root, s) for s in slots(hive, key)]
    if len(at) != len(entries):
        raise RuntimeError("%d folders, %d places" % (len(entries), len(at)))
    return dict(zip(at, entries))


def regripper(folder, path):
    """{place: (opened, modified, accessed, created, name)}."""
    out = subprocess.run(["perl", "rip.pl", "-r", os.path.abspath(path), "-p",
                          "shellbags"], cwd=folder, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, timeout=600).stdout
    got = {}
    for line in out.decode("latin-1").split("\n"):
        place = re.search(r"\[Desktop((?:\\\d+)+)\\\]\s*$", line)
        if place:
            cells = [x.strip() for x in line.split("|", 6)]
            name = cells[6][:cells[6].rindex("[Desktop")].strip()
            got[place.group(1)] = tuple(x[:19] for x in cells[:4]) + (
                name.rstrip("\\").rsplit("\\", 1)[-1],)
    return got


def plain(name):
    """A folder's name without what one side adds to it."""
    name = re.sub(r"^CLSID_", "", name)
    return re.sub(r" \[[^\[\]]*\]$", "", name).rstrip("\\").lower()


def pair(what, ours, theirs):
    """One row for each side, which when they differ holds both values."""
    row = what + (ours, theirs)
    return [row], [row if ours == theirs else row + ("",)]


def check_regripper(c, name, path, folder):
    ours = {place: e for (root, place), e in bags(path).items()}
    theirs = regripper(folder, path)
    c.compare("Shellbags", name, list(ours), list(theirs))
    for place in ours.keys() & theirs.keys():
        e, ref = ours[place], theirs[place]
        mine = [(e[k] or "").replace("T", " ")[:19].rstrip("Z") for k in (
            "last_opened", "shell_modified", "shell_accessed",
            "shell_created")]
        c.compare("Shellbags, last opened", name, [(place, mine[0])],
                  [(place, ref[0])])
        for kind, a, b in zip(("modified", "accessed", "created"),
                              mine[1:], ref[1:4]):
            c.compare("Shellbags, dates", name, *pair((place, kind), a, b))
        # The others are named by an identifier, in each tool's own words.
        if e["kind"] in ("directory", "volume", "folder in an archive"):
            c.compare("Shellbags, folder names", name, *pair(
                (place, e["kind"]), plain(e["name"]), plain(ref[4])))


def check_xp_bags(c, disk, hives, records):
    for name, path in sorted(hives.items()):
        user = os.path.basename(os.path.dirname(path))
        ref = [r for r in records if "/%s/" % user in r["regf_hive_path"]]
        ours = bags(path).values()
        # Windows XP keeps local times; both leave them as they are.
        c.compare("Shellbags on Windows XP", name,
                  [(e["name"].rstrip("\\") if e["kind"] == "directory"
                    else "", second(e["shell_modified"])) for e in ours],
                  [(r["path"].rsplit("\\", 1)[-1] if r["ts_mtime"] else "",
                    second(r["ts_mtime"])) for r in ref])


# -- SRUM and browsers --------------------------------------------------------

def dissect(folder, disk, function):
    """What target-query says about the files of a disk."""
    out = subprocess.run([os.path.join(folder, "target-query"), "-q", disk,
                          "-f", function, "-j"], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, timeout=900)
    if out.returncode:
        raise RuntimeError(out.stderr.decode("utf-8", "replace")[-500:])
    return [r for r in map(json.loads, out.stdout.splitlines())
            if r.get("_type") == "record"]


def check_srum(c, disk, got, records):
    def table(name):
        return [r for r in records
                if r["_recorddescriptor"][0].endswith("/" + name)]

    c.compare("SRUM, programs", disk, [
        (second(r["time"]), r["sid"], r["cycles_front"], r["cycles_back"],
         r["read"], r["written"]) for r in got["usage"]], [
        (second(r["ts"]), r["user"], r["foreground_cycle_time"],
         r["background_cycle_time"],
         r["foreground_bytes_read"] + r["background_bytes_read"],
         r["foreground_bytes_written"] + r["background_bytes_written"])
        for r in table("application")])
    c.compare("SRUM, timeline", disk, [
        (second(r["time"]), r["sid"], second(r["until"]), r["focus_seconds"],
         round(r["seconds"] * 1000)) for r in got["timeline"]], [
        (second(r["ts"]), r["user"], second(r["end_time"]),
         r["in_focus_s"] or 0, r["duration_ms"])
        for r in table("application_timeline")])
    c.compare("SRUM, network use", disk, [
        (second(r["time"]), r["sid"], r["sent"], r["received"],
         r["network_id"] or 0) for r in got["network"]], [
        (second(r["ts"]), r["user"], r["bytes_sent"], r["bytes_recvd"],
         r["l2_profile_id"]) for r in table("network_data")])
    c.compare("SRUM, connections", disk, [
        (second(r["time"]), second(r["started"]), r["seconds"],
         r["network_id"] or 0) for r in got["connected"]], [
        (second(r["ts"]), second(r["connect_start_time"]),
         r["connected_time"], r["l2_profile_id"])
        for r in table("network_connectivity")])


def check_chrome(c, disk, got, tool):
    def theirs(what):
        return [r for r in dissect(tool[0], tool[1], "chrome." + what)
                if r["browser"] == "chrome"]

    c.compare("Chrome, history", disk, [
        (second(r["visited_at"]), r["url"], r["title"] or "",
         r["visit_count"]) for r in got["history"]
        if r["source"] == "chromium"], [
        (second(r["ts"]), r["url"], r["title"] or "", r["visit_count"])
        for r in theirs("history")])
    if disk != "lonewolf":
        return                  # Dissect fails on the tables of 2008's Chrome
    c.compare("Chrome, downloads", disk, [
        (second(r["started_at"]), second(r["finished_at"]), r["target"],
         r["bytes"]) for r in got["downloads"] if r["product"] == "Chrome"], [
        (second(r["ts_start"]), second(r["ts_end"]), r["path"], r["size"])
        for r in theirs("downloads")])
    c.compare("Chrome, cookies", disk, [
        (second(r["created_at"]), second(r["last_access"]), r["host"],
         r["name"], r["path"]) for r in got["cookies"]
        if r["product"] == "Chrome"], [
        (second(r["ts_created"]), second(r["ts_last_accessed"]), r["host"],
         r["name"], r["path"]) for r in theirs("cookies")])


def check_firefox(c, disk, folder, got):
    theirs = []
    for path in glob.glob(folder + "/**/places.sqlite", recursive=True):
        with tempfile.TemporaryDirectory() as tmp:
            copy = shutil.copy(path, tmp)
            db = sqlite3.connect(copy)
            theirs += db.execute(
                "SELECT p.url, v.visit_date FROM moz_historyvisits v "
                "JOIN moz_places p ON p.id = v.place_id").fetchall()
            db.close()
    epoch = datetime.datetime(1970, 1, 1)
    c.compare("Firefox, history", disk, [
        (r["url"], (datetime.datetime.fromisoformat(
            r["visited_at"].rstrip("Z")) - epoch)
         // datetime.timedelta(microseconds=1)) for r in got["history"]
        if r["source"] == "firefox" and r["visited_at"]], theirs)


# -- running it ---------------------------------------------------------------

def named(folder, name):
    return [os.path.join(top, n) for top, _, names in os.walk(folder)
            for n in names if n.lower() == name]


def check(args):
    c = Check()
    counts = collections.OrderedDict()
    with tempfile.TemporaryDirectory(prefix="strata-activity-") as tmp:
        # Each hive in a folder of its own and without its logs: Strata does
        # not replay logs across a gap, RECmd does, and here it is the
        # reading of the hive that is compared.
        hives, listed = {}, {}
        for s in artefacts.samples(["regf"]):
            hives[s.id[len("public:artefact/"):]] = artefacts.fetch(
                s, args.cache)
        for disk in DISKS:
            root = os.path.join(args.disks, disk)
            for want in ("ntuser.dat", "usrclass.dat", "system", "software",
                         "sam"):
                for path in named(root, want):
                    hives[disk + "/" + os.path.relpath(
                        path, root).replace(os.sep, "/")] = path
        for i, (name, path) in enumerate(sorted(hives.items())):
            with open(path, "rb") as fh:
                data = fh.read()
            if data[:4] != b"regf":
                continue
            hive = registry.Hive(data)
            kind = regreport.classify(hive, os.path.basename(path)) or \
                next((k for k in (regreport.NTUSER, regreport.USRCLASS,
                                  regreport.SAM) if k in os.path.basename(
                                      path).upper()), None)
            if not kind:
                continue
            to = os.path.join(tmp, "hives", "%03d" % i)
            os.makedirs(to)
            # RECmd goes by the names Windows gives the files.
            listed[name] = shutil.copy(path, os.path.join(to, kind + (
                ".DAT" if kind in (regreport.NTUSER, regreport.USRCLASS)
                else "")))
        os.makedirs(os.path.join(tmp, "csv"))
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            tables = pool.submit(recmd, args.recmd, os.path.join(
                tmp, "hives"), os.path.join(tmp, "csv"))
            asked = {(d, f): pool.submit(dissect, args.dissect, os.path.join(
                args.disks, d), f) for d, f in (
                    ("jean", "shellbags"), ("domexusers", "shellbags"),
                    ("lonewolf", "sru"))}
            counts["Registry hives"] = check_registry(
                c, listed, tables.result())
        for name, path in sorted(listed.items()):
            if os.path.basename(path) == "USRCLASS.DAT":
                check_regripper(c, name, path, args.regripper)
        for disk in ("jean", "domexusers"):
            check_xp_bags(c, disk, {
                n: hives[n] for n in listed if n.startswith(disk + "/")
                and n.lower().endswith("ntuser.dat")},
                asked[disk, "shellbags"].result())
        for disk in DISKS:
            folder = os.path.join(args.disks, disk)
            s = Strata(folder)
            try:
                if disk == "lonewolf":
                    check_srum(c, disk, s.task("srum"),
                               asked[disk, "sru"].result())
                got = s.task("browser")
            finally:
                s.close()
            check_chrome(c, disk, got, (args.dissect, folder))
            check_firefox(c, disk, folder, got)
    return c, counts


def write_results(path, c, counts):
    lines = [
        "# What people did on Windows: results", "",
        "Generated by `tests/crosscheck_activity.py`: %d public registry "
        "hives, and the disks %s, read by Strata and by RECmd, RegRipper, "
        "Dissect and SQLite." % (
            counts["Registry hives"], ", ".join(DISKS.values())), "",
        "| Compared | The same | Differ, explained | Differ |",
        "|---|---|---|---|"]
    explained = collections.Counter()
    for (what, _), n in c.explained.items():
        explained[what] += n
    failed = collections.Counter()
    for what, _, _, _, n in c.failed:
        failed[what] += n
    for what in dict.fromkeys(list(c.same) + list(explained) + list(failed)):
        lines.append("| %s | %d | %d | %d |" % (
            what, c.same[what], explained[what], failed[what]))
    lines += ["", "A row that differs counts once for each side.", "",
              "## The explained differences", ""]
    for (what, why), n in sorted(c.explained.items()):
        lines.append("- **%s** (%d): %s" % (what, n, why))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    for name in ("disks", "recmd", "regripper", "dissect"):
        ap.add_argument("--" + name, required=True)
    ap.add_argument("--cache", default=os.path.join(
        os.path.dirname(HERE), "crosscheck-cache"))
    ap.add_argument("--results")
    ap.add_argument("--show", type=int, default=40, help="differences to "
                    "print")
    args = ap.parse_args(argv)
    c, counts = check(args)
    print("%d the same, %d explained, %d differ" % (
        sum(c.same.values()), sum(c.explained.values()), len(c.failed)))
    for what, where, side, row, n in c.failed[:args.show]:
        # Folder names in some of the hives are not fit to be repeated.
        print("  DIFF %s, %s, %s: %s" % (what, where, side, str(
            row[:2] if what.startswith("Shellbags") else row)[:300]))
    if args.results:
        write_results(args.results, c, counts)
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
