"""Which program used the camera, microphone, location and the rest, and
when: Windows' Capability Access Manager. The registry has the last use by
each program; Windows 11 also keeps a history in a database."""

from . import appcompat, regreport

STORE = "Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore"
DATABASE = "/capabilityaccessmanager/capabilityaccessmanager.db"

# What the names mean to a reader; the others are shown as they are.
NAMES = {"webcam": "camera", "microphone": "microphone",
         "location": "location"}


def _row(what, program, package, start, stop):
    return {"what": NAMES.get(what.lower(), what), "program": program,
            "package": package, "started": appcompat.filetime(start),
            "stopped": appcompat.filetime(stop),
            # Windows writes 0 while the use goes on.
            "in_use": bool(start) and stop == 0}


def _number(v):
    return v if isinstance(v, int) else None


def from_hive(hive):
    """[row] of an NTUSER.DAT or SOFTWARE hive: each program's last use, and
    what the user allowed it."""
    r = regreport.Reader(hive)
    out = []
    for base in (STORE, "Software\\" + STORE):
        for cap in r.subkeys(base):
            for key in hive.subkeys(cap):
                apps = [(key, True)]
                if key["name"].lower() == "nonpackaged":
                    apps = [(k, False) for k in hive.subkeys(key)]
                for k, package in apps:
                    vals = r.values(k)
                    start, stop = (_number(vals.get(n, {}).get("value")) for n
                                   in ("LastUsedTimeStart", "LastUsedTimeStop"))
                    choice = vals.get("Value", {}).get("value")
                    if start is None and stop is None and choice is None:
                        continue
                    # "#" stands for "\" in the name of a key.
                    name = k["name"] if package \
                        else k["name"].replace("#", "\\")
                    out.append(dict(
                        _row(cap["name"], name, package, start, stop),
                        permission=choice, kept="last use"))
    return out


def _rows(db, name):
    return (db.read_table(name, limit=1 << 20) or {}).get("rows", [])


def from_database(db):
    """[row] of CapabilityAccessManager.db: every use it still holds."""
    texts = {n: {r.get("ID"): r.get("StringValue") for r in _rows(db, n)}
             for n in ("Capabilities", "PackageFamilyNames",
                       "BinaryFullPaths", "Users")}
    out = []
    for table, names, column in (
            ("PackagedUsageHistory", "PackageFamilyNames",
             "PackageFamilyName"),
            ("NonPackagedUsageHistory", "BinaryFullPaths", "BinaryFullPath")):
        for r in _rows(db, table):
            sid = texts["Users"].get(r.get("UserSid"))
            out.append(dict(
                _row(texts["Capabilities"].get(r.get("Capability")) or "?",
                     texts[names].get(r.get(column)) or "?",
                     names == "PackageFamilyNames",
                     _number(r.get("LastUsedTimeStart")),
                     _number(r.get("LastUsedTimeStop"))),
                user_id=sid, blocked=bool(r.get("AccessBlocked")),
                kept="history"))
    return out
