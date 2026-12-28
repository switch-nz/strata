"""When each user last ran a program: the Background Activity Moderator and
the Desktop Activity Moderator of Windows 10 1709 and later."""

import struct

from . import appcompat, regreport

# Where the users' keys are: from Windows 10 1809 on, and before.
PLACES = ("State\\UserSettings", "UserSettings")


def from_system(hive):
    """[{user_id, program, package, last_run, moderator}] of a SYSTEM hive,
    the latest first."""
    r = regreport.Reader(hive)
    services = r.current_control_set() + "\\Services\\"
    out = []
    for moderator in ("bam", "dam"):
        for place in PLACES:
            for user in r.subkeys(services + moderator + "\\" + place):
                for name, v in r.values(user).items():
                    raw = hive.value_bytes(v["offset"])
                    if not raw or len(raw) < 8:
                        continue        # Version and SequenceNumber
                    when, = struct.unpack_from("<Q", raw)
                    app = len(raw) >= 20 and \
                        struct.unpack_from("<I", raw, 16)[0] == 1
                    out.append({
                        "user_id": user["name"], "program": name,
                        "package": app, "last_run": appcompat.filetime(when),
                        "moderator": moderator.upper()})
    out.sort(key=lambda x: x["last_run"] or "", reverse=True)
    return out
