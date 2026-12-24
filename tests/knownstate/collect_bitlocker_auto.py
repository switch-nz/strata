"""Takes what is needed of an encrypted system drive for the sample of
bitlocker_auto.ps1: the parts of the volume that hold BitLocker's own
records, and the SYSTEM hive with its logs. The rest of the drive is not
taken.

    python tests/knownstate/collect_bitlocker_auto.py DISK DIR

DISK is the machine's disk image, with the machine shut down, and DIR the
folder bitlocker_auto.ps1 wrote, copied out of it before.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))

from engine import bitlocker, ewf, server  # noqa: E402
from engine.fs import ntfs  # noqa: E402

BLOCK = 1 << 16


def main(disk, out):
    with open(os.path.join(out, "auto.json"), encoding="utf-8-sig") as f:
        t = json.load(f)["system"]
    src = ewf.OffsetReader(ewf.open_image(disk), t["partition"], t["size"])
    v = bitlocker.BitLocker(src, t["size"])
    got = v.unlock(t["number"])
    if not got["unlocked"]:
        raise SystemExit("the system drive did not open: %r" % got)
    vh = v.volume_header
    parts = []
    with open(os.path.join(out, "system.bin"), "wb") as f:
        for offset, size in [(0, 512)] + [
                (o, BLOCK) for o in v.metadata_offsets] + [
                (vh["offset"], vh["size"])]:
            parts.append({"offset": offset, "size": size})
            f.write(src.read_at(offset, size))
    with open(os.path.join(out, "system.json"), "w", encoding="utf-8") as f:
        json.dump(parts, f)
    fs = ntfs.open_fs(server.DecryptedReader(v, t["size"]))
    folder = server._resolve_path(fs, "/Windows/System32/config")
    for e in fs.listdir(server.node_of(folder), folder["path"]):
        if e["name"].upper() in ("SYSTEM", "SYSTEM.LOG1", "SYSTEM.LOG2") \
                and not e.get("deleted"):
            data = fs.read_file(e, None)
            with open(os.path.join(out, e["name"].upper()), "wb") as f:
                f.write(data)
            print(e["name"], len(data))


if __name__ == "__main__":
    main(*sys.argv[1:3])
