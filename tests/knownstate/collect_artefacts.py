"""Take the artefact files for the known-state artefact sample out of the
disk of the machine tests/knownstate/artefacts.ps1 ran on, once it is off.

    python tests/knownstate/collect_artefacts.py DISK OUT

DISK is the machine's disk (.vdi, .vhdx, .vmdk, raw). The files go to
OUT/disk under the paths they had, and OUT/files.json lists each with the
times and SHA-256 it had. Put the folder artefacts.ps1 wrote in OUT too
(ground-truth.json, events/), and zip OUT. Strata reads the disk; what it
reads from NTFS is checked by tests/crosscheck_knownfs.py.
"""

import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from engine import ewf, filesearch, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402

USER = r"/users/[^/]+/"
# The first folders are walked; what is copied from them matches a pattern.
STARTS = ["/Windows/Prefetch", "/Windows/System32/winevt",
          "/Windows/System32/config", "/Windows/System32/sru",
          "/Windows/System32/Tasks", "/Windows/appcompat", "/Windows/INF",
          "/Users", "/StrataKnown", "/ProgramData/Microsoft/Windows"]
WANTED = [re.compile(p) for p in (
    r"/windows/prefetch/.*\.pf$",
    r"/windows/system32/winevt/logs/.*\.evtx$",
    r"/windows/system32/config/(system|software|sam)(\.log[12])?$",
    r"/windows/system32/sru/srudb\.dat$",
    r"/windows/system32/tasks/.*known",
    r"/windows/appcompat/programs/amcache\.hve(\.log[12])?$",
    r"/windows/inf/setupapi\.dev\.log$",
    USER + r"ntuser\.dat(\.log[12])?$",
    USER + r"appdata/local/microsoft/windows/usrclass\.dat(\.log[12])?$",
    USER + r"appdata/roaming/microsoft/windows/recent/.*",
    USER + r"appdata/local/microsoft/edge/user data/default/"
           r"(network/)?(history|cookies|web data|login data|favicons)"
           r"(-journal|-wal)?$",
    USER + r"appdata/local/microsoft/edge/user data/default/cache/"
           r"cache_data/.*",
    r"/strataknown/.*\.(lnk|log|txt|dat)$",
)]
SKIP_NAME = re.compile(r'[<>:"|?*]')


def windows_volume(img):
    for p in volume.scan(img)["partitions"]:
        if p.get("detected") != "NTFS":
            continue
        fs = ntfs.open_fs(ewf.OffsetReader(img, p["offset"], p["size"]))
        if any(e["name"].lower() == "windows" and e["is_dir"]
               for e in fs.listdir(fs.root_node, "/")):
            return fs
    raise SystemExit("No volume with a Windows folder on this disk.")


def folder(fs, path):
    node, at = fs.root_node, "/"
    for want in path.strip("/").split("/"):
        hit = [e for e in fs.listdir(node, at) if e["is_dir"]
               and not e.get("deleted") and e["name"].lower() == want.lower()]
        if not hit:
            return None, None
        node, at = hit[0]["mft"], at.rstrip("/") + "/" + hit[0]["name"]
    return node, at


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    disk, out = argv
    fs = windows_volume(ewf.open_image(disk))
    rows, total = [], 0
    for start in STARTS:
        node, at = folder(fs, start)
        if node is None:
            continue
        for e in filesearch.collect(fs, node, path=at):
            path = e.get("path") or ""
            if e["is_dir"] or e.get("deleted") or SKIP_NAME.search(e["name"]) \
                    or not any(p.match(path.lower()) for p in WANTED):
                continue
            data = fs.read_file(e, None) if e.get("size") else b""
            dest = os.path.join(os.path.abspath(out), "disk",
                                *path.strip("/").split("/"))
            if os.name == "nt":
                dest = "\\\\?\\" + dest
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data)
            total += len(data)
            rows.append({"path": path, "size": len(data),
                         "sha256": hashlib.sha256(data).hexdigest(),
                         "created": e.get("created"),
                         "modified": e.get("modified")})
    with open(os.path.join(out, "files.json"), "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=0)
    print("%d files, %.1f MB" % (len(rows), total / 1e6))


if __name__ == "__main__":
    main(sys.argv[1:])
