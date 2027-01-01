import datetime
import struct

from .text import t as _t

V1_SIZE = 544
V2_MIN = 28

def filetime(v):
    if not v:
        return None
    try:
        return (datetime.datetime(1601, 1, 1)
                + datetime.timedelta(microseconds=v // 10)).isoformat() + "Z"
    except (OverflowError, ValueError):
        return None

def parse_i(data):
    if len(data) < V2_MIN:
        return None
    version, size, deleted = struct.unpack_from("<QQQ", data, 0)
    if version == 1:
        if len(data) < V1_SIZE:
            return None
        raw = data[24:24 + 520]
    elif version == 2:
        if len(data) < 32:
            return None
        chars = struct.unpack_from("<I", data, 24)[0]
        if chars > 32768:
            return None
        raw = data[28:28 + chars * 2]
    else:
        return None
    path = raw.decode("utf-16-le", "replace").split("\x00")[0]
    return {
        "version": version,
        "original_path": path,
        "original_name": path.replace("/", "\\").rsplit("\\", 1)[-1],
        "size": size,
        "deleted_at": filetime(deleted),
    }

INFO2_RECORD = 800

def parse_info2(data):
    out = []
    if len(data) < 20:
        return out
    rec_size = struct.unpack_from("<I", data, 12)[0]
    if rec_size not in (280, 800):
        rec_size = INFO2_RECORD
    pos = 20
    while pos + rec_size <= len(data):
        rec = data[pos:pos + rec_size]
        pos += rec_size
        ascii_path = rec[0:260].split(b"\x00")[0].decode("latin-1", "replace")
        try:
            index, drive, deleted, size = struct.unpack_from("<IIQI", rec, 260)
        except struct.error:
            continue
        wide = ""
        if rec_size >= 800:
            wide = rec[280:800].decode("utf-16-le", "replace").split("\x00")[0]
        path = wide or ascii_path
        if not path:
            continue
        out.append({
            "version": 0,
            "index": index,
            "drive": chr(ord("A") + drive) if 0 <= drive < 26 else None,
            "original_path": path,
            "original_name": path.replace("/", "\\").rsplit("\\", 1)[-1],
            "size": size,
            "deleted_at": filetime(deleted),
        })
    return out

from .nodes import node_of as _node_of

def is_record(name):
    """Whether a name is that of a deleted file or of the note about it."""
    name = name or ""
    if name.upper() == "$I30":
        return False            # a folder's own index, which an AD1 lists
    return len(name) > 2 and name[0] == "$" and name[1] in "IiRr"


def _on_drive(item):
    """The path a record names from the top of its drive, or None."""
    path = (item.get("original_path") or "").replace("\\", "/")
    return path[2:] if path[1:3] == ":/" and len(path) > 3 else None

def _at_old_path(find, item):
    """The existing file or folder at the path a record names, or None."""
    path = _on_drive(item)
    if find is None or path is None:
        return None
    try:
        there = find(path)
    except Exception:
        return None
    return there if there and not there.get("deleted") else None

def scan(fs, listdir, root_node, progress=None, find=None):
    out = []
    findings = []

    roots = []
    # An AD1 puts names of its own above each volume's top folder.
    tops = getattr(fs, "volume_tops", None)
    try:
        for e in (e for node, path in (tops() if tops else
                                       [(root_node, "/")])
                  for e in listdir(node, path)):
            n = (e.get("name") or "").lower()
            if e.get("is_dir") and n in ("$recycle.bin", "recycler", "recycled"):
                roots.append(e)
    except Exception:
        return {"items": [], "findings": ["Could not read the volume root."]}

    if not roots:
        return {"items": [], "findings": [], "bins": 0}

    bins = 0
    for root in roots:
        try:
            users = listdir(_node_of(root), root.get("path") or "/")
        except Exception:
            findings.append("Could not read %s." % root.get("name"))
            continue
        folders = [(u.get("name"), u) for u in users if u.get("is_dir")]
        # FAT and exFAT have no owners, so Windows keeps no folder for each
        # user there: what was deleted lies straight in the bin, folders too.
        if not folders or any(is_record(e.get("name"))
                              or (e.get("name") or "").lower() == "info2"
                              for e in users):
            folders = [(n, u) for n, u in folders
                       if (n or "").upper().startswith("S-1-")]
            folders.append((None, root))
        for sid, u in folders:
            bins += 1
            try:
                entries = users if u is root else \
                    listdir(_node_of(u), u.get("path") or "/")
            except Exception:
                findings.append("Could not read %s\\%s."
                                % (root.get("name"), sid))
                continue

            meta, content = {}, {}
            for e in entries:
                if e.get("name_only"):
                    continue
                nm = e.get("name") or ""
                if is_record(nm):
                    key = nm[2:]
                    (meta if nm[1] in "Ii" else content)[key.lower()] = e
            for key, ie in meta.items():
                rec = None
                try:
                    rec = parse_i(fs.read_file(ie, 64 * 1024))
                except Exception:
                    rec = None
                item = {
                    "sid": sid, "bin": root.get("name"),
                    "i_name": ie.get("name"), "i_path": ie.get("path"),
                    "deleted_entry": bool(ie.get("deleted")),
                }
                re_ = content.get(key)
                if re_:
                    item.update({"r_name": re_.get("name"),
                                 "r_path": re_.get("path"),
                                 "recoverable_size": re_.get("size"),
                                 "entry": re_})
                else:
                    item["orphan"] = "metadata"
                if rec:
                    item.update(rec)
                if not re_:
                    there = _at_old_path(find, item)
                    if there:
                        item["orphan"] = "metadata_there"
                        item["now_at"] = there.get("path")
                        findings.append(_t("recyclebin.there", ie.get("name"),
                                           there.get("path")))
                    else:
                        findings.append(_t(
                            "recyclebin.not_there" if find and _on_drive(item)
                            else "recyclebin.not_in_bin", ie.get("name")))
                if not rec:
                    item["unparsed"] = True
                    findings.append("Could not parse %s as a $I record."
                                    % ie.get("name"))
                out.append(item)

            for key, re_ in content.items():
                if key in meta:
                    continue
                out.append({
                    "sid": sid, "bin": root.get("name"),
                    "r_name": re_.get("name"), "r_path": re_.get("path"),
                    "recoverable_size": re_.get("size"), "entry": re_,
                    "orphan": "content",
                    "original_path": None, "deleted_at": None,
                })
                findings.append(
                    "%s has no $I counterpart, so its original path and "
                    "deletion time are not known."
                    % re_.get("name"))

            for e in entries:
                if (e.get("name") or "").lower() != "info2":
                    continue
                try:
                    recs = parse_info2(fs.read_file(e, 8 << 20))
                except Exception:
                    findings.append("Could not read %s." % (e.get("path") or "INFO2"))
                    continue
                for r in recs:
                    out.append({"sid": sid, "bin": root.get("name"),
                                "source": "INFO2", **r})

    legacy_present = any((r.get("name") or "").lower() != "$recycle.bin"
                         for r in roots)
    if legacy_present:
        findings.append("A legacy RECYCLER/RECYCLED folder is present, which "
                        "means this volume was used by Windows XP or earlier.")

    out.sort(key=lambda r: (r.get("deleted_at") or "", r.get("original_name") or ""))
    return {"items": out, "findings": findings, "bins": bins,
            "legacy": legacy_present}
