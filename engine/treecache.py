import json
import os
import sqlite3

VERSION = 8

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS node (
  mft INTEGER PRIMARY KEY,
  parent INTEGER,
  name TEXT,
  is_dir INTEGER,
  deleted INTEGER,
  size INTEGER,
  created TEXT,
  modified TEXT,
  accessed TEXT,
  mft_modified TEXT,
  fn_created TEXT,
  fn_modified TEXT,
  fn_accessed TEXT,
  fn_mft_modified TEXT,
  resident INTEGER,
  fixup_ok INTEGER,
  streams TEXT,
  links TEXT,
  link_times TEXT
);
CREATE INDEX IF NOT EXISTS ix_node_parent ON node(parent);
"""

_COLS = ("mft", "parent", "name", "is_dir", "deleted", "size", "created",
         "modified", "accessed", "mft_modified", "fn_created", "fn_modified",
         "fn_accessed", "fn_mft_modified", "resident", "fixup_ok", "streams",
         "links", "link_times")

def stamp(image_path, offset, snap=None, parents=(), extra=""):
    """What a cached tree was built from. A differencing disk shows mostly
    what its parents hold, so each parent (nearest first) is part of the
    stamp: replacing one, even keeping its identifier, discards the cache.
    A disk with no parents stamps exactly as before. `extra` is anything else
    the tree depends on, such as how a RAID set's members were put together."""
    try:
        st = os.stat(image_path)
    except OSError:
        return None
    out = "%d:%d:%s:%d:%d" % (VERSION, offset, snap, st.st_size,
                              int(st.st_mtime))
    for parent in parents or ():
        try:
            ps = os.stat(parent)
            out += "|%d:%d" % (ps.st_size, int(ps.st_mtime))
        except OSError:
            out += "|missing"       # a parent that is gone is a change too
    if extra:
        out += "|" + extra
    return out

PREFIX = "mft-"

def prefix_for(image_path):
    base = os.path.basename(image_path or "") or "image"
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in base)[:60]
    return "%s%s-" % (PREFIX, safe)

def path_for(cache_dir, image_path, offset, snap=None):
    """The cache file for a live volume at `offset`, or for shadow-copy
    `snap` of it. `snap` is its own filename component (not folded into
    the offset arithmetically) so a snapshot's cache can never collide
    with a real partition's, whatever offset either happens to land on."""
    suffix = ("%d" % offset if snap is None
             else "%d-snap%d" % (offset, snap))
    return os.path.join(cache_dir,
                        "%s%s.sqlite" % (prefix_for(image_path), suffix))

def save_lost(path, found, built_from):
    """Keep where the folders were that nothing names (fs/fatlost.py)."""
    if not built_from:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".part", "w") as f:
            json.dump({"stamp": built_from, "found": found}, f)
        os.replace(path + ".part", path)
    except OSError:
        pass


def load_lost(path, want_stamp):
    try:
        with open(path) as f:
            kept = json.load(f)
        if want_stamp and kept["stamp"] == want_stamp:
            return [(int(c), int(n)) for c, n in kept["found"]]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def save(path, tree, built_from, damage=None):
    """`damage` is what was found damaged on the way (fs/damage.py): a later
    opening reads the cache and not the records, and must say it too."""
    if not built_from:
        return False
    nodes, _children = tree
    tmp = path + ".part"
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        for leftover in (tmp, tmp + "-journal"):
            if os.path.exists(leftover):
                os.remove(leftover)
        db = sqlite3.connect(tmp)
        try:
            db.executescript(SCHEMA)
            db.execute("INSERT OR REPLACE INTO meta VALUES ('stamp',?)",
                       (built_from,))
            if damage is not None:
                db.execute("INSERT OR REPLACE INTO meta VALUES ('damage',?)",
                           (json.dumps(damage.state()),))
            db.executemany(
                "INSERT INTO node (%s) VALUES (%s)"
                % (",".join(_COLS), ",".join("?" * len(_COLS))),
                (_row(n, d) for n, d in nodes.items()))
            db.commit()
        finally:
            db.close()
        os.replace(tmp, path)
        return True
    except Exception:
        for leftover in (tmp, tmp + "-journal"):
            try:
                if os.path.exists(leftover):
                    os.remove(leftover)
            except OSError:
                pass
        return False

def _row(n, d):
    streams = d.get("streams")
    return (n, d.get("parent"), d.get("name"),
            1 if d.get("is_dir") else 0, 1 if d.get("deleted") else 0,
            d.get("size"), d.get("created"), d.get("modified"),
            d.get("accessed"), d.get("mft_modified"), d.get("fn_created"),
            d.get("fn_modified"), d.get("fn_accessed"),
            d.get("fn_mft_modified"),
            None if d.get("resident") is None else int(d["resident"]),
            None if d.get("fixup_ok") is None else int(d["fixup_ok"]),
            json.dumps(streams) if streams else None,
            json.dumps(d["links"]) if d.get("links") else None,
            json.dumps(d["link_times"]) if d.get("link_times") else None)

def load(path, want_stamp, damage=None):
    if not want_stamp or not os.path.isfile(path):
        return None
    try:
        db = sqlite3.connect("file:%s?mode=ro" % path.replace("?", "%3f"),
                             uri=True)
    except Exception:
        return None
    try:
        row = db.execute("SELECT v FROM meta WHERE k='stamp'").fetchone()
        if not row or row[0] != want_stamp:
            return None
        nodes, children = {}, {}
        for (mft, parent, name, is_dir, deleted, size, created, modified,
             accessed, mft_modified, fn_created, fn_modified, fn_accessed,
             fn_mft_modified, resident, fixup_ok, streams, links,
             link_times) in db.execute(
                "SELECT %s FROM node" % ",".join(_COLS)):
            nodes[mft] = {
                "mft": mft, "name": name, "is_dir": bool(is_dir),
                "deleted": bool(deleted), "size": size,
                "parent": parent, "created": created, "modified": modified,
                "accessed": accessed, "mft_modified": mft_modified,
                "resident": None if resident is None else bool(resident),
                "streams": json.loads(streams) if streams else [],
                "system": mft < 16,
                "fixup_ok": None if fixup_ok is None else bool(fixup_ok),
                "id": "mft:%d" % mft,
            }
            for key, at in (("fn_created", fn_created),
                            ("fn_modified", fn_modified),
                            ("fn_accessed", fn_accessed),
                            ("fn_mft_modified", fn_mft_modified)):
                if at is not None:
                    nodes[mft][key] = at
            where = [parent]
            if links:
                nodes[mft]["links"] = json.loads(links)
                if link_times:
                    nodes[mft]["link_times"] = json.loads(link_times)
                where = dict.fromkeys(p for p, _ in nodes[mft]["links"])
            for p in where:
                children.setdefault(p, []).append(mft)
        if not nodes:
            return None
        if damage is not None:
            row = db.execute("SELECT v FROM meta WHERE k='damage'").fetchone()
            if not row:
                return None
            damage.restore(json.loads(row[0]))
        return nodes, children
    except Exception:
        return None
    finally:
        db.close()
