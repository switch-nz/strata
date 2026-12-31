from .. import ad1 as ad1_mod
from ..text import t as _t
from .streams import UnsupportedStream

CHUNK_MAP_CAP = 16384

class Ad1FS:

    name = "AD1"

    TOP = 0

    def __init__(self, source):
        self.img = ad1_mod.Ad1(source)
        self.root_node = self.TOP
        self.chunk_size = self.img.chunk_size
        self._sources = {sr["at"]: sr for sr in self.img.sources}
        self._cache = {}

    def volume_tops(self):
        """[(node, path)] of the top folder of each volume held here. The
        container puts the names of the source and of "[root]" above what is
        on the volume, so "/Windows" is not at the container's own top."""
        out = []
        for sr in self.img.sources:
            at, path = sr["at"], "/" + (sr["name"] or "source")
            for o in self.img.top_level(sr["root"]):
                if o["type"] == ad1_mod.TYPE_DIR and o["name"] == "[root]":
                    self._cache[o["at"]] = o
                    at, path = o["at"], path + "/" + o["name"]
                    break
            out.append((at, path))
        return out

    def _streams(self, o):
        """The named streams of a file, which lie under it as items."""
        if o["type"] == ad1_mod.TYPE_DIR or not o["child"]:
            return {}
        return {c["name"]: c for c in self.img.children(o["at"])
                if self.img.metadata(c).get("class")
                == ad1_mod.CLASS_STREAM}

    def _index_name(self, o, md, path):
        """A name still to be read in the folder's index, with what the
        index said of the file. No file with it was there to be copied."""
        try:
            was = int(md.get("index_size") or "")
        except ValueError:
            was = None
        times = {k: ad1_mod.timestamp(md.get("index_" + k)) for k in
                 ("created", "modified", "changed", "accessed")}
        return {
            "name": o["name"], "path": path.rstrip("/") + "/" + o["name"],
            "is_dir": False, "deleted": True, "name_only": True,
            "size": 0, "size_was": was,
            "created": times["created"], "modified": times["modified"],
            "accessed": times["accessed"], "changed": times["changed"],
            "oid": o["at"], "id": "ad1:%d" % o["at"], "streams": [],
        }

    def _entry(self, o, path):
        md = self.img.metadata(o)
        if md.get("class") == ad1_mod.CLASS_INDEX_NAME and not o["size"]:
            return self._index_name(o, md, path)
        is_dir = o["type"] == ad1_mod.TYPE_DIR
        name = o["name"]
        return {
            "name": name,
            "path": (path.rstrip("/") + "/" + name) if path != "/" or True
                    else name,
            "is_dir": is_dir,
            "deleted": False,
            "size": 0 if is_dir else o["size"],
            "created": md.get("created"),
            "modified": md.get("modified"),
            "accessed": md.get("accessed"),
            "owner": md.get("owner_name"),
            "md5": md.get("md5"),
            "sha1": md.get("sha1"),
            "oid": o["at"],
            "id": "ad1:%d" % o["at"],
            "streams": [{"name": n, "size": c["size"]}
                        for n, c in self._streams(o).items()],
        }

    def _source_entry(self, sr, path):
        a = sr["attributes"]
        got = sr.get("parsed")
        if got:
            label = "Partition %d" % got["number"]
            if got["volume"]:
                label += " \u201c%s\u201d" % got["volume"]
            slot = "AD1 %d" % got["number"]
        else:
            label, slot = sr["name"] or "(unnamed source)", ""
        return {
            "name": sr["name"] or "(unnamed source)",
            "tree_label": label,
            "tree_slot": slot,
            "source_size": (got or {}).get("size_bytes"),
            "source_size_text": (got or {}).get("size_text"),
            "filesystem": (got or {}).get("filesystem"),
            "path": path.rstrip("/") + "/" + (sr["name"] or "source"),
            "is_dir": True,
            "deleted": False,
            "size": 0,
            "oid": sr["at"],
            "id": "ad1src:%d" % sr["at"],
            "source": True,
            "volume_name": a.get("volume_name"),
            "volume_serial": a.get("volume_serial"),
            "source_os": a.get("source_os"),
            "streams": [],
        }

    def listdir(self, node=None, path="/"):
        if node in (None, self.TOP):
            return [self._source_entry(sr, path) for sr in self.img.sources]

        if node in self._sources:
            objs = self.img.top_level(self._sources[node]["root"])
            out = []
            for o in objs:
                self._cache[o["at"]] = o
                out.append(self._entry(o, path))
            return out

        self._cache[node] = self._cache.get(node) or self.img.object(node)
        out = []
        for child in self.img.children(node):
            self._cache[child["at"]] = child
            out.append(self._entry(child, path))
        out.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        return out

    def _object_for(self, entry, stream=""):
        oid = entry.get("oid")
        if oid is None:
            return None
        got = self._cache.get(oid)
        if got is None:
            got = self.img.object(oid)
            if got is not None:
                self._cache[oid] = got
        if stream:
            found = self._streams(got).get(stream) if got else None
            if found is None:
                raise UnsupportedStream("AD1", stream)
            return found
        return got

    def read_file(self, entry, max_bytes=None, stream=""):
        o = self._object_for(entry, stream)
        if o is None:
            return b""
        return self.img.read_object(o, max_bytes)

    def read_range(self, entry, off, length, stream=""):
        o = self._object_for(entry, stream)
        if o is None:
            return b""
        return self.img.read_range(o, off, length)

    def stat(self, entry, stream=""):
        o = self._object_for(entry)
        if o is None:
            return {}
        md = self.img.metadata(o)
        if md.get("class") == ad1_mod.CLASS_INDEX_NAME and not o["size"]:
            return {"filesystem": "AD1", "recorded": md, "size": 0,
                    "recovery": _t("ad1.index_name")}
        streams, size = self._streams(o), o["size"]
        if stream:
            if stream not in streams:
                raise UnsupportedStream("AD1", stream)
            o = streams[stream]
            md = self.img.metadata(o)
        chunks = []
        try:
            chunks = self.img.chunk_table(o)
        except ad1_mod.Ad1Error:
            chunks = []
        info = {
            "filesystem": "AD1",
            "object_offset": self.img.base + o["at"],
            "size": o["size"],
            "chunks": len(chunks),
            "chunk_size": self.chunk_size,
            "chunk_map": [self.img.base + c[0]
                          for c in chunks[:CHUNK_MAP_CAP]],
            "chunk_map_truncated": len(chunks) > CHUNK_MAP_CAP,
            "recorded": md,
            "streams": ([{"name": "", "default": True, "size": size}]
                        if streams else [])
                       + [{"name": n, "size": c["size"]}
                          for n, c in streams.items()],
            "note": ("A logical image holds selected files, not media. There "
                     "is no location on disk for this item, no slack and no "
                     "unallocated space around it — the offsets in this "
                     "container are where the compressed copy sits, not where "
                     "the file lived."),
        }
        if md.get("md5") or md.get("sha1"):
            info["stored_hashes"] = {"md5": md.get("md5"),
                                     "sha1": md.get("sha1")}
        return info

    def verify(self, entry):
        o = self._object_for(entry)
        return self.img.verify(o) if o else None

    def info(self):
        a = self.img.attributes
        return {
            "type": "AD1",
            "label": a.get("volume_name") or self.img.label or "",
            "logical": True,
            "cluster_size": None,
            "bytes_per_sector": None,
            "source_volume": a.get("volume_name"),
            "volume_serial": a.get("volume_serial"),
            "source_os": a.get("source_os"),
            "image_label": self.img.label,
            "attributes": a,
            "findings": [
                "A logical image: selected files and their metadata, not a "
                "copy of the media. Nothing here is carved, nothing is "
                "recovered from unallocated space, and the absence of a file "
                "is not evidence it was not on the source.",
            ],
        }

    def allocated_extents(self):
        return []
