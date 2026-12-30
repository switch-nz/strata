import struct

from ..vhdx import crc32c

JBD2_MAGIC = 0xC03B3998

BLOCKTYPE_DESCRIPTOR = 1
BLOCKTYPE_COMMIT = 2
BLOCKTYPE_SUPERBLOCK_V1 = 3
BLOCKTYPE_SUPERBLOCK_V2 = 4
BLOCKTYPE_REVOKE = 5

FLAG_ESCAPE = 0x01
FLAG_SAME_UUID = 0x02
FLAG_LAST_TAG = 0x08
INCOMPAT_64BIT = 0x00000002
INCOMPAT_CSUM_V2 = 0x00000008
INCOMPAT_CSUM_V3 = 0x00000010
INCOMPAT_FAST_COMMIT = 0x00000020
CSUM_V2_V3 = INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3
FC_TAG_HEAD = 9

def _crc(seed, data):
    """CRC-32C the way the kernel chains it, with no inversion."""
    return crc32c(data, seed ^ 0xFFFFFFFF) ^ 0xFFFFFFFF

class Journal:
    def __init__(self, fs, inode_num=8):
        self.fs = fs
        self.source = fs.source         # the volume as it is on disk
        self.findings = []
        self.valid = False
        self.transactions = []
        self.replayed = None            # what replay() found, once asked
        self.committed = set()          # sequences with a commit block
        self.block_index = {}
        self._escaped = set()           # (block, journal block) of those
        self.revoked = {}
        self.inode_num = inode_num
        self._load()

    def _journal_runs(self):
        ino = self.fs.inode(self.inode_num)
        if not ino:
            return None, []
        return ino, self.fs.runs(ino)

    def place_of(self, n):
        """Where journal block `n` is in the volume, or None."""
        want = n * self.block_size
        pos = 0
        for r in self._runs:
            if pos + r["length"] > want:
                return None if r["sparse"] else r["offset"] + (want - pos)
            pos += r["length"]
        return None

    def _read_journal_block(self, n):
        # Read a piece ahead when going through it from end to end.
        first, held = self._held
        if not first <= n < first + len(held) // self.block_size:
            count = self._piece if n == self._last + 1 else 1
            self._held = first, held = n, self._read_piece(n, count)
        self._last = n
        at = (n - first) * self.block_size
        return held[at:at + self.block_size]

    def _read_piece(self, n, count):
        at, size = self.place_of(n), self.block_size
        if at is None:
            return b""
        if count > 1 and \
                self.place_of(n + count - 1) != at + (count - 1) * size:
            count = 1                   # not all in one place
        return self.source.read_at(at, count * size)

    def copy_of(self, block, n):
        """Journal block `n` as the copy of file system block `block`."""
        raw = self._read_journal_block(n)
        if len(raw) == self.block_size and (block, n) in self._escaped:
            return struct.pack(">I", JBD2_MAGIC) + raw[4:]
        return raw

    def _load(self):
        # Set before any early return: recover() and inode_versions() stay
        # reachable on an invalid journal (ext4.stat calls recover() for
        # deleted inodes) and both read block_size.
        self._runs = []
        self.block_size = self.fs.block_size
        self._piece = max(1, (1 << 18) // self.block_size)
        self._held, self._last = (0, b""), -2
        ino, runs = self._journal_runs()
        if not ino or not runs:
            self.findings.append("No journal inode, or it has no blocks. "
                                 "This filesystem may be ext2, or the journal "
                                 "may be on an external device.")
            return
        self._runs = runs

        sb = self._read_journal_block(0)
        if len(sb) < 68 or struct.unpack(">I", sb[0:4])[0] != JBD2_MAGIC:
            self.findings.append("Journal superblock magic not found; the "
                                 "journal inode does not look like jbd2.")
            return
        blocktype = struct.unpack(">I", sb[4:8])[0]
        if blocktype not in (BLOCKTYPE_SUPERBLOCK_V1, BLOCKTYPE_SUPERBLOCK_V2):
            self.findings.append("Journal block 0 is type %d, not a superblock."
                                 % blocktype)
            return
        self.journal_block_size = struct.unpack(">I", sb[12:16])[0]
        self.maxlen = struct.unpack(">I", sb[16:20])[0]
        self.first = struct.unpack(">I", sb[20:24])[0]
        self.sequence = struct.unpack(">I", sb[24:28])[0]
        self.start = struct.unpack(">I", sb[28:32])[0]
        self.feature_incompat = struct.unpack(">I", sb[40:44])[0]
        self.uuid = sb[48:64].hex()
        self.nr_users = struct.unpack(">I", sb[64:68])[0]
        # Fast commits have the end of the journal to themselves.
        self.fast = 0
        if self.feature_incompat & INCOMPAT_FAST_COMMIT and len(sb) >= 88:
            self.fast = struct.unpack(">I", sb[84:88])[0] or 256
        self.end = max(self.first, self.maxlen - self.fast)
        self._seed = _crc(0xFFFFFFFF, sb[48:64])
        if self.journal_block_size != self.block_size:
            self.findings.append(
                "Journal block size (%d) differs from the filesystem block "
                "size (%d)." % (self.journal_block_size, self.block_size))
        self.valid = True
        self._walk()

    def _tag_size(self):
        if self.feature_incompat & INCOMPAT_CSUM_V3:
            return 16, True
        size = 8
        if self.feature_incompat & INCOMPAT_CSUM_V2:
            size += 2
        if self.feature_incompat & INCOMPAT_64BIT:
            size += 4
        return size, False

    def _parse_tags(self, block):
        tag_size, v3 = self._tag_size()
        tags = []
        i = 12
        limit = len(block) - (
            4 if self.feature_incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3)
            else 0)
        while i + tag_size <= limit:
            if v3:
                blocknr = struct.unpack(">I", block[i:i + 4])[0]
                flags = struct.unpack(">I", block[i + 4:i + 8])[0]
                hi, csum = struct.unpack(">II", block[i + 8:i + 16])
                blocknr |= hi << 32
            else:
                blocknr, csum, flags = struct.unpack(">IHH", block[i:i + 8])
                if self.feature_incompat & INCOMPAT_64BIT:
                    blocknr |= struct.unpack(">I", block[i + 8:i + 12])[0] << 32
            i += tag_size
            if not (flags & FLAG_SAME_UUID):
                i += 16
            tags.append({"block": blocknr, "flags": flags, "csum": csum,
                         "escaped": bool(flags & FLAG_ESCAPE)})
            if flags & FLAG_LAST_TAG:
                break
        return tags

    def _next(self, pos, count=1):
        """The journal is a ring: after its last block comes its first."""
        pos += count
        return pos - (self.end - self.first) if pos >= self.end else pos

    def _revokes(self, block):
        """The blocks a revoke block names: copies of them up to and in its
        transaction must not be replayed."""
        count = struct.unpack(">I", block[12:16])[0]
        i = 16
        width = 8 if self.feature_incompat & INCOMPAT_64BIT else 4
        out = []
        while i + width <= min(count, len(block)):
            out.append(int.from_bytes(block[i:i + width], "big"))
            i += width
        return out

    def _sound(self, block, btype):
        """Whether a block of the journal's own passes its checksum."""
        if not self.feature_incompat & CSUM_V2_V3:
            return True
        at = 16 if btype == BLOCKTYPE_COMMIT else len(block) - 4
        stored = struct.unpack(">I", block[at:at + 4])[0]
        return _crc(self._seed,
                    block[:at] + bytes(4) + block[at + 4:]) == stored

    def tag_sound(self, sequence, n, csum):
        """Whether the copy in journal block `n` is the one written."""
        if not self.feature_incompat & CSUM_V2_V3:
            return True
        got = _crc(_crc(self._seed, struct.pack(">I", sequence)),
                   self._read_journal_block(n))
        if not self.feature_incompat & INCOMPAT_CSUM_V3:
            got &= 0xFFFF
        return got == csum

    def replay(self):
        """What the kernel would write out before it mounts the volume:
        {block: [(sequence, journal block, escaped, checksum)]}, newest
        first. It goes from the first transaction not written out to the
        last that is complete, and leaves out revoked blocks. Nothing is
        written: Overlay lays the result over the volume in memory."""
        self.replayed = {"transactions": 0, "blocks": 0}
        if not self.valid or not self.start:
            return {}
        done, waiting, revoked = {}, [], {}
        pos, sequence, count = self.start, self.sequence, 0
        for _ in range(self.maxlen):
            block = self._read_journal_block(pos)
            if len(block) < self.block_size:
                break
            magic, btype, seq = struct.unpack(">III", block[:12])
            if (magic, seq) != (JBD2_MAGIC, sequence):
                break
            if btype not in (BLOCKTYPE_DESCRIPTOR, BLOCKTYPE_COMMIT,
                             BLOCKTYPE_REVOKE):
                break
            if not self._sound(block, btype):
                self.findings.append(
                    "Transaction %d in the journal fails its checksum. It "
                    "and anything after it were not replayed." % seq)
                break
            pos = self._next(pos)
            if btype == BLOCKTYPE_DESCRIPTOR:
                for t in self._parse_tags(block):
                    waiting.append((t["block"], (seq, pos, t["escaped"],
                                                 t["csum"])))
                    pos = self._next(pos)
            elif btype == BLOCKTYPE_REVOKE:
                waiting.extend((b, None) for b in self._revokes(block))
            else:
                for b, copy in waiting:
                    if copy is None:
                        revoked[b] = seq
                    else:
                        done.setdefault(b, []).insert(0, copy)
                waiting = []
                count += 1
                sequence = (sequence + 1) & 0xFFFFFFFF
        out = {}
        for b, copies in done.items():
            copies = [c for c in copies if c[0] > revoked.get(b, -1)]
            if copies and b < self.fs.blocks_count:
                out[b] = copies
        self.replayed = {"transactions": count, "blocks": len(out)}
        if self.fast:
            block = self._read_journal_block(self.end)
            if len(block) >= 12 and struct.unpack("<HH4xI", block[:12]) == \
                    (FC_TAG_HEAD, 8, sequence):
                self.replayed["fast_commits"] = True
                self.findings.append(
                    "The journal also has fast commits, which Strata does "
                    "not replay. The very last changes can be missing.")
        return out

    def unsound(self, blocks):
        """How many of the blocks that replay() found have a newest copy
        that fails its checksum, so that Overlay does not use it."""
        return sum(not self.tag_sound(seq, n, csum) for seq, n, _, csum in
                   (copies[0] for copies in blocks.values()))

    def _walk(self):
        pos = self.first
        guard = 0
        while pos < self.end and guard < self.maxlen * 2:
            guard += 1
            block = self._read_journal_block(pos)
            if len(block) < 12:
                break
            magic, btype, seq = struct.unpack(">III", block[0:12])
            if magic != JBD2_MAGIC:
                pos += 1
                continue
            if btype == BLOCKTYPE_DESCRIPTOR:
                tags = self._parse_tags(block)
                data_at = pos + 1
                entries = []
                for t in tags:
                    entries.append({"fs_block": t["block"],
                                    "journal_block": data_at,
                                    "escaped": t["escaped"],
                                    "sequence": seq})
                    self.block_index.setdefault(t["block"], []).append(
                        (seq, data_at, t["escaped"]))
                    if t["escaped"]:
                        self._escaped.add((t["block"], data_at))
                    data_at = self._next(data_at)
                self.transactions.append({"sequence": seq, "descriptor": pos,
                                          "blocks": entries,
                                          "committed": False})
                if data_at <= pos:
                    break               # it ran past the end
                pos = data_at
                continue
            if btype == BLOCKTYPE_COMMIT:
                self.committed.add(seq)
                for t in reversed(self.transactions):
                    if t["sequence"] == seq:
                        t["committed"] = True
                        break
                pos += 1
                continue
            if btype == BLOCKTYPE_REVOKE:
                for b in self._revokes(block):
                    self.revoked[b] = max(self.revoked.get(b, 0), seq)
                pos += 1
                continue
            pos += 1

    def _inode_location(self, num):
        idx = num - 1
        group = idx // self.fs.inodes_per_group
        within = idx % self.fs.inodes_per_group
        gds = self.fs._group_descriptors()
        if group >= len(gds):
            return None, None
        byte = within * self.fs.inode_size
        block = gds[group]["inode_table"] + byte // self.block_size
        return block, byte % self.block_size

    def _reader_as_of(self, sequence):
        """Reads a file system block as it was when transaction `sequence`
        was written, if the journal has it, else as it is now. The blocks
        that map a large file are freed with it and soon hold something
        else, but the journal kept them too."""
        def read(block):
            best = None
            for seq, jblock, escaped in self.block_index.get(block, ()):
                if seq <= sequence and (best is None or seq >= best[0]):
                    best = seq, jblock, escaped
            if best:
                raw = self._read_journal_block(best[1])
                if len(raw) == self.block_size:
                    return struct.pack(">I", JBD2_MAGIC) + raw[4:] \
                        if best[2] else raw
            return self.fs._read_block(block)
        return read

    def inode_versions(self, num):
        if not self.valid:
            return []
        from .ext4 import Inode
        block, offset = self._inode_location(num)
        if block is None:
            return []
        copies = sorted(self.block_index.get(block, []))
        out = []
        for seq, jblock, escaped in copies:
            raw = self._read_journal_block(jblock)
            if len(raw) < self.block_size:
                continue
            if escaped:
                raw = struct.pack(">I", JBD2_MAGIC) + raw[4:]
            chunk = raw[offset:offset + self.fs.inode_size]
            if len(chunk) < 128:
                continue
            try:
                ino = Inode(num, chunk, self.fs)
            except Exception:
                continue
            out.append({
                "sequence": seq, "journal_block": jblock,
                "committed": seq in self.committed,
                "inode": ino,
                "size": ino.size, "links": ino.links,
                "deleted": ino.deleted,
                "deleted_at": ino.dtime_iso,
                "modified": ino.mtime, "changed": ino.ctime,
                "created": ino.crtime,
                "mapping": "extent tree" if ino.uses_extents
                           else ("inline" if ino.inline else "indirect"),
                "runs": self.fs.runs(ino, self._reader_as_of(seq)),
            })
        return out

    def recover(self, num):
        if not self.valid:
            return None
        # An inode number is used again: a copy from when it was another
        # file's says nothing of this one.
        now = self.fs.inode(num)
        if now is None:
            return None
        versions = [v for v in self.inode_versions(num)
                    if v["inode"].generation == now.generation
                    and (v["inode"].mode ^ now.mode) & 0xF000 == 0]
        usable = [v for v in versions if v["runs"] and not v["deleted"]]
        usable = [v for v in usable if v["committed"]] or usable
        if not usable:
            return None
        best = usable[-1]
        return {
            "sequence": best["sequence"],
            "committed": best["committed"],
            "size": best["size"],
            "mapping": best["mapping"],
            "runs": best["runs"],
            "modified": best["modified"],
            "versions_found": len(versions),
            "note": ("Recovered from journal transaction %d. This is where the "
                     "data was when that transaction was written; the blocks "
                     "may have been reallocated since, so verify the content "
                     "before relying on it." % best["sequence"]),
        }

    def read_recovered(self, num, max_bytes=None):
        if not self.valid:
            return b""
        rec = self.recover(num)
        if not rec:
            return b""
        limit = rec["size"] if max_bytes is None else min(rec["size"], max_bytes)
        out = bytearray()
        for r in rec["runs"]:
            if len(out) >= limit:
                break
            take = min(r["length"], limit - len(out))
            if r["sparse"] or not r.get("initialised", True):
                out += b"\x00" * take
            else:
                out += self.fs.source.read_at(r["offset"], take)
        return bytes(out[:limit])

    def info(self):
        if not self.valid:
            return {"present": False, "findings": self.findings}
        return {
            "present": True,
            "inode": self.inode_num,
            "blocks": self.maxlen,
            "first_block": self.first,
            "sequence": self.sequence,
            "uuid": self.uuid,
            "filesystems_sharing": self.nr_users,
            "transactions": len({t["sequence"] for t in self.transactions}),
            "committed": len({t["sequence"] for t in self.transactions
                              if t["committed"]}),
            "replayed": self.replayed,
            "blocks_journalled": len(self.block_index),
            "revoked_blocks": len(self.revoked),
            "csum_v3": bool(self.feature_incompat & INCOMPAT_CSUM_V3),
            "64bit": bool(self.feature_incompat & INCOMPAT_64BIT),
            "findings": self.findings,
        }


class Overlay(object):
    """A volume with its journal replayed: the blocks the journal has newer
    copies of are read from there. The evidence is not written to."""

    def __init__(self, source, journal, blocks):
        self.source = source
        self.size = source.size
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)
        self.journal = journal
        self.blocks = blocks
        self._chosen = {}

    def __contains__(self, block):
        return block in self.blocks

    def _copy(self, block):
        """The newest sound copy, as the kernel would leave it: it skips one
        that fails its checksum."""
        if block not in self._chosen:
            got = None
            for seq, n, escaped, csum in self.blocks[block]:
                if self.journal.tag_sound(seq, n, csum):
                    raw = self.journal._read_journal_block(n)
                    got = struct.pack(">I", JBD2_MAGIC) + raw[4:] \
                        if escaped else raw
                    break
                self.journal.findings.append(
                    "The journal's copy of block %d in transaction %d fails "
                    "its checksum and was not used." % (block, seq))
            self._chosen[block] = got
        return self._chosen[block]

    def read_at(self, offset, length):
        raw = self.source.read_at(offset, length)
        if not raw:
            return raw
        bs = self.journal.block_size
        first, last = offset // bs, (offset + len(raw) - 1) // bs
        if last - first < len(self.blocks):
            hits = [b for b in range(first, last + 1) if b in self.blocks]
        else:
            hits = [b for b in self.blocks if first <= b <= last]
        if not hits:
            return raw
        out = bytearray(raw)
        for b in hits:
            new = self._copy(b)
            if new is None:
                continue
            at = b * bs - offset
            lo, hi = max(0, at), min(len(out), at + bs)
            out[lo:hi] = new[lo - at:hi - at]
        return bytes(out)
