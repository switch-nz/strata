"""Mutation fuzzing for the parsers that read untrusted evidence.

Seeds are the synthetic images from tests/imagebuild_*.py.  Each case takes
one seed, applies a few random mutations (bit flips, interesting integers,
truncation, duplicated spans) and drives the same entry points the app uses:
open the filesystem and walk it, open a hive and walk it, open an E01 or a
VMDK and read and verify it, open an AD1 and walk and read its files.

What counts as a finding:

  hang       a single case ran past --case-timeout
  memory     the worker died or raised MemoryError under --memory-mb
  mismatch   two answers that must agree did not: a reader against itself, or
             the native sidecar against its Python reference (fuzz_memory.py)
  exception  anything other than a clean error (ValueError and the engine's
             own exception classes).  Reported, but only fails the run with
             --strict, since the server turns these into a 500 rather than
             losing the session.

Cases run in a child worker so a hang or an out-of-memory kill takes down
only the worker; the parent records the input and starts a new one.  Every
finding's input is written to --out with a JSON summary, and can be replayed:

    python3 tests/fuzz.py --minutes 5
    python3 tests/fuzz.py --target ext4 --cases 2000 --seed 7
    python3 tests/fuzz.py --replay fuzz-findings/ext4-hang-1a2b3c4d.bin

Corpus and coverage feedback.  With --corpus DIR, every mutated input that
reaches engine code no earlier case reached is kept in DIR/<target>/, and
later cases mutate those inputs as well as the built seed, so the fuzzer
works outward from what it has already reached instead of always starting
from the seed.  A run begins by replaying the saved corpus unmutated to
learn what it already covers; an entry that adds nothing is dropped, which
keeps the corpus small as the engine changes.  The CI workflow carries DIR
from one scheduled run to the next.

    python3 tests/fuzz.py --minutes 10 --corpus fuzz-corpus

Coverage comes from sys.monitoring (Python 3.12+): lines of engine/ on
3.12 and 3.13, lines and branch directions on 3.14+.  Each location
reports once per worker and is then switched off, so the cost is small.
On older Pythons, or with --no-coverage, the fuzzer mutates blind.

This is meant for CI (see .github/workflows/fuzz.yml).  The memory cap uses
RLIMIT_AS and is only enforced on Linux.
"""

import argparse
import gzip
import hashlib
import json
import os
import queue
import random
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import fuzz_memory  # noqa: E402

# Hard caps inside each case, so a finding is about the parser rather than
# about the harness asking for too much.
WALK_BUDGET = 2000
WALK_DEPTH = 16
READ_FILES = 40
READ_BYTES = 1 << 16
HIVE_KEYS = 2000


# --- targets ---------------------------------------------------------------

class BytesImage:
    """ewf.RawImage stand-in over bytes."""

    bytes_per_sector = 512

    def __init__(self, data):
        self.data = data
        self.size = len(data)
        self.findings = []

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        return self.data[offset:offset + length]


def _root_handle(fs):
    root = getattr(fs, "root_node", None)
    if root is None:
        root = {"NTFS": 5, "ext4": 2, "ext3": 2, "ext2": 2,
                "APFS": 2}.get(getattr(fs, "name", ""), 0)
    return root


def run_fs(data):
    from engine.ewf import OffsetReader
    from engine.fs import ntfs
    _walk_fs(ntfs.open_fs(OffsetReader(BytesImage(data), 0, len(data))))


def _walk_fs(fs):
    from engine import filesearch
    if hasattr(fs, "info"):
        fs.info()
    entries = filesearch.collect(fs, _root_handle(fs), budget=WALK_BUDGET,
                                 max_depth=WALK_DEPTH)
    read = 0
    for e in entries:
        if hasattr(fs, "stat"):
            fs.stat(e)
        if e.get("is_dir") or read >= READ_FILES:
            continue
        fs.read_file(e, READ_BYTES)
        read += 1


def run_vss(data):
    from engine import filesearch, vss
    from engine.ewf import OffsetReader
    from engine.fs import ntfs
    img = OffsetReader(BytesImage(data), 0, len(data))
    report = vss.snapshots(img)
    for index in range(min(len(report["snapshots"]), 4)):
        try:
            fs = ntfs.open_fs(vss.open_snapshot(img, index))
        except ValueError:
            continue
        entries = filesearch.collect(fs, _root_handle(fs), budget=500,
                                     max_depth=8)
        read = 0
        for e in entries:
            if e.get("is_dir") or read >= 10:
                continue
            fs.read_file(e, 1 << 14)
            read += 1


def _lvm_sums(data):
    """LVM's metadata, with its checksums put right again, so that what was
    changed is read and not refused."""
    import imagebuild_lvm as b
    out = bytearray(data)
    if len(out) > b.AREA + b.AREA_SIZE:
        start = b.AREA + b.SECTOR
        at, size = struct.unpack_from("<2Q", out, b.AREA + 40)
        if at == b.SECTOR and size < b.AREA_SIZE:
            struct.pack_into("<I", out, b.AREA + 56,
                             b.crc(bytes(out[start:start + size])))
        for lo, hi, crc_at in ((532, 1024, 528),
                               (b.AREA + 4, start, b.AREA)):
            struct.pack_into("<I", out, crc_at, b.crc(bytes(out[lo:hi])))
    return bytes(out)


def run_lvm(data):
    from engine import volume
    img = BytesImage(_lvm_sums(data))
    _read_lvm(img, volume.scan(img))


def _read_lvm(img, layout):
    from engine import volume
    for p in layout["partitions"]:
        reader = volume.region(img, layout, p)
        for off in (0, max(0, p["size"] - 700)):
            reader.read_at(off, 4096)
        volume.place_runs(layout, p["offset"],
                          [{"offset": 0, "length": p["size"]}])


def run_lvm_disks(data):
    """The first of two disks of a volume group, with the other as it was."""
    from engine import mdraid, raid, volume
    from test_lvm_disks import disks
    images = {"a": BytesImage(_lvm_sums(data)), "b": BytesImage(disks()[1])}

    def opener(path):
        return images[os.path.basename(path)]

    for s in mdraid.look(["a", "b"], opener)["sets"]:
        if s["definition"]:
            try:
                img = raid.RaidImage(s["definition"], opener)
            except (ValueError, raid.RaidError):
                continue
            _read_lvm(img, volume.scan(img))


def run_ldm(data):
    """The first of three dynamic disks: by itself, and with the others."""
    from engine import mdraid, raid, volume
    from test_ldm import disks
    img = BytesImage(data)
    _read_lvm(img, volume.scan(img))
    images = {"a": img}
    images.update(zip("bc", (BytesImage(d) for d in disks()[1:])))

    def opener(path):
        return images[os.path.basename(path)]

    for s in mdraid.look(["a", "b", "c"], opener)["sets"]:
        if s["definition"]:
            img = raid.RaidImage(s["definition"], opener)
            _read_lvm(img, volume.scan(img))


def run_unsealed(module, run):
    """`run` with the checksums that `module` checks taken as right, so that
    what is behind them is reached."""
    def go(data):
        import importlib
        mod = importlib.import_module(module)
        was, mod._is = mod._is, lambda raw, stored: True
        try:
            run(data)
        finally:
            mod._is = was
    return go


def _super_seed():
    import test_androidsuper as t
    return bytes(t.sb.build([[t.SYSTEM, t.VENDOR]] * 2, t.CONTENT, t.END))


def _hfsjournal_seed():
    import test_hfsjournal as t
    return bytes(t.waiting(lists=t.in_parts))


def run_btrfs_disks(data):
    """The first of three devices of a Btrfs volume with parity, with the
    second, and with both others."""
    from engine import mdraid, raid, volume
    from engine.fs import ntfs
    from imagebuild_btrfs import build
    disks = build(csum=9, spread=(3, 0x80))
    images = {"a": BytesImage(data), "b": BytesImage(disks[1]),
              "c": BytesImage(disks[2])}

    def opener(path):
        return images[os.path.basename(path)]

    for names in ("ab", "abc"):
        for s in mdraid.look(list(names), opener)["sets"]:
            img = raid.RaidImage(s["definition"], opener)
            layout = volume.scan(img)
            for p in layout["partitions"]:
                if p.get("detected") == "Btrfs" and not p.get("container"):
                    try:
                        _walk_fs(ntfs.open_fs(volume.region(img, layout, p)))
                    except ValueError:
                        pass


def _btrfs_disks_seed():
    from imagebuild_btrfs import build
    return build(csum=9, spread=(3, 0x80))[0]


def _ldm_seed():
    from test_ldm import disks
    return disks()[0]


def _lvm_disks_seed():
    from test_lvm_disks import disks
    return disks()[0]


def run_lvm_kept(data):
    """The records of a snapshot and a thin pool, the pool's checksums put
    right again."""
    import imagebuild_lvm as b
    out = bytearray(data)
    first = b.PE_START * b.SECTOR + 10 * b.EXTENT
    for i in range(8):
        at = first + i * 4096
        if len(out) >= at + 4096 and any(out[at:at + 4096]):
            out[at:at + 4096] = b.thin_sum(bytes(out[at + 4:at + 4096]),
                                           121107 if i else 160774)
    run_lvm(bytes(out))


def run_lvm_layered(data):
    """RAID, caches and a thin volume over another, the checksums of the
    caches' and the pool's records put right again."""
    import imagebuild_lvm as b
    out = bytearray(data)
    for first, sums in ((b.LAYERED[0], (9031977, 121107, 595846735)),
                        (b.LAYERED[2], (160774,) + (121107,) * 3)):
        for i, xor in enumerate(sums):
            at = b.PE_START * b.SECTOR + (first + i) * b.EXTENT
            if at + b.EXTENT <= len(out):
                out[at:at + b.EXTENT] = b.thin_sum(
                    bytes(out[at + 4:at + b.EXTENT]), xor)
    run_lvm(bytes(out))


def run_volume(data):
    from engine import volume
    volume.scan(BytesImage(data))


def run_hive(data):
    from engine import registry
    hive = registry.open_hive(data, "SOFTWARE")
    if not hive:
        return
    seen = 0
    stack = [hive.root()]
    visited = set()
    while stack and seen < HIVE_KEYS:
        key = stack.pop()
        if not key:
            continue
        marker = key.get("offset", id(key))
        if marker in visited:
            continue
        visited.add(marker)
        seen += 1
        hive.values(key)
        stack.extend(hive.subkeys(key))
    hive.carve_deleted(limit=500)


def _rejoin_seed(ext):
    """A file of ext with a 1 KiB gap of block numbers after its first
    6 KiB, as ext2 leaves one, so the carver's gap search runs."""
    import imagebuild_rejoin
    if ext == "jpg":
        blob = imagebuild_rejoin.jpeg(width=96, height=64, restart=4)
    elif ext == "gif":
        blob = imagebuild_rejoin.gif(width=80, height=60, frames=2)
    elif ext == "png":
        import test_carve_edges
        blob = test_carve_edges._png(chunk=1 << 20)
        # A second gap in the same chunk, holding the start of another PNG.
        blob = blob[:2048] + blob[:1024] + blob[2048:]
    elif ext == "zip":
        import test_carve_edges
        blob = test_carve_edges._document(1, count=12, size=2500)
        # The gap below is in a member; this one is in the directory.
        at = blob.find(b"PK\x01\x02") // 512 * 512 + 512
        blob = blob[:at] + blob[:1024] + blob[at:]
    else:
        import test_carve_pdf
        blob = test_carve_pdf._sample(streams=(2500, 1200))[0]
    gap = b"".join(struct.pack("<I", 9000 + i) for i in range(128))
    return bytes(1024) + blob[:6144] + gap + bytes(512) + blob[6144:] + \
        bytes(2048)


def _walk_seed(ext):
    import test_carve as made
    return {"gz": lambda: made._gzip(b"text and " * 3000 + made._noise(3000)),
            "rtf": lambda: b"{\\rtf1 {a} \\bin3 }}} " + b"word " * 900 + b"}",
            "lnk": made._lnk, "cab": lambda: made._cab(signature=900),
            "ico": made._icon,
            "mp3": lambda: made._mp3(tag=300, declared=39, end_tag=True),
            }[ext]()


def _long_seed(ext):
    if ext == "doc":
        import imagebuild_office
        return imagebuild_office.build_ppt([["Title", "Body text"]])
    if ext == "mp4":
        return b"".join(struct.pack(">I4s", 8 + len(d), k) + d for k, d in (
            (b"ftyp", b"isom\0\0\0\0isommp42"), (b"mdat", bytes(9000)),
            (b"moov", bytes(500))))
    if ext == "avi":
        return b"".join(b"RIFF" + struct.pack("<I", 4 + len(d)) + k + d
                        for k, d in ((b"AVI ", b"LIST" + bytes(5000)),
                                     (b"AVIX", b"LIST" + bytes(3000)),
                                     (b"AVIX", b"LIST" + bytes(1000))))
    return _rejoin_seed(ext)


def run_carve_long(data, ext):
    """As if the file were larger than the first look at it."""
    from engine import carve
    kept, carve.PROBE = carve.PROBE, 2048
    try:
        for most in (None, 4096):
            carve.carve(BytesImage(data), extensions=[ext], max_size=most)
    finally:
        carve.PROBE = kept


def run_carve(data, ext):
    from engine import carve
    carve.carve(BytesImage(data), extensions=[ext], alignment=512)


def run_reglog(data, _pair=[]):
    import imagebuild_registry
    from engine import reglog
    if not _pair:
        _pair.extend(imagebuild_registry.build_dirty_pair()[:2])
    reglog.recover(_pair[0], [data])


def run_logfile(data):
    from engine import logfile
    try:
        _report, recs = logfile.parse(
            lambda off, n: data[off:off + n], len(data))
        recs.operations()
        recs.search("secret")[:]
    except logfile.LogFileError:
        pass


def _logfile_seed():
    import imagebuild_logfile as b
    entry = b.index_entry(20, "secret.doc")
    specs = [dict(redo_op=0x0E, undo_op=0x0F, redo=entry, undo=entry, tx=i + 1)
             for i in range(12)]
    specs.append(dict(type="checkpoint"))
    return b.logfile(specs)[0]


def run_ntfs_replay(data):
    """A volume that was cut off: with only its log damaged, it must open."""
    from engine.ewf import OffsetReader
    from engine.fs import ntfs
    whole = bytearray(_whole_unclean()[0])
    at, size = _whole_unclean()[1:]
    data = data[:size]
    whole[at:at + len(data)] = data
    _walk_fs(ntfs.open_fs(OffsetReader(BytesImage(whole), 0, len(whole))))


def _whole_unclean(_kept=[]):
    """(the volume, where its log is, how long it is)"""
    if not _kept:
        import imagebuild_ntfs as n
        import imagebuild_replay as b
        img = b.with_unfinished()
        _kept.append((img, b.FREE * n.CLUSTER, 10 * 4096))
    return _kept[0]


def _ntfs_replay_seed():
    img, at, size = _whole_unclean()
    return img[at:at + size]


def run_lzfse(data):
    from engine import lzfse
    try:
        lzfse.decode(data, max_size=1 << 22)
    except lzfse.LzfseError:
        pass


def _lzfse_seed():
    import lzfse_vectors
    return lzfse_vectors.unpack(lzfse_vectors.CHAIN)[0]


def run_lzbitmap(data):
    from engine import lzbitmap
    try:
        lzbitmap.decode(data, 1 << 22)
    except lzbitmap.LzbitmapError:
        pass


def _lzbitmap_seed():
    import imagebuild_lzbitmap as b
    return b.encode(b"some text, " * 40 + bytes(200) + bytes(range(256))
                    + b"some more text, " * 300)


def run_ewf(data, _dir=[], name="case.E01"):
    from engine import ewf
    if not _dir:
        _dir.append(tempfile.mkdtemp(prefix="strata-fuzz-"))
    path = os.path.join(_dir[0], name)
    with open(path, "wb") as fh:
        fh.write(data)
    img = ewf.open_image(path)
    try:
        step = max(1, min(img.size, 1 << 20) // 64)
        for off in range(0, min(img.size, 1 << 20), step):
            img.read_at(off, 4096)
        fuzz_memory.check_addresses(img)
        # A mutated header can claim an enormous disk; hashing all of it
        # would be a hang, not a finding.
        if img.size <= (64 << 20):
            img.verify()
    finally:
        img.close()


def run_dmg(data):
    run_ewf(data, name="disk.dmg")


def _adc_seed():
    import imagebuild_dmg
    return imagebuild_dmg.adc_stream(b"some text, some more text. " * 60
                                     + bytes(range(256)) + bytes(3000))


def run_adc(data):
    from engine import dmg
    try:
        dmg.adc_decode(data, 1 << 16)
    except ValueError:
        pass


def _sparseimage_seed():
    import imagebuild_sparse as b
    return b.sparseimage(1100 * 512, {i: b"%4d" % i * 128 for i in
                                      range(1100) if i % 9}, 512)


def _asif_seed():
    import imagebuild_sparse as b
    n = 32768
    return b.asif(2060 * n, {
        0: (b.WHOLE, b"a" * n, None), 2: (b.DISCARDED, b"", None),
        1: (b.PARTLY, b"b" * n, [1, 0, 2, 1] * (n // 2048)),
        2055: (b.WHOLE, b"c" * n, None)}, n, most=1 << 28)


def _android_seed():
    import imagebuild_sparse as b
    return b.android([(b.RAW, 2, b"abcd" * 512), (b.FILL, 3, b"wxyz"),
                      (b.DONT_CARE, 2, b""), (b.RAW, 1, b"efgh" * 256),
                      (b.CRC, 0, b"")], 1024)[0]


def _sparsebundle_seed():
    import imagebuild_sparse as b
    with tempfile.TemporaryDirectory(prefix="strata-fuzz-") as folder:
        b.bundle(os.path.join(folder, "b"), 5 * 4096 + 512, {}, 4096)
        with open(os.path.join(folder, "b", "Info.plist"), "rb") as fh:
            return fh.read()


def run_sparsebundle(data, _dir=[]):
    """Any property list, over bands that stay as they are."""
    import imagebuild_sparse as b
    from engine import ewf
    if not _dir:
        _dir.append(tempfile.mkdtemp(prefix="strata-fuzz-"))
        b.bundle(os.path.join(_dir[0], "t.sparsebundle"), 5 * 4096,
                 {0: b"a" * 4096, 3: b"b" * 900}, 4096)
        os.unlink(os.path.join(_dir[0], "t.sparsebundle", "Info.bckup"))
    folder = os.path.join(_dir[0], "t.sparsebundle")
    with open(os.path.join(folder, "Info.plist"), "wb") as fh:
        fh.write(data)
    img = ewf.open_image(folder)
    try:
        for at in range(0, min(img.size, 1 << 20), 5000):
            img.read_at(at, 4096)
    finally:
        img.close()


def _apple_encrypted_seed():
    import imagebuild_appleenc as b
    return b.build(_sparseimage_seed()[:12288], offset=512, rounds=20)


def run_apple_encrypted(data):
    from engine import ewf
    data = bytearray(data)
    # A count of rounds is time by design; it has its own limit.
    data[208:211] = bytes(3)
    with tempfile.TemporaryDirectory(prefix="strata-fuzz-") as folder:
        path = os.path.join(folder, "t.dmg")
        with open(path, "wb") as fh:
            fh.write(data)
        try:
            img = ewf.open_image(path, "secret")
        except ewf.UnsupportedContainer:
            return
        try:
            for at in range(0, min(img.size, 1 << 20), 5000):
                img.read_at(at, 4096)
        finally:
            img.close()


def _dmg_seed():
    import imagebuild_dmg
    rng = random.Random(1)
    disk = bytes(rng.choice(b"abcdefgh \n") for _ in range(512 * 48))
    return imagebuild_dmg.build([("disk image", 0, disk)])


def run_vdi(data):
    run_ewf(data, name="disk.vdi")


def run_qcow2(data):
    from engine import ewf, qcow2
    run_ewf(data, name="disk.qcow2")
    with tempfile.TemporaryDirectory(prefix="strata-fuzz-") as folder:
        path = os.path.join(folder, "disk.qcow2")
        with open(path, "wb") as fh:
            fh.write(data)
        try:
            img = ewf.open_image(path)
        except ewf.UnsupportedContainer:
            return
        try:
            for s in list(getattr(img, "snapshots", []))[:8]:
                try:
                    img.open_snapshot(s["id"])
                except qcow2.QcowError:
                    continue
                img.read_at(0, 65536)
                img.read_at(max(img.size - 5000, 0), 4096)
                img.info()
        finally:
            img.close()


def _vdi_seed():
    import imagebuild_vdi
    return imagebuild_vdi.build(
        5 * 4096, {0: bytes(range(256)) * 16, 2: b"\xA5" * 4096},
        zero=(3,))[0]


def _qcow2_seed():
    import imagebuild_qcow2
    return imagebuild_qcow2.build(
        5 * 4096, {0: bytes(range(256)) * 16, 2: ("z", b"\xA5" * 4096),
                   3: "zero", 4: ("z", b"strata " * 500)},
        version=3, pack=True, snapshots=[
            ("1", "one", 1700000000, 4 * 4096, 0, {1: b"\x11" * 4096}),
            ("2", "two", 1700000001, None, 9, {0: ("z", b"old " * 900)})])


def _qcow2_packed_seed():
    import qcow2data
    return qcow2data.file("parts0.qcow2")


def run_mdraid(data):
    """A RAID member's superblock, its checksum put right again, and the set
    that follows from it with itself as every member that is there."""
    import imagebuild_md as b
    from engine import mdraid, raid, volume
    out = bytearray(data)
    if len(out) >= 4096 + 512:
        out[4096 + 216:4096 + 220] = bytes(4)
        struct.pack_into("<I", out, 4096 + 216,
                         b.total(out[4096:4096 + 512]))
    img = BytesImage(bytes(out))
    volume.scan(img)
    for s in mdraid.look(["a", "b"], lambda p: img)["sets"]:
        if s["definition"]:
            try:
                r = raid.RaidImage(s["definition"], lambda p: img)
            except raid.RaidError:
                continue
            for at in (0, max(0, r.size - 700)):
                r.read_at(at, 4096)


def run_layout(data):
    from engine import volume
    from engine.fs import ntfs
    img = BytesImage(data)
    layout = volume.scan(img)
    for p in layout["partitions"][:4]:
        if p.get("detected"):
            fs = ntfs.open_fs(volume.region(img, layout, p))
            _walk_fs(fs)
            for e in fs.listdir(fs.root_node, "/")[:20]:
                volume.place_runs(layout, p["offset"], fs.runs(e))


def _raw_sector_seed():
    from test_cdsectors import raw
    return raw(_iso_seed(), 2, 0, 2)


def _udf_once_seed():
    import test_fs_udf as t
    return t.b.written_once([t.FIRST, t.SECOND, t.THIRD])[0]


def _udf_seed():
    import imagebuild_udf as b
    meta = struct.pack("<BB2x", 2, 64) + b.regid(b"*UDF Metadata Partition") \
        + struct.pack("<HHIIIIH", 1, 0, 50, 51, 0xFFFFFFFF, 32, 32) + bytes(6)
    names = b.ident("", 1, 1, flags=10) + b.ident("a.bin", 4, 1) + \
        b.ident("gone", 5, 1, flags=4) + b.ident("link", 6, 1) + \
        b.ident("in", 1, 1, flags=2)
    return b.volume({
        50: b.entry(50, 250, 16 * b.S, b.short_ad(8 * b.S, 60) +
                    b.short_ad(8 * b.S, 80), form=0),
        60: b.file_set(0, 1, 1), 61: b.entry(1, 4, len(names), names),
        64: b.entry(4, 5, 3 * b.S, b.long_ad(b.S, 20) +
                    b.long_ad(b.S, 7, 1, 3), form=1),
        67: b.tagged(258, 7, struct.pack("<II", 0, 16) +
                     b.long_ad(2 * b.S, 21)),
        65: b.entry(5, 5, 5, b"hello", extended=False),
        66: b.entry(6, 12, 9, b"\2\0\0\0\5\1\0\0\x08")},
        [struct.pack("<BBHH", 1, 6, 1, 0), meta], file_set=(0, 1), size=100)


def _iso_seed():
    import imagebuild_iso as b
    svd = b.descriptor(2, "Long".encode("utf-16-be"),
                       b.record(b"\0", 22, b.S, 2), 64, escape=b"%/E")
    sp = b"SP\x07\x01\xbe\xef\x00"
    rock = (b"PX\x24\x01" + b.both("I", 0o100644) + b.both("I", 1) +
            b.both("I", 0) + b.both("I", 0) + b"NM\x07\x01\0ab" +
            b"CE\x1c\x01" + b.both("I", 33) + b.both("I", 0) +
            b.both("I", 40))
    root = b.record(b"\0", 20, b.S, 2, use=sp) + \
        b.record(b"\1", 20, b.S, 2) + b.record(b"A.TXT;1", 30, 5, use=rock) \
        + b.record(b"SUB", 21, b.S, 2)
    return b.simple([], {
        20: root.ljust(b.S, b"\0"), 30: b"hello", 31: b"x" * 3000,
        21: b.folder(21, 20, [b.record(b"B.;1", 31, 3000, unit=1, gap=1)]),
        22: b.folder(22, 22, [b.record("n;1".encode("utf-16-be"), 32, 9)]),
        33: b"SL\x09\x01\0\0\x02xy" + b"TF\x0c\x01\x02" + bytes(7)},
        svd=svd)


def _mdraid_seed():
    import imagebuild_md as b
    return b.member(bytes(range(256)) * 128, 0, 2, 10, layout=0x102,
                    roles=[0])


def run_raid_definition(data):
    """A RAID set definition is typed in by an examiner, sent over HTTP and
    stored in a case: whatever arrives must be accepted or refused with a
    ValueError, and an accepted one must build a set or say why it cannot."""
    import json
    from engine import raid
    try:
        d = json.loads(data.decode("utf-8", "replace"))
    except ValueError:
        return
    clean = raid.clean_definition(d)
    raid.set_id(clean)
    raid.member_paths(clean)


def _raid_definition_seed():
    import json
    return json.dumps({
        "name": "Fuzz set", "level": 5, "chunk": 65536,
        "layout": "left-symmetric",
        "members": [{"path": "/x/a.img", "offset": 0},
                    {"path": "/x/b.img", "offset": 4096},
                    {"path": None, "offset": 0}]}).encode()


def run_vmdk(data):
    run_ewf(data, name="disk.vmdk")


def run_evtx(data):
    from engine import evtx
    evtx.parse(data)
    evtx.count_records(data)


def _evtx_seed():
    import imagebuild_evtx as b
    sec = "Microsoft-Windows-Security-Auditing"
    return b.build_log([
        b.event(4624, sec, "2024-03-01T10:00:00.000Z",
                data={"LogonType": 3, "TargetUserName": "bob"}),
        b.event(7045, "Service Control Manager", "2024-03-01T10:02:00.000Z",
                channel="System", data={"ServiceName": "svc"}),
    ])


def run_linux_journal(data):
    from engine import journal
    j = journal.Journal(data)
    for _ in j.entries():
        pass


def run_linux_text(data):
    """The files that are read a record or a line at a time."""
    import datetime
    from engine import logins, shellhist, syslogs
    rows = logins.records(data)[0]
    logins.sessions(rows)
    logins.failures(rows)
    logins.last_seen(lambda at, n: data[at:at + n], len(data),
                     logins.accounts(data))
    text, _ = syslogs.content(data)
    syslogs.parse(text, datetime.datetime(2022, 3, 1))
    for shell in ("bash", "zsh", "fish"):
        shellhist.commands(data, shell)


def run_esedb(data):
    from engine import esedb
    db = esedb.open_db(data)
    if db is None:
        return
    db.info()
    for table in db.catalog()["tables"]:
        db.rows(table)
        db.rows(table, deleted=True)


def _sqlite_seed():
    """A browser history as it stands while open: how long the database is,
    the database, then its -wal file. It has a column added later, long
    values, a table without row numbers and deleted rows."""
    import shutil
    import sqlite3
    folder = tempfile.mkdtemp()
    path = os.path.join(folder, "History")
    con = sqlite3.connect(path, isolation_level=None)
    try:
        con.executescript("""
PRAGMA page_size = 1024;
PRAGMA journal_mode = wal;
PRAGMA wal_autocheckpoint = 0;
CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT,
  visit_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER);
CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
  from_visit INTEGER, transition INTEGER DEFAULT 0);
CREATE TABLE k(a TEXT, "b c" REAL, PRIMARY KEY (a DESC)) WITHOUT ROWID;
""")
        for n in range(1, 60):
            con.execute("INSERT INTO urls VALUES (?,?,?,1,?)", (
                n, "https://example.org/%d" % n, "t" * (n * 50 % 3000), n))
            con.execute("INSERT INTO visits(id,url,visit_time) "
                        "VALUES (?,?,?)", (n, n, 13427000000000000 + n))
            con.execute("INSERT INTO k VALUES (?,?)", ("k" * n * 9, n))
        con.execute("PRAGMA wal_checkpoint(RESTART)")
        con.execute("ALTER TABLE visits ADD COLUMN visit_duration INTEGER "
                    "DEFAULT '12.5'")
        con.execute("DELETE FROM urls WHERE id % 5 = 0")
        out = []
        for p in (path, path + "-wal"):
            with open(p, "rb") as f:
                out.append(f.read())
    finally:
        con.close()
        shutil.rmtree(folder, ignore_errors=True)
    return struct.pack("<I", len(out[0])) + b"".join(out)


def run_sqlite(data):
    from engine import browser, sqlitedb
    if len(data) < 4:
        return
    n = struct.unpack_from("<I", data)[0]
    db = sqlitedb.open_db(data[4:4 + n], data[4 + n:])
    if db is None:
        return
    for table in db.tables():
        db.read_table(table["name"], 5000)
    db.recover(500)
    browser.history(db)
    browser.recovered_urls(db)


def _safari_seed():
    import test_safari
    return b"\x00" + test_safari.fuzz_seed()


def run_safari(data):
    """The first byte says which file it is."""
    from engine import safari, sqlitedb
    if data[:1] == b"\x01":
        safari.history_plist(data[1:])
        safari.downloads(data[1:])
        return
    db = sqlitedb.open_db(data[1:])
    if db is not None and safari.is_history(db):
        safari.history(db)
        safari.cleared(db)
        safari.recovered(db, 500)


def _messages_seed():
    import test_applemessages
    return b"\x00" + test_applemessages.fuzz_seed()


def run_messages(data):
    """The first byte says whether it is a database or one message's text."""
    from engine import applemessages, sqlitedb
    if data[:1] == b"\x01":
        applemessages.archived_text(data[1:])
        return
    db = sqlitedb.open_db(data[1:])
    if db is not None and applemessages.is_messages(db):
        applemessages.read(db)
        applemessages.recovered(db, 500)


def _knowledge_seed():
    import tempfile
    import test_appusage
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "k.db")
        test_appusage.knowledge(path)
        with open(path, "rb") as f:
            return f.read()


def run_knowledge(data):
    from engine import appusage, sqlitedb
    db = sqlitedb.open_db(data)
    got = appusage.knowledge(db) if db is not None else None
    if got:
        appusage.together(got["rows"])


def _biome_seed():
    import test_appusage
    return test_appusage.second(test_appusage.STAY, (2,))


def run_biome(data):
    from engine import appusage
    for name in appusage.READ:
        appusage.together(appusage.stream(name, [data])["rows"])


def run_autostart(data):
    from engine import autostart
    autostart.background(data)
    autostart.agent_items(data)
    autostart.bookmark(data)
    autostart.alias(data)
    autostart.login_items({"SessionItems": {"CustomListItems": [
        {"Alias": data}]}})
    held = autostart.plist(data)
    if held:
        autostart.launch(held)
        autostart.login_items(held)
        autostart.overrides(held)


def run_vhd(data):
    run_ewf(data, name="disk.vhd")


_VHD_PARENT_ID = b"strata-fuzz-vhd!"


def _vhd_blocks():
    return {0: (bytes(range(256)) * 16, None), 2: (b"\xA5" * 4096, None)}


def _vhd_diff_seed():
    import imagebuild_vhd
    child, _ = imagebuild_vhd.sparse(
        5 * 4096, {0: (b"\x5A" * 4096, {1, 2}), 3: (b"\x3C" * 4096, None)},
        parent=_VHD_PARENT_ID, parent_name="base.vhd")
    return child


def run_vhd_diff(data, _dir=[]):
    import imagebuild_vhd
    if not _dir:
        _dir.append(tempfile.mkdtemp(prefix="strata-fuzz-vhd-"))
        parent, _ = imagebuild_vhd.sparse(5 * 4096, _vhd_blocks(),
                                          unique_id=_VHD_PARENT_ID)
        with open(os.path.join(_dir[0], "base.vhd"), "wb") as fh:
            fh.write(parent)
    run_ewf(data, _dir=_dir, name="child.vhd")


_BLOCKFILE_SPLIT = []


def _blockfile_seed():
    """data_1 (entry records) then data_2 (response pickles), built by the
    unit-test builders; the other cache files stay fixed."""
    import test_blockfilecache as t
    files = t.cache_folder([
        ("1/0/_dk_https://a.example https://a.example https://a.example/x",
         {}),
        ("1/0/https://b.example/" + "k" * 300, {"state": 2}),
        ("Range_1234_5", {}),
        ("1/0/https://c.example/" + "z" * 1200,
         {"long_key": t.addr(0, 1), "key_len": 1223}),
    ], extra_files={"f_000001": b"1/0/https://c.example/" + b"z" * 1200
                    + bytes(1)})
    _BLOCKFILE_SPLIT[:] = [len(files["data_1"]), files]
    return files["data_1"] + files["data_2"]


def run_pst(data):
    """Open, list every folder and message, and read attachment content."""
    from engine import pst
    p = pst.open_pst(data)
    if p is None:
        return
    mail = p.mail(limit=50)
    for m in mail["messages"][:5]:
        node = p.nbt().get(m["nid"])
        for a in m["attachments"][:3]:
            p.attachment_bytes(node, a["nid"])


def _pst_seed(ansi, **kw):
    import imagebuild_pst
    return imagebuild_pst.build_store(ansi=ansi, tree_levels=2,
                                      sub_split=True, attachment_count=2,
                                      **kw).raw


def run_blockfile(data):
    import test_blockfilecache as t
    from engine import browsercache
    if not _BLOCKFILE_SPLIT:
        _blockfile_seed()
    cut, files = _BLOCKFILE_SPLIT
    files = dict(files, data_1=data[:cut], data_2=data[cut:])
    browsercache.parse_blockfile_folder(t.mem(files), "C/x/Cache/Cache_Data")


def _hfsplus_seed():
    import imagebuild_decmpfs as dc
    import imagebuild_hfsplus as hb
    value = dc.header(4, 70000)
    fork = dc.zlib_fork([dc.zlib_block(b) for b in dc.split(bytes(70000))])
    return hb.build(
        [hb.File("packed", rsrc=fork, xattrs={"com.apple.decmpfs": value},
                 owner_flags=0x20),
         hb.Link("link", 100), hb.DirLink("dirlink", 101)],
        private_files=[hb.File("iNode100", b"shared", cnid=100)],
        private_dirs=[hb.Dir("dir_101", [hb.File("in", b"x")], cnid=101)])


def _vhdx_log_seed():
    import imagebuild_vhdx as b
    whole = b.build(3 << 20, {0: b"a" * 4096, 1: b"b" * 4096})
    page = whole[b.BAT_AT:b.BAT_AT + 4096]
    return b"".join((b.log_entry(7, 0, [(b.BAT_AT, page)]),
                     b.log_entry(8, 0, [(b.BAT_AT, 4096)]),
                     b.log_entry(9, 8192, [(b.BAT_AT, page),
                                           (b.METADATA_AT, 4096)])))


def run_vhdx_log(data, _dir=[]):
    """Any log at all, its entries' checksums made right."""
    import imagebuild_vhdx as b
    ring = bytearray(data[:1 << 20])
    at = 0
    while at + 64 <= len(ring):
        n = struct.unpack_from("<I", ring, at + 8)[0]
        if ring[at:at + 4] == b"loge" and 8 <= n <= len(ring) - at:
            ring[at:at + n] = b._with_crc(ring[at:at + n])
        at += 4096
    whole = b.build(3 << 20, {0: b"a" * 4096, 1: b"b" * 4096})
    run_ewf(b.with_log(whole, [(0, bytes(ring))]), _dir=_dir,
            name="log.vhdx")


def run_aff4(data):
    run_ewf(data, name="image.aff4")


def _aff4_seed():
    import imagebuild_aff4
    return imagebuild_aff4.build_disk_image(
        [(0, bytes(range(256)) * 8), (3000, b"strata " * 100)],
        stream_size=4096, chunk_size=256, chunks_per_segment=3)


def run_ex01(data):
    run_ewf(data, name="case.Ex01")


def _ex01_seed():
    import imagebuild_ewf2
    data = bytes(range(256)) * 16 + b"\x00" * 2048 + b"strata " * 300
    data += bytes(-len(data) % 512)
    return imagebuild_ewf2.build_ex01(data, chunk_size=1024)


_VHDX_SPLIT = []


def _vhdx_seed():
    """The metadata region then the BAT.  Headers and region tables are
    checksummed, so mutating them only exercises the refusal; run_vhdx
    wraps the fuzzed areas in valid ones instead."""
    import imagebuild_vhdx
    metadata, bat, payload = imagebuild_vhdx.small_parts()
    _VHDX_SPLIT[:] = [len(metadata), payload]
    return metadata + bat


def run_vhdx(data, _dir=[]):
    import imagebuild_vhdx
    if not _VHDX_SPLIT:
        _vhdx_seed()
    cut, payload = _VHDX_SPLIT
    try:
        raw = imagebuild_vhdx.assemble(data[:cut], data[cut:], payload)
    except ValueError:
        return
    run_ewf(raw, _dir=_dir, name="disk.vhdx")


class _MemSource:
    def __init__(self, data):
        self.data = data
        self.size = len(data)

    def read_at(self, offset, length):
        if offset < 0 or length <= 0:
            return b""
        return self.data[offset:offset + length]


_LUKS_KEYS = {}


def _luks_seed(version):
    import imagebuild_luks
    if version == 1:
        blob, mk = imagebuild_luks.build_luks1("fuzz")
    else:
        blob, mk = imagebuild_luks.build_luks2("fuzz", kdf="pbkdf2")
    _LUKS_KEYS[version] = mk
    return blob


def run_luks(data, version):
    """Parse the header and keyslots, then read through the payload with
    the known master key.  No password unlock: the KDF cost comes from the
    header, and a mutated iteration count or memory size is a slow unlock
    by design, not a parser fault."""
    from engine import luks
    if version not in _LUKS_KEYS:
        _luks_seed(version)
    vol = luks.Luks(_MemSource(data))
    vol.info()
    if not vol.valid:
        return
    vol.master_key = _LUKS_KEYS[version]
    for off in (0, 512, 4096, 1 << 15):
        vol.read(off, 1024)


def _bitlocker_seed():
    import imagebuild_bitlocker
    return imagebuild_bitlocker.build_bitlocker_volume(include_clear=True)[0]


def run_bitlocker(data):
    """Parse the metadata, unlock through the clear-key protector (no KDF,
    so it is cheap) and read the decrypted volume."""
    from engine import bitlocker
    vol = bitlocker.BitLocker(_MemSource(data))
    vol.info()
    res = vol.unlock(None)
    if not res.get("unlocked"):
        return
    vol.verify()
    for off in (0, 512, 8192, 1 << 16):
        vol.read(off, 1024)


def run_office(data, name):
    from engine import officedoc
    officedoc.parse(data, name)


def _docx_seed():
    import io
    import zipfile
    buf = io.BytesIO()
    w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml",
                   '<w:document xmlns:w="%s"><w:body><w:p><w:r><w:t>'
                   'Strata fuzz</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p>'
                   '<w:r><w:t>cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
                   '</w:body></w:document>' % w)
        z.writestr("docProps/core.xml",
                   '<cp:coreProperties xmlns:cp="http://schemas.openxml'
                   'formats.org/package/2006/metadata/core-properties" '
                   'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                   '<dc:creator>fuzz</dc:creator></cp:coreProperties>')
    return buf.getvalue()


def _ufs_seed(version, order):
    import imagebuild_ufs as b
    v = b.Volume(version, order, block=4096, group_blocks=64, inodes=32)
    v.file("a", b"x" * 60000, xattrs=b.attributes([(1, b"n", b"v")], order))
    v.gone("gone")
    v.link("link", b"a")
    v.link("long", b"y" * 200)
    for i in range(9):
        v.file("file %d" % i, b"%d" % i, v.folder("folder %d" % i))
    out = bytearray(v.finish())
    rows = [(7, 200, 4096), (0, 0, 9999), (1, 5000, 100)]
    label = b.disklabel(rows, order)
    out[512:512 + len(label)] = label
    return bytes(out)


def _wapbl_seed():
    import test_ufs as t
    import imagebuild_ufs as b
    old, new = t.WaitingJournal().pair()
    return b.with_journal(old, new, blocks=200, start=150,
                          extra=[(1000, 4)])


def _erofs_seed():
    import imagebuild_erofs as b
    import test_erofs as t
    v = b.Volume(incompat=0x21)
    data, cuts = t.Compressed.DATA, t.Compressed.CUTS
    v.file("first", b"1")
    v.hidden = v.file(".hidden", b"other" * 300)
    del v.root[b".hidden"]
    for method in range(4):
        v.packed("p%d" % method, data, cuts, method, big=True,
                 short=method != 1, dense=method == 2)
    v.packed("end", data, cuts[:-1] + [40 * 4096 + 9], 2, big=True,
             inline_end=True)
    v.in_hidden("in", 500, 45)
    v.chunks("chunks", 9000, [v.blocks(b"c" * 4096), None, 70], 0, True)
    v.file("plain", b"x" * 5000, xattrs=b.attributes([(1, b"n", b"v")]))
    v.file("deep", b"d", v.folder("folder"))
    v.link("link", b"plain")
    return v.finish()


def _seeds_fs():
    import imagebuild_apfs
    import imagebuild_ext4
    import imagebuild_xfs
    import imagebuild_btrfs
    import imagebuild_fat
    out = {
        "fat12": lambda: imagebuild_fat.build_fat(12),
        "fat16": lambda: imagebuild_fat.build_fat(16),
        # No fat32: its seed is ~34 MB of mostly zeros, so mutations land in
        # empty space.  fat12 and fat16 drive the same FatFS code paths.
        "exfat": imagebuild_fat.build_exfat,
        "ext4": imagebuild_ext4.build_ext4,
        "ext4-replay": imagebuild_ext4.build_ext4_needs_replay,
        "ext2": imagebuild_ext4.build_ext2_legacy,
        "ufs1": lambda: _ufs_seed(1, ">"),
        "ufs2": lambda: _ufs_seed(2, "<"),
        "xfs": lambda: imagebuild_xfs.with_attributes()[0],
        # With a checksum Strata does not check, or every change to a tree
        # block would only show that it is refused.
        "btrfs": lambda: imagebuild_btrfs.build(csum=9),
        "btrfs-replay": lambda: imagebuild_btrfs.build(9, log="changes"),
        # Version 4, whose log has no checksums, for the same reason.
        "xfs-replay": lambda: imagebuild_xfs.needs_replay(False, 29)[0],
        "xfs-history": lambda: imagebuild_xfs.with_history(False),
        "xfs-v4": lambda: imagebuild_xfs.build(v5=False),
        "apfs": imagebuild_apfs.build_apfs,
        "hfsplus": _hfsplus_seed,
    }
    try:
        import imagebuild_ntfs
        out["ntfs"] = imagebuild_ntfs.build_ntfs
    except ImportError:
        pass
    return out


_zfs_whole = {}


def _zfs_seed():
    """The blocks of a small pool, without the labels and the empty space
    around them. No checksums, for the same reason as Btrfs."""
    import imagebuild_zfs as b
    whole, end = b.build(checksum=2, state=0, log=True, whole=False,
                         drop=("plain.txt", "large.bin", "folder"))
    _zfs_whole["image"] = whole
    return whole[b.START + 4096:end]


def run_zfs(data):
    import imagebuild_zfs as b
    if "image" not in _zfs_whole:
        _zfs_seed()
    whole, at = bytearray(_zfs_whole["image"]), b.START + 4096
    data = data[:len(whole) - 2 * b.LABEL - at]
    whole[at:at + len(data)] = data
    for i in range(at, at + len(data) - 8191, 512):
        # The checksum of a block of the log is never left out.
        if whole[i + 144:i + 152] == b.LOG_MAGIC:
            block = whole[i:i + 8192]
            if struct.unpack_from("<Q", block, 136)[0] <= 8192:
                b.seal(block)
                whole[i:i + 8192] = block
    run_fs(bytes(whole))


def _zfs_locked_seed():
    import imagebuild_zfs as b
    whole, end = b.build(checksum=2, whole=False, lock=b.Lock(
        8, 1, bytes(32)))
    _zfs_whole["locked"] = whole
    return whole[b.START + 4096:end]


def run_zfs_locked(data):
    """The same with an encrypted dataset, that is unlocked."""
    import imagebuild_zfs as b
    from engine.fs import zfs
    if "locked" not in _zfs_whole:
        _zfs_locked_seed()
    whole, at = bytearray(_zfs_whole["locked"]), b.START + 4096
    data = data[:len(whole) - 2 * b.LABEL - at]
    whole[at:at + len(data)] = data
    vault = zfs.open_vault(BytesImage(bytes(whole)))
    if vault is not None:
        vault.info()
        vault.unlock(None, bek_key=bytes(32))
        _walk_fs(vault.filesystem)


def _zfs_disks_seed():
    import imagebuild_zfs as b
    _zfs_whole["disks"] = b.build(rows=(4, 2))
    return _zfs_whole["disks"][1][:1 << 20]


def _zfs_draid_seed():
    import imagebuild_zfs as b
    _zfs_whole["draid"] = b.build(rows=(5, 2, 2, 1, 4))
    return _zfs_whole["draid"][1][:1 << 20]


def run_zfs_draid(data):
    """The same in dRAID, where a spare has the place of the last one."""
    if "draid" not in _zfs_whole:
        _zfs_draid_seed()
    run_zfs_disks(data, _zfs_whole["draid"][:4])


def run_zfs_disks(data, whole=None):
    """One of four devices of a RAID-Z2 is anything at all, and one more is
    not there."""
    from engine.fs import zfsdisks
    if "disks" not in _zfs_whole:
        _zfs_disks_seed()

    class Source(object):
        bytes_per_sector = 512

        def __init__(self, raw):
            self.raw, self.size = raw, len(raw)

        def read_at(self, at, n):
            return self.raw[at:at + n]

    whole = list(whole or _zfs_whole["disks"][:3])
    whole[1] = data[:1 << 20] + whole[1][len(data[:1 << 20]):]
    try:
        disks = zfsdisks.Disks([(str(i), zfsdisks.Device(Source(d), 0))
                                for i, d in enumerate(whole)])
    except (ValueError, struct.error):
        return
    disks.read_at(0, min(disks.size, 16 << 20))
    disks.bytes_per_sector, disks.zfs_disks = 512, disks
    from engine.fs import ntfs
    try:
        fs = ntfs.open_fs(disks)
    except ValueError:
        return
    _walk_fs(fs)


def run_chain(kind):
    """A disk that holds only what changed from another one, which lies
    beside it whole. Any bytes at all in the upper one."""
    def run(data, _dir=[]):
        top, files = _chain_files(kind)
        if not _dir:
            _dir.append(tempfile.mkdtemp(prefix="strata-fuzz-chain-"))
            for name, raw in files.items():
                with open(os.path.join(_dir[0], name), "wb") as fh:
                    fh.write(raw)
        if kind == "vhdx-diff":
            import imagebuild_vhdx
            cut, payload = _VHDX_CHAIN
            data = imagebuild_vhdx.assemble(data[:cut], data[cut:], payload)
        elif kind in ("vmdk-cow", "vmdk-sesparse"):
            with open(os.path.join(_dir[0], "extent"), "wb") as fh:
                fh.write(data)
            data = files[top]
        run_ewf(data, _dir=_dir, name=top)
    return run


_VHDX_CHAIN = []


def _chain_files(kind, _made={}):
    """(name of the upper disk, {name: content} of all the files)."""
    if kind in _made:
        return _made[kind]
    n = 40 * 4096
    raw = bytes((i * 7 + i // 256) & 0xFF for i in range(n))
    if kind == "qcow2-backing":
        import imagebuild_qcow2 as b
        got = "top.qcow2", {
            "base.img": raw, "top.qcow2": b.build(
                n + 4096, {1: raw[:4096], 2: "zero", 9: ("z", raw[:4096])},
                version=3, backing=b"base.img", backing_format=b"raw")}
    elif kind in ("qcow2-parts", "qcow2-own"):
        import qcow2data
        got = ("parts1.qcow2", {n: qcow2data.file(n) for n in (
            "parts0.qcow2", "parts1.qcow2")}) if kind == "qcow2-parts" else (
            "own.qcow2", {n: qcow2data.file(n) for n in (
                "own.data", "own.qcow2")})
    elif kind == "vdi-diff":
        import imagebuild_vdi as b
        base, uid = b.build(n, {i: raw[:4096] for i in range(0, 40, 3)})
        got = "top.vdi", {"base.vdi": base, "top.vdi": b.build(
            n, {1: raw[:4096], 5: raw[:4096]}, zero=(6,), kind=b.DIFF,
            parent=uid)[0]}
    elif kind == "vhdx-diff":
        import imagebuild_vhdx as b
        whole = b.build_child(
            4 << 20, {0: raw}, {1: (raw, {0, 3, 200})}, [
                ("parent_linkage", "{%s}" % b.DATA_GUID),
                ("relative_path", ".\\base.vhdx")])
        # As for "vhdx": the metadata and the table of blocks, which are
        # what the reader goes by; the regions are checksummed.
        meta = whole[b.METADATA_AT:b.METADATA_AT + 2048]
        bat = whole[b.BAT_AT:b.BAT_AT + 8 * 4097]
        _VHDX_CHAIN[:] = [len(meta), whole[b.DATA_AT:]]
        got = "top.vhdx", {"base.vhdx": b.build(4 << 20, {1: raw}),
                           "top.vhdx": meta + bat}
    else:
        import imagebuild_vmdk as b
        cow = kind != "vmdk-sesparse"
        extent = b.build_cow(n // 512, {1: raw[:512], 200: raw[:512]},
                             zero=(7,)) if cow else \
            b.build_sesparse(n // 512, {1: raw[:4096], 20: raw[:4096]},
                             zero=(7,), unmapped=(9,))
        got = "top.vmdk", {
            "flat": raw, "extent": extent,
            "base.vmdk": b.text_descriptor([(n // 512, "FLAT", "flat", 0)],
                                           "monolithicFlat"),
            "top.vmdk": b.text_descriptor(
                [(n // 1024, "VMFSSPARSE", "extent"),
                 (n // 1024, "FLAT", "flat", 3)],
                "vmfsSparse", parent="12345678", parent_name="base.vmdk")}
    _made[kind] = got
    return got


def _chain_seed(kind):
    def seed():
        top, files = _chain_files(kind)
        return files["extent" if kind in ("vmdk-cow", "vmdk-sesparse")
                     else top]
    return seed


def targets():
    """name -> (seed builder, runner)."""
    import imagebuild_ad1
    import imagebuild_ewf
    import imagebuild_fat
    import imagebuild_registry
    import imagebuild_vmdk
    out = {}
    for name, build in _seeds_fs().items():
        out[name] = (build, run_fs)
    out["zfs"] = (_zfs_seed, run_zfs)
    out["zfs-locked"] = (_zfs_locked_seed, run_zfs_locked)
    out["zfs-disks"] = (_zfs_disks_seed, run_zfs_disks)
    out["zfs-draid"] = (_zfs_draid_seed, run_zfs_draid)
    out["mbr"] = (lambda: imagebuild_fat.wrap_mbr(imagebuild_fat.build_fat(16)),
                  run_volume)
    try:
        import imagebuild_ntfs
        out["gpt"] = (lambda: imagebuild_ntfs.wrap_gpt(
            imagebuild_ntfs.build_ntfs()), run_volume)
    except ImportError:
        pass
    out["hive"] = (imagebuild_registry.build_hive, run_hive)
    out["reglog"] = (lambda: imagebuild_registry.build_dirty_pair()[1],
                     run_reglog)
    out["blockfile"] = (_blockfile_seed, run_blockfile)
    out["logfile"] = (_logfile_seed, run_logfile)
    out["ntfs-replay"] = (_ntfs_replay_seed, run_ntfs_replay)
    out["lzbitmap"] = (_lzbitmap_seed, run_lzbitmap)
    out["lzfse"] = (_lzfse_seed, run_lzfse)
    out["dmg"] = (_dmg_seed, run_dmg)
    out["dmg-adc"] = (_adc_seed, run_adc)
    out["sparseimage"] = (_sparseimage_seed, lambda d: run_ewf(
        d, name="t.sparseimage"))
    out["asif"] = (_asif_seed, lambda d: run_ewf(d, name="t.asif"))
    out["sparsebundle"] = (_sparsebundle_seed, run_sparsebundle)
    out["apple-encrypted"] = (_apple_encrypted_seed, run_apple_encrypted)
    out["android-sparse"] = (_android_seed, lambda d: run_ewf(
        d, name="t.simg"))
    out["pst"] = (lambda: _pst_seed(False, attachment=b"z" * 9000), run_pst)
    out["pst-ansi"] = (lambda: _pst_seed(True, attachment=b"z" * 9000),
                       run_pst)
    out["ewf"] = (lambda: imagebuild_ewf.build_e01()[0], run_ewf)
    out["vmdk-sparse"] = (imagebuild_vmdk.build_sparse, run_vmdk)
    out["evtx"] = (_evtx_seed, run_evtx)
    import test_linux_records as linux
    for compact in (False, True):
        out["linux-journal" + "-compact" * compact] = (
            lambda c=compact: linux.build(linux.ENTRIES, c, 2)[:-99000],
            run_linux_journal)
    out["linux-logins"] = (lambda: linux.utmp(2, "~", "reboot", "6.1", 9)
                           + linux.utmp(7, "tty1", "ann", "h", 10)
                           + linux.utmp(8, "tty1", "", "", 11), run_linux_text)
    out["linux-syslog"] = (lambda: linux.OLD, run_linux_text)
    out["linux-shell"] = (
        lambda: b"#1650000000\nls\n: 1650000000:5;for i\\\ndone\n"
                b"- cmd: a\\nb\n  when: 1650000000\n", run_linux_text)
    import test_esedb
    out["esedb"] = (lambda: test_esedb.database(4096), run_esedb)
    out["sqlite"] = (_sqlite_seed, run_sqlite)
    out["safari"] = (_safari_seed, run_safari)
    import test_autostart
    out["autostart"] = (test_autostart.fuzz_seed, run_autostart)
    out["bookmark"] = (lambda: test_autostart.bookmark(
        ["Applications", "New.app"], "New"), run_autostart)
    out["alias"] = (lambda: test_autostart.alias(
        "Applications/Old.app", "Old.app"), run_autostart)
    out["knowledge"] = (_knowledge_seed, run_knowledge)
    out["biome"] = (_biome_seed, run_biome)
    import test_appusage
    out["biome-older"] = (lambda: test_appusage.first(
        test_appusage.STAY, (2,)), run_biome)
    out["messages"] = (_messages_seed, run_messages)
    import imagebuild_vhd
    out["vhd-dynamic"] = (lambda: imagebuild_vhd.sparse(
        5 * 4096, _vhd_blocks())[0], run_vhd)
    out["vhd-diff"] = (_vhd_diff_seed, run_vhd_diff)
    out["cdsectors"] = (_raw_sector_seed, run_layout)
    out["udf"] = (_udf_seed, run_fs)
    out["udfonce"] = (_udf_once_seed, run_fs)
    out["iso9660"] = (_iso_seed, run_fs)
    out["mdraid"] = (_mdraid_seed, run_mdraid)
    out["raid-definition"] = (_raid_definition_seed, run_raid_definition)
    out["vdi"] = (_vdi_seed, run_vdi)
    out["qcow2"] = (_qcow2_seed, run_qcow2)
    out["qcow2-packed"] = (_qcow2_packed_seed, run_qcow2)
    for kind in ("qcow2-backing", "qcow2-parts", "qcow2-own", "vdi-diff", "vhdx-diff", "vmdk-descriptor",
                 "vmdk-cow", "vmdk-sesparse"):
        out[kind] = (_chain_seed(kind), run_chain(kind))
    out["vmdk-stream"] = (lambda: imagebuild_vmdk.build_stream_optimized()[0],
                          run_vmdk)
    # A VSS carrier is an NTFS-volume-like input: the store parser reads the
    # whole image, and an overlay feeds the NTFS parser like run_fs does.
    try:
        import imagebuild_vss
        out["vss"] = (imagebuild_vss.build_vss_disk, run_vss)
    except ImportError:
        pass
    import imagebuild_lvm
    out["lvm"] = (imagebuild_lvm.build, run_lvm)
    out["ldm"] = (_ldm_seed, run_ldm)
    out["super"] = (_super_seed, run_unsealed(
        "engine.androidsuper", run_volume))
    out["hfsjournal"] = (_hfsjournal_seed, run_unsealed(
        "engine.fs.hfsjournal", run_volume))
    out["erofs"] = (_erofs_seed, run_fs)
    out["wapbl"] = (_wapbl_seed, run_volume)
    out["btrfs-disks"] = (_btrfs_disks_seed, run_btrfs_disks)
    out["lvm-disks"] = (_lvm_disks_seed, run_lvm_disks)
    out["lvm-kept"] = (imagebuild_lvm.build_kept, run_lvm_kept)
    out["lvm-layered"] = (imagebuild_lvm.build_layered, run_lvm_layered)
    out["aff4"] = (_aff4_seed, run_aff4)
    out["ex01"] = (_ex01_seed, run_ex01)
    out["vhdx"] = (_vhdx_seed, run_vhdx)
    out["vhdx-log"] = (_vhdx_log_seed, run_vhdx_log)
    out["luks1"] = (lambda: _luks_seed(1), lambda d: run_luks(d, 1))
    out["luks2"] = (lambda: _luks_seed(2), lambda d: run_luks(d, 2))
    out["bitlocker"] = (_bitlocker_seed, run_bitlocker)
    import imagebuild_office
    out["office-doc"] = (imagebuild_office.build_doc,
                         lambda d: run_office(d, "t.doc"))
    out["office-xls"] = (lambda: imagebuild_office.build_xls(
        [("Sheet1", [("s", 0, 0, "alpha"), ("n", 1, 0, 3.5)])]),
        lambda d: run_office(d, "t.xls"))
    out["office-ppt"] = (lambda: imagebuild_office.build_ppt(
        [["Title", "Body text"], ["Second"]]),
        lambda d: run_office(d, "t.ppt"))
    out["office-docx"] = (_docx_seed, lambda d: run_office(d, "t.docx"))
    # Carving, where files are followed through their compressed data, chunks
    # and directories to look for gaps.
    for ext in ("jpg", "gif", "pdf", "png", "zip"):
        out["carve-" + ext] = (lambda ext=ext: _rejoin_seed(ext),
                               lambda d, ext=ext: run_carve(d, ext))
    for ext in ("jpg", "gif", "pdf", "png", "zip", "doc", "mp4", "avi"):
        out["carve-long-" + ext] = (
            lambda ext=ext: _long_seed(ext),
            lambda d, ext=ext: run_carve_long(d, ext))
    for ext in ("gz", "rtf", "lnk", "cab", "ico", "mp3"):
        out["carve-" + ext] = (lambda ext=ext: _walk_seed(ext),
                               lambda d, ext=ext: run_carve(d, ext))
    # An AD1 opens through the filesystem dispatcher, like a volume.
    out["ad1"] = (lambda: imagebuild_ad1.build_ad1()[0], run_fs)
    # Memory images, and the native sidecar against its Python reference
    # (the latter only where the sidecar has been built).
    out.update(fuzz_memory.targets())
    return out


# --- mutation --------------------------------------------------------------

INTERESTING = [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF,
               0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]


def mutate(seed, rng):
    data = bytearray(seed)
    for _ in range(rng.randint(1, 8)):
        if not data:
            break
        op = rng.random()
        pos = rng.randrange(len(data))
        if op < 0.35:
            data[pos] ^= 1 << rng.randrange(8)
        elif op < 0.55:
            data[pos] = rng.choice((0, 0xFF, 0x7F, 0x80, rng.randrange(256)))
        elif op < 0.85:
            width, fmt = rng.choice(((2, "<H"), (4, "<I"), (8, "<Q")))
            if pos + width <= len(data):
                v = rng.choice(INTERESTING) & ((1 << (8 * width)) - 1)
                struct.pack_into(fmt, data, pos, v)
        elif op < 0.93:
            size = rng.randint(1, 512)
            src = rng.randrange(len(data))
            chunk = data[src:src + size]
            data[pos:pos + len(chunk)] = chunk
        else:
            del data[rng.randint(len(data) // 2, len(data)):]
    return bytes(data)


# --- classification --------------------------------------------------------

def _clean_types():
    """Exception classes a parser may raise to say "this input is bad"."""
    from engine import (aff4, bitlocker, ewf, ewf2, luks, lzxpress,
                        memimage, vhdx)
    from engine.fs import ntfs
    types = [ValueError]
    for mod in (ewf, ntfs, aff4, ewf2, vhdx, luks, bitlocker, memimage,
                lzxpress):
        for obj in vars(mod).values():
            if (isinstance(obj, type) and issubclass(obj, Exception)
                    and obj.__module__.startswith("engine")):
                types.append(obj)
    return tuple(types)


def _where(tb):
    """Innermost engine frame, which is what identifies a bug."""
    frames = traceback.extract_tb(tb)
    for fr in reversed(frames):
        rel = os.path.relpath(fr.filename, ROOT)
        if rel.startswith("engine"):
            return "%s:%d" % (rel.replace(os.sep, "/"), fr.lineno)
    fr = frames[-1] if frames else None
    return "%s:%d" % (fr.filename, fr.lineno) if fr else "?"


# --- coverage --------------------------------------------------------------

def coverage_start():
    """Start reporting engine/ code locations the first time each runs.

    Returns a list that fills with location keys as they are first reached
    (the caller drains it after each case), or None when sys.monitoring is
    unavailable.  A location is switched off once reported, so after warm-up
    the cost is close to nothing; the parent keeps the set of everything
    seen, across workers, and decides what is new."""
    mon = getattr(sys, "monitoring", None)
    if mon is None:
        return None
    tool = mon.COVERAGE_ID
    try:
        mon.use_tool_id(tool, "strata-fuzz")
    except ValueError:
        return None
    engine = os.path.join(ROOT, "engine") + os.sep
    names = {}
    fresh = []
    disable = mon.DISABLE

    def ours(code):
        f = code.co_filename
        rel = names.get(f)
        if rel is None:
            path = os.path.abspath(f)
            rel = names[f] = (os.path.relpath(path, ROOT).replace(os.sep, "/")
                              if path.startswith(engine) else "")
        return rel

    def on_line(code, line):
        rel = ours(code)
        if rel:
            fresh.append("%s:%d" % (rel, line))
        return disable

    def on_branch(code, src, dst):
        rel = ours(code)
        if rel:
            fresh.append("%s:%s@%d>%d" % (rel, code.co_qualname, src, dst))
        return disable

    ev = mon.events
    events = ev.LINE
    mon.register_callback(tool, ev.LINE, on_line)
    # Before 3.14 a branch event is one location for both directions, so
    # switching it off after the first report would hide the other one.
    if hasattr(ev, "BRANCH_LEFT"):
        events |= ev.BRANCH_LEFT | ev.BRANCH_RIGHT
        mon.register_callback(tool, ev.BRANCH_LEFT, on_branch)
        mon.register_callback(tool, ev.BRANCH_RIGHT, on_branch)
    mon.set_events(tool, events)
    return fresh


# --- corpus ----------------------------------------------------------------

def corpus_read(path):
    with open(path, "rb") as fh:
        data = fh.read()
    return gzip.decompress(data) if path.endswith(".gz") else data


def corpus_write(directory, data):
    """Store one input under its content hash; returns the path.  Inputs
    are gzipped: most seeds are disk images that are largely zeros."""
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory,
                        hashlib.sha256(data).hexdigest()[:16] + ".bin.gz")
    if not os.path.exists(path):
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(gzip.compress(data, 6, mtime=0))
        os.replace(tmp, path)
    return path


def corpus_load(root, name):
    d = os.path.join(root, name)
    if not os.path.isdir(d):
        return []
    out = []
    for f in sorted(os.listdir(d)):
        if not f.endswith((".bin", ".bin.gz")):
            continue
        path = os.path.join(d, f)
        try:
            corpus_read(path)
        except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
            # A half-written or half-restored entry: drop it rather than
            # let the worker fail on it.
            os.remove(path)
            continue
        out.append(path)
    return out


class Inputs:
    """Rebuilds a case's input from (target, base, case seed).

    base is None for the built seed, else a corpus path.  case_seed None
    means the base unmutated (corpus warm-up)."""

    def __init__(self, table):
        self.table = table
        self.seeds = {}

    def base(self, name, base):
        if base is None:
            if name not in self.seeds:
                self.seeds[name] = self.table[name][0]()
            return self.seeds[name]
        return corpus_read(base)

    def case(self, name, base, case_seed):
        data = self.base(name, base)
        if case_seed is None:
            return data
        return mutate(data, random.Random(case_seed))


# --- worker ----------------------------------------------------------------

def worker(args):
    if args.memory_mb and sys.platform.startswith("linux"):
        import resource
        cap = args.memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
    sys.setrecursionlimit(4000)
    table = targets()
    clean = _clean_types()
    inputs = Inputs(table)
    fresh = None if args.no_coverage else coverage_start()
    out = sys.stdout
    for line in sys.stdin:
        name, case_seed, base = json.loads(line)
        run = table[name][1]
        if name not in inputs.seeds:
            inputs.base(name, None)
            if fresh is not None:
                # Building a seed can run the parser it is for (the memory
                # targets do); what that reached must count again.
                sys.monitoring.restart_events()
        data = inputs.case(name, base, case_seed)
        if fresh is not None:
            del fresh[:]    # seed building and imports are not the case
        out.write("start\n")
        out.flush()
        result = {"ok": True}
        try:
            run(data)
        except clean:
            pass
        except fuzz_memory.Mismatch as exc:
            result = {"ok": False, "kind": "mismatch",
                      "type": "Mismatch", "message": str(exc)[:400],
                      "where": str(exc).split(":")[0]}
        except MemoryError:
            result = {"ok": False, "kind": "memory", "type": "MemoryError",
                      "where": _where(sys.exc_info()[2])}
        except RecursionError:
            result = {"ok": False, "kind": "exception",
                      "type": "RecursionError",
                      "where": _where(sys.exc_info()[2])}
        except Exception as exc:
            result = {"ok": False, "kind": "exception",
                      "type": type(exc).__name__, "message": str(exc)[:200],
                      "where": _where(sys.exc_info()[2])}
        if fresh:
            result["cov"] = fresh[:]
            del fresh[:]
        out.write(json.dumps(result) + "\n")
        out.flush()


class Worker:

    def __init__(self, args):
        cmd = [sys.executable, os.path.abspath(__file__), "--worker",
               "--memory-mb", str(args.memory_mb)]
        if args.no_coverage:
            cmd.append("--no-coverage")
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE,
                                     universal_newlines=True, bufsize=1)
        self.lines = queue.Queue()
        t = threading.Thread(target=self._pump, daemon=True)
        t.start()

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def run(self, name, case_seed, base, timeout):
        """Returns a result dict, with kind hang/memory on worker loss."""
        try:
            self.proc.stdin.write(json.dumps([name, case_seed, base]) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            return {"ok": False, "kind": "memory", "type": "worker died"}
        started = False
        deadline = time.time() + timeout + 60     # seed build on first use
        while True:
            try:
                line = self.lines.get(timeout=max(0.1, deadline - time.time()))
            except queue.Empty:
                if started:
                    return {"ok": False, "kind": "hang",
                            "type": "timeout %ss" % timeout}
                return {"ok": False, "kind": "hang",
                        "type": "seed build timed out"}
            if line is None:
                if not started:
                    # Died before the case began: an import error or a
                    # broken seed, not a finding.  Stop rather than respawn.
                    raise RuntimeError("fuzz worker failed to start %s"
                                       % name)
                return {"ok": False, "kind": "memory", "type": "worker died",
                        "returncode": self.proc.poll()}
            if line.strip() == "start":
                started = True
                deadline = time.time() + timeout
                continue
            return json.loads(line)

    def kill(self):
        try:
            self.proc.kill()
            self.proc.wait(5)
        except Exception:
            pass


# --- driver ----------------------------------------------------------------

def record(args, inputs, name, case_seed, base, result, findings):
    data = inputs.case(name, base, case_seed)
    key = "%s|%s|%s|%s" % (name, result["kind"], result.get("type"),
                           result.get("where"))
    if key in findings:
        findings[key]["count"] += 1
        return False
    digest = hashlib.sha256(key.encode()).hexdigest()[:8]
    stem = "%s-%s-%s" % (name, result["kind"], digest)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, stem + ".bin"), "wb") as fh:
        fh.write(data)
    entry = dict(result, target=name, case_seed=case_seed, count=1,
                 base=os.path.basename(base) if base else "seed",
                 input=stem + ".bin")
    entry.pop("ok", None)
    entry.pop("cov", None)
    findings[key] = entry
    return True


class Session:
    """One fuzzing run: the worker, the findings and the coverage seen."""

    def __init__(self, args, table):
        self.args = args
        self.inputs = Inputs(table)
        self.findings = {}
        self.seen = set()
        self.w = Worker(args)

    def run(self, name, case_seed, base):
        args = self.args
        result = self.w.run(name, case_seed, base, args.case_timeout)
        if result.get("ok"):
            return result
        if record(args, self.inputs, name, case_seed, base, result,
                  self.findings):
            print("finding: %s %s %s at %s" % (
                name, result["kind"], result.get("type"),
                result.get("where", "?")))
            sys.stdout.flush()
        if result["kind"] in ("hang", "memory"):
            self.w.kill()
            self.w = Worker(args)
        return result

    def new_coverage(self, result):
        """Locations in a clean result that no earlier case reached.  A
        case that raised is a finding, not a corpus entry, so its coverage
        is left for a clean input to claim."""
        if not result.get("ok"):
            return set()
        new = set(result.get("cov", ())) - self.seen
        self.seen |= new
        return new


def warm_up(s, names, corpus, stats, until):
    """Replay the seeds, then the saved corpus, unmutated.  An entry that
    reaches nothing the seeds and earlier entries did not is dropped, as is
    one that now raises (its input is kept with the findings instead).
    Entries left unreplayed when time runs out are kept as they are."""
    replayed = 0
    for name in names:
        s.new_coverage(s.run(name, None, None))
        replayed += 1
    for name in names:
        keep = []
        for path in corpus[name]:
            if until and time.time() >= until:
                keep.append(path)
                continue
            result = s.run(name, None, path)
            replayed += 1
            if s.new_coverage(result):
                keep.append(path)
                continue
            os.remove(path)
            stats[name]["pruned"] += 1
        corpus[name] = keep
    return replayed


def report(args, summary, history):
    kinds = {}
    for f in summary["findings"]:
        kinds[f["kind"]] = kinds.get(f["kind"], 0) + 1
    print("fuzz: %d cases, %d distinct findings %s"
          % (summary["cases"], len(summary["findings"]),
             json.dumps(kinds, sort_keys=True)))
    cov = summary["coverage"]
    if cov["enabled"]:
        print("coverage: %d engine locations; corpus %d entries "
              "(+%d new, -%d pruned)" % (cov["locations"], cov["entries"],
                                         cov["added"], cov["pruned"]))
    md = os.environ.get("GITHUB_STEP_SUMMARY")
    if md:
        with open(md, "a") as fh:
            fh.write(summary_markdown(summary, history))
    return kinds


def summary_markdown(summary, history):
    cov = summary["coverage"]
    lines = ["## Fuzz run", "",
             "%d cases, %d distinct findings." % (
                 summary["cases"], len(summary["findings"])), ""]
    if not cov["enabled"]:
        lines += ["Coverage feedback was off (needs Python 3.12+).", ""]
        return "\n".join(lines) + "\n"
    lines += ["Engine locations reached: **%d**. Corpus: %d entries "
              "(%d new this run, %d pruned)." % (
                  cov["locations"], cov["entries"], cov["added"],
                  cov["pruned"]), ""]
    if len(history) > 1:
        lines += ["| Run | Python | Cases | Locations | Corpus | Findings |",
                  "|---|---|---:|---:|---:|---:|"]
        for h in history[-8:]:
            lines.append("| %s | %s | %d | %d | %d | %d |" % (
                h["time"], h.get("python", "?"), h["cases"], h["locations"],
                h["entries"], h["findings"]))
        lines.append("")
    grew = [(n, t["added"]) for n, t in sorted(summary["per_target"].items())
            if t["added"]]
    if grew:
        lines += ["New corpus entries: " + ", ".join(
            "%s +%d" % g for g in grew), ""]
    return "\n".join(lines) + "\n"


def fuzz(args):
    table = targets()
    names = sorted(table) if args.target == "all" else [args.target]
    unknown = [n for n in names if n not in table]
    if unknown:
        sys.exit("unknown target: %s (have: %s)"
                 % (", ".join(unknown), ", ".join(sorted(table))))
    if not hasattr(sys, "monitoring"):
        args.no_coverage = True
    coverage = not args.no_coverage
    root = args.corpus
    scratch = None
    if coverage and not root:
        # Without --corpus the feedback still works within the run.
        root = scratch = tempfile.mkdtemp(prefix="strata-fuzz-corpus-")
    corpus = dict((n, corpus_load(root, n) if root else []) for n in names)
    stats = dict((n, {"cases": 0, "added": 0, "pruned": 0}) for n in names)
    rng = random.Random(args.seed)
    start = time.time()
    stop_at = start + args.minutes * 60 if args.minutes else None
    s = Session(args, table)
    done = replayed = 0
    try:
        if coverage:
            # At most half the budget, so a short PR run still fuzzes.
            until = stop_at and start + args.minutes * 30
            replayed = warm_up(s, names, corpus, stats, until)
        while True:
            if args.cases and done >= args.cases:
                break
            if stop_at and time.time() >= stop_at:
                break
            name = names[done % len(names)]
            pool = corpus[name]
            # Mostly the corpus once there is one; the seed stays in the mix
            # so the fuzzer keeps an unmodified starting point.
            base = (rng.choice(pool) if pool and rng.random() >= args.seed_share
                    else None)
            case_seed = rng.getrandbits(48)
            result = s.run(name, case_seed, base)
            done += 1
            stats[name]["cases"] += 1
            if (coverage and s.new_coverage(result)
                    and len(pool) < args.corpus_max):
                data = s.inputs.case(name, base, case_seed)
                pool.append(corpus_write(os.path.join(root, name), data))
                stats[name]["added"] += 1
    finally:
        s.w.kill()
        if scratch:
            import shutil
            shutil.rmtree(scratch, ignore_errors=True)

    entries = sum(len(p) for p in corpus.values())
    summary = {"cases": done, "warmup_cases": replayed,
               "per_target": dict((n, dict(t, entries=len(corpus[n])))
                                  for n, t in stats.items()),
               "coverage": {"enabled": coverage, "locations": len(s.seen),
                            "entries": entries,
                            "added": sum(t["added"] for t in stats.values()),
                            "pruned": sum(t["pruned"]
                                          for t in stats.values())},
               "findings": sorted(s.findings.values(),
                                  key=lambda f: (f["kind"], f["target"]))}
    history = []
    if coverage and args.corpus:
        history = write_history(args.corpus, summary)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    kinds = report(args, summary, history)
    fatal = sum(kinds.get(k, 0) for k in ("hang", "memory", "mismatch"))
    if args.strict:
        fatal += kinds.get("exception", 0)
    return 1 if fatal else 0


def write_history(root, summary):
    """One line per run in DIR/history.json, so coverage can be compared
    from run to run.  Location counts depend on the Python version (branch
    directions are only counted on 3.14+), so each row says which."""
    path = os.path.join(root, "history.json")
    try:
        with open(path) as fh:
            history = json.load(fh)
    except (OSError, ValueError):
        history = []
    cov = summary["coverage"]
    history.append({
        "time": time.strftime("%Y-%m-%d %H:%M", time.gmtime()),
        "python": "%d.%d" % sys.version_info[:2],
        "cases": summary["cases"], "locations": cov["locations"],
        "entries": cov["entries"], "added": cov["added"],
        "pruned": cov["pruned"], "findings": len(summary["findings"])})
    history = history[-100:]
    os.makedirs(root, exist_ok=True)
    with open(path, "w") as fh:
        json.dump(history, fh, indent=1)
    return history


def replay_target(names, path):
    """The target a saved input belongs to.  A finding is named
    <target>-<kind>-<hash>.bin and a target name can itself hold a dash
    (pst-ansi, vhd-diff); a corpus entry sits in a directory named for its
    target."""
    path = os.path.abspath(path)
    base = os.path.basename(path)
    match = [n for n in names if base.startswith(n + "-")]
    if match:
        return max(match, key=len)
    parent = os.path.basename(os.path.dirname(path))
    return parent if parent in names else None


def replay(args):
    table = targets()
    path = args.replay
    name = replay_target(table, path)
    if name is None:
        sys.exit("cannot tell the target from %s" % args.replay)
    data = corpus_read(path)
    table[name][1](data)
    print("replay: %s returned without raising" % name)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", default="all")
    ap.add_argument("--minutes", type=float, default=0)
    ap.add_argument("--cases", type=int, default=0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--case-timeout", type=float, default=10)
    ap.add_argument("--memory-mb", type=int, default=1024)
    ap.add_argument("--out", default=os.path.join(ROOT, "fuzz-findings"))
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--corpus", help="directory to load and grow the corpus")
    ap.add_argument("--corpus-max", type=int, default=200,
                    help="most entries kept per target")
    ap.add_argument("--seed-share", type=float, default=0.2,
                    help="share of cases that mutate the built seed rather "
                    "than a corpus entry")
    ap.add_argument("--no-coverage", action="store_true",
                    help="mutate blind, without coverage feedback")
    ap.add_argument("--replay")
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.worker:
        return worker(args)
    if args.replay:
        return replay(args)
    if not args.minutes and not args.cases:
        args.cases = 500
    return fuzz(args)


if __name__ == "__main__":
    sys.exit(main())
