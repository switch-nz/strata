"""The synthetic images the cross-check runs over: the same builders the unit
tests use, so there is one description of each format in the repository. A
case is an image plus the name it should be given on disk (formats are
recognised partly by extension). An image that is not a valid example of its
format to a stricter reader is still included: the reader refusing it is a
finding about the builder, and the baseline says so, so it stays on the list
of things to improve rather than being quietly left out."""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class Case(object):

    def __init__(self, name, suffix, build, companions=None, unlock=None):
        self.id = "synthetic:" + name
        self.suffix = suffix
        self.build = build
        self.companions = companions or (lambda: {})
        # How to unlock its encrypted volume, given the folder the image and
        # its companions are written to: a list like --secret gives.
        self.unlock = unlock or (lambda folder: [])


def _first(x):
    return x[0] if isinstance(x, (tuple, list)) else x


def _hfs(entries=None, **kw):
    import imagebuild_hfsplus as hb
    return hb.build(entries or [
        hb.Dir("Top", [hb.Dir("Inner", [hb.File("deep.txt", b"deep text")]),
                       hb.File("a.txt", b"first file")]),
        hb.File("root.txt", b"x" * 5000)], **kw)


def _hfs_links():
    import imagebuild_hfsplus as hb
    node = hb.File("iNode100", b"shared contents", cnid=100,
                   xattrs={"user.tag": b"on the node"})
    return hb.build(
        [hb.File("plain.txt", b"plain"),
         hb.Dir("sub", [hb.Link("second", 100)]), hb.Link("first", 100)],
        private_files=[node])


def _hfs_compressed():
    import imagebuild_decmpfs as dc
    import imagebuild_hfsplus as hb
    big = bytes((i * 7 + i // 251) & 0xFF for i in range(150000))
    small = b"held in the attribute " * 8
    xa = "com.apple.decmpfs"

    def packed(kind, data):
        if kind in (3, 7):
            codec = dc.zlib_block if kind == 3 else dc.lzvn_literals
            return dc.inline_value(kind, len(data), codec(data)), b""
        if kind == 9:
            return dc.inline_value(kind, len(data), dc.raw_block(data)), b""
        blocks = dc.split(data)
        if kind == 4:
            fork = dc.zlib_fork([dc.zlib_block(b) for b in blocks])
        elif kind == 10:
            fork = dc.lzvn_fork([dc.raw_block(b) for b in blocks])
        else:
            # A block that LZVN cannot shrink is stored (0x06, then the
            # data), as Apple's encoder does: a block of literals only would
            # be longer than 64 KiB + 1, which no real file has.
            fork = dc.lzvn_fork([dc.lzvn_literals(b) if len(b) < 0xF000
                                 else dc.lzvn_stored(b) for b in blocks])
        return dc.header(kind, len(data)), fork

    entries = []
    for name, kind, data in (("z-inline", 3, small), ("z-fork", 4, big),
                             ("l-inline", 7, small), ("l-fork", 8, big),
                             ("r-inline", 9, small), ("r-fork", 10, big)):
        value, fork = packed(kind, data)
        entries.append(hb.File(name, rsrc=fork, xattrs={xa: value},
                               owner_flags=0x20))
    return hb.build(entries)


def _classic_hfs():
    import imagebuild_hfs as hb
    big = bytes((i * 31 + i // 7) & 0xFF for i in range(40000))
    return hb.build(
        [hb.Dir("Docs", [hb.File("readme.txt", b"hello classic mac\r"),
                         hb.Dir("Inner", [hb.File("deep", b"deep" * 100)])]),
         hb.File("frag.bin", big, fragments=7),
         hb.File("app", b"data fork", rsrc=b"\x00\x00\x01\x00" + b"R" * 3000,
                 ftype=b"APPL", creator=b"MPS "),
         hb.File("empty", b""),
         hb.Dir("Caf\u00e9 \u00e8t\u00e9", [hb.File("a/b", b"slash")])]
        + [hb.File("f%02d" % i, b"n%d" % i) for i in range(40)])


def _hfs_wrapper():
    import imagebuild_hfs as hb
    return hb.wrap(_hfs())


def _apm(block=512):
    import imagebuild_apm as apm
    return apm.build([("Apple_Driver43", "Macintosh", b"\x00" * 8192),
                      ("Apple_HFS", "Old Mac", _classic_hfs()),
                      ("Apple_HFS", "Newer Mac", _hfs())],
                     block=block, gap_blocks=8 if block == 512 else 2)


def _hfs_fragmented():
    import imagebuild_hfsplus as hb
    return hb.build(
        [hb.Dir("Top", [hb.File("f%d.txt" % i, b"data%d" % i)
                        for i in range(250)])],
        fragment=("catalog",), reverse_leaves=True)


def _gpt_hfs():
    import imagebuild_gpt as g
    hfs = _hfs()
    sectors = -(-len(hfs) // 512)
    return g.build([(40, sectors, g.HFS, "first slot", hfs)],
                   40 + sectors + 100 + 34 + 1)[0]


def _gpt_ntfs():
    import imagebuild_ntfs as n
    return n.wrap_gpt(n.build_ntfs())


def _vss_disk():
    import imagebuild_vss
    return imagebuild_vss.build_vss_disk()


def _vss_layouts(seed):
    """The NTFS volume with one to four shadow copies whose stores hold
    random descriptors (saved, moved and overlaid blocks, bitmaps, a catalog
    out of order) for the space after it, where every sector holds its own
    offset: a wrong turn in reading them shows."""
    def build():
        import struct
        import imagebuild_ntfs as n
        import imagebuild_vss as v
        rng = random.Random(seed)
        blocks = 256
        volume = n.build_ntfs()
        img = bytearray(b"".join(struct.pack("<Q", o) * 64 for o in
                                 range(0, blocks * v.BLOCK, 512)))
        img[0:len(volume)] = volume
        first = -(-len(volume) // v.BLOCK)

        def descriptor():
            block, to = (rng.randrange(first, first + 24) * v.BLOCK
                         for _ in range(2))
            data = rng.randrange(100, blocks) * v.BLOCK
            kind = rng.random()
            if kind < .45:
                return block, to, data, 0, 0
            if kind < .7:
                return block, to, 0, v.FORWARDER, 0
            if kind < .95:
                return (block, rng.choice([1, to]), data, v.OVERLAY,
                        rng.getrandbits(32))
            return block, to, data, v.NOT_USED, 0

        def some(count):
            return rng.sample(range(first, blocks), count)
        v.add_stores(img, [
            v.Store([descriptor() for _ in range(rng.randrange(40))],
                    some(100), rng.choice([None, some(150)]))
            for _ in range(rng.randrange(1, 5))], 40 * v.BLOCK,
            scattered=bool(seed % 2))
        return bytes(img)
    return build


def _vhd_dynamic():
    import imagebuild_vhd
    return _first(imagebuild_vhd.sparse(
        5 * 4096, {0: (bytes(range(256)) * 16, None),
                   2: (b"\xA5" * 4096, None)}))


def _qcow2(version, pack):
    """A compressed cluster has to inflate to a whole cluster, as every real
    writer makes it; and the zero flag exists only from version 3."""
    def build():
        import imagebuild_qcow2
        clusters = {0: bytes(range(256)) * 16,
                    2: ("z", b"\xA5" * 4096),
                    4: ("z", (b"strata " * 500).ljust(4096, b"\0"))}
        if version >= 3:
            clusters[3] = "zero"
        return imagebuild_qcow2.build(5 * 4096, clusters, version=version,
                                      pack=pack)
    return build


def _vdi():
    import imagebuild_vdi
    return _first(imagebuild_vdi.build(
        5 * 4096, {0: bytes(range(256)) * 16, 2: b"\xA5" * 4096}, zero=(3,)))


def _ewf2():
    import hashlib
    import imagebuild_ewf
    import imagebuild_ewf2
    data = imagebuild_ewf.media()
    return imagebuild_ewf2.build_ex01(
        data, md5=hashlib.md5(data).digest(), sha1=hashlib.sha1(data).digest())


def _dmg():
    import imagebuild_dmg
    rng = random.Random(1)
    disk = bytes(rng.choice(b"abcdefgh \n") for _ in range(512 * 48))
    return imagebuild_dmg.build([("disk image", 0, disk)])


def synthetic():
    import imagebuild_ewf
    import imagebuild_ext4
    import imagebuild_fat
    import imagebuild_apfs
    import imagebuild_ntfs
    import imagebuild_vmdk
    return [
        Case("ntfs", ".img", imagebuild_ntfs.build_ntfs),
        Case("ntfs.gpt", ".img", _gpt_ntfs),
        Case("ntfs.vss", ".img", _vss_disk),
        *[Case("ntfs.vss.%02d" % i, ".img", _vss_layouts(i))
          for i in range(24)],
        Case("fat12", ".img", lambda: imagebuild_fat.build_fat(12)),
        Case("fat16", ".img", lambda: imagebuild_fat.build_fat(16)),
        Case("ext4", ".img", imagebuild_ext4.build_ext4),
        Case("ext2", ".img", imagebuild_ext4.build_ext2_legacy),
        Case("apfs", ".img", imagebuild_apfs.build_apfs),
        Case("hfsplus", ".img", _hfs),
        Case("hfsplus.links", ".img", _hfs_links),
        Case("hfsplus.compressed", ".img", _hfs_compressed),
        Case("hfsplus.fragmented", ".img", _hfs_fragmented),
        Case("hfsplus.gpt", ".img", _gpt_hfs),
        Case("hfsplus.wrapper", ".img", _hfs_wrapper),
        Case("hfs", ".img", _classic_hfs),
        Case("apm", ".img", _apm),
        Case("apm.2048", ".img", lambda: _apm(2048)),
        Case("ewf", ".E01", lambda: _first(imagebuild_ewf.build_e01())),
        Case("ewf2", ".Ex01", _ewf2),
        Case("vhd.dynamic", ".vhd", _vhd_dynamic),
        Case("qcow2.v2", ".qcow2", _qcow2(2, False)),
        Case("qcow2.v3.compressed", ".qcow2", _qcow2(3, True)),
        Case("vdi", ".vdi", _vdi),
        Case("vmdk.sparse", ".vmdk", imagebuild_vmdk.build_sparse),
        Case("vmdk.stream", ".vmdk",
             lambda: _first(imagebuild_vmdk.build_stream_optimized())),
        Case("dmg", ".dmg", _dmg),
    ] + _filevault()


def _filevault():
    """FileVault volumes (imagebuild_filevault): Core Storage with a user
    password and a recovery key, its logical volume split in two; a system
    volume whose keys are in EncryptedRoot.plist.wipekey beside it; and
    encrypted APFS with 256-bit and Core Storage compatible keys."""
    import imagebuild_filevault as fv
    users = [{"kind": "password", "secret": fv.PASSWORD},
             {"kind": "recovery", "secret": fv.RECOVERY}]
    wiped = {}

    def build_wiped():
        img, wk, _plain = fv.build_corestorage(wiped=True)
        wiped["wipekey"] = wk
        return img
    return [
        Case("filevault.corestorage", ".img",
             lambda: fv.build_corestorage(gap_blocks=3)[0],
             unlock=lambda folder: users),
        Case("filevault.corestorage.system", ".img", build_wiped,
             companions=lambda: {
                 "EncryptedRoot.plist.wipekey": wiped["wipekey"]},
             unlock=lambda folder: [dict(
                 users[0], wipekey_path=os.path.join(
                     folder, "EncryptedRoot.plist.wipekey"))]),
        Case("filevault.apfs", ".img",
             lambda: fv.build_apfs_encrypted()[0],
             unlock=lambda folder: users[:1]),
        Case("filevault.apfs.cs", ".img",
             lambda: fv.build_apfs_encrypted(cs_compatible=True)[0],
             unlock=lambda folder: users[:1]),
    ]
