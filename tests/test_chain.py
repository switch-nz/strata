"""Virtual disks that hold only what changed from another one (snapshots of
VMware, Hyper-V, VirtualBox and QEMU machines): each part of the disk comes
from the file that holds it, the parent must be the disk it was made from,
and what a file says about its parent never leads out of its folder."""

import os
import shutil
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_qcow2                                           # noqa: E402
import imagebuild_vdi                                             # noqa: E402
import imagebuild_vhd                                             # noqa: E402
import imagebuild_vhdx                                            # noqa: E402
import imagebuild_vmdk                                            # noqa: E402
from engine import chain, ewf, qcow2, vmdk                        # noqa: E402

BS = 4096
MIB = 1 << 20


def pattern(n, seed):
    # Repeats every 64 KiB, which is quick to make and no size of a block
    # here.
    one = bytes((seed + i * 7 + i // 256) & 0xFF for i in range(min(n, 65536)))
    return (one * (n // 65536 + 1))[:n]


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="strata-chain-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def write(self, name, data):
        path = os.path.join(self.dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def open(self, name):
        img = ewf.open_image(os.path.join(self.dir, *name.split("/")))
        self.addCleanup(img.close)
        return img

    def refused(self, name, *texts):
        with self.assertRaises(ewf.UnsupportedContainer) as cm:
            self.open(name)
        for text in texts:
            self.assertIn(text, str(cm.exception))

    def reads(self, img, want):
        self.assertEqual(img.size, len(want))
        self.assertEqual(img.read_at(0, img.size), want)
        for at, n in ((1, 511), (BS - 3, 7), (len(want) - 5, 100)):
            self.assertEqual(img.read_at(at, n), want[at:at + n])


class Names(unittest.TestCase):
    def test_only_a_plain_name_is_taken(self):
        for text, want in (
                ("base.vmdk", "base.vmdk"), ("../x/base.vmdk", "base.vmdk"),
                ("C:\\VMs\\base.vmdk", "base.vmdk"), ("\\\\srv\\s\\b", "b"),
                ("..", ""), ("a/..", ""), ("", ""), (None, ""),
                ("C:base.vmdk", ""), ("base.vmdk:stream", ""),
                ("a\0b", ""), ("/", "")):
            self.assertEqual(chain.last_name(text), want, text)

    def test_names_qemu_records(self):
        for text, want in (
                ("base.img", "base.img"), ("file:a/base.img", "a/base.img"),
                ('json:{"driver":"qcow2","file":{"driver":"file",'
                 '"filename":"/x/base.img"}}', "/x/base.img"),
                ('json:{"file.filename":"b.img"}', "b.img"),
                ("json:{", ""), ("json:[]", ""), ('json:{"file":3}', "")):
            self.assertEqual(qcow2.backing_file_name(text), want, text)


class Beside(Case):
    def test_nothing_outside_the_folder_is_given(self):
        inner = os.path.join(self.dir, "in")
        os.mkdir(inner)
        for folder in (self.dir, inner):
            with open(os.path.join(folder, "base.img"), "wb") as fh:
                fh.write(b"x")
        self.assertEqual(chain.beside(inner, "base.img"), os.path.join(
            os.path.realpath(inner), "base.img"))
        self.assertIsNotNone(chain.beside(inner, "not there"))
        for name in ("", ".", "..", "../base.img", "a/base.img", "a\0b",
                     os.path.join(self.dir, "base.img")):
            self.assertIsNone(chain.beside(inner, name), name)
        try:
            os.symlink(os.path.join(self.dir, "base.img"),
                       os.path.join(inner, "link"))
        except (OSError, NotImplementedError):
            return                      # Windows may not allow it
        os.unlink(os.path.join(self.dir, "base.img"))
        self.assertIsNone(chain.beside(inner, "link"))


class Vmdk(Case):
    """A base of 32 sectors in two files, and a delta over it."""

    SECTORS = 4096 + 64

    def setUp(self):
        super(Vmdk, self).setUp()
        self.one = pattern(4096 * 512, 3)
        self.two = pattern(64 * 512, 5)
        self.write("disk-f001.vmdk", self.one)
        self.write("disk-f002.vmdk", b"\xEE" * 1024 + self.two)
        self.write("disk.vmdk", imagebuild_vmdk.text_descriptor(
            [(4096, "FLAT", "disk-f001.vmdk", 0),
             (64, "FLAT", "disk-f002.vmdk", 2)], "twoGbMaxExtentFlat",
            cid="0000abcd"))
        self.base = self.one + self.two

    def delta(self, kind="VMFSSPARSE", parent="0000abcd", hint="disk.vmdk",
              name="disk-000001.vmdk", cid="22222222", **kw):
        want = bytearray(self.base)
        if kind == "VMFSSPARSE":
            grains = {0: b"A" * 512, 7: b"B" * 512, 4095: b"C" * 512,
                      4097: b"D" * 512}
            zero, n = (9, 4100), 512
            data = imagebuild_vmdk.build_cow(self.SECTORS, grains, zero=zero)
        else:
            grains = {1: b"A" * BS, 5: b"B" * BS, 513: b"D" * BS}
            zero, n = (3, 515), BS
            data = imagebuild_vmdk.build_sesparse(
                self.SECTORS, grains, zero=(3,), unmapped=(515,), **kw)
        for g, d in grains.items():
            want[g * n:(g + 1) * n] = d
        for g in zero:
            want[g * n:(g + 1) * n] = bytes(n)
        self.write("x-" + name, data)
        self.write(name, imagebuild_vmdk.text_descriptor(
            [(self.SECTORS, kind, "x-" + name)], "vmfsSparse", cid=cid,
            parent=parent, parent_name=hint))
        return bytes(want)

    def test_a_disk_in_several_files_is_one_disk(self):
        img = self.open("disk.vmdk")
        self.reads(img, self.base)
        self.assertEqual(img.info()["segments"], [
            "disk.vmdk", "disk-f001.vmdk", "disk-f002.vmdk"])

    def test_a_missing_part_is_refused_by_name(self):
        os.remove(os.path.join(self.dir, "disk-f002.vmdk"))
        self.refused("disk.vmdk", "disk-f002.vmdk")

    def test_an_extent_of_an_unknown_kind_is_refused_not_left_out(self):
        for kind in ("VMFSRDM", "NEWKIND"):
            self.write("disk.vmdk", imagebuild_vmdk.text_descriptor(
                [(4096, "FLAT", "disk-f001.vmdk", 0), (64, kind, "x")], "x"))
            self.refused("disk.vmdk", kind)

    def test_zero_extents_and_parts_shorter_than_declared(self):
        self.write("disk.vmdk", imagebuild_vmdk.text_descriptor(
            [(8, "ZERO"), (100, "FLAT", "disk-f002.vmdk", 2),
             (1, "FLAT", "disk-f001.vmdk", 0)], "custom"))
        img = self.open("disk.vmdk")
        self.reads(img, bytes(8 * 512) + self.two + bytes(36 * 512)
                   + self.one[:512])
        self.assertTrue(any("disk-f002.vmdk is 18432 bytes shorter" in f
                            for f in img.findings), img.findings)

    def test_both_kinds_of_esx_snapshot(self):
        for kind in ("VMFSSPARSE", "SESPARSE"):
            with self.subTest(kind=kind):
                want = self.delta(kind)
                img = self.open("disk-000001.vmdk")
                self.reads(img, want)
                self.assertEqual(
                    [os.path.basename(p) for p in img.parent_paths()],
                    ["disk.vmdk", "disk-f001.vmdk", "disk-f002.vmdk"])
                self.assertEqual(
                    img.info()["acquisition"]["parent found by"],
                    "parent name in the disk's descriptor, beside this file")
                self.assertEqual(img.findings, [])

    def test_a_snapshot_that_was_not_closed_or_is_unknown_is_refused(self):
        self.delta("SESPARSE", dirty=1)
        self.refused("disk-000001.vmdk", "not closed cleanly")
        self.delta("SESPARSE", version=0x300000001)
        self.refused("disk-000001.vmdk", "does not know")

    def test_the_content_file_of_a_snapshot_is_not_shown_as_a_disk(self):
        for kind in ("VMFSSPARSE", "SESPARSE"):
            self.delta(kind)
            self.refused("x-disk-000001.vmdk", "small text file beside it")

    def test_a_parent_that_changed_is_refused(self):
        self.delta(parent="0000abce")
        self.refused("disk-000001.vmdk", "not this differencing VMDK's parent",
                     "0000abcd", "0000abce")

    def test_a_missing_parent_is_refused_by_name(self):
        self.delta(hint="/vmfs/volumes/ds1/gone.vmdk")
        self.refused("disk-000001.vmdk", "gone.vmdk")

    def test_a_parent_is_not_looked_for_elsewhere(self):
        outside = os.path.join(self.dir, "other")
        os.mkdir(outside)
        for n in ("disk.vmdk", "disk-f001.vmdk", "disk-f002.vmdk"):
            os.rename(os.path.join(self.dir, n), os.path.join(outside, n))
        for hint in ("other/disk.vmdk", os.path.join(outside, "disk.vmdk")):
            self.delta(hint=hint)
            self.refused("disk-000001.vmdk", "not found")

    def test_a_loop_and_a_chain_without_end_are_refused(self):
        self.delta(name="a.vmdk", hint="b.vmdk", cid="1", parent="2")
        self.delta(name="b.vmdk", hint="a.vmdk", cid="2", parent="1")
        self.refused("a.vmdk", "already in the chain")

    def test_the_first_disk_says_that_later_changes_exist(self):
        self.delta()
        self.delta(name="disk-000002.vmdk", parent="22222222",
                   hint="disk-000001.vmdk", cid="3")
        notes = self.open("disk.vmdk").findings
        self.assertEqual(len(notes), 1)
        self.assertIn("another file: disk-000001.vmdk.", notes[0])
        self.assertIn("another file: disk-000002.vmdk.",
                      self.open("disk-000001.vmdk").findings[0])
        self.assertEqual(self.open("disk-000002.vmdk").findings, [])

    def test_virtualbox_names_a_parent_by_uuid_only(self):
        mine, base = str(uuid.uuid4()), str(uuid.uuid4())
        self.write("m/disk.vmdk", imagebuild_vmdk.text_descriptor(
            [(64, "FLAT", "flat", 0)], "monolithicFlat", cid="5",
            extra='ddb.uuid.image="%s"' % base))
        self.write("m/flat", self.two)
        self.write("m/Snapshots/ext", imagebuild_vmdk.build_cow(
            64, {2: b"Z" * 512}))
        self.write("m/Snapshots/{1}.vmdk", imagebuild_vmdk.text_descriptor(
            [(64, "SPARSE", "ext")], "monolithicSparse", cid="5",
            extra='ddb.uuid.image="%s"\nddb.uuid.parent="%s"' % (mine, base)))
        img = self.open("m/Snapshots/{1}.vmdk")
        self.reads(img, self.two[:1024] + b"Z" * 512 + self.two[1536:])
        self.assertEqual(img.info()["acquisition"]["parent found by"],
                         "its identifier, in the folder above this one")
        self.assertIn("Snapshots", self.open("m/disk.vmdk").findings[0])

    def test_a_part_opened_alone_says_so(self):
        raw = bytearray(imagebuild_vmdk.build_sparse())
        raw[28:44] = bytes(16)                       # no descriptor
        self.write("disk-s001.vmdk", raw)
        self.assertIn("one part of a disk",
                      self.open("disk-s001.vmdk").findings[0])

    def test_names_that_are_not_ascii(self):
        text = 'encoding="%s"\nRW 1 FLAT "d\u00e9j\u00e0.vmdk" 0\n'
        for name in ("UTF-8", "windows-1252"):
            got = vmdk.parse_descriptor(
                vmdk.descriptor_text((text % name).encode(name)))
            self.assertEqual(got["extents"][0]["file"], "d\u00e9j\u00e0.vmdk")

    def test_damaged_tables_are_reported_and_not_read_from_the_parent(self):
        self.delta()
        path = os.path.join(self.dir, "x-disk-000001.vmdk")
        with open(path, "r+b") as fh:
            fh.seek(4 * 512)
            fh.write(b"\xff\xff\xff\x7f")
        img = self.open("disk-000001.vmdk")
        self.assertEqual(img.read_at(1024, 512), bytes(512))
        self.assertIn("grain table is recorded where", img.findings[0])


class Vdi(Case):
    def setUp(self):
        super(Vdi, self).setUp()
        self.p = {n: pattern(BS, n) for n in range(3)}
        data, self.uid = imagebuild_vdi.build(5 * BS, self.p,
                                              modified=b"\x07" * 16)
        self.write("vm/disk.vdi", data)

    def child(self, name="vm/Snapshots/{1}.vdi", **kw):
        kw.setdefault("parent", self.uid)
        kw.setdefault("parent_modified", b"\x07" * 16)
        data, uid = imagebuild_vdi.build(
            5 * BS, {1: pattern(BS, 90), 4: pattern(BS, 91)}, zero=(2,),
            kind=imagebuild_vdi.DIFF, **kw)
        self.write(name, data)
        return uid

    want = property(lambda s: s.p[0] + pattern(BS, 90) + bytes(2 * BS)
                    + pattern(BS, 91))

    def test_a_snapshot_in_its_own_folder(self):
        self.child()
        img = self.open("vm/Snapshots/{1}.vdi")
        self.reads(img, self.want)
        self.assertEqual(img.findings, [])
        self.assertEqual(img.info()["segments"], ["{1}.vdi", "disk.vdi"])
        self.assertIn("{1}.vdi", self.open("vm/disk.vdi").findings[0])

    def test_two_deep(self):
        uid = self.child()
        data, _ = imagebuild_vdi.build(5 * BS, {3: pattern(BS, 7)},
                                       kind=imagebuild_vdi.DIFF, parent=uid)
        self.write("vm/Snapshots/{2}.vdi", data)
        img = self.open("vm/Snapshots/{2}.vdi")
        self.reads(img, self.want[:3 * BS] + pattern(BS, 7)
                   + self.want[4 * BS:])
        self.assertEqual(img.info()["acquisition"]["disks read through"], 2)

    def test_a_parent_written_to_since_is_reported(self):
        self.child(parent_modified=b"\x08" * 16)
        img = self.open("vm/Snapshots/{1}.vdi")
        self.assertIn("written to after", img.findings[0])

    def test_the_folder_above_is_used_only_from_one_called_snapshots(self):
        self.child("vm/copies/{1}.vdi")
        self.refused("vm/copies/{1}.vdi", "not found")


class Vhdx(Case):
    def setUp(self):
        super(Vhdx, self).setUp()
        self.p = {n: pattern(MIB, 11 * n) for n in range(3)}
        self.write("base.vhdx", imagebuild_vhdx.build(6 * MIB, self.p))
        self.locator = [
            ("parent_linkage", "{%s}" % imagebuild_vhdx.DATA_GUID),
            ("relative_path", ".\\base.vhdx"),
            ("absolute_win32_path", "C:\\VMs\\base.vhdx")]

    def child(self, **kw):
        kw.setdefault("locator", self.locator)
        mine = {0, 1, 9, 2047}
        part = pattern(MIB, 200)
        self.write("base_1.avhdx", imagebuild_vhdx.build_child(
            6 * MIB, {4: pattern(MIB, 77)}, {1: (part, mine)}, zero=(2,),
            **kw))
        block = bytearray(self.p[1])
        for s in mine:
            block[s * 512:(s + 1) * 512] = part[s * 512:(s + 1) * 512]
        return self.p[0] + bytes(block) + bytes(2 * MIB) \
            + pattern(MIB, 77) + bytes(MIB)

    def test_sectors_come_from_child_or_parent_by_bitmap(self):
        want = self.child()
        img = self.open("base_1.avhdx")
        self.reads(img, want)
        for at, n in ((MIB + 500, 1000), (MIB + 9 * 512 - 1, 514),
                      (2 * MIB - 513, 1030)):
            self.assertEqual(img.read_at(at, n), want[at:at + n])
        self.assertEqual(img.findings, [])
        self.assertIn("base_1.avhdx", self.open("base.vhdx").findings[0])

    def test_a_parent_that_changed_is_refused(self):
        self.locator[0] = ("parent_linkage", "{%s}" % uuid.uuid4())
        self.child()
        self.refused("base_1.avhdx", "not this differencing VHDX's parent")

    def test_the_second_linkage_is_accepted(self):
        self.locator[0] = ("parent_linkage", "{%s}" % uuid.uuid4())
        self.locator.append(("parent_linkage2",
                             "{%s}" % imagebuild_vhdx.DATA_GUID))
        self.reads(self.open_child(), self.child())

    def open_child(self):
        self.child()
        return self.open("base_1.avhdx")

    def test_a_missing_bitmap_is_reported(self):
        self.child(bitmap=False)
        img = self.open("base_1.avhdx")
        self.assertEqual(img.read_at(MIB, 512), self.p[1][:512])
        self.assertIn("is missing", img.findings[0])

    def test_another_kind_of_locator_is_refused(self):
        self.child(locator=[])
        self.refused("base_1.avhdx", "not found")


class Qcow2(Case):
    def setUp(self):
        super(Qcow2, self).setUp()
        self.raw = pattern(5 * BS + 100, 1)

    def child(self, name="top.qcow2", size=6 * BS, **kw):
        kw.setdefault("backing", b"/images/base.img")
        self.write(name, imagebuild_qcow2.build(
            size, {1: pattern(BS, 50), 2: "zero", 3: ("zero+", b"x" * BS),
                   4: ("z", pattern(BS, 51))}, version=3, **kw))
        return self.raw[:BS] + pattern(BS, 50) + bytes(2 * BS) \
            + pattern(BS, 51) + self.raw[5 * BS:].ljust(BS, b"\0")

    def test_over_a_raw_disk(self):
        self.write("base.img", self.raw)
        want = self.child(backing_format=b"raw")
        img = self.open("top.qcow2")
        self.reads(img, want)
        text = " ".join(img.findings)
        self.assertIn("found by its name", text)
        self.assertNotIn("does not say what format", text)

    def test_the_recorded_format_decides_how_the_backing_file_is_read(self):
        inner = imagebuild_qcow2.build(2 * BS, {0: b"q" * BS})
        self.write("base.img", inner)
        self.write("top.qcow2", imagebuild_qcow2.build(
            6 * BS, {}, version=3, backing=b"base.img",
            backing_format=b"raw"))
        self.assertEqual(self.open("top.qcow2").read_at(0, 512), inner[:512])
        self.write("top.qcow2", imagebuild_qcow2.build(
            6 * BS, {}, version=3, backing=b"base.img"))
        img = self.open("top.qcow2")
        self.assertEqual(img.read_at(0, 512), b"q" * 512)
        self.assertIn("does not say what format", " ".join(img.findings))

    def test_a_backing_file_of_another_format_than_recorded_is_refused(self):
        self.write("base.img", self.raw)
        self.child(backing_format=b"qcow2")
        self.refused("top.qcow2", "does not have the format")
        self.child(backing_format=b"luks")
        self.refused("top.qcow2", "luks")

    def test_a_zero_flag_in_a_version_2_disk_is_reported(self):
        self.write("base.img", self.raw)
        self.write("top.qcow2", imagebuild_qcow2.build(
            2 * BS, {0: ("zero+", b"x" * BS)}, version=2,
            backing=b"base.img"))
        img = self.open("top.qcow2")
        self.assertEqual(img.read_at(0, BS), bytes(BS))
        self.assertIn("may be damaged", " ".join(img.findings))

    def test_itself_as_backing_file(self):
        self.child(backing=b"top.qcow2")
        self.refused("top.qcow2", "already in the chain")


class Vhd(Case):
    def test_the_parent_in_the_folder_above_snapshots(self):
        base, uid = imagebuild_vhd.sparse(3 * BS, {0: (pattern(BS, 1), None)},
                                          block_size=BS)
        self.write("disk.vhd", base)
        child, _ = imagebuild_vhd.sparse(
            3 * BS, {1: (pattern(BS, 2), None)}, block_size=BS, parent=uid,
            parent_name="disk.vhd")
        self.write("Snapshots/{1}.vhd", child)
        self.reads(self.open("Snapshots/{1}.vhd"),
                   pattern(BS, 1) + pattern(BS, 2) + bytes(BS))
        self.assertIn("{1}.vhd", self.open("disk.vhd").findings[0])


if __name__ == "__main__":
    unittest.main()
