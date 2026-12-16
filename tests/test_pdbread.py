"""The PDB reader (engine/pdbread.py) and the kernel layout table built on
it (engine/kernelsyms.py), on PDB files built from scratch."""

import json
import os
import random
import shutil
import sys
import tempfile
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import kernelsyms, pdbread  # noqa: E402
import imagebuild_pdb as build  # noqa: E402


KEY = "ntkrnlmp.pdb/%s1" % build.guid_text()


def kernel(guid=build.GUID, age=1, name="ntkrnlmp.pdb"):
    g = build.guid_text(guid)
    return {"pdb": name, "guid": g, "age": age,
            "symbol_key": "%s/%s%X" % (name, g, age)}


class PdbReaderTests(unittest.TestCase):

    def setUp(self):
        self.data, self.expected = build.kernel_pdb()
        self.pdb = pdbread.read(self.data)

    def test_identity_is_the_symbol_server_key(self):
        self.assertEqual(self.pdb.guid, build.guid_text())
        self.assertEqual(self.pdb.dbi_age, 1)
        self.assertEqual(self.pdb.key("NTKRNLMP.PDB"), KEY)

    def test_structure_fields_and_sizes(self):
        ep = self.pdb.struct("_EPROCESS")
        self.assertEqual(ep["size"], 0x850)
        self.assertFalse(ep["union"])
        f = ep["fields"]
        self.assertEqual(f["Pcb"], {"offset": 0, "type": "_KPROCESS",
                                    "size": 0x438})
        self.assertEqual(f["UniqueProcessId"]["offset"], 0x440)
        self.assertEqual(f["UniqueProcessId"]["type"], "pointer")
        self.assertEqual(f["ActiveProcessLinks"]["type"], "_LIST_ENTRY")
        self.assertEqual(f["ActiveProcessLinks"]["size"], 16)
        # A large offset is stored as a numeric leaf of its own kind.
        self.assertEqual(f["CreateTime"]["offset"], 0x80000)
        # A pointer whose size bits are clear (older compilers) is sized
        # by its kind.
        self.assertEqual(
            self.pdb.struct("_UNICODE_STRING")["fields"]["Buffer"]["size"], 8)
        # Nested types and static members are not fields.
        self.assertNotIn("Nested", f)
        self.assertNotIn("Static", f)

    def test_continued_field_list(self):
        f = self.pdb.struct("_EPROCESS")["fields"]
        self.assertEqual(f["ImageFileName"],
                         {"offset": 0x5A8, "size": 15,
                          "type": "array[15] of unsigned char"})
        self.assertEqual(f["Token"]["type"], "_EX_FAST_REF")
        self.assertEqual(f["State"]["type"], "enum _STATE")
        self.assertEqual(f["Peb"]["type"], "pointer")     # through const

    def test_bitfield(self):
        f = self.pdb.struct("_EPROCESS")["fields"]["BreakOnTermination"]
        self.assertEqual(f["offset"], 0x464)
        self.assertEqual(f["bits"], [3, 2])
        self.assertEqual(f["size"], 4)

    def test_forward_reference_resolves_to_the_definition(self):
        le = self.pdb.struct("_LIST_ENTRY")
        self.assertEqual(le["size"], 16)
        self.assertEqual(le["fields"]["Blink"]["offset"], 8)
        self.assertIn("_LIST_ENTRY", self.pdb.type_names())

    def test_union(self):
        u = self.pdb.struct("_EX_FAST_REF")
        self.assertTrue(u["union"])
        self.assertEqual(u["fields"]["Object"]["offset"], 0)

    def test_missing_structure(self):
        self.assertIsNone(self.pdb.struct("_NOT_THERE"))

    def test_public_symbols_are_image_relative(self):
        self.assertEqual(self.pdb.symbols(), self.expected["symbols"])

    def test_rearranged_kernel_symbols_go_through_the_map(self):
        data, expected = build.kernel_pdb(omap=True)
        got = pdbread.read(data).symbols()
        self.assertEqual(got, expected["symbols"])
        self.assertEqual(got["PsActiveProcessHead"], 0x21C3E0)
        self.assertNotIn("PsLoadedModuleList", got)    # dropped

    def test_32_bit_pointers_and_other_block_size(self):
        data, _ = build.kernel_pdb(pointer=4, block_size=4096)
        pdb = pdbread.read(data)
        self.assertEqual(pdb.struct("_LIST_ENTRY")["size"], 8)
        self.assertEqual(
            pdb.struct("_UNICODE_STRING")["fields"]["Buffer"]["size"], 4)

    def test_not_a_pdb(self):
        with self.assertRaises(pdbread.PdbError):
            pdbread.read(b"MZ" + b"\0" * 4096)

    def test_truncated_is_refused(self):
        with self.assertRaises(pdbread.PdbError) as ctx:
            pdbread.read(self.data[:len(self.data) // 3])
        self.assertTrue(ctx.exception.message)

    def test_damage_only_ever_raises_pdb_error(self):
        rng = random.Random(64)
        for _ in range(300):
            data = bytearray(self.data)
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(32, len(data))] = rng.randrange(256)
            cut = rng.choice([len(data), rng.randrange(64, len(data))])
            try:
                pdb = pdbread.read(bytes(data[:cut]))
                pdb.struct("_EPROCESS")
                pdb.struct("_LIST_ENTRY")
                pdb.symbols()
                pdb.dbi_age
            except pdbread.PdbError:
                pass


class KernelTableTests(unittest.TestCase):

    def setUp(self):
        self.data, self.expected = build.kernel_pdb()
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "ntkrnlmp.pdb")
        with open(self.path, "wb") as fh:
            fh.write(self.data)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_layout_keeps_only_listed_fields(self):
        layout = kernelsyms.layout_from_pdb(pdbread.read(self.data),
                                            "ntkrnlmp.pdb")
        self.assertEqual(layout["key"], KEY)
        self.assertEqual(layout["pointer_size"], 8)
        ep = layout["types"]["_EPROCESS"]
        self.assertEqual(ep["size"], 0x850)
        self.assertIn("ActiveProcessLinks", ep["fields"])
        self.assertNotIn("State", ep["fields"])       # not in the list
        self.assertEqual(layout["symbols"]["PsActiveProcessHead"],
                         self.expected["symbols"]["PsActiveProcessHead"])
        self.assertNotIn("KiSystemStartup", layout["symbols"])
        json.dumps(layout)

    def test_32_bit_decorated_names(self):
        data, expected = build.kernel_pdb(pointer=4, decorated=True)
        self.assertIn("_PsActiveProcessHead", pdbread.read(data).symbols())
        layout = kernelsyms.layout_from_pdb(pdbread.read(data),
                                            "ntoskrnl.pdb")
        self.assertEqual(layout["pointer_size"], 4)
        self.assertEqual(layout["symbols"]["PsActiveProcessHead"],
                         expected["symbols"]["_PsActiveProcessHead"])
        plain = kernelsyms.undecorated({"_KeBugCheckEx@4": 1, "Foo": 2,
                                        "_Foo": 3, "?x@@YAXXZ": 4})
        self.assertEqual(plain, {"KeBugCheckEx": 1, "Foo": 2,
                                 "?x@@YAXXZ": 4})

    def test_examiner_pdb_for_the_right_build(self):
        layout = kernelsyms.from_examiner_pdb(self.path, kernel())
        self.assertEqual(layout["source"], "examiner-supplied PDB")
        self.assertEqual(layout["key"], KEY)

    def test_examiner_pdb_for_another_build_is_refused(self):
        other = uuid.UUID("00000000-0000-0000-0000-000000000001")
        for k in (kernel(guid=other), kernel(age=2)):
            with self.assertRaises(kernelsyms.KernelTableError) as ctx:
                kernelsyms.from_examiner_pdb(self.path, k)
            self.assertIn("not the kernel in this image",
                          ctx.exception.message)
            self.assertIn(k["symbol_key"], ctx.exception.advice)

    def test_stripped_pdb_is_refused(self):
        data, _ = build.kernel_pdb(with_types=False)
        with open(self.path, "wb") as fh:
            fh.write(data)
        with self.assertRaises(kernelsyms.KernelTableError) as ctx:
            kernelsyms.from_examiner_pdb(self.path, kernel())
        self.assertIn("stripped", ctx.exception.message)

    def test_damaged_examiner_pdb_is_refused_with_a_reason(self):
        with open(self.path, "wb") as fh:
            fh.write(self.data[:700])
        with self.assertRaises(kernelsyms.KernelTableError):
            kernelsyms.from_examiner_pdb(self.path, kernel())

    def test_shipped_table_lookup_is_exact(self):
        layout = kernelsyms.layout_from_pdb(pdbread.read(self.data),
                                            "ntkrnlmp.pdb")
        saved = kernelsyms.TABLE_DIR
        kernelsyms.TABLE_DIR = self.tmp
        try:
            with open(os.path.join(self.tmp, kernelsyms.file_name(KEY)),
                      "w") as fh:
                json.dump(layout, fh)
            self.assertEqual(kernelsyms.lookup(kernel())["source"],
                             "shipped with Strata")
            self.assertIsNone(kernelsyms.lookup(kernel(age=2)))
            self.assertIsNone(kernelsyms.lookup(None))
            self.assertEqual(kernelsyms.shipped_keys(),
                             [kernelsyms.file_name(KEY)[:-5]])
        finally:
            kernelsyms.TABLE_DIR = saved

    def test_every_shipped_layout_is_named_for_its_build(self):
        for name in kernelsyms.shipped_keys():
            with open(os.path.join(kernelsyms.TABLE_DIR, name + ".json"),
                      encoding="utf-8") as fh:
                layout = json.load(fh)
            self.assertEqual(kernelsyms.file_name(layout["key"]),
                             name + ".json")
            self.assertIn("_EPROCESS", layout["types"])
            self.assertIn("PsActiveProcessHead", layout["symbols"])


if __name__ == "__main__":
    unittest.main()
