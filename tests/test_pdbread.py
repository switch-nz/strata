"""The PDB reader (engine/pdbread.py) and the kernel layout table built on
it (engine/kernelsyms.py), on PDB files built from scratch."""

import json
import os
import random
import shutil
import struct
import sys
import tempfile
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import kernelsyms, pdbread, server  # noqa: E402
import imagebuild_memory as membuild  # noqa: E402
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

    def test_one_name_two_layouts(self):
        pdb = pdbread.read(build.kernel_pdb(duplicate=True)[0])
        self.assertEqual(pdb.struct("_EX_FAST_REF")["definitions"], 2)
        self.assertEqual([d["size"] for d in pdb.definitions("_EX_FAST_REF")],
                         [8, 16])
        self.assertEqual(self.pdb.struct("_EX_FAST_REF")["definitions"], 1)
        layout = kernelsyms.layout_from_pdb(pdb, "ntkrnlmp.pdb")
        self.assertNotIn("_EX_FAST_REF", layout["types"])
        self.assertEqual(layout["ambiguous"], ["_EX_FAST_REF"])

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

    def test_stream_bigger_than_the_file_is_refused(self):
        """A stream that repeats blocks could otherwise ask for far more
        memory than the file's size."""
        raw = bytearray(self.data)
        bs = struct.unpack_from("<I", raw, 32)[0]
        directory_map = struct.unpack_from("<I", raw, 52)[0] * bs
        directory = struct.unpack_from("<I", raw, directory_map)[0] * bs
        struct.pack_into("<I", raw, directory + 8, len(raw) + 1)
        with self.assertRaises(pdbread.PdbError) as cm:
            pdbread.read(bytes(raw))
        self.assertIn("more than the file holds", str(cm.exception))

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
        self.assertEqual(layout["ambiguous"], [])
        json.dumps(layout)

    def test_32_bit_decorated_names(self):
        data, expected = build.kernel_pdb(pointer=4, decorated=True)
        self.assertIn("_PsActiveProcessHead", pdbread.read(data).symbols())
        layout = kernelsyms.layout_from_pdb(pdbread.read(data),
                                            "ntoskrnl.pdb")
        self.assertEqual(layout["pointer_size"], 4)
        self.assertEqual(layout["symbols"]["PsActiveProcessHead"],
                         expected["symbols"]["_PsActiveProcessHead"])
        plain = kernelsyms.undecorated({
            "_KeBugCheckEx@4": 1, "Foo": 2, "_Foo": 3, "?x@@YAXXZ": 4,
            "__real@41612a8800000000": 5, "\x7fCI_NULL_THUNK_DATA": 6})
        self.assertEqual(plain, {"KeBugCheckEx": 1, "Foo": 2,
                                 "?x@@YAXXZ": 4,
                                 "__real@41612a8800000000": 5,
                                 "CI_NULL_THUNK_DATA": 6})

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

    def test_shipped_offsets_match_the_published_ones(self):
        """Two builds whose _EPROCESS offsets are widely published (Windows
        XP SP2 and Windows 10 2004): an anchor outside both the PDB reader
        and the tool it is compared with."""
        known = {
            "ntoskrnl.pdb/32962337F0F646388B39535CD8DD70E82":
                (4, {"UniqueProcessId": 0x84, "ActiveProcessLinks": 0x88,
                     "ImageFileName": 0x174, "Peb": 0x1B0}),
            "ntkrnlmp.pdb/167FE94B5641C005AC3036212A01F8DC1":
                (8, {"UniqueProcessId": 0x440, "ActiveProcessLinks": 0x448,
                     "ImageFileName": 0x5A8, "Peb": 0x550}),
        }
        for key, (ptr, offsets) in known.items():
            layout = kernelsyms.shipped(key)
            self.assertIsNotNone(layout, key)
            self.assertEqual(layout["pointer_size"], ptr)
            fields = layout["types"]["_EPROCESS"]["fields"]
            for name, offset in offsets.items():
                self.assertEqual(fields[name]["offset"], offset,
                                 (key, name))


class _Handler(object):
    def __init__(self, session):
        self._sess = session
        self.sent = None

    def _session(self):
        return self._sess

    def _send(self, code, body, ctype="application/json"):
        self.sent = (code, body)


class ServerTests(unittest.TestCase):
    """A Windows-like memory image whose kernel build is not in Strata's
    table: the inspector says so, a PDB of another build is refused, and
    the exact build's PDB is accepted and logged in the case."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        paged, _, _ = membuild.windows_like("x64")
        self.path = os.path.join(self.tmp, "mem.lime")
        membuild.write_lime(self.path, bytes(paged.mem),
                            [(0, len(paged.mem))])
        self.s = server.Session()
        self.s.open(self.path, case_path=os.path.join(self.tmp, "c.strata"))
        self.addCleanup(self._close)
        # windows_like's kernel: GUID 00112233-4455-6677-8899-AABBCCDDEEFF
        # as stored, age 7.
        self.guid = uuid.UUID(bytes_le=bytes.fromhex(
            "00112233445566778899AABBCCDDEEFF"))

    def _close(self):
        for name in ("close_case", "close_all"):
            fn = getattr(self.s, name, None)
            if fn is not None:
                try:
                    fn()
                except Exception:
                    pass
                break

    def post(self, path, body):
        fh = _Handler(self.s)
        server.Handler._api_post(fh, path, body)
        return fh.sent

    def identify(self):
        code, body = self.post("/api/memory/identify", {})
        self.assertEqual(code, 200, body)
        tid = body.get("task") or body.get("id")
        deadline = time.time() + 60
        while time.time() < deadline:
            t = self.s.tasks[tid]
            if t["state"] not in ("running", "queued"):
                return t["result"]
            time.sleep(0.05)
        self.fail("identify did not finish")

    def pdb_file(self, guid, age):
        data, _ = build.kernel_pdb(guid=guid, age=age)
        path = os.path.join(self.tmp, "%s-%d.pdb" % (guid.hex, age))
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_examiner_pdb(self):
        r = self.identify()
        self.assertEqual(r["kernel"]["age"], 7)
        self.assertEqual(r["layout"], {"available": False, "error": None})
        code, body = self.post("/api/memory/pdb",
                               {"path": self.pdb_file(self.guid, 6)})
        self.assertEqual(code, 400)
        self.assertIn("not the kernel in this image", body["error"])
        for bad in (os.path.join(self.tmp, "none"), self.tmp):
            code, body = self.post("/api/memory/pdb", {"path": bad})
            self.assertEqual(code, 400)
            self.assertIn("not a file", body["error"])
        path = self.pdb_file(self.guid, 7)
        code, body = self.post("/api/memory/pdb", {"path": path})
        self.assertEqual(code, 200, body)
        self.assertTrue(body["layout"]["available"])
        self.assertEqual(body["layout"]["source"], "examiner-supplied PDB")
        self.assertEqual(body["layout"]["file"], path)
        self.assertEqual(self.identify()["layout"]["file"], path)
        logged = [a for a in self.s.case.audit() if
                  "memory.pdb" in json.dumps(a)]
        self.assertTrue(logged)

    def test_examiner_pdb_is_kept_in_the_case(self):
        self.identify()
        path = self.pdb_file(self.guid, 7)
        code, body = self.post("/api/memory/pdb", {"path": path})
        self.assertEqual(code, 200, body)
        os.remove(path)     # reopening must not need the PDB again
        case_path = self.s.case.path
        self._close()
        self.s = server.Session()
        self.s.open(self.path, case_path=case_path)
        r = self.identify()
        self.assertTrue(r["layout"]["available"])
        self.assertEqual(r["layout"]["source"], "examiner-supplied PDB")
        self.assertEqual(r["layout"]["file"], path)

    def test_kept_layout_is_only_used_for_its_own_build(self):
        # A damaged or foreign entry in the case is ignored, never used.
        case = self.s.case
        key = self.identify()["kernel"]["symbol_key"]
        case._set(case._LAYOUT_KEY + key, "{not json")
        self.assertIsNone(case.memory_layout(key))
        case._set(case._LAYOUT_KEY + key, json.dumps(
            {"layout": {"key": "other.pdb/0", "types": {}}}))
        self.assertIsNone(case.memory_layout(key))

    def test_pdb_before_identification_is_refused(self):
        code, body = self.post("/api/memory/pdb",
                               {"path": self.pdb_file(self.guid, 7)})
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()
