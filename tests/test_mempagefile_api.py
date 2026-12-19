"""The page file, chosen from another exhibit of the same case, through
the real HTTP server: the case offers it, the examiner picks it with a
number, the choice is in the case's log, and an empty choice stops it."""

import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_memory as build  # noqa: E402
from engine import server  # noqa: E402
from test_notes_api import Client  # noqa: E402

PAGE = 0x1000

LAYOUT = {"source": "test", "key": "ntoskrnl.pdb/test", "types": {
    "_MMPTE_SOFTWARE": {"fields": {
        "Valid": {"bits": [0, 1], "offset": 0},
        "PageFileLow": {"bits": [1, 4], "offset": 0},
        "Protection": {"bits": [5, 5], "offset": 0},
        "Prototype": {"bits": [10, 1], "offset": 0},
        "Transition": {"bits": [11, 1], "offset": 0},
        "PageFileHigh": {"bits": [12, 20], "offset": 0}}}}}


class PageFileApi(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-pagefile-api-")
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self.c = Client()
        self.c.call("GET", "/")

    def task(self, r):
        tid = r["task"] if "task" in r else r["id"]
        for _ in range(600):
            status, t = self.c.call("GET", "/api/task?id=" + tid)
            self.assertEqual(status, 200, t)
            if t["state"] != "running":
                self.assertEqual(t["state"], "done", t)
                return t["result"]
            time.sleep(0.05)
        self.fail("task did not finish")

    def test_pick_page_file_from_case(self):
        p, _, _ = build.windows_like("x86")
        p.unmapped(0x30000, 5 << 12 | 0x80)            # page 5 of file 0
        mem_path = os.path.join(self.dir, "ram.lime")
        build.write_lime(mem_path, bytes(p.mem), [(0, len(p.mem))])
        pf_path = os.path.join(self.dir, "pagefile.sys")
        with open(pf_path, "wb") as fh:
            fh.write(os.urandom(8 * PAGE))
        status, r = self.c.call("POST", "/api/case/new", {
            "path": os.path.join(self.dir, "case"), "name": "pf",
            "examiner": "Alice"})
        self.assertEqual(status, 200, r)
        with mock.patch.object(server.kernelsyms_mod, "lookup",
                               return_value=LAYOUT):
            status, r = self.c.call("POST", "/api/open", {"path": mem_path})
            self.assertEqual(status, 200, r)
            # Nothing else in the case yet.
            status, r = self.c.call("POST", "/api/memory/pagefile", {})
            self.assertEqual(status, 200, r)
            got = self.task(r)
            self.assertEqual(got["candidates"], [])
            self.assertIsNone(got["unavailable"])
            status, r = self.c.call("POST", "/api/open",
                                    {"path": pf_path, "add": True})
            self.assertEqual(status, 200, r)
            status, ev = self.c.call("GET", "/api/evidence")
            self.assertEqual(status, 200, ev)
            items = ev.get("items", ev) if isinstance(ev, dict) else ev
            mem = [i for i in items if i["path"] == mem_path][0]
            status, r = self.c.call("POST", "/api/evidence/select",
                                    {"evidence_id": mem["evidence_id"]
                                     if "evidence_id" in mem else mem["id"]})
            self.assertEqual(status, 200, r)
            status, r = self.c.call("POST", "/api/memory/pagefile", {})
            got = self.task(r)
            self.assertEqual(len(got["candidates"]), 1, got)
            cand = got["candidates"][0]
            self.assertIsNone(cand["part"])
            self.assertEqual(cand["size"], 8 * PAGE)
            # A number out of range, or a file the case does not offer.
            for use in ([dict(evidence_id=cand["evidence_id"], part=None,
                              number=16)],
                        [dict(evidence_id=999, part=None, number=0)]):
                status, r = self.c.call("POST", "/api/memory/pagefile",
                                        {"use": use})
                self.assertIn("error", self.task(r))
            status, r = self.c.call("POST", "/api/memory/pagefile", {
                "use": [dict(evidence_id=cand["evidence_id"], part=None,
                             number=0)]})
            got = self.task(r)
            self.assertNotIn("error", got)
            self.assertEqual([u["number"] for u in got["used"]], [0])
            # The memory image this client's session holds now reads
            # page 5 from that file.
            pf = [rec["session"].current.image.strata_pagefiles
                  for rec in list(server.REGISTRY._sessions.values())
                  if rec["session"].current is not None
                  and rec["session"].current.path == mem_path and getattr(
                      rec["session"].current.image, "strata_pagefiles",
                      None)][0]
            with open(pf_path, "rb") as fh:
                fh.seek(5 * PAGE)
                self.assertEqual(pf.read(0, 5 * PAGE, 16), fh.read(16))
            status, audit = self.c.call("GET", "/api/audit")
            self.assertIn("memory.pagefile", str(audit))
            status, r = self.c.call("POST", "/api/memory/pagefile",
                                    {"use": []})
            self.assertEqual(self.task(r)["used"], [])

    def test_page_file_inside_aff4_memory_image(self):
        import imagebuild_aff4 as abuild
        p, _, _ = build.windows_like("x86")
        p.unmapped(0x30000, 5 << 12 | 0x80)            # page 5 of file 0
        pf_data = os.urandom(8 * PAGE)
        mem_path = os.path.join(self.dir, "ram.aff4")
        with open(mem_path, "wb") as fh:
            fh.write(abuild.build_pmem_memory(
                [(0, bytes(p.mem))],
                pagefiles=[(0, "C%3A/pagefile.sys", pf_data)],
                chunk_size=0x8000, chunks_per_segment=64))
        status, r = self.c.call("POST", "/api/case/new", {
            "path": os.path.join(self.dir, "case"), "name": "pf",
            "examiner": "Alice"})
        self.assertEqual(status, 200, r)
        with mock.patch.object(server.kernelsyms_mod, "lookup",
                               return_value=LAYOUT):
            status, r = self.c.call("POST", "/api/open", {"path": mem_path})
            self.assertEqual(status, 200, r)
            status, r = self.c.call("POST", "/api/memory/pagefile", {})
            got = self.task(r)
            self.assertEqual(len(got["candidates"]), 1, got)
            cand = got["candidates"][0]
            self.assertEqual(cand["path"], "C:/pagefile.sys")
            self.assertEqual(cand["number"], 0)
            self.assertEqual(cand["size"], 8 * PAGE)
            self.assertTrue(cand["part"].startswith("aff4:aff4://"))
            status, r = self.c.call("POST", "/api/memory/pagefile", {
                "use": [dict(evidence_id=cand["evidence_id"],
                             part=cand["part"], number=0)]})
            got = self.task(r)
            self.assertNotIn("error", got)
            pf = [rec["session"].current.image.strata_pagefiles
                  for rec in list(server.REGISTRY._sessions.values())
                  if rec["session"].current is not None
                  and rec["session"].current.path == mem_path and getattr(
                      rec["session"].current.image, "strata_pagefiles",
                      None)][0]
            self.assertEqual(pf.read(0, 5 * PAGE, 16),
                             pf_data[5 * PAGE:5 * PAGE + 16])


if __name__ == "__main__":
    unittest.main()
