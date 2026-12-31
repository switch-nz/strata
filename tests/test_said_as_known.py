"""Messages that say no more than what was looked at: a name that is left of
a hive, a Windows volume in an AD1, and whose space a carved file is in."""

import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import test_index_api                                            # noqa: E402
from engine import carve, regreport, server                      # noqa: E402


class WhyNoHive(unittest.TestCase):

    def test_only_a_valid_header_is_damage(self):
        for data, cause in ((None, "not_read"), (b"", "empty"),
                            (b"\0" * 4096, "empty"),
                            (b"MZ" + b"\1" * 4096, "not_a_hive"),
                            (b"regf\1\0\0\0\2\0\0\0", "mid_write"),
                            (b"regf\1\0\0\0\1\0\0\0" + b"\1" * 64, "damaged"),
                            (b"regf", "damaged")):
            got = regreport.report(None, "SYSTEM", data=data)
            self.assertEqual(got["cause"], cause)
            self.assertEqual(got["empty"], cause == "empty")

    def test_the_reason_it_was_not_read_is_kept(self):
        got = regreport.report(None, "SYSTEM", error="Only the name is left.")
        self.assertEqual(got["why"], "Only the name is left.")
        self.assertIn("Only the name is left.", got["note"])


class Volumes(test_index_api.Api):

    def task(self, path, **body):
        import time
        code, t = self.call(path, body)
        self.assertEqual(code, 200, t)
        for _ in range(600):
            t = self.call("task?id=" + t["id"])[1]
            if t["state"] != "running":
                break
            time.sleep(0.05)
        self.assertEqual(t["state"], "done", t)
        return t["result"]

    def used(self):
        """The first file of the volume: where it is in the image."""
        s = server.SESSION
        p = next(p for p in s.current.volumes["partitions"]
                 if p.get("allocated"))
        return p, p["offset"] + min(s.fs(p["offset"]).allocated_extents())[0]

    def test_an_unread_hive_is_not_damage(self):
        server.SESSION.reg_report = [
            dict(regreport.report(None, "/a/system", error="Only a name."),
                 deleted=True, size=0),
            dict(regreport.report(None, "/b/system", data=b"regf" * 9),
                 deleted=False, size=36)]
        got = next(f for f in self.call("triage")[1]["findings"]
                   if f["kind"] == "registry")
        self.assertIn("across 0 hives", got["title"])
        self.assertIn("1 hive has a valid header", got["detail"])
        self.assertIn("1 file named like a hive", got["detail"])
        self.assertEqual([(i["hive"], i["section"], i["note"])
                          for i in got["items"]][1],
                         ("/a/system", "not read", "Only a name."))

    def test_windows_artifacts_are_offered_on_what_windows_writes_to(self):
        def why(kind):
            for p in server.SESSION.current.volumes["partitions"]:
                if p.get("detected"):
                    p["detected"] = kind
            return {r["id"]: r.get("unavailable_because")
                    for r in self.call("artifacts")[1]["artifacts"]}
        for kind in ("NTFS", "FAT32", "exFAT", "AD1", "Logical"):
            self.assertIsNone(why(kind)["prefetch"], kind)
        self.assertIn("Windows writes to", why("ext4")["prefetch"])
        self.assertIn("copied files", why("AD1")["usn"])
        self.assertEqual(why("FAT32")["usn"], "No NTFS volume on this image.")

    def test_a_whole_image_leaves_out_existing_files(self):
        part, at = self.used()
        end = part["offset"] + part["size"]
        hits = [{"offset": at, "length": 9}, {"offset": end - 512},
                {"offset": 0}]
        asked = []

        def fake(src, exclude=None, **kw):
            asked.append(carve._merge(exclude))
            return [dict(h) for h in hits]
        with mock.patch.object(carve, "carve", fake):
            got = self.task("carve", part=None)
            free = self.task("carve", part=None, unallocated_only=False)
            one = self.task("carve", part=part["offset"])
            with mock.patch.object(type(server.SESSION.fs(part["offset"])),
                                   "allocated_extents", side_effect=OSError):
                lost = self.task("carve", part=None)
        self.assertTrue(carve._excluded(at, asked[0]))
        self.assertEqual([h["space"] for h in got["hits"]],
                         ["used", "unused", "outside"])
        self.assertEqual(asked[1], [])
        self.assertEqual(free["space"], got["space"])
        self.assertTrue(carve._excluded(at - part["offset"], asked[2]))
        self.assertEqual(one["hits"][2]["space"], "unused")
        self.assertEqual([h["space"] for h in lost["hits"]],
                         ["unknown", "unknown", "outside"])
        self.assertEqual(lost["volumes_not_checked"], [part["slot"]])


if __name__ == "__main__":
    unittest.main()
