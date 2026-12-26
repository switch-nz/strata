"""Disks that are each encrypted, with one LVM volume group or one Btrfs volume
over all of them: what is listed as one after another is unlocked and locked."""

import json
import os
import shutil
import sys
import tempfile
import unittest
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_btrfs                                           # noqa: E402
import imagebuild_ext4                                            # noqa: E402
import imagebuild_luks                                            # noqa: E402
import test_btrfs_disks                                           # noqa: E402
import test_lvm_disks                                             # noqa: E402
import test_notes_api                                             # noqa: E402
import test_whole_volume_unlock as whole                          # noqa: E402
from engine import luks, raid                                     # noqa: E402
from test_notes_api import Client                                 # noqa: E402

SECRETS = ("first", "second", "third")


def setUpModule():
    test_notes_api._PORT.clear()


class Case(unittest.TestCase):
    """Images of whole encrypted disks, opened as one exhibit."""

    def start(self, disks):
        self.dir = tempfile.mkdtemp(prefix="strata-together-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.paths = []
        for i, data in enumerate(disks):
            self.paths.append(os.path.join(self.dir, "%d.raw" % (i + 1)))
            with open(self.paths[-1], "wb") as fh:
                fh.write(imagebuild_luks.build_luks1(SECRETS[i], data)[0])
        self.c = Client()
        self.c.call("GET", "/")
        found, = self.post("/api/raid/sets", {"paths": self.paths})["sets"]
        self.assertIn("encrypted", found["title"])
        self.definition = found["definition"]
        self.post("/api/raid/open", {
            "definition": self.definition, "examiner": "T",
            "case": os.path.join(self.dir, "case")})
        self.addCleanup(lambda: self.c.call("POST", "/api/case/close", {}))
        self.locked = self.layout()
        self.assertEqual([p["detected"] for p in self.locked],
                         ["LUKS"] * len(disks))
        self.at = [p["offset"] for p in self.locked]

    task = whole.WholeVolume.task
    layout = whole.WholeVolume.layout

    def post(self, path, body):
        status, r = self.c.call("POST", path, body)
        self.assertEqual(status, 200, r)
        return r

    def unlock(self, n):
        got = self.task("/api/unlock", {"part": self.at[n],
                                        "secret": SECRETS[n]})
        self.assertTrue(got["unlocked"], got)
        self.assertEqual(got["volumes"]["partitions"], self.layout())
        return self.layout()

    def lock(self, n):
        self.post("/api/lock", {"part": self.at[n]})
        return self.layout()

    def files(self, part):
        status, r = self.c.call("GET", "/api/dir?part=%d" % part["offset"])
        self.assertEqual(status, 200, r)
        return {e["name"]: e for e in r["entries"]}

    def as_stored(self, part, entry):
        """The bytes of a file, decrypted here from the places in the image
        that Strata gives for it."""
        _, st = self.c.call("GET", "/api/stat?part=%d&entry=%s" % (
            part["offset"], quote(json.dumps(entry))))
        img = raid.RaidImage(self.definition)
        self.addCleanup(img.close)
        out = b""
        for run in st["runs"]:
            if run.get("sparse"):
                out += bytes(run["length"])
                continue
            n = max(i for i, at in enumerate(self.at)
                    if at <= run["absolute"])
            disk = img.joined[n][1]
            v = luks.Luks(disk, disk.size)
            self.assertTrue(v.unlock(SECRETS[n])["unlocked"])
            out += v.read(run["absolute"] - self.at[n] - v.payload_offset,
                          run.get("used") or run["length"])
        return out


class Lvm(Case):

    def test_a_volume_over_two_encrypted_disks(self):
        self.start(test_lvm_disks.disks())
        one = self.unlock(1)
        kinds = {p["slot"]: p["type"] for p in one}
        self.assertEqual(kinds["vg/near"], "Logical volume")
        self.assertEqual(kinds["vg/data"], "LVM space")     # a part of it
        self.assertIn("unlock them as well", one[1]["note"])

        both = self.unlock(0)
        self.assertEqual(len({p["offset"] for p in both}), len(both))
        shown = {p["slot"]: p for p in both}
        self.assertEqual([p["slot"] for p in both].count("vg/near"), 1)
        data = shown["vg/data"]
        self.assertEqual(data["detected"], "ext4")
        self.assertEqual(data["across"], self.at)
        self.assertNotIn("not in this image", both[0]["note"])
        files = self.files(data)
        name, e = max(((n, e) for n, e in files.items() if not e["is_dir"]
                       and e["size"]), key=lambda x: x[1]["size"])
        want = imagebuild_ext4.build_ext4()
        got = self.as_stored(data, e)[:e["size"]]
        self.assertEqual(len(got), e["size"])
        self.assertIn(got[:1024], bytes(want))

        # Without one of them it is as it was with the other alone.
        self.assertEqual(self.lock(0), one)
        self.assertEqual(self.lock(1), self.locked)

    def test_the_index_reads_it_once(self):
        self.start(test_lvm_disks.disks())
        self.unlock(0)
        both = self.unlock(1)
        data = next(p for p in both if p["slot"] == "vg/data")
        done = self.task("/api/search/index", {"full": True})
        self.assertEqual([f["offset"] for f in done["filesystems"]],
                         [data["offset"]])


class Btrfs(Case):

    def check(self, part):
        files = self.files(part)
        for name, key in test_btrfs_disks.FILES.items():
            self.assertEqual(files[name]["size"],
                             len(imagebuild_btrfs.CONTENT[key]), name)
        want = imagebuild_btrfs.CONTENT["plain"]
        self.assertEqual(self.as_stored(part, files["plain.bin"])[
            :len(want)], want)

    def test_a_volume_over_three_encrypted_disks(self):
        self.start(imagebuild_btrfs.build(spread=(3, 0x80)))
        one = self.unlock(0)
        self.assertEqual(len(one), 3)
        self.assertIn("device 1 of a Btrfs volume that is spread over 3",
                      one[0]["note"])
        two = self.unlock(2)                    # parity stands in for one
        made, = [p for p in two if p.get("across")]
        self.assertIn("device that is not here", made["note"])
        self.check(made)
        three = self.unlock(1)
        made, = [p for p in three if p.get("across")]
        self.assertNotIn("device that is not here", made["note"])
        self.assertEqual([bool(p.get("container")) for p in three
                          if not p.get("across")], [True] * 3)
        self.check(made)
        done = self.task("/api/search/index", {"full": True})
        self.assertEqual([f["offset"] for f in done["filesystems"]],
                         [made["offset"]])
        self.assertEqual(self.lock(1), two)
        self.assertEqual(self.lock(2), one)
        self.assertEqual(self.lock(0), self.locked)


if __name__ == "__main__":
    unittest.main()
