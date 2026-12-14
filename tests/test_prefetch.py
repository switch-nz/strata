"""Prefetch files (engine.prefetch): the run count, last-run times, files and
volumes of each format version are read from where that version keeps them.

The layouts were checked against libscca on Eric Zimmerman's published test
files (tests/crosscheck.py --artefacts prefetch); before that, every version
but Windows 8's read the run count from the wrong place, Vista and 7 showed
a second run time made of unrelated bytes, and XP and 2003 listed no files
or volumes at all."""

import datetime
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import prefetch                                      # noqa: E402

# version -> (offset of the metrics array, i.e. where the file information
# section ends; offset of the first last-run time; how many; run count
# offset; size of a volume entry)
LAYOUTS = {
    17: (0x98, 0x78, 1, 0x90, 40),
    23: (0xF0, 0x80, 1, 0x98, 104),
    26: (0x130, 0x80, 8, 0xD0, 104),
    30: (0x130, 0x80, 8, 0xD0, 96),
}


def ft(year, month, day, hour=0):
    d = datetime.datetime(year, month, day, hour) - datetime.datetime(1601, 1, 1)
    return (d.days * 86400 + d.seconds) * 10 ** 7


def build(version, run_count, times, files, volumes, metrics_at=None):
    """A prefetch file of `version`: its file information section, the
    file name strings and the volume entries, and nothing else."""
    m_at, t_at, n_times, rc_at, vsize = LAYOUTS[version]
    if metrics_at is not None:
        m_at = metrics_at
        rc_at = 0xC8 if metrics_at == 0x128 else rc_at
    names = "".join(f + "\x00" for f in files).encode("utf-16-le")
    fn_at = m_at
    vol_at = fn_at + len(names)
    devices = [v[0].encode("utf-16-le") + b"\x00\x00" for v in volumes]
    strings_at = len(volumes) * vsize
    vol_blob = bytearray()
    entries = bytearray()
    for (dev, created, serial), raw in zip(volumes, devices):
        e = bytearray(vsize)
        struct.pack_into("<IIQI", e, 0, strings_at + len(vol_blob),
                         len(dev), created, serial)
        entries += e
        vol_blob += raw
    vols = bytes(entries) + bytes(vol_blob)

    data = bytearray(vol_at + len(vols))
    struct.pack_into("<I", data, 0, version)
    data[4:8] = b"SCCA"
    struct.pack_into("<I", data, 12, len(data))
    name = "CALC.EXE".encode("utf-16-le")
    data[16:16 + len(name)] = name
    struct.pack_into("<I", data, 76, 0x77FDF17F)
    struct.pack_into("<I", data, 84, m_at)
    struct.pack_into("<II", data, 100, fn_at, len(names))
    struct.pack_into("<III", data, 108, vol_at, len(volumes), len(vols))
    for i, t in enumerate(times[:n_times]):
        struct.pack_into("<Q", data, t_at + 8 * i, t)
    # what lies past the times in each version: a stray FILETIME-sized
    # value, which a reader that takes too many run times would show
    stray = t_at + 8 * n_times
    if stray + 8 <= rc_at:
        struct.pack_into("<Q", data, stray, 4294967296)
    struct.pack_into("<I", data, rc_at, run_count)
    data[fn_at:fn_at + len(names)] = names
    data[vol_at:vol_at + len(vols)] = vols
    return bytes(data)


FILES = ["\\VOLUME{01}\\WINDOWS\\SYSTEM32\\NTDLL.DLL",
         "\\VOLUME{01}\\WINDOWS\\SYSTEM32\\CALC.EXE"]
VOLUMES = [("\\VOLUME{01}", ft(2015, 11, 17), 0x8C9F49EC),
           ("\\DEVICE\\HARDDISKVOLUME3", ft(2016, 1, 22), 0xE89C2E7F)]


class Versions(unittest.TestCase):

    def check(self, version, n_times, **kw):
        times = [ft(2016, 1, 11, h) for h in range(8, 0, -1)]
        r = prefetch.parse(build(version, 17, times, FILES, VOLUMES, **kw))
        self.assertEqual(r["version"], version)
        self.assertEqual(r["run_count"], 17)
        self.assertEqual(len(r["run_times"]), n_times)
        self.assertEqual(r["run_times"][0], "2016-01-11T08:00:00Z")
        self.assertEqual(r["last_run"], "2016-01-11T08:00:00Z")
        self.assertEqual(r["files"], FILES)
        self.assertEqual([v["device"] for v in r["volumes"]],
                         [v[0] for v in VOLUMES])
        self.assertEqual([v["serial"] for v in r["volumes"]],
                         ["8C9F49EC", "E89C2E7F"])
        self.assertEqual(r["volumes"][1]["created"], "2016-01-22T00:00:00Z")
        self.assertEqual(r["findings"], [])
        return r

    def test_windows_xp_and_2003(self):
        self.check(17, 1)

    def test_windows_vista_and_7_keep_one_run_time(self):
        self.check(23, 1)

    def test_windows_8(self):
        self.check(26, 8)

    def test_windows_10(self):
        self.check(30, 8)

    def test_windows_10_with_the_shorter_information_section(self):
        r = self.check(30, 8, metrics_at=0x128)
        self.assertEqual(r["run_count_offset"], "0xC8")

    def test_an_unknown_version_is_said_so(self):
        data = bytearray(build(23, 1, [ft(2016, 1, 1)], FILES, VOLUMES))
        struct.pack_into("<I", data, 0, 99)
        r = prefetch.parse(bytes(data))
        self.assertNotIn("run_count", r)
        self.assertIn("Unrecognised prefetch version 99", r["findings"][0])

    def test_a_file_cut_short_says_so(self):
        data = build(23, 1, [ft(2016, 1, 1)], FILES, VOLUMES)[:0x90]
        r = prefetch.parse(data)
        self.assertIn("Truncated", " ".join(r["findings"]))


if __name__ == "__main__":
    unittest.main()
