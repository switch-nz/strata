"""The time zone of a Linux or macOS volume, from the volume's own zone file."""

import datetime
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import timezone                                     # noqa: E402

NEW_YORK = "EST5EDT,M3.2.0,M11.1.0"


def tzif(footer, changes=(), types=(-18000,), leap=0):
    """A version 2 file with nothing in its first table, as zic writes it."""
    head = b"TZif2" + bytes(15)
    body = struct.pack(">%dq" % len(changes), *[c[0] for c in changes])
    body += bytes(c[1] for c in changes)
    body += b"".join(struct.pack(">lBB", t, 0, 0) for t in types) + b"X\0"
    return (head + struct.pack(">6L", 0, 0, 0, 0, 1, 1) + bytes(7) + head
            + struct.pack(">6L", 0, 0, leap, len(changes), len(types), 2)
            + body + bytes(12 * leap) + b"\n" + footer.encode() + b"\n")


class Zone(unittest.TestCase):
    def at(self, zone, *when):
        kept = zone.info()
        return timezone.offset_at(kept, datetime.datetime(*when))

    def named(self, data, name="America/New_York"):
        return timezone.from_iana(name, "/etc/timezone", lambda n: data)

    def test_summer_and_winter(self):
        z = self.named(tzif(NEW_YORK))
        self.assertEqual(self.at(z, 2022, 1, 15), -300)
        self.assertEqual(self.at(z, 2022, 7, 15), -240)
        self.assertEqual(self.at(z, 2022, 3, 13, 6, 59), -300)
        self.assertEqual(self.at(z, 2022, 3, 13, 7, 0), -240)
        self.assertEqual(self.at(z, 2022, 11, 6, 5, 59), -240)
        self.assertEqual(self.at(z, 2022, 11, 6, 6, 0), -300)
        self.assertTrue(z.info()["resolves_transitions"])

    def test_south_of_the_equator(self):
        z = self.named(tzif("NZST-12NZDT,M9.5.0,M4.1.0/3", types=(43200,)))
        self.assertEqual(self.at(z, 2022, 1, 15), 780)
        self.assertEqual(self.at(z, 2022, 7, 15), 720)

    def test_winter_time_is_the_exception(self):
        z = self.named(tzif("IST-1GMT0,M10.5.0,M3.5.0/1", types=(3600,)))
        self.assertEqual(self.at(z, 2022, 1, 15), 0)
        self.assertEqual(self.at(z, 2022, 7, 15), 60)

    def test_changes_in_the_file(self):
        # Moscow: to +04:00 in 2011 and back to +03:00 in 2014.
        z = self.named(tzif("MSK-3", ((1301180400, 1), (1414274400, 0)),
                            (10800, 14400)))
        self.assertEqual([self.at(z, y, 7, 1) for y in (2010, 2012, 2020)],
                         [180, 240, 180])

    def test_no_summer_time(self):
        z = self.named(tzif("<+0545>-5:45", types=(20700,)))
        got = z.info()
        self.assertEqual((got["offset_minutes"], got["observes_dst"],
                          got["dst_transitions"]), (345, False, None))

    def test_only_a_name_gives_no_offset(self):
        for data in (None, b"", b"TZif2", tzif(NEW_YORK)[:70],
                     tzif(NEW_YORK, leap=1)):
            got = self.named(data, "America/Detroit").info()
            self.assertIsNone(got["offset_minutes"])
            self.assertIn("no offset is offered", got["transition_note"])
        self.assertEqual(self.named(None, "Etc/UTC").info()["offset"],
                         "UTC+00:00")

    def test_localtime(self):
        asked = []

        def zone(name):
            asked.append(name)
            return tzif(NEW_YORK)

        for link in ("../usr/share/zoneinfo/America/Port-au-Prince",
                     "/var/db/timezone/zoneinfo/Etc/GMT+5"):
            z = timezone.from_localtime_link(link, "/etc/localtime", zone)
            self.assertEqual(self.at(z, 2022, 7, 15), -240)
        self.assertEqual(asked, ["America/Port-au-Prince", "Etc/GMT+5"])
        z = timezone.from_localtime_link(tzif(NEW_YORK), "/etc/localtime")
        self.assertEqual(self.at(z, 2022, 7, 15), -240)


if __name__ == "__main__":
    unittest.main()
