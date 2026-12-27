"""Times recorded with no zone (FAT, DOS times, exFAT without a valid UTC
offset) carry no "Z", and are shown as recorded rather than as UTC."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import report, shellbags                              # noqa: E402
from engine.fs import exfat                                       # noqa: E402

# 2023-11-05 08:30:44 as a packed DOS timestamp.
PACKED = ((2023 - 1980) << 25) | (11 << 21) | (5 << 16) | (8 << 11) \
    | (30 << 5) | 22
NZ = {"offset_minutes": 780}


class ExfatOffsets(unittest.TestCase):

    def test_no_valid_offset_claims_no_zone(self):
        for tz in (0x00, 0x30, 0x7F):          # OffsetValid bit clear
            self.assertEqual(exfat._ts(PACKED, tz=tz), "2023-11-05T08:30:44")

    def test_valid_offset_is_converted_to_utc(self):
        self.assertEqual(exfat._ts(PACKED, tz=0x80), "2023-11-05T08:30:44Z")
        self.assertEqual(exfat._ts(PACKED, tz=0x80 | 4),   # +01:00
                         "2023-11-05T07:30:44Z")


class DosTimes(unittest.TestCase):

    def test_shellbag_dos_time_claims_no_zone(self):
        # A shell item has the date first and the time after it.
        item = PACKED >> 16 | (PACKED & 0xFFFF) << 16
        self.assertEqual(shellbags.dos_datetime(item),
                         "2023-11-05T08:30:44")


class ReportTimes(unittest.TestCase):

    def test_zoneless_time_is_shown_as_recorded(self):
        for tz in (None, NZ):
            self.assertEqual(report._when("2023-11-05T08:30:44", tz),
                             "2023-11-05 08:30:44")

    def test_utc_time_is_still_labelled_and_converted(self):
        self.assertEqual(report._when("2023-11-05T08:30:44Z"),
                         "2023-11-05 08:30:44 UTC")
        self.assertIn("2023-11-05 21:30:44 +13:00",
                      report._when("2023-11-05T08:30:44Z", NZ))

    def test_daylight_saving_is_applied_to_each_time(self):
        # New Zealand's rules as Windows keeps them: the end is given in the
        # daylight time that is in force until then.
        nz = {"offset_minutes": 780, "dst_transitions": {
            "bias": -720, "standard_bias": 0, "daylight_bias": -60,
            "daylight": {"year": 0, "month": 9, "dow": 0, "week": 5,
                         "hour": 2, "minute": 0},
            "standard": {"year": 0, "month": 4, "dow": 0, "week": 1,
                         "hour": 3, "minute": 0}}}
        for utc, local in (
                ("2024-01-15T00:00:00Z", "2024-01-15 13:00:00 +13:00"),
                ("2024-07-15T00:00:00Z", "2024-07-15 12:00:00 +12:00"),
                ("2024-04-06T13:59:00Z", "2024-04-07 02:59:00 +13:00"),
                ("2024-04-06T14:00:00Z", "2024-04-07 02:00:00 +12:00"),
                ("2024-09-28T13:59:00Z", "2024-09-29 01:59:00 +12:00"),
                ("2024-09-28T14:00:00Z", "2024-09-29 03:00:00 +13:00")):
            self.assertIn(local, report._when(utc, nz))


class WholeReport(unittest.TestCase):

    def test_names_the_exhibit_and_cuts_nothing(self):
        detail = "x" * 900
        page = report.render({
            "evidence": [{"id": 1, "label": "One"}, {"id": 2, "label": "Two"}],
            "tagged": [{"evidence_id": 2, "path": "/a", "name": "a",
                        "tag": "t"}],
            "bookmarks": [{"evidence_id": 1, "offset": 16, "source": "s"}],
            "audit": [{"seq": 1, "detail": detail}]})
        self.assertIn("Two · /a", page)
        self.assertIn("One · s", page)
        self.assertIn(detail, page)


if __name__ == "__main__":
    unittest.main()
