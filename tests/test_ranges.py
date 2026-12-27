import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.fs.ranges import slack_of                            # noqa: E402


class Slack(unittest.TestCase):

    def test_it_starts_right_after_the_files_last_byte(self):
        one = [{"offset": 0x8000, "length": 0x3000, "sparse": False}]
        two = [{"offset": 0x20000, "length": 0x1000, "sparse": False}] + one
        for runs, size, at in (
                (one, 0x2FF0, 0xAFF0),
                (one, 0x10, 0x8010),       # two blocks set aside after it
                (two, 0x10, 0x20010),
                (two, 0x1010, 0x8010)):
            self.assertEqual(slack_of(runs, size, 0x1000),
                             {"offset": at, "length": 0x1000 - size % 0x1000})

    def test_none(self):
        hole = [{"offset": None, "length": 0x1000, "sparse": True}]
        run = [{"offset": 0x8000, "length": 0x1000}]
        for runs, size in ((run, 0x1000), (run, 0), (hole, 5), ([], 5),
                           (run, 0x1005)):
            self.assertIsNone(slack_of(runs, size, 0x1000))


if __name__ == "__main__":
    unittest.main()
