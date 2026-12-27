"""What engine.browser says of a history from where it is and what it holds."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import browser                                        # noqa: E402


class Places(unittest.TestCase):

    def test_the_program_whose_profile_it_is(self):
        home = "/Users/a/Library/Application Support/"
        roaming = "/Users/a/AppData/"
        for path, want in (
                (home + "Google/Chrome/Default/History", "Chrome"),
                (home + "Firefox/Profiles/x.default/places.sqlite", "Firefox"),
                (home + "Microsoft Edge/Default/History", "Edge"),
                (home + "BraveSoftware/Brave-Browser/Default/History", "Brave"),
                (home + "com.operasoftware.Opera/History", "Opera"),
                ("/Users/a/Library/Thunderbird/Profiles/x/places.sqlite",
                 "Thunderbird"),
                ("/home/a/.mozilla/firefox/x.default/places.sqlite", "Firefox"),
                ("/home/a/.config/google-chrome/Default/History", "Chrome"),
                ("/home/a/.config/chromium/Default/History", "Chromium"),
                ("/home/a/.config/microsoft-edge/Default/History", "Edge"),
                (roaming + "Local/Google/Chrome/User Data/Default/History",
                 "Chrome"),
                (roaming + "Local/Microsoft/Edge/User Data/Default/History",
                 "Edge"),
                (roaming + "Roaming/Mozilla/Firefox/Profiles/x/places.sqlite",
                 "Firefox"),
                ("/Users/a/Documents/History", None)):
            self.assertEqual(browser.product_from_path(path), want, path)

    def test_safari_is_told_apart(self):
        for path, want in (("/Users/a/Library/Safari/History.db", True),
                           ("/Users/a/Library/Safari/History.plist", True),
                           ("/Users/a/Library/Safari/TopSites.plist", False),
                           ("/Users/a/Chrome/History", False)):
            self.assertEqual(browser.is_safari(path), want, path)

    def test_an_address_without_a_visit_has_no_time(self):
        self.assertIn("last_visit_date", browser._no_visit(
            1340037472201711, "last_visit_date from moz_places"))
        self.assertNotIn("time", browser._no_visit(
            None, "last_visit_date from moz_places"))


if __name__ == "__main__":
    unittest.main()
