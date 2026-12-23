"""Take the Chrome and Firefox files for the known-state sample out of the
disk of the machine tests/knownstate/browsers.ps1 ran on, once it is off.

    python tests/knownstate/collect_browsers.py DISK OUT

DISK is the machine's disk. The files go to OUT/disk under the paths they
had. Put browsers.json in OUT too, and zip OUT.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import collect_artefacts as artefacts                            # noqa: E402

if __name__ == "__main__":
    artefacts.STARTS = ["/Users"]
    artefacts.WANTED = [re.compile(p) for p in (
        r"/users/[^/]+/appdata/local/google/chrome/user data/default/"
        r"(history|network/cookies)(-journal|-wal)?$",
        r"/users/[^/]+/appdata/local/google/chrome/user data/default/"
        r"cache/cache_data/.*",
        r"/users/[^/]+/appdata/roaming/mozilla/firefox/profiles/[^/]+/"
        r"(places|cookies)\.sqlite(-wal)?$",
        r"/users/[^/]+/appdata/local/mozilla/firefox/profiles/[^/]+/"
        r"cache2/entries/.*")]
    artefacts.main(sys.argv[1:])
