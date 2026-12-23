"""Take the files for the known-state sample of tasks, SRUM and Windows
Search out of the disk of the machine tests/knownstate/records.ps1 ran on,
once it is off.

    python tests/knownstate/collect_records.py DISK OUT

DISK is the machine's disk. The files go to OUT/disk under the paths they
had. Put what records.ps1 wrote in OUT too, and zip OUT.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import collect_artefacts as artefacts                            # noqa: E402

if __name__ == "__main__":
    artefacts.STARTS = [
        "/Windows/System32/config", "/Windows/System32/sru",
        "/Windows/System32/Tasks", "/Windows/Tasks", "/Users",
        "/ProgramData/Microsoft/Search/Data/Applications"]
    artefacts.WANTED = [re.compile(p) for p in (
        r"/windows/system32/config/software(\.log[12])?$",
        r"/windows/system32/sru/srudb\.dat$",
        r"/windows/system32/tasks/.*",
        r"/windows/tasks/.*\.job$",
        r"/programdata/microsoft/search/data/applications/.*"
        r"/windows\.db(-wal)?$",
        r"/users/[^/]+/documents/records .*")]
    artefacts.main(sys.argv[1:])
