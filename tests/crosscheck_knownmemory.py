"""The known-state Windows 11 memory image read by Strata and by Volatility 3:
the comparisons made on public images (crosscheck_processes.py and the others
in PARTS), here on a build those images don't have.

    python tests/crosscheck_knownmemory.py --sample DIR --vol python3 \\
        --pdb-dir DIR PART

The sample is not public, so nothing out of it is printed: the numbers are,
and each difference with every word taken out that isn't in the comparison's
own source code. PARTS are run one at a time, so that they can run side by
side."""

import argparse
import collections
import contextlib
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import crosscheck_files  # noqa: E402
import crosscheck_handles  # noqa: E402
import crosscheck_hives  # noqa: E402
import crosscheck_memory  # noqa: E402
import crosscheck_modules  # noqa: E402
import crosscheck_processes  # noqa: E402
import crosscheck_regions  # noqa: E402

PARTS = {"processes": crosscheck_processes, "modules": crosscheck_modules,
         "handles": crosscheck_handles, "hives": crosscheck_hives,
         "regions": crosscheck_regions, "files": crosscheck_files}
# Not here: network connections. Volatility 2.28 has no layout for this
# build's network driver and lists none; crosscheck_memprocfs.py has them.
SAMPLE = {"memory.mem":
          "36c037de518f3617c8adfa39192646ed427fbde38ec94d3a8908224dda93f20b"}


def masked(line, words):
    """A line without what came from the sample: only the comparison's own
    words, addresses and counts are left."""
    out = re.sub(r"0x[0-9A-F]+\b|\b\d+ (?=pages|sectors|of|in )|"
                 r"[A-Za-z_]+|[^\sA-Za-z_]+",
                 lambda m: m.group() if m.group() in words or
                 re.match(r"0x|\d+ $", m.group()) else "#", line)
    return re.sub(r"#(\s*#)*", "#", out).strip()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sample", required=True)
    ap.add_argument("--vol", required=True)
    ap.add_argument("--pdb-dir", required=True)
    ap.add_argument("part", choices=sorted(PARTS))
    args = ap.parse_args(argv)
    module = PARTS[args.part]
    crosscheck_memory.PUBLIC = SAMPLE
    kept = []
    # What would go into the results file is caught here instead: all of it,
    # where the comparison prints only the start.
    module.write_results = lambda path, rows: kept.extend(rows)
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        failed = module.main(["--images", args.sample, "--vol", args.vol,
                              "--pdb-dir", args.pdb_dir, "--results", "kept"])
    with open(module.__file__, encoding="utf-8") as fh:
        words = set(re.findall(r"[A-Za-z_]+|[^\sA-Za-z_]+", fh.read()))
    words -= {w for w in words if re.search(r"\d", w)}
    head = said.getvalue().splitlines()[:1] or ["nothing was compared"]
    print("%s: %s" % (args.part, re.sub(
        r"[A-Za-z_]+", lambda m: m.group() if m.group() in words else "#",
        head[0].replace("memory.mem", "the image"))))
    for r in kept:
        for what in ("diffs", "findings"):
            for line, n in collections.Counter(
                    masked(d, words) for d in r[what]).most_common(40):
                print("  %s %6d  %s" % (what, n, line[:300]))
    return failed or not kept


if __name__ == "__main__":
    sys.exit(main())
