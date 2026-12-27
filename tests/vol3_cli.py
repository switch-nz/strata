"""Volatility 3's command line, with one of its searches put right.

  python tests/vol3_cli.py ARGUMENTS OF vol

Run under the Python that has volatility3 installed, never imported by Strata.

Volatility 2.28.2 first looks for the kernel below the address in the low stub.
It takes the first module there ("MZ") that has a kernel's debug record within
the next megabytes, and that can be a module that lies just below the kernel:
on the memory of the "Narcos-2" and "Narcos-3" PCs it takes one half a megabyte below
it and then lists no process at all. The scan itself reports where the module with
that record starts. Here an address only counts when it is that one."""

import re
import sys


def main():
    from volatility3 import cli
    from volatility3.framework.automagic import pdbscan

    scanner = pdbscan.KernelPDBScanner
    check = scanner.check_kernel_offset

    def checked(self, context, vlayer, address, progress_callback=None):
        got = check(self, context, vlayer, address, progress_callback)
        start = got[2].get("mz_offset") if got else None
        if start is not None and start != address:
            return None
        return got

    scanner.check_kernel_offset = checked
    sys.argv[0] = re.sub(r"vol3_cli\.py$", "vol", sys.argv[0])
    cli.main()


if __name__ == "__main__":
    main()
