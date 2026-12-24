"""The reference side of tests/crosscheck_dumps.py: every page of a Windows
kernel dump as kdmp-parser places it. Runs under a Python with kdmp-parser
installed (python -I); writes 8 bytes of physical address and the page's
SHA-256 for each page, in address order."""

import hashlib
import struct
import sys

import kdmp_parser

dump = kdmp_parser.KernelDumpParser(sys.argv[1])
with open(sys.argv[2], "wb") as out:
    for at in sorted(dump.pages):
        out.write(struct.pack("<Q", at))
        out.write(hashlib.sha256(bytes(dump.pages[at])).digest())
