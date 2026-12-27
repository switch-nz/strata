"""Files out of a ZIP archive on a web server, without downloading the rest.

    python tests/fetch_zip_member.py URL PATTERN OUT [AT LENGTH]

The members whose names match PATTERN are written to OUT one after another,
in the order of their names: the parts of a split image become the image.

With AT and LENGTH, OUT.padded is written as well: the same memory image with
LENGTH bytes of zeros at AT, for readers that take the file offset for the
physical address where the capture tool left a range of addresses out."""

import os
import re
import shutil
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crosscheck_activity_fetch import Remote                   # noqa: E402


def pad(path, at, length):
    with open(path, "rb") as src, open(path + ".padded", "wb") as dst:
        left = at
        while left:
            data = src.read(min(1 << 20, left))
            if not data:
                raise SystemExit("%s ends before %d" % (path, at))
            dst.write(data)
            left -= len(data)
        dst.seek(length, os.SEEK_CUR)
        shutil.copyfileobj(src, dst, 1 << 20)


def main(url, pattern, out, at=None, length=None):
    with zipfile.ZipFile(Remote(url)) as archive, open(out, "wb") as dst:
        names = sorted(n for n in archive.namelist()
                       if re.search(pattern, n))
        if not names:
            raise SystemExit("nothing in %s matches %s" % (url, pattern))
        for name in names:
            print(name, archive.getinfo(name).file_size)
            with archive.open(name) as src:
                shutil.copyfileobj(src, dst, 1 << 20)
    if at:
        pad(out, int(at, 0), int(length, 0))


if __name__ == "__main__":
    main(*sys.argv[1:])
