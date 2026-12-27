"""Copies the records of what people did out of a published copy of a Mac, for
tests/crosscheck_macrecords.py, without downloading the rest of it.

    PYTHON -I tests/crosscheck_macrecords_fetch.py OUT URL [URL...]

URL is a ZIP archive of a Mac's files, or each segment of an E01 image of a
disk with HFS+, in order. An image is read by libewf and The Sleuth Kit, so
PYTHON needs libewf-python and pytsk3. Prints how much was read."""

import fnmatch
import os
import shutil
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crosscheck_activity_fetch import Remote                   # noqa: E402

# The files wanted. A * stands for one name or a part of it.
WANT = [
    "System/Library/CoreServices/SystemVersion.plist",
    "Users/*/Library/Safari/*",
    "Users/*/Library/LaunchAgents/*.plist",
    "Users/*/Library/Preferences/com.apple.loginitems.plist",
    "Users/*/Library/Application Support/"
    "com.apple.backgroundtaskmanagementagent/backgrounditems.btm",
    "Users/*/Library/Application Support/Knowledge/knowledgeC.db*",
    "private/var/db/CoreDuet/Knowledge/knowledgeC.db*",
    "Library/LaunchAgents/*.plist",
    "Library/LaunchDaemons/*.plist",
    "private/var/db/com.apple.xpc.launchd/disabled*.plist",
    "private/var/db/launchd.db/*/overrides.plist",
]


def wanted(name):
    parts = name.split("/")
    return any(len(parts) == len(w) and all(map(fnmatch.fnmatchcase, parts, w))
               for w in (w.split("/") for w in WANT))


def place(out, name):
    if ".." in name.split("/"):
        raise SystemExit("not a name for a file here: %s" % name)
    to = os.path.join(out, *name.split("/"))
    os.makedirs(os.path.dirname(to), exist_ok=True)
    return to


def from_zip(out, url):
    files = 0
    with zipfile.ZipFile(Remote(url)) as archive:
        for item in archive.infolist():
            if wanted(item.filename) and not item.is_dir():
                with archive.open(item) as src, open(
                        place(out, item.filename), "wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
                files += 1
    return files


def from_folder(fs, tsk, at, name, rest, out):
    """Copies what matches the names in `rest`, below the folder `at`."""
    files = 0
    try:
        entries = list(fs.open_dir(at))
    except OSError:
        return 0
    for e in entries:
        own = e.info.name.name.decode("utf-8")
        if (own in (".", "..") or not e.info.meta
                or not fnmatch.fnmatchcase(own, rest[0])):
            continue
        kind = e.info.meta.type
        path = "%s/%s" % (at.rstrip("/"), own)
        full = name + [own]
        if rest[1:] and kind == tsk.TSK_FS_META_TYPE_DIR:
            files += from_folder(fs, tsk, path, full, rest[1:], out)
        # Also empty to TSK: files that macOS keeps compressed.
        elif not rest[1:] and kind == tsk.TSK_FS_META_TYPE_REG \
                and e.info.meta.size:
            with open(place(out, "/".join(full)), "wb") as dst:
                f, done = fs.open(path), 0
                while done < f.info.meta.size:
                    data = f.read_random(done, min(
                        1 << 20, f.info.meta.size - done))
                    if not data:
                        raise SystemExit("%s ends early" % path)
                    dst.write(data)
                    done += len(data)
            files += 1
    return files


def from_image(out, urls):
    import pyewf
    import pytsk3 as tsk

    ewf = pyewf.handle()
    ewf.open_file_objects([Remote(u) for u in urls])

    class Image(tsk.Img_Info):
        def __init__(self):
            super().__init__(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)

        def get_size(self):
            return ewf.get_media_size()

        def read(self, offset, size):
            ewf.seek(offset)
            return ewf.read(size)

    image, files = Image(), 0
    try:
        starts = [part.start * 512 for part in tsk.Volume_Info(image)]
    except OSError:                     # an image of one volume
        starts = [0]
    for start in starts:
        try:
            fs = tsk.FS_Info(image, offset=start)
        except OSError:
            continue
        for want in WANT:
            files += from_folder(fs, tsk, "/", [], want.split("/"), out)
    return files


def main(out, *urls):
    zipped = urls[0].lower().endswith(".zip")
    files = from_zip(out, urls[0]) if zipped else from_image(out, urls)
    print("%d files, %d MB read" % (files, Remote.fetched >> 20))
    return 0 if files else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
