"""Copies the files that record what people did out of a published disk image,
for tests/crosscheck_activity.py, without downloading the image: the EWF
reader and the NTFS driver of Dissect read it over HTTP, a block at a time.

    PYTHON -I tests/crosscheck_activity_fetch.py OUT URL [URL...]

URL is each segment of one image, in order. For one that is stored without
compression inside a ZIP, add #START+SIZE, its place in the ZIP. PYTHON has dissect.target. Writes
the files under OUT with the times they have in the image, and prints how
much was read."""

import collections
import concurrent.futures
import http.client
import io
import os
import re
import shutil
import sys
import time
import urllib.request

BLOCK = 1 << 20
KEEP = 128                      # blocks held in memory, for each segment
AHEAD = 16                      # blocks asked for at once in a run of them
WANT = re.compile(
    r"^(windows|winnt)/system32/config/"
    r"(system|software|sam|security|default)(\.log\d?)?$"
    r"|^windows/system32/sru/"
    r"|^windows/system32/winevt/logs/"
    r"microsoft-windows-windows defender%4operational\.evtx$"
    r"|^programdata/microsoft/windows defender/scans/history/service/"
    r"detectionhistory/"
    r"|^programdata/microsoft/windows/capabilityaccessmanager/"
    r"|^(users|documents and settings)/[^/]+/("
    r"ntuser\.dat(\.log\d?)?$"
    r"|(appdata/local|local settings/application data)/microsoft/windows/"
    r"usrclass\.dat(\.log\d?)?$"
    r"|appdata/roaming/microsoft/windows/powershell/psreadline/.*"
    r"|(appdata/(local|roaming)|application data|"
    r"local settings/application data)/(google/chrome|mozilla/firefox)/.*/"
    r"(history|cookies|places\.sqlite|cookies\.sqlite)(-wal|-journal)?$)",
    re.I)
# Folders that can hold one of those.
WALK = re.compile(
    r"^(windows|winnt)(/system32(/(config|sru|winevt(/logs)?))?)?$"
    r"|^programdata(/microsoft(/windows defender(/scans(/history(/service"
    r"(/detectionhistory(/.*)?)?)?)?)?"
    r"|/windows(/capabilityaccessmanager)?)?)?$"
    r"|^(users|documents and settings)(/[^/]+(/(appdata(/(local|roaming))?"
    r"|application data|local settings(/application data)?"
    r"|(appdata/local|local settings/application data)/microsoft"
    r"(/windows)?"
    r"|appdata/roaming/microsoft(/windows(/powershell(/psreadline)?)?)?"
    r"|(appdata/(local|roaming)|application data|"
    r"local settings/application data)/(google|mozilla)(/.*)?))?)?$", re.I)
SKIP = re.compile(r"/(cache|code cache|gpucache|cache2|service worker|"
                  r"extensions|application|indexeddb|safebrowsing|storage)$",
                  re.I)

POOL = concurrent.futures.ThreadPoolExecutor(AHEAD)


class Remote(io.RawIOBase):
    """One file on a web server, read by ranges."""

    fetched = 0

    def __init__(self, url):
        self.url, _, place = url.partition("#")
        self.at = self.start = 0
        self.held = collections.OrderedDict()
        if place:
            self.start, self.size = map(int, place.split("+"))
            return
        with urllib.request.urlopen(urllib.request.Request(
                self.url, method="HEAD"), timeout=60) as r:
            self.size = int(r.headers["Content-Length"])

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.at

    def seek(self, to, whence=0):
        self.at = to + (0, self.at, self.size)[whence]
        return self.at

    def fetch(self, n):
        first, last = (self.start + n * BLOCK,
                       self.start + min((n + 1) * BLOCK, self.size) - 1)
        for attempt in range(5):
            try:
                with urllib.request.urlopen(urllib.request.Request(
                        self.url, headers={"Range": "bytes=%d-%d" % (
                            first, last)}), timeout=60) as r:
                    data = r.read()
                if r.status == 206 and len(data) == last - first + 1:
                    return data
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(2 ** attempt)
        raise OSError("%s: no bytes %d-%d" % (self.url, first, last))

    def block(self, n):
        if n in self.held:
            self.held.move_to_end(n)
            return self.held[n]
        want = [n]
        if n - 1 in self.held:
            want = [i for i in range(n, min(n + AHEAD, -(-self.size // BLOCK)))
                    if i not in self.held]
        for i, data in zip(want, POOL.map(self.fetch, want)):
            Remote.fetched += len(data)
            self.held[i] = data
        while len(self.held) > KEEP:
            self.held.popitem(last=False)
        return self.held[n]

    def readinto(self, into):
        done = 0
        while done < len(into) and self.at < self.size:
            data = self.block(self.at // BLOCK)
            part = data[self.at % BLOCK:][:len(into) - done]
            into[done:done + len(part)] = part
            done += len(part)
            self.at += len(part)
        return done


def copy(folder, rel, out):
    n = 0
    for entry in folder.iterdir():
        name = rel + entry.name
        if entry.is_symlink():
            continue
        if entry.is_dir():
            if WALK.search(name) and not SKIP.search(name):
                n += copy(entry, name + "/", out)
        elif WANT.search(name):
            to = os.path.join(out, *name.split("/"))
            os.makedirs(os.path.dirname(to), exist_ok=True)
            with entry.open("rb") as src, open(to, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            when = entry.stat().st_mtime
            os.utime(to, (when, when))
            n += 1
    return n


def main(out, urls):
    from dissect.evidence import ewf
    from dissect.ntfs import NTFS
    from dissect.target.filesystems.ntfs import NtfsFilesystem
    from dissect.volume import disk

    image = ewf.EWF([Remote(u) for u in urls]).open()
    files = 0
    for part in disk.Disk(image).partitions:
        volume = part.open()
        if volume.read(11)[3:] != b"NTFS    ":
            continue
        volume.seek(0)
        fs = NtfsFilesystem(volume)
        if fs.path("/Windows").exists() or fs.path("/WINNT").exists():
            files += copy(fs.path("/"), "", out)
    print("%d files, %d MB read of %d MB" % (
        files, Remote.fetched >> 20, image.size >> 20))
    return 0 if files else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
