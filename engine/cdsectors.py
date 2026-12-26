"""Disc images that keep each sector as it is on the disc (.bin, often with a
.cue): 2352 bytes, of which 2048 are the data, with or without the 96 bytes of
subchannel after them. The rest is a pattern to find the sector by, its
address, and codes to correct errors with (ECMA-130).

A disc can have several data tracks, and sound before, between and after them.
Every data sector says where on the disc it is, so no .cue is needed to put
them in their places. A volume counts its sectors from the start of the disc,
also when it is in a later session."""

import bisect

SYNC = b"\0" + b"\xff" * 10 + b"\0"
DATA = 2048
WIDTHS = (2352, 2448, 2368)
GAP = 300               # a track is no shorter; fewer bad sectors are damage
VOLUME = 16             # where the volume descriptors of a session start
READ = 1024             # sectors
MOST = 1000


class Disc:
    """The data of a disc, one 2048-byte sector after another. `tracks` are
    [(first sector here, sectors, first sector in the image, mode)]."""

    def __init__(self, source, width, tracks, first, absolute):
        self.source, self.width, self.tracks = source, width, tracks
        self.starts = [t[0] for t in tracks]
        self.first, self.absolute = first, absolute
        self.count = sum(t[1] for t in tracks)
        self.size = (tracks[-1][0] + tracks[-1][1]) * DATA
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)
        self.label = "Data track"

    def _sector(self, n):
        """(sector in the image, how many follow it, bytes before its data),
        or None and how many are not there."""
        lead = self.tracks[0][0]
        if n < lead and VOLUME <= n < 2 * VOLUME:
            # Where a drive told to read this session finds its volume.
            at, _none, skip = self._sector(n + lead)
            return at, 2 * VOLUME - n, skip
        i = bisect.bisect_right(self.starts, n) - 1
        if i >= 0:
            here, count, image, mode = self.tracks[i]
            if n < here + count:                # mode 2 has a subheader
                return image + n - here, here + count - n, \
                    16 if mode == 1 else 24
        after = self.starts[i + 1] if i + 1 < len(self.starts) else n + 1
        if n < VOLUME < after:
            after = VOLUME
        return None, after - n, 0

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = []
        n, last = offset // DATA, (offset + length - 1) // DATA
        while n <= last:
            at, many, skip = self._sector(n)
            many = min(last - n + 1, many, 512)
            n += many
            if at is None:                      # sound, or in no track
                out.append(bytes(many * DATA))
                continue
            raw = self.source.read_at(at * self.width, many * self.width)
            for i in range(many):
                got = raw[i * self.width + skip:i * self.width + skip + DATA]
                out.append(got)
                if len(got) < DATA:             # a cut image: no closing up
                    n = last + 1
                    break
        skip = offset % DATA
        return b"".join(out)[skip:skip + length]

    def absent(self, offset, length):
        """Whether some of these bytes are of a data sector that the image
        does not have."""
        n, last = offset // DATA, (offset + length - 1) // DATA
        while n <= last and n * DATA < self.size:
            at, many, _skip = self._sector(n)
            if at is None:
                return True
            n += many
        return False

    def place(self, offset):
        """Where a byte of the disc is in the image, and how many bytes
        follow it there."""
        if not 0 <= offset < self.size:
            return None
        within = offset % DATA
        at, many, skip = self._sector(offset // DATA)
        if at is None:
            return None, many * DATA - within
        return at * self.width + skip + within, DATA - within


def _address(head):
    """The sector of the disc that a sector's own header names."""
    try:
        m, s, f = (int("%x" % b) for b in head[12:15])
    except ValueError:
        return None
    return (m * 60 + s) * 75 + f - 150 if head[15] in (1, 2) else None


def _tracks(source, width, total):
    """[[sector of the disc, sectors, first in the image, mode]]."""
    out = []
    for base in range(0, total, READ):
        raw = source.read_at(base * width, READ * width)
        at = raw.find(SYNC)
        while at >= 0:
            n, off = divmod(at, width)
            head = raw[at:at + 16]
            here = _address(head) if not off and len(head) == 16 else None
            if here is not None:
                n += base
                t = out[-1] if out else None
                if t and here - t[0] == n - t[2] and head[15] == t[3] \
                        and n - t[2] - t[1] < GAP:
                    t[1] = n - t[2] + 1
                elif len(out) < MOST:
                    out.append([here, 1, n, head[15]])
            at = raw.find(SYNC, at + 1 if off else at + width)
    # A few sectors out of place are damage, not a track.
    return [t for t in out if t[1] > VOLUME]


def disc(source):
    """The data tracks of an image, if it is of this kind."""
    size = getattr(source, "size", 0) or 0
    for width in WIDTHS:
        if size < (VOLUME + 1) * width:
            continue
        starts = (0, 1, VOLUME)
        ends = [size // width - 1 - n for n in starts]
        if any(all(source.read_at(n * width, 12) == SYNC for n in some)
               for some in (starts, ends) if some is starts
               or size % width == 0):
            break
    else:
        return None
    tracks = _tracks(source, width, size // width)
    if not tracks:
        return None
    lead, image = tracks[0][0], tracks[0][2]
    kept = []
    for t in tracks:
        # What does not follow on the disc as it does here is not used.
        if t[0] >= (kept[-1][0] + kept[-1][1] if kept else 0):
            kept.append(t)
    if not kept or kept[0] is not tracks[0]:
        return None
    whole = Disc(source, width, [tuple(t) for t in kept], 0, True)
    if not lead or image == lead or _counts_from_start(whole):
        return whole
    # Only a part of a disc, with a volume that counts from the part's start.
    return Disc(source, width, [(t[0] - lead,) + tuple(t[1:]) for t in kept],
                lead, False)


def _counts_from_start(whole):
    """Whether the volume of a later track says where its folders are from the
    start of the disc: its top folder is there then."""
    d = whole.read_at(VOLUME * DATA, DATA)
    if d[1:6] != b"CD001":
        return False
    at = int.from_bytes(d[158:162], "little")
    here = whole.read_at(at * DATA, 34)
    return at >= whole.starts[0] and here[2:6] == d[158:162] \
        and here[32:34] == b"\x01\0"
