"""Disc images that keep each sector as it is on the disc (.bin, often with a
.cue): 2352 bytes, of which 2048 are the data, with or without the 96 bytes of
subchannel after them. The rest is a pattern to find the sector by, its
address, and codes to correct errors with (ECMA-130)."""

SYNC = b"\0" + b"\xff" * 10 + b"\0"
DATA = 2048
WIDTHS = (2352, 2448, 2368)


class Track:
    """The data of a track, one 2048-byte sector after another."""

    def __init__(self, source, width, count, mode, first):
        self.source, self.width, self.count = source, width, count
        self.mode, self.first = mode, first
        self.skip = 16 if mode == 1 else 24     # mode 2 has a subheader
        self.size = count * DATA
        self.bytes_per_sector = getattr(source, "bytes_per_sector", 512)
        self.label = "Track 1"

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        out = []
        n, last = offset // DATA, (offset + length - 1) // DATA
        while n <= last:
            many = min(last - n + 1, 512)
            raw = self.source.read_at(n * self.width, many * self.width)
            for i in range(many):
                at = i * self.width + self.skip
                got = raw[at:at + DATA]
                out.append(got)
                if len(got) < DATA:             # a cut image: no closing up
                    n = last
                    break
            n += many
        skip = offset % DATA
        return b"".join(out)[skip:skip + length]

    def place(self, offset):
        """Where a byte of the track is in the image, and how many bytes
        follow it there."""
        if not 0 <= offset < self.size:
            return None
        within = offset % DATA
        return (offset // DATA * self.width + self.skip + within,
                DATA - within)


def track(source):
    """The data track the image starts with, if it is of this kind."""
    if source.read_at(0, 12) != SYNC:
        return None
    size = getattr(source, "size", 0) or 0
    for width in WIDTHS:
        if size >= 17 * width and source.read_at(width, 12) == SYNC and \
                source.read_at(16 * width, 12) == SYNC:
            break
    else:
        return None
    head = source.read_at(12, 4)
    if head[3] not in (1, 2):
        return None
    try:
        m, s, f = (int("%x" % b) for b in head[:3])
    except ValueError:
        return None
    # Data sectors come first; sound, which has no such pattern, may follow.
    lo, hi = 16, size // width - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if source.read_at(mid * width, 12) == SYNC:
            lo = mid
        else:
            hi = mid - 1
    return Track(source, width, lo + 1, head[3], (m * 60 + s) * 75 + f - 150)
