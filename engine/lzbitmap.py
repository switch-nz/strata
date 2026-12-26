"""LZBITMAP, a compression method Apple uses in APFS and HFS+ files.

Apple has not published the format. What is here follows the description that
the free APFS driver for Linux works by (libzbitmap, Corellium), and is
compared with streams that macOS itself writes (tests/crosscheck_macos.py).

A stream is the four bytes "ZBM\\x09" and then chunks, each of at most 32 KiB
once decompressed. A chunk starts with its own length and its decompressed
length, 24 bits each. One whose length is just the header's more than that
holds its bytes as they are; the last one holds none. The others are made
eight bytes at a time. A bitmap says which of the eight come from the chunk's
data; the others are copied from a fixed distance back. The chunk has

    15 bytes   the two lengths, and where the three areas below start
    data       the bytes that are given
    area 1     new distances, one or two bytes each
    area 2     bitmaps that are used once
    area 3     half-bytes, low half first: which bitmap is next
    17 bytes   twelve bitmaps of 8 bits, each with 2 bits that say how many
               bytes of area 1 are read first

A half-byte of 0 to 2 takes the next bitmap of area 2, with that many bytes of
distance; 3 to 14 one of the twelve. 15 after it repeats it, 4 times plus the
half-bytes that follow, up to and with the first that is not 15."""

from .text import t as _t

MAGIC = b"ZBM\x09"
HEAD = 6
FULL_HEAD = 15
TABLE = 17
MAX_CHUNK = 0x8000
FIRST_DISTANCE = 8
REPEAT = 15


class LzbitmapError(ValueError):
    pass


def _u24(data, at):
    return int.from_bytes(data[at:at + 3], "little")


def decode(src, max_size):
    """The decompressed bytes of a stream. Raises LzbitmapError for one that
    is damaged, stops early, or holds more than `max_size` bytes."""
    src = bytes(src)
    if src[:4] != MAGIC:
        raise LzbitmapError(_t("lzbitmap.magic"))
    out = bytearray()
    at = 4
    while True:
        if at + HEAD > len(src):
            raise LzbitmapError(_t("lzbitmap.truncated"))
        length, size = _u24(src, at), _u24(src, at + 3)
        if at + length > len(src):
            raise LzbitmapError(_t("lzbitmap.truncated"))
        if size > MAX_CHUNK:
            raise LzbitmapError(_t("lzbitmap.damaged"))
        if len(out) + size > max_size:
            raise LzbitmapError(_t("lzbitmap.too_long") % max_size)
        chunk = src[at:at + length]
        if length == size + HEAD:
            out += chunk[HEAD:]
        else:
            try:
                _chunk(chunk, size, out)
            except IndexError:
                raise LzbitmapError(_t("lzbitmap.damaged"))
        if not size:
            return bytes(out)
        at += length


def _chunk(chunk, size, out):
    """Add a chunk's `size` bytes to `out`. IndexError: it ends too soon."""
    if len(chunk) < FULL_HEAD + TABLE:
        raise LzbitmapError(_t("lzbitmap.damaged"))
    data = FULL_HEAD
    distances, once, picks = (_u24(chunk, i) for i in (6, 9, 12))
    bits = int.from_bytes(chunk[-TABLE:], "little")
    table = [(bits >> 10 * i & 0xFF, bits >> 10 * i + 8 & 3)
             for i in range(12)]
    if any(n == 3 for _bitmap, n in table):
        raise LzbitmapError(_t("lzbitmap.damaged"))
    picks *= 2                                      # counted in half-bytes
    distance = FIRST_DISTANCE
    end = len(out) + size
    while len(out) < end:
        pick = chunk[picks >> 1] >> 4 * (picks & 1) & 15
        picks += 1
        times = 1
        if pick == REPEAT:
            raise LzbitmapError(_t("lzbitmap.damaged"))
        # The last eight bytes are never followed by a repeat.
        if end - len(out) > 8 and \
                chunk[picks >> 1] >> 4 * (picks & 1) & 15 == REPEAT:
            times, more = 4, REPEAT
            picks += 1
            while more == REPEAT:
                more = chunk[picks >> 1] >> 4 * (picks & 1) & 15
                picks += 1
                times += more
        for _ in range(times):
            left = end - len(out)
            if left <= 0:
                break
            if pick > 2:
                bitmap, wide = table[pick - 3]
            else:
                bitmap, wide = chunk[once], pick
                once += 1
            if wide:
                distance = chunk[distances]
                if wide == 2:
                    distance |= chunk[distances + 1] << 8
                distances += wide
            if not distance:
                raise LzbitmapError(_t("lzbitmap.distance"))
            for i in range(min(left, 8)):
                if bitmap >> i & 1:
                    out.append(chunk[data])
                    data += 1
                elif distance > len(out):
                    raise LzbitmapError(_t("lzbitmap.distance"))
                else:
                    out.append(out[-distance])
