"""Checks that a GIF's blocks and compressed pictures hold together, without
building the pictures.

Like a JPEG, a GIF has no checksum. What the carver can check instead is
that its blocks chain from the header to the trailer, and that each
picture's LZW codes are ones the decoder could have been sent -- each one
already in the table or the very next to be added -- and come to exactly
the number of pixels the picture's descriptor gives, ending with the end
code (or the end of the data) at that point. engine/carve.py uses this to
confirm a GIF rejoined across a gap."""

import struct

END = "end"          # blocks and pictures check out up to the trailer
ERROR = "error"      # the data cannot be this GIF's from here on
SHORT = "short"      # the data ran out before the trailer


def check(buf, budget=None):
    """(result, pos): with END, pos is just past the trailer; with ERROR,
    the offset of the block or sub-block at which the data stopped
    fitting; with SHORT, len(buf). budget, a one-item list, is decremented
    by the compressed bytes decoded."""
    n = len(buf)
    if n < 13 or buf[:6] not in (b"GIF87a", b"GIF89a"):
        return ERROR, 0
    flags = buf[10]
    i = 13
    if flags & 0x80:
        i += 3 * (2 << (flags & 7))
    pictures = 0
    while True:
        if i >= n:
            return SHORT, n
        b = buf[i]
        if b == 0x3B:
            return (END, i + 1) if pictures else (ERROR, i)
        if b == 0x21:
            if i + 2 > n:
                return SHORT, n
            i += 2
            while True:
                if i >= n:
                    return SHORT, n
                size = buf[i]
                i += 1 + size
                if budget is not None:
                    budget[0] -= size + 1
                    if budget[0] < 0:
                        return SHORT, i
                if not size:
                    break
            if i > n:
                return SHORT, n
        elif b == 0x2C:
            if i + 11 > n:
                return SHORT, n
            width, height = struct.unpack("<HH", buf[i + 5:i + 9])
            lf = buf[i + 9]
            i += 10
            if lf & 0x80:
                i += 3 * (2 << (lf & 7))
            if i >= n:
                return SHORT, n
            res, i = _picture(buf, i, width * height, budget)
            if res != END:
                return res, i
            pictures += 1
        else:
            return ERROR, i


def _picture(buf, i, pixels, budget):
    """Follows one picture's LZW data from its minimum code size byte.
    Returns (END, offset past its block terminator) or (ERROR/SHORT,
    offset)."""
    n = len(buf)
    min_size = buf[i]
    if not 2 <= min_size <= 8 or not pixels:
        return ERROR, i
    if budget is not None:
        budget[0] -= 256              # setting up the code table
        if budget[0] < 0:
            return SHORT, i
    i += 1
    clear = 1 << min_size
    eoi = clear + 1
    size, nxt, prev = min_size + 1, eoi + 1, -1
    lengths = [1] * 4096
    got = 0
    acc = nb = 0
    ended = False
    while True:
        if i >= n:
            return SHORT, n
        block = buf[i]
        start = i
        i += 1
        if not block:
            # The end of the picture's data: every pixel must be there.
            return (END, i) if got == pixels else (ERROR, start)
        if i + block > n:
            return SHORT, n
        if ended:
            return ERROR, start          # data after the end code
        if budget is not None:
            budget[0] -= block
            if budget[0] < 0:
                return SHORT, i
        for byte in buf[i:i + block]:
            acc |= byte << nb
            nb += 8
            while nb >= size and not ended:
                code = acc & ((1 << size) - 1)
                acc >>= size
                nb -= size
                if code == clear:
                    size, nxt, prev = min_size + 1, eoi + 1, -1
                    continue
                if code == eoi:
                    if got != pixels:
                        return ERROR, start
                    ended = True
                    break
                if code < nxt and (code < clear or prev >= 0):
                    length = lengths[code] if code > eoi else 1
                elif code == nxt and prev >= 0:
                    length = lengths[prev] + 1
                else:
                    return ERROR, start
                if prev >= 0 and nxt < 4096:
                    lengths[nxt] = lengths[prev] + 1
                    nxt += 1
                    if nxt == 1 << size and size < 12:
                        size += 1
                prev = code
                got += length
                if got > pixels:
                    return ERROR, start
        i += block
