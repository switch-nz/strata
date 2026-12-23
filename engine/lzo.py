"""Raw LZO1X decompression, standard library only.

Btrfs offers LZO beside zlib and Zstandard. The format is described in the
kernel's Documentation/staging/lzo.rst: runs of literal bytes and copies of
earlier output, where the last two bits of each copy say how many literals
follow it. Checked against files the kernel's own compressor wrote.

Anything malformed, or output beyond `limit`, is refused rather than
guessed at."""

from .snappy import CorruptStream, _copy_match


def lzo1x_decompress(data, limit):
    """(the bytes of one block, how much of `data` it took)"""
    data = bytes(data)
    out = bytearray()
    at, state = 0, 0

    def more(t, base):
        """A length too large for its code: zero bytes, each worth 255, and
        one that is not."""
        nonlocal at
        start = at
        while data[at] == 0:
            at += 1
        t += (at - start) * 255 + base + data[at]
        at += 1
        return t

    def literals(n):
        nonlocal at
        if at + n > len(data) or len(out) + n > limit:
            raise CorruptStream("LZO literals run past the end")
        out.extend(data[at:at + n])
        at += n

    try:
        if data[0] > 17:
            at = 1
            n = data[0] - 17
            literals(n)
            state = min(n, 4)
        while True:
            t = data[at]
            at += 1
            if t < 16:
                if state == 0:
                    literals((more(0, 15) if t == 0 else t) + 3)
                    state = 4
                    continue
                far = (t >> 2) + (data[at] << 2) + 1
                at += 1
                size = 2
                if state == 4:
                    far, size = far + 2048, 3
                state = t & 3
            elif t >= 64:
                far = 1 + (t >> 2 & 7) + (data[at] << 3)
                at += 1
                size, state = (t >> 5) + 1, t & 3
            else:
                if t >= 32:
                    size = (t & 31 or more(0, 31)) + 2
                    far = 1
                else:
                    size = (t & 7 or more(0, 7)) + 2
                    far = (t & 8) << 11
                word = data[at] | data[at + 1] << 8
                at += 2
                far += word >> 2
                state = word & 3
                if t < 32:
                    if far == 0:
                        return bytes(out), at       # the end marker
                    far += 16384
            if len(out) + size > limit:
                raise CorruptStream("LZO output is too long")
            _copy_match(out, far, size)
            literals(state)
    except IndexError:
        raise CorruptStream("the LZO data is cut short")
