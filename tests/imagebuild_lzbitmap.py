"""Writes LZBITMAP streams, for tests. It uses everything the format has
rather than aim for size: `plain` chunks hold their bytes as they are. Linux's
driver reads all of them; macOS, which writes other ones, refuses some."""

from engine import lzbitmap

CHUNK = lzbitmap.MAX_CHUNK


def _u24(n):
    return n.to_bytes(3, "little")


def _steps(data, begin, end):
    """[(bitmap, distance bytes, given bytes)] for each eight bytes."""
    seen, distance, out = {}, 8, []
    for at in range(begin, end, 8):
        piece = data[at:min(at + 8, end)]
        there = seen.get(piece[:4])
        wide = b""
        if there is not None and 0 < at - there < 65536 and \
                at - there != distance:
            distance = at - there
            wide = distance.to_bytes(1 if distance < 256 else 2, "little")
        bitmap, given = 0, bytearray()
        for i, b in enumerate(piece):
            if at + i < distance or data[at + i - distance] != b:
                bitmap |= 1 << i
                given.append(b)
        for i in range(8):
            seen[data[at + i:at + i + 4]] = at + i
        out.append((bitmap, wide, bytes(given)))
    return out


def _chunk(data, begin, end):
    steps = _steps(data, begin, end)
    count = {}
    for bitmap, wide, _given in steps:
        key = (bitmap, len(wide))
        count[key] = count.get(key, 0) + 1
    # Those used once stay out of the table, to be read from their own area.
    table = [k for k in sorted(count, key=count.get, reverse=True)
             if count[k] > 1][:12]
    picks, once, i = [], bytearray(), 0
    while i < len(steps):
        key = (steps[i][0], len(steps[i][1]))
        run = 1
        while i + run < len(steps) and key == (
                steps[i + run][0], len(steps[i + run][1])):
            run += 1
        pick = table.index(key) + 3 if key in table else key[1]
        if run < 4 or end - begin - i * 8 <= 8:
            run = 1
        picks.append(pick)
        if pick < 3:
            once += bytes([key[0]]) * run
        if run > 1:
            picks.append(15)
            left = run - 4
            while left >= 15:
                picks.append(15)
                left -= 15
            picks.append(left)
        i += run
    picks += [0] * (len(picks) % 2)
    given = b"".join(s[2] for s in steps)
    wide = b"".join(s[1] for s in steps)
    half = bytes(a | b << 4 for a, b in zip(picks[::2], picks[1::2]))
    bits = sum((k[0] | k[1] << 8) << 10 * n for n, k in enumerate(table))
    one = lzbitmap.FULL_HEAD + len(given)
    two = one + len(wide)
    three = two + len(once)
    body = (given + wide + bytes(once) + half
            + bits.to_bytes(lzbitmap.TABLE, "little"))
    return b"".join(map(_u24, (lzbitmap.FULL_HEAD + len(body), end - begin,
                               one, two, three))) + body


def plain(data):
    return _u24(len(data) + 6) + _u24(len(data)) + data


def encode(data):
    out = [lzbitmap.MAGIC]
    for begin in range(0, len(data), CHUNK):
        end = min(begin + CHUNK, len(data))
        # The plain one if both are as long: its length is what marks it.
        out.append(min(plain(data[begin:end]), _chunk(data, begin, end),
                       key=len))
    out.append(plain(b""))
    return b"".join(out)
