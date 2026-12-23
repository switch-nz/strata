"""Where the breaks are inside one checksummed part of a carved file: the
arithmetic behind carve.py's gap search for PNG chunks and ZIP members.

One break inside a part leaves one unknown once the size of the gap is known
(where the part breaks), and trying every sector boundary is cheap. Two
breaks leave three (both places, and how the total divides between the two
gaps). Trying every combination would be far too slow, so:

  * against a CRC over the bytes themselves (a PNG chunk, a stored ZIP
    member) the two breaks separate: the CRC of the rejoined bytes is a
    term that depends on the first break XOR a term that depends on the
    second, so each side is worked out once and the two are matched
    (crc_two_breaks);
  * against a CRC over inflated data (a deflated ZIP member) the first
    break is near where inflating fails, and the second near where it
    fails again (inflate_two_breaks).

With that many combinations a 32-bit CRC can agree by chance, so what these
yield are candidates: the caller confirms them with a second check."""

import functools
import struct
import zlib

PAIR_SHORT = 512          # boundaries up to which each has its own map
INFLATE_WINDOW = 512      # break points kept to retry, per member
INFLATE_COPY = 4096       # what copying an inflater costs, as bytes fed

def crc_breaks(data, lo, points, gap, hi, want, steps):
    """Yields each break point e1 (from points, all in [lo, hi], ascending)
    for which the CRC-32 of data[lo:e1] + data[e1 + gap:hi + gap] is want.
    Walks the points from last to first carrying the CRC of the bytes after
    the break, and the operator that shifts a CRC across that many bytes,
    so each point costs a fixed amount of work rather than a pass over the
    rest of the region. steps is a one-item budget list, decremented."""
    if not points:
        return
    prefix, crc, prev = [], zlib.crc32(data[lo:points[0]]), points[0]
    for e1 in points:
        crc = zlib.crc32(data[prev:e1], crc)
        prev = e1
        prefix.append(crc)
    tail_end, suffix, shift = hi + gap, 0, _gf2_identity()
    for idx in range(len(points) - 1, -1, -1):
        steps[0] -= 1
        if steps[0] < 0:
            return
        e1 = points[idx]
        block = data[e1 + gap:tail_end]
        tail_end = e1 + gap
        suffix ^= _gf2_apply(shift, zlib.crc32(block))
        shift = _gf2_compose(shift, _zeros_shift(len(block)))
        if suffix ^ _gf2_apply(shift, prefix[idx]) == want:
            yield e1

# CRC-32 is affine in its starting value: crc32(B, c) == crc32(B, 0) ^
# L(c), where L is a linear map on 32-bit values that depends only on
# len(B). These keep L as the images of the 32 unit vectors.

def _gf2_apply(mat, vec):
    out, i = 0, 0
    while vec:
        if vec & 1:
            out ^= mat[i]
        vec >>= 1
        i += 1
    return out

def _gf2_compose(a, b):
    return [_gf2_apply(a, col) for col in b]

def _gf2_identity():
    return [1 << i for i in range(32)]

_ZEROS_SHIFT = {}

def _zeros_shift(length):
    mat = _ZEROS_SHIFT.get(length)
    if mat is None:
        zeros = bytes(length)
        base = zlib.crc32(zeros)
        mat = [zlib.crc32(zeros, 1 << i) ^ base for i in range(32)]
        if len(_ZEROS_SHIFT) < 64:
            _ZEROS_SHIFT[length] = mat
    return mat

def _gf2_inverse(mat):
    """The inverse of an invertible map, by elimination on its columns."""
    rows, inv = list(mat), _gf2_identity()
    for bit in range(32):
        at = next(i for i in range(bit, 32) if rows[i] >> bit & 1)
        rows[bit], rows[at] = rows[at], rows[bit]
        inv[bit], inv[at] = inv[at], inv[bit]
        for i in range(32):
            if i != bit and rows[i] >> bit & 1:
                rows[i] ^= rows[bit]
                inv[i] ^= inv[bit]
    return inv

def _tables(mat):
    """The map as four 256-entry tables, one per byte of its argument."""
    out = []
    for base in range(0, 32, 8):
        t = [0]
        for bit in range(8):
            col = mat[base + bit]
            t += [v ^ col for v in t]
        out.append(t)
    return out

def _map(tables, values):
    a, b, c, d = tables
    return [a[v & 255] ^ b[v >> 8 & 255] ^ c[v >> 16 & 255] ^ d[v >> 24]
            for v in values]

@functools.lru_cache(maxsize=512)
def _unshift_map(sector, i):
    """S^-i, S being the shift over one sector: S^-128 as often as it goes
    into i, then one step at a time from there."""
    if i == 0:
        return _gf2_identity()
    step = 128 if i % 128 == 0 else 1
    by = _gf2_inverse(_zeros_shift(sector * step))
    return _gf2_compose(by, _unshift_map(sector, i - step))

@functools.lru_cache(maxsize=512)
def _unshift(sector, i):
    return _tables(_unshift_map(sector, i))

def crc_two_breaks(data, lo, points, total, hi, want, sector, steps):
    """Yields each (e1, g1, e2) for which the CRC-32 of data[lo:e1] +
    data[e1 + g1:e2 + g1] + data[e2 + total:hi + total] is want: two breaks,
    at e1 and (once the first gap is out) e2, whose gaps come to total.
    points are the sector boundaries in [lo, hi], ascending. steps is a
    one-item budget list, decremented by the work done.

    Let r(x) be the CRC register after data[lo:x], S the map that runs a
    register over one sector of zeros, and q(i) = S^-i r(i-th boundary).
    The register after the rejoined bytes is then, up to one fixed map,
        q(i1) ^ S^j q(i1 + j)  ^  S^j q(i2 + j) ^ S^J q(i2 + J)
    with j and J the sizes of the first gap and of both, in sectors. For
    each j the first half depends only on i1 and the second only on i2, so
    the pairs that give the wanted CRC are the values the two halves have in
    common."""
    m, span = len(points), total // sector
    if m < 2 or span < 2 or total % sector or hi + total > len(data):
        return
    ones = 0xFFFFFFFF
    shift = _zeros_shift(sector)
    crc, prev, regs = 0, lo, []
    for i in range(m + span):
        x = points[0] + i * sector
        crc = zlib.crc32(data[prev:x], crc)
        prev = x
        regs.append(crc ^ ones)
    last = zlib.crc32(data[prev:hi + total], crc) ^ ones

    def q(i):
        return _gf2_apply(_unshift_map(sector, i // 128 * 128),
                          _gf2_apply(_unshift_map(sector, i % 128), regs[i]))
    goal = _gf2_apply(_gf2_inverse(_zeros_shift(hi - points[0])),
                      want ^ ones ^ last)
    whole = _zeros_shift(total)
    second = [v ^ goal for v in _map(
        _tables(whole), [q(i) for i in range(span, span + m)])]
    first = [q(i) for i in range(m)]
    # S^j q(i + j) for every i, one list per j. Written S^-i r(i + j) it is
    # one fixed map per boundary, so a short part, the usual case, needs
    # only a few maps however large the gaps.
    if m <= PAIR_SHORT:
        maps = [_unshift(sector, i) for i in range(m)]
        cost = m + 16

        def rows():
            for lo_j in range(1, span, 256):
                hi_j = min(span, lo_j + 256)
                yield from zip(*[_map(t, regs[i + lo_j:i + hi_j])
                                 for i, t in enumerate(maps)])
    else:
        cost = m + 400

        def rows():
            power = _gf2_identity()
            every = [q(i) for i in range(m + span)]
            for j in range(1, span):
                power = _gf2_compose(shift, power)
                yield _map(_tables(power), every[j:j + m])
    for j, moved in enumerate(rows(), 1):
        steps[0] -= cost
        if steps[0] < 0:
            return
        left = [a ^ b for a, b in zip(first, moved)]
        right = [a ^ b for a, b in zip(second, moved)]
        common = set(left).intersection(right)
        if not common:
            continue
        for i1, v in enumerate(left):
            if v not in common:
                continue
            for i2 in range(i1 + 1, m):
                if right[i2] == v:
                    steps[0] -= 1
                    if steps[0] < 0:
                        return
                    yield points[i1], j * sector, points[i2]

def _inflate_marks(data, start, points, stop, usize, budget):
    """Inflates the raw deflate stream at data[start:] straight through, any
    gap included, and returns (break point, inflater, bytes out, CRC so far)
    for each point reached before it fails, or None once budget runs out.
    Only the last INFLATE_WINDOW points are kept."""
    if not points:
        return []
    d = zlib.decompressobj(-15)
    got, crc, pos = 0, 0, start
    saved = []
    step = points[1] - points[0] if len(points) > 1 else 512
    marks = list(points)
    m = points[-1] + step
    while m < stop:
        marks.append(m)
        m += step
    marks.append(stop)
    for i, m in enumerate(marks):
        if m > pos:
            budget[0] -= m - pos
            if budget[0] < 0:
                return None
            try:
                out = d.decompress(data[pos:m], usize + 1 - got)
            except zlib.error:
                break
            pos = m
            got += len(out)
            crc = zlib.crc32(out, crc)
            if d.unconsumed_tail or got > usize:
                break
        if i < len(points):
            saved.append((m, d.copy(), got, crc))
            if len(saved) > INFLATE_WINDOW:
                saved.pop(0)
        if d.eof:
            break
    return saved

def inflate_breaks(data, start, points, gap, end, usize, want, budget):
    """Yields break points e1 for which the raw deflate stream
    data[start:e1] + data[e1 + gap:end + gap] inflates to exactly usize
    bytes with CRC-32 want. The stream is first inflated straight through,
    gap included: it inflates cleanly up to the break, and usually fails
    soon after it, once the gap's unrelated bytes are read as deflate data.
    So the points just before that failure are tried first, latest first,
    each from a saved copy of the inflater. budget is a one-item list of
    compressed bytes that may be fed."""
    saved = _inflate_marks(data, start, points, min(len(data), end + gap),
                           usize, budget)
    for e1, state, n, k in reversed(saved or []):
        if _inflate_end(data, state, n, k, e1 + gap, end + gap, usize, want,
                        budget):
            yield e1
        if budget[0] < 0:
            return

def _inflate_end(data, state, n, k, p, stop, usize, want, budget):
    """Whether inflating data[p:stop] from a saved state (n bytes out so
    far, CRC k) ends exactly there with usize bytes and CRC want."""
    c = state.copy()
    while p < stop:
        piece = data[p:min(p + 8192, stop)]
        budget[0] -= len(piece)
        if budget[0] < 0 or not piece:
            return False
        p += len(piece)
        try:
            out = c.decompress(piece, usize + 1 - n)
        except zlib.error:
            return False
        n += len(out)
        k = zlib.crc32(out, k)
        if c.unconsumed_tail or n > usize:
            return False
    return c.eof and not c.unused_data and n == usize and \
        k & 0xFFFFFFFF == want

def inflate_two_breaks(data, start, points, total, end, usize, want, sector,
                       budget):
    """Yields each (e1, g1, e2), as crc_two_breaks does, for which the raw
    deflate stream at start, with both gaps out, ends at end and inflates to
    usize bytes with CRC-32 want. budget is a one-item list of compressed
    bytes that may be fed; copying an inflater is charged as well."""
    span = total // sector
    if span < 2 or total % sector or end + total > len(data):
        return
    saved = _inflate_marks(data, start, points, len(data), usize, budget)
    for e1, state, n0, k0 in reversed(saved or []):
        for g1 in range(sector, total, sector):
            # The middle piece: follow it a sector at a time until it stops
            # inflating, keeping the state at each place it could end.
            c, n, k, e2, ends = state.copy(), n0, k0, e1, []
            while e2 + sector <= points[-1]:
                budget[0] -= sector + INFLATE_COPY
                if budget[0] < 0:
                    return
                try:
                    out = c.decompress(data[e2 + g1:e2 + g1 + sector],
                                       usize + 1 - n)
                except zlib.error:
                    break
                n += len(out)
                k = zlib.crc32(out, k)
                if c.unconsumed_tail or n > usize or c.eof:
                    break
                e2 += sector
                ends.append((e2, c.copy(), n, k))
                if len(ends) > INFLATE_WINDOW:
                    ends.pop(0)
            for e2, c, n, k in reversed(ends):
                budget[0] -= INFLATE_COPY
                if _inflate_end(data, c, n, k, e2 + total, end + total,
                                usize, want, budget):
                    yield e1, g1, e2
                if budget[0] < 0:
                    return

def png_image_ok(buf, end, whole):
    """A second check on a rejoined PNG, independent of its chunk CRCs: its
    image data (every IDAT up to end) inflates without error and, if whole,
    ends with the zlib checksum agreeing and exactly as many bytes as the
    picture's size in its IHDR calls for. buf[:end] must be chunks that have
    been walked."""
    if buf[12:16] != b"IHDR" or len(buf) < 33:
        return False
    w, h, depth, colour, _, _, laced = struct.unpack(">IIBBBBB", buf[16:29])
    planes = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(colour)
    if planes is None or laced > 1:
        return False
    want = 0
    for x0, y0, dx, dy in _ADAM7 if laced else ((0, 0, 1, 1),):
        cols, rows = (w - x0 + dx - 1) // dx, (h - y0 + dy - 1) // dy
        if cols > 0 and rows > 0:
            want += rows * (1 + (cols * planes * depth + 7) // 8)
    d, got, pos = zlib.decompressobj(), 0, 8
    while pos + 12 <= end:
        nxt = pos + 12 + struct.unpack(">I", buf[pos:pos + 4])[0]
        if buf[pos + 4:pos + 8] == b"IDAT":
            part = buf[pos + 8:nxt - 4]
            while part:
                try:
                    got += len(d.decompress(part, 1 << 20))
                except zlib.error:
                    return False
                part = d.unconsumed_tail
                if got > want:
                    return False
        pos = nxt
    return not whole or (d.eof and not d.unused_data and got == want)

_ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
          (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))
