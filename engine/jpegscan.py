"""Checks that a baseline JPEG's compressed image data decodes, without
building the picture.

A JPEG has no checksum, so the carver cannot confirm a rejoined photo the
way it confirms a PNG or a ZIP. What it can do is follow the Huffman-coded
data itself: every code must be one the file's own tables define, no block
may hold more than 64 coefficients, restart markers must come after exactly
the number of blocks the file declares and in sequence, and the data must
run out, padded with one bits, at the end-of-image marker exactly when the
last block of the picture is complete. Unrelated data read as part of the
image breaks one of those rules quickly; a reassembly that keeps every one
of them all the way to the end marker is the photo's own data in order.

Only sequential (baseline and extended) Huffman-coded JPEGs with one scan
holding every component are followed -- what cameras and most software
write. Progressive and arithmetic-coded files, and files with several
scans, are not, and are never reported as decoding.

The checker does not compute coefficients or pixels: the values that follow
each code are skipped, which is all a check of the layout needs."""

import struct

# run() results.
END = "end"          # the data decodes to the end-of-image marker
ERROR = "error"      # the data cannot be this image's from here on
SHORT = "short"      # the data ran out before the image was complete

_SOF_SEQUENTIAL = (0xC0, 0xC1)        # baseline, extended (Huffman)
_SOF_OTHER = set(range(0xC2, 0xD0)) - {0xC4, 0xC8, 0xCC}
_LUT_CACHE = {}


class Scan:
    """What the headers say about the one scan: where its data starts, the
    Huffman table each block of an MCU is read with, how many MCUs the
    picture has and the restart interval."""

    def __init__(self, start, blocks, mcus, restart, columns):
        self.start = start
        self.blocks = blocks
        self.mcus = mcus
        self.restart = restart
        self.columns = columns          # MCUs per row

    def initial(self):
        """Decoder state at the start of the scan data."""
        return (self.start, 0, 0, 0, 0)


def _lut(spec):
    """A 65536-entry table from a 16-bit look-ahead to (code length << 8 |
    symbol), 0 where no code starts with those bits; None if the table's
    counts overflow the code space."""
    lut = _LUT_CACHE.get(spec)
    if lut is not None:
        return lut
    counts, symbols = spec[:16], spec[16:]
    lut = [0] * 65536
    code, k = 0, 0
    for length in range(1, 17):
        for _ in range(counts[length - 1]):
            if code >= 1 << length:
                return None
            span = 1 << (16 - length)
            start = code << (16 - length)
            lut[start:start + span] = [(length << 8) | symbols[k]] * span
            code += 1
            k += 1
        code <<= 1
    if len(_LUT_CACHE) > 32:
        _LUT_CACHE.clear()
    _LUT_CACHE[spec] = lut
    return lut


def parse(buf):
    """The Scan of a JPEG starting at buf[0] (its start-of-image marker),
    or None when the headers do not parse or the file is not one this
    module follows."""
    if buf[:2] != b"\xff\xd8":
        return None
    i, n = 2, len(buf)
    frame, tables, restart = None, {}, 0
    try:
        while i + 4 <= n:
            if buf[i] != 0xFF:
                return None
            marker = buf[i + 1]
            if marker == 0xFF:
                i += 1
                continue
            seg = struct.unpack(">H", buf[i + 2:i + 4])[0]
            if seg < 2 or i + 2 + seg > n:
                return None
            body = buf[i + 4:i + 2 + seg]
            if marker in _SOF_SEQUENTIAL:
                if frame is not None:
                    return None
                height, width, nf = struct.unpack(">HHB", body[1:6])
                if body[0] != 8 or not height or not width or \
                        not 1 <= nf <= 4 or seg != 8 + 3 * nf:
                    return None
                comps = []
                for c in range(nf):
                    cid, hv = body[6 + 3 * c], body[7 + 3 * c]
                    h, v = hv >> 4, hv & 15
                    if not 1 <= h <= 4 or not 1 <= v <= 4:
                        return None
                    comps.append((cid, h, v))
                frame = (width, height, comps)
            elif marker in _SOF_OTHER:
                return None
            elif marker == 0xC4:
                j = 0
                while j < len(body):
                    tc, th = body[j] >> 4, body[j] & 15
                    counts = body[j + 1:j + 17]
                    total = sum(counts)
                    if tc > 1 or th > 3 or len(counts) < 16 or \
                            j + 17 + total > len(body):
                        return None
                    spec = bytes(counts) + body[j + 17:j + 17 + total]
                    for s in body[j + 17:j + 17 + total]:
                        # DC sizes run to 11, AC sizes to 10.
                        if (tc == 0 and s > 11) or (tc == 1 and s & 15 > 10):
                            return None
                    lut = _lut(spec)
                    if lut is None:
                        return None
                    tables[(tc, th)] = lut
                    j += 17 + total
            elif marker == 0xDD:
                if seg != 4:
                    return None
                restart = struct.unpack(">H", body)[0]
            elif marker == 0xDA:
                return _scan(buf, i + 2 + seg, body, frame, tables, restart)
            elif marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7 or \
                    marker == 0x01:
                return None
            i += 2 + seg
    except (struct.error, IndexError):
        return None
    return None


def _scan(buf, start, body, frame, tables, restart):
    if frame is None:
        return None
    width, height, comps = frame
    ns = body[0]
    if ns != len(comps) or len(body) != 4 + 2 * ns:
        return None                       # one scan per component: not followed
    ss, se, a = body[1 + 2 * ns], body[2 + 2 * ns], body[3 + 2 * ns]
    if ss != 0 or se != 63 or a != 0:
        return None
    by_id = dict((c[0], c) for c in comps)
    hmax = max(c[1] for c in comps)
    vmax = max(c[2] for c in comps)
    blocks = []
    for k in range(ns):
        cid, sel = body[1 + 2 * k], body[2 + 2 * k]
        if cid not in by_id:
            return None
        dc, ac = tables.get((0, sel >> 4)), tables.get((1, sel & 15))
        if dc is None or ac is None:
            return None
        _, h, v = by_id[cid]
        count = h * v if ns > 1 else 1
        blocks.extend([(dc, ac, k)] * count)
    if ns > 1:
        columns = -(-width // (8 * hmax))
        mcus = columns * -(-height // (8 * vmax))
    else:
        _, h, v = comps[0]
        columns = -(-(-(-width * h // hmax)) // 8)
        mcus = columns * -(-(-(-height * v // vmax)) // 8)
    return Scan(start, tuple(blocks), mcus, restart, columns)


def run(buf, scan, state, budget=None, checkpoint=0, dcs=None, starts=None):
    """Decodes buf from state (pos, acc, bits, mcu, rst), as given by
    Scan.initial() or a checkpoint. Returns (result, pos, checkpoints):
    with END, pos is just past the end-of-image marker; with ERROR, the
    offset at which the data stopped fitting; with SHORT, len(buf).

    With checkpoint, the decoder state is kept at the first MCU boundary
    after each multiple of that many bytes, so that decoding can resume
    from near any point. budget, a one-item list, is decremented by the
    bytes read; decoding stops with SHORT when it runs out.

    With dcs (a list, and decoding from Scan.initial()), the DC value of
    the first block of each MCU -- the brightness of its top-left corner,
    in quantised units -- is appended to it, and with starts, the offset
    each MCU's data starts at (the byte holding its first bit)."""
    preds = [0, 0, 0, 0]
    pos, acc, nb, mcu, rst = state
    n = len(buf)
    blocks, total, interval = scan.blocks, scan.mcus, scan.restart
    cps = []
    next_cp = (pos // checkpoint + 1) * checkpoint if checkpoint else n + 1
    start_pos = pos
    marker = False
    dc_bits = None
    while True:
        if mcu == total or (interval and mcu and mcu % interval == 0 and
                            mcu != state[3]):
            # Padding: fewer than 8 bits, all ones, then the marker.
            if nb >= 8 or (acc & ((1 << nb) - 1)) != (1 << nb) - 1:
                return ERROR, pos, cps
            acc = nb = 0
            if mcu == total:
                while pos + 1 < n and buf[pos] == 0xFF and \
                        buf[pos + 1] == 0xFF:
                    pos += 1
                if pos + 1 >= n:
                    return SHORT, n, cps
                if buf[pos] == 0xFF and buf[pos + 1] == 0xD9:
                    return END, pos + 2, cps
                return ERROR, pos, cps
            if pos + 1 >= n:
                return SHORT, n, cps
            if buf[pos] != 0xFF or buf[pos + 1] != 0xD0 + rst:
                return ERROR, pos, cps
            pos += 2
            rst = (rst + 1) & 7
            marker = False
            preds = [0, 0, 0, 0]
            state = (pos, 0, 0, mcu, rst)
        if pos >= next_cp:
            cps.append((pos, acc & ((1 << nb) - 1), nb, mcu, rst))
            next_cp = (pos // checkpoint + 1) * checkpoint
            if budget is not None:
                budget[0] -= pos - start_pos
                start_pos = pos
                if budget[0] < 0:
                    return SHORT, pos, cps
        if starts is not None:
            starts.append(pos - nb // 8)
        first = True
        for dc, ac, comp in blocks:
            lut = dc
            k = 0
            while True:
                # Fill the look-ahead to 16 bits, stopping at a marker.
                if nb < 16 and not marker:
                    acc &= (1 << nb) - 1
                    while nb < 24:
                        if pos >= n:
                            break
                        b = buf[pos]
                        if b == 0xFF:
                            if pos + 1 >= n:
                                break
                            if buf[pos + 1] == 0:
                                pos += 2
                            else:
                                marker = True
                                break
                        else:
                            pos += 1
                        acc = (acc << 8) | b
                        nb += 8
                if nb >= 16:
                    e = lut[(acc >> (nb - 16)) & 0xFFFF]
                else:
                    e = lut[(acc << (16 - nb)) & 0xFFFF]
                if not e:
                    if not marker and pos >= n - 1:
                        return SHORT, n, cps
                    return ERROR, pos, cps
                length = e >> 8
                size = e & 15
                if k:
                    run_ = (e >> 4) & 15
                    if not size:
                        if run_ == 15:
                            k += 16       # sixteen zeros
                        else:
                            k = 64        # end of block
                    else:
                        k += run_ + 1
                    if k > 64:
                        return ERROR, pos, cps
                else:
                    size = e & 0xFF
                    k = 1
                    lut = ac
                    dc_bits = size
                need = length + size
                if need > nb:
                    # The value's bits run past the look-ahead.
                    if not marker:
                        acc &= (1 << nb) - 1
                        while nb < need:
                            if pos >= n:
                                break
                            b = buf[pos]
                            if b == 0xFF:
                                if pos + 1 >= n:
                                    break
                                if buf[pos + 1] == 0:
                                    pos += 2
                                else:
                                    marker = True
                                    break
                            else:
                                pos += 1
                            acc = (acc << 8) | b
                            nb += 8
                    if need > nb:
                        if not marker and pos >= n - 1:
                            return SHORT, n, cps
                        return ERROR, pos, cps
                nb -= need
                if dc_bits is not None:
                    if dcs is not None:
                        v = acc >> nb & ((1 << dc_bits) - 1)
                        if dc_bits and v < 1 << (dc_bits - 1):
                            v -= (1 << dc_bits) - 1
                        preds[comp] += v
                        if first:
                            dcs.append(preds[comp])
                            first = False
                    dc_bits = None
                if k >= 64:
                    break
        mcu += 1
