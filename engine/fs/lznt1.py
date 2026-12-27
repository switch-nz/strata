from .. import native

CHUNK_SIZE = 4096
SIGNATURE = 0x3000

def _split(position):
    length_mask = 0xFFF
    offset_shift = 12
    while position >= 0x10:
        position >>= 1
        length_mask >>= 1
        offset_shift -= 1
    return length_mask, offset_shift

def decompress_chunk(body):
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        flags = body[i]
        i += 1
        for bit in range(8):
            if i >= n:
                break
            if not (flags >> bit) & 1:
                out.append(body[i])
                i += 1
                continue
            if i + 1 >= n:
                return bytes(out)
            token = body[i] | (body[i + 1] << 8)
            i += 2
            length_mask, offset_shift = _split(len(out) - 1)
            length = (token & length_mask) + 3
            offset = (token >> offset_shift) + 1
            if offset > len(out):
                return bytes(out)
            for _ in range(length):
                out.append(out[-offset])
    return bytes(out)

def decompress(data, expected_size=None):
    """The bytes an LZNT1 stream decodes to (padded or cut to
    `expected_size` when given). Uses the native sidecar when it is loaded;
    `_decompress_py` is the reference it is tested against."""
    if native.available() and (expected_size is None or expected_size >= 0):
        try:
            return native.lznt1_decompress(data, expected_size)
        except native.NativeError:
            pass
    return _decompress_py(data, expected_size)

def _headers(data, count):
    """(offset of the body, size, compressed) of up to `count` chunks, and
    where the last one ends; stops at the first that cannot be a chunk."""
    out, i = [], 0
    while len(out) < count and i + 2 <= len(data):
        header = data[i] | (data[i + 1] << 8)
        size = (header & 0x0FFF) + 1
        if not header or header & 0x7000 != SIGNATURE or \
                i + 2 + size > len(data):
            break
        out.append((i + 2, size, bool(header & 0x8000)))
        i += 2 + size
    return out, i

def decompress_checked(data, expected_size):
    """(content, bytes of it that could not be decoded). `decompress` takes
    whatever it is given; this one says when it is not, or not all, LZNT1:
    the clusters of a deleted file that other data has overwritten, say.
    What cannot be decoded is zeros, and each chunk after damage stays at
    its own place."""
    count = -(-expected_size // CHUNK_SIZE)
    chunks, end = _headers(data, count)
    if len(chunks) == count:
        whole = decompress(data[:end])
        if expected_size <= len(whole) <= count * CHUNK_SIZE:
            return whole[:expected_size], 0
    out, bad = bytearray(), 0
    for n in range(count):
        want = min(CHUNK_SIZE, expected_size - n * CHUNK_SIZE)
        got = b""
        if n < len(chunks):
            at, size, packed = chunks[n]
            got = data[at:at + size]
            if packed:
                got = decompress_chunk(got)
            if len(got) > CHUNK_SIZE:       # no chunk holds more: not LZNT1
                got = b""
        got = got[:want]
        bad += want - len(got)
        out += got + bytes(want - len(got))
    return bytes(out), bad

def _decompress_py(data, expected_size=None):
    out = bytearray()
    i = 0
    n = len(data)
    while i + 2 <= n:
        header = data[i] | (data[i + 1] << 8)
        i += 2
        if header == 0:
            break
        size = (header & 0x0FFF) + 1
        compressed = bool(header & 0x8000)
        body = data[i:i + size]
        if len(body) < size:
            break
        i += size
        out += decompress_chunk(body) if compressed else body
        if expected_size is not None and len(out) >= expected_size:
            break
    if expected_size is not None:
        if len(out) < expected_size:
            out += b"\x00" * (expected_size - len(out))
        return bytes(out[:expected_size])
    return bytes(out)
