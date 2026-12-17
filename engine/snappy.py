"""Raw Snappy and LZ4 block decompression, standard library only.

AFF4 Standard images (Evimetry, the aff4 C++ imager, pyaff4) compress each
chunk with Snappy or LZ4 as often as with zlib. Both are simple byte-oriented
LZ77 formats; these decoders follow the published format descriptions
(github.com/google/snappy, format_description.txt; github.com/lz4/lz4,
doc/lz4_Block_format.md) and were checked against the reference libraries
(python-snappy, lz4) and against the AFF4 reference images.

Both refuse anything malformed -- an offset before the start of the output,
a length past the end of the input, or output beyond `limit` -- rather than
returning a guess."""


from . import native


class CorruptStream(ValueError):
    pass


def _copy_match(out, offset, length):
    if offset <= 0 or offset > len(out):
        raise CorruptStream("match offset %d outside %d bytes of output"
                            % (offset, len(out)))
    start = len(out) - offset
    if offset >= length:
        out += out[start:start + length]
        return
    # overlapping copy: the pattern repeats
    while length > 0:
        take = min(offset, length)
        out += out[start:start + take]
        length -= take


def snappy_decompress(data, limit):
    """The bytes of one raw (unframed) Snappy block. `limit` is the most
    output accepted. Uses the native sidecar when it is loaded; a block it
    refuses is decoded again in pure Python, so the error raised is this
    module's own."""
    if native.available() and limit >= 0:
        try:
            return native.snappy_decompress(data, limit)
        except native.NativeError:
            pass
    return _snappy_decompress_py(data, limit)


def _snappy_decompress_py(data, limit):
    data = bytes(data)
    n = len(data)
    pos = 0
    size = 0
    shift = 0
    while True:
        if pos >= n or shift > 35:
            raise CorruptStream("length header is truncated")
        b = data[pos]
        pos += 1
        size |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    if size > limit:
        raise CorruptStream("block declares %d bytes, more than %d"
                            % (size, limit))
    out = bytearray()
    while pos < n:
        tag = data[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:                       # literal
            length = tag >> 2
            if length >= 60:
                extra = length - 59
                if pos + extra > n:
                    raise CorruptStream("literal length is truncated")
                length = int.from_bytes(data[pos:pos + extra], "little")
                pos += extra
            length += 1
            if pos + length > n:
                raise CorruptStream("literal runs past the input")
            out += data[pos:pos + length]
            pos += length
        else:
            if kind == 1:
                if pos + 1 > n:
                    raise CorruptStream("copy is truncated")
                length = 4 + ((tag >> 2) & 7)
                offset = ((tag >> 5) << 8) | data[pos]
                pos += 1
            elif kind == 2:
                if pos + 2 > n:
                    raise CorruptStream("copy is truncated")
                length = (tag >> 2) + 1
                offset = data[pos] | (data[pos + 1] << 8)
                pos += 2
            else:
                if pos + 4 > n:
                    raise CorruptStream("copy is truncated")
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos:pos + 4], "little")
                pos += 4
            _copy_match(out, offset, length)
        if len(out) > size:
            raise CorruptStream("output runs past the declared %d bytes"
                                % size)
    if len(out) != size:
        raise CorruptStream("%d bytes decoded, %d declared"
                            % (len(out), size))
    return bytes(out)


def lz4_block_decompress(data, limit):
    """The bytes of one LZ4 block (no frame header). `limit` is the most
    output accepted. Native when loaded, as snappy_decompress."""
    if native.available() and limit >= 0:
        try:
            return native.lz4_block_decompress(data, limit)
        except native.NativeError:
            pass
    return _lz4_block_decompress_py(data, limit)


def _lz4_block_decompress_py(data, limit):
    data = bytes(data)
    n = len(data)
    pos = 0
    out = bytearray()
    while pos < n:
        token = data[pos]
        pos += 1
        length = token >> 4
        if length == 15:
            while True:
                if pos >= n:
                    raise CorruptStream("literal length is truncated")
                b = data[pos]
                pos += 1
                length += b
                if b != 255:
                    break
        if pos + length > n:
            raise CorruptStream("literal runs past the input")
        out += data[pos:pos + length]
        pos += length
        if len(out) > limit:
            raise CorruptStream("output runs past %d bytes" % limit)
        if pos == n:
            break                           # the last sequence has no match
        if pos + 2 > n:
            raise CorruptStream("match offset is truncated")
        offset = data[pos] | (data[pos + 1] << 8)
        pos += 2
        length = token & 15
        if length == 15:
            while True:
                if pos >= n:
                    raise CorruptStream("match length is truncated")
                b = data[pos]
                pos += 1
                length += b
                if b != 255:
                    break
        length += 4
        if len(out) + length > limit:
            raise CorruptStream("output runs past %d bytes" % limit)
        _copy_match(out, offset, length)
    return bytes(out)
