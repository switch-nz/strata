"""The files Biome keeps its streams in, on macOS 12, iOS 15 and later: one
record after another, each with its time, in one of two layouts that both
have "SEGB" in their header.

    version 1   "SEGB" ends a header of 56 bytes, which starts with where the
                records end. A record has a header of 32 bytes and starts at
                a multiple of 8.
    version 2   (macOS 14, iOS 17) "SEGB" starts a header of 32 bytes. A list
                at the end of the file, backwards, gives where each record
                ends, its state and time. A record has a header of 8 bytes
                and starts at a multiple of 4.

A record is a protocol buffer. When Biome deletes one it marks it and wipes
what it held."""
import math
import struct
import zlib

WRITTEN, DELETED = 1, 3


def is_segb(head):
    return head[:4] == b"SEGB" or head[52:56] == b"SEGB"


def records(data):
    """Each record of a file as (state, seconds since 2001, its bytes or None
    when its checksum says they are not what was written), and whether the
    file is whole. None when the file is not of this kind."""
    if data[:4] == b"SEGB":
        return _second(data)
    if data[52:56] == b"SEGB":
        return _first(data)
    return None


def _checked(blob, crc):
    return blob if zlib.crc32(blob) & 0xFFFFFFFF == crc else None


def _first(data):
    end, at, out = struct.unpack_from("<I", data)[0], 56, []
    whole = end <= len(data)
    while at + 32 <= min(end, len(data)):
        size, state, when, _, crc, _ = struct.unpack_from("<iiddIi", data, at)
        if size < 0 or at + 32 + size > len(data):
            return out, False
        if size or state:
            out.append((state, when,
                        _checked(data[at + 32:at + 32 + size], crc)))
        at = (at + 32 + size + 7) & ~7
    return out, whole


def _second(data):
    if len(data) < 32:
        return [], False
    count = struct.unpack_from("<i", data, 4)[0]
    if count < 0 or 32 + 16 * count > len(data):
        return [], False
    listed = [struct.unpack_from("<iid", data, len(data) - 16 * (i + 1))
              for i in range(count)]
    at, out, whole = 32, [], True
    for end, state, when in sorted(listed, key=lambda e: e[0]):
        end += 32
        if end < at or end > len(data) - 16 * count:
            whole = False
            continue
        if end >= at + 8:
            crc = struct.unpack_from("<I", data, at)[0]
            out.append((state, when, _checked(data[at + 8:end], crc)))
            at = (end + 3) & ~3
    return out, whole


def fields(data):
    """A protocol buffer's fields as {number: [value]}, or None when the
    bytes are not one. Whole numbers are as stored, without a sign."""
    out, at, size = {}, 0, len(data)

    def number(at):
        got = shift = 0
        while at < size and shift < 70:
            b = data[at]
            got |= (b & 0x7F) << shift
            at += 1
            if b < 0x80:
                return got, at
            shift += 7
        raise ValueError

    try:
        while at < size:
            key, at = number(at)
            kind = key & 7
            if kind == 0:
                value, at = number(at)
            elif kind in (1, 5):
                n = 8 if kind == 1 else 4
                value = struct.unpack_from("<d" if n == 8 else "<f",
                                           data, at)[0]
                at += n
            elif kind == 2:
                n, at = number(at)
                if at + n > size:
                    return None
                value, at = data[at:at + n], at + n
            else:
                return None
            if not key >> 3:
                return None
            out.setdefault(key >> 3, []).append(value)
    except (ValueError, struct.error):
        return None
    return out


def text(got, number):
    """A field's text, or None."""
    v = (got.get(number) or [None])[0]
    if not isinstance(v, bytes) or not v:
        return None
    try:
        return v.decode("utf-8")
    except UnicodeDecodeError:
        return None


def real(got, number):
    v = (got.get(number) or [None])[0]
    return v if isinstance(v, float) and math.isfinite(v) else None


def whole(got, number):
    v = (got.get(number) or [None])[0]
    return v if isinstance(v, int) else None
