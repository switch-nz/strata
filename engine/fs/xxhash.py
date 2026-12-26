"""XXH64, one of the checksums a Btrfs volume can be made with. From the
published description of the algorithm."""

import struct

P1, P2, P3, P4, P5 = (0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F,
                      0x165667B19E3779F9, 0x85EBCA77C2B2AE63,
                      0x27D4EB2F165667C5)
ALL = (1 << 64) - 1


def _round(acc, word):
    acc = acc + word * P2 & ALL
    return ((acc << 31 | acc >> 33) & ALL) * P1 & ALL


def xxh64(data, seed=0):
    whole = len(data) // 32 * 32
    if whole:
        a, b, c, d = (seed + P1 + P2 & ALL, seed + P2 & ALL, seed,
                      seed - P1 & ALL)
        for w, x, y, z in struct.iter_unpack("<QQQQ", data[:whole]):
            a = a + w * P2 & ALL
            a = ((a << 31 | a >> 33) & ALL) * P1 & ALL
            b = b + x * P2 & ALL
            b = ((b << 31 | b >> 33) & ALL) * P1 & ALL
            c = c + y * P2 & ALL
            c = ((c << 31 | c >> 33) & ALL) * P1 & ALL
            d = d + z * P2 & ALL
            d = ((d << 31 | d >> 33) & ALL) * P1 & ALL
        h = sum((v << n | v >> 64 - n) & ALL for v, n in
                ((a, 1), (b, 7), (c, 12), (d, 18))) & ALL
        for v in (a, b, c, d):
            h = (h ^ _round(0, v)) * P1 + P4 & ALL
    else:
        h = seed + P5 & ALL
    h = h + len(data) & ALL
    at = whole
    while at + 8 <= len(data):
        h ^= _round(0, struct.unpack_from("<Q", data, at)[0])
        h = ((h << 27 | h >> 37) & ALL) * P1 + P4 & ALL
        at += 8
    if at + 4 <= len(data):
        h ^= struct.unpack_from("<I", data, at)[0] * P1 & ALL
        h = ((h << 23 | h >> 41) & ALL) * P2 + P3 & ALL
        at += 4
    for byte in data[at:]:
        h ^= byte * P5 & ALL
        h = ((h << 11 | h >> 53) & ALL) * P1 & ALL
    h = (h ^ h >> 33) * P2 & ALL
    h = (h ^ h >> 29) * P3 & ALL
    return h ^ h >> 32
