"""Triple DES (EDE, three keys) in CBC mode, for the short key records that
older formats wrap so. FIPS 46-3. Slow: not for the content of a disk."""

_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
       62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
       61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_FP = [_IP.index(i) + 1 for i in range(1, 65)]
_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13,
      12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
      24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
        10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
        26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
        51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
# Each S-box as its 64 values, row by row.
_S = [[int(c, 16) for c in rows] for rows in (
    "e4d12fb83a6c5907" "0f74e2d1a6cb9538" "41e8d62bfc973a50"
    "fc8249175b3ea06d",
    "f18e6b34972dc05a" "3d47f28ec01a69b5" "0e7ba4d158c6932f"
    "d8a13f42b67c05e9",
    "a09e63f51dc7b428" "d709346a285ecbf1" "d6498f30b12c5ae7"
    "1ad069874fe3b52c",
    "7de3069a1285bc4f" "d8b56f03472c1ae9" "a690cb7df13e5284"
    "3f06a1d8945bc72e",
    "2c417ab6853fd0e9" "eb2c47d150fa3986" "421bad78f9c5630e"
    "b8c71e2d6f09a453",
    "c1af92680d34e75b" "af427c9561de0b38" "9ef528c3704a1db6"
    "432c95fabe17608d",
    "4b2ef08d3c975a61" "d0b7491ae35c2f86" "14bdc37eaf680592"
    "6bd814a7950fe23c",
    "d2846fb1a93e50c7" "1fd8a374c56b0e92" "7b419ce206adf358"
    "21e74a8dfc90356b")]


def _pick(value, width, table):
    out = 0
    for i in table:
        out = out << 1 | value >> (width - i) & 1
    return out


def _subkeys(key):
    cd = _pick(int.from_bytes(key, "big"), 64, _PC1)
    c, d = cd >> 28, cd & 0xFFFFFFF
    out = []
    for n in _SHIFTS:
        c = (c << n | c >> (28 - n)) & 0xFFFFFFF
        d = (d << n | d >> (28 - n)) & 0xFFFFFFF
        out.append(_pick(c << 28 | d, 56, _PC2))
    return out


def _block(value, keys):
    value = _pick(value, 64, _IP)
    left, right = value >> 32, value & 0xFFFFFFFF
    for key in keys:
        x = _pick(right, 32, _E) ^ key
        f = 0
        for i, box in enumerate(_S):
            six = x >> (42 - 6 * i) & 63
            f = f << 4 | box[(six & 32) | (six & 1) << 4 | six >> 1 & 15]
        left, right = right, left ^ _pick(f, 32, _P)
    return _pick(right << 32 | left, 64, _FP)


def _schedules(key):
    if len(key) != 24:
        raise ValueError("triple DES needs a key of 24 bytes")
    return [_subkeys(key[i:i + 8]) for i in (0, 8, 16)]


def cbc_decrypt(key, iv, data):
    if len(data) % 8 or len(iv) != 8:
        raise ValueError("not whole blocks")
    one, two, three = _schedules(key)
    out, last = bytearray(), int.from_bytes(iv, "big")
    for at in range(0, len(data), 8):
        block = int.from_bytes(data[at:at + 8], "big")
        x = _block(_block(_block(block, three[::-1]), two), one[::-1])
        out += (x ^ last).to_bytes(8, "big")
        last = block
    return bytes(out)


def cbc_encrypt(key, iv, data):
    """For the tests, which make images of their own."""
    if len(data) % 8 or len(iv) != 8:
        raise ValueError("not whole blocks")
    one, two, three = _schedules(key)
    out, last = bytearray(), int.from_bytes(iv, "big")
    for at in range(0, len(data), 8):
        x = int.from_bytes(data[at:at + 8], "big") ^ last
        last = _block(_block(_block(x, one), two[::-1]), three)
        out += last.to_bytes(8, "big")
    return bytes(out)
