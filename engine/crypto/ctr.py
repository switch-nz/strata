"""AES in counter mode, and the tag of GCM.

The cipher is worked out for all blocks of a run at once, a bit of each at a
time: eight long integers each hold one bit of every byte. Python works on
those in a few steps, however long they are, so this is many times faster
than going block by block."""

from functools import lru_cache

from .aes import AES, RCON, SBOX

BATCH = 8192            # blocks at a time


def _schedule(key):
    """The round keys, 16 bytes each."""
    n = len(key) // 4
    if len(key) not in (16, 24, 32):
        raise ValueError("bad AES key length %d" % len(key))
    words = [key[i:i + 4] for i in range(0, len(key), 4)]
    for i in range(n, 4 * (n + 7)):
        w = words[-1]
        if i % n == 0:
            w = bytes(SBOX[b] for b in w[1:] + w[:1])
            w = bytes((w[0] ^ RCON[i // n - 1],)) + w[1:]
        elif n > 6 and i % n == 4:
            w = bytes(SBOX[b] for b in w)
        words.append(bytes(a ^ b for a, b in zip(w, words[i - n])))
    return [b"".join(words[i:i + 4]) for i in range(0, len(words), 4)]


# For a byte, each of its bits in the lowest bit of a byte of its own.
_BITS = [bytes(v >> bit & 1 for v in range(256)) for bit in range(8)]


def _planes(raw):
    """One integer for each bit of the bytes. A byte in it has that bit of
    eight bytes of `raw`, which are an eighth of its length apart."""
    part = len(raw) // 8
    out = []
    for t in _BITS:
        bits, p = raw.translate(t), 0
        for i in range(8):
            p |= int.from_bytes(bits[i * part:i * part + part],
                                "little") << i
        out.append(p)
    return out


def _bytes(planes, part):
    low = int.from_bytes(b"\1" * part, "little")
    out = []
    for i in range(8):
        got = 0
        for bit, p in enumerate(planes):
            got |= (p >> i & low) << bit
        out.append(got.to_bytes(part, "little"))
    return b"".join(out)


def _sbox(x, ones):
    """The AES substitution (Boyar and Peralta's circuit). x[0] is the lowest
    bit."""
    u7, u6, u5, u4, u3, u2, u1, u0 = x
    y14 = u3 ^ u5
    y13 = u0 ^ u6
    y9 = u0 ^ u3
    y8 = u0 ^ u5
    t0 = u1 ^ u2
    y1 = t0 ^ u7
    y4 = y1 ^ u3
    y12 = y13 ^ y14
    y2 = y1 ^ u0
    y5 = y1 ^ u6
    y3 = y5 ^ y8
    t1 = u4 ^ y12
    y15 = t1 ^ u5
    y20 = t1 ^ u1
    y6 = y15 ^ u7
    y10 = y15 ^ t0
    y11 = y20 ^ y9
    y7 = u7 ^ y11
    y17 = y10 ^ y11
    y19 = y10 ^ y8
    y16 = t0 ^ y11
    y21 = y13 ^ y16
    y18 = u0 ^ y16
    t2 = y12 & y15
    t3 = y3 & y6
    t4 = t3 ^ t2
    t5 = y4 & u7
    t6 = t5 ^ t2
    t7 = y13 & y16
    t8 = y5 & y1
    t9 = t8 ^ t7
    t10 = y2 & y7
    t11 = t10 ^ t7
    t12 = y9 & y11
    t13 = y14 & y17
    t14 = t13 ^ t12
    t15 = y8 & y10
    t16 = t15 ^ t12
    t17 = t4 ^ t14
    t18 = t6 ^ t16
    t19 = t9 ^ t14
    t20 = t11 ^ t16
    t21 = t17 ^ y20
    t22 = t18 ^ y19
    t23 = t19 ^ y21
    t24 = t20 ^ y18
    t25 = t21 ^ t22
    t26 = t21 & t23
    t27 = t24 ^ t26
    t28 = t25 & t27
    t29 = t28 ^ t22
    t30 = t23 ^ t24
    t31 = t22 ^ t26
    t32 = t31 & t30
    t33 = t32 ^ t24
    t34 = t23 ^ t33
    t35 = t27 ^ t33
    t36 = t24 & t35
    t37 = t36 ^ t34
    t38 = t27 ^ t36
    t39 = t29 & t38
    t40 = t25 ^ t39
    t41 = t40 ^ t37
    t42 = t29 ^ t33
    t43 = t29 ^ t40
    t44 = t33 ^ t37
    t45 = t42 ^ t41
    z0 = t44 & y15
    z1 = t37 & y6
    z2 = t33 & u7
    z3 = t43 & y16
    z4 = t40 & y1
    z5 = t29 & y7
    z6 = t42 & y11
    z7 = t45 & y17
    z8 = t41 & y10
    z9 = t44 & y12
    z10 = t37 & y3
    z11 = t33 & y4
    z12 = t43 & y13
    z13 = t40 & y5
    z14 = t29 & y2
    z15 = t42 & y9
    z16 = t45 & y14
    z17 = t41 & y8
    t46 = z15 ^ z16
    t47 = z10 ^ z11
    t48 = z5 ^ z13
    t49 = z9 ^ z10
    t50 = z2 ^ z12
    t51 = z2 ^ z5
    t52 = z7 ^ z8
    t53 = z0 ^ z3
    t54 = z6 ^ z7
    t55 = z16 ^ z17
    t56 = z12 ^ t48
    t57 = t50 ^ t53
    t58 = z4 ^ t46
    t59 = z3 ^ t54
    t60 = t46 ^ t57
    t61 = z14 ^ t57
    t62 = t52 ^ t58
    t63 = t49 ^ t58
    t64 = z4 ^ t59
    t65 = t61 ^ t62
    t66 = z1 ^ t63
    s0 = t59 ^ t63
    s6 = t56 ^ t62 ^ ones
    s7 = t48 ^ t60 ^ ones
    t67 = t64 ^ t65
    s3 = t53 ^ t66
    s4 = t51 ^ t66
    s5 = t47 ^ t65
    s1 = t64 ^ s3 ^ ones
    s2 = t55 ^ t67 ^ ones
    return [s7, s6, s5, s4, s3, s2, s1, s0]


@lru_cache(maxsize=4)
def _masks(count):
    """What moves the bytes of `count` times eight blocks. In each block's 16 bytes, byte
    r + 4c goes where byte r + 4(c + r) was."""
    def mask(picked):
        return int.from_bytes(bytes(255 if i in picked else 0
                                    for i in range(16)) * count, "little")
    rows = [mask((0, 4, 8, 12))]
    for r in (1, 2, 3):
        # The part that moves down within the block, and what wraps around.
        rows.append((mask([r + 4 * c for c in range(4) if c >= r]),
                     mask([r + 4 * c for c in range(4) if c < r]),
                     32 * r, 128 - 32 * r))
    turn = [(mask([i for i in range(16) if i % 4 >= n]),
             mask([i for i in range(16) if i % 4 < n]), 8 * n, 32 - 8 * n)
            for n in (1, 2, 3)]
    return mask(range(16)), rows, turn


@lru_cache(maxsize=16)
def _keys(key, count):
    return [_planes(k * count * 8) for k in _schedule(key)]


def _encrypt(key, raw):
    """Every 16 bytes of `raw`, each on its own. There are a multiple of
    eight of them."""
    count = len(raw) // 128
    ones, (row0, *rows), turn = _masks(count)
    keys = _keys(key, count)
    x = [a ^ b for a, b in zip(_planes(raw), keys[0])]
    for n, k in enumerate(keys[1:], 1):
        x = _sbox(x, ones)
        x = [p & row0 | (p & rows[0][0]) >> rows[0][2] |
             (p & rows[0][1]) << rows[0][3] |
             (p & rows[1][0]) >> rows[1][2] |
             (p & rows[1][1]) << rows[1][3] |
             (p & rows[2][0]) >> rows[2][2] |
             (p & rows[2][1]) << rows[2][3] for p in x]
        if n < len(keys) - 1:
            # Each byte becomes 2a + 3b + c + d of the four in its column,
            # which is a + b doubled, and b + c + d.
            b, c, d = ([(p & m) >> down | (p & w) << up for p in x]
                       for m, w, down, up in turn)
            t = [p ^ q for p, q in zip(x, b)]
            high = t[7]
            double = [high, t[0] ^ high, t[1], t[2] ^ high, t[3] ^ high,
                      t[4], t[5], t[6]]
            x = [e ^ f ^ g ^ h for e, f, g, h in zip(double, b, c, d)]
        x = [a ^ b for a, b in zip(x, k)]
    return _bytes(x, count * 16)


def _stream(key, nonce, first, count):
    """`count` blocks of key stream. The counter is what the nonce leaves of
    the 16 bytes."""
    width = 16 - len(nonce)
    out = []
    for at in range(first, first + count, BATCH):
        n = min(BATCH, first + count - at)
        if n < 4:
            cipher = AES(key)
            out += [cipher.encrypt_block(nonce + i.to_bytes(width, "big"))
                    for i in range(at, at + n)]
            continue
        size = -(-n // 64) * 64         # few different lengths to prepare for
        last = (1 << 8 * width) - 1
        raw = b"".join([nonce + (i & last).to_bytes(width, "big")
                        for i in range(at, at + size)])
        out.append(_encrypt(key, raw)[:n * 16])
    return b"".join(out)


def crypt(key, nonce, first, data):
    """`data` encrypted or decrypted, which are the same."""
    if not data:
        return b""
    ks = _stream(key, nonce, first, -(-len(data) // 16))[:len(data)]
    return (int.from_bytes(data, "little") ^
            int.from_bytes(ks, "little")).to_bytes(len(data), "little")


def gcm_tag(key, nonce, data, aad=b""):
    """The 16-byte tag for a nonce of 12 bytes. For short data only."""
    cipher = AES(key)
    h = int.from_bytes(cipher.encrypt_block(bytes(16)), "big")
    y = 0
    for part in (aad, data, None):
        if part is None:
            part = (len(aad) * 8).to_bytes(8, "big") + \
                (len(data) * 8).to_bytes(8, "big")
        for i in range(0, len(part), 16):
            y ^= int.from_bytes(part[i:i + 16].ljust(16, b"\0"), "big")
            z, v = 0, h
            for bit in range(127, -1, -1):
                if y >> bit & 1:
                    z ^= v
                v = v >> 1 ^ (0xE1 << 120 if v & 1 else 0)
            y = z
    s = cipher.encrypt_block(nonce + b"\0\0\0\1")
    return (y ^ int.from_bytes(s, "big")).to_bytes(16, "big")
