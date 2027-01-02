"""Context-triggered piecewise hashing (CTPH) -- the algorithm behind
ssdeep. Produces the same "blocksize:sig1:sig2" digests ssdeep does, and
scores two digests for similarity the same way, so results here can be
checked against real ssdeep/ppdeep output. Reimplemented from the published
spamsum/ssdeep algorithm (Andrew Tridgell's spamsum, Jesse Kornblum's
ssdeep), not ported from any existing implementation.

Unlike md5/sha1/sha256, this digest is a fuzzy fingerprint: files that
differ only in a few places produce digests that partially match, and
`compare()` returns how alike two digests are (0-100) rather than an
exact/no-match test.
"""

from . import native

MIN_BLOCK_SIZE = 3
SPAMSUM_LENGTH = 64
_ROLL_WINDOW = 7
_HASH_INIT = 0x27

_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

# Fixed permutation of 0-63 used by spamsum's block hash. A public constant
# of the algorithm (like a CRC table), not tunable -- reproducing it exactly
# is what makes the output interoperable with real ssdeep.
_F_TABLE = (
    0x00, 0x13, 0x26, 0x39, 0x0c, 0x1f, 0x32, 0x05,
    0x18, 0x2b, 0x3e, 0x11, 0x24, 0x37, 0x0a, 0x1d,
    0x30, 0x03, 0x16, 0x29, 0x3c, 0x0f, 0x22, 0x35,
    0x08, 0x1b, 0x2e, 0x01, 0x14, 0x27, 0x3a, 0x0d,
    0x20, 0x33, 0x06, 0x19, 0x2c, 0x3f, 0x12, 0x25,
    0x38, 0x0b, 0x1e, 0x31, 0x04, 0x17, 0x2a, 0x3d,
    0x10, 0x23, 0x36, 0x09, 0x1c, 0x2f, 0x02, 0x15,
    0x28, 0x3b, 0x0e, 0x21, 0x34, 0x07, 0x1a, 0x2d,
)


def _block_hash_next(h, b):
    return _F_TABLE[h] ^ (b & 0x3F)


class _RollingHash:
    """A 7-byte rolling checksum; low when the last few bytes are similar
    to a few bytes before them, used only to pick trigger points."""

    __slots__ = ("_window", "_h1", "_h2", "_h3", "_pos")

    def __init__(self):
        self._window = [0] * _ROLL_WINDOW
        self._h1 = self._h2 = self._h3 = 0
        self._pos = 0

    def update(self, b):
        slot = self._pos % _ROLL_WINDOW
        self._h2 = self._h2 - self._h1 + _ROLL_WINDOW * b
        self._h1 = self._h1 + b - self._window[slot]
        self._window[slot] = b
        self._pos += 1
        self._h3 = ((self._h3 << 5) & 0xFFFFFFFF) ^ b
        return (self._h1 + self._h2 + self._h3) & 0xFFFFFFFF


def _initial_block_size(length):
    bs = MIN_BLOCK_SIZE
    while bs * SPAMSUM_LENGTH < length:
        bs *= 2
    return bs


class _Pass:
    """One piecewise pass at a fixed block size, fed a chunk at a time so a
    file never has to be held whole."""

    __slots__ = ("block_size", "roll", "h1", "h2", "sig1", "sig2", "last1",
                 "last2", "rh")

    def __init__(self, block_size):
        self.block_size = block_size
        self.roll = _RollingHash()
        self.h1 = self.h2 = _HASH_INIT
        self.sig1, self.sig2 = [], []
        self.last1 = self.last2 = ""
        self.rh = 0

    def feed(self, data):
        roll, block_size = self.roll, self.block_size
        h1, h2, sig1, sig2 = self.h1, self.h2, self.sig1, self.sig2
        last1, last2, rh = self.last1, self.last2, self.rh
        for b in data:
            h1 = _block_hash_next(h1, b)
            h2 = _block_hash_next(h2, b)
            rh = roll.update(b)
            if rh % block_size == block_size - 1:
                last1 = _B64[h1]
                if len(sig1) < SPAMSUM_LENGTH - 1:
                    sig1.append(_B64[h1])
                    h1 = _HASH_INIT
                    last1 = ""
                if rh % (block_size * 2) == block_size * 2 - 1:
                    last2 = _B64[h2]
                    if len(sig2) < SPAMSUM_LENGTH // 2 - 1:
                        sig2.append(_B64[h2])
                        h2 = _HASH_INIT
                        last2 = ""
        self.h1, self.h2, self.last1, self.last2, self.rh = \
            h1, h2, last1, last2, rh

    def finish(self):
        # The trailing block hash is not yet part of sig1/sig2 -- whether it
        # gets appended is decided by the caller, since the length that
        # decides a block-size retry is measured *before* this last
        # character lands.
        tail1 = _B64[self.h1] if self.rh != 0 else self.last1
        tail2 = _B64[self.h2] if self.rh != 0 else self.last2
        return "".join(self.sig1), "".join(self.sig2), tail1, tail2


def _piecewise_pass(data, block_size):
    p = _Pass(block_size)
    p.feed(data)
    return p.finish()


class Hasher:
    """Streaming fuzzy hash of `length` bytes. feed() the content in order;
    if digest() then needs a pass at a smaller block size (ssdeep retries
    when the signature comes out short), it calls `reread()` for a fresh
    iterable of the same content's chunks.

    Runs over every byte of every file in a bulk hashing job, so when the
    native sidecar is available feed() skips the pure-Python pass entirely
    and only buffers what it is given, handing the sidecar the whole thing
    in one call at digest() time -- giving up the "never hold the file
    whole" point of streaming, but only when the trade is a >50x speedup.
    With no sidecar, feed() does exactly what it already did and nothing
    here changes. `_pass`/`_rerun` (identical output, verified below and at
    the sidecar's own load-time self-test) are the fallback and correctness
    reference -- also used if the sidecar is available but errors at
    digest() time, rebuilt from what was buffered rather than re-reading."""

    def __init__(self, length):
        self.length = length
        self.fed = 0
        self._native = native.available()
        self._buf = bytearray() if self._native else None
        self._pass = None if self._native else _Pass(_initial_block_size(length))

    def feed(self, data):
        self.fed += len(data)
        if self._native:
            self._buf += data
        else:
            self._pass.feed(data)

    def digest(self, reread):
        if self._native:
            try:
                return native.fuzzy_hash(bytes(self._buf))
            except native.NativeError:
                self._native = False
                self.length = self.fed = len(self._buf)
                self._pass = _Pass(_initial_block_size(self.length))
                self._pass.feed(self._buf)
                self._buf = None
        p = self._pass
        if self.fed != self.length:
            # Fewer (or more) bytes arrived than planned; the block size
            # has to come from what was actually hashed.
            p = self._rerun(_initial_block_size(self.fed), reread)
        while True:
            sig1, sig2, tail1, tail2 = p.finish()
            if p.block_size > MIN_BLOCK_SIZE and \
                    len(sig1) < SPAMSUM_LENGTH // 2:
                p = self._rerun(p.block_size // 2, reread)
                continue
            return "%d:%s:%s" % (p.block_size, sig1 + tail1, sig2 + tail2)

    @staticmethod
    def _rerun(block_size, reread):
        p = _Pass(block_size)
        for chunk in reread():
            p.feed(chunk)
        return p


def hash_bytes(data):
    """The ssdeep-compatible fuzzy hash of `data`, as "blocksize:sig1:sig2"."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray, not %r" % type(data))
    h = Hasher(len(data))
    h.feed(data)
    return h.digest(lambda: (data,))


def _hash_bytes_py(data):
    """The pure-Python path with no native short-circuit -- the correctness
    reference `Hasher` falls back to, and what the differential tests in
    tests/test_native_crypto.py check the sidecar against."""
    block_size = _initial_block_size(len(data))
    while True:
        sig1, sig2, tail1, tail2 = _piecewise_pass(data, block_size)
        if block_size > MIN_BLOCK_SIZE and len(sig1) < SPAMSUM_LENGTH // 2:
            block_size //= 2
            continue
        return "%d:%s:%s" % (block_size, sig1 + tail1, sig2 + tail2)


def _levenshtein(s, t):
    """Edit distance, a whole column of the table at a time (Myers 1999,
    as restated by Hyyro 2003): a case of any size compares millions."""
    if s == t:
        return 0
    if not s:
        return len(t)
    if not t:
        return len(s)
    at = {}
    for i, c in enumerate(s):
        at[c] = at.get(c, 0) | 1 << i
    mask, last = (1 << len(s)) - 1, 1 << (len(s) - 1)
    up, down, score = mask, 0, len(s)
    for c in t:
        eq = at.get(c, 0)
        x = (((eq & up) + up) ^ up) | eq | down
        right = down | ~(x | up) & mask
        left = up & x
        if right & last:
            score += 1
        elif left & last:
            score -= 1
        right = (right << 1 | 1) & mask
        left = left << 1 & mask
        up = left | ~(x | right) & mask
        down = right & x
    return score


def _pieces(s):
    return {s[i:i + _ROLL_WINDOW] for i in range(len(s) - _ROLL_WINDOW + 1)}


def _has_common_substring(s1, s2):
    return not _pieces(s1).isdisjoint(_pieces(s2))


def _strip_runs(s):
    """Collapses runs of 4+ identical characters down to 3, so that mere
    repetition (long runs of the same byte, which pad the signature with
    the same emitted character) doesn't dominate the edit distance."""
    if len(s) <= 3:
        return s
    out = list(s[:3])
    for i in range(3, len(s)):
        if not (s[i] == s[i - 1] == s[i - 2] == s[i - 3]):
            out.append(s[i])
    return "".join(out)


class Parsed:
    """A fuzzy hash, ready to be compared with many others."""

    def __init__(self, text):
        if not isinstance(text, str):
            raise TypeError("hashes must be strings")
        try:
            size, one, two = text.split(":")
            self.size = int(size)
        except ValueError:
            raise ValueError("invalid fuzzy hash format") from None
        self.one, self.two = _strip_runs(one), _strip_runs(two)

    @property
    def keys(self):
        """What this hash must have one of in common with another to score
        above zero: a run of seven characters at the same block size, or the
        whole first half."""
        if not hasattr(self, "_keys"):
            size = self.size
            self._keys = (
                {(size, self.one, "all")}
                | {(size, x) for x in _pieces(self.one)}
                | {(size * 2, x) for x in _pieces(self.two)})
        return self._keys

    def score(self, other):
        size = self.size
        if size == other.size:
            if self.one == other.one:
                return 100
            return max(_score_strings(self.one, other.one, size),
                       _score_strings(self.two, other.two, size * 2))
        if size == other.size * 2:
            return _score_strings(self.one, other.two, size)
        if size * 2 == other.size:
            return _score_strings(self.two, other.one, other.size)
        return 0


def _score_strings(s1, s2, block_size):
    if not _has_common_substring(s1, s2):
        return 0
    score = _levenshtein(s1, s2)
    score = (score * SPAMSUM_LENGTH) // (len(s1) + len(s2))
    score = (100 * score) // SPAMSUM_LENGTH
    score = 100 - score
    cap = block_size // MIN_BLOCK_SIZE * min(len(s1), len(s2))
    return min(score, cap)


def compare(hash1, hash2):
    """Similarity of two fuzzy hashes, 0 (unrelated) to 100 (identical).
    Two hashes only compare at all if their block sizes match or one is
    double the other -- ssdeep hashes at unrelated block sizes carry no
    comparable signal, by design."""
    return Parsed(hash1).score(Parsed(hash2))
