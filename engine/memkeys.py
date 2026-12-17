"""AES keys left in a memory image, found by their key schedules, and
tried against the case's encrypted volumes.

Software that encrypts with AES keeps the key expanded into its round
keys (the key schedule): 176 bytes for a 128-bit key, 240 for a 256-bit
one. Each round key word after the first few is the XOR of two earlier
words, so a schedule can be recognised wherever it lies, and checked
exactly: expanding its first 16 or 32 bytes must give back every one of
the following bytes. Nothing about any operating system's structures is
assumed. BitLocker's and LUKS's volume keys sit in memory this way while
the volume is mounted.

A key found here is a candidate, nothing more. It unlocks a volume only
if the volume's own check accepts it (BitLocker: the decrypted volume
header shows a file system; LUKS: the key matches the header's digest).
Keys live only in the running session: they are never written to the
case, its log or an export (the log records a short fingerprint).
"""

import hashlib
import re
import struct

from . import native
from .crypto import aes

CHUNK = 1 << 20
SCHEDULE = {16: 176, 32: 240}
OVERLAP = 256
MAX_KEYS = 4096
# Pairs for two-key modes (XTS): the two schedules lie close together.
PAIR_DISTANCE = 0x1000

# Ten round-key word groups in a row with the XOR relation holding on
# three words of each four (128-bit) or six of each eight (256-bit,
# which the same pattern finds as it holds on 3 of every 4 there too).
_RUN = re.compile(rb"(?:\x00{12}[\x00-\xff]{4}){10}")


def _words_swapped(data):
    """The same bytes with each 4-byte word reversed (a schedule kept as
    native little-endian words)."""
    n = len(data) // 4
    return struct.pack(">%dI" % n, *struct.unpack("<%dI" % n, data[:n * 4]))


def _expanded(key):
    a = aes.AES(key)
    return struct.pack(">%dI" % len(a.ek), *a.ek)


def check_schedule(data, size):
    """The key if `data` starts with the whole schedule of a `size`-byte
    AES key (in byte order, or as native little-endian words), else
    None. A key with almost no variety in it (memory filled with one
    pattern) is not taken."""
    need = SCHEDULE[size]
    if len(data) < need:
        return None
    block = bytes(data[:need])
    for form in (block, _words_swapped(block)):
        key = form[:size]
        if len(set(key)) < size // 2:
            continue
        if _expanded(key) == form:
            return key
    return None


def _candidates(chunk):
    """Offsets where a schedule may start (see `_candidates_py`, the
    reference); the native sidecar's scan when it is loaded."""
    if native.available():
        try:
            return native.aes_schedule_candidates(chunk)
        except native.NativeError:
            pass
    return _candidates_py(chunk)


def _candidates_py(chunk):
    """Offsets in `chunk` where a schedule may start: the XOR relations of
    a 128-bit schedule (w[i] = w[i-4] ^ w[i-1]) or a 256-bit one
    (w[i] = w[i-8] ^ w[i-1]) hold over ten round keys."""
    n = len(chunk)
    v = int.from_bytes(chunk, "little")
    mask = (1 << (8 * n)) - 1
    out = set()
    for near, far in ((12, 16), (28, 32)):
        r = (v ^ (v >> (8 * near)) ^ (v >> (8 * far))) & mask
        rel = r.to_bytes(n, "little")
        for m in _RUN.finditer(rel):
            # The relation is first checked one word in: the schedule
            # starts one word (128) or five words (256) of key earlier.
            for back in (4, 0):
                at = m.start() - back
                # Most matches are memory of one repeated value (zeros
                # above all), where the relation holds trivially.
                if at >= 0 and len(set(chunk[at:at + 16])) >= 8:
                    out.add(at)
    return sorted(out)


def find_keys(phys, progress=None, cancelled=None):
    """AES keys whose schedules are in the captured memory:
    [{"key": bytes, "bits", "offset" (physical), "byte_order":
    "bytes" | "words"}], each key once (its first place)."""
    runs = phys.runs_present() if hasattr(phys, "runs_present") else \
        [(0, getattr(phys, "size", 0))]
    total = sum(n for _, n in runs) or 1
    done = 0
    seen = {}
    for start, length in runs:
        pos = start
        end = start + length
        while pos < end:
            if cancelled is not None and cancelled():
                return list(seen.values())
            take = min(CHUNK + OVERLAP, end - pos)
            chunk = phys.read_at(pos, take)
            if chunk and chunk.count(0) != len(chunk):
                for at in _candidates(chunk):
                    for size in (32, 16):
                        key = check_schedule(chunk[at:], size)
                        if key is None:
                            continue
                        if key not in seen:
                            swapped = chunk[at:at + size] != key
                            seen[key] = {
                                "key": key, "bits": size * 8,
                                "offset": pos + at,
                                "byte_order": "words" if swapped
                                else "bytes"}
                        break
                    if len(seen) >= MAX_KEYS:
                        return list(seen.values())
            step = min(CHUNK, end - pos)
            pos += step
            done += step
            if progress is not None:
                progress(done / total)
    return list(seen.values())


def fingerprint(key):
    """A short name for a key that does not give the key away."""
    return hashlib.sha256(bytes(key)).hexdigest()[:16]


def material(kind, mode, key_bytes, keys):
    """Key material to try on a volume, from found keys: (bytes, the
    found keys it uses). kind "bitlocker" or "luks"; mode the volume's
    mode ("xts", "cbc-diffuser", "cbc" or a LUKS cipher mode);
    key_bytes the volume's key size in bytes (for LUKS XTS, both keys
    together)."""
    out = []
    xts = mode == "xts" or str(mode).startswith("xts")
    half = key_bytes // 2 if (xts and kind == "luks") else key_bytes
    sized = [k for k in keys if len(k["key"]) == half]
    if xts or mode == "cbc-diffuser":
        for a in sized:
            for b in sized:
                if a is b or abs(a["offset"] - b["offset"]) > PAIR_DISTANCE:
                    continue
                if mode == "cbc-diffuser":
                    out.append((a["key"].ljust(0x20, b"\0") + b["key"],
                                (a, b)))
                else:
                    out.append((a["key"] + b["key"], (a, b)))
    else:
        for a in sized:
            out.append((a["key"], (a,)))
    return out


def try_keys(volume, kind, keys, progress=None):
    """Try found keys on a locked volume through its own check
    (restore_key). The found keys that unlocked it, or None."""
    mode = getattr(volume, "mode", None) if kind == "bitlocker" else \
        getattr(volume, "cipher_mode", None)
    size = getattr(volume, "key_bytes", None)
    if not size or mode is None:
        return None
    tries = material(kind, mode, size, keys)
    for i, (key, used) in enumerate(tries):
        if progress is not None:
            progress(i / max(1, len(tries)))
        if volume.restore_key(key):
            return used
    return None
