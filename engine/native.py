"""ctypes loader for the optional native sidecar.

Strata is pure Python by contract, but AES-XTS sector decrypts, Argon2
unlocks, Marvin32 checksums (over a dirty registry hive's transaction log,
which can run to tens of megabytes) and fuzzy hashing (run on every file in
a bulk hashing job) dominate their respective code paths.  This module
loads a small Rust ``cdylib`` (source in ``native/``; ``native/build.sh``
or ``build.ps1`` places the built library in
``engine/native/<target-triple>/``, which is not checked in) and re-exports
the exact operations the pure-Python modules implement, so
``engine.crypto.aes``, ``engine.crypto.argon2``, ``engine.reglog`` and
``engine.fuzzyhash`` can swap implementations behind their existing
signatures.

The memory-image AES key-schedule scan (``engine/memkeys.py``), event-log
record decoding (``engine/evtx.py``) and the NTFS file listing
(``engine/fs/ntfs.py``, a batch of MFT records per call) follow the same
pattern; a record the sidecar cannot decode exactly as Python would is
handed back and decoded in Python. So do the decompression codecs (LZNT1,
LZXpress Huffman, LZVN, LZFSE, Snappy, LZ4) and the CRC-32C / Fletcher-64
block checksums:
``engine/fs/lznt1.py``, ``engine/lzxpress.py``, ``engine/decmpfs.py``,
``engine/lzfse.py``, ``engine/snappy.py``, ``engine/vhdx.py`` and
``engine/fs/apfs.py`` call the sidecar when it is loaded.  When a decoder
refuses a stream (``NativeError``), those modules run their pure-Python
decoder on the same bytes, so the exception an examiner sees, and its
wording, is always the pure-Python one.

Contract (mirrors the plan's "API parity rule"):

* ``available()`` is True only when a library was found, loaded, and its
  built-in self-test passed.  All failure modes degrade to False, never to a
  raised exception: callers treat native as a pure optimization.
* Every entry point re-raises ``NativeError`` on a nonzero status from the
  library.  The wired-in wrappers in ``engine/crypto/*`` translate that into
  the same exception objects the pure-Python code raises, so caller-visible
  error behavior is identical on both paths.
* ``STRATA_FORCE_PURE=1`` disables the loader entirely — the escape hatch CI
  and tests use to prove the fallback contract.

The library ABI and the error codes below are a mirror of ``native/src/lib.rs``
in the repo; change them together.
"""

import ctypes
import json
import os
import platform
import struct

__all__ = ["available", "NativeError", "argon2_derive", "aes_xts_decrypt",
           "aes_cbc_decrypt", "marvin32", "fuzzy_hash", "lznt1_decompress",
           "lzxpress_decompress", "lzvn_decode", "lzfse_decode",
           "snappy_decompress", "lz4_block_decompress", "crc32c",
           "fletcher64", "aes_schedule_candidates", "evtx_decode_chunk",
           "ntfs_tree_rows"]

_LIBRARY_NAME = {
    "Linux": "libstrata_native.so",
    "Windows": "strata_native.dll",
    "Darwin": "libstrata_native.dylib",
}

# platform.machine() -> Rust target triple directory name.  Keep in sync
# with native/build.sh, which fills engine/native/<triple>/.
_MACHINE_DIR = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "amd64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
    "arm64": "aarch64-unknown-linux-gnu",
}

_DIRNAME_OVERRIDES = {
    ("Windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("Windows", "amd64"): "x86_64-pc-windows-msvc",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Darwin", "amd64"): "x86_64-apple-darwin",
    ("Darwin", "arm64"): "aarch64-apple-darwin",
}

# Error codes returned by the exported functions.  Mirror of
# native/src/lib.rs STRATA_ERR_*.
_OK = 0
_ERR_OOM = 1
_ERR_PARAMS = 2
_ERR_SELFTEST = 3
_ERR_GENERIC = 4
_ERR_DATA = 5

_PARAM_CODES = {_ERR_PARAMS, _ERR_SELFTEST}


class NativeError(Exception):
    """The native sidecar reported an error for one call."""


class _State(object):
    loaded = False
    failed = False
    lib = None


def _candidate_paths():
    system = platform.system()
    name = _LIBRARY_NAME.get(system)
    if not name:
        return
    machine = platform.machine().lower()
    dirname = _DIRNAME_OVERRIDES.get((system, machine)) or \
        _MACHINE_DIR.get(machine)
    if not dirname:
        return
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "native", dirname)
    # The build scripts copy the library to engine/native/<triple>/ next to
    # this module; that is the only place looked.
    yield os.path.join(base, name)


def _bind(lib):
    """Attach prototypes; raises on signature mismatch."""
    u64 = ctypes.c_uint64
    usize = ctypes.c_size_t
    i32 = ctypes.c_int32

    lib.strata_selftest.argtypes = []
    lib.strata_selftest.restype = i32

    lib.strata_argon2_derive.argtypes = [
        ctypes.c_char_p,           # password
        usize,                     # password_len
        ctypes.c_char_p,           # salt
        usize,                     # salt_len
        u64,                       # passes t
        u64,                       # m_kib
        u64,                       # lanes p
        u64,                       # out_len
        i32,                       # kind code (0=d,1=i,2=id)
        i32,                       # version (0x13 / 0x10)
        ctypes.c_char_p,           # secret
        usize,                     # secret_len
        ctypes.c_char_p,           # associated
        usize,                     # associated_len
        ctypes.c_char_p,           # out buffer
    ]
    lib.strata_argon2_derive.restype = i32

    lib.strata_xts_decrypt.argtypes = [
        ctypes.c_char_p,           # key1 (data key)
        ctypes.c_char_p,           # key2 (tweak key)
        usize,                     # key_len (16/24/32 each half)
        u64,                       # start sector
        usize,                     # sector_size
        ctypes.c_char_p,           # data
        usize,                     # data_len
        ctypes.c_char_p,           # out buffer
    ]
    lib.strata_xts_decrypt.restype = i32

    lib.strata_cbc_decrypt.argtypes = [
        ctypes.c_char_p,           # key
        usize,                     # key_len
        ctypes.c_char_p,           # iv (16 bytes)
        ctypes.c_char_p,           # data
        usize,                     # data_len (multiple of 16)
        ctypes.c_char_p,           # out buffer
    ]
    lib.strata_cbc_decrypt.restype = i32

    lib.strata_marvin32.argtypes = [
        ctypes.c_char_p,           # data
        usize,                     # data_len
        u64,                       # seed
        ctypes.POINTER(u64),       # out (one 64-bit word)
    ]
    lib.strata_marvin32.restype = i32

    lib.strata_fuzzy_hash.argtypes = [
        ctypes.c_char_p,           # data
        usize,                     # data_len
        ctypes.c_char_p,           # out buffer
        usize,                     # out buffer capacity
        ctypes.POINTER(usize),     # out: bytes written
    ]
    lib.strata_fuzzy_hash.restype = i32

    # Decoders: (data, data_len, one u64 parameter, &out_ptr, &out_len).
    # The output buffer belongs to the library until strata_free.
    for name in ("strata_lznt1_decompress", "strata_lzxpress_decompress",
                 "strata_lzvn_decode", "strata_lzfse_decode",
                 "strata_snappy_decompress", "strata_lz4_block_decompress"):
        fn = getattr(lib, name)
        fn.argtypes = [ctypes.c_char_p, usize, u64,
                       ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(usize)]
        fn.restype = i32
    lib.strata_free.argtypes = [ctypes.c_void_p, usize]
    lib.strata_free.restype = None

    lib.strata_crc32c.argtypes = [ctypes.c_char_p, usize, ctypes.c_uint32,
                                  ctypes.POINTER(ctypes.c_uint32)]
    lib.strata_crc32c.restype = i32
    lib.strata_fletcher64.argtypes = [ctypes.c_char_p, usize,
                                      ctypes.POINTER(u64)]
    lib.strata_fletcher64.restype = i32

    lib.strata_aes_schedule_candidates.argtypes = [
        ctypes.c_char_p, usize,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(usize)]
    lib.strata_aes_schedule_candidates.restype = i32

    lib.strata_evtx_decode_chunk.argtypes = [
        ctypes.c_char_p, usize, ctypes.c_char_p, usize,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(usize)]
    lib.strata_evtx_decode_chunk.restype = i32

    lib.strata_ntfs_tree_rows.argtypes = [
        ctypes.c_char_p, usize, usize, usize, u64,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(usize)]
    lib.strata_ntfs_tree_rows.restype = i32
    return lib


def _load():
    if _State.loaded or _State.failed:
        return
    if os.environ.get("STRATA_FORCE_PURE"):
        _State.failed = True
        return
    try:
        for path in _candidate_paths():
            if not os.path.exists(path):
                continue
            lib = _bind(ctypes.CDLL(path))
            if lib.strata_selftest() != _OK:
                continue
            _State.lib = lib
            break
    except Exception:
        _State.lib = None
    if _State.lib is None:
        _State.failed = True
    else:
        _State.loaded = True


def available():
    """True when the native sidecar is loaded and self-tested."""
    _load()
    return _State.loaded


def _require():
    if not available():
        raise NativeError("native crypto sidecar not available")
    return _State.lib


def argon2_derive(password, salt, *, t, m_kib, p, out_len, kind, version,
                  secret, associated):
    """Argon2 via the sidecar; raises NativeError on failure.

    ``kind`` is the code from ``argon2.KIND_CODE``.  The wrapper in
    ``engine.crypto.argon2`` maps error codes to its own exception types.
    """
    lib = _require()
    out = ctypes.create_string_buffer(int(out_len))
    rc = lib.strata_argon2_derive(
        password, len(password), salt, len(salt),
        t, m_kib, p, out_len, kind, version,
        secret, len(secret), associated, len(associated),
        out)
    if rc != _OK:
        raise NativeError(_code_name(rc))
    return out.raw


def aes_xts_decrypt(key1, key2, start_sector, data, sector_size=None):
    """XTS-decrypt full sectors via the sidecar; raises NativeError."""
    lib = _require()
    if len(key1) != len(key2):
        raise NativeError("XTS key halves must match")
    if sector_size is None:
        sector_size = len(data)
    out = ctypes.create_string_buffer(len(data))
    rc = lib.strata_xts_decrypt(
        key1, key2, len(key1), start_sector, sector_size, data, len(data),
        out)
    if rc != _OK:
        raise NativeError(_code_name(rc))
    return out.raw


def marvin32(data, seed):
    """Marvin32 (the registry/transaction-log checksum) via the sidecar;
    raises NativeError. `seed` is the full 64-bit seed; returns a 64-bit
    unsigned int, same as engine.reglog's pure-Python implementation."""
    lib = _require()
    out = ctypes.c_uint64(0)
    rc = lib.strata_marvin32(data, len(data), seed & 0xFFFFFFFFFFFFFFFF,
                             ctypes.byref(out))
    if rc != _OK:
        raise NativeError(_code_name(rc))
    return out.value


def fuzzy_hash(data):
    """The ssdeep-compatible fuzzy hash via the sidecar; raises NativeError.
    Returns the "blocksize:sig1:sig2" string, same as
    engine.fuzzyhash._hash_bytes_py."""
    lib = _require()
    cap = 256                     # generous: the format tops out near 110
    out = ctypes.create_string_buffer(cap)
    out_len = ctypes.c_size_t(0)
    rc = lib.strata_fuzzy_hash(data, len(data), out, cap,
                               ctypes.byref(out_len))
    if rc != _OK:
        raise NativeError(_code_name(rc))
    return out.raw[:out_len.value].decode("ascii")


def aes_cbc_decrypt(key, iv, data):
    """CBC-decrypt via the sidecar; raises NativeError."""
    lib = _require()
    if len(iv) != 16:
        raise NativeError("CBC IV must be 16 bytes")
    out = ctypes.create_string_buffer(len(data))
    rc = lib.strata_cbc_decrypt(key, len(key), iv, data, len(data), out)
    if rc != _OK:
        raise NativeError(_code_name(rc))
    return out.raw


_U64_MAX = (1 << 64) - 1


def _decode(fn, data, param):
    """Run one sidecar decoder; the decoded bytes, or NativeError (a refused
    stream included, which the caller re-runs in pure Python)."""
    if not 0 <= param <= _U64_MAX:
        raise NativeError(_code_name(_ERR_PARAMS))
    data = bytes(data)
    ptr = ctypes.c_void_p()
    n = ctypes.c_size_t(0)
    rc = fn(data, len(data), param, ctypes.byref(ptr), ctypes.byref(n))
    if rc != _OK:
        raise NativeError(_code_name(rc))
    if not ptr.value:
        return b""
    try:
        return ctypes.string_at(ptr.value, n.value)
    finally:
        _State.lib.strata_free(ptr, n)


def lznt1_decompress(data, expected_size=None):
    """engine.fs.lznt1.decompress via the sidecar; raises NativeError."""
    lib = _require()
    if expected_size is None:
        expected_size = _U64_MAX            # the library's "no size"
    elif expected_size >= _U64_MAX:
        raise NativeError(_code_name(_ERR_PARAMS))
    return _decode(lib.strata_lznt1_decompress, data, expected_size)


def lzxpress_decompress(data, expected):
    """engine.lzxpress.decompress via the sidecar; raises NativeError."""
    return _decode(_require().strata_lzxpress_decompress, data, expected)


def lzvn_decode(src, out_size):
    """engine.decmpfs.lzvn_decode via the sidecar; raises NativeError."""
    return _decode(_require().strata_lzvn_decode, src, out_size)


def lzfse_decode(data, max_size):
    """engine.lzfse.decode via the sidecar; raises NativeError."""
    return _decode(_require().strata_lzfse_decode, data, max_size)


def snappy_decompress(data, limit):
    """engine.snappy.snappy_decompress via the sidecar; raises NativeError."""
    return _decode(_require().strata_snappy_decompress, data, limit)


def lz4_block_decompress(data, limit):
    """engine.snappy.lz4_block_decompress via the sidecar; raises
    NativeError."""
    return _decode(_require().strata_lz4_block_decompress, data, limit)


def crc32c(data, crc=0):
    """engine.vhdx.crc32c via the sidecar; raises NativeError."""
    lib = _require()
    if not 0 <= crc <= 0xFFFFFFFF:
        raise NativeError(_code_name(_ERR_PARAMS))
    data = bytes(data)
    out = ctypes.c_uint32(0)
    rc = lib.strata_crc32c(data, len(data), crc, ctypes.byref(out))
    if rc != _OK:
        raise NativeError(_code_name(rc))
    return out.value


def fletcher64(data):
    """engine.fs.apfs.fletcher64 via the sidecar; raises NativeError."""
    lib = _require()
    data = bytes(data)
    out = ctypes.c_uint64(0)
    rc = lib.strata_fletcher64(data, len(data), ctypes.byref(out))
    if rc != _OK:
        raise NativeError(_code_name(rc))
    return out.value


def aes_schedule_candidates(chunk):
    """engine.memkeys._candidates via the sidecar (the sorted offsets where
    an AES key schedule may start); raises NativeError."""
    lib = _require()
    chunk = bytes(chunk)
    ptr = ctypes.c_void_p()
    n = ctypes.c_size_t(0)
    rc = lib.strata_aes_schedule_candidates(chunk, len(chunk),
                                            ctypes.byref(ptr), ctypes.byref(n))
    if rc != _OK:
        raise NativeError(_code_name(rc))
    if not ptr.value:
        return []
    try:
        raw = ctypes.string_at(ptr.value, n.value)
    finally:
        lib.strata_free(ptr, n)
    return list(struct.unpack("<%dQ" % (len(raw) // 8), raw))


def evtx_decode_chunk(cdata, spans):
    """The records at `spans` [(offset, size)] of one event-log chunk,
    decoded natively: one entry per span, None (decode it in Python) or
    [flattened fields or None, sorted unsupported list or None, summary
    values in evtx.SUMMARY_KEYS order or None]. See native/src/evtx.rs.
    Raises NativeError."""
    lib = _require()
    cdata = bytes(cdata)
    packed = struct.pack("<%dI" % (2 * len(spans)),
                         *[v for span in spans for v in span])
    ptr = ctypes.c_void_p()
    n = ctypes.c_size_t(0)
    rc = lib.strata_evtx_decode_chunk(cdata, len(cdata), packed, len(spans),
                                      ctypes.byref(ptr), ctypes.byref(n))
    if rc != _OK:
        raise NativeError(_code_name(rc))
    try:
        raw = ctypes.string_at(ptr.value, n.value)
    finally:
        lib.strata_free(ptr, n)
    return json.loads(raw.decode("utf-8"))


def ntfs_tree_rows(records, record_size, sector_size, cluster_count):
    """File-tree entries for the MFT records in `records` (whole records,
    one after another): (rows, times). One row per record: 0 (not a file),
    None (decode it in Python) or a list whose times are indexes into
    `times`; see native/src/ntfs.rs. Raises NativeError."""
    lib = _require()
    if not 0 <= cluster_count <= _U64_MAX:
        raise NativeError(_code_name(_ERR_PARAMS))
    records = bytes(records)
    ptr = ctypes.c_void_p()
    n = ctypes.c_size_t(0)
    rc = lib.strata_ntfs_tree_rows(records, len(records), record_size,
                                   sector_size, cluster_count,
                                   ctypes.byref(ptr), ctypes.byref(n))
    if rc != _OK:
        raise NativeError(_code_name(rc))
    try:
        raw = ctypes.string_at(ptr.value, n.value)
    finally:
        lib.strata_free(ptr, n)
    out = json.loads(raw.decode("utf-8"))
    return out["r"], out["t"]


def _code_name(rc):
    if rc == _ERR_OOM:
        return "out of memory"
    if rc == _ERR_PARAMS:
        return "bad parameters"
    if rc == _ERR_SELFTEST:
        return "self-test failed"
    if rc == _ERR_DATA:
        return "input does not decode"
    return "generic failure (code %d)" % (rc,)


def _pack_u64(n):
    return struct.pack("<Q", n)