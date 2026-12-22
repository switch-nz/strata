"""Time the native sidecar's codecs and checksums against the pure-Python
references. Not a test (no assertions beyond equal output); run by hand
after `native/build.sh`:

    python tests/bench_native.py

Inputs are built with the generators in tests/test_native_codecs.py (plus
the LZFSE reference-encoder vector), so no third-party library is needed.
Where the lz4, python-snappy or lzfse packages are installed, the AFF4 and
LZFSE rows also time those encoders' output for Strata's own source text,
which is closer to what real images hold than the generated streams.
"""

import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lzfse_vectors as lzfse_vec                         # noqa: E402
import test_native_codecs as gen                          # noqa: E402
from engine import decmpfs, lzfse, lzxpress, native, snappy, vhdx  # noqa: E402
from engine.fs import apfs, lznt1                          # noqa: E402


def _best(fn, *args, budget=1.0):
    """Best time of several runs within about `budget` seconds."""
    best = None
    end = time.perf_counter() + budget
    runs = 0
    while runs < 3 or (time.perf_counter() < end and runs < 200):
        t0 = time.perf_counter()
        fn(*args)
        dt = time.perf_counter() - t0
        best = dt if best is None else min(best, dt)
        runs += 1
    return best


def main():
    if not native.available():
        print("native sidecar not available (build it with native/build.sh)")
        return 1
    rng = random.Random(42)
    cases = []
    s, w = gen.gen_lznt1(rng, 16)
    cases.append(("LZNT1 (NTFS)", lznt1._decompress_py, native.lznt1_decompress,
                  (s, len(w)), len(w)))
    s, w = gen.gen_lzxpress(rng, 256 * 1024)
    cases.append(("LZXpress Huffman (prefetch)", lzxpress._decompress_py,
                  native.lzxpress_decompress, (s, len(w)), len(w)))
    s, w = gen.gen_lzvn(rng, 6000)
    cases.append(("LZVN (decmpfs)", decmpfs._lzvn_decode_py,
                  native.lzvn_decode, (s, len(w)), len(w)))
    s, w = lzfse_vec.unpack(lzfse_vec.V2)
    cases.append(("LZFSE (bvx2 vector)", lzfse._decode_py, native.lzfse_decode,
                  (s, 1 << 30), len(w)))
    s, w = gen.gen_snappy(rng, 3000)
    cases.append(("Snappy (AFF4)", snappy._snappy_decompress_py,
                  native.snappy_decompress, (s, len(w)), len(w)))
    s, w = gen.gen_lz4(rng, 3000)
    cases.append(("LZ4 (AFF4)", snappy._lz4_block_decompress_py,
                  native.lz4_block_decompress, (s, len(w)), len(w)))
    text = b"".join(
        open(os.path.join(root, f), "rb").read()
        for root, _d, files in os.walk(os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "engine"))
        for f in sorted(files) if f.endswith(".py"))[:1 << 20]
    try:
        import lz4.block
        cases.append(("LZ4, real encoder, source text",
                      snappy._lz4_block_decompress_py,
                      native.lz4_block_decompress,
                      (lz4.block.compress(text, store_size=False), len(text)),
                      len(text)))
    except ImportError:
        pass
    try:
        import snappy as libsnappy
        cases.append(("Snappy, real encoder, source text",
                      snappy._snappy_decompress_py, native.snappy_decompress,
                      (libsnappy.compress(text), len(text)), len(text)))
    except ImportError:
        pass
    try:
        import lzfse as liblzfse
        cases.append(("LZFSE, real encoder, source text", lzfse._decode_py,
                      native.lzfse_decode, (liblzfse.compress(text), 1 << 30),
                      len(text)))
        small = text[:3000]
        cases.append(("LZVN, real encoder, 3 KB", lzfse._decode_py,
                      native.lzfse_decode, (liblzfse.compress(small), 1 << 30),
                      len(small)))
    except ImportError:
        pass
    blob = bytes(rng.getrandbits(8) for _ in range(1 << 20))
    cases.append(("CRC-32C (VHDX), 1 MiB", vhdx._crc32c_py, native.crc32c,
                  (blob,), len(blob)))
    block = blob[:4096]
    cases.append(("Fletcher-64 (APFS), 4 KiB block", apfs._fletcher64_py,
                  native.fletcher64, (block,), len(block)))

    # Memory-image key search over 16 MiB of random bytes (the worst case:
    # memory full of compressed or encrypted pages).
    from engine import memkeys

    class _Mem(object):
        def __init__(self, b):
            self.b, self.size = b, len(b)

        def read_at(self, off, n):
            return self.b[off:off + n]
    mem = _Mem(bytes(rng.getrandbits(8) for _ in range(16 << 20)))

    def keys_pure(m):
        saved = memkeys._candidates
        memkeys._candidates = memkeys._candidates_py
        try:
            return memkeys.find_keys(m)
        finally:
            memkeys._candidates = saved
    cases.append(("AES key search, 16 MiB memory", keys_pure,
                  memkeys.find_keys, (mem,), mem.size))

    # Event log: synthetic records (no third-party sample needed); 20
    # chunks of 40 events with EventData.
    import imagebuild_evtx as build
    from engine import evtx
    group = [build.event(4624 + i, "Microsoft-Windows-Security-Auditing",
                         "2024-03-01T10:%02d:00.000Z" % i,
                         data={"TargetUserName": "user%d" % i,
                               "IpAddress": "10.0.0.%d" % i,
                               "LogonType": "3"})
             for i in range(40)]
    log = build.build_log_chunks([group] * 20)

    def evtx_pure(data):
        saved = evtx._spans
        evtx._spans = lambda c, f: ((rp, n, None)
                                    for rp, n in evtx._record_spans(c, f))
        try:
            return evtx.parse(data)
        finally:
            evtx._spans = saved
    cases.append(("EVTX parse, 800 records", evtx_pure, evtx.parse,
                  (log,), len(log)))

    # NTFS file listing: 4,096 generated file records, from memory.
    import test_native_ntfs as gen_ntfs
    table = gen_ntfs.gen_records(rng, 4096)
    listed = gen_ntfs.Records(table, clusters=128)
    cases.append(("NTFS listing, 4096 records", listed._tree_py,
                  listed._tree_native, (4096,), len(table)))

    print("%-34s %10s %12s %12s %9s" % ("", "input", "pure", "native",
                                        "speed-up"))
    for name, py, nat, args, size in cases:
        if py(*args) != nat(*args):
            print("%s: OUTPUTS DIFFER" % name)
            return 1
        tp = _best(py, *args)
        tn = _best(nat, *args)
        print("%-34s %9.0fK %9.2f ms %9.3f ms %8.0fx" % (
            name, size / 1024.0, tp * 1e3, tn * 1e3, tp / tn))
    return 0


if __name__ == "__main__":
    sys.exit(main())
