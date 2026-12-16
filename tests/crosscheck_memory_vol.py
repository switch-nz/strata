"""Reference side of tests/crosscheck_memory.py: what Volatility 3 reads from
a memory image's physical layer. Run under the Python that has volatility3
installed (STRATA_VOL_PYTHON), never imported by Strata.

  python crosscheck_memory_vol.py IMAGE

Prints one JSON object: the layer Volatility stacked on the file (its own
format recognition, through its stackers, in its own order), that layer's
segments (physical address, length), its highest address, the SHA-256 of
every mapped byte in address order, and edge samples: 64 bytes either side
of every segment boundary (within the last mapped byte), read with holes
padded, hashed together.
"""

import hashlib
import json
import sys


def main(path):
    import logging
    logging.disable(logging.CRITICAL)
    from volatility3.framework import contexts, constants
    from volatility3.framework.layers import physical, crash, lime

    ctx = contexts.Context()
    base = "base"
    ctx.config["base.location"] = "file://" + path
    ctx.add_layer(physical.FileLayer(ctx, "base", base))
    out = {"volatility": constants.PACKAGE_VERSION}
    layer = None
    # The same stackers, in the same order, as its automagic tries them
    # (stack_order 10 LiME before 11 crash dumps); none means raw.
    for stacker in sorted((lime.LimeStacker, crash.WindowsCrashDumpStacker),
                          key=lambda s: s.stack_order):
        try:
            layer = stacker.stack(ctx, base)
        except Exception as exc:              # a refusal is a result
            out.setdefault("errors", []).append(
                "%s: %s" % (stacker.__name__, exc))
            layer = None
        if layer is not None:
            ctx.add_layer(layer)
            break
    if layer is None:
        layer = ctx.layers[base]
        out["layer"] = "FileLayer (raw)"
        segments = [(0, layer.maximum_address + 1)]
    else:
        out["layer"] = type(layer).__name__
        segments = []
        for start, _, length, _ in sorted(layer._segments):
            if segments and segments[-1][0] + segments[-1][1] == start:
                segments[-1] = (segments[-1][0], segments[-1][1] + length)
            else:
                segments.append((start, length))
        if hasattr(layer, "dtb"):
            out["dtb"] = "0x%X" % layer.dtb
    out["maximum_address"] = layer.maximum_address
    out["segments"] = segments
    h = hashlib.sha256()
    total = 0
    for start, length in segments:
        pos = start
        while pos < start + length:
            n = min(1 << 22, start + length - pos)
            data = layer.read(pos, n, pad=True)
            h.update(data)
            total += len(data)
            pos += n
    out["mapped_sha256"] = h.hexdigest()
    out["mapped_bytes"] = total
    edges = hashlib.sha256()
    top = segments[-1][0] + segments[-1][1] if segments else 0
    for start, length in segments:
        for at in (start, start + length):
            lo, hi = max(0, at - 64), min(top, at + 64)
            edges.update(layer.read(lo, hi - lo, pad=True))
    out["edges_sha256"] = edges.hexdigest()
    print(json.dumps(out))


if __name__ == "__main__":
    main(sys.argv[1])
