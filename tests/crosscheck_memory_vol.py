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


def virtual(path, va_file, dtb=None, mode=None):
    """The layer stack Volatility builds by itself (its LayerStacker, as
    every plugin run starts), the kernel its PDB scanner settles on, and the
    translation of every virtual address listed in `va_file` (hex, one per
    line). No symbols are needed for any of it."""
    import logging
    logging.disable(logging.CRITICAL)
    from volatility3 import framework
    from volatility3.framework import contexts, automagic, constants
    from volatility3.framework import exceptions, layers
    from volatility3.framework.automagic import stacker, pdbscan
    from volatility3.framework.layers import physical
    framework.import_files(layers, True)
    ctx = contexts.Context()
    # Named as Volatility's own command line names it: parts of its kernel
    # search look the physical layer up by this name.
    ctx.config["memory_layer.location"] = "file://" + path
    ctx.add_layer(physical.FileLayer(ctx, "memory_layer", "memory_layer"))
    available = automagic.available(ctx)
    st = [a for a in available if isinstance(a, stacker.LayerStacker)][0]
    out = {"volatility": constants.PACKAGE_VERSION}
    try:
        st.stack_layer(ctx, "memory_layer")
    except Exception as exc:
        out["refused"] = "stacking failed: %s" % exc
    vlayer = None
    for name, layer in ctx.layers.items():
        if isinstance(layer, layers.intel.Intel):
            vlayer = layer
    if vlayer is None:
        out.setdefault("refused", "no virtual layer stacked")
        print(json.dumps(out))
        return
    out["layer"] = type(vlayer).__name__
    out["dtb"] = "0x%X" % vlayer.config["page_map_offset"]
    from volatility3.framework.symbols import native
    if "pdbscan" not in ctx.symbol_space:
        ctx.symbol_space.append(native.NativeTable("pdbscan",
                                                   native.std_ctypes))
    scanner = [a for a in available
               if isinstance(a, pdbscan.KernelPDBScanner)][0]
    try:
        found = scanner.determine_valid_kernel(ctx, [vlayer.name])
    except Exception as exc:
        import traceback
        found = None
        out["kernel_error"] = "%s (%s)" % (exc, traceback.format_exc(
            ).strip().splitlines()[-3].strip())
    if found:
        _, base, kernel = found
        guid = kernel["GUID"]
        out["kernel"] = {"base": "0x%X" % vlayer.canonicalize(base)
                         if hasattr(vlayer, "canonicalize") else hex(base),
                         "pdb": kernel["pdb_name"], "guid": guid.upper()
                         if isinstance(guid, str) else guid,
                         "age": kernel["age"]}
    if dtb is not None:
        # The same tables Strata walked, so a difference is in translation
        # and not in which process's address space was chosen.
        cls = {"x64": layers.intel.WindowsIntel32e,
               "pae": layers.intel.WindowsIntelPAE,
               "x86": layers.intel.WindowsIntel}[mode]
        ctx.config["strata_dtb.memory_layer"] = vlayer.config["memory_layer"]
        ctx.config["strata_dtb.page_map_offset"] = dtb
        vlayer = cls(ctx, "strata_dtb", "strata_dtb",
                     metadata={"os": "Windows"})
        ctx.add_layer(vlayer)
        out["translated_through"] = "0x%X (%s)" % (dtb, cls.__name__)
    results = []
    with open(va_file) as fh:
        for line in fh:
            va = int(line, 16)
            try:
                pa, size, lname = vlayer._translate(va)
                results.append("0x%X" % pa if lname == vlayer._base_layer
                               else "unavailable")
            except exceptions.InvalidAddressException:
                results.append("unavailable")
    out["translations"] = results
    print(json.dumps(out))


if __name__ == "__main__":
    if len(sys.argv) > 3 and sys.argv[2] == "--virtual":
        virtual(sys.argv[1], sys.argv[3],
                int(sys.argv[4], 16) if len(sys.argv) > 5 else None,
                sys.argv[5] if len(sys.argv) > 5 else None)
    else:
        main(sys.argv[1])
