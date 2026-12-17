"""Reference side of tests/crosscheck_pagefile.py: which user-space pages
of each process Volatility 3 reads from the page file. Run under the
Python that has volatility3 installed, never imported by Strata.

  python crosscheck_pagefile_vol.py MEMORY PAGEFILE SYMBOL_DIR

Volatility is given the page file as its swap layer 0 (its
--single-swap-locations option, which belongs to its WinSwapLayers
automagic) and runs offline with the symbols in
SYMBOL_DIR. Prints one JSON object: {pid: [[virtual address, page file
offset, length], ...]} for every user-space range its process layer maps
into the swap layer, plus the process names.
"""

import json
import sys


def main(memory, pagefile, symdir):
    import logging
    logging.disable(logging.CRITICAL)
    import volatility3.plugins
    import volatility3.symbols
    from volatility3 import framework
    from volatility3.framework import automagic, constants, contexts, \
        plugins
    from volatility3.framework.layers import physical
    from volatility3.plugins.windows import pslist

    constants.OFFLINE = True
    volatility3.symbols.__path__ = [symdir] + list(volatility3.symbols.__path__)
    framework.import_files(volatility3.plugins, True)
    ctx = contexts.Context()
    ctx.config["automagic.LayerStacker.single_location"] = \
        "file://" + memory
    # The option belongs to the WinSwapLayers automagic (the command
    # line's --single-swap-locations sets it there).
    ctx.config["automagic.WinSwapLayers.single_swap_locations"] = \
        ["file://" + pagefile]
    chosen = automagic.choose_automagic(automagic.available(ctx),
                                        pslist.PsList)
    plugin = plugins.construct_plugin(ctx, chosen, pslist.PsList,
                                      "plugins", None, None)
    kernel = plugin.config["kernel"]
    out = {"volatility": constants.PACKAGE_VERSION, "processes": {},
           "names": {}, "swap_layers": []}
    for proc in pslist.PsList.list_processes(ctx, kernel):
        pid = int(proc.UniqueProcessId)
        try:
            name = proc.ImageFileName.cast(
                "string", max_length=proc.ImageFileName.vol.count,
                errors="replace")
            layer_name = proc.add_process_layer()
        except Exception:                   # noqa: BLE001 - recorded
            out["processes"][str(pid)] = None
            continue
        layer = ctx.layers[layer_name]
        rows = []
        for va, size, mapped, _msize, mlayer in layer.mapping(
                0, 0x80000000 if layer.bits_per_register == 32
                else 0x800000000000, ignore_errors=True):
            if "swap" in mlayer.lower():
                rows.append([va, mapped, size])
                if mlayer not in out["swap_layers"]:
                    out["swap_layers"].append(mlayer)
        out["processes"][str(pid)] = rows
        out["names"][str(pid)] = name
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main(*sys.argv[1:4])
