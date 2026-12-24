"""Linux kernel modules in a memory image, read with the running kernel's
own symbols and type information (engine/linuxmem.py).

Four sources, side by side, because a module that hides itself (as kernel
rootkits do) takes itself out of some of them:

- the module list, which lsmod and /proc/modules show;
- the kernel's record of /sys/module;
- the tree the kernel finds a module by address in, which it needs itself
  to handle a fault or print a trace in the module's code;
- a scan of the part of kernel memory modules are loaded in. The structure
  of each module holds its own address in a known place.
"""

import struct

from . import btf as btf_mod
from . import linuxmem

PAGE = linuxmem.PAGE
# Modules are loaded above the kernel, which has 512 MB or 1 GB to itself.
AREA = linuxmem.KERNEL_MAP + (512 << 20)
AREA_END = 0xFFFFFFFFFF000000
MAX_MODULES = 1 << 14

STATES = ("live", "loading", "unloading", "being set up")
# Letters as the kernel prints them, by bit number.
TAINTS = "PFSRMBUDAWCIOELKXTNJ"
SOURCES = (("on_list", "the module list"), ("in_sysfs", "/sys/module"),
           ("in_tree", "the address tree"), ("in_scan", "the scan"))


def _on_list(k):
    at = k.types.offset("module", "list")
    got, whole = k.ring(k.symbol("modules"), MAX_MODULES)
    return [e - at for e in got], whole


def _in_sysfs(k):
    """Modules with a folder in /sys/module. What is built into the kernel
    has one too, without a module behind it."""
    t = k.types
    kset = k.pointer(k.symbol("module_kset"))
    if not kset:
        return [], False
    at = t.offset("kobject", "entry") + t.offset("module_kobject", "kobj")
    got, whole = k.ring(kset + t.offset("kset", "list"))
    mods = [k.value(e - at, "module_kobject", "mod") for e in got]
    return [m for m in mods if m], whole and None not in mods


def _in_tree(k):
    """Modules in the tree of loaded address ranges."""
    t = k.types
    left, right = (t.offset("rb_node", "rb_" + s) for s in ("left", "right"))
    root = k.pointer(k.symbol("mod_tree") + t.offset(
        "mod_tree_root", "root.tree") + t.offset("rb_root", "rb_node"))
    at = t.offset("mod_tree_node", "node.node")
    out, todo, seen, whole = [], [root], set(), root is not None
    while todo and len(seen) < MAX_MODULES * 8:
        node = todo.pop()
        if not node or node in seen:
            continue
        seen.add(node)
        mod = k.value(node - at, "mod_tree_node", "mod")
        below = [k.pointer(node + side) for side in (right, left)]
        if mod is None or None in below:
            whole = False
        if mod and mod not in out:
            out.append(mod)
        todo += below
    return out, whole


def _possible(k, mod):
    """Whether other values of what may be a module are ones it can have."""
    state = k.value(mod, "module", "state")
    base, size = _extent(k, mod)
    return state is not None and state < len(STATES) and bool(size) and \
        base is not None and size < AREA_END - AREA and \
        AREA <= base < AREA_END and base % PAGE == 0


def _in_scan(k):
    at = k.types.offset("module", "mkobj.mod", 8)
    out = []
    for va, _pa, length, _state in k.paging.walk(AREA, AREA_END):
        raw = k.paging.read(va, length)[0]
        first = (at - va) % 64          # the structure is 64-byte aligned
        for i in range(first, length - 7, 64):
            mod = va + i - at
            if struct.unpack_from("<Q", raw, i)[0] == mod and \
                    _possible(k, mod):
                out.append(mod)
                if len(out) >= MAX_MODULES:
                    return out, False
    return out, True


def _extent(k, mod):
    """(address, size) as /proc/modules gives them: of the module's code,
    and of all of it."""
    t = k.types
    if t.has("module", "mem"):          # 6.4 and later
        at, size, _ = t.field("module", "mem")
        each = t.struct_size("module_memory")
        sizes = [k.value(mod + at + i * each, "module_memory", "size")
                 for i in range(size // each)] if each else [None]
        return k.value(mod + at, "module_memory", "base"), \
            None if None in sizes else sum(sizes)
    sizes = [k.value(mod, "module", p + "_layout.size")
             for p in ("core", "init")]
    return k.value(mod, "module", "core_layout.base"), \
        None if None in sizes else sum(sizes)


def _name(k, mod):
    off, size, _ = k.types.field("module", "name")
    return k.text(mod + off, size)


def describe(k, mod):
    t = k.types
    state = k.value(mod, "module", "state")
    base, size = _extent(k, mod)
    refs = k.value(mod, "module", "refcnt.counter") \
        if t.has("module", "refcnt.counter") else None
    taints = k.value(mod, "module", "taints")
    out = {
        "module": "0x%X" % mod, "name": _name(k, mod),
        "state": STATES[state] if state is not None and
        state < len(STATES) else None,
        "base": None if base is None else "0x%X" % base, "size": size,
        # The kernel counts one use while the module is there at all.
        "uses": refs - 1 if refs else refs, "used_by": [],
        "taints": None if taints is None else "".join(
            c for i, c in enumerate(TAINTS) if taints >> i & 1)}
    for field in ("version", "srcversion"):
        at = k.value(mod, "module", field) if t.has("module", field) else None
        out[field] = (k.text(at, 256) or None) if at else None
    at = t.offset("module_use", "source_list")
    for e in k.ring(mod + t.offset("module", "source_list"),
                    MAX_MODULES)[0]:
        user = k.value(e - at, "module_use", "source")
        name = _name(k, user) if user else None
        if name:
            out["used_by"].append(name)
    return out


def modules(phys):
    """Every module from the four sources, with where each was found."""
    k = linuxmem.usable(linuxmem.attach(phys))
    findings, found, whole = [], {}, {}
    for (key, label), read in zip(SOURCES, (_on_list, _in_sysfs, _in_tree,
                                            _in_scan)):
        try:
            found[key], whole[key] = read(k)
        except (linuxmem.LinuxError, btf_mod.BtfError) as exc:
            findings.append("Kernel modules could not be read from %s: %s"
                            % (label, exc.message))
            continue
        if not whole[key]:
            findings.append(
                "Part of %s could not be followed: it was not captured, or "
                "it changed while the memory was being captured." % label)
    rows = []
    for mod in dict.fromkeys(m for got in found.values() for m in got):
        r = describe(k, mod)
        r.update({key: mod in found[key] if key in found else None
                  for key, _ in SOURCES})
        rows.append(r)
    for r in rows:
        if r["state"] != "live":
            continue                    # on its way in or out
        missing = [label for key, label in SOURCES
                   if r[key] is False and whole[key]]
        if missing:
            findings.append(
                "%s is loaded, but missing from %s. A module that hides "
                "itself looks like this." % (
                    "Module " + r["name"] if r["name"] else
                    "The module at " + r["module"], " and ".join(missing)))
    return {"os": "Linux", "modules": rows, "findings": findings,
            "layout": k.key, "listed": len(found.get("on_list", ()))}
