"""Write a Volatility 3 symbol file for a Linux kernel from what the kernel
carries itself: its type information (/sys/kernel/btf/vmlinux) and its symbol
list (/proc/kallsyms). Used to compare Strata with Volatility on a sample
whose debug package is no longer to be had.

The type information is read here on its own, not with engine/btf.py, so a
fault in Strata's reading of it can't end up in the reference too.

    python tests/btf2isf.py VMLINUX.BTF KALLSYMS "LINUX VERSION..." OUT.json
"""

import base64
import json
import struct
import sys

LINKED_AT = 0xFFFFFFFF81000000      # _text, before the kernel moves itself
INT, PTR, ARRAY, STRUCT, UNION, ENUM, FWD = 1, 2, 3, 4, 5, 6, 7
FUNC, FUNC_PROTO, VAR, DATASEC, FLOAT, DECL_TAG, ENUM64 = 12, 13, 14, 15, 16, 17, 19
SAME = (8, 9, 10, 11, 18)           # typedef, volatile, const, restrict, tag
# Volatility asks for these by name alone, so the file must say what they are.
TYPED = {"init_task": "task_struct", "init_mm": "mm_struct",
         "init_files": "files_struct", "init_net": "net",
         "modules": "list_head", "super_blocks": "list_head",
         "net_namespace_list": "list_head", "mod_tree": "mod_tree_root",
         "socket_file_ops": "file_operations",
         "sockfs_dentry_operations": "dentry_operations"}


def read_types(d):
    """[(kind, name, size or type, details, flag)], numbered as BTF does."""
    magic, _, _, head, types, type_len, names, name_len = \
        struct.unpack_from("<HBBIIIII", d, 0)
    if magic != 0xEB9F:
        raise ValueError("not BTF type information")
    text = d[head + names:head + names + name_len]

    def name(at):
        return text[at:text.index(b"\0", at)].decode()

    out, p, end = [None], head + types, head + types + type_len
    while p < end:
        at, info, size = struct.unpack_from("<III", d, p)
        kind, n, x = info >> 24 & 31, info & 0xFFFF, None
        p += 12
        if kind == INT:
            x, = struct.unpack_from("<I", d, p)
        elif kind == ARRAY:
            x = struct.unpack_from("<III", d, p)
        elif kind in (STRUCT, UNION):
            x = [struct.unpack_from("<III", d, p + 12 * i) for i in range(n)]
            x = [(name(a), b, c) for a, b, c in x]
        elif kind == ENUM:
            x = [struct.unpack_from("<Ii", d, p + 8 * i) for i in range(n)]
            x = {name(a): b for a, b in x}
        elif kind == ENUM64:
            x = [struct.unpack_from("<III", d, p + 12 * i) for i in range(n)]
            x = {name(a): b | c << 32 for a, b, c in x}
        p += {INT: 4, ARRAY: 12, STRUCT: 12 * n, UNION: 12 * n, ENUM: 8 * n,
              FUNC_PROTO: 8 * n, VAR: 4, DATASEC: 12 * n, DECL_TAG: 4,
              ENUM64: 12 * n}.get(kind, 0)
        out.append((kind, name(at), size, x, info >> 31))
    return out


class Isf:

    def __init__(self, types):
        self.t = types
        self.base = {
            n: {"size": s, "signed": False, "kind": k, "endian": "little"}
            for n, s, k in (("pointer", 8, "int"), ("void", 0, "void"),
                            ("unsigned char", 1, "char"),
                            ("short unsigned int", 2, "int"),
                            ("unsigned int", 4, "int"),
                            ("long unsigned int", 8, "int"))}
        self.user, self.enums, self.names = {}, {}, {}
        used = set()
        for i, t in enumerate(types):
            if t and t[0] in (STRUCT, UNION, ENUM, ENUM64):
                kept = t[0] in (ENUM, ENUM64), t[1] or "unnamed_%d" % i
                if kept in used:
                    kept = kept[0], "%s__%d" % (kept[1], i)
                used.add(kept)
                self.names[i] = kept[1]
        for i, t in enumerate(types):
            if t and t[0] in (STRUCT, UNION):
                self.user[self.names[i]] = {
                    "size": t[2], "fields": self.fields(t),
                    "kind": "struct" if t[0] == STRUCT else "union"}
            elif t and t[0] in (ENUM, ENUM64):
                self.enums[self.names[i]] = {
                    "size": t[2], "constants": t[3], "base": {
                        1: "unsigned char", 2: "short unsigned int",
                        8: "long unsigned int"}.get(t[2], "unsigned int")}
        for t in types:                 # named, and described nowhere
            if t and t[0] == FWD:
                self.user.setdefault(t[1], {
                    "size": 0, "fields": {},
                    "kind": "union" if t[4] else "struct"})

    def real(self, i):
        while i and self.t[i][0] in SAME:
            i = self.t[i][2]
        return i

    def ref(self, i):
        i = self.real(i)
        kind, name, size, x, flag = self.t[i] if i else (0, "", 0, None, 0)
        if kind == INT:
            how = x >> 24 & 15
            self.base[name] = {
                "size": size, "signed": bool(how & 1), "endian": "little",
                "kind": "bool" if how & 4 else "char" if size == 1 else "int"}
        elif kind == FLOAT:
            self.base[name] = {"size": size, "signed": True,
                               "kind": "float", "endian": "little"}
        elif kind == PTR:
            return {"kind": "pointer", "subtype": self.ref(size)}
        elif kind == ARRAY:
            return {"kind": "array", "count": x[2], "subtype": self.ref(x[0])}
        elif kind in (STRUCT, UNION):
            return {"kind": "struct" if kind == STRUCT else "union",
                    "name": self.names[i]}
        elif kind in (ENUM, ENUM64):
            return {"kind": "enum", "name": self.names[i]}
        elif kind == FWD:
            return {"kind": "union" if flag else "struct", "name": name}
        elif kind in (FUNC, FUNC_PROTO):
            return {"kind": "function"}
        else:
            name = "void"
        return {"kind": "base", "name": name}

    def fields(self, t):
        out = {}
        for i, (name, kind, at) in enumerate(t[3]):
            bits, at = (at >> 24, at & 0xFFFFFF) if t[4] else (0, at)
            f = {"type": self.ref(kind), "offset": at // 8}
            if bits:
                size = self.t[self.real(kind)][2]
                start = at // (8 * size) * size
                f = {"offset": start, "type": {
                    "kind": "bitfield", "bit_position": at - 8 * start,
                    "bit_length": bits, "type": f["type"]}}
            if not name:
                name = "unnamed_field_%d" % i
                f["anonymous"] = True
            out[name] = f
        return out


def write(btf, kallsyms, version, out):
    with open(btf, "rb") as fh:
        isf = Isf(read_types(fh.read()))
    symbols = {}
    with open(kallsyms) as fh:
        for line in fh:
            part = line.split()
            # Three words: a fourth names the module a symbol is in.
            if len(part) == 3 and part[1].lower() != "a":
                symbols.setdefault(part[2], {"address": int(part[0], 16)})
    # Volatility works out for itself how far the kernel had moved.
    moved = symbols["_text"]["address"] - LINKED_AT
    for s in symbols.values():
        if s["address"] >= 0xFFFFFFFF80000000:
            s["address"] -= moved

    def struct_of(name):
        return {"kind": "struct", "name": name}
    for name, kind in TYPED.items():
        if name in symbols and kind in isf.user:
            symbols[name]["type"] = struct_of(kind)
    if "module_kset" in symbols:
        symbols["module_kset"]["type"] = {"kind": "pointer",
                                          "subtype": struct_of("kset")}
    if "taint_flags" in symbols:
        symbols["taint_flags"]["type"] = {      # 19 of them in Linux 6.12
            "kind": "array", "count": 19, "subtype": struct_of("taint_flag")}
    core = [n for n, u in isf.user.items()
            if {"seq", "timekeeper"} <= set(u["fields"])]
    if core and "tk_core" in symbols:
        symbols["tk_core"]["type"] = struct_of(core[0])
    banner = version.encode() + b"\n\0"
    symbols["linux_banner"].update(
        constant_data=base64.b64encode(banner).decode(),
        type={"kind": "array", "count": len(banner),
              "subtype": {"kind": "base", "name": "char"}})
    isf.base.setdefault("char", {"size": 1, "signed": True, "kind": "char",
                                 "endian": "little"})
    with open(out, "w") as fh:
        json.dump({"metadata": {"format": "6.2.0", "linux": {}, "producer": {
            "name": "strata-tests-btf2isf", "version": "1"}},
            "base_types": isf.base, "user_types": isf.user,
            "enums": isf.enums, "symbols": symbols}, fh)


if __name__ == "__main__":
    write(*sys.argv[1:5])
