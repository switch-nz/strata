"""Windows modules in a memory image: the drivers the kernel has loaded,
and the DLLs each process has loaded, read through the kernel's own
structures with the exact build's layout (engine/kernelsyms.py).

Kernel modules are the kernel's list headed at PsLoadedModuleList. A
process's DLLs are its loader's list (PEB -> Ldr -> InLoadOrderModuleList),
read in that process's own address space. Both are walked as the process
list is (engine/memproc.walk_list): every link is checked both ways, and a
break is reported where it is. User-mode pages are often paged out or were
never captured; a process whose loader data is not in memory is listed with
the reason, not skipped.

A 32-bit process on 64-bit Windows (WOW64) has a second, 32-bit loader list
that this does not read (the kernel's symbols do not define its entries):
its DLL list here holds the 64-bit modules only, and says so.
"""

import re

from . import memproc, memvirt

MAX_MODULES = 1 << 14
CONTROL = re.compile("[\0-\x1f]")


def _string(r, at):
    """A _UNICODE_STRING at `at`, or None if it cannot be read. All the
    recorded length is kept, a NUL inside it included (some command lines
    carry more after one)."""
    length = r.value(at, "_UNICODE_STRING", "Length")
    buf = r.value(at, "_UNICODE_STRING", "Buffer")
    if length is None or buf is None:
        return None
    if not length:
        return ""
    if length > 0xFFFF or length % 2:
        return None
    data = r.raw(r.paging.canonical(buf), length)
    if data is None:
        return None
    return data.decode("utf-16-le", "replace")


def not_a_name(text):
    """Whether what was read as a file's or an object's name cannot be one:
    it holds control characters, or a code Unicode keeps for no character.
    (A NUL with text after it does occur in real ones.)"""
    return bool(text) and (text[0] == "\0" or any(
        "\0" < c < " " or c in "\ufffe\uffff" for c in text))


def _module(r, entry):
    t = "_LDR_DATA_TABLE_ENTRY"
    base = r.value(entry, t, "DllBase")
    size = r.value(entry, t, "SizeOfImage")
    return {
        "entry": "0x%X" % entry,
        "base": None if base is None else "0x%X" % r.paging.canonical(base),
        "size": size,
        "name": _string(r, entry + r.offset(t, "BaseDllName")),
        "path": _string(r, entry + r.offset(t, "FullDllName")),
    }


def _no_path(text):
    """Whether what was read as a DLL's path is something else."""
    return bool(text) and ("\\" not in text or CONTROL.search(text)
                           is not None)


def _drop_other_data(modules):
    """Takes out names that are not names: the memory they were in held
    something else by the time it was captured. What was found."""
    bad = []
    for m in modules:
        if _no_path(m["path"]) or CONTROL.search(m["name"] or ""):
            m.update(name=None, path=None, other_data=True)
            bad.append(m["base"] or m["entry"])
    return ["The names of %d DLL(s) are not shown, because the memory where "
            "they were holds other data now: the ones at %s%s." % (
                len(bad), ", ".join(bad[:8]),
                " ..." if len(bad) > 8 else "")] if bad else []


def _modules(r, head, what):
    links = r.offset("_LDR_DATA_TABLE_ENTRY", "InLoadOrderLinks")
    entries, findings = memproc.walk_list(r, head, MAX_MODULES, what)
    out = []
    for at, direction in entries:
        m = _module(r, at - links)
        m["reached"] = direction
        out.append(m)
    return out, findings


def _check(ident, layout):
    kernel = ident.get("kernel")
    if not kernel or not layout:
        raise memproc.ProcessListError(
            "The kernel's exact build and its structure layout are needed "
            "to read its modules.")
    if layout.get("key") != kernel["symbol_key"]:
        raise memproc.ProcessListError(
            "The structure layout is for %s, not this kernel (%s)."
            % (layout.get("key"), kernel["symbol_key"]))
    return kernel


def kernel_modules(phys, ident, layout):
    """The kernel's loaded modules (drivers), in load order:
    {"modules": [...], "findings": [...], "list_head"}."""
    kernel = _check(ident, layout)
    if "PsLoadedModuleList" not in layout["symbols"]:
        raise memproc.ProcessListError(
            "This build's symbols give no PsLoadedModuleList.")
    paging = memvirt.Paging(phys, int(ident["dtb"], 16), ident["mode"])
    r = memproc._Reader(paging, layout)
    head = paging.canonical(kernel["base"] +
                            layout["symbols"]["PsLoadedModuleList"])
    if r.pointer(head) is None:
        raise memproc.ProcessListError(
            "The list head (PsLoadedModuleList, 0x%X) is not in the "
            "captured memory." % head)
    out, findings = _modules(r, head, "modules")
    return {"modules": out, "findings": findings, "list_head": "0x%X" % head}


def process_dlls(phys, ident, layout, process):
    """The DLLs one process (as memproc lists it) has loaded, in load
    order: {"dlls": [...], "findings": [...]} or {"dlls": [],
    "unavailable": reason}."""
    _check(ident, layout)
    if not process.get("peb"):
        return {"dlls": [], "findings": [],
                "unavailable": "The process has no PEB (a kernel or "
                               "minimal process)."}
    if not process.get("dtb"):
        return {"dlls": [], "findings": [],
                "unavailable": "The process's page tables are not known."}
    # Each process has its own address space: its own directory table.
    paging = memvirt.Paging(phys, int(process["dtb"], 16), ident["mode"])
    r = memproc._Reader(paging, layout)
    peb = int(process["peb"], 16)
    ldr = r.value(peb, "_PEB", "Ldr")
    if ldr is None:
        return {"dlls": [], "findings": [], "unavailable":
                "The process's PEB (0x%X) is not in the captured memory."
                % peb}
    if not ldr:
        return {"dlls": [], "findings": [], "unavailable":
                "The process's loader data is not set up (it was starting "
                "or exiting)."}
    ldr = paging.canonical(ldr)
    head = ldr + r.offset("_PEB_LDR_DATA", "InLoadOrderModuleList")
    if r.pointer(head) is None:
        return {"dlls": [], "findings": [], "unavailable":
                "The process's loader data (0x%X) is not in the captured "
                "memory." % ldr}
    out, findings = _modules(r, head, "DLLs")
    findings += _drop_other_data(out)
    if process.get("wow64"):
        findings.append(
            "This is a 32-bit process on 64-bit Windows. Its 32-bit DLLs "
            "are on a second loader list, which is not listed here: this "
            "kernel's symbols do not define the 32-bit loader structures, "
            "and Strata does not use offsets from anywhere else.")
    return {"dlls": out, "findings": findings}


def _not_parameters(r, params):
    """Why the block at `params` is not a process parameters block, or
    None. Length covers the whole block, strings included, so it is at
    least the structure's size. From Vista on MaximumLength equals it;
    Windows XP writes the size of the pages allocated for the block there
    instead. The normalized flag (1) is set before a
    process runs. A block without these is other data, most often a page
    that changed while memory was captured.
    Builds whose layout lacks these fields are not checked."""
    t = "_RTL_USER_PROCESS_PARAMETERS"
    if not all(r.field(t, n) for n in ("MaximumLength", "Length", "Flags")):
        return None
    mx = r.value(params, t, "MaximumLength")
    ln = r.value(params, t, "Length")
    fl = r.value(params, t, "Flags")
    size = (r.layout.get("types", {}).get(t) or {}).get("size") or 0
    if None in (mx, ln, fl):
        return None
    whole_pages = mx > ln and mx % 0x1000 == 0
    if (mx != ln and not whole_pages) or ln < size or not fl & 1:
        return ("The page that should hold the process's parameters "
                "(0x%X) holds other data (its sizes read 0x%X and 0x%X); "
                "most often that page changed while memory was being "
                "captured. Nothing is read from it." % (params, mx, ln))
    return None


def process_parameters(phys, ident, layout, process):
    """A process's own record of how it was started, from its PEB's
    process parameters, in its own address space: {"image_path",
    "command_line", "current_directory"} (each None if not in memory), or
    {"unavailable": reason}."""
    _check(ident, layout)
    if not process.get("peb") or not process.get("dtb"):
        return {"unavailable": "The process has no PEB (a kernel or "
                               "minimal process)."}
    paging = memvirt.Paging(phys, int(process["dtb"], 16), ident["mode"])
    r = memproc._Reader(paging, layout)
    peb = int(process["peb"], 16)
    params = r.value(peb, "_PEB", "ProcessParameters")
    if params is None:
        return {"unavailable": "The process's PEB (0x%X) is not in the "
                               "captured memory." % peb}
    if not params:
        return {"unavailable": "The process's parameters are not set up "
                               "(it was starting or exiting)."}
    params = paging.canonical(params)
    t = "_RTL_USER_PROCESS_PARAMETERS"
    if r.raw(params, 8) is None:
        return {"unavailable": "The process's parameters (0x%X) are not in "
                               "the captured memory." % params}
    bad = _not_parameters(r, params)
    if bad:
        return {"unavailable": bad}
    out = {
        "image_path": _string(r, params + r.offset(t, "ImagePathName")),
        "command_line": _string(r, params + r.offset(t, "CommandLine")),
        "current_directory": None,
    }
    cur = r.field(t, "CurrentDirectory")
    dos = r.field("_CURDIR", "DosPath")
    if cur and dos:
        out["current_directory"] = _string(
            r, params + cur["offset"] + dos["offset"])
    return out


MAX_ENVIRONMENT = 1 << 20


def _environment_block(r, at, size):
    """The environment block's bytes at `at`: `size` of them where the
    build records the size, else up to the empty string that ends it.
    (bytes, reason it stopped short or None)."""
    out = bytearray()
    limit = size if size else MAX_ENVIRONMENT
    pos = at
    while len(out) < limit:
        n = min(0x1000 - (pos & 0xFFF), limit - len(out))
        data = r.raw(pos, n)
        if data is None:
            return bytes(out), ("The block is not all in the captured "
                                "memory; it stops at 0x%X." % pos)
        out += data
        pos += n
        if not size:
            # Ends at the empty string: two UTF-16 NULs in a row.
            end = _block_end(out)
            if end is not None:
                return bytes(out[:end]), None
    if not size:
        return bytes(out), "No end of the block within %d bytes." % limit
    return bytes(out), None


def _block_end(data):
    for i in range(0, len(data) - 3, 2):
        if data[i:i + 4] == b"\0\0\0\0":
            return i + 2
    return None


def parse_environment(data):
    """[(name, value)] from a UTF-16 environment block, in order. A name
    may start with "=" (the per-drive current directories, "=C:")."""
    text = data.decode("utf-16-le", "replace")
    out = []
    for entry in text.split("\0"):
        if not entry:
            break
        cut = entry.find("=", 1)
        if cut < 0:
            out.append((entry, None))
        else:
            out.append((entry[:cut], entry[cut + 1:]))
    return out


def process_environment(phys, ident, layout, process):
    """A process's environment variables, from its own block (PEB ->
    ProcessParameters -> Environment) in its own address space:
    {"variables": [[name, value]], "block", "note"} or {"unavailable"}."""
    _check(ident, layout)
    if not process.get("peb") or not process.get("dtb"):
        return {"unavailable": "The process has no PEB (a kernel or "
                               "minimal process)."}
    paging = memvirt.Paging(phys, int(process["dtb"], 16), ident["mode"])
    r = memproc._Reader(paging, layout)
    peb = int(process["peb"], 16)
    params = r.value(peb, "_PEB", "ProcessParameters")
    if not params:
        return {"unavailable": "The process's parameters are not in the "
                               "captured memory."}
    params = paging.canonical(params)
    t = "_RTL_USER_PROCESS_PARAMETERS"
    block = r.value(params, t, "Environment")
    if block is None:
        return {"unavailable": "The process's parameters (0x%X) are not in "
                               "the captured memory." % params}
    bad = _not_parameters(r, params)
    if bad:
        return {"unavailable": bad}
    if not block:
        return {"unavailable": "The process has no environment block."}
    block = paging.canonical(block)
    size = r.value(params, t, "EnvironmentSize")
    if size is not None and size > MAX_ENVIRONMENT:
        return {"unavailable": "The recorded block size (%d bytes) is "
                               "beyond any real environment." % size}
    data, note = _environment_block(r, block, size)
    return {"variables": [list(v) for v in parse_environment(data)],
            "block": "0x%X" % block, "note": note,
            "size_recorded": size is not None}
