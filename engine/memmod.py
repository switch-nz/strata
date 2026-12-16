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

from . import memproc, memvirt

MAX_MODULES = 1 << 14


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
    if process.get("wow64"):
        findings.append(
            "This is a 32-bit process on 64-bit Windows. Its 32-bit DLLs "
            "are on a second loader list, which is not listed here: this "
            "kernel's symbols do not define the 32-bit loader structures, "
            "and Strata does not use offsets from anywhere else.")
    return {"dlls": out, "findings": findings}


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
