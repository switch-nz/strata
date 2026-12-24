"""Fuzz targets for memory images and for the native sidecar (tests/fuzz.py).

The memory targets build one small Windows-like machine with the unit
tests' own builders (tests/test_mem*.py), keep only the parts of its memory
that hold something, and mutate those: a 32 MB image that is nearly all
zeros would spend its mutations on nothing.  Memory is captured from a
running machine, so structures that contradict each other are ordinary
input here, not only an attack.

Beyond crashes and hangs, a run checks what the readers say against
itself: a page the walk lists must translate to the same place, bytes a
container says are present must be read, a native decoder must give what
its Python reference gives.  A contradiction raises Mismatch, which
fuzz.py reports as its own kind and which always fails the run.
"""

import itertools
import os
import random
import shutil
import struct
import tempfile

PAGE = 0x1000
LINE = 64
WALK_RANGES = 600


class Mismatch(Exception):
    """Two answers that must agree did not."""


def check(ok, what, *values):
    if not ok:
        raise Mismatch("%s: %s" % (what, ", ".join(
            repr(v)[:80] for v in values)))


def check_addresses(img, length=1 << 16, piece=1000):
    """One long read must hold the same bytes at the same places as short
    reads of its parts: a reader that joins a damaged piece that came back
    short moves everything after it to the wrong address."""
    length = min(length, img.size)
    whole = img.read_at(0, length)
    for off in range(0, length, piece):
        part = img.read_at(off, min(piece, length - off))
        check(whole[off:off + piece][:len(part)] == part,
              "a long read and a short one disagree", off)


# --- sparse physical memory --------------------------------------------------

class Pages:
    """Physical memory as captured pages; what engine/memimage.py's readers
    offer the layers above them."""

    memory = True
    FORMAT = "fuzz"

    def __init__(self, pages, size, details=None):
        self.pages = pages
        self.size = size
        self.details = details or {}
        self.findings = []

    def present(self, offset, length):
        out = []
        pos, end = offset, offset + length
        while pos < end:
            take = min(end, (pos // PAGE + 1) * PAGE) - pos
            if pos // PAGE in self.pages:
                if out and sum(out[-1]) == pos:
                    out[-1] = (out[-1][0], out[-1][1] + take)
                else:
                    out.append((pos, take))
            pos += take
        return out

    def runs_present(self):
        out = []
        for n in sorted(self.pages):
            if out and out[-1][0] + out[-1][1] == n * PAGE:
                out[-1][1] += PAGE
            else:
                out.append([n * PAGE, PAGE])
        return [tuple(r) for r in out]

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        end = min(offset + length, self.size)
        out = []
        while offset < end:
            at = offset % PAGE
            take = min(PAGE - at, end - offset)
            page = self.pages.get(offset // PAGE)
            out.append(page[at:at + take] if page is not None
                       else bytes(take))
            offset += take
        return b"".join(out)


class Machine:
    """One built machine: its memory's used lines as the fuzz input, and
    whatever the target needs besides (kept as built, not mutated)."""

    def __init__(self, mem, **facts):
        self.size = len(mem)
        self.spans = []                     # [address, length], in order
        zero = bytes(PAGE)
        for page in range(0, len(mem), PAGE):
            if mem[page:page + PAGE] == zero:
                continue
            for at in range(page, page + PAGE, LINE):
                if not any(mem[at:at + LINE]):
                    continue
                if self.spans and sum(self.spans[-1]) == at and at % PAGE:
                    self.spans[-1][1] += LINE
                else:
                    self.spans.append([at, LINE])
        self.seed = b"".join(bytes(mem[a:a + n]) for a, n in self.spans)
        self.facts = facts

    def phys(self, data, details=None):
        """The memory with `data` in place of the seed.  Pages past the end
        of a shortened input were not captured."""
        pages = {}
        pos = 0
        for at, n in self.spans:
            part = data[pos:pos + n]
            pos += n
            if not part:
                break
            page = pages.setdefault(at // PAGE, bytearray(PAGE))
            page[at % PAGE:at % PAGE + len(part)] = part
        return Pages({k: bytes(v) for k, v in pages.items()}, self.size,
                     details)


_MACHINES = {}


def machine(name):
    if name not in _MACHINES:
        _MACHINES[name] = _BUILDERS[name]()
    return _MACHINES[name]


def _from_test(module, cls, layout, *args, **kw):
    """The machine a unit test builds: its memory (taken as the test writes
    it to a container), the kernel found in it, and the test's layout."""
    import imagebuild_memory as build
    from engine import memvirt
    mod = __import__(module)
    case = getattr(mod, cls)()
    case.tmp = tempfile.mkdtemp(prefix="strata-fuzz-build-")
    kept = {}
    real = build.write_lime

    def write_lime(path, memory, ranges, **k):
        kept["mem"] = memory
        return real(path, memory, ranges, **k)

    build.write_lime = write_lime
    try:
        got = case.build(*args, **kw)
    finally:
        build.write_lime = real
        case.doCleanups()
        shutil.rmtree(case.tmp, True)
    m = Machine(kept["mem"], got=got)
    ident = memvirt.identify(m.phys(m.seed))
    if ident.get("kernel") and layout is not None:
        m.facts["layout"] = layout(mod, ident["kernel"])
    m.facts["ident"] = ident
    return m


def _windows(mode):
    import imagebuild_memory as build
    p, _base, _facts = build.windows_like(mode)
    return Machine(p.mem, dtb=p.dtb)


def _pagefile_machine():
    """x64 page tables with entries in a page file, a page table among
    them, and the page file."""
    import test_memvirt as t
    import imagebuild_memory as build
    p, _base, _facts = build.windows_like("x64")
    entry = t.PageFile().entry
    leaf = b"paged out " * 409 + b"......"
    table = struct.pack("<3Q", entry("x64", 0, 5), entry("x64", 1, 7),
                        0).ljust(PAGE, b"\0")
    va = 0x7FE000000000
    p._set(p._slot(va, 2), entry("x64", 0, 6))
    p.unmapped(0x20000, entry("x64", 0, 5))
    p.unmapped(0x21000, entry("x64", 1, 7))
    m = Machine(p.mem, dtb=p.dtb, layout=t.swlayout("x64"))
    m.pagefile = bytes(5 * PAGE) + leaf + table + leaf
    return m


def _file_cache():
    import test_memfiles
    return test_memfiles.CachedFiles.cache_of(
        {0: 0, 1: None}, file_size=(300 << 18) + 0x2000, index=300,
        section=301 << 18)


def _store_machine():
    import imagebuild_memory as build
    import test_memstore as t
    p = build.PagedMemory("x64", size=48 << 20)
    raw = random.Random(1).getrandbits(8 * PAGE).to_bytes(PAGE, "little")
    vas = [0x10000 + i * PAGE for i in range(5)]
    ident, layout, table, procs, _want = build.compressed_store(
        p, [(vas[0], t.text_page(1), "xpress"), (vas[1], raw, "raw"),
            (vas[2], bytes(PAGE), "zero"),
            (vas[3], t.text_page(2)[:2000] + bytes(PAGE - 2000), "redirect"),
            (vas[4], t.text_page(3), "swizzled")])
    return Machine(p.mem, ident=ident, layout=layout, table=table,
                   procs=procs, vas=vas)


_BUILDERS = {
    "x64": lambda: _windows("x64"),
    "pae": lambda: _windows("pae"),
    "x86": lambda: _windows("x86"),
    "arm64": lambda: _windows("arm64"),
    "pagefile": _pagefile_machine,
    "store": _store_machine,
    "processes": lambda: _from_test(
        "test_memproc", "ActiveList", lambda m, k: m.layout_for(k),
        ["System", "smss.exe", "csrss.exe", "hidden.exe"], unlink=3),
    "modules": lambda: _from_test(
        "test_memmod", "Modules", lambda m, k: m.mod_layout(k),
        ["ntoskrnl.exe", "hal.dll", "tcpip.sys"]),
    "handles": lambda: _from_test(
        "test_memhandle", "Handles", lambda m, k: m.handle_layout(k, True),
        levels=1, stale_entry=True),
    "handles-old": lambda: _from_test(
        "test_memhandle", "Handles", lambda m, k: m.handle_layout(k, False),
        new=False),
    "regions": lambda: _from_test(
        "test_memvad", "Regions", lambda m, k: m.vad_layout(k)),
    "files": lambda: _from_test(
        "test_memfiles", "CachedFiles", lambda m, k: m.files_layout(k)),
    # The Windows file cache, with a view index of two levels.
    "file-cache": lambda: _from_test(
        "test_memfiles", "CachedFiles", lambda m, k: m.files_layout(k),
        cache=_file_cache()),
    "network": lambda: _from_test("test_memnet", "Network", None),
    "hives": lambda: _from_test(
        "test_memreg", "Hives", lambda m, k: m.hive_layout(k)),
    "hives-bin": lambda: _from_test(
        "test_memreg", "Hives", lambda m, k: m.hive_layout(k, True),
        bin_style=True),
}


# --- runners: containers -----------------------------------------------------

def _pattern(at, n):
    """Recognisable, compressible page contents."""
    out = b""
    for page in range(at // PAGE, (at + n - 1) // PAGE + 1):
        out += (b"page %06d. " % page).ljust(16, b".") * (PAGE // 16)
    return out[at % PAGE:at % PAGE + n]


RANGES = [(0, 3 * PAGE), (0x10000, 2 * PAGE), (0x100000, PAGE)]


def _written(writer, *args, **kw):
    import imagebuild_memory as build
    d = tempfile.mkdtemp(prefix="strata-fuzz-build-")
    try:
        path = os.path.join(d, "seed")
        getattr(build, writer)(path, *args, **kw)
        with open(path, "rb") as fh:
            return fh.read()
    finally:
        shutil.rmtree(d, True)


def _aff4_seed():
    import imagebuild_aff4
    return imagebuild_aff4.build_pmem_memory(
        [(a, _pattern(a, n)) for a, n in RANGES[:2]],
        unreadable=[(0x20000, PAGE)],
        pagefiles=[(0, "c%3A/pagefile.sys", _pattern(0, PAGE))])


def run_container(data, name, _dir=[]):
    """Open the file as evidence is opened; what it says is present must
    be readable, and everything else must read as zeros."""
    from engine import ewf, volume
    if not _dir:
        _dir.append(tempfile.mkdtemp(prefix="strata-fuzz-mem-"))
    path = os.path.join(_dir[0], name)
    with open(path, "wb") as fh:
        fh.write(data)
    img = ewf.open_image(path)
    try:
        if not getattr(img, "memory", False):
            return
        img.info()
        volume.scan(img)
        end = 0
        for at, n in img.runs_present()[:200]:
            check(at >= end and n > 0, "runs overlap or are empty", at, n)
            if at > end:
                gap = min(PAGE, at - end)
                check(not any(img.read_at(at - gap, gap)),
                      "bytes where nothing was captured", at - gap)
            end = at + n
            check(end <= img.size, "run past the address space", at, n,
                  img.size)
            for off in {at, at + n - min(n, PAGE)}:
                take = min(PAGE, end - off)
                got = img.read_at(off, take)
                check(len(got) == take, "short read", off, take, len(got))
                have = sum(k for _, k in img.present(off, take))
                check(have <= take, "more present than asked", off, have)
        check_addresses(img)
        img.verify()
        img.info()
        for pf in getattr(img, "pagefiles", None) or ():
            pf["stream"].read_at(0, PAGE)
    finally:
        img.close()


# --- runners: page tables ----------------------------------------------------

def _walk(paging, limit=WALK_RANGES):
    """The first ranges of the walk, each checked against translate()."""
    from engine import memvirt
    for va, pa, n, state in itertools.islice(paging.walk(), limit):
        for off in {0, n - PAGE}:
            try:
                got = paging.translate(va + off)
            except memvirt.Unavailable as exc:
                raise Mismatch("walk lists 0x%X, translate: %s"
                               % (va + off, exc.reason))
            want = pa + off if not isinstance(pa, tuple) else \
                (pa[0], pa[1], pa[2] + off)
            check((got[0], got[2]) == (want, state),
                  "walk and translate disagree at 0x%X" % (va + off),
                  (want, state), (got[0], got[2]))
        paging.read(va, min(n, PAGE))
        paging.dirty(va)


def run_paging(data, mode):
    from engine import memvirt
    m = machine(mode)
    phys = m.phys(data)
    ident = memvirt.identify(phys)
    # The same machine as a crash dump whose header names the page tables.
    bits = 64 if mode in ("x64", "arm64") else 32
    memvirt.identify(m.phys(data, {
        "bits": bits, "pae": mode == "pae",
        "machine": {"x64": "x64", "arm64": "ARM64"}.get(mode),
        "directory_table_base": "0x%X" % m.facts["dtb"]}))
    paging = memvirt.Paging(phys, m.facts["dtb"], mode)
    _walk(paging)
    memvirt.kuser_version(paging)
    if ident.get("dtb"):
        memvirt.kuser_version(memvirt.Paging(phys, int(ident["dtb"], 16),
                                             ident["mode"]))


def _pagefile_seed():
    m = machine("pagefile")
    return m.seed + m.pagefile


def run_pagefile(data):
    """Memory first, then the page file, given as both page file 0 and 1."""
    from engine import memvirt
    m = machine("pagefile")
    cut = len(m.seed)
    phys = m.phys(data[:cut])
    f = Pages({}, 0)
    raw = data[cut:]
    f.pages = {i: raw[i * PAGE:(i + 1) * PAGE].ljust(PAGE, b"\0")
               for i in range(-(-len(raw) // PAGE))}
    f.size = len(raw)
    memvirt.attach_pagefiles(phys, memvirt.PageFiles(
        {0: f, 1: f}, m.facts["layout"]))
    paging = memvirt.Paging(phys, m.facts["dtb"], "x64")
    _walk(paging)


# --- runners: what the kernel's structures say --------------------------------

def _clean(fn, *args, **kw):
    """fn(...), with the refusals the server turns into a message."""
    from engine import memproc
    try:
        return fn(*args, **kw)
    except memproc.ProcessListError:
        return None


def _parts(name, data):
    m = machine(name)
    return m, m.phys(data), m.facts["ident"], m.facts.get("layout")


def run_processes(data):
    from engine import memproc
    _m, phys, ident, layout = _parts("processes", data)
    _clean(memproc.processes, phys, ident, layout)


def _linux_seed(form):
    import test_linuxkernel
    if form not in _LINUX:
        _LINUX[form] = Machine(test_linuxkernel.full_machine(
            form=form, listed=form != "percpu", five=form == "place")
            .finish())
    return _LINUX[form]


_LINUX = {}


def run_linux(data, form):
    from engine import linuxfiles, linuxmod, linuxnet, linuxproc, memvirt
    phys = _linux_seed(form).phys(data)
    memvirt.identify(phys)

    def one_by_one(phys):
        for p in linuxproc.processes(phys)["processes"][:50]:
            linuxproc.details(phys, int(p["task"], 16))
            linuxfiles.open_files(phys, int(p["task"], 16))

    for read in (one_by_one, linuxmod.modules, linuxnet.connections):
        try:
            read(phys)
        except linuxproc.ERRORS:
            pass


def run_modules(data):
    import test_memmod
    from engine import memmod, memnet
    _m, phys, ident, layout = _parts("modules", data)
    _clean(memmod.kernel_modules, phys, ident, layout)
    _clean(memnet.tcpip_build, phys, ident, layout)
    proc = {"pid": 4, "name": "x.exe", "peb": "0x%X" % test_memmod.PEB,
            "dtb": ident["dtb"]}
    for fn in (memmod.process_dlls, memmod.process_parameters,
               memmod.process_environment):
        _clean(fn, phys, ident, layout, proc)


def run_handles(data, name):
    import test_memhandle
    from engine import memhandle
    _m, phys, ident, layout = _parts(name, data)
    _clean(memhandle.process_handles, phys, ident, layout,
           {"eprocess": "0x%X" % test_memhandle.EP})


def run_regions(data):
    import test_memvad
    from engine import memvad
    _m, phys, ident, layout = _parts("regions", data)
    _clean(memvad.process_regions, phys, ident, layout,
           {"eprocess": "0x%X" % test_memvad.EP, "dtb": ident["dtb"]})


def run_files(data, which="files"):
    from engine import memfiles
    m, phys, ident, layout = _parts(which, data)
    layout["types"]["_CONTROL_AREA"]["size"] = 0x100
    proc, fo = m.facts["got"][3:5]
    _clean(memfiles.cached_files, phys, ident, layout, [proc])
    for kind in memfiles.EXPORTABLE:
        got = _clean(memfiles.find_section, phys, ident, layout, fo, kind)
        if not got:
            continue
        size = sum(len(piece) for piece in itertools.islice(
            memfiles.section_bytes(phys, got), 200))
        check(size == got["size"] or got["size"] > 100 * PAGE,
              "section size", size, got["size"])
        memfiles.coverage_note(got["name"], fo, kind, got["size"],
                               got["have"], "fuzz", got["left_out"])


def run_network(data):
    import test_memnet
    from engine import memnet
    m, phys, ident, _layout = _parts("network", data)
    owners = m.facts["got"][2]
    kept = memnet.tcpip_build, memnet._owner_map
    memnet.tcpip_build = lambda *a: {"base": "0x0", "key": test_memnet.KEY}
    memnet._owner_map = lambda *a: owners
    try:
        memnet.connections(phys, ident, None, table=test_memnet.table())
    finally:
        memnet.tcpip_build, memnet._owner_map = kept


def browse_hive(hive, limit=500):
    if not hive.valid:
        return
    seen = set()
    stack = [hive.root()]
    while stack and len(seen) < limit:
        key = stack.pop()
        if not key or key.get("offset") in seen:
            continue
        seen.add(key.get("offset"))
        hive.values(key)
        stack.extend(hive.subkeys(key))
    hive.info()


def run_hives(data, name):
    from engine import memreg, registry
    import test_memreg
    _m, phys, ident, layout = _parts(name, data)
    _clean(memreg.hive_list, phys, ident, layout)
    out = _clean(memreg.read_hive, phys, ident, layout,
                 "0x%X" % test_memreg.AREA)
    if out:
        browse_hive(registry.Hive(
            out["data"], "fuzz", root_offset=out["root_cell"],
            root_source=out["root_source"], missing=out["missing"],
            volatile=out["volatile"],
            volatile_missing=out["volatile_missing"]))


def _live_hive_seed():
    """The stable bins, then one page of volatile storage."""
    import test_memreg
    h = test_memreg.HiveFromMemory().build()
    return h.data[PAGE:] + h.volatile


def run_live_hive(data):
    """A hive as rebuilt from memory: no base block, a page missing, and
    keys that exist only in memory."""
    from engine import memreg, registry
    cut = 3 * PAGE
    image = bytes(PAGE) + data[:cut]
    memreg.root_keys(image, [PAGE])
    browse_hive(registry.Hive(image, "fuzz", root_offset=0x20,
                              missing=[PAGE, 2 * PAGE],
                              volatile=data[cut:]))


def run_store(data):
    from engine import memstore, memvirt
    m = machine("store")
    f = m.facts
    phys = m.phys(data)
    store = memstore.Store(phys, f["ident"], f["layout"], f["procs"],
                           table=f["table"])
    store.summary()
    memstore.attach(phys, store)
    paging = memvirt.Paging(phys, int(f["ident"]["dtb"], 16), "x64")
    for va in f["vas"]:
        got = paging.read_present(va, PAGE)
        check(got is None or len(got) == PAGE, "short page", va)
    _walk(paging, 500)
    store.summary()


def _keys_seed():
    from engine import memkeys
    rng = random.Random(3)
    a, b = (bytes(rng.randrange(256) for _ in range(n)) for n in (16, 32))
    noise = bytes(rng.randrange(256) for _ in range(300))
    return noise + memkeys._expanded(a) + noise[:77] + \
        memkeys._words_swapped(memkeys._expanded(b)) + bytes(200)


def run_keys(data):
    from engine import memkeys, native
    size = -(-len(data) // PAGE) * PAGE
    phys = Pages({i // PAGE: data[i:i + PAGE].ljust(PAGE, b"\0")
                  for i in range(0, len(data), PAGE)}, size)
    for k in memkeys.find_keys(phys):
        form = data[k["offset"]:k["offset"] + memkeys.SCHEDULE[
            k["bits"] // 8]]
        check(memkeys.check_schedule(form, k["bits"] // 8) == k["key"],
              "a key whose schedule is not there", k["offset"])
    if native.available():
        got, want = native.aes_schedule_candidates(data), \
            memkeys._candidates_py(data)
        check(got == want, "native and Python key scans differ", got, want)


def _pdb_seed(**kw):
    import imagebuild_pdb
    return imagebuild_pdb.kernel_pdb(**kw)[0]


def run_pdb(data):
    from engine import kernelsyms, pdbread
    try:
        pdb = pdbread.read(data)
        pdb.type_names()
        kernelsyms.layout_from_pdb(pdb, "ntkrnlmp.pdb")
    except pdbread.PdbError:
        pass


def _xpress_plain_seed():
    import imagebuild_memory as build
    rng = random.Random(5)
    text = b"".join(rng.choice((b"alpha ", b"bravo ", b"\0" * 40, b"xyz"))
                    for _ in range(300))
    return build.xpress_plain(text + bytes(3000) + b"end")


def run_xpress_plain(data):
    from engine import lzxpress
    out = lzxpress.decompress_plain(data, 1 << 16)
    check(len(out) <= 1 << 16, "more output than asked for", len(out))


# --- runners: the native sidecar against its Python reference ----------------

def _outcome(fn, *args):
    try:
        return "ok", fn(*args)
    except (MemoryError, RecursionError):
        raise
    except Exception as exc:        # what it raises is compared, too
        return "raised", type(exc).__name__, str(exc)


def _same(public, pure, data, limit):
    """The public function (native first) must give exactly what the
    Python reference gives, refusals included."""
    got, want = _outcome(public, data, limit), _outcome(pure, data, limit)
    check(got == want, "native and Python differ", got, want)


def _codecs():
    """name -> (seed builder, public function, reference, output limit)."""
    import lzfse_vectors
    import test_native_codecs as t
    from engine import decmpfs, lzfse, lzxpress, snappy
    from engine.fs import lznt1

    def seed(gen, n):
        return lambda: gen(random.Random(n), n)[0]

    return {
        "lznt1": (seed(t.gen_lznt1, 2), lznt1.decompress,
                  lznt1._decompress_py, None),
        "lzxpress": (seed(t.gen_lzxpress, 3000), lzxpress.decompress,
                     lzxpress._decompress_py, 3000),
        "lzvn": (seed(t.gen_lzvn, 60), decmpfs.lzvn_decode,
                 decmpfs._lzvn_decode_py, 1 << 16),
        "lzfse": (lambda: lzfse_vectors.unpack(lzfse_vectors.V2)[0],
                  lzfse.decode, lzfse._decode_py, 1 << 20),
        "snappy": (seed(t.gen_snappy, 40), snappy.snappy_decompress,
                   snappy._snappy_decompress_py, 1 << 20),
        "lz4": (seed(t.gen_lz4, 20), snappy.lz4_block_decompress,
                snappy._lz4_block_decompress_py, 1 << 20),
    }


def _evtx_seed():
    """Only the used start of one chunk, so mutations land on records."""
    import imagebuild_evtx as b
    import test_native_evtx as t
    rng = random.Random(9)
    recs = [b.template_record([rng.choice(t._RAWS) for _ in range(4)])
            for _ in range(12)]
    return b.template_log(recs, provider=None)


def run_native_evtx(data):
    import test_native_evtx as t
    from engine import evtx
    got, want = t.both(evtx.parse, data)
    check(got == want, "native and Python event records differ", got, want)


def _ntfs_seed():
    import test_native_ntfs as t
    return t.gen_records(random.Random(5), 16)


def run_native_ntfs(data):
    import test_native_ntfs as t
    data = data[:len(data) // t.REC * t.REC]
    if data:
        got, want = t.both(lambda: t.Records(data, clusters=128))
        check(got == want, "native and Python file listings differ", got,
              want)


def targets():
    out = {
        "mem-lime": (lambda: _written("write_lime", _pattern, RANGES),
                     lambda d: run_container(d, "m.lime")),
        "mem-dump64": (lambda: _written("write_complete_dump", _pattern,
                                        RANGES),
                       lambda d: run_container(d, "m.dmp")),
        "mem-dump32": (lambda: _written("write_complete_dump", _pattern,
                                        RANGES, wide=False),
                       lambda d: run_container(d, "m32.dmp")),
        "mem-bitmap": (lambda: _written("write_bitmap_dump", _pattern,
                                        RANGES, 0x200),
                       lambda d: run_container(d, "mb.dmp")),
        "mem-ranges": (lambda: _written("write_range_dump", _pattern,
                                        RANGES, 9),
                       lambda d: run_container(d, "mr.dmp")),
        "mem-hiber": (lambda: _written("write_hiberfil", _pattern, RANGES),
                      lambda d: run_container(d, "hiberfil.sys")),
        "mem-aff4": (_aff4_seed, lambda d: run_container(d, "m.aff4")),
        "mem-pagefile": (_pagefile_seed, run_pagefile),
        "mem-processes": (lambda: machine("processes").seed, run_processes),
        "mem-modules": (lambda: machine("modules").seed, run_modules),
        "mem-regions": (lambda: machine("regions").seed, run_regions),
        "mem-files": (lambda: machine("files").seed, run_files),
        "mem-file-cache": (lambda: machine("file-cache").seed,
                           lambda data: run_files(data, "file-cache")),
        "mem-network": (lambda: machine("network").seed, run_network),
        "mem-live-hive": (_live_hive_seed, run_live_hive),
        "mem-store": (lambda: machine("store").seed, run_store),
        "mem-keys": (_keys_seed, run_keys),
        "pdb": (_pdb_seed, run_pdb),
        "pdb-omap": (lambda: _pdb_seed(pointer=4, omap=True, decorated=True,
                                       duplicate=True), run_pdb),
        "xpress-plain": (_xpress_plain_seed, run_xpress_plain),
    }
    for mode in ("x64", "pae", "x86", "arm64"):
        out["mem-paging-" + mode] = (
            lambda mode=mode: machine(mode).seed,
            lambda d, mode=mode: run_paging(d, mode))
    for name in ("handles", "handles-old"):
        out["mem-" + name] = (lambda name=name: machine(name).seed,
                              lambda d, name=name: run_handles(d, name))
    for name in ("hives", "hives-bin"):
        out["mem-" + name] = (lambda name=name: machine(name).seed,
                              lambda d, name=name: run_hives(d, name))
    for form in ("percpu", "plain", "place"):
        out["mem-linux-" + form] = (
            lambda form=form: _linux_seed(form).seed,
            lambda d, form=form: run_linux(d, form))
    from engine import native
    if native.available():
        for name, (seed, public, pure, limit) in _codecs().items():
            out["native-" + name] = (
                seed, lambda d, a=public, b=pure, n=limit: _same(a, b, d, n))
        out["native-evtx"] = (_evtx_seed, run_native_evtx)
        out["native-ntfs"] = (_ntfs_seed, run_native_ntfs)
    return out
