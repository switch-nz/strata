# Memory images, cross-checked

Strata's memory image readers (`engine/memimage.py`: raw, Windows crash dumps, LiME) against the physical layers of
Volatility 3, on public memory images, on images derived from them, and on deliberately damaged copies; and Strata's
page table walking and kernel identification (`engine/memvirt.py`) against Volatility 3's on the same public images
and on page tables built entry by entry. Rerun with
`python tests/crosscheck_memory.py --images DIR` (exit 1 on a disagreement; setup and download locations in the
script's docstring).

**Status.** Containers: every image both tools accept is placed identically: the same physical runs, the same bytes in them
(SHA-256 over every captured byte in address order) and the same bytes either side of every run boundary, where
reading a hole has to give zeros. Every damaged copy is either refused by Strata with its reason or opened with a
finding that names the damage; none is accepted silently. Virtual memory: on all four public Windows images (XP twice, Vista,
Windows 10) both tools identify the same kernel build at the same address, and every sampled translation agrees except
two understood classes described below, one of which is a Volatility error. Agreement with Volatility is agreement, not
verification against the machine.

## Reference

| tool | version | used for |
|---|---|---|
| Volatility 3 (`pip install volatility3`) | 2.28.2 | its own stackers pick the layer (LiME, then crash dumps, else raw), as its automagic does; segments, bytes and DTB read from that layer |

## Public images

| image | source | format | SHA-256 |
|---|---|---|---|
| `win-10_19041-2025_03.dmp` | volatility3-test-data v0.0.1 (gunzip) | 64-bit bitmap crash dump (FDMP), Windows 10 build 19041 | `ef92b50a…c8da460` |
| `win-xp-laptop-2005-06-25.img` | volatility3-test-data v0.0.1 (gunzip) | raw, Windows XP | `c4aeeb1b…deee1e6e` |
| `linux-sample-1.bin` | volatility3-test-data v0.0.1 (gunzip) | raw, Linux | `8ce57b7c…c18780bc` |
| `jo-2009-12-11.winddramimage` | Digital Corpora, 2009-M57-Patents (unzip) | 32-bit complete crash dump (windd), Windows XP build 2600 | `e5f7c653…de9c58c9` |
| `terry-2009-12-07.winddramimage` | Digital Corpora, 2009-M57-Patents (unzip) | 32-bit complete crash dump (windd), Windows Vista build 6002 | `41b1d931…1053215b` |

Full hashes are pinned in the script. No public LiME capture, memory AFF4 or hibernation file was found on a host
this run could reach, so LiME is checked on captures built from `linux-sample-1.bin` with
`tests/imagebuild_memory.py`, which also writes the derived crash dumps.

## Results

| scenario | what it is | Strata | Volatility 3 | verdict |
|---|---|---|---|---|
| win-10_19041-2025_03.dmp | public bitmap dump, 5 GiB address space | 7 runs, 2,093,838,336 bytes; finding: 140,032 bytes after the last page | WindowsCrashDump64Layer, same runs and bytes | AGREE |
| win-xp-laptop-2005-06-25.img | public raw | raw memory (interrupt vector table at 0), 536,715,264 bytes | raw | AGREE |
| linux-sample-1.bin | public raw | raw memory (interrupt vector table at 0), 536,870,912 bytes | raw | AGREE |
| jo-2009-12-11.winddramimage | public complete dump, 32-bit | 3 runs, 1,071,702,016 bytes; DTB 0x39000 | WindowsCrashDump32Layer, same runs, bytes, DTB | AGREE |
| terry-2009-12-07.winddramimage | public complete dump, 32-bit, Vista | 2,146,496,512 bytes | WindowsCrashDump32Layer, same runs and bytes | AGREE |
| lime-e820.lime | LiME, low memory and main memory as Linux maps them | 2 ranges | LimeLayer, same | AGREE |
| lime-sparse.lime | LiME, 169 ranges with gaps | 169 runs | same | AGREE |
| complete64.dmp, complete32.dmp | complete dumps, both widths | 2 runs | same | AGREE |
| bitmap64-full.dmp, bitmap32-kernel.dmp | bitmap dumps, full (FDMP) and kernel (SDMP) | 169 runs; the kernel dump carries a finding that user memory is largely absent | same runs and bytes | AGREE |
| bitmap64-scattered.dmp | bitmap where most bytes are neither empty nor full | 830 runs | same | AGREE |
| bitmap64-oddbits.dmp | bitmap of 23 bits, not a multiple of 8 or 32 | 1 run | same | AGREE |
| bitmap64-trailing.dmp | 5,000 bytes after the last page | finding: bytes after the last page, not shown | same runs and bytes | AGREE |
| complete64-truncated.dmp | complete dump cut mid-run | finding: 2,047 pages missing from the end, read as absent | errors when the missing pages are read | FLAGGED |
| bitmap64-truncated.dmp | bitmap dump cut mid-data | finding: 1,283 pages missing | errors when the missing pages are read | FLAGGED |
| bitmap64-pagecount.dmp | header page count disagrees with the bitmap | finding; bitmap followed | bitmap followed, no remark | FLAGGED |
| complete32-pagecount.dmp | header page total disagrees with the runs | finding; runs followed | runs followed, no remark | FLAGGED |
| lime-overlap.lime | second range starts inside the first | refused | LiME refused, file then read as raw | FLAGGED |
| lime-trailing.lime | bytes after the last range | finding; bytes not shown | LiME refused, file then read as raw | FLAGGED |
| lime-version2.lime | header version 2 | refused | file read as raw | FLAGGED |
| kernel-type2.dmp | kernel memory dump (type 2) | refused: only complete and bitmap dumps place pages | file read as raw | FLAGGED |
| complete64-runs-overflow.dmp | run count larger than the header's run table | refused | error | FLAGGED |

Volatility's fallback to raw on a damaged LiME file or a dump type it does not read means the header and page data
are then presented as physical memory from address 0. Strata refuses instead, with the reason.

## Virtual memory and the kernel

For each Windows image Strata identifies the system from the image alone (`memvirt.identify`): the page table base
(the dump header's, used only if it is a self-referencing table, otherwise found by scanning), the paging mode, and
the kernel, by finding the kernel's CodeView debug record and accepting it only when the page tables map it inside a
PE image whose own debug directory points at it. Volatility runs its own automagic (layer stacker and kernel PDB
scanner) on the same file. Then the same virtual addresses are translated by both through the page table base Strata
chose: every page of the kernel image, the shared data page, 3,000 addresses reached by random descent through the
tables (so large pages and transition entries are sampled), and 2,000 random kernel addresses (mostly unmapped, which
both must agree on too).

| image | Strata | Volatility 3 | translations | verdict |
|---|---|---|---|---|
| win-10_19041-2025_03.dmp | x64; ntkrnlmp.pdb `167FE94B5641C005AC3036212A01F8DC` age 1 at `0xFFFFF8043601F000`; shared data page: 10.0 build 19045 | same kernel and base (its own page table base 0x6D4000, the low stub's; Strata uses the header's 0x112C98000) | 6,103 agree; 64 more resolve through a page table whose entries are all identical, which Volatility skips by design | AGREE |
| win-xp-laptop-2005-06-25.img | x86; ntoskrnl.pdb `32962337…70E8` age 2 at `0x804D7000`; table found by scan at 0x39000 | same | 5,534 agree | AGREE |
| jo-2009-12-11.winddramimage | x86; ntoskrnl.pdb `1B2D0DFE…4692` age 2 at `0x804D7000` | same | 5,536 agree | AGREE |
| terry-2009-12-07.winddramimage | x86 Vista; ntkrnlmp.pdb `79682A98…7A1C` age 2 at `0x8183A000`; 6.0 | same | 5,940 agree | AGREE |
| paged-x64.lime, paged-pae.lime, paged-x86.lime | built tables: kernel PE, shared data page, 4 KiB and large pages, transition pages, page file, prototype and demand-zero entries, a loose debug record nothing maps, and a page table in transition | same kernel; the loose record is ignored by both | all agree but one per mode: see below | KNOWN |
| linux-sample-1.bin | Linux, kernel version string `3.2.0-4-amd64 … Debian 3.2.57-3+deb7u2` | the same single string (`banners.Banners`, run by hand) | Linux page tables are not read yet | not compared |

Two understood differences, both counted and reported by the script rather than hidden:

- **Uniform tables.** Windows 10 maps unused stretches of kernel space with page tables whose entries are all the
  same. Volatility deliberately treats such a table as absent, to keep its scans fast (its `intel.py` says so).
  Strata follows them, as the processor does, so those addresses read the one shared page they point at.
- **Page tables in transition (a Volatility error).** When a page table page leaves the working set Windows marks
  the entry above it "in transition": not valid, with the frame and the protection kept. Bit 7 is part of the
  protection in that format, and the common read-write protection sets it. Volatility applies its large-page test
  before asking whether the entry is valid, so it reads such an entry as a 2 or 4 MiB page and returns the page
  table itself, offset, as the data. Strata treats bit 7 as the large-page bit only in a valid entry. The builder's
  own record of what each address maps to agrees with Strata (tests/test_memvirt.py).

Windows 10 also puts high bits in the frame number of entries that are not valid (the L1 Terminal Fault
mitigation). Strata takes the frame of a transition entry from the bits below 45, as Volatility does; a physical
address above 32 TiB cannot be a Windows machine's.

## What this does not cover

- Raw images are recognised by the real-mode interrupt vector table at address 0 or by a `.mem` / `.vmem`
  extension. A raw capture from a machine that left address 0 empty and was saved as `.raw`, `.bin` or `.img` opens
  as a raw disk. Its bytes are the same either way (file offset is physical address), but it is not labelled as
  memory.
- Kernel, small and triage dumps, memory AFF4 and hibernation files are not read.
- The dump header's fields are shown as the header records them. The page table base is checked (it must be a
  self-referencing table, and the kernel must be reachable through it); the build is compared with the shared data
  page only on Windows 10 and later, where that page records it.
- ARM64 paging, and Linux and macOS page tables, are not read. No PAE image from a real machine was found to check
  against; PAE is checked on built tables only.
- No structure inside the kernel is read yet, so nothing here lists processes. The structure layouts for the kernel
  builds identified above are generated from Microsoft's public symbols and compared with Volatility 3's PDB
  converter separately: [`KERNEL-TABLE-RESULTS.md`](KERNEL-TABLE-RESULTS.md).
