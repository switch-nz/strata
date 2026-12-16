# Memory image containers, cross-checked

Strata's memory image readers (`engine/memimage.py`: raw, Windows crash dumps, LiME) against the physical layers of
Volatility 3, on public memory images, on images derived from them, and on deliberately damaged copies. Rerun with
`python tests/crosscheck_memory.py --images DIR` (exit 1 on a disagreement; setup and download locations in the
script's docstring).

**Status.** Every image both tools accept is placed identically: the same physical runs, the same bytes in them
(SHA-256 over every captured byte in address order) and the same bytes either side of every run boundary, where
reading a hole has to give zeros. Every damaged copy is either refused by Strata with its reason or opened with a
finding that names the damage; none is accepted silently. This checks the container layer only: which bytes sit at
which physical address. Nothing above it (page tables, processes) exists yet, and agreement with Volatility is
agreement, not verification against the machine.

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

## What this does not cover

- Raw images are recognised by the real-mode interrupt vector table at address 0 or by a `.mem` / `.vmem`
  extension. A raw capture from a machine that left address 0 empty and was saved as `.raw`, `.bin` or `.img` opens
  as a raw disk. Its bytes are the same either way (file offset is physical address), but it is not labelled as
  memory.
- Kernel, small and triage dumps, memory AFF4 and hibernation files are not read.
- The dump header's fields (Windows build, architecture, DTB) are shown as the header records them. Nothing checks
  them against the memory yet; that is the operating system identification step on the roadmap.
