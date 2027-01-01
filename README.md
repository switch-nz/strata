# Strata

An offline forensic image examiner. Cross-platform, no dependencies beyond
the Python standard library, and nothing it does touches the network.

Evidence is opened read-only, and every action an examiner takes is written to
a tamper-evident audit log.

![The Strata interface in both themes: evidence tree, directory listing, hex view with the core sample, and the inspector](docs/screenshot.png)

*Both themes in one frame — dark above the diagonal, light below. The evidence
is a synthetic volume: every byte of it was generated for this screenshot.*

---

## Evidence it opens

**Image formats**

| Format | Notes |
|---|---|
| EWF | `.E01` and `.L01` (v1), and `.Ex01` (v2, EnCase 7+), including split segment sets; `.Lx01` (v2 logical evidence) is not read |
| Raw / dd | single-file images and split sets (`.001`, `.002`, …), and disc images that keep whole 2352-byte sectors (`.bin`), whose first data track is read |
| VMDK | flat, sparse and stream-optimized, in one file or split into several; snapshots, including those of ESXi (VMFSSPARSE and SESPARSE) |
| VHDX | fixed, dynamic and differencing (`.avhdx`); the log of one that was copied while in use is applied in memory |
| VHD | fixed, dynamic and differencing |
| VDI | VirtualBox dynamic, fixed and differencing disks |
| DMG | Apple UDIF images with raw, zero-fill, zlib, bzip2, LZMA, LZFSE and ADC chunks, in one file or several; encrypted ones are opened with their password |
| Apple sparse images | `.sparseimage` and `.asif` files, and `.sparsebundle` folders; encrypted ones are opened with their password |
| Android sparse images | `.simg`; one that was split for flashing (`super.img_sparsechunk.0`, `.1` and so on) is read as a whole when its parts are together |
| QCOW2 | versions 2 and 3, including clusters compressed with zlib or Zstandard, subclusters, and an external data file beside the image; encrypted ones (LUKS, and QEMU's older AES) open with their password; the snapshots kept inside one are listed and each can be opened as an exhibit; a backing file may be raw, QCOW2 or any of the four formats above (the snapshots of an encrypted one cannot) |
| RAID 0 / 1 / 4 / 5 / 6 / 10, linear and nested sets, LVM volume groups, Windows dynamic disks, Btrfs and ZFS over several devices | assembled from member images (raw, E01 and the other image formats): the examiner gives the level, chunk size, RAID 5 layout, member order and data offsets; RAID 5 can be read with one member missing, and mirrors and parity are compared and reported as observed. For a Linux RAID, hardware RAID with DDF or Intel records, LVM disks, Windows dynamic disks and Btrfs volumes these are read from the disks themselves. A ZFS pool of any layout needs only the images of its devices, in any order |
| Android "super" partitions | the logical partitions inside (system, vendor, product and so on) are listed and opened, on a whole disk or as an image of their own |
| AD1 | AccessData logical images |
| AFF4 | a Map over one or more ImageStreams, or a bare ImageStream, zlib/Deflate-compressed or stored; a striped or segmented multi-volume set, or any other compression method, is refused |

A snapshot of a virtual machine is a disk that holds only what changed from
another, its parent. Open the newest file, with the older ones beside it or, as
VirtualBox keeps them, in the folder above one called `Snapshots`: Strata reads
through the whole chain, and refuses a parent that is not the disk the snapshot
was made from. QCOW2 records only its backing file's name, so there it says that
this could not be checked. Opening an older disk says that later changes exist.

**Memory images** — physical memory as captured: raw captures (recognised by the interrupt vector table at address 0, or
a `.mem` / `.vmem` extension), Windows crash dumps (`PAGEDUMP` / `PAGEDU64`,
complete, bitmap, live kernel, and the page-range dumps newer debuggers
write), LiME, and AFF4 memory images as the pmem imagers
(WinPmem and its Linux and macOS siblings) write them, with any page file
captured alongside offered as the page file. Each opens as its physical address space, so
the hex view and carving work on physical addresses; the dump header's own
claims (Windows build, architecture, kernel page table base) are shown as the
header's. Kernel, small and triage dumps are refused. For Windows memory the
page tables are walked (x64, PAE, 32-bit, and ARM64 with synthetic tests only) and the exact kernel build is
identified from the memory itself; Windows 10/11 pages held in the compressed
memory store are read for kernel builds in Strata's store table (offsets not
from Microsoft's symbols, and labelled so). For Linux memory (x86-64) the
running kernel's page tables, symbols and structure layout are all read from
the image, with nothing to supply, and its processes listed from the task
list, the PID table and a scan side by side, with their open files, the
kernel's modules, and network connections and sockets; kernels built without type
information (BTF), as most were before 2020, are identified and not read
further. What is and is not read yet is on the
[roadmap](docs/ROADMAP.md#memory).

**Logical evidence** — a folder, a zip, or a single file opened as an exhibit
in its own right.

**Volume layout** — MBR, including logical partitions in extended
partitions, GPT, including damaged tables, protective-MBR
cases, and discrepancies between the partition table and the boot record,
and the Apple Partition Map of older Macs, iPods and Mac CDs.
Unpartitioned gaps are shown rather than hidden, and volumes that no table
entry covers are looked for in the usual places, and at every sector when asked. A volume whose first sectors
are lost is opened by the copy it keeps of them, if it has one.

**Acquisition integrity** — stored acquisition hashes are recovered and can be
re-verified; EWF chunk checksums are checked as data is read, and a chunk that
fails is reported rather than silently returned.

## Filesystems

Every one of these is parsed directly. File slack and unallocated space are
reachable throughout, and deleted entries where the table says so.

| Filesystem | What is read |
|---|---|
| **NTFS** | MFT records and attributes, resident and non-resident; data runs; LZNT1-compressed, sparse and encrypted attributes; valid data length (bytes past it read as zeros, as Windows returns them); alternate data streams; `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps separately; the directory index; deleted records, those whose folder is gone in `$OrphanFiles`; names of deleted files left in folder indexes. The log of a volume that was not closed cleanly is replayed in memory |
| **FAT12/16/32** | boot parameter block, cluster chains, long filenames (checked against their short name's checksum), Windows NT's lower-case flags on short names, deleted entries with the first character recovered from a surviving long name, folders that nothing names any more in `$OrphanFiles`, file slack, allocated-extent map |
| **exFAT** | allocation bitmap, up-case table, cluster chains including contiguous (NoFatChain) streams, deleted entries, folders that nothing names any more in `$OrphanFiles`, slack |
| **ext2/3/4** | inodes, extent trees and legacy block maps, inline data, symlinks, and **jbd2 journal recovery** — superseded metadata recovered from the journal is reported as such. Deleted files are listed by name for as long as the journal keeps them, those whose folder is gone by their inode, and a volume that lost power is shown with its journal replayed in memory |
| **XFS** (versions 4 and 5) | inodes, extent lists and trees, folders of every form, symlinks, extended attributes; deleted files by name for as long as their folder or the volume's log has the name, with the blocks they were in, and as long as the log has them, with their size, owner and times. The log of a volume that lost power is replayed in memory |
| **UFS1 and UFS2** (FreeBSD, NetBSD, OpenBSD, FreeBSD-based firewalls and NAS systems; both byte orders) | inodes, block lists, folders, symlinks, sparse files, flags, extended attributes and access lists; snapshot files, read as the whole volume at the time; changes waiting in NetBSD's journal, replayed in memory; names of deleted files left in folders (FreeBSD clears those since July 2019, and UFS always clears where their content was). The BSD partition table inside a slice, or on a disk of its own, is read too |
| **EROFS** (Android system partitions, container and appliance images) | files in blocks, in chunks and compressed (LZ4, MicroLZMA, DEFLATE, Zstandard), ends of files packed together, folders, symlinks, extended attributes |
| **Btrfs** (one device or several) | subvolumes and snapshots, extents, inline files, zlib, LZO and Zstandard compression, symlinks, extended attributes; deleted files, folders and subvolumes from the tree blocks that have been replaced, with whether their space has been used again. The log of a volume that lost power is replayed in memory |
| **ZFS** (one device, mirrors, stripes, RAID-Z1 to 3 and dRAID) | datasets and snapshots, each at its place in the pool; files of every record size, extended attributes, access lists of the NFSv4 kind (Windows shares on a NAS, FreeBSD), volumes (zvols) as files; LZ4, Zstandard, gzip, LZJB and ZLE compression; blocks checked against the pool's own checksums; deleted files, folders, datasets and snapshots from the pool's last 32 to 128 states, and older deleted files from its free space (the first 2 GB of it, and all of it when asked), with whether their content is still what it was. A RAID-Z or dRAID pool with as many devices missing as it has parity is read. The log of a pool that lost power is replayed in memory. Encrypted datasets are read once unlocked |
| **APFS** | every volume of a container, with what macOS uses it for; container superblock, object map, B-tree walking, volume records, file extents, the allocation map, transparently compressed files (zlib, LZVN), and deleted files from the older copies of catalog blocks in the space no file uses, also on encrypted volumes once unlocked |
| **HFS+/HFSX** | catalog and extents-overflow B-trees, both forks, file hard links, listed directory hard links, symbolic links, transparently compressed files (zlib, LZVN, LZFSE, LZBITMAP, stored), volumes inside an HFS wrapper, deleted files for as long as the journal keeps their records, and changes that still wait in the journal of a volume that was not closed cleanly |
| **ISO 9660** (CDs, DVDs and disc images) | plain, Joliet and Rock Ridge names, files in several extents or interleaved, zisofs compression, boot images; what only one of a disc's trees of names lists, and files that a later session replaced or removed, in folders of their own |
| **UDF** 1.02 to 2.60 (DVDs, Blu-ray, Windows installation discs, some USB sticks) | files of every kind of allocation, folders, symlinks, deleted names with what their entries still say; the earlier states of discs written once; virtual, sparable and metadata partitions; the files that only the disc's ISO 9660 volume lists |
| **HFS** (Mac OS Standard) | master directory block, catalog and extents-overflow B-trees, both forks, Finder type and creator, Mac Roman names, local-time timestamps |

**Encrypted volumes** — BitLocker (FVE), LUKS1 and LUKS2 (Argon2id/i/d and
PBKDF2 keyslots), and FileVault 2 (encrypted APFS volumes, and Core Storage
volumes from Mac OS X 10.7 to macOS 10.12, including system volumes whose
key material sits on the Recovery HD) unlock with a password or recovery key.
Encrypted ZFS datasets unlock with their passphrase or key. The key is held for
the session only, and is never written into the case. A BitLocker data
drive also opens with the key Windows keeps for it on its system drive, once
that is unlocked in the same case. BitLocker and LUKS2 volumes with a damaged
first header are opened by the copies they keep.

## The core sample

The strip beside the hex view is a map of whatever is currently in scope.
Anything up to 64 MB is read end to end and every byte of it classified;
above that, each band of the strip is classified from sixteen reads spread
evenly across it, so a region is judged on more than its first few bytes.
How much was read is shown beneath the strip.
It doubles as the scrollbar: all of what you are looking at is on screen at
once, and the current position is always in context.

It follows the selection. With an exhibit selected it maps the whole image;
select a partition and it redraws over that volume alone; select a file — or
one of its named streams — and it maps that file end to end, at full
resolution for anything small enough. So the same strip answers "where is the
encrypted region on this disk" and "where does the payload start inside this
file", depending on what is selected.

Each region is classified as one of:

| Class | Meaning |
|---|---|
| **zeroed** | all zero, or more than 90% zero |
| **0xFF fill** | all `0xFF` — unwritten flash, or a wiped region |
| **text** | over 85% printable with entropy below 6.0 |
| **structured** | low entropy with binary structure — records, tables, headers |
| **dense** | entropy above 6.0 — compressed, or already-encoded media |
| **high entropy** | entropy above 7.6 — reads as encrypted or compressed |

Partitions, search hits and marks are drawn onto the same strip, so an
encrypted container, a wiped span, or a run of carved hits is visible as a
shape before anything has been opened. Entropy is reported in bits per byte
alongside the classification, and the measurement window is always stated.

## Analysis

**Artefacts** — thirty parsers: volume layout, encrypted volumes, the change
journal (`$UsnJrnl`), the NTFS log (`$LogFile`, shown as recorded), prefetch, shortcuts and Jump Lists, Recycle Bin,
well-known registry keys, shellbags, Amcache and ShimCache, browser history
(Chrome, Edge, Firefox and their relatives, and Safari; not Internet Explorer's), Apple's Messages, app
usage on Macs and iPhones (KnowledgeC and Biome), startup programs on Macs, scheduled tasks, SRUM usage records, the Windows 11 search index,
each user's last run of a program (BAM), camera, microphone and location use by
program, PowerShell command history, Microsoft Defender's detections, Windows event logs, Linux logs,
sign-ins and shell histories, file-type verification, timeline, hashing every file,
signature carving, and the content index. Each says what it will cost before
it runs, and a triage set covers the quick ones in a single pass. Rows of any
list under Triage can be chosen for the case report, and the whole list saved as
CSV.

Also read: SQLite databases including recovery of deleted records, ESE/EDB
databases, LevelDB stores, PST and mbox mail, Office documents (OOXML and
OpenDocument), PDF, photograph EXIF and GPS, and cryptocurrency wallet
material — BIP-39 seed phrases and Base58Check/Bech32 addresses, each
checksum-verified, with near-misses reported separately.

**Registry** — hives parsed directly, with transaction log replay so that
pending changes are applied and reported, and recovery of deleted keys and
values from free cells.

**Timeline** — every timestamp on a volume, or across tagged items from every
exhibit, on one activity graph with range selection and filtering. The times in
the lists under Triage that have been read on a volume go in too, each with the
file and record it came from. NTFS
timestamp-consistency observations are raised where `$STANDARD_INFORMATION`
and `$FILE_NAME` disagree.

**Search** — literal and regex, ASCII and UTF-16LE, across file contents,
filenames, or raw media including unallocated space. Coverage is reported:
what was searched, what was skipped as encrypted or compressed, and where the
walk was truncated.

**Carving** — 31 built-in file types across images, documents, archives,
databases, email, media, system artefacts and executables. Where a format
carries its own length, that length is used instead of scanning for a footer;
there is no limit on the size of such a file unless you set one, and then
files left out or cut because of it are counted;
every hit records how its length was decided, and whether the content agrees
with the file's own checksums where it has any. A file split into up to eight
fragments is rejoined when the gaps between them are still-allocated extents,
or, for PNG and ZIP, when removing the gaps makes the file's own CRCs agree,
including two gaps in one PNG chunk or ZIP member, a gap in a ZIP's directory,
and a gap that holds another file of the same type.
A JPEG, PNG, gzip, RTF or MP3 whose end was overwritten is kept up to where its own
data stops, and marked as partial with the reason it stops there.
Custom header/footer signatures can be added.

**Hashing** — MD5, SHA-1 and SHA-256, with hash-set import and matching
against known-bad, known-good and notable sets.

**ATT&CK** — technique tagging that keeps the examiner's own attributions
separate from the tool's suggestions, and never promotes one to the other.

## Interface

- Canvas hex view with the core sample, a data interpreter showing both byte
  orders, on-disk structure templates, and a split view for comparing two
  offsets
- Directory listing with file-type verification, hashes and timestamps as
  columns; a gallery view for images
- Preview pane that renders images, text and documents, and **never executes
  HTML, SVG or scripts** — active content is removed before rendering and what
  was removed is listed
- Marks, tags and categories; saved searches; a command palette; keyboard
  shortcuts; six themes including two high-contrast
- Offsets can be shown from the start of the image, the volume, or the file

## Cases

- A case is a folder: the record itself, plus a rebuildable cache beside it
- Several exhibits per case, and several examiners working at once
- Extraction of files and folders with per-item hashes and a manifest; an
  extracted file can be added back as its own exhibit
- Self-contained HTML report
- Append-only, hash-chained audit log that reports where it was altered,
  including entries cut from the end. The chain is not keyed: it shows
  tampering by anyone who does not also recompute every later hash, but
  cannot rule that out

## Plugins

Strata can run parsers written by others for formats it does not read. They
are off by default, each has to be approved by its SHA-256, and the operating
system stops them writing to files. Their results are labelled, kept apart
from Strata's own, and are not checked by Strata. This is experimental: see
[docs/PLUGINS.md](docs/PLUGINS.md).

## Not implemented

EWF v2 logical evidence (Lx01), Fusion Drives and T2/Apple silicon
hardware-bound encryption, reconstructing events from `$LogFile`, and
carving across an unallocated gap for types without checksums to confirm
the split.

---

## Running it

Python 3.8 or later. No install step.

```bash
python3 run.py                                  # then open http://127.0.0.1:8722
python3 run.py image.E01 --examiner "A. Examiner"
python3 run.py --browser                        # open a browser once it is up
python3 run.py --port 9000 --host 0.0.0.0       # serve to other machines; prints an access link
```

| Option | Default | |
|---|---|---|
| `image` | none | evidence to open at start |
| `--examiner` | `$STRATA_EXAMINER` | name recorded against every action |
| `--port` | `8722` | |
| `--host` | `127.0.0.1` | any other address serves to the network and requires the access link printed at start-up; anyone holding the link can drive the session, over plain HTTP, so use only on a trusted network |
| `--no-token` | off | with a network `--host`, require no access link: anyone who can reach the port can drive the session |
| `--browser` | off | open a browser at the interface |
| `--read-only` | off | refuse export and report writing for this run; examination still works |
| `--plugins` | off | let plugins you have approved be run; see [Plugins](docs/PLUGINS.md) |

The access token is random for each run. Set `STRATA_TOKEN` to keep one
token across restarts, and send it as an `X-Strata-Token` header to drive
the API from a script.

Preferences are kept per examiner beside the application, never in a case.
Set `STRATA_CONFIG_DIR` to put them somewhere else.

An optional native module speeds up encrypted-volume unlocking and reading,
validating a dirty registry hive's transaction log, the fuzzy hash
computed when bulk-hashing files, reading compressed data (NTFS compressed
files, compressed prefetch, Apple compressed files and disk images, AFF4
Snappy/LZ4 chunks), the block checksums on APFS and VHDX, reading Windows
event logs, and searching memory images for encryption keys. It ships as a separate per-release
download (`strata-native-<version>.zip`); extract it into the Strata folder
and it is picked up automatically. No examiner needs a Rust toolchain to
use it — only to build it from source, which is optional and only for
maintainers. Without it, Strata runs exactly as above, just slower for
those things; nothing else changes.

---

## Status and validation

This is an initial release. It does what is described here, but it is early,
and it will be refined — expect rough edges, and expect some of it to change.

Results are not guaranteed. Testing is ongoing rather than finished, and none
of it has been independently validated. Corroborate anything that matters
against another tool before you rely on it.

Each release is cross-checked against other widely used open-source tools
on public test images. The [examiner validation pack](docs/validation/README.md)
for each release lists what was checked, the test data with hashes, the
results, the known limits and how to repeat the checks yourself, as an
input to your own tool validation.

## Contributing

PRs are welcome — read [`CONTRIBUTING.md`](CONTRIBUTING.md) first for the
rules the project is reviewed against, and what a PR needs to include.

## Security

Vulnerabilities are handled privately — see
[`SECURITY.md`](SECURITY.md) for how to report one. Please do not open
public issues for anything exploitable.

## Licence

MIT — see [`LICENSE`](LICENSE). The name "Strata" is not licensed with the
source.
