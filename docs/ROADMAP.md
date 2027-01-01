# Roadmap

What Strata does not do yet, kept as a working list of features and known
work. What it already does is in [Capabilities](CAPABILITIES.md), and what changed
in each release is in the [CHANGELOG](../CHANGELOG.md).

This is a plan, not a promise. An item is ticked only once it has been
exercised against real evidence, not just a synthetic image.

Legend — `[ ]` not started · `[~]` partly there

---

## Correctness

A forensic tool's worst failure is a confident wrong answer, so this comes
before anything new.

- [x] Previewing a genuine case can still upgrade its schema or create its
      `cache/` folder. It writes only to Strata's own record, never to
      evidence, but a preview should not write at all.

---

## Evidence formats

Roughly in order of how often an examiner meets them. Everything below is
recognised and refused by name today; these entries are about *reading* it.

- [~] **Ex01** (EWF v2) — read: zlib-compressed, stored and pattern-fill
      chunks, device/case metadata, MD5/SHA1 verification. Not the same
      lineage as E01 in the way it first looked -- sections are read
      back-to-front (each one's descriptor sits at its own end and points
      to the previous section, not the next), and metadata is a different
      text format. Built from libyal's EWF2 specification and
      cross-checked line-for-line against libewf's own C source for the
      one detail the prose doesn't pin down; the resulting reader was also
      verified against pyewf (libewf's reference Python bindings), which
      reads this project's synthetic test files identically. Encrypted
      volumes and bzip2-compressed chunks are refused -- EnCase 7 has never
      exposed bzip2 as an option, and Ex01 encryption is undisclosed by
      Guidance Software. Tested on synthetic images only; a real Ex01 from
      EnCase itself still needs checking. Lx01 (logical evidence: files and
      folders, not a disk image) is a different, adjacent format and is
      not read.
- [~] **Split raw sets** (`.001`, `.0000`, `.aa`, …) — the set shapes real
      acquisition tools write are joined into one exhibit: FTK Imager's
      three-digit `.001`, Guymager's zero-based numbering at whatever width
      the disk needs, and `dd` with `split`, both its default alphabetic
      suffixes and `-d` numeric ones. A missing, wrongly sized or mixed-width
      piece raises a finding naming the piece in the set's own numbering.
      Verified against genuine `split` and `dd` output; FTK Imager and
      Guymager naming was reconstructed from their documentation and source,
      so sets written by those tools themselves still need checking.
- [x] **Virtual disks**: VMDK, VHD, VHDX, VDI and QCOW2, with their snapshots.
      A disk that holds only what changed is read through its parents, which
      are looked for only beside it under the file name it records (or by
      identifier, for VirtualBox), never where its paths lead; the parent must
      have the identifier the disk was made from. Compared with QEMU,
      VirtualBox and disks that Windows made
      ([results](CROSSCHECK-CHAINS-RESULTS.md)). ESX snapshots
      (VMFSSPARSE, SESPARSE) were built by the test and read by QEMU, not
      taken from an ESXi host. The log of a VHDX that was in use when it
      was copied is applied in memory, as QEMU does it; one that Hyper-V left
      so still needs checking. The snapshots kept inside a QCOW2 are listed,
      and each can be opened as an exhibit; the memory of the running machine
      that one may hold is not read. QCOW2 with subclusters, Zstandard, an
      external data file or encryption are read. Not read: a SESPARSE that was
      not closed cleanly, and the snapshots inside an encrypted QCOW2.
- [~] **DMG** (Apple UDIF) — read, with raw, zero-fill, zlib, bzip2, LZMA,
      LZFSE and ADC chunks, in one file or several; sparse images, sparse
      bundles and ASIF. The checksums an image stores are compared. Compared with
      hdiutil and macOS ([how](CROSSCHECK.md)). Encrypted ones
      (AES-128 and AES-256) are opened with their password. Not read: images
      encrypted only to a certificate, the encryption used before Mac OS X
      10.5, and an encrypted image that was split into several files.
- [x] **Android sparse images**, compared with img2simg and simg2img. The parts
      of an image that was split for flashing are read as one.
- [~] **AFF4** — a Map over one or more ImageStreams, or a bare ImageStream,
      is read; stored, zlib/Deflate, Snappy or LZ4 chunks, a damaged chunk or
      bevy index reading as zeros and reported rather than failing the
      image. Deliberately not matched by signature (it is ZIP-based; the
      interior AFF4 markers are checked instead), since refusing every
      ordinary archive to catch one image format would be wrong far more
      often than right. A striped or segmented multi-volume set, and any
      other compression method, are refused. The published AFF4
      Standard's own prose does not match real files in two places (the
      ImageStream bevy index layout, and the Deflate method's URI); read
      against bytes observed in real pyaff4 output instead. The AFF4
      reference images Evimetry wrote agree with pyaff4 byte for byte and
      with the writer's own per-chunk MD5s (`tests/crosscheck.py --public
      'aff4-*'`). Pre-standard AFF4 (`.af4`) is refused with a reason; the
      older AFF (not AFF4) format is not read.
- [~] **RAID** reassembly (0 / 1 / 5 / 6 / 10) from member images. An "Assemble
      RAID set" dialog takes the level, chunk size, layout (Linux md's), the
      members in slot order and each member's data offset, or reads them all
      from what Linux md wrote on the disks (`engine/mdraid.py`); the
      definition is stored in the case and the set is assembled again from it.
      Missing members are rebuilt from parity or read from the other copy, and
      that is said; copies and parity are compared on Verify and reported as
      observed, not as a verdict. One disk of a Linux mirror is read by itself.
      Checked against sets Linux itself made (`tests/crosscheck_md.py`); those
      with the DDF or Intel records of hardware controllers (`engine/ctrlraid.py`)
      only against sets mdadm wrote (`tests/crosscheck_ctrl.py`): disks from real
      controllers still need checking. Not done: RAID 50 and 60 and other makers'
      records, suggesting parameters for an unknown set, RAID 0 over disks of
      different sizes that Linux md did not make.
- [x] **Windows dynamic disks** — simple, spanned, striped, mirrored and
      RAID 5 volumes are listed from the disks' own database (`engine/ldm.py`)
      and read from one disk or from the images of several. Checked against
      Linux and libldm on disks that Windows Server made
      (`tests/crosscheck_ldm.py`), and against Windows on disks that Windows
      11 made (`tests/crosscheck_knownstorage.py`). Not checked: system disks
      that are dynamic. Storage Spaces disks are named, not read.
- [~] **Disc images** — ISO 9660 with Joliet and Rock Ridge is read, earlier
      sessions included (`engine/fs/iso9660.py`), and UDF
      (`engine/fs/udf.py`), checked against Linux (`tests/crosscheck_iso.py`,
      `tests/crosscheck_udf.py`), and UDF against Windows 11 as well, its
      metadata partition included (`tests/crosscheck_knownudf.py`). UDF's
      virtual and sparable partitions are checked only on built volumes, the
      earlier states of a disc written once against Linux. Images of whole
      2352-byte sectors are read by the places the sectors themselves
      name (`engine/cdsectors.py`), so data after sound and later sessions
      are found without the `.cue`; their error codes are not checked.
- [x] **Android "super" partitions** — the logical partitions of Android 10
      and later are listed and opened (`engine/androidsuper.py`), compared
      with 7-Zip on Google's emulator images (`tests/crosscheck_super.py`).
      Not read: the snapshots of an update in progress.
- [x] **EROFS** — the file system of newer Android system partitions is read
      (`engine/fs/erofs.py`), compared with Linux's own driver on volumes of
      16 forms that mkfs.erofs 1.7.1 and 1.9.1 write (`tests/crosscheck_erofs.py`). Not
      read: volumes with the 48-bit addresses and metadata boxes of Linux
      6.15 and later, and parts of files on a second device; both are
      refused, with the reason. Zstandard is checked on built volumes only.
- [~] **LVM2 volume groups** — logical volumes are listed and opened, inside a
      LUKS partition too (`engine/lvm.py`), checked against Linux itself
      (`tests/crosscheck_lvm.py`), with snapshots and thin volumes
      (`engine/lvmcow.py`), LVM's own RAID (`engine/lvmraid.py`) and
      volumes with a cache in front (`engine/lvmcache.py`), those checked by
      `tests/crosscheck_lvmraid.py`. A group over several
      disks, or over RAID sets made of them, is read from all their images
      together (`raid.LVM`), also
      where each disk is encrypted, or some of them (`engine/together.py`).
      Not read: VDO volumes, RAID
      with checksums of its own (dm-integrity) or caught while its layout was
      being changed, snapshots whose store has filled up, and volumes
      that were removed, whose earlier descriptions often stay in the metadata
      area.

### Shadow copies

- [~] **Read a Volume Shadow Copy.** Snapshots are listed, and each opens as
      the volume was when it was made, read through every newer snapshot.
      Checked byte for byte against libvshadow on a public volume that Windows
      made, with two snapshots. Not done: snapshots kept on another volume,
      deleted snapshots, and saying so when Windows left files out of a
      snapshot on purpose. In all but the newest snapshot, space that was free
      when it was made can show later data; libvshadow does the same.

### Filesystems

- [x] **HFS+ and APFS compression, HFS+ hard links, original HFS** —
      `com.apple.decmpfs` files compressed with zlib, LZVN, LZFSE or LZBITMAP, or
      stored uncompressed (types 9 and 10), in the attribute or the resource
      fork, are read on HFS+ and APFS; HFS+ file hard links read as the file
      they stand for, and directory hard links are listed with their target.
      The original **HFS** is read, and so is HFS+ inside an HFS wrapper.
      Cross-checked against libfshfs, The Sleuth Kit, hfsutils and machfs on
      public and synthetic volumes. Not done:
      APFS hard links, and HFS names in scripts other than Mac Roman. The
      Apple Partition Map that classic Mac disks were partitioned with is
      read too (cross-checked against libvsapm and The Sleuth Kit).
- [x] **Every volume of an APFS container** is listed and read. What the free
      space of a container is comes from the files of its volumes, not from
      the container's own allocation map.
- [x] **Deleted files on APFS** — from the older copies of catalog blocks that
      are left in the space no file uses (`engine/fs/apfsgone.py`). Checked on
      volumes macOS made and deleted from (`tests/crosscheck_macos.py`). On an
      encrypted volume they are looked for once it is unlocked. Not done:
      what was deleted before a volume was encrypted.
- [x] **APFS snapshots** — snapshots are listed and can be opened as a
      read-only view of the volume. Checked on the snapshot of a macOS 26
      system volume, against the hashes Apple keeps in it.
- [x] **The sealed system volume of macOS 11 and later** — its files are
      listed and read. Checked on macOS 26: every hash that Apple keeps of
      the files' data matches what Strata reads.
- [~] **ext4, what is left** — live files, deleted files by name and a
      volume whose journal needs replaying are checked against Linux itself
      (docs/CROSSCHECK-KNOWNLINUX-RESULTS.md). Deleted inodes with no
      name left are compared with The Sleuth Kit (docs/CROSSCHECK.md). Not
      done: fast commits (off unless
      asked for when the volume was made), and a journal kept on another
      device.
- [~] **XFS, what is left** — versions 4 and 5 are read and checked against
      Linux itself. A log left by lost power is
      replayed in memory, and deleted files are listed from the log's older
      entries. Not done: deleted inodes with no
      name left for them, names in the log from folders too large to be kept
      in their inode, and files on a real-time device.
- [~] **UFS, what is left** — UFS1 and UFS2 are read and compared with
      FreeBSD itself (`tests/crosscheck_ufs.py`) and, on published disks of
      FreeBSD, NetBSD and OpenBSD, with Linux's driver. What waits in
      NetBSD's journal (WAPBL) is replayed in memory
      (`tests/crosscheck_wapbl.py`). Not done: the journal of gjournal,
      files on a volume that was
      in use as of its last change (soft updates need no replay, but numbers
      of free blocks can be old), opening a snapshot file as a volume with
      one click, and Solaris's own form of UFS.
- [~] **Btrfs, what is left** — volumes on one device or several, spread
      in every way Linux has (mirrors, stripes, RAID 10, 5 and 6), are read
      and checked against Linux itself (`tests/crosscheck_btrfs.py`), also
      with devices missing. A log left by lost power is
      replayed in memory. Devices that are encrypted, all or some, are read
      together once they are unlocked. Not done: volumes
      with a raid stripe tree (zoned disks), seed devices, and
      deleted files whose folder is no longer known.
- [~] **ZFS, what is left** — pools on one device or several, with
      stripes, mirrors, RAID-Z1 to 3 and dRAID, are read and checked against
      Linux itself (docs/CROSSCHECK-KNOWNZFS-RESULTS.md,
      docs/CROSSCHECK-KNOWNZFS-DISKS-RESULTS.md,
      docs/CROSSCHECK-KNOWNZFS-DRAID-RESULTS.md) and against FreeBSD
      (docs/CROSSCHECK-KNOWNZFS-FREEBSD-RESULTS.md) and a NAS, TrueNAS
      (docs/CROSSCHECK-KNOWNZFS-NAS-RESULTS.md), and deleted files are
      found in the states the pool keeps a way into, and in its free space:
      the first 2 GB, or all of it when asked (docs/CROSSCHECK-KNOWNZFS-GONE-RESULTS.md). The log of a pool
      that lost power is replayed in memory
      (docs/CROSSCHECK-KNOWNZFS-LOG-RESULTS.md), except for access lists.
      Not done: names from old folders
      whose own record is gone, listing what a pool was writing when it
      stopped, a second name (hard link) removed from a file that stayed, earlier versions of files
      that are still there, a RAID-Z group
      stopped while a device was being added, deleted files of encrypted
      datasets in free space, the signatures (MACs) of encrypted blocks, pools a
      device was removed from, and checking BLAKE3, Skein and Edon-R
      checksums, the names of the users and groups in access lists, and
      the access lists of ZFS before 2008. Pools made on
      illumos have not been tried.

### Encryption

- [x] **BitLocker startup keys (`.BEK`) and clear-key volumes** — confirmed
      on volumes Windows 11 made, as are volumes stopped half way through
      being encrypted or decrypted and BitLocker To Go on FAT32 and exFAT
      (`tests/crosscheck_knownbitlocker.py`).
- [x] **BitLocker data drives with automatic unlocking** — opened with the
      key Windows keeps in the unlocked system drive's `SYSTEM` hive. Checked
      on drives Windows 11 made; not on earlier versions of Windows, nor for
      removable drives, whose keys Windows keeps per user.
- [x] **BitLocker and LUKS2 volumes whose first header is damaged** — all copies
      are held against their checksums, and a sound one is used. With the first
      sector lost, LUKS2's second header is looked for where cryptsetup puts
      it, and BitLocker's metadata by its signature in the first 512 MB and
      around a third of the way in, the places seen on volumes Windows 11
      made. LUKS1 keeps no copy. Not covered: BitLocker of Windows Vista.
- [x] **BitLocker with the Elephant diffuser** — Vista and Windows 7 volumes
      (encryption methods 0x8000/0x8001) are decrypted, implemented against
      Niels Ferguson's "AES-CBC + Elephant diffuser" whitepaper. Checked
      against dislocker, and on a BitLocker To Go drive Windows made
      (128-bit) against libbde.
- [x] **LUKS2 with Argon2 against real cryptsetup images** — checked on
      volumes cryptsetup 2.7.5 made, against the keys and plaintext it
      reported (docs/CROSSCHECK-KNOWNLINUX-RESULTS.md). Left: ciphers other
      than AES, integrity tags, and unfinished re-encryption, all refused
      with the reason.
- [x] **FileVault 2** (APFS and Core Storage). Not covered: Fusion Drives
      (Core Storage over several disks), and volumes whose key is held by
      the T2 or Apple silicon Secure Enclave and not wrapped by a password.

---

## Artefacts

- [~] **`$LogFile`** — the log NTFS keeps for crash recovery. Restart areas
      and log records are read and shown as recorded: LSN, transaction,
      redo/undo operation (name and code), target attribute, and a file name
      with its timestamps where the payload is an index entry that passes
      sanity checks. Compared with ntfsrecover on logs that Windows wrote
      (`tests/crosscheck_ntfslog.py`). A volume whose log says it was not
      closed cleanly has a note that says so, and is read with the changes
      that are only in its log in place, as Windows would recover it
      (`engine/fs/ntfsreplay.py`; in memory). Not done: deriving the target
      MFT record number, names from InitializeFileRecordSegment (whole MFT
      records) or other operations, and any reconstruction of what happened in order (deliberately left
      out: the log is a ring and an inferred story could mislead).
- [x] **Browser disk cache** — Chromium blockfile (what Chrome and Edge on
      Windows write for web content), Chromium Simple Cache and Firefox cache2
      entries are read (URL, status, content type, times), separate from the
      history databases. Blockfile entries come from the cache files rather
      than the index, so dropped entries are found and marked. Bodies are not
      read. Checked against real Chrome and Edge caches (blockfile) and Chrome's
      service worker script cache. Not yet checked on real data: Firefox
      cache2 (synthetic only), and doomed, evicted or freed-block blockfile
      entries (synthetic tests only, no real cache that had entries evicted).
- [~] **Event ID descriptions**, and timelining across logs — a bundled
      table describes well-known IDs by provider (Strata's own summaries,
      not the providers' message text, which is not read), and every
      `.evtx` on a volume merges into one timeline in Triage → Events.
      Rendering the providers' own messages from their manifests is still
      open, and neither has been checked against logs from real machines.
- [~] **PST:** ANSI (32-bit) files are read, from the layouts in [MS-PST]
      and synthetic files built from them; no real ANSI file has been
      checked yet. OST's 64-bit 4k-page format and block compression
      (Outlook 2013+) are also read, but [MS-PST] doesn't document either
      at all -- this is built against libyal/libpff's reverse-engineered
      documentation instead, and no real OST file has been checked yet.
- [~] **Legacy Office body text** — Word's piece table, Excel's BIFF stream
      and PowerPoint's records are decoded, and whatever cannot be proven from
      the file is a finding rather than a guess. Checked against nearly 400
      files written by real Office; Excel formula, boolean and error cells
      are not read yet, and Word 6/95 files are refused.

---

## Memory

A memory image is not a disk. It has no partition table, no filesystem and no
directory, so almost nothing above the container layer applies: the volume
tree, the file listing, signature carving and the timeline all assume
structures that are not there. What it has instead is the operating system's
live data structures, scattered across physical pages in an order the image
does not record.

That makes this a second product sharing a shell, not a feature. It is listed
in full so its size is on the page, and so a partial implementation is never
mistaken for the thing itself.

**Why it is worth doing anyway.** Everything that never touches the disk lives
only here: the key for the volume that will not open, a chat window, a process
running from a file deleted before imaging, the command line of something that
ran once. On a full-disk-encrypted machine seized running, memory is most of
the evidence.

In the order each step depends on the last:

- [ ] **Containers.** Done: raw (recognised by the interrupt vector table
      at address 0 or a `.mem` / `.vmem` extension), Microsoft crash dumps
      (`PAGEDU64` / `PAGEDUMP`, complete and bitmap, full and kernel, and
      the live kernel and page-range kinds, checked against kdmp-parser in
      docs/CROSSCHECK-DUMPS-RESULTS.md; small and triage dumps and the
      kernel dumps of Windows 7 and earlier are refused) and LiME, each opened as its physical address space and cross-checked
      against Volatility 3 (docs/CROSSCHECK-MEMORY-RESULTS.md); AFF4
      memory images in the pmem imagers' layout (a Map with category
      memory/physical, pages the imager could not read marked absent, page
      files in the same volume offered as page files), checked on synthetic
      volumes and on one written by pyaff4, since no public image from a
      real imager was found; Windows XP hibernation files, and Windows 8
      and later hibernation files (header from the exact build's public
      symbols, checked on a known-state Windows 11 capture). Left:
      kernel/small/triage dumps (refused today), Vista and 7
      hibernation files, and the pre-standard AFF4 vocabulary of the
      oldest pmem releases (refused with the reason).
- [ ] **Physical to virtual** — find and walk the page tables per
      architecture. Done: x64 four-level paging, PAE and x86 two-level
      paging, with Windows transition pages read and labelled, the page
      table base found by its self-reference when no header gives it.
      ARM64 (4 KiB granule, 48-bit, valid descriptors only; Windows'
      ARM64 entries for pages not in memory are not read) is written from
      the Arm reference manual and checked on synthetic tables only: no
      public Windows ARM64 memory image was found, and no ARM64 kernel
      build is in the structure table yet. Linux x86-64 page tables, with
      four or five levels, are found from the kernel's own crash dump record.
      Left: a real ARM64 sample, and Linux on ARM64. macOS memory waits for
      a sample from a recent Mac: the only public ones found are of OS X
      10.8 and 10.9 and macOS 10.12, all on Intel.
- [ ] **Identify the operating system from the image itself**, not from what
      the examiner was told. A near-miss profile yields process lists that look
      plausible and are wrong in detail; refuse an image whose kernel cannot be
      identified rather than analyse it against a neighbour. Done for
      Windows: the exact kernel build (PDB name, GUID, age) from the
      kernel's own debug record, accepted only when the page tables map it
      inside the PE image that names it. Linux (x86-64) by the kernel's
      crash dump record, accepted only when the page table it names maps the
      kernel where it says it is.
- [ ] **Structure definitions without a dependency.** Decided (2026-12): a
      compact table of the offsets Strata needs, generated from Microsoft's
      public symbols and keyed to the exact kernel build; an image whose
      build is not in the table is refused unless the examiner supplies
      that build's PDB, which is read locally. No offsets derived by
      pattern. Done: the PDB reader (`engine/pdbread.py`, standard library
      only), the table for the four public-image builds
      (`engine/kernels/`, built and compared with Volatility 3 by the Kernel
      symbols workflow, docs/KERNEL-TABLE-RESULTS.md) and the examiner's
      PDB in the inspector, kept in the case so reopening does not ask for
      it again. Left: more builds in the table (each needs only its key
      added to tests/kernel_table.py).
- [x] **Processes** — the active list and a pool-scan cross-check, reported
      separately, since a process hidden from one but present in the other is
      a finding. Command lines, environment, handles, modules, and parent/child
      with the caveat that PIDs are reused. Done for Windows, each list
      compared with Volatility 3 on the public images
      (docs/CROSSCHECK-PROCESSES-RESULTS.md, -MODULES-, -HANDLES-). Left:
      the 32-bit DLLs of a 32-bit process on 64-bit Windows, parked until
      an image whose 32-bit ntdll build can be identified is available.
- [x] **Injected and unbacked code** — executable regions with no file behind
      them, and permissions that disagree with the on-disk image. Reported as
      observed, not as a verdict. Done for Windows: memory regions from the
      VAD tree, with writable-and-executable or written executable regions
      listed as possible injected code (docs/CROSSCHECK-REGIONS-RESULTS.md).
- [x] **Network** — sockets and connections, live and residual. Done for
      Windows 10 build 19041, Windows 11 build 26300, one build each of
      Windows XP SP2 and SP3 (and Vista SP2 listeners and UDP sockets) from
      a table keyed to the exact tcpip.sys build, labelled in the view
      because those structures are not in Microsoft's public symbols
      (docs/CROSSCHECK-NETWORK-RESULTS.md). Left: Vista TCP connections
      (every one in three captures had already closed), other builds.
- [x] **Registry in memory** — mapped hives, which can differ from disk.
      Done: the hive list and browsing a hive from memory, including the
      keys Windows keeps only in memory (docs/CROSSCHECK-HIVES-RESULTS.md).
- [x] **Keys and secrets** — BitLocker FVEK and LUKS master keys, under the
      same rule as today: session-lifetime only, never written to the case.
      Done: AES keys found by their key schedules and tried on locked
      volumes in the case. LUKS2 is checked on a real machine's memory with
      its own volumes (docs/CROSSCHECK-KNOWNLINUXMEM-RESULTS.md). BitLocker
      is checked on synthetic volumes only.
- [ ] **Files cached in memory**, and the page file examined together with the
      image it came from. Done: files held open or mapped, read through
      their prototype page tables and exportable with a note of the ranges
      that came from memory, the Windows file cache's views of them
      included (docs/CROSSCHECK-FILES-RESULTS.md). The page
      file (Windows 7 and earlier, and Windows 10 and later) is read beside the image, and Windows XP
      and Windows 8 and later hibernation files open as memory images
      (standby pages a hibernation file leaves out are read from the page
      file through the page frame database). Windows 10/11 pages in the
      compressed store are read through a build-keyed table labelled as not
      from Microsoft's symbols (Windows 10 22H2 and Windows 11 build 26300;
      self-checks in docs/CROSSCHECK-STORE-RESULTS.md and the known-state
      results). Left: more store builds, Windows 8/8.1 page files, a
      check against a real Windows 11 page file, Vista and later
      hibernation files. Samples of both, from a machine whose state is
      recorded, are on the draft release (tests/knownstate/README.md).
- [ ] **Presentation** — processes as roots, modules, handles and regions
      beneath; the hex view and core sample over physical offsets.

**Before any of it ships:** a memory image from a machine whose state is known
independently, so a process list is checked against what was actually running.
Agreeing with another tool is agreement, not verification. First sample done:
a Windows 11 (build 26300) VM captured with `tests/knownstate/capture.ps1`;
processes, command lines, modules, environment, a held file, memory regions,
registry values and network sockets all agree with what Windows itself
reported (docs/CROSSCHECK-KNOWNSTATE-RESULTS.md). Its compressed store is
read and self-checked (pinned counts; Windows reports nothing about what it
compressed, so those pages have no ground truth).
A Linux one is made too (`tests/knownstate/linux_memory.py`): the LiME
reader, physical addresses and LUKS2 key search agree with what Linux
reported, and so do the kernel's symbols, its processes with their command lines, its
modules and its sockets (docs/CROSSCHECK-KNOWNLINUXMEM-RESULTS.md). Other Linux kernels are started from
their packages with known processes, modules, files and sockets, and checked against themselves and
Volatility 3 (docs/CROSSCHECK-LINUXBOOT-RESULTS.md).

The same for file systems, done: NTFS, exFAT and FAT32 disks that Windows
wrote and reported on (docs/CROSSCHECK-KNOWNFS-RESULTS.md).

---

## Analysis

- [ ] Image similarity (perceptual hashing) -- needs pixel-level image
      decoding this codebase does not otherwise have a reason to carry, so
      it is scoped separately from fuzzy hashing (done).
- [ ] Carving across fragments, what is left: three or more breaks inside one
      PNG chunk or ZIP member; two breaks inside a ZIP's central directory,
      or one inside its 22-byte end record; two breaks in a large stored ZIP
      member (its CRC alone could agree by chance); two breaks in one member
      with large gaps (the search gives up on time); a JPEG or GIF whose gap
      is other pictures' data; PDFs with cross-reference streams; files whose
      pieces span more than 8 MB.
      Done: footer-terminated types split around every allocated extent
      between header and footer (up to 8 fragments), and PNG and ZIP
      rejoined across up to 7 unallocated gaps, each found by which split
      makes their CRCs agree, two of them in one chunk or member included; a
      gap in a ZIP's central directory; a PNG, ZIP or PDF around another file
      of its own type; JPEG, GIF and PDF rejoined across an
      unallocated gap by structural validators (a JPEG rejoin is marked
      for the examiner to check, as a decode can succeed on a wrong split).
- [ ] A map view for GPS coordinates.

---

## Interface

- [x] Configurable columns in the folder view (saved with the case), and the
      filter controls search already has, completed with name, created and
      accessed ranges and hide-deleted. The filters are checked once, in
      `filesearch.clean_filters`, for search, indexing and hashing alike. The
      folder listing's own filter box is still a plain name filter.
- [x] Read-only mode that refuses export and report writing.
- [x] Template editor, so an examiner can define a structure without Python:
      create, edit, delete, and preview against a chosen offset. Templates are
      kept in the case. Integers are little-endian only, and a template is a
      flat list of fields: no repeats, no fields whose offset or size comes
      from another field, and they are not yet offered in the hex view.
- [x] Diff two images, or two snapshots of one volume.
- [x] Plugin API for custom parsers: [PLUGINS.md](PLUGINS.md). Experimental.
      A plugin reads files and returns rows; new file systems, image formats,
      carvers and memory plugins are not covered.
- [x] Multi-examiner case notes with attribution — each version names its
      writer and time; edits add a version and withdrawals are flagged, so
      nothing is changed in place. In the Notes module and the report.
- [~] Localisation — the interface and engine messages already load from
      `web/strings/`; only English (en-GB) exists.

---

## Performance and debt

- [x] Tagged items are keyed on the filesystem handle (MFT record / inode),
      which is stable only within an image; tags now follow the same volume
      re-acquired into another image, matched on the filesystem's own
      identifier.

---

## Open questions

- **Independent validation.** `tests/crosscheck.py` compares containers,
  MBR and GPT, and six filesystems against the libyal libraries and The
  Sleuth Kit, on the synthetic corpus and on 28 published test images (see
  `docs/CROSSCHECK.md` and `docs/CROSSCHECK-RESULTS.md`). Since then
  encryption, AFF4, carving, mail, artefacts (including Eric Zimmerman's
  tools), two real laptop disks, image hash verification and memory images
  have their own cross-checks, and the per-release examiner validation
  packs in `docs/validation/` record the runs. Still open: Fusion Drive and
  T2 FileVault, a memory image paired with its encrypted disk, and a
  memory image from a machine whose state is known independently.
  Agreement between tools is not proof: nobody independent of the project
  has reviewed these results.
- **Fuzz corpus growth.** The corpus is kept between CI runs and grows with
  coverage feedback (`tests/fuzz.py --corpus`). Memory images and the
  native sidecar have their own targets (`tests/fuzz_memory.py`); what is
  left is a person to triage what it finds.

