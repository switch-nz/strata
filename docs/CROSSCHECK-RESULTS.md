# Cross-check results: public images

The first run of `tests/crosscheck.py --public` (see
[`CROSSCHECK.md`](CROSSCHECK.md)), December 2026. Agreeing with another tool
is agreement, not verification: where all the readers agree, they may all be
wrong in the same way. What this run does show is where Strata reads real
images differently from two independent, widely used readers, and why.

## What was run

- **Strata** 0.9.1 (commit `206e2f9`), through the same entry points the
  application uses.
- **The Sleuth Kit** 4.15 (pytsk3 20261210).
- **libyal**: libewf 20260924, libvhdi 20260901, libvmdk 20260714,
  libvsgpt 20260911, libvsmbr 20240505, libfsntfs 20260827, libfsfat
  20260826, libfsext 20260821, libfshfs 20260922, libfsapfs 20261030.
- **qemu-img** 8.2.2.
- **28 public images** (`tests/crosscheck_public.json`): 14 from DFTT, 9
  from Digital Corpora's NPS and CIRCL drives, 4 from The Sleuth Kit's test
  data. Made by Windows XP, macOS, Ubuntu, two cameras, an iPod, FTK Imager
  and dc3dd. Whole content compared (every 1 MiB of each disk; the first
  1 MiB of every file).

## Summary

| Layer | Compared | Agree | Differ, understood | Differ, Strata wrong |
|---|---|---|---|---|
| Disk container (EWF, VHD, VMDK, raw) | 28 images | 28 | 0 | 0 |
| Partition table (MBR, GPT) | 11 images | 9 | 1 (a reference fails) | 1 |
| Filesystem tree | 29 volumes | 11 | 13 | 5 (two bugs) |

Two more volumes could not be compared: one is LUKS (no key), and one is an
iPod's FAT32 that none of the three readers can read as written.

**Agreed in full, with both references where there are two:**

- Every disk container: EWF written by FTK Imager, dc3dd, and the NPS and
  TSK tooling; the same disk as EWF, VHD and VMDK.
- GPT, including 130 partitions, and a disk whose primary GPT was wiped
  (Strata and TSK recover it from the backup; libvsgpt does not).
- ext2 and ext3, including an Ubuntu live-USB volume of 1,475 entries with
  symbolic links: all three readers agree entry for entry.
- FAT12 and FAT16 camera cards.
- exFAT (68 entries; TSK only) and APFS (TSK's test container; libfsapfs
  only).
- HFS+ made by macOS, journaled: all three agree on every entry and its
  content; they only spell one folder's name differently (below).
- NTFS: every file and stream agrees, folder streams included. The only
  differences are about which reserved metadata records are listed, and how
  an empty sparse stream reads (below).

## Where Strata is wrong

These are left out of the baseline on purpose, so the run keeps failing until
they are fixed.

1. **Logical partitions are missed when an extended boot record lists more
   than one partition** (`dftt-1-extend-part`). The DFTT image puts a second
   logical partition in an EBR's second slot, and the link to the next EBR in
   its third; Windows and Linux both mount all six partitions. Strata reads
   the second slot only as a link, finds a FAT16 entry there, records "the
   chain stops there", and lists four of the six partitions. TSK and
   libvsmbr both list six. The two missing volumes are never read.
   *Fixed since:* every entry of each EBR is now read, all six partitions
   are listed and agree with both references, and a finding notes the EBR
   that holds two.
2. **FAT short names are shown in upper case when the directory entry says
   to show them in lower case** (`dftt-5-fat-daylight`, `dftt-9-fat-label`,
   `nps-2010-emails`, `tsk-fat32-efs`). Windows NT and later store a name such
   as `desktop.ini` as `DESKTOP INI` with two flag bits (byte 12 of the entry)
   saying the name and extension are lower case, and show it as
   `desktop.ini`. Strata ignores the flags and shows `DESKTOP.INI`; TSK,
   libfsfat and Windows itself show `desktop.ini`. Content is right; paths in
   reports and searches differ from what the user saw.
   *Fixed since:* the flags are applied, and all four images agree with
   both references entry for entry.
3. **A FAT volume one sector shorter than its boot sector declares is
   refused outright** (`dftt-6-undel-fat`). Strata stops with "No supported
   filesystem found" because the declared size exceeds the volume; TSK and
   libfsfat both open it. A volume imaged without its last sector is common
   in practice, and every file in it is within the part that is there.
   *Fixed since:* a FAT volume shorter than its boot sector declares is
   read as long as its data area begins inside it, with a finding that
   says how many sectors are missing and whether any cluster is among
   them; this image now agrees with both references.

## Where the readers differ, and why that is accepted

Each of these is in `tests/crosscheck_public_baseline.json` with its reason.

- **NTFS `$BadClus:$Bad`.** A sparse stream as long as the volume. Strata
  reads it as zeros, as Windows does; libfsntfs and TSK both return no bytes.
  Same size on all three.
- **NTFS records 12 to 15.** Reserved, in use and nameless. Strata lists them
  under the root, flagged as system files, as `<12>` to `<15>`, alongside
  `$MFT` and the other metadata files; neither reference lists them. A
  choice of presentation. *Assumed to be intended; to be confirmed.*
- **The HFS+ hard-link folder's name.** Its name begins with four NUL
  characters. Strata keeps them, libfshfs shows each as `␀`, and TSK as `^`.
- **The wiped GPT.** libvsgpt does not fall back to the backup table; Strata
  and TSK do, and agree.
- **LUKS and the iPod.** The LUKS volume comes with no key, and nothing else
  reads LUKS. The iPod nano's FAT32 has 4096-byte sectors and a boot sector
  with no FAT size: Strata and TSK refuse it and libfsfat opens it and finds
  nothing. Where its FAT really starts is not yet established.

## Faults found in the harness itself

Three differences in a first pass were the harness's fault, not Strata's or a
reference's, and are fixed: Strata's view reported symbolic links as files
(Strata itself knows they are links); it did not compare the streams of NTFS
folders (Strata reads them correctly); and the libfshfs adapter listed
nothing for an HFS+ volume whose root folder records no permissions.

## What this does not cover

- **HFS+ and HFS (#50).** Since this was written, dfVFS's
  `hfsplus_zlib.dmg` (made by macOS: decmpfs zlib files, a symbolic link, a
  hard link) and `hfs.raw` (original HFS) were added to the public set.
  The first found that Strata listed HFS+ symbolic links as files (fixed);
  both now agree entry for entry with libfshfs and The Sleuth Kit, or with
  hfsutils and machfs for HFS. Making the synthetic decmpfs files readable
  by libfshfs (the builder left out the flag that says a file has extended
  attributes) found that Strata noted a block too many on every LZVN or
  LZFSE file compressed into its resource fork (fixed). Still synthetic
  only: decmpfs types 9 and 10 and LZFSE (no public image has them),
  directory hard links, and HFS+ inside an HFS wrapper (TSK agrees; libfshfs
  does not open wrappers).
- **FileVault and APFS (#56).** The only real APFS sample here is TSK's small
  unencrypted test container. No public FileVault image was found in this
  corpus; libfsapfs can unlock FileVault with a password or recovery key, so
  it can serve as the reference once a sample with a published key is found.
- **Large Windows system disks.** Digital Corpora's M57 "Jean" (3 GB) and
  domexusers (4.4 GB) disks are public and would exercise NTFS at scale; they
  were not part of this first run.
- **Encryption and AFF4.** No reference is wired in yet. Artefact parsers
  are compared separately: see
  [`CROSSCHECK-ARTEFACTS-RESULTS.md`](CROSSCHECK-ARTEFACTS-RESULTS.md).
