# Damaged volumes: is it said?

Measured by hand on 2026-12-25, on the known-state samples (volumes that
Windows 11 and Debian 13 made, whose content is known) and on public test
images. This compares Strata with itself, not with another tool: a volume is
listed and every file read; then one 4 KB page that the listing uses is
replaced, by zeros and then by random bytes, and everything is listed and read
again. A test counts as silent when a file is missing, or shown or read
differently, and nothing says why. Only one page is damaged at a time, and the
pages are a random choice.

| Volume | Silent in 0.20.0 | Silent now | Said now | No effect now |
|---|---|---|---|---|
| NTFS | 238 of 248 | 6 of 248 | 234 | 8 |
| FAT32 | 222 of 236 | 2 of 118 | 36 | 80 |
| exFAT | 57 of 144 | 0 of 72 | 32 | 40 |
| ext4 | 56 of 300 | 0 of 200 | 34 | 166 |
| ext4, files inside inodes | not measured | 0 of 200 | 14 | 186 |
| ext3 | 24 of 300 | 0 of 200 | 20 | 180 |
| ext2 | not measured | 0 of 100 | 94 | 6 |
| XFS | not measured | 0 of 120 | 18 | 102 |
| Btrfs | 0 of 440 | 0 of 120 | 0 | 120 |
| ZFS | 0 of 28 | not measured again | | |
| UDF 2.01 | not measured | 0 of 32 | 14 | 18 |
| UDF 2.50 | not measured | 0 of 22 | 12 | 10 |

- NTFS: what is left silent (6 tests) is damage inside the content of `$Boot`,
  `$UpCase` and `$MFT`, read as files. FAT32: inside one file's content.
- Damage inside a file's content can only be noticed where the file system has
  a checksum of it. NTFS, FAT, exFAT, ext, XFS, HFS+ and APFS have none, so
  there a damaged file looks like any other. Hashes taken when the image was
  made ("Verify") are the check for that.
- A lost boot sector, superblock or container header was not part of this: see
  below.
- When these were measured, a file whose folder's own record is damaged was not
  listed, only that there is damage. On NTFS it is now listed in `$OrphanFiles`.

The other way round, sound volumes must not be called damaged. None of these
gave a note: the Windows and Linux known-state volumes (checked on every run of
`tests/crosscheck_knownfs.py` and `tests/crosscheck_knownlinux.py`), and a real
Windows Vista disk with 106,785 files and folders. `tests/test_damage.py` does
the same as above on small built volumes of twelve kinds, on every change.

## Files whose own record is lost

Up to 150 of the 4 KB pages that hold a volume's own records were replaced in
turn, by zeros and by noise, and every file was read. Counted are files that were
listed and gave no content though they have some, over all the pages.

| Volume | Pages | 0.21.0: empty | Now: empty | Now: refused |
|---|---|---|---|---|
| ext4 | 80 | 188 | 0 | 190 |
| XFS | 150 | 174 | 0 | 176 |
| ext2 | 60 | not measured | 0 | 701 |
| NTFS, Windows 11 | 40 | not measured | 0 | 194 |

On small HFS+, APFS and UDF volumes a file with a lost record was not listed at
all, which the volume says.

A file whose list of blocks is damaged, and not its own record, was read on ext
and XFS with zeros for the part that list describes, with a note on the file. It is
now refused from that part on, and the rest can still be read. On 30 pages of the
ext2 volume, files read with other content than they have went from 34 to 12. Those
seen at the 12 are pages that hold content themselves, for which ext2 has no
checksum.

## Content that does not match its checksum on Btrfs

Four volumes of 30 files were made with `mkfs.btrfs` 6.6.3, one for each kind of
checksum it writes (CRC-32C, xxHash, SHA-256, BLAKE2). Every file read as it was
put in, and nothing was said of damage. One bit was then changed in five files on
each. Strata named those five files and no other, and `btrfs check
--check-data-csum` found the same number of damaged places. On mirrored and
RAID 5 and 6 volumes built for the unit tests, a changed copy is passed over for one
that matches.

## The first sectors lost

The first 512 bytes of a volume (2 KB for ext and HFS+), and then its first 4 KB,
were replaced by zeros; for Btrfs the first 68 KB. The volume was then opened by
the copy it has elsewhere, and what was listed counted.

| Volume | Listed before | First sector lost | First 4 KB lost |
|---|---|---|---|
| NTFS, Windows 11 | 469 | 469 | 469 |
| exFAT, Windows 11 | 379 | 379 | 379 |
| FAT32, Windows 11 | 381 | 381 | not opened (its copy is in the first 4 KB) |
| ext2 | 446 | 446 | 446 |
| ext3 | 457 | 457 | 457 |
| ext4, 96 MB | 2,658 | not opened | not opened |
| XFS | 2,658 | 2,658 | 2,658 |
| Btrfs | 2,665 | 2,665 | 2,665 (68 KB) |
| HFS+ | 12 | 12 | 12 |
| APFS | 10 | 10 | 10 |

The ext4 sample is smaller than one block group (128 MB), so it has no copy. The
copies can be old: a superblock's copy is seldom written again after the volume
was made. Encrypted volumes, and the parts of volumes made of several, are not
opened this way.

## The partition table lost

The partition tables (MBR, extended boot records, both copies of a GPT) of 49
test disks were replaced by zeros. On 47 of them every volume was found again in
the same place, with nothing added except on one: the real Windows Vista disk also
has the first record of a FAT32 volume of an earlier layout, which the old GPT on
that disk names too. Not found: an encrypted volume that starts 3.6 GB into the
disk, where only every GiB is looked at, and an ext4 volume on a disc image, where
the ISO 9660 file system at the start is taken for the whole of it.

The same was done with eight disks and TestDisk 7.1 ("search";
`tests/crosscheck_lost.py`). Strata found all nine
volumes that TestDisk found on three of them, with the same places and sizes.
TestDisk also lists one that is only the copy of a boot sector. On five others it
found none, and Strata found all seven that are there.

On 309 image files as they are, nothing is found that should not be.
