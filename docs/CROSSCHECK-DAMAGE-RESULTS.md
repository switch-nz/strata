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
- A damaged boot sector, superblock or container header is not covered: the
  volume is not found then, and Strata does not look for the copies yet.
- When these were measured, a file whose folder's own record is damaged was not
  listed, only that there is damage. On NTFS it is now listed in `$OrphanFiles`.

The other way round, sound volumes must not be called damaged. None of these
gave a note: the Windows and Linux known-state volumes (checked on every run of
`tests/crosscheck_knownfs.py` and `tests/crosscheck_knownlinux.py`), and a real
Windows Vista disk with 106,785 files and folders. `tests/test_damage.py` does
the same as above on small built volumes of twelve kinds, on every change.
