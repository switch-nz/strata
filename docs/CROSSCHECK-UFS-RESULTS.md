# UFS: comparison results

## Volumes made by FreeBSD 14.1

Written from a run of `tests/crosscheck_ufs.py`. FreeBSD made the volumes in a
virtual machine and said what is on them; two were still mounted when it was
switched off.

| Volume | What it is | Things that agree | Differ |
|---|---|---:|---:|
| plain | UFS2 on a whole disk, blocks of 32768 bytes | 6989 | 0 |
| old | UFS1 in a BSD partition table in a slice, blocks of 8192 bytes | 6289 | 0 |
| journaled | UFS2 with a soft updates journal, in the same slice, blocks of 16384 bytes | 6989 | 0 |
| big | UFS2 in GPT, blocks of 65536 bytes | 6989 | 0 |
| snapshots | UFS2 as it was left, blocks of 32768 bytes | 217 | 0 |
| snapshot first | the volume in its first snapshot file | 6988 | 0 |
| snapshot second | the volume in its second snapshot file | 390 | 0 |

34,851 things agree, 0 differ: names, types, sizes, permissions, owners, links,
flags, times, extended attributes and the SHA-256 of all content, and of each
snapshot file as a whole.

None of the names of the 62 files and folders deleted on each volume are listed.
FreeBSD clears a name from its folder when the file is deleted, since security
advisory SA-19:10 of July 2019.

## Volumes made by FreeBSD 11.2

The same volumes, made by the last release without that change. The same 34,851
things agree and 0 differ.

| Volume | Deleted names listed |
|---|---:|
| plain | 62 of 62 |
| old | 62 of 62 |
| journaled | 62 of 62 |
| big | 62 of 62 |
| snapshots | 5 of 62 |

## Volumes of both byte orders, made by makefs

Eight volumes, UFS1 and UFS2, little-endian and big-endian, with blocks of 8192
and 32768 bytes: 22,472 things agree with the folder they were made from, 0
differ.

## Published disks

`tests/crosscheck_osimages.py`, against Linux's driver and Dissect.

| Disk | Entries | Agree with Linux | Agree with Dissect | Differ |
|---|---:|---:|---:|---:|
| FreeBSD 14.1, virtual machine (GPT, UFS2) | 41,650 | 285,439 | 285,439 | 0 |
| FreeBSD 14.1, installer (BSD partition table in a slice) | 28,147 | 193,796 | 193,796 | 0 |
| NetBSD 10.1, live image | 53,050 | 358,951 | 358,951 | 0 |
| OpenBSD 7.8, installer (OpenBSD partition table, UFS1) | 21 | 141 | 141 | 0 |

Linux gives whole seconds for times on UFS1; those are compared to the second.

Not checked against another program: extended attributes on published disks,
volumes of Solaris, inode checksums, and OpenBSD partitions beyond 2 TB.
