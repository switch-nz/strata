# UFS volumes with NetBSD's journal

Written by `tests/crosscheck_wapbl.py`. System: NetBSD 10.1 (GENERIC), amd64. NetBSD changed files on the first four volumes until the machine was switched off; what it lists after it has replayed the journals itself is the reference.

| Volume | What it is | Records waiting | Things that agree | Differ | Paths wrong without the journal |
|---|---|---:|---:|---:|---:|
| old | UFS1, blocks of 8192 bytes | 3 | 10096 | 0 | 0 |
| new | UFS2, blocks of 16384 bytes | 3 | 11265 | 0 | 31 |
| attributes | UFS2, NetBSD 10's form with extended attributes, blocks of 32768 bytes | 3 | 11265 | 0 | 0 |
| end | UFS2, journal after the end of the volume | 3 | 11265 | 0 | 0 |
| closed | UFS2, unmounted | 0 | 7715 | 0 | 0 |

51,606 things agree, 0 differ.

Mounted read-only, where NetBSD keeps the journal in memory and does not write it back, NetBSD listed 6 paths of the volume "new" otherwise than after it had written the journal back. Strata agrees with the state after it was written back.
