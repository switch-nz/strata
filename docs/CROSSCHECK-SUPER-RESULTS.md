# Android super partitions: comparison results

`tests/crosscheck_super.py`, on the disks of Google's Android emulator, against
7-Zip 23.01. A partition is the same if its name, its size and the SHA-256 of all
its bytes are.

| Image | Partition | Bytes | Holds | Files listed | Same as 7-Zip |
|---|---|---:|---|---:|---|
| android-30 | system | 1078669312 | ext4 | 2606 | yes |
| android-30 | system_ext | 106766336 | ext4 | 60 | yes |
| android-30 | product | 264716288 | ext4 | 369 | yes |
| android-30 | vendor | 67837952 | ext4 | 598 | yes |
| android-34 | system | 874991616 | ext4 | 2457 | yes |
| android-34 | system_dlkm | 4222976 | EROFS, not read | - | yes |
| android-34 | system_ext | 149524480 | ext4 | 63 | yes |
| android-34 | product | 338178048 | ext4 | 351 | yes |
| android-34 | vendor | 96276480 | ext4 | 663 | yes |

Partitions in several pieces, slots that differ, and phones that keep a part of
the super partition in older ones, are checked only on built images.
