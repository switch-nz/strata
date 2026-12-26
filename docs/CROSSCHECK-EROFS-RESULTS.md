# EROFS volumes against Linux

Written by `tests/crosscheck_erofs.py`. The volumes were made by mkfs.erofs and read by Linux's own driver, and by fsck.erofs where that has no reader.

| Volume | What it is | Compared with | Files and folders | Things that agree | Differ |
|---|---|---|---:|---:|---:|
| plain | not compressed | Linux | 935 | 7473 | 0 |
| small | not compressed, blocks of 1024 bytes | Linux | 935 | 7473 | 0 |
| wide | not compressed, no ends in inodes | Linux | 935 | 7473 | 0 |
| chunks | in chunks of 64 KB | Linux | 935 | 7473 | 0 |
| indexed | in chunks of 4 KB, with long entries | Linux | 935 | 7473 | 0 |
| lz4 | LZ4 | Linux | 935 | 7473 | 0 |
| lz4long | LZ4, the older index | Linux | 935 | 7473 | 0 |
| lz4small | LZ4, the older index, blocks of 1024 bytes | Linux | 935 | 7473 | 0 |
| lz4big | LZ4 in up to 64 KB | Linux | 935 | 7473 | 0 |
| lzma | MicroLZMA in up to 32 KB | fsck.erofs | 935 | 5600 | 0 |
| deflate | DEFLATE in up to 16 KB | Linux | 935 | 7473 | 0 |
| both | LZ4 and DEFLATE | Linux | 935 | 7473 | 0 |
| ends | LZ4, ends inline | Linux | 935 | 7473 | 0 |
| together | LZ4, ends packed together, parts shared | Linux | 935 | 7473 | 0 |
| hidden | DEFLATE, whole files packed together, parts shared | Linux | 935 | 7473 | 0 |
| names | LZ4, long attribute names | Linux | 935 | 7473 | 0 |
| onetime | LZ4, no times of their own | Linux | 935 | 7473 | 0 |

125168 things agree, 0 differ.
