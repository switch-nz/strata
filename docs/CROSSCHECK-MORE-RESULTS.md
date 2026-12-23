# Cross-check results: encryption, AFF4, carving, mail, a real laptop

The areas the first runs ([`CROSSCHECK-RESULTS.md`](CROSSCHECK-RESULTS.md),
[`CROSSCHECK-ARTEFACTS-RESULTS.md`](CROSSCHECK-ARTEFACTS-RESULTS.md)) had no
reference for, December 2026. How to run each is in
[`CROSSCHECK.md`](CROSSCHECK.md). As before, agreeing with another tool is
agreement, not proof; where all of them agree, they may all be wrong the
same way.

## What was run

- **Strata** 0.9.1 plus this branch, with its native sidecar loaded (the
  pure-Python AES gives the same bytes, only slower).
- **Decryption**: Dissect `dissect.fve` 4.6, libbde 20260916, libluksde
  20260902, dislocker 0.7.2.
- **AFF4**: pyaff4 0.34 on Python 3.8, with python-snappy 0.7.3 in place of
  its pinned aff4-snappy (see below).
- **Carving**: PhotoRec 7.1, Foremost 1.5.7, Scalpel 1.60.
- **Mail**: libpff 20261030.
- **Filesystems on the decrypted and AFF4 volumes**: The Sleuth Kit 4.15
  and libfsntfs, as in the first run.

The images:

- **14 BitLocker volumes** and **10 LUKS volumes**, Dissect's test data
  (`fox-it/dissect.fve` at a fixed commit), made by Windows Vista, 7 and 10
  and by cryptsetup: AES-CBC with and without the Elephant diffuser,
  AES-XTS 128 and 256, password, recovery password, recovery key and
  startup key files, a suspended volume, a decrypted one, a Vista volume,
  a Windows 7 volume left part-encrypted, and a Windows 10 "used disk space
  only" volume left part-encrypted; LUKS1 and LUKS2 with AES-XTS, CBC
  (plain and ESSIV IVs), ECB, PBKDF2 and Argon2id, two key slots, and a
  passphrase that is not text.
- **6 AFF4 images**, the AFF4 working group's reference images made by
  Evimetry: linear, linear with every hash, linear with a read error,
  allocated-only, a 9 EB sparse image, and one volume of a striped pair.
- **5 carving images**: the DFTT basic carving tests 1 (FAT32, boot sector
  wiped) and 2 (ext2, superblock wiped), whose author published each
  file's first sector and MD5; DFTT 8 (JPEGs hidden in other files); and
  two camera cards from Digital Corpora (`nps-2009-canon2-gen6`,
  `nps-2013-canon1`).
- **3 more mail stores**: the Enron PST (14 MB) and two Outlook.com OSTs
  (16 MB each, Outlook 2013 and later) from the pst-extractor project.
- **Two real Windows disks** from Digital Corpora: the M57-Patents "Jean"
  laptop (Windows XP, 10 GB in two EWF segments) and `nps-2009-domexusers`
  (Windows XP Professional with several user profiles, one 4 GB segment).
  The container is sampled (512 chunks of 1 MiB: the first and last few and
  a seeded random sample); the filesystem tree is compared whole.

## Summary

| Area | Compared | Result |
|---|---|---|
| BitLocker | 14 volumes, 3 references | Strata wrong in 5 ways, fixed; now agrees with Dissect on 13 and with libbde on the 14th |
| LUKS | 10 volumes, 2 references | Strata could not unlock any cryptsetup LUKS2 volume; fixed; all 10 agree with Dissect |
| AFF4 | 6 images | Strata refused all 6; fixed; 5 agree with pyaff4 and the imager's chunk hashes; the striped one is refused with a reason |
| Carving | 5 images, 3 carvers | Strata missed nearly every camera photo and mis-sized Office files; fixed; now recovers more of the published files exactly than any of the three |
| Mail | 3 more stores | Agree with libpff, apart from contacts libpff does not give times for |
| Real Windows disks | 2 disks, 69,494 files and folders | Agree with libewf, libvsmbr, libfsntfs and The Sleuth Kit |

Every difference that remains is in a baseline with its reason:
`--public 'bde-*' 'luks*' 'aff4-*'`, `--carve` and `--artefacts pst` all
pass with `--strict`, and the two large disks pass with nothing new in the
baseline.

## Where Strata was wrong, now fixed

**BitLocker** (against Dissect, libbde and dislocker):

- A startup key or recovery key file (`.BEK`) never unlocked a volume:
  Strata stretched its key like a password. The key in the file wraps the
  volume master key directly.
- The BitLocker metadata blocks read as decrypted noise; every other tool
  reads them as zeroes, as Windows shows them.
- On a volume Windows had only partly encrypted, Strata decrypted the part
  Windows had not reached yet, and on a "used disk space only" volume it
  decrypted blocks Windows never encrypted. Those blocks can hold old
  deleted data in the clear, and read as noise. They now read as they are
  on disk. Such volumes were also called "BitLocker To Go" because Strata
  took the used-space-only marker for the To Go one.
- A volume that BitLocker had been turned off on asked for a key.
- Windows Vista volumes were not recognised.

**LUKS** (against Dissect and libluksde):

- The key size in a LUKS2 header was read as bits; cryptsetup writes bytes,
  so every real LUKS2 volume failed before the password was even tried.
  Strata's own test builder had made the same mistake, which is why its
  tests passed.
- A passphrase that is not valid text could not be used; ECB volumes were
  not read; the IV of a LUKS2 segment's first sector was off by the
  segment's `iv_tweak`.

**AFF4** (against pyaff4):

- Evimetry and the aff4 imagers store a stream's data under the stream's
  own name, escaped; Strata looked only under the volume's name, where
  pyaff4's own writer puts it. And it read only zlib chunks, not Snappy or
  LZ4. Strata now carries its own bounded Snappy and LZ4 block decoders
  (standard library only).
- pyaff4's pinned Snappy binding (aff4-snappy 0.5.1) itself mis-decodes
  some chunks: with it pyaff4 and Strata disagreed, and the imager's
  recorded chunk MD5s sided with Strata. With python-snappy they agree on
  every byte.

**Carving** (against PhotoRec, Foremost, Scalpel and the answer keys):

- A JPEG holding an EXIF thumbnail or preview was not carved: Strata cut
  its look at the file at the thumbnail's start-of-image, the structure
  walk then failed, and the photo was dropped. What came out instead was
  the preview stored inside the photo, from part-way in. On both camera
  cards every photo came out only as its preview; on DFTT test 1, 2 of the
  4 photos were missed.
- DOC, XLS, PPT and MSG files were cut at a fixed 4 MB or at the next
  file's start. They are now sized from their own allocation table (which
  must mark its own sectors, so a moved or broken file is not sized).
- Windows Media (ASF) files and QuickTime movies that start with `moov`
  had no signature; Foremost and PhotoRec found them.
- Photos whose end was overwritten were dropped (as PhotoRec drops them),
  while Foremost kept them. Strata now keeps the part checked to still be
  the photo and marks it partial with the reason it stops (see below). On
  `canon2-gen6` that is 8 photos, all of which decode: the 7 Foremost
  returns, each stopping exactly where the next JPEG starts (Foremost runs
  on into that JPEG up to its thumbnail's end marker), and one more whose
  start was overwritten, kept from where its main image's start-of-image
  survives. On DFTT test 2, `sherry.jpg` is kept up to the indirect block
  (its 12 direct blocks, 12,288 bytes). On DFTT test 8, a JPEG in an
  alternate data stream that is fragmented after its first 10 clusters was
  carved header to footer across 1.68 MB of other files; it is now the
  5,120 bytes of that first run, which The Sleuth Kit's `istat` confirms.

- JPEG, GIF and PDF files split by a gap in unallocated space are now
  rejoined (before, only PNG and ZIP were, on their checksums). A PDF is
  rejoined when every object and cross-reference section lands where its
  table records it and each compressed stream a gap falls in inflates
  whole; a JPEG or GIF when its compressed data decodes to its end with the
  gap out and the gap is plainly not image data at both ends (empty, text,
  mostly zeros, another file's header). Rejoined JPEGs are marked as
  checked by decoding rather than confirmed: with real camera photos, about
  one in a hundred blocks of another photo from the same camera, put where
  a lost block was, still decodes to the end marker, so a JPEG's decoding
  cannot rule out a wrong join the way a checksum can. On DFTT test 2 that removes the
  ext2 indirect blocks from all six JPEG, GIF and PDF files, which now
  match their published MD5s. On `canon2-gen6`, four of the photos kept as
  partial were not overwritten but fragmented, their rest further on the
  card past other photos; they are now carved whole. One of the four,
  `IMG_0048.JPG`, is still in the FAT, and its cluster chain gives the same
  bytes as the rejoined file. A gap made of other photos' data is not
  rejoined, so the DFTT test 8 JPEG stays partial.

- PNG, ZIP and PDF files whose gap holds another file of the same type, PNG
  chunks and ZIP members broken twice, and ZIPs broken inside their central
  directory are now rejoined as well. None of the five images here holds
  such a file, and their results are unchanged. On `nps-2009-casper-rw`
  (gen3, a 600 MB ext3 volume in use), carving the whole volume for PNG, ZIP
  and PDF rejoins 19 fragmented files where it rejoined 12. All 19 are live
  files, and each matches, by MD5, the copy `debugfs` reads through the file
  system. 200 breaks of these kinds made in real PNG and JAR files gave 199
  exact files and none wrong.

DFTT carving test 2, the 10 published files recovered exactly:

| Strata (before) | Strata (now) | PhotoRec | Foremost | Scalpel |
|---|---|---|---|---|
| 1 | 6 | 1 | 1 | 0 |

The other four (a BMP, a DOC, an XLS and a PPT) have no structure that
says where the indirect block is, and still carry it.

DFTT carving test 1, the 8 published files recovered exactly:

| Strata (before) | Strata (now) | PhotoRec | Foremost | Scalpel |
|---|---|---|---|---|
| 4 | 7 | 6 | 4 | 2 |

The eighth is `enterprise.wav`, whose published copy is one byte longer
than its RIFF header says; Strata and PhotoRec carve what the header
declares.

## Where the tools differ, and why that is accepted

- **Cut-short test volumes.** Dissect's BitLocker test files stop before
  the end of the volume they describe. Strata and Dissect report the
  volume's size from its metadata; libbde and dislocker report what is in
  the file. The NTFS inside cannot be opened whole by libfsntfs or The
  Sleuth Kit for the same reason.
- **libbde** refuses the Vista volume and the part-encrypted Windows 7
  volume, and reads 54 zero sectors at the end of the used-space-only
  volume as zeroes where the encrypt-on-write bitmap (which Strata and
  Dissect follow) marks them encrypted.
- **dislocker** refuses the Vista, decrypted and used-space-only volumes.
- **Dissect** misplaces one run in the used-space-only volume (one 1 MiB
  chunk); libbde agrees with Strata there.
- **libluksde** reads LUKS1 only; it agrees with Strata on both LUKS1
  volumes.
- **pyaff4** reads the striped volume as if it were whole, with the other
  volume's half as zeroes; Strata refuses it rather than show data that is
  not in the file. pyaff4 also returns nothing, rather than zeroes, for the
  holes of the 9 EB sparse image.
- **Carvers** on DFTT test 2: ext2 put a 1 KiB indirect block inside each
  file, and the published MD5s are of the files without it. PhotoRec,
  Foremost and Scalpel keep it, so only the one unfragmented file is exact
  from PhotoRec and Foremost, and none from Scalpel; Strata takes it out of the JPEG, GIF and PDF files (see
  above) and keeps it in the BMP, DOC, XLS and PPT. Foremost and Scalpel
  return `sherry.jpg` with the block inside, which breaks its scan data;
  PhotoRec refuses it.
- **Carvers** on the camera card `canon2-gen6`: seven photos have another
  photo where their data breaks off. Foremost joins each to that next
  file up to its thumbnail's end marker, and Scalpel runs on to its 5 MB
  limit; PhotoRec refuses them. Strata rejoins the four whose rest is
  still on the card, past the other photo, and keeps what is left of the
  others as partial photos, ending where the next file starts.
- **PhotoRec** on DFTT test 8 finds a text file Strata has no signature
  for. It used to count as covered only because it sat inside Strata's
  header-to-footer hit for the fragmented JPEG above.

How Strata decides where a partial photo stops. A JPEG's headers must all
parse, with a frame header and a scan header of sane layout. Its compressed
data is then followed to the first of: a sector that is one byte value
throughout, plain text, a quarter zero bytes, or the start of another
file's header; a marker that cannot appear in compressed data (cut back to
the sector it falls in); restart markers out of sequence; or, in a photo
with restart markers, twice the longest interval so far with no marker. A
PNG keeps every chunk whose CRC checks, and needs at least one image data
chunk. Nothing is added to the bytes. Without decoding the image, data
that has no 0xFF bytes and is not text, zeros or a known header can still
run on unnoticed in a photo without restart markers; tests built that way
over-run by up to the 32 KiB of such data given.
- **libpff** returns Outlook.com contact items (IPM.Contact,
  IPM.AbchPerson) without delivery or submit times, though the properties
  are there; Strata shows them.

## Real Windows disks

Both are used Windows XP systems rather than test fixtures: Jean's laptop
from the M57-Patents scenario (32,772 files and folders) and
`nps-2009-domexusers` (36,722). For both, the EWF container agrees with
libewf on every sampled chunk, the MBR with libvsmbr and The Sleuth Kit, and
the NTFS tree with libfsntfs and The Sleuth Kit on every path, kind, size,
alternate data stream and first-MiB digest. The only differences are the
two already in the public baseline for every NTFS volume: the four reserved
MFT records Strata lists as `<12>` to `<15>`, and `$BadClus:$Bad`, which
Strata reads as zeroes over its whole length as Windows does. They are left
out of a default `--public` run (about 7.4 GB to download); name them to run
them: `--public nps-2008-m57-jean nps-2009-domexusers`.

## FileVault

Added after the runs above (issue #56). References: libfvde 20260923 for
Core Storage, libfsapfs 20261030 for encrypted APFS, libfshfs 20260922 and
The Sleuth Kit 4.15 for the HFS+ inside.

- **Public**: dfVFS's test data (`log2timeline/dfvfs` at a fixed commit):
  `fvdetest.qcow2`, a 160 MiB Core Storage volume made by Mac OS X
  (password `fvde-TEST`), and `apfs_encrypted.dmg`, an encrypted APFS
  volume (password `apfs-TEST`). libfvde and Strata give the same
  167,772,160 bytes of plaintext; the HFS+ inside agrees with libfshfs and
  TSK on all 11 entries apart from the private-data folder's name, which
  begins with four NULs that the references print differently (baseline).
  libfsapfs and Strata agree on all 9 entries of the APFS volume, contents
  hashed.
- **Synthetic** (`--case 'filevault*'`): a Core Storage volume with a gap
  between its two segments, unlocked by password and by recovery key; a
  system volume whose context is only in a wipekey file; and encrypted
  APFS with a 256-bit key and with a 128-bit Core Storage compatible key,
  with crypto IDs that differ from block numbers and a file several blocks
  long. libfvde, libfshfs and libfsapfs agree on all of them.

What the references and tests showed was wrong in the first version:

- An APFS volume was taken to be encrypted from the wrong superblock
  fields; it is the absence of the "unencrypted" flag together with
  encrypted object-map entries.
- An APFS key blob written by recent macOS has a 22-byte metadata field
  and a wrapped key always 40 bytes long, even for a 128-bit key; Strata
  expected 8 and 24.
- Core Storage plists repeat a value as an empty element carrying IDREF
  (`<string IDREF="1"/>`); only `<reference>` was resolved.
- APFS symbolic links were listed as files.


- **FileVault 2** beyond the two dfVFS volumes (see "FileVault" above):
  no public image of a Core Storage system volume with its Recovery HD, of
  a Fusion Drive, or of an APFS volume with more than one user.
- **LUKS volumes of any size**: Dissect's LUKS volumes hold 2 KiB of
  plaintext each. A cryptsetup-made LUKS2 volume holding a FAT filesystem
  (Argon2id, AES-XTS) was unlocked and read correctly by hand, but no such
  volume is in the run.
- **BitLocker To Go** (FAT volumes) and LUKS with ciphers other than AES
  (Serpent, Twofish): no public test images here; Strata refuses the
  latter.
- **Carving of fragmented files** other than PNG and ZIP (which Strata
  rejoins by CRC): no carver here does better than header to footer, and
  none removes ext2 indirect blocks.
- **Mail**: the largest store compared is 16 MB.
