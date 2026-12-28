# Cross-checking Strata against other readers

`tests/crosscheck.py` reads the same image with Strata and with independent
readers and reports every place they disagree. It exists because passing
Strata's own tests shows that Strata reads what Strata's authors expected, not
that it reads what other tools read. A disagreement is a lead, not a verdict:
either reader may be the one that is wrong.

For each release, the [examiner validation pack](validation/README.md)
sums up what was run, on which data (with hashes), and what came out.

## What is compared

Layer by layer, each side given the same input:

| Layer | Strata | Reference |
|---|---|---|
| Disk container (EWF, VHD, QCOW2, VMDK, VDI, DMG, AFF4) | the engine's reader | libewf, libvhdi, libqcow, libvmdk, qemu-img, pyaff4 |
| Encrypted volume (BitLocker, LUKS, FileVault Core Storage), unlocked | `bitlocker`, `luks`, `filevault`, as the server reads them | Dissect (`dissect.fve`), libbde, libluksde, dislocker, libfvde; then every filesystem layer above on the plaintext |
| Partition table (GPT, MBR, Apple Partition Map) | `volume.scan` | libvsgpt, libvsmbr, libvsapm, The Sleuth Kit |
| Filesystem tree (NTFS, FAT, exFAT, ext, HFS+, HFS, APFS, encrypted APFS unlocked) | the walker search and hashing share | libfsntfs, libfsfat, libfsext, libfshfs, libfsapfs (which also unlocks encrypted APFS), The Sleuth Kit (all but HFS and APFS), hfsutils and machfs (HFS) |
| Volume Shadow Copies: which there are, each one's whole content, and the files in it | `vss.snapshots`, `vss.open_snapshot` | libvshadow; then libfsntfs and The Sleuth Kit on the snapshot |
| Registry hive | `registry.open_hive`, as the registry viewer walks it | libregf, python-registry, regipy (keys and value names), Dissect (`dissect.regf`) |
| Windows event log (EVTX) | `evtx.parse` | libevtx (System fields), python-evtx, Dissect (`dissect.eventlog`, System fields) |
| Prefetch | `prefetch.parse` | libscca |
| Shell link (LNK) | `lnk.parse` | liblnk |
| Mail store (PST, OST) | `pst.open_pst(...).mail()` | libpff |
| OLE2 compound file (Office 97-2003, jump lists) | `ole2.Ole2` | olefile, libolecf |
| Carving | `carve.carve` | PhotoRec, Foremost, Scalpel, and the published answer key |

The Sleuth Kit (through `pytsk3`) shares no code with the libyal libraries, so
for most filesystems there are two independent references: where Strata and
one of them disagree, the other is a third opinion. An MBR or a partition
reader that numbers partitions differently from Strata is compared by where
each partition starts and how long it is, nothing else.

Containers are compared by size and by a digest of each 1 MiB chunk (all of
them, or with `--chunks N` the first and last few and a seeded random sample,
so a run can be repeated). Filesystems are compared by path, kind (file,
folder, symbolic link), size, a digest of the first `--hash-bytes` of
content, and extra streams (NTFS alternate data streams on files and
folders, the HFS+ resource fork). Filesystem readers are given
Strata's own view of the partition, so a container difference cannot show up
as a filesystem one. When Strata recognises a filesystem but cannot open it,
the references are still asked, and the run says whether they could.

The references are optional. Each is used only if its Python package (or
program) is installed, and is reported as `missing` otherwise; `--list` says
what is installed and how to get the rest. Strata itself needs only the
standard library.

## Running it

    python3 tests/crosscheck.py                    synthetic corpus
    python3 tests/crosscheck.py --list             readers and cases
    python3 tests/crosscheck.py --case 'hfsplus*'  some cases
    python3 tests/crosscheck.py --images A.E01 ... real images
    python3 tests/crosscheck.py --public           published test images
    python3 tests/crosscheck.py --public 'dftt-*'  some of them
    python3 tests/crosscheck.py --carve            carving against PhotoRec, Foremost, Scalpel
    python3 tests/crosscheck.py --images A.E01 --secret password:...
                                                   unlock encrypted volumes in a real image
    python3 tests/crosscheck.py --strict           also fail on stale baseline entries

The exit status is 1 when a difference is not in the baseline. CI runs the
synthetic corpus on every change to the engine
(`.github/workflows/crosscheck.yml`). The public images
(`.github/workflows/crosscheck-public.yml`) are run on a pull request that
changes the harness, the decryption code or the native sidecar, on main and
by hand, all with the sidecar built; a new commit on a pull request cancels
the run of the one before it. The weekly run leaves the sidecar out, so the
pure-Python fallback is checked against the same references. The run's log
says which one Strata used (`Strata crypto: native sidecar` or `pure
Python`).

Shadow copies are compared on one public volume made by Windows and, in the
synthetic corpus, on 24 volumes whose stores hold random descriptors: blocks
saved, moved and written over inside the snapshot, bitmaps of unused space,
and a catalog out of order. Every sector there holds its own offset, so
reading one from the wrong place shows. libvshadow is the only reference, and
Strata follows its description of the format, so where that is wrong both can
be.

`tests/crosscheck_knownshadow.py` has Windows itself as the reference: a volume
on which Windows 11 made five shadow copies and deleted the first, with files
changed, moved by defragmentation and deleted in between. Every file in the
other four, with its times, and every block of the volume as it was is compared
with what Windows read. Left out are 8 blocks of Windows' own storage that it
read differently a second time and, in the newest copy, blocks that were unused
when it was made: Strata and libvshadow give zeros, and Windows leaves whatever
the reader's memory held or gives today's data. The check makes sure that no
file has any of them.

## The baseline

`tests/crosscheck_baseline.json` lists the differences that are understood,
each with a case, a facet (`container`, `volumes`, `fs`), a kind (`only_strata`,
`only_ref`, `differs`, `error`), a key pattern and the reason it is accepted.
An entry without a reason is refused. Many entries are about the synthetic
images rather than the readers: a reference reader that refuses a fixture
(because the builder leaves out something real writers always write) is
recorded as an `error`, so the gap stays on the list instead of being quietly
skipped.

An entry may also name a `reference`, and then covers only what that reader
reported, so a reader known to fail on one image does not hide what the
others found there.

Add an entry only after finding out why the two disagree. If Strata is wrong,
fix Strata and leave the baseline alone.

## Public images

`--public` runs over the published test images listed in
`tests/crosscheck_public.json`: real disks and volumes made for testing
forensic tools (the Digital Corpora drive collection, Brian Carrier's DFTT
images, The Sleuth Kit's test data), made by Windows, macOS, Linux, cameras,
an iPod, FTK Imager and dc3dd rather than by Strata's own builders. About
410 MB is downloaded once into `crosscheck-cache/` (git ignores it; `--cache`
moves it) and every file is checked against the listed sha256 before it is
used; a zip member is extracted and checked the same way. This is a test
tool: Strata itself still never touches the network.

Encrypted volumes are unlocked with the published test secrets listed with
each image (a password, a recovery password, a startup key file fetched
like the images), compared as decrypted volumes with every decryption
reference that handles them, and the plaintext is then read through the
partition and filesystem layers as any other disk. The BitLocker and LUKS
volumes are the test data of Dissect (`dissect.fve`), made by Windows Vista
to 10 and cryptsetup; the FileVault volumes (one Core Storage, one
encrypted APFS) are the test data of dfVFS, made by macOS; the AFF4 images are the AFF4 working group's
reference images, made by Evimetry.

Images of several gigabytes are marked `large` and are left out unless a
pattern names them (`--public nps-2008-m57-jean`); they also carry a chunk
budget, so the container is sampled rather than read whole.

Images that take many minutes without the native sidecar are marked
`slow`: the six LUKS2 volumes whose keys cryptsetup derived with Argon2id
(1 GiB, four to thirteen passes). With the sidecar they take seconds; in
pure Python about three hours between them. `--quick` leaves them out
unless a pattern names them, for a run by hand without the sidecar
(`./native/build.sh` builds it); the LUKS2 volume made with PBKDF2 and the
LUKS1 volumes stay in every run.

pyaff4 pins packages that no longer install on current Python. Install it
in a Python 3.8 environment of its own (`pip install "setuptools<70"
pyaff4`, then replace `aff4-snappy` with `python-snappy`: aff4-snappy 0.5.1
mis-decodes some chunks of the reference images) and name that interpreter
in `STRATA_PYAFF4_PYTHON`. The results of the encryption, AFF4, carving,
mail and large-disk runs are in
[`CROSSCHECK-MORE-RESULTS.md`](CROSSCHECK-MORE-RESULTS.md).

These images are public, so their names are shown, and the differences
understood on them are kept, with reasons, in
`tests/crosscheck_public_baseline.json`. The latest results are written up
in [`CROSSCHECK-RESULTS.md`](CROSSCHECK-RESULTS.md).

## Artefact files

`--artefacts` runs over single artefact files rather than disk images:
registry hives, event logs, prefetch files, shortcuts, jump lists, Recycle
Bin records, ShimCache and Amcache, `$MFT` and `$J`, mail stores and OLE2
compound files, listed in `tests/crosscheck_artefacts.json`. They are the
test files of the reference parsers themselves (regipy, python-evtx, the
`evtx` crate, java-libpst, olefile) and of Eric Zimmerman's tools, whose test
files are the most widely used public corpus of Windows artefacts. Each is
fetched from its repository at the commit listed, checked against its
sha256, and kept in `crosscheck-cache/artefacts/` (about 250 MB). regipy
publishes its hives xz-compressed; they are decompressed after the check.

    python3 tests/crosscheck.py --artefacts                 all of them
    python3 tests/crosscheck.py --artefacts regf evtx       some kinds
    python3 tests/crosscheck.py --artefacts 'ez-prefetch/Win7/*'

Each artefact is reduced to a list of items, each with a name and the fields
both sides report, and compared item by item:

| Kind | Items | Fields |
|---|---|---|
| `regf` | each key (`\a\b`) and value (`\a\b@name`, `@` for the default) | last written, number of subkeys and values; value type, data length, digest of the data |
| `evtx` | each record, by its record number | written, event id, provider, channel, computer, level, created, a digest of the EventData or UserData values in order |
| `prefetch` | the header, each volume | executable, hash, format version, run count, last run times, file names (count and digest), volume device, serial and creation time |
| `lnk` | the link | target times and size, description, relative path, working directory, arguments, icon, target path, volume label and serial, machine id, droid identifiers |
| `pst` | each folder, each message (folder and subject) | messages listed; delivery and submit times, number of attachments |
| `ole2` | each stream | size, digest of the content |
| `jumplist` | each DestList entry (`entry N`); each shortcut of a custom list (`link N`) | path, host, last updated, uses, pinned; the stored shortcut's target times, size and volume serial |
| `recyclebin` | the `$I` record, or each INFO2 record in order | original path, size, deletion time |
| `shimcache` | each cache entry (`ControlSet00N entry I`) | path, last modified, executed (Windows 7 and 8) |
| `amcache` | each file entry, by its path in lower case | SHA-1, size, when its key was last written |
| `usn` | each change journal record (`usn N`) | name, MFT entry and sequence, parent's, time, reasons |
| `mft` | each name of each `$MFT` record (`entry N-S name`), DOS names aside | in use, directory, parent, `$STANDARD_INFORMATION` and that name's `$FILE_NAME` times |

A reference is compared only on the fields it reports: regipy hands values
back decoded rather than as bytes, so it is compared on keys and value names;
Dissect is compared on the System fields. Some references read
some values in their own way, and the comparison follows them rather than
counting it as a difference every time:

- libregf cuts strings (`REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`) at their
  terminator and returns zeroes for data under four bytes kept in the value
  record, so for those it is compared on the value type only.
- python-registry masks the type of device property values (0xFFFF0000
  bits): the raw type from the value record is used instead. It returns
  nothing for a `REG_MULTI_SZ` kept in the value record, so that data is not
  compared.
- python-evtx renders binary values as base64 and arrays as separate
  `<string>` elements; they are turned back into hex and lists first.
- Event data is compared as a set of non-empty values, each written one way
  (hex in lower case, GUIDs without braces, times to the microsecond, line
  ends as LF), because the readers differ on empty values and duplicates.

python-evtx and Dissect render times through floating point, so a time of
theirs within 10 microseconds of Strata's is taken as the same (and times
inside python-evtx's event data are compared to the millisecond).

### Eric Zimmerman's tools

PECmd, LECmd, JLECmd, EvtxECmd, RBCmd, AppCompatCacheParser, AmcacheParser
and MFTECmd are references too, run on Linux under .NET 10 (they are open
source, MIT). `tests/eztools_build.sh` builds each from a pinned commit into
`crosscheck-cache/eztools` (or `$STRATA_EZTOOLS`); a tool that is not built
is listed as missing, like any other reference. Each is run on the sample
with times written to the 100-nanosecond tick, and its CSV (XML for
EvtxECmd) is reduced to the same items (`tests/crosscheck_ez.py`). Where
they write values their own way, the comparison follows them:

- EvtxECmd joins event data values that have no name, a multi-line value's
  lines, and an array's items, with commas: for it, both sides' event data
  is taken apart at line breaks and commas and compared as a set of pieces.
  It writes no record header, so the written time is not compared, and it
  names a record by its EventRecordID.
- AppCompatCacheParser reads a SYSTEM hive, not a bare value: the published
  `.bin` values are put into a minimal SYSTEM hive (ControlSet001, with
  PROCESSOR_ARCHITECTURE) that both sides read. It drops the `\??\` of NT
  paths. Whether an entry was executed is compared for Windows 7 and 8,
  where the insert flags say so, not for 10 and 11, where it reads a tag in
  the entry's data that Strata does not interpret.
- PECmd lists only the first two volumes of a prefetch file.
- A dirty hive (Amcache, SYSTEM) is read with its transaction logs, which
  are fetched beside it, on both sides.
- ShellBags Explorer (SBECmd) is not open source, so shellbags have no
  reference among these tools. RegRipper and Dissect read them; see the next
  section.

### What people did

`tests/crosscheck_activity.py` compares the registry report, scheduled tasks,
last runs (BAM), camera and microphone use, shellbags, SRUM and browser history
with RECmd, RegRipper, Dissect and SQLite, on the public hives above and on five
disks of Digital Corpora: Lone Wolf, Narcos and Magnet's desktop of 2019 (Windows
10), nps-2008-jean and nps-2009-domexusers (Windows XP). Only the files
needed are copied out of the disks, over HTTP. Results, with the reason for each
difference, are in
[`CROSSCHECK-ACTIVITY-RESULTS.md`](CROSSCHECK-ACTIVITY-RESULTS.md).

Three things to know about it:

- None of these disks has PowerShell history, a Defender detection or Windows 11's
  history of camera and microphone use. Those were compared by hand on the Windows 11
  laptop of Magnet's 2022 contest, whose image cannot be read in part over HTTP: 105
  uses the same as SQLite gives them, and 10 of 10 detections the same as the entries
  Defender itself made in the Windows event log. No tool was found that reads
  Defender's detection files, so the event log is the only check of those. The files
  follow the order of a structure Microsoft documents (`MPTHREAT_INFO`). One of its
  marks, for a critical failure, is not shown: two detections have it and the log
  records no failure for them. PowerShell's history is a text file.

- The hives are read without their transaction logs. Lone Wolf's disk was
  copied while in use, and its logs begin after a gap, across which Strata does
  not replay; RECmd does. Here the reading of the hive is compared.
- The search index of Lone Wolf is Windows 10's (`Windows.edb`), and its history
  of Internet Explorer is in `WebCacheV01.dat`. Strata reads neither, and says so.

The same records are also checked against a machine that wrote down what was done
on it: [`CROSSCHECK-KNOWNARTEFACTS-RESULTS.md`](CROSSCHECK-KNOWNARTEFACTS-RESULTS.md).

 Differences
that are understood are kept, with reasons, in
`tests/crosscheck_artefacts_baseline.json`. Results of the first run are in
[`CROSSCHECK-ARTEFACTS-RESULTS.md`](CROSSCHECK-ARTEFACTS-RESULTS.md), and of
the run with Eric Zimmerman's tools in
[`CROSSCHECK-EZ-RESULTS.md`](CROSSCHECK-EZ-RESULTS.md).

## Databases

The two kinds of database Windows and browsers keep their records in are
compared with the software that writes them, value by value, on databases
made for it with every kind of value, and on any named on the command line:

- `tests/crosscheck_sqlite.py`: SQLite, against Python's own `sqlite3`, with
  changes still in the `-wal` file.
- `tests/crosscheck_ese.py`: ESE (SRUM, Windows Search before Windows 11),
  against Windows' ESENT engine. Windows only.

Both run with the unit tests.

## Scheduled tasks, SRUM and Windows Search

`tests/crosscheck_knownrecords.py` compares these with a Windows 11 machine
that wrote down what was done on it. The last run, December 2026, had 6,204
checks agreeing and none differing: all 270 or so tasks with their actions,
triggers, last run and result against Task Scheduler; every indexed item
against Windows Search; the program, user and time of each SRUM row against
Windows' own export; and programs of known use. What it showed of SRUM:

- What a program sent is right to the byte, with the packets' headers.
- Programs that ran for less than about a minute are not in the usage table,
  so there is no count of what they read and wrote. The timeline has them.
- The time a program was last running is right to within a minute.

Not checked: Windows 10, whose search index is another kind of database;
mail in the index; and a machine used for more than two days.

## Chrome and Firefox

`tests/crosscheck_knownbrowsers.py` compares history, downloads, cookies and
cache with a Windows 11 machine on which a script opened pages in Chrome 159
and Firefox 162, and whose own web server logged each request. In
December 2026 all 158 checks agreed.
Chrome was closed; Firefox was stopped while running, so its newest history
was only in the `-wal` file. A page opened in a private window of each is in
none of the results.

Firefox says "link" both for a page that another program opened and for a
form that was sent, so Strata cannot tell these apart.

Addresses typed into Firefox are read as typed. Not checked: profiles with a
password or sync, and Firefox's encrypted cache, which Strata does not read.

## What people did on a Mac

`tests/crosscheck_macrecords.py` compares Safari's history and downloads with
DLEAPP and mac_apt, on published copies of two used Macs (Mac OS X 10.7 in
2012, macOS 11.2 in 2021) and Plaso's test files. Only the files needed are
copied out of them, over HTTP. Results are in
[`CROSSCHECK-MACRECORDS-RESULTS.md`](CROSSCHECK-MACRECORDS-RESULTS.md).

Not checked against another tool: visits recovered after they were deleted, and
the dates in `Downloads.plist`, which the others do not show.

By hand, on test iPhones whose files are too large to fetch each time, it
compares messages and the files sent with them with iLEAPP. The phones, with iOS 13,
16 and 17, are published with a list of what was done on them: every message
sent, received, edited, unsent, deleted or reacted to is as that list has it. App usage is
compared with DLEAPP on the Macs, and with iLEAPP on those iPhones. The start
and end that KnowledgeC and Biome each record of one stay in front are matched
within two seconds, since the first is rounded down to a second.

Messages on a Mac are compared with DLEAPP and mac_apt on a published copy of a
MacBook Pro in use with macOS 15.4. It holds five text messages, with no files,
reactions or edits. On the same copy, 139 Safari visits, 642 records of apps in
front and 18 startup records agree with these tools. What differs is explained:
DLEAPP does not look in `/Library/Apple/System`, and lists files that are empty.

Startup programs are compared with DLEAPP on the Macs, except those that are
part of macOS, which it leaves out. On two Macs, with macOS
15.8 and 26.7, the background items were also compared by hand with what
macOS's own `sfltool dumpbtm` printed there: all 28 were the same. The login
items of macOS 10.13 to 12 were read from one file only, one of Plaso's.

## BitLocker

`tests/crosscheck_knownbitlocker.py` compares 11 BitLocker volumes made on
Windows 11 with what Windows read from them once unlocked. In December 2026
all 1,977 checks agreed: the kind of encryption, the ways to unlock, every
key Windows accepts, the refusal of wrong keys, the SHA-256 of every MiB of
the volume, and of each file. Each of the ten encrypted ones is also read with
its first sector lost, with a first sector that points to the wrong places, and
with the first copy of its metadata damaged. It still opens, and seven MiB
across it are what Windows read. The volumes are:

- each of the four AES kinds Windows 11 offers, on NTFS, FAT32 and exFAT;
- unlocked by the 48 digits, a password, a `.BEK` file, or no key at all
  because protection was suspended;
- stopped part way through being encrypted, and through being decrypted;
- with its password changed (the old one no longer opens it), with its free
  space wiped, and with BitLocker turned off again.

The system drive of the same machine, encrypted with a TPM protector and
48 digits, was checked by hand: Strata 0.16.1 could not read its key
information (mended since), and now opens it with the 48 digits and reads all
563 files tried as Windows does. It is too large to keep as a sample.

`--auto` compares the keys Windows keeps on its system drive to open other
drives by itself. In December 2026 all 32 checks agreed on an encrypted system
drive and four data drives: Strata opens the two that Windows opens by itself
(NTFS and exFAT), with the key read from the `SYSTEM` hive, and reads every
file in them as Windows did. It finds no key for the one where this was turned
off again, nor for the one where it was never on.

Not checked: the keys Windows keeps per user for removable drives, which
Strata does not use, the Elephant diffuser of Vista and Windows 7, which Windows 11
cannot make, and volumes made by earlier versions of Windows.

## Carving

`--carve` carves the images of `tests/crosscheck_carve.json` with Strata
and with PhotoRec, Foremost and Scalpel, each scanning sector starts as by
default: PhotoRec with every file type on, Foremost with its packaged
rules, Scalpel with `tests/crosscheck_scalpel.conf` (its packaged example
rules, switched on). An EWF image is expanded to raw once, through
Strata's reader, which the container check compares with libewf.

Carvers differ by design, so two things are checked rather than every
byte. Where the image's author published an answer key (the DFTT carving
tests list each file's first sector and MD5), every file Strata does not
recover exactly is a difference, and the coverage line says how many each
carver recovered exactly. And a file another carver recovers from a start
offset where Strata has no hit, and that no Strata hit covers, is a
difference against that carver: either Strata lacks a signature or it
refused a file whose structure it could not follow. Understood differences
are in `tests/crosscheck_carve_baseline.json`.

## Real images

`--images` runs the same comparison over images you supply. File and folder
names are evidence, so for these they are replaced in everything printed and
saved by short stable tokens (`--names` turns that off); nothing about a real
image is written to the baseline, which refuses entries for anything but
synthetic cases; and results are saved to `crosscheck-out/`, which git
ignores. Review what you share from a real image before sharing it.

## Linux RAID

`tests/crosscheck_md.py` does for RAID sets what the next section says of LVM:
Linux's own md and mdadm make sets of each level and layout in a virtual
machine, some with disks missing or out of date, one over disks of different
sizes, one with LVM on it as a NAS has, three made of other sets, and three
RAID 6 sets laid out as RAID 5 with one more disk. Strata is given the disks in no
particular order, and what it works out from them, the sets it puts together
and the files on them are compared with what mdadm says and Linux read. Each
disk of a mirror is also read by itself, and the sets are looked for again on
the disks without their partition tables. The results are in
[CROSSCHECK-MD-RESULTS.md](CROSSCHECK-MD-RESULTS.md).

`tests/crosscheck_ctrl.py` does the same for the records hardware controllers
write, DDF and Intel's, which mdadm can write too. Every set is also put
together with each of its disks missing in turn. The records are mdadm's: no
disk that a controller itself wrote has been checked. The marks of other
makers are those util-linux knows them by, and have been checked on built
disks only. The results are in
[CROSSCHECK-CTRL-RESULTS.md](CROSSCHECK-CTRL-RESULTS.md).

## Android super partitions

`tests/crosscheck_super.py` compares the logical partitions Strata finds in the
"super" partition of Google's Android emulator images with those 7-Zip finds:
their names, sizes and the SHA-256 of all their bytes. The results are in
[CROSSCHECK-SUPER-RESULTS.md](CROSSCHECK-SUPER-RESULTS.md).
A partition with EROFS is also compared, file by file, with what `fsck.erofs`
unpacks from it.

`tests/crosscheck_erofs.py` has mkfs.erofs make volumes of one folder in every
form it knows, compressed and not, and compares what Strata reads from each with
what Linux's own driver reads in a virtual machine:
[CROSSCHECK-EROFS-RESULTS.md](CROSSCHECK-EROFS-RESULTS.md).

## macOS volumes

`tests/crosscheck_macos.py` runs on a Mac. macOS makes disk images with APFS
volumes, three of them in one container, and HFS+ volumes, with and without
case-sensitive names, and writes files of every shape to them: cloned,
exchanged with another, with holes, in many pieces, compressed, hard-linked,
with extended attributes and resource forks, with odd names and times. Each
image is attached again read-only; what macOS lists and reads is compared with
what Strata reads from the same bytes. Disks are also
copied while macOS writes to them. macOS then mounts each copy, which replays
its journal, and what it lists is compared with what Strata reads from the copy
as it was. Files are also deleted on each before it
is detached; Strata has to list each with its name and folder, and give its
content or say that its place is in use again. The results are in
[CROSSCHECK-MACOS-RESULTS.md](CROSSCHECK-MACOS-RESULTS.md).

## Snapshots of virtual machines

`tests/crosscheck_chains.py` has QEMU and VirtualBox make chains of virtual
disks, each holding only what changed from the one before, and write to them:
QCOW2 over every format QEMU has, VMDK in one file, split and compressed, VDI
and VHD, whole and with zeroed ranges. Each disk of each chain is read whole by
the program that made it and by Strata, which has to find the parents itself.
Snapshots kept inside a QCOW2 are compared with a copy that `qemu-img` has put
back to each of them, and the list of them with the one QEMU gives.
The ways a QCOW2 can store its clusters are compared too, each alone and under
a second disk of its kind: with subclusters, compressed with Zstandard, in a
data file of their own, and encrypted with LUKS or as QEMU did before.
Snapshots as ESX writes them are built by the test and read by QEMU. The
differencing VHDX and VHD disks among the test data of dfVFS, which Windows
made, are compared with libvhdi, dissect.hypervisor and VirtualBox. libvhdi
gives zeros for one sector of one of these that the disk leaves to its parent;
VirtualBox and Strata give the parent's bytes.

VHDX disks whose newest changes are only in their log, one of them from QEMU's
own tests, are read as they are and compared with a copy that `qemu-img check`
repaired. The results are in
[CROSSCHECK-CHAINS-RESULTS.md](CROSSCHECK-CHAINS-RESULTS.md).

`tests/crosscheck_knownvhdx.py` compares with Windows itself: a disk with two
differencing disks, and five copies of a disk taken while it was written to,
all made by Windows 11 (`tests/knownstate/vhdx.ps1`). Every MiB of each is what
Windows read. Without the log, 12 to 18 MiB of each copy would not be.

## Disk images of Apple and Android

`tests/crosscheck_apple.py` runs in two places. On a Mac, hdiutil and diskutil make
sparse images, sparse bundles and ASIF images, macOS writes to places all over them, and hdiutil
converts a volume to each kind of DMG it can make, one of them also split over
several files. macOS then attaches every image and reads the whole disk, which
has to be what Strata reads; the checksums stored in a DMG have to match as
well. Five kinds are made encrypted too, with AES-128 and with AES-256, and
must open with their password and with no other. In the bands of an encrypted
sparse bundle, sectors that were never written show as noise, and macOS reads the
same bytes there. On Linux, Android sparse images made by img2simg, and ones the test
builds and simg2img reads, are compared in the same way. Images that simg2simg
split are compared with what simg2img makes of all the parts, and of all but
one. Two images made on
a Mac, among the test data of dfVFS, are compared with libmodi. The results are
in [CROSSCHECK-APPLE-RESULTS.md](CROSSCHECK-APPLE-RESULTS.md).

## Disc images

`tests/crosscheck_iso.py` writes disc images with genisoimage and xorriso:
plain, Joliet and Rock Ridge names, files hidden from one of the trees, two
sessions on a CD and in a file that was added to, compressed files, and one
that also starts from a USB stick. Linux mounts every tree of each in a virtual
machine, and Strata's names, times, owners, modes and contents are compared
with what it read, and what Strata lists as only in another tree with what
Linux finds there. The results are in
[CROSSCHECK-ISO-RESULTS.md](CROSSCHECK-ISO-RESULTS.md).

`tests/crosscheck_udf.py` does the same for UDF: Linux's own driver writes,
changes and deletes files on volumes that mkudffs formatted for each kind of
medium, and reads a DVD image that genisoimage wrote. The results are in
[CROSSCHECK-UDF-RESULTS.md](CROSSCHECK-UDF-RESULTS.md). Discs written
once, in six parts, are built by the test; Linux reads each earlier state of them
as well, by being told where the disc ended then.

`tests/crosscheck_knownudf.py` compares two volumes that Windows 11 made, of
UDF 2.01 and 2.50, with what Windows read from them: names, times, contents,
named streams, places on the disk, and what two deleted files held.

## Windows dynamic disks

`tests/crosscheck_ldm.py` takes 19 disks that Windows Server 2003 R2 and 2008
R2 made, from the tests of libldm: two groups with simple, spanned, striped,
mirrored and RAID 5 volumes. A distribution's kernel is booted in QEMU, where
libldm puts the volumes together and Linux writes down the digest of each and
of the files on it. Strata's reading is compared with that, with all the disks,
with each one missing in turn, and with each one alone. The results are in
[CROSSCHECK-LDM-RESULTS.md](CROSSCHECK-LDM-RESULTS.md).

`tests/crosscheck_knownstorage.py` does the same with two sets of four disks that
Windows 11 (build 26300) made, one with MBR and one with GPT disks: a simple
volume, one extended on its own disk, a spanned, a striped and a mirrored one.
Here the reference is Windows itself, which read every volume and file. The bytes of
all ten volumes and all their files agree, with the disks given in any order, and
with each one missing for the volumes that can do without it. The *Known-state
dynamic disks and NTFS log* workflow runs it. System disks that are dynamic have
not been checked.

## Btrfs over several disks

`tests/crosscheck_btrfs.py` boots a distribution's kernel in QEMU, where Linux
makes eight Btrfs volumes on 25 disks: striped, mirrored, RAID 10, 5 and 6,
compressed, one with a disk added later, and a mirror that went on without one
of its disks. The machine writes down the digest of every file as it reads it.
Strata reads the same disks: all of them, with every choice of missing disks
that the volume can do without, and with one more missing, where each file has
to be right or be refused. The places it gives for each file are read from the
images and have to hold the file. The results are in
[CROSSCHECK-BTRFS-RESULTS.md](CROSSCHECK-BTRFS-RESULTS.md).

## Linux LVM

`tests/crosscheck_lvm.py` boots a distribution's kernel in QEMU with empty
disks. Linux's own LVM makes volumes of each kind on them, snapshots and thin
volumes among them, inside LUKS too, and the machine writes down the digest of
every volume and file as it reads them, and where each volume lies. Strata's reading of the disks is then compared with
that: contents, files, the position on the disk given for each file, that every
byte of the disk is listed once, and that a volume it cannot read is named with
the reason. A volume group and a Btrfs volume, each over two disks that are
encrypted by themselves, are compared the same way. The results are in
[CROSSCHECK-LVM-RESULTS.md](CROSSCHECK-LVM-RESULTS.md).

`tests/crosscheck_lvmraid.py` does the same for LVM's own RAID, in every layout
it makes, and for volumes with a cache in front of them. Among them are volumes
whose layout was changed, a mirror that had only begun to be copied, volumes one
of whose disks failed while they were written to, and thin volumes in a pool on
RAID and over a volume outside their pool. The machine is switched off with
nearly all of them open. Strata then reads each group with all of its disks, and
again without each one and each two of them: a volume must read the same, or be
named with the reason. The results are in
[CROSSCHECK-LVMRAID-RESULTS.md](CROSSCHECK-LVMRAID-RESULTS.md).

## The timeline

`tests/crosscheck_timeline.py` starts Strata as an examiner does, builds the
timeline of each NTFS volume and reads it page by page through the server. Every time
of every file, from `$STANDARD_INFORMATION` and from `$FILE_NAME`, must be the one in
The Sleuth Kit's `fls -m`, to the second. That gives a file with several names (hard
links) one name's `$FILE_NAME` times under all of them, so those are compared with
what Dissect and `istat` read for each name. The *Cross-check (public images)*
workflow runs it. By hand it was run on the M57 "Terry" disk of 2009-12-11 (Windows
Vista): 739,228 times agree, for 22,204 names that are hard links too, and none
differ. The first run found that Strata itself gave one name's times to all.

## Deleted files

`tests/crosscheck.py` compares the files that are there.
`tests/crosscheck_deleted.py` compares the deleted ones with The Sleuth Kit's
`fls`. On NTFS that means the same names, in the same folder or in `$OrphanFiles` when their folder
is gone, with the same size. Names of deleted files that The Sleuth Kit finds in
the unused parts of folders' indexes must be listed too. The *Cross-check (public images)* workflow runs it.
By hand it was run on a real Windows Vista disk as well (the M57 "Terry" image of
2009-12-11 from Digital Corpora): 16,265 deleted files agree, 5,865 of them in
`$OrphanFiles`, and none differ. In the folders' indexes there The Sleuth Kit
finds 4,479 names, of which 2,989 are of files that are listed anyway; Strata
lists the other 1,490 as well, and 974 more, most
of them from the ends of folders' own file records. On the M57 "Jean" image (Windows
XP) all 1,973 are listed, and 660 more.

On FAT, exFAT and ext every deleted name that The Sleuth Kit finds in a folder
must be listed there. On the published images 334 names agree and none differ;
263 of them are on an ext3 volume of a live Linux system.

Folders that no other folder names any more are found on FAT and exFAT by going
through the free clusters, as The Sleuth Kit does for its `$OrphanFiles`.
`tests/crosscheck_lostfolders.py` makes six FAT volumes with mkfs.vfat and
mtools, deletes everything or formats them again, and compares. All 5,113 names
The Sleuth Kit finds are listed with the same size. On the three that were
formatted again all 2,691 files written before are there with their contents,
2,673 with their full name and 18 with a part of it or the short name, because
the name was cut in two by the end of a cluster. On the published exFAT image 19
of The Sleuth Kit's 20 are listed; the other is a record without a name or a
size.

Not listed: single entries in a cluster that does not start as a folder does
(one on a published FAT16 image).

On ext every inode that The Sleuth Kit puts in `$OrphanFiles` must be listed as
deleted. On the ext3 volume all 23 are. Seven of them are in their folder with
their name, which the journal still has, and 16 in Strata's `$OrphanFiles`, with
four more that The Sleuth Kit does not list. By hand, 60 files and a folder were
cut from their folders on an ext3 and an ext4 volume with `debugfs`, and those 61
were found on both.

## The log of NTFS volumes

`tests/crosscheck_ntfslog.py` compares the records Strata reads in `$LogFile` with
those that `ntfsrecover` of NTFS-3G lists: length, kind, transaction, previous
LSN, operations and target. It also compares whether a volume was closed
cleanly with what `ntfs-3g.probe` says. The *Cross-check (public images)*
workflow runs it. By hand it was run on the M57 "Terry" image (Windows Vista):
443,845 records agree and none differ, and 56 that Strata lists besides are what is
left where the log starts over. On nine volumes of Windows 11, five of them
copied while Windows was writing to them, all records that `ntfsrecover` lists
agree too; it does not get through all of those logs, so there it checks only a
part. In one of them it takes two places in the middle of old records for
records, and says itself that they are bad.

The same script makes the changes in each log the way Strata does when a volume
was not closed cleanly, from the first record that the log has from its beginning on,
and compares the result with what Windows wrote to the disk itself. On
the M57 "Terry" image 1,181 file records and index blocks come out as they are on the
disk, and on the recovered Windows 11 volume below 399. None differ, and every
change fits. Another 34 differ only in the content of small files, which the
log does not always have. 22 are in another state on the disk and cannot be compared.

By hand, volumes that were not closed cleanly were recovered with `ntfsrecover` and
compared with Strata's replay: five Windows 11 volumes copied in use, the one whose
power was cut, and a Windows XP disk of the M57 scenario
(`jo-2009-11-20-oldComputer.E01`), the only one of 79 public disk images looked at that was
not closed cleanly. The two agree but for what is not in use, the copy of
the first file records, the sequence number of a file record that is given up, one
unfinished change that Strata undoes and `ntfsrecover` leaves, and one file that
`ntfsrecover` makes empty and Windows does not.

`tests/crosscheck_knownstorage.py` takes a Windows 11 volume whose power was cut
while files were being made, renamed, moved and deleted, and a copy of it after
Windows had recovered it. All 1,388 names of the changes that Windows recovered are in
the log as Strata reads it, and only the first of the two is said not to have been
closed cleanly. With the log replayed, all 325 files are there with the content
that Windows recovers; without it 60 were not listed and 14 were different. The file
records and index blocks that the replay changes are as Windows left them, except for
the times in one folder entry; 95 that Windows had changed again by the time the
copy was made are not compared.

## NTFS volumes that must add up

`tests/crosscheck_consistency.py` needs no other reader. NTFS keeps the same facts in
more than one place, and it checks that they agree as Strata reads them: the clusters
of all files with `$Bitmap`, and the names and sequence numbers in the folders with
those in the files' own records. The *Cross-check (public images)* workflow runs it on
the NTFS volumes there, and all of it adds up.

By hand it was run on the Windows 10 disk of the "Narcos-2" scenario (Digital Corpora),
which nobody had looked at with Strata before and which was not closed cleanly. As the
disk is, 6,463 clusters and 342 names do not add up. With the 21,687 changes that Strata
takes from the log, all 4,021,722 used clusters and all 301,548 names do. Linux's own
driver (`ntfs3`, 6.8) recovered a copy of the same volume: the same clusters are in use,
and 375 of 393 index blocks are the same. In the other 18 it keeps entries that
do not belong there, 14 of them of files that do not have that name.
On the disk of the "Narcos-3" scenario it is the same: 9,250 changes, after which 212,274
names and 3,105,162 clusters add up. On a used 500 GB laptop disk (the "Owl" scenario),
all 611,366 names and 15,905,422 clusters add up, and so does the older of its two
shadow copies. In the newer one a file that was being deleted is half gone (2 names,
78 clusters); libvshadow reads the same bytes there.

On the recovered volumes of both Narcos disks libfsntfs reads the names and the content
as Strata does, but for three small files that it cannot decompress.

On the Owl disk the first comparison of the volumes with libfsntfs, libfsfat and The
Sleuth Kit showed a fault: on both FAT32 partitions files were listed under a deleted
folder whose place on the disk a new folder had taken, and not where they are (412 of
416 files on one, 106 of 296 on the other). With that corrected both agree. On NTFS
libfsntfs gives other content for 1 file and none for 1 of 383,046 entries, and The
Sleuth Kit gives zeros for 57,588 files that Windows stores compressed (Compact OS).

## Whole operating system disks

`tests/crosscheck_osimages.py` compares every file on disks that
distributions publish for virtual machines (Rocky Linux with XFS, Fedora and
openSUSE with Btrfs, FreeBSD with ZFS and with UFS, NetBSD and OpenBSD with
UFS) and on a Windows Server installation
disc (UDF) with what Linux's own drivers give: names, types, sizes,
permissions, owners, times, links, extended attributes and the SHA-256 of all
content. For ZFS that is OpenZFS, the same code that wrote the volume on
FreeBSD. XFS and Btrfs are compared with Dissect too. The Operating system
disks workflow runs it.

## Screens, exports and the report

The comparisons above are of what the readers give. `tests/crosscheck_screens.py` is about
the way from there to the examiner. Linux's own `mkfs.ext4` makes two disks from folders
whose content is known, with the same names and different content in each, and a file is
deleted from both. A browser opens them together in the real interface, works through the
screens, exports files and bytes and writes the report. What is on the page and in the
saved files is then compared with the source folders: names, dates and time zones, bytes,
hashes, databases, mail, event logs, which exhibit each result is of, and whether a list
that is cut says so. The What is on screen workflow runs it on each change.

## UFS

`tests/crosscheck_ufs.py` boots FreeBSD in QEMU, which makes UFS1 and UFS2
volumes on a whole disk, in GPT and in a BSD partition table inside a slice.
FreeBSD writes down names, types, sizes, permissions, owners, links, flags,
times, extended attributes and the SHA-256 of all content, of the volumes and
of what they held when each snapshot was taken, and Strata has to give the
same. Volumes of both byte orders, made by `makefs`, are compared with the
folder they were made from. Results:
[`CROSSCHECK-UFS-RESULTS.md`](CROSSCHECK-UFS-RESULTS.md).

`tests/crosscheck_wapbl.py` does the same with NetBSD and its journal. NetBSD
makes the volumes and changes them, and the machine is switched off at once, so
the last changes are in the journal alone. NetBSD is then started again, mounts
the disks as they were left and says what is on them. Strata reads the disks as
they were left. Results:
[`CROSSCHECK-WAPBL-RESULTS.md`](CROSSCHECK-WAPBL-RESULTS.md).

## Damaged volumes

A volume that is damaged has to say so, on the volume and on the files it can
tell are affected. How that was measured, before and after, is in
[CROSSCHECK-DAMAGE-RESULTS.md](CROSSCHECK-DAMAGE-RESULTS.md).

## Not yet covered

For some things there is little or nothing else to compare with:

- ZFS volumes are compared with OpenZFS, which is also what writes them. No
  forensic tool here reads ZFS, so deleted files found on it are checked only
  against a machine of known content.
- XFS and Btrfs volumes are compared with Linux's own drivers and with
  Dissect. Deleted files and older versions on Btrfs are checked only against
  machines of known content.
- Network connections of Windows 11 24H2 and later are compared with
  MemProcFS only; Volatility 3 has no layout for them yet.
- What was read out of a compressed memory store is compared with MemProcFS
  only.

FileVault is compared on one public volume of each kind (dfVFS's) plus
synthetic ones; a FileVault system volume whose key material sits on the
Recovery HD, and Core Storage over several disks (Fusion Drive), have no
public image. LUKS with ciphers other than AES has no public test image
here. Windows 11's search index has been compared only with a
machine of known content. Six mail stores are compared,
the largest 16 MB; none is a multi-gigabyte mailbox.
APFS is compared with libfsapfs only, exFAT with The Sleuth Kit only. The
synthetic ext4 and APFS fixtures are refused by some references (see their
baseline entries); the public images cover those filesystems instead.

## Memory images

`tests/crosscheck_memory.py` compares Strata's memory image readers (raw,
Windows crash dumps, LiME) with Volatility 3's physical layers: the runs of
physical memory each places, a SHA-256 of every captured byte in address
order, and the bytes either side of every run boundary. It uses six public
images (Volatility's test data and three Digital Corpora captures), images
derived from them, and damaged copies. The tool that captured one of them left
out the addresses of devices without a word: Volatility gets a copy with zeros
there, and Strata has to find that range by itself. It then compares Windows
identification (page table base, the exact kernel build and where it is
loaded) with Volatility's own automagic, and translates thousands of virtual
addresses through both, on the public images and on page tables built entry
by entry for x64, PAE and 32-bit paging. It needs `STRATA_VOL_PYTHON` naming a
Python with `volatility3`. Results:
[`CROSSCHECK-MEMORY-RESULTS.md`](CROSSCHECK-MEMORY-RESULTS.md).

`tests/crosscheck_dumps.py` compares seven public Windows kernel dumps, of
kinds Volatility does not read among them, page by page with kdmp-parser.
Results: [`CROSSCHECK-DUMPS-RESULTS.md`](CROSSCHECK-DUMPS-RESULTS.md).

`tests/crosscheck_modules.py` also compares command lines and environments.
One that only one tool could read is explained rather than counted, as the
two do not reach the same pages. The exception is one Strata had in memory
and refused as "other data" while Volatility read it: that is a difference
and fails the run. Before this rule the check passed over 0.15.0 refusing
nearly every Windows XP command line.

`tests/kernel_table.py` builds the Windows kernel structure table
(`engine/kernels/`) from Microsoft's public symbols and compares every
structure, field offset, size and bit position, and every public symbol's
address, in each kernel PDB with Volatility 3's `pdbconv`. The Kernel
symbols workflow runs it (Microsoft's symbol storage is not reachable from
every network), writes the table on branches and checks on main that it
regenerates byte for byte. Results:
[`KERNEL-TABLE-RESULTS.md`](KERNEL-TABLE-RESULTS.md).

Samples of known content are compared with other tools as well as with what the
machine reported:

- The Debian 13 image (`tests/crosscheck_knownlinuxmem.py`) with Volatility 3:
  processes found in its three ways, their owners, start times, command lines
  and environments, modules, open files and sockets. Its symbols are made from
  the type information the kernel carries (`tests/btf2isf.py`), as Volatility
  has none for it.
- The Windows 11 image (`tests/crosscheck_knownmemory.py`) with Volatility 3,
  by the same comparisons as the public images.
- The Windows 11 image's processes, handles, DLLs, memory regions, network
  connections and compressed memory with MemProcFS, and the Windows 11
  hibernation file, every page of it, with LeechCore
  (`tests/crosscheck_memprocfs.py`).

- The Windows 11 event logs, prefetch files, shortcuts, jump lists, ShimCache,
  Amcache and registry hives with the parsers and the tools that read the public
  artefact files above (`tests/crosscheck_knowntools.py`).

The Windows samples are not public, so only numbers appear in the logs of the
Known-state Windows 11 memory and Known-state Windows records workflows.

## Image hash verification and evidence integrity

`tests/crosscheck_hashverify.py` compares Strata's image verification with
libewf's `ewfverify` (and `md5sum`/`sha1sum` for raw sets) on good images
and on about 130 deliberately damaged ones: flipped chunk bytes, damaged
section and table checksums, a zeroed or cut-off stored hash, missing,
duplicated, renamed and renumbered segments. It needs `ewf-tools`; point
`STRATA_EWFTOOLS_DIR` at a recent libewf build to include Ex01. Results:
[`CROSSCHECK-HASHVERIFY-RESULTS.md`](CROSSCHECK-HASHVERIFY-RESULTS.md).

`tests/test_evidence_readonly.py` runs in the ordinary test suite. It
builds every supported evidence type, drives the application over each
(open, walk, read, verify, hash, carve, unlock, export, close, reopen) and
checks that no call opened evidence for writing and that every evidence
file and folder is byte-identical afterwards, with the same timestamps and
permissions. `tests/test_evidence_write_guard.py` checks that exports,
manifests, reports and case folders are refused when aimed at evidence.

