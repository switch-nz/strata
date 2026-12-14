# Cross-checking Strata against other readers

`tests/crosscheck.py` reads the same image with Strata and with independent
readers and reports every place they disagree. It exists because passing
Strata's own tests shows that Strata reads what Strata's authors expected, not
that it reads what other tools read. A disagreement is a lead, not a verdict:
either reader may be the one that is wrong.

## What is compared

Layer by layer, each side given the same input:

| Layer | Strata | Reference |
|---|---|---|
| Disk container (EWF, VHD, QCOW2, VMDK, VDI, DMG) | the engine's reader | libewf, libvhdi, libqcow, libvmdk, qemu-img |
| Partition table (GPT, MBR) | `volume.scan` | libvsgpt, libvsmbr, The Sleuth Kit |
| Filesystem tree (NTFS, FAT, exFAT, ext, HFS+, APFS) | the walker search and hashing share | libfsntfs, libfsfat, libfsext, libfshfs, libfsapfs, The Sleuth Kit (all but APFS) |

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
    python3 tests/crosscheck.py --strict           also fail on stale baseline entries

The exit status is 1 when a difference is not in the baseline. CI runs the
synthetic corpus on every change to the engine
(`.github/workflows/crosscheck.yml`); the public images are run by hand
(`.github/workflows/crosscheck-public.yml`).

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

These images are public, so their names are shown, and the differences
understood on them are kept, with reasons, in
`tests/crosscheck_public_baseline.json`. The latest results are written up
in [`CROSSCHECK-RESULTS.md`](CROSSCHECK-RESULTS.md).

## Real images

`--images` runs the same comparison over images you supply. File and folder
names are evidence, so for these they are replaced in everything printed and
saved by short stable tokens (`--names` turns that off); nothing about a real
image is written to the baseline, which refuses entries for anything but
synthetic cases; and results are saved to `crosscheck-out/`, which git
ignores. Review what you share from a real image before sharing it.

## Not yet covered

Encryption (BitLocker, LUKS, FileVault), artefact parsers (event logs,
registry, mail, shortcuts, prefetch) and AFF4 have no reference wired in.
APFS is compared with libfsapfs only, exFAT with The Sleuth Kit only. The
synthetic ext4 and APFS fixtures are refused by some references (see their
baseline entries); the public images cover those filesystems instead.
