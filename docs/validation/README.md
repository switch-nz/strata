# Examiner validation packs

A forensic tool should be validated by the people who rely on it, for the
way they use it. These packs are meant to make that easier for Strata: for
each release, one page that says what was checked, against which other
tools and which public test data (with hashes), what came out, what is not
covered, and how to repeat every check yourself.

They are a record of **cross-checking**, not of validation or
certification. Strata is compared with other widely used open-source
readers on published test images, and every difference is either fixed or
explained. Agreement between tools is evidence that they read the data the
same way, not proof that any of them is right: tools can share a mistake.
Nobody independent of the project has reviewed these results. Use the pack
as an input to your own validation, and repeat the parts that matter to
your casework on your own systems.

| Release | Pack | Test data and hashes |
|---|---|---|
| 0.28.1 (2027-01-02) | [0.28.1.md](0.28.1.md) | [0.28.1-test-data.md](0.28.1-test-data.md) |
| 0.28.0 (2027-01-01) | [0.28.0.md](0.28.0.md) | [0.28.0-test-data.md](0.28.0-test-data.md) |
| 0.27.3 (2027-01-01) | [0.27.3.md](0.27.3.md) | [0.27.3-test-data.md](0.27.3-test-data.md) |
| 0.27.2 (2026-12-31) | [0.27.2.md](0.27.2.md) | [0.27.2-test-data.md](0.27.2-test-data.md) |
| 0.27.1 (2026-12-30) | [0.27.1.md](0.27.1.md) | [0.27.1-test-data.md](0.27.1-test-data.md) |
| 0.27.0 (2026-12-28) | [0.27.0.md](0.27.0.md) | [0.27.0-test-data.md](0.27.0-test-data.md) |
| 0.26.1 (2026-12-28) | [0.26.1.md](0.26.1.md) | [0.26.1-test-data.md](0.26.1-test-data.md) |
| 0.26.0 (2026-12-28) | [0.26.0.md](0.26.0.md) | [0.26.0-test-data.md](0.26.0-test-data.md) |
| 0.25.0 (2026-12-27) | [0.25.0.md](0.25.0.md) | [0.25.0-test-data.md](0.25.0-test-data.md) |
| 0.24.0 (2026-12-27) | [0.24.0.md](0.24.0.md) | [0.24.0-test-data.md](0.24.0-test-data.md) |
| 0.23.0 (2026-12-26) | [0.23.0.md](0.23.0.md) | [0.23.0-test-data.md](0.23.0-test-data.md) |
| 0.22.0 (2026-12-26) | [0.22.0.md](0.22.0.md) | [0.22.0-test-data.md](0.22.0-test-data.md) |
| 0.21.0 (2026-12-26) | [0.21.0.md](0.21.0.md) | [0.21.0-test-data.md](0.21.0-test-data.md) |
| 0.20.0 (2026-12-25) | [0.20.0.md](0.20.0.md) | [0.20.0-test-data.md](0.20.0-test-data.md) |
| 0.19.0 (2026-12-25) | [0.19.0.md](0.19.0.md) | [0.19.0-test-data.md](0.19.0-test-data.md) |
| 0.18.0 (2026-12-25) | [0.18.0.md](0.18.0.md) | [0.18.0-test-data.md](0.18.0-test-data.md) |
| 0.17.0 (2026-12-24) | [0.17.0.md](0.17.0.md) | [0.17.0-test-data.md](0.17.0-test-data.md) |
| 0.16.1 (2026-12-24) | [0.16.1.md](0.16.1.md) | [0.16.1-test-data.md](0.16.1-test-data.md) |
| 0.16.0 (2026-12-24) | [0.16.0.md](0.16.0.md) | [0.16.0-test-data.md](0.16.0-test-data.md) |
| 0.15.2 (2026-12-24) | [0.15.2.md](0.15.2.md) | [0.15.2-test-data.md](0.15.2-test-data.md) |
| 0.15.1 (2026-12-23), also covers 0.15.0 | [0.15.1.md](0.15.1.md) | [0.15.1-test-data.md](0.15.1-test-data.md) |
| 0.14.2 (2026-12-23) | [0.14.2.md](0.14.2.md) | [0.14.2-test-data.md](0.14.2-test-data.md) |
| 0.14.1 (2026-12-23) | [0.14.1.md](0.14.1.md) | [0.14.1-test-data.md](0.14.1-test-data.md) |
| 0.14.0 (2026-12-21) | [0.14.0.md](0.14.0.md) | [0.14.0-test-data.md](0.14.0-test-data.md) |
| 0.13.1 (2026-12-19) | [0.13.1.md](0.13.1.md) | [0.13.1-test-data.md](0.13.1-test-data.md) |
| 0.13.0 (2026-12-17) | [0.13.0.md](0.13.0.md) | [0.13.0-test-data.md](0.13.0-test-data.md) |
| 0.12.0 (2026-12-16) | [0.12.0.md](0.12.0.md) | [0.12.0-test-data.md](0.12.0-test-data.md) |
| 0.11.0 (2026-12-16) | [0.11.0.md](0.11.0.md) | [0.11.0-test-data.md](0.11.0-test-data.md) |
| 0.10.0 (2026-12-15) | [0.10.0.md](0.10.0.md) | [0.10.0-test-data.md](0.10.0-test-data.md) |

## Using a pack in your own validation

1. **Check you have the release the pack describes.** The pack names the
   release tag and commit. Release downloads come with a `.sha256` file for
   the native sidecar; the source is the tagged commit on GitHub.
2. **Read the known limits first.** If your casework depends on something
   listed there (for example FileVault, or carving fragmented JPEGs), the
   cross-checks give you no assurance for it, and you will need your own
   test data.
3. **Re-run the checks** (below) on the machine and operating system you
   use for casework. The harness downloads the same public files, refuses
   any whose sha256 differs from the one in the pack, and exits non-zero on
   any difference that is not already explained in a baseline file.
4. **Add your own images.** `--images` compares Strata with the reference
   readers on images you supply, with file names replaced by tokens in
   everything it prints or saves. A known-content image of your own (made
   on the kind of system you usually examine, with a written list of what
   you put on it) is the most useful test you can add.
5. **Keep the record:** the pack, the console output of your run, the
   versions of the reference tools you installed (`pip freeze`, and
   `photorec /version`, `foremost -V`, `scalpel -V`, `dislocker -h` for the
   programs), and the `crosscheck-out/` folder the run writes.

## Re-running the checks

You need Python 3.8 or later and a copy of the release:

    git clone https://github.com/switch-nz/strata.git
    cd strata
    git checkout v0.28.1      (or the tag of the release you use)

Strata itself uses only the standard library. The reference readers are
optional Python packages and programs; install them in a virtual
environment so they do not touch your system Python:

    python3 -m venv ~/strata-refs
    . ~/strata-refs/bin/activate
    pip install pytsk3 libewf-python libvhdi-python libqcow-python \
        libvmdk-python libvsgpt-python libvsmbr-python libfsntfs-python \
        libfsfat-python libfsext-python libfshfs-python libfsapfs-python \
        libvsapm-python machfs \
        libbde-python libluksde-python libfvde-python dissect.fve \
        libregf-python python-registry regipy dissect.regf \
        libevtx-python python-evtx dissect.eventlog \
        libscca-python liblnk-python libpff-python olefile libolecf-python
    # Debian or Ubuntu, for the container, decryption, HFS and carving references:
    sudo apt-get install qemu-utils dislocker testdisk foremost scalpel hfsutils sleuthkit

Eric Zimmerman's tools are built from source at pinned commits by
`sh tests/eztools_build.sh` (needs the .NET 10 SDK; they run on Linux
too). `python3 tests/crosscheck.py --list` shows which references it found. AFF4
needs pyaff4 in a Python 3.8 environment of its own; see
[`../CROSSCHECK.md`](../CROSSCHECK.md#public-images). The exact install
steps CI uses are in `.github/workflows/crosscheck-public.yml` and
`crosscheck-artefacts.yml`.

Then, from the repository folder:

    python3 tests/crosscheck.py --strict                 synthetic images, a few minutes
    python3 tests/crosscheck.py --public --strict        public images, about 500 MB
    python3 tests/crosscheck.py --carve --strict         carving, 5 images
    python3 tests/crosscheck.py --artefacts --strict     artefact files, about 250 MB
    python3 tests/crosscheck.py --public nps-2008-m57-jean nps-2009-domexusers
                                                         two real laptops, several GB

A run ends with a summary per image and exits 0 only if every difference
is in a baseline file with its reason. Strata derives the Argon2id keys
of six LUKS2 volumes in a few seconds each with its native sidecar
(`native/build.sh`), and in about three hours between them without it
(0.10.0 always used pure Python there); name images to run only some
(`--public 'dftt-*' 'bde-*'`).

Image hash verification (from 0.11.0) is compared with libewf's
`ewfverify` by a script of its own, which builds and damages its test
images itself; its docstring says what it needs (apt `ewf-tools`, and a
libewf build of 2022 or later for Ex01):

    python3 tests/crosscheck_hashverify.py

Memory images (from 0.13.0) are compared with Volatility 3. Install it
in a virtual environment of its own and download the public memory images
listed in the test data appendix into one folder (decompressed):

    python3 -m venv ~/strata-vol && ~/strata-vol/bin/pip install volatility3==2.28.2
    export STRATA_VOL_PYTHON=~/strata-vol/bin/python
    python3 tests/crosscheck_memory.py --images DIR      containers, page tables, kernel build

The process, module, handle, hive, region, file and network checks
(`tests/crosscheck_processes.py` and its siblings) and the kernel layout
table (`tests/kernel_table.py`) also need Microsoft's public symbol files
for each image's kernel, which they download from Microsoft's symbol
server; the exact steps are in `.github/workflows/kernel-symbols.yml`.
The page file check (from 0.13.1, `tests/crosscheck_pagefile.py`) also
needs M57 Patents Pat's memory image and disk image of 2009-12-11 from
Digital Corpora; the same workflow shows how it takes the page file off
the disk image.
The compressed store and page file entry self-check (from 0.14.0,
`tests/crosscheck_store.py`) runs in the same workflow on the public
Windows 10 image; it compares Strata with itself, not with another tool.
The known-state check (from 0.14.1, `tests/crosscheck_knownstate.py`)
compares Strata with what a Windows machine reported about itself. The
project's own capture is not published; `tests/knownstate/README.md` says
how to make one on a throwaway virtual machine. From 0.14.2 the same is
done for file systems written by Windows (`tests/crosscheck_knownfs.py`),
and for volumes and memory from a Linux machine
(`tests/crosscheck_knownlinux.py` and `tests/crosscheck_knownlinuxmem.py`,
see `tests/knownstate/LINUX.md`). After 0.15.0 it is also done for the
records Windows keeps of what was done on it
(`tests/crosscheck_knownartefacts.py`), and for scheduled tasks, SRUM and
Windows Search (`tests/crosscheck_knownrecords.py`). After 0.16.0 Chrome and
Firefox are checked in the same way (`tests/crosscheck_knownbrowsers.py`),
and after 0.16.1 BitLocker volumes (`tests/crosscheck_knownbitlocker.py`).

Strata's own unit tests, including the tests that every evidence file is
left byte-identical and that writes onto evidence are refused, run with:

    python3 -m unittest discover -s tests -p "test_*.py"
    python3 tests/smoke.py

## Making the pack for a release

1. Once the release is tagged, run the cross-checks on the tag and make
   sure they pass: `crosscheck.yml` (synthetic), `crosscheck-public.yml`
   (public images and carving), `crosscheck-artefacts.yml`,
   `kernel-symbols.yml` (memory), `crosscheck-knownfs.yml`,
   `crosscheck-knownartefacts.yml`, `crosscheck-knownbitlocker.yml` and
   `crosscheck-knownlinux.yml` (known state), `crosscheck-dumps.yml` and
   `crosscheck-linuxboot.yml` (memory), `crosscheck-lvm.yml`,
   `crosscheck-md.yml` and `crosscheck-iso.yml` (made by Linux in the run),
   `crosscheck-btrfs.yml`, `crosscheck-ldm.yml` and `crosscheck-chains.yml`,
   `crosscheck-knownudf.yml`, `crosscheck-knownshadow.yml` and
   `crosscheck-knownvhdx.yml`, `crosscheck-ufs.yml`, `crosscheck-super.yml`,
   `crosscheck-erofs.yml`, `crosscheck-knownstorage.yml`,
   `crosscheck-activity.yml`,
   `crosscheck-osimages.yml` and `crosscheck-knownmemory.yml` (against other
   tools), and `crosscheck-macos.yml` and
   `crosscheck-apple.yml` (on a Mac),
   each dispatched by hand on the release tag, and `tests/crosscheck_hashverify.py` and
   `tests/crosscheck_memory.py` run by hand.
2. Write the test data appendix from the manifests at the release commit:
   `python3 tests/validation_pack.py > docs/validation/X.Y.Z-test-data.md`.
3. Copy the previous pack to `X.Y.Z.md` and update the release, the run
   links, the reference versions (from the CI logs), the results and the
   known limits. Every number in it should come from a run of that
   release, or say which earlier run it comes from.
4. Add the release to the table above.
