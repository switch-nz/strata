# Strata

Strata is an offline tool for examining forensic images of disks, memory and
discs. It runs on Windows, macOS and Linux, needs only Python, and makes no
outside network connections. Evidence is opened read-only, and the examiner's
actions are written to an audit log that shows tampering.

[Running it](#running-it) · [What it reads](#what-it-reads) ·
[What it does](#what-it-does) · [Limits](#limits) ·
[Validation](#status-and-validation)

![A Windows disk open in Strata: folders on the left, the files on a user's desktop with deleted ones listed below them, and the bytes of the selected file](docs/screenshots/sources.png)

<sub>Evidence: [Data Leakage Case](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html), NIST CFReDS. PC image (`pc.E01`), Sources tab, `/Users/informant/Desktop`.</sub>

## Running it

You need Python 3.8 or later. There is nothing to install: download or clone
this repository, then run this in its folder:

```bash
python3 run.py
```

Open http://127.0.0.1:8722 in a browser and add your evidence there, or name it
when you start:

```bash
python3 run.py image.E01 --examiner "A. Examiner"
```

| Option | Default | What it does |
|---|---|---|
| `image` | none | evidence to open at start |
| `--examiner` | `$STRATA_EXAMINER` | name recorded against every action |
| `--browser` | off | open a browser once Strata is running |
| `--port` | `8722` | port to serve on |
| `--host` | `127.0.0.1` | any other address serves Strata to your network, over plain HTTP. Anyone with the access link it prints can control the session, so use this only on a network you trust |
| `--no-token` | off | with `--host`, needs no access link: anyone who can reach the port can control the session |
| `--read-only` | off | refuse exports and reports for this run |
| `--plugins` | off | allow [plugins](docs/PLUGINS.md) you have approved to run |

Two environment variables are also read. `STRATA_TOKEN` keeps one access token
across restarts; a script sends it as an `X-Strata-Token` header.
`STRATA_CONFIG_DIR` changes where preferences are kept, which is normally beside
the application and never in a case.

**Optional speed-up.** Each [release](https://github.com/switch-nz/strata/releases)
has a `strata-native-<version>.zip`. Extract it into the Strata folder to make
decryption, hashing and some other slow work faster. Nothing else changes.
[What it speeds up](docs/CAPABILITIES.md#the-native-module).

## What it reads

| | |
|---|---|
| **Disk images** | E01, Ex01, L01, AD1, AFF4, raw and split raw, VMDK, VHD, VHDX, VDI, QCOW2, DMG, and Apple and Android sparse images |
| **Several disks as one** | RAID, LVM, Windows dynamic disks, and Btrfs and ZFS pools |
| **Filesystems** | NTFS, FAT, exFAT, ext2/3/4, XFS, Btrfs, ZFS, UFS, EROFS, APFS, HFS, HFS+, ISO 9660 and UDF |
| **Encrypted volumes** | BitLocker, LUKS, FileVault 2 and encrypted ZFS, with the password or key |
| **Memory** | raw captures, Windows crash dumps, LiME and AFF4, from Windows and Linux |
| **Files and folders** | a folder, a zip or a single file, opened as evidence |

Each of these has limits, such as versions or variants that are refused.
[Capabilities](docs/CAPABILITIES.md) lists them for every format, and says how
deleted files are found on each filesystem.

## What it does

**Triage** lists what people and programs did: browsing, files opened, programs
run, sign-ins, mail, messages, event logs and more, from Windows, macOS and
Linux. Each row names the file it came from, and rows can be picked for the
report. [Everything it lists](docs/CAPABILITIES.md#analysis).

![Chrome history listed under Triage, each visit with its time and the file it was read from](docs/screenshots/browsing.png)

<sub>Evidence: [Data Leakage Case](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html), NIST CFReDS. PC image (`pc.E01`), Triage tab, Browsing, partition 2.</sub>

**Timeline** puts a volume's file times, and the times in the Triage lists
already read, on one graph you can zoom and filter.

![The timeline of one user's files over four days, with a graph of activity above the list of events](docs/screenshots/timeline.png)

<sub>Evidence: [Data Leakage Case](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html), NIST CFReDS. PC image (`pc.E01`), Timeline tab, partition 2, filtered to `/Users/informant/`, 22 to 25 March 2015.</sub>

**Carving** finds files by their content where no name is left, and says how the
length of each was decided and whether its content was checked.

![Files found by content on a formatted USB stick, with the bytes of the selected one](docs/screenshots/carving.png)

<sub>Evidence: [Data Leakage Case](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html), NIST CFReDS. USB stick (`rm#2.E01`), Carved tab, partition 1, unallocated space only.</sub>

It also has:

- **Search** of file contents, names or raw data, by text or regular expression.
  It reports what it could not search.
- **Hex view** with a colour-coded map beside it,
  [the core sample](docs/CAPABILITIES.md#the-core-sample), that shows where data
  is empty, text, compressed or possibly encrypted.
- **Registry** reading, with pending changes applied and deleted keys recovered.
- **Hashing** with MD5, SHA-1 and SHA-256, and matching against hash sets.
- **Safe preview** of pictures, text and documents. Scripts and active content
  are never run.
- **Cases** that hold several pieces of evidence, with marks, tags, notes,
  exports with a hash for each file, and an HTML report.
- **Plugins** for formats Strata does not read (experimental). See
  [Plugins](docs/PLUGINS.md).

## Limits

The ones most likely to matter:

- Not read: Lx01 images, Internet Explorer history, Fusion Drives, and disks
  encrypted by the T2 chip or Apple silicon.
- The NTFS log (`$LogFile`) is shown as recorded. Strata does not work out from
  it what happened.
- Files in pieces can be rejoined only in some cases, mostly where the format
  has checksums to confirm the result.
- Memory from Linux kernels without type information (most from before 2020) is
  identified but not read further. macOS memory is not analysed.
- The audit log is not signed. It shows changes, but not if someone recalculates
  every later entry.

More detail is in [Capabilities](docs/CAPABILITIES.md), the
[roadmap](docs/ROADMAP.md) and the known limits in each release's
[validation pack](docs/validation/README.md).

## Status and validation

Strata is at an early stage, so expect rough edges and changes. Its results are
not guaranteed, and it has not been independently validated. **Check anything
that matters with another tool before you rely on it.**

Each release is compared with other widely used open-source tools on public test
images. The [validation pack](docs/validation/README.md) for each release lists
what was checked, the test data, the results, the known limits, and how to
repeat the checks yourself.

## Contributing, security and licence

- Pull requests are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) first.
- Report vulnerabilities privately, as [`SECURITY.md`](SECURITY.md) explains,
  not in a public issue.
- MIT licence, see [`LICENSE`](LICENSE). The name "Strata" is not licensed with
  the source.
