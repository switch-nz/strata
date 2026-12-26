# Known-state samples

Three kinds: a memory image, a hibernated machine, and file systems.

## Memory image

`capture.ps1` puts a throwaway Windows machine into a known state, records
what Windows itself reports about that state, and captures its memory.
`tests/crosscheck_knownstate.py` then checks what Strata reads from the
memory image against that record. Unlike the cross-checks against
Volatility, the reference here is the machine.

### Making a sample (about 20 minutes, once)

1. **A throwaway virtual machine.** Windows 10 22H2 or Windows 11, x64,
   2 GB of RAM (the image is the size of the RAM). Use a fresh install
   with no personal accounts, files or browsing: the memory image holds
   everything on the machine. Leave BitLocker off. If Memory Integrity
   (Windows Security > Device security > Core isolation) is on, turn it
   off and restart, or WinPmem's driver may not load.
2. **WinPmem.** Download `winpmem_mini_x64_rc2.exe` from the releases of
   https://github.com/Velocidex/WinPmem onto the VM. Defender may flag it
   as a memory-dumping tool; allow it on this VM only.
3. **Run the script** from an elevated Windows PowerShell (not PowerShell 7):

   ```
   powershell -ExecutionPolicy Bypass -File capture.ps1 `
       -WinPmem C:\tools\winpmem_mini_x64_rc2.exe -Out C:\known
   ```

   It takes a minute or two. Notepad opens with a marker file; leave it,
   the script closes it.
4. **Hand over** `C:\known\memory.mem`, `ground-truth.json` and
   `SHA256SUMS.txt`, zipped. The most direct way for CI to reach them is
   as assets on a *draft* release of `switch-nz/strata` (drafts are only
   visible to the repository's collaborators); say where they are and
   Strata's CI will check every memory view against them.
5. `capture.ps1 -Cleanup` removes what it created, or just delete the VM.

### What the script does

See the comment at the top of `capture.ps1`. In short: a random marker
names everything it creates (files, a registry key, two helper processes
with known command lines, environment, parent and child, a held-open
file, loopback TCP and UDP sockets, a read-write-execute region with a
known pattern); Windows' own process list, modules and network table are
recorded just before and just after the WinPmem capture. Nothing is sent
anywhere.

### Notes

- A Windows build Strata has no kernel table for is added to
  `tests/kernel_table.py` (CI fetches its symbols from Microsoft).
- Network connections are read only for tcpip.sys builds in
  `engine/nettables.json`; for another build they are reported as not
  read, not counted as wrong.
- The page file of Windows 8 and later is not read yet, so pages the VM
  had moved out are reported as not in memory.

## Hibernation and page files

`capture.ps1 -Hibernate` does the same and then hibernates the machine with
the helpers still running, so its `hiberfil.sys` and `pagefile.sys` belong
to the same moment as `memory.mem`. A third helper fills 1.5 GB
(`-PagedMB`) with numbered pages and gives them up, so many are in the page
file. The comment on `Fill` in the script says what each page holds, so any
page found anywhere can be checked.

1. Turn hibernation on: `powercfg /h on`, then `powercfg /h /size 100`. In
   VirtualBox the machine has to be given it first, while it is off:
   `VBoxManage setextradata VM VBoxInternal/Devices/acpi/0/Config/PowerS4Enabled 1`.
2. For a page file with pages in it as they were, turn memory compression
   off (`Disable-MMAgent -MemoryCompression`) and restart. Left on, as
   Windows comes, they are in the page file compressed.
3. Run the script with `-Hibernate`. The machine turns itself off.
4. **Do not start it again** before taking `C:\hiberfil.sys`,
   `C:\pagefile.sys` and the script's output from its disk: Strata opens
   the virtual disk, and exports them. Resuming marks the hibernation file
   as used.
   After that, put back a copy of the disk made beforehand: ours hung when
   it resumed with other disks attached.

The samples on the draft release are listed there with their hashes.
`tests/crosscheck_knownstate.py --sample DIR --image DIR/hiberfil.sys`
checks the hibernation file of the memory-compression-off sample against
the same record, with its page files beside it (CI job "Known-state
Windows 11 hibernation file"). Hibernation files of Windows Vista and 7 are
not read.

## File systems

`filesystems.ps1` writes known files to three blank virtual disks (NTFS,
exFAT, FAT32), records what Windows reports about each through its own
calls, deletes some, and images the disks.
`tests/crosscheck_knownfs.py` compares Strata with that, and its opening
comment says what is checked. It covers alternate streams, NTFS and Compact
OS compression, sparse files, hard and symbolic links, long and Unicode
names, times, files written in several time zones, deleted files and
folders (some written over since), the change journal and the Recycle Bin.

1. Attach three blank disks to the throwaway VM: 256 MB, 160 MB, 160 MB.
2. From an elevated Windows PowerShell, with the numbers `Get-Disk` gives
   them in that order:

   ```
   powershell -ExecutionPolicy Bypass -Command "& .\filesystems.ps1 -Out C:\knownfs -Disks 1,2,3"
   ```

   It takes two to four minutes, and refuses a disk that is not blank.
3. Zip what is in the output folder. It comes to a few megabytes.

## Windows' own records (prefetch, event logs, registry, shortcuts, Edge)

`artefacts.ps1` does a fixed list of things the way a person would, by
opening windows, double-clicking and typing, and writes down what it did and
when. `collect_artefacts.py` then takes the files Windows keeps such records
in off the machine's disk. `tests/crosscheck_knownartefacts.py` compares
Strata with the list; its opening comment says what is checked.

1. Give the throwaway VM a USB storage controller. In VirtualBox, with the
   machine off: `VBoxManage modifyvm VM --usb-xhci on`, then
   `VBoxManage storagectl VM --name USB --add usb --portcount 8`. Make two
   blank disks of 128 MB. Give it all its processors, and no network.
2. From an elevated Windows PowerShell in the desktop session of its user:

   ```
   powershell -ExecutionPolicy Bypass -File .\artefacts.ps1 -Out C:\knownart
   ```

   It takes about seven minutes; leave the mouse and keyboard alone. When it
   asks for the USB disk, attach the first blank disk (`VBoxManage
   storageattach VM --storagectl USB --port 0 --type hdd --medium a.vdi`), and
   `--medium none` when it asks for it out; then the same with the second.
   VirtualBox does not let go of a disk taken out until the machine is off,
   hence two.
3. Copy out `C:\knownart`, shut the machine down, and do not start it again
   before its disk is read.
4. `python tests/knownstate/collect_artefacts.py DISK.vdi DIR`, with the
   script's output in the same `DIR`, and zip `DIR`.

What we learned making it: Windows writes no prefetch file for a program
started from a scheduled task with the usual (low) priority, however often it
runs, so the script has Explorer start them.

## Scheduled tasks, SRUM and Windows Search

`records.ps1` registers tasks with every kind of trigger, hides, changes and
deletes some behind Windows' back, runs programs that write, send, compute
and stay in front by a known amount, and writes documents for Windows Search
to index. `tests/crosscheck_knownrecords.py` compares what Strata reads with
that and with what Task Scheduler, Windows Search and `powercfg /srumutil`
report.

1. Give the virtual machine a network card on an internal network with
   nothing else on it.
2. In the machine, elevated: `records.ps1 -Out C:\knownrec -Phase 1`. Shut it
   down, which makes Windows write SRUM out, start it, and run
   `-Phase 2`. Copy `C:\knownrec` out and shut it down again.
3. `python tests/knownstate/collect_records.py DISK.vdi DIR`, with DIR the
   folder copied out.
4. `python tests/crosscheck_knownrecords.py --sample DIR`

The machine's search service is left off and one document deleted, so restore
its disk afterwards.

## Chrome and Firefox

`browsers.ps1` installs both browsers, opens pages in them from a web server
of its own and downloads a file. `tests/crosscheck_knownbrowsers.py` compares
what Strata reads with the script's record and the server's log.

1. Get the two installers from google.com and mozilla.org, as `.msi` files,
   and copy them in. The machine needs no network.
2. Stop the virtual machine from setting the clock while it runs; the
   script's own notes say why and how.
3. In the machine, elevated:
   `browsers.ps1 -Out C:\knownbr -Chrome chrome.msi -Firefox firefox.msi`.
   Firefox shows a window about its terms of use, over which no address can
   be typed. The script leaves it alone. If you accept the terms, add
   `-TypeInFirefox`: it accepts them with Firefox's own policy, and types the
   addresses as in Chrome.
4. Copy `browsers.json` out to a folder DIR and shut the machine down.
5. `python tests/knownstate/collect_browsers.py DISK.vdi DIR`
6. `python tests/crosscheck_knownbrowsers.py --sample DIR`

## BitLocker

`bitlocker.ps1` makes 11 small encrypted volumes in virtual disk files, each
of another kind, and records their keys and what Windows reads from them.
`tests/crosscheck_knownbitlocker.py` compares what Strata reads.

1. In the machine, elevated: `bitlocker.ps1 -Out C:\knownbde`. It takes about
   7 minutes and needs 1.5 GB, and Windows Pro: Home cannot turn BitLocker on.
2. Copy `C:\knownbde` out to a folder DIR.
3. Build the native sidecar (`native/build.sh`), or the next step takes over
   an hour.
4. `python tests/crosscheck_knownbitlocker.py --sample DIR`

`bitlocker_auto.ps1` encrypts the machine's own system drive, and makes data
volumes that Windows opens with keys kept on it. It needs a machine with a
TPM and no disc in its drive, and takes about 15 minutes.

1. In the machine, elevated: `bitlocker_auto.ps1 -Out C:\knownauto`. Copy
   `C:\knownauto` out to a folder DIR and shut the machine down.
2. `python tests/knownstate/collect_bitlocker_auto.py DISK.vdi DIR`
3. `python tests/crosscheck_knownbitlocker.py --auto DIR`

Restore the machine's disk afterwards. The keys and passwords in
`bitlocker.json` and `auto.json` are made up for these volumes and
protect nothing else.

## Shadow copies

`shadowcopies.ps1` makes a 1 GB NTFS disk with five shadow copies, deletes the
oldest after the third, and changes, renames, moves and deletes files between
them. Defrag moves files between the second and third. It records what Windows
reads from each of the four that are left. The sample is
`known-shadowcopies-win11-26300.zip` on the draft release.

1. In the machine, elevated: `shadowcopies.ps1 -Out C:\knownvss`. It takes
   about 10 minutes and 2.5 GB. The machine's own drive C: is not touched.
2. Copy `C:\knownvss` out.

What to know when comparing with it:

- `shadow.vhd` is the disk as it was when the shadow copies were read. The
  hashes in `raw-N.sha256` are of 16 KiB blocks of the whole device.
- Some blocks read differently in Windows itself once the disk has been
  detached and attached again. `again_raw` in `shadow.json` lists them. In
  this sample they all lie in Windows' own shadow storage files in
  `System Volume Information`, not in any other file.
- A block that is free in a shadow copy (see `used-N.bin`) need not hold what
  it held when the shadow copy was made.
- Folder times are read from each folder itself. The times in the listing of
  the folder above can be older.

## UDF

`udf.ps1` makes a 100 MB disk in each of UDF 2.50 and 2.01, with files in
folders, two files in about 20 pieces, a named stream, and two files deleted
afterwards. In the machine, elevated: `udf.ps1 -Out C:\knownudf`. It takes
about 2 minutes. The sample is `known-udf-win11-26300.zip` on the draft
release.

The positions in `extents` are in clusters of 512 bytes, counted from the
start of UDF's own partition: sector 288 of the volume in this sample. There,
the content of both deleted files is still on the disk. Files without extents
are empty or kept inside their file entry.

## Hyper-V disks (VHDX)

`vhdx.ps1` makes a chain of a disk and two differencing disks, and five copies
of another disk taken while files were being written to it. It records the
SHA-256 of each whole disk, and of each MiB, as Windows reads it. The sample is
`known-vhdx-win11-26300.zip` on the draft release.

1. In the machine, elevated: `vhdx.ps1 -Out C:\knownvhdx`. It takes about
   10 minutes and makes shadow copies of drive C:, which it deletes again.
2. Copy `C:\knownvhdx` out.

In this sample every in-use copy has a change to its block table that is only
in its log. Without it, 12 to 18 of the 512 MiB read wrongly. A new run may not
catch the disk at such a moment, so check before using it.

Windows changes the file of an in-use copy even when it attaches it read-only.
The script only gives it duplicates, and so should you.

## Dynamic disks, and an NTFS volume whose power was cut

`storage.ps1` needs blank disks of 256 MB, attached to the machine while it is
off. It writes over every one of them, and stops if it does not find the number
it expects. Start the machine again before each step; every step runs elevated,
with `-Out C:\knownsto`.

Dynamic disks, once with `-Style mbr` and once with `-Style gpt`, each time
with four blank disks:

1. `storage.ps1 -Phase Dynamic -Style mbr`. It makes a simple, an extended, a
   spanned, a striped and a mirrored volume. The two that were made larger
   afterwards are in two pieces.
2. When it says `done`, copy `dynamic-mbr.json` out, then cut the machine's
   power. Do not shut it down: the script keeps the volumes locked, and Windows
   would write to them once more as soon as it let go.
3. Image all four disks.

The NTFS log, with one blank disk:

1. `storage.ps1 -Phase LogWrite`. After about a minute, cut the power.
2. Image the disk before Windows sees it again. Attach a copy, not the disk.
3. `storage.ps1 -Phase LogRead`, then copy `ntfslog.json` out, shut the machine
   down and image the copy as well.

The samples are `known-dynamic-win11-26300.zip` and
`known-ntfslog-win11-26300.zip` on the draft release. In the second, Windows
recovered the volume to its state right after step 1009 of 1054. Read without
its log, 60 of the files it recovered are missing and 14 have other content.
