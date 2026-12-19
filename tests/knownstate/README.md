# Known-state memory sample

`capture.ps1` puts a throwaway Windows machine into a known state, records
what Windows itself reports about that state, and captures its memory.
`tests/crosscheck_knownstate.py` then checks what Strata reads from the
memory image against that record. Unlike the cross-checks against
Volatility, the reference here is the machine.

## Making a sample (about 20 minutes, once)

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

## What the script does

See the comment at the top of `capture.ps1`. In short: a random marker
names everything it creates (files, a registry key, two helper processes
with known command lines, environment, parent and child, a held-open
file, loopback TCP and UDP sockets, a read-write-execute region with a
known pattern); Windows' own process list, modules and network table are
recorded just before and just after the WinPmem capture. Nothing is sent
anywhere.

## Notes

- A Windows build Strata has no kernel table for is added to
  `tests/kernel_table.py` (CI fetches its symbols from Microsoft).
- Network connections are read only for tcpip.sys builds in
  `engine/nettables.json`; for another build they are reported as not
  read, not counted as wrong.
- The page file of Windows 8 and later is not read yet, so pages the VM
  had moved out are reported as not in memory.
