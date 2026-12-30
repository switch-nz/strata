# Cross-check results: Eric Zimmerman's tools

The run of `tests/crosscheck.py --artefacts` with Eric Zimmerman's command
line tools added as references (see
[`CROSSCHECK.md`](CROSSCHECK.md#eric-zimmermans-tools)), December 2026.
Examiners use these tools every day, so where Strata and they read the same
file the same way, an examiner can check Strata's output against tools they
already know. As with the other cross-checks, agreeing is agreement, not
verification: where every reader agrees, they may all be wrong in the same
way.

## What was run

- **Strata** at the commit of this change, through the same entry points the
  application uses.
- **Eric Zimmerman's tools**, built from source at pinned commits by
  `tests/eztools_build.sh` (.NET 10; they run unchanged on Linux): PECmd,
  LECmd, JLECmd, EvtxECmd, RBCmd, AppCompatCacheParser, AmcacheParser and
  MFTECmd. Each tool's CSV (EvtxECmd: XML) output is read back and compared
  field by field with Strata's.
- **The test files those tools ship with**, pinned by commit and sha256 in
  `tests/crosscheck_artefacts.json`: jump lists, recycle bin `$I` files,
  ShimCache values from Windows XP to 11 and a Windows 11 SYSTEM hive with its
  transaction logs, two Amcache hives with their logs, four `$MFT` files and
  two USN journals; plus every prefetch file, shortcut and event log already
  in the artefact cross-check.
- SBECmd (shellbags) is not open source, so shellbags have no reference yet.

## Summary

| Kind | Reference | Files | Items | Agree | Differ | Of those, Strata wrong |
|---|---|---|---|---|---|---|
| Prefetch | PECmd | 55 | 116 | 53 | 2 | 0, after the fix below |
| Shortcuts | LECmd | 238 | 236 | 236 | 2 (not shortcuts) | 0 |
| Jump lists | JLECmd | 9 | 40 | 9 | 0 | 0, after the fix below |
| Recycle bin | RBCmd | 13 | 16 | 13 | 0 | 0 |
| ShimCache | AppCompatCacheParser | 9 | 3,628 | 9 | 0 | 0, after the fix below |
| Amcache | AmcacheParser | 2 | 259 | 1 | 1 | 0, after the fix below |
| Event logs | EvtxECmd | 43 | 109,219 | 22 | 21 | 0, after the fixes below |
| `$MFT` | MFTECmd | 4 | 52,962 | 3 | 1 | 0, after the fix below |
| USN journal | MFTECmd | 2 | 82,151 | 1 | 1 | 0 |

Every remaining difference is explained in
`tests/crosscheck_artefacts_baseline.json`, with the reason, and the run
passes with `--strict`.

## Strata bugs found and fixed

- **ShimCache** was only read in the Windows 10/11 layout. Windows 7 and 8
  values were mistaken for each other and Windows XP, Vista and Server
  2003/2008 values were not recognised. All layouts are now read, with the
  "executed" flag where Windows keeps one, and the 32-bit and 64-bit forms
  told apart from the hive.
- **Jump lists**: the DestList of Windows 7 and 8 (version 1) was not read,
  and on later versions an entry's trailing property store was not skipped,
  so entries after the first could be misread.
- **Legacy Amcache** (Windows 8 to early 10): the value map was wrong, so the
  file size and the store's modified time were shown under the wrong names.
- **Event logs**:
  - an entity such as `&quot;` in a record silently dropped the rest of the
    record's data;
  - records forwarded by Windows Event Forwarding (and other logs whose
    templates are written inline) could not be decoded;
  - after a record with an impossible size, reading resumed only at the next
    chunk; it now resumes at the next record and says so in the findings;
  - when two data items had the same name, the second value was lost;
  - SizeT values are now shown in hex, and hex numbers without leading
    zeros (`0x3e7`, not `0x00000000000003E7`), as Windows shows them.
- **NTFS**: a file name longer than its attribute's declared content length
  was cut short.

Alongside these, the cross-check itself had a fault: since the artefact
cross-check was added, the event data of libevtx and python-evtx was never
compared (a helper it called did not exist, and the error was caught). It is
compared now, and what that surfaced is in the baseline. See the note in
[`CROSSCHECK-ARTEFACTS-RESULTS.md`](CROSSCHECK-ARTEFACTS-RESULTS.md).

## Differences that are the reference's

- **EvtxECmd names records by the EventRecordID in their XML**, Strata (like
  libevtx) by the record header. In forwarded, exported and merged logs the
  two differ, so the same records pair up under different names. EvtxECmd
  also reads only the chunks the file header counts, stops at a damaged
  record, and formats floats the .NET way (`1E+10`).
- **Damaged logs recovered from shadow copies**: Strata steps over damaged
  bytes to the next record and reads the records after them, with a finding
  saying how many bytes were skipped. EvtxECmd, libevtx and python-evtx stop
  at the damaged record. The recovered records have matching size fields and
  consecutive record numbers.
- **SizeT values**: libevtx pads them to the pointer width, python-evtx shows
  them in decimal. python-evtx can be a millisecond off on SYSTEMTIME values.
- **PECmd** shows two of the four volumes in one Windows 7 prefetch file;
  libscca agrees with Strata.
- **MFTECmd** names stale copies of records by the number in their header,
  Strata by their position in `$MFT`. A lone record cut out of a USN journal
  has a USN that is not its offset, so Strata does not take it as a record.

## Open items

- **Amcache hive whose transaction logs begin after its own number** (23 in
  the hive, 27 in the log): closed. Strata 0.27.1 and earlier took this for a
  gap and refused the logs, so one file entry (`gkape.exe`) was missing. Windows
  reuses a log only once the hive holds everything before it, so nothing is
  missing between the two; the logs are applied now, and AmcacheParser and
  Strata list the same entries. A gap between the entries of the logs is still
  never crossed.
- The ShimCache and Amcache views do not replay a dirty hive's transaction
  logs (the registry viewer does).
- Shellbags have no reference (SBECmd is not open source).

## Running it

```
tests/eztools_build.sh                 # once: builds the tools (needs .NET 10)
python tests/crosscheck.py --artefacts --strict
```

`STRATA_EZTOOLS` points the harness at tools built elsewhere. Without the
tools, those references are reported as not available and the rest of the
cross-check runs as before. The `crosscheck-artefacts` workflow builds them
and caches the build.
