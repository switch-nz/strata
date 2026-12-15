# Cross-check results: artefact files

The first run of `tests/crosscheck.py --artefacts` (see
[`CROSSCHECK.md`](CROSSCHECK.md#artefact-files)), December 2026. As with the
disk images ([`CROSSCHECK-RESULTS.md`](CROSSCHECK-RESULTS.md)), agreeing
with another tool is agreement, not verification: where every reader agrees,
they may all be wrong in the same way. What the run shows is where Strata
reads published artefacts differently from independent, widely used parsers,
and why.

> **Correction (December 2026).** In the run described here, the event data
> (the EventData and UserData values) of libevtx and python-evtx was never
> compared: a helper the harness called did not exist, and the error was
> caught and treated as "no data". The System fields were compared as
> described. The data comparison now runs; the Strata bugs and reference
> differences it surfaced are in
> [`CROSSCHECK-EZ-RESULTS.md`](CROSSCHECK-EZ-RESULTS.md).

## What was run

- **Strata** 0.9.1, through the same entry points the application uses.
- **Registry hives**: libregf 20260526, python-registry 1.3.1, regipy 6.5.0
  (hives up to 8 MB; it takes about ten seconds a megabyte), dissect.regf
  3.14.
- **Event logs**: libevtx 20260705, python-evtx 0.8.1, dissect.eventlog
  3.11.
- **Prefetch**: libscca 20260527. **Shortcuts**: liblnk 20260525.
  **PST and OST**: libpff 20261030. **OLE2 files and jump lists**: olefile
  0.47, libolecf 20260526.
- **390 published test files** (`tests/crosscheck_artefacts.json`), each
  pinned to a commit and a sha256: the test files of Eric Zimmerman's
  Registry, Prefetch, Lnk and JumpList projects, of regipy, of the Rust
  `evtx` crate, of python-evtx, of java-libpst and of olefile. Windows XP to
  Windows 11, including hives with slack and damaged bins, logs recovered
  from shadow copies and logs with damaged chunks.

## Summary

| Kind | Files | Items | Agree with every reference | Differ | Of those, Strata wrong |
|---|---|---|---|---|---|
| Registry hives | 44 | 2,029,702 keys and values | 32 | 12 | 0 |
| Event logs | 43 | 108,990 records | 13 | 30 | 0; 4 damaged records now marked |
| Prefetch | 55 | 116 | 54 | 1 (not a prefetch file) | 0, after the fix below |
| Shortcuts | 238 | 236 | 236 | 2 (not shortcuts) | 0 |
| OLE2 and jump lists | 9 | 44 streams | 9 | 0 | 0 |
| PST and OST | 3 | 104 folders and messages | 1 | 2 | 0 |

Every other difference means a reference reads something differently for a
reason established below, or a test file is not what its name says and
everything refuses it. Each is an entry with its reason in
`tests/crosscheck_artefacts_baseline.json` (61 entries, covering 6,061
item differences).

## Where Strata was wrong, now fixed

- **Prefetch run counts, run times and volumes.** Only the Windows 8 format
  (version 26) was read right. Elsewhere the run count came from the wrong
  offset, Vista and 7 showed a second run time made of unrelated bytes, XP
  listed no files or volumes, and on Vista and 7 every volume after the
  first was misread. After the fix all 54 prefetch files agree with libscca
  on every field.
- **Event data read as empty.** When a record's EventData is a second
  template nested in the first, and that record is the one that defines the
  template, Strata did not step over the definition and showed every value
  as empty: 6,915 of 105,727 records across the 43 logs. Found against
  python-evtx; now agrees with it and with libevtx.
- **Records after a zeroed or damaged chunk.** A chunk without a signature
  ended the log. libevtx, python-evtx and Dissect all skip it and go on;
  Strata now does too, and records a finding that says where the gap was.

## Where the references differ, and why that is accepted

Registry:

- **libregf** stops at a deliberately damaged hive bin header and refuses a
  hive whose base block checksum is off by one bit; Strata, python-registry,
  regipy and Dissect read both and agree. It also cuts strings at their
  terminator and returns zeroes for data under four bytes kept in the value
  record, so those are compared on type only.
- **python-registry** reads some values from the wrong place: a `REG_DWORD`
  declared longer than four bytes (it returns the data cell's offset) and
  data kept in the value record of some device property types. It masks
  the high bits of device property types and returns nothing for a
  `REG_MULTI_SZ` kept in the value record; the harness allows for those two.
- **regipy** skips values of type 0x200000 on purpose ("unknown data type"),
  and decodes 8-bit key names as ASCII, replacing characters such as `ä`;
  the other four read them as Latin-1 and agree.
- **Dissect** agrees with Strata on every key and value of every hive it
  opens.
- regipy's deliberately corrupted SYSTEM hive has a subkey list that points
  outside the hive. Every reference stops at the first such key; Strata
  lists what it can still reach. No reference confirms those extra keys.

Event logs:

- **python-evtx** reads only as many chunks as the file header counts. In 7
  logs that were not closed cleanly, or whose chunks were reused, it misses
  records that Strata, libevtx and Dissect read.
- **libevtx** cannot read some records at all (an unpaired UTF-16
  surrogate, an array type it does not take) in 6 logs; python-evtx reads
  them and agrees with Strata.
- **Dissect** names each record by the EventRecordID inside its XML rather
  than the record number in its header. In forwarded, exported and
  recovered logs those differ, so the same record appears under two names
  (16 logs). It also stops with an error on the binary XML of some records
  in 5 logs, which python-evtx or libevtx read and agree with Strata on.

Mail: libpff returns a free/busy record as a plain item with no attachment
count, in 2 stores.

## Damaged records: kept and marked

In logs recovered from a shadow copy (RdpCoreTS records 6335011 and
6914519, TerminalServices RemoteConnectionManager record 463011) and in
LanguagePackSetup record 17, Strata shows a record that no reference reads,
some with a garbled provider or channel. Each has a size at its end that
does not match the size at its start: it was cut short or partly
overwritten. libevtx, python-evtx and Dissect leave such records out.
Strata keeps them, so nothing that may be evidence is hidden, and marks
each one "potentially damaged" in the log viewer and the events timeline,
with a finding for the log (decided December 2026). They are in the
baseline for that reason.

## Event data details

Seen while comparing event data, and not counted as differences because the
comparison is made on non-empty values as a set:

- Empty strings in string arrays were dropped, so positions shifted, and
  boolean and SID arrays were shown as hex. Both fixed (December 2026):
  arrays now read as the values they hold, in order.
- Where a record has two Data elements with the same name and value, Strata
  keeps one. Open.
- Strata does not report a record whose EventRecordID in the XML differs
  from the record number in its header, which is common in forwarded and
  recovered logs and can matter for ordering. Open.

## What this does not cover

- ESE databases (SRUM, Windows Search), SQLite browser history, jump list
  DestList streams, the recycle bin, shellbags and registry transaction
  logs: no reference is wired in yet.
- Mail: six stores (three added later: the Enron PST and two Outlook.com
  OSTs from pst-extractor, see
  [`CROSSCHECK-MORE-RESULTS.md`](CROSSCHECK-MORE-RESULTS.md)), the largest
  16 MB.
- regipy is not run on hives over 8 MB (10 files), which the other three
  registry readers cover.
- Carving is compared separately (`--carve`, see
  [`CROSSCHECK-MORE-RESULTS.md`](CROSSCHECK-MORE-RESULTS.md)).
