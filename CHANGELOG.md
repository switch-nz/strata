# Changelog

Notable changes to Strata. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). While the version is 0.x, a minor
release may change behaviour.

Add a line under **Unreleased** in the same PR as the change. Examiners read
this list, so write for them: what changed in what Strata reads, reports or
records, not how the code changed.

## [Unreleased]

**Look again at these in a case with two or more exhibits**, if done with 0.28.1 or earlier:

- **Files opened, exported, tagged or put in the report from a list in Triage** after another exhibit had
  been chosen. The name and the dates were those of the first exhibit, the content that of the second.
  Compare the path in the audit log with the exhibit recorded beside it.
- **"Export tagged"** after another exhibit had been chosen, for the same reason.
- **Lists made with "Run artefacts..."** while you moved to another exhibit: those not yet begun were
  read from the other exhibit, and the message did not say so.
- **"No similar files"** in the Hashes tab, in any case: the comparison had often failed.
- **Tags of a disk of which the case holds two images**: they had moved to the image opened last. The audit
  log says so (`tags.reassociated`).

### Fixed

- **The lists in Triage are of the exhibit that is chosen.** A list stayed on the screen when another exhibit
  was chosen. Its rows, the report ticks and "Export this list" then worked on the other exhibit: a row
  opened whatever file has the same record number there, under the name from the list.
- **The Tagged and ATT&CK tabs follow the exhibit that is chosen.** They went on showing the tags and
  attributions of the one before. "Export tagged" takes each file from the exhibit it was tagged on, and
  a file no longer shows the tag of a file with the same record number on another exhibit.
- **A list that is still being read when another exhibit is chosen** is kept as its own exhibit's. Shortcuts,
  the Recycle Bin, shadow copies and APFS snapshots were shown as the other's.
- **"Run artefacts..." stays with the exhibit it was started on**, to the last list, and says which it was.
- **"Read change journal" in Triage** reads the journal of the exhibit it names, not of the one chosen.
- **Find similar works on a whole case.** It failed on most real cases, and the screen then said that there
  were no similar files. It now runs with a progress bar, says so if it fails, and gives the same scores.
- **Two images of one disk each keep their tags.** Tags still move to a new image if the earlier image
  file is no longer there.
- **The registry findings of one case** are no longer shown in Triage after another case is opened.
- **Triage and the report say which exhibits were not looked at.** File types, the registry and the content
  index counted as done for the whole case once one exhibit had been read.
- **An empty Marks, Tagged or ATT&CK tab says when other exhibits have some**, and the counts beside the
  tags are of the exhibit that is shown.
- **The exhibit you are working on is named at the top** when a case has more than one. Search hits and file
  type findings name theirs, and the result of a Diff names both sides.
- **Two exhibits with the same file name** can be told apart: the one added later shows its folder too.
- **A window left open on an exhibit that was removed** in another window is told so, where it was answered
  from another exhibit.
- **Searches say that they read files as they are stored**, so that no match in a PDF or an Office document
  is not taken to mean that the words are not in it.
- **Closing a case at the moment a list is finished** no longer stops the whole program, and a list counts as
  finished only once it is kept with the case. Now and then the program went down, or the list was lost.
- **The buttons that tick a set of lists** under "Run artefacts..." no longer close the window.

### Validation

- **Examiner validation pack for 0.28.1**
  ([docs/validation/0.28.1.md](docs/validation/0.28.1.md)). New in it: checks in the browser of a case
  with two exhibits, and four published training cases.

## [0.28.1] - 2027-01-02

This release corrects one serious fault in cases with more than one exhibit, and many statements that
were untrue or surer than the evidence allows. It adds no features. If you work with more than one exhibit
in a case, please update.

**Look again at these, if done with 0.28.0 or earlier** (details under Fixed):

- **Marks, tags, exports and single-file hashes made in the Sources tab of a case with two or more
  exhibits**, in any release since 0.1.0. They could be of another exhibit than the one named on the
  screen. The exhibit recorded beside each is the one it was really taken from: check that it is the one
  you meant, and that the path exists there.
- **Carving and searches started after another exhibit was chosen**: if the box that says what will be
  read was blank, they covered the whole image. The audit log says what was read.
- **"The content does not survive" in the Recycle Bin list**: the file may have been put back, and still be
  there.
- **Shortcuts, jump lists, Prefetch, Recycle Bin and Mail**: some of the results can come from deleted
  files, which was not marked.
- **"No records", "none" or "no mail stores"** in an empty list, above all for sign-ins on Windows and for
  anything on a Mac or Linux disk: the records can be in the event log, or in places that Strata does not
  read.
- **File types on Mac and Linux disks**: many of the files listed with the wrong content were symbolic links
  or ordinary Mac programs.
- **Volumes called damaged, and counts of files that could not be read**: an overwritten deleted file was
  enough for either.
- **USB devices on Windows 7** shown without the date they were first connected.
- **Browser cache entries without an address**, in Chrome, Edge and related browsers from about 2021.

**Known limits:**

- **Strata does not read** Outlook Express mail, the history of Internet Explorer, the stores of the
  Windows Mail app, or the free space inside PST and OST files. Where a volume has such mail, the Mail list
  says so.
- **On a Mac**, the system logs, audit records, permission databases, location records and the Trash are among
  what is not read. Triage names them. The wording was not checked on a recent Mac that a person had used,
  because no such disk is public.
- **UFS disks made by FreeBSD 11.2** were not compared again for this release, because FreeBSD's
  archive, the only place that has that version, could still not be reached. They agreed in the
  checks of 0.25.0.
- The other limits named in the notes of 0.28.0, 0.27.3, 0.27.1 and 0.27.0 still hold.

### Fixed

**Cases with more than one exhibit: one exhibit's bytes could be shown, and its files recorded, under the
name of another.** This is in every release up to 0.28.0.

- It happened when a file or volume of one exhibit was on show and another exhibit, or a folder of it, was
  opened by its arrow in the tree. It could also happen when a second exhibit was chosen before the first
  choice had been answered. The title kept naming the first exhibit. Bytes read, and marks, tags, hashes and
  exports made from then on, were of the second, and were recorded under it.
- Now one exhibit is chosen at a time, the viewer is emptied when another is chosen, and what is done with a
  file always names the exhibit that file is in.
- **Carved, Search, Hashes and Timeline** no longer leave the box that says what will be read blank after
  another exhibit is chosen. With it blank, carving and searching covered the whole image. The audit log
  recorded that correctly.
- **Long web addresses** in the Browsing list no longer run off the side.

**Statements that were untrue, or surer than the evidence allows.** They were found by comparing what
0.28.0 says with what is on a Windows 11, a macOS and a Linux disk:

- **Recycle Bin**: a record without its content no longer says that the content does not survive. Strata
  now looks at the old path, and says so if a file is there: it may have been put back.
- **Shortcuts, jump lists, Prefetch, Recycle Bin and Mail**: what was read from deleted files is marked
  and kept apart from the rest, with a count, on the screen, in exported lists and in the report.
- **Browsing list**: one damaged leftover row in a database no longer makes the whole list fail
  ("IndexError"). A list that fails for any reason is now in the audit log and in the report.
- **Triage** no longer says of a Mac or Linux disk that machine identity, USB devices and accounts "sit in
  the hives": its line about the registry says that none was looked for, and that this does not show that
  Windows is there.
- **Empty lists** for sign-ins, scheduled tasks, camera, microphone and location use, Linux logs, the
  Recycle Bin and Prefetch say which records were looked for. "No records of sign-ins on this volume" was
  also said of Windows disks with thousands of them in the event log.
- **Triage and the startup list name more of what Strata does not read**: on Linux all the cron folders,
  systemd and autostart entries, not only `/etc/crontab`; on a Mac the system logs, audit records,
  permission databases (TCC), location records, FSEvents, the Trash and others, none of which it named.
- **File types**: symbolic links are no longer taken for files with the wrong content. Mac libraries for
  several processors are no longer called Java classes, and a Mac's `.so` files no longer contradict
  their name. Triage counts only real text extensions as "a text extension over other content", and
  no deleted files, since what is read there can be another file's.
- **Mail** names the stores of the Windows Mail app, which Strata does not read. It said "No mail stores
  on this volume".
- **Damaged volumes**: a deleted compressed file whose space was written over no longer makes its volume
  damaged. Where one existing file cannot be read in full, as happens when a running computer is copied,
  Strata no longer calls that a damaged volume but says that not all of it could be read.
- **Deleted files left out because other files have all of their space now** are counted as that, and not
  as files that could not be read, or as empty: in the lists, in hashing, in the index and in searches.
  A search of files now says how many it could not read. It did not say so before.
- **Triage** no longer says that the change journal has not been read after it was.
- **Smaller**: a random number in a shortcut is not shown as a network card's address; pages that Windows
  Widgets or Teams opened are not shown as typed by a person; the note on a registry hive that differs
  from its logs no longer says which of them is older; records that left the change journal are not said
  to be gone; Prefetch counts files and program names apart.

**Faults found in published training cases.** Four were worked through, and the results compared with the
answers that come with them:

- **USB devices on Windows 7**: the date a device was first connected is now shown. Strata left it out
  and said that Windows had not recorded it.
- **Mail** says when a volume has files of Outlook Express (.dbx), which Strata does not read. It said
  "No mail stores on this volume". For PST and OST files it now says that the free space inside them was
  not searched: messages deleted for good can still be there.
- **Deleted database rows** whose first column is text are also recovered when the length of that text
  was written over. They were left out without a word.
- **Folders opened on a network share** (shellbags) no longer have the computer's name in their path
  twice.
- **Browser cache**: entries of Chrome, Edge and related browsers from about 2021 had no address where the
  cache was kept apart by website, with the note "key has no URL". The address is now shown.
- **An earlier volume that the present partitions lie over** is described as that, and not as larger than
  the space there is.

### Changed

- **The README is shorter.** The full list of what Strata reads, with the limits of each format, is now in
  [Capabilities](docs/CAPABILITIES.md). The screenshots show a public NIST case instead of made-up data.

### Validation

- **Examiner validation pack for 0.28.0**
  ([docs/validation/0.28.0.md](docs/validation/0.28.0.md)). New in it: two
  used disks carved from end to end and compared by hash.

## [0.28.0] - 2027-01-01

This release shows where every result came from, keeps deleted and recovered results apart from
existing ones, and finds many more files by carving, in far less time. Cabinets, icons and MP3s are
carved too, and large files are carved whole.

**Look again at these, if done with 0.27.3 or earlier** (details under Fixed):

- **Any carving**, above all where existing files were carved too: whole files were left out without
  a word.
- **Large files that were carved**: photos, PDFs, videos, ZIPs and programs, most of them from 8 MB, were
  left out or cut short, and nothing said so.
- **Hashes of carved signed programs, gzip files, rich text and shortcuts.** They were cut off too early
  or too late, so the hash was mostly not the file's.
- **Carved files taken to be whole** because the list said "length from the format's own structure". That
  only said how long the file was. Strata now says whether the content was checked.
- **Three messages that could be wrong**: a registry hive reported as damaged where only the name of a
  deleted hive was left, "No Windows volume on this image" for an AD1 of a Windows computer, and
  carved files of a whole image described as not referenced by any directory entry.
- **Deleted files that were exported, hashed or quoted**: all of the content could be another file's.

**Known limits:**

- **Carved files that were stored in pieces** mostly do not come back whole. Strata joins the pieces only
  for some types, and only where the file itself can confirm the result.
- **Types that do not say how long they are** (TIFF, RAR and e-mail) still end at an estimate when
  carved, and Strata says so.
- **The content of carved JPEGs, programs and older Office files** (DOC, XLS, PPT) is not checked.
- **UFS disks made by FreeBSD 11.2** were not compared again for this release, because FreeBSD's
  archive, the only place that has that version, could still not be reached. They agreed in the
  checks of 0.25.0.
- The other limits named in the notes of 0.27.3, 0.27.1 and 0.27.0 still hold.

### Added

- **Where every result came from.** The Inspector, tagged files, search results, hashes, the manifest of an
  export and the case report say which record a file was read from: for example its record in the file
  table (MFT), a folder entry marked as deleted, an older copy in the journal, or an unused part of a
  folder that only has the name left. Rows from browsers and app storage name the database or file. A mark
  on a carved file says that it was found by its content, and what is known of the space it is in.
- **Deleted and recovered results are kept apart from existing ones, with a count of each.** They come after
  the others, under a heading of their own, in folders, tagged files, search results, hashes and the
  lists under Triage. The case report has them in a table of their own. The CSV files of a list have
  them last, with a column that marks them, and the text beside the files says how many they are. The
  timeline stays in order of time, and can show existing or deleted files alone. Nothing is left out.
- **Large files are carved whole.** Where a file's own structure shows how long it is, Strata carves all of
  it, whatever its size. Until now files over 8, 64 or 128 MB, depending on the type, were left out or
  cut short, and Strata did not say so: PDFs and programs over 8 MB were left out, JPEGs, PNGs and GIFs over
  8 MB were left out or cut, MP4s and MOVs over 8 MB could lose their index, and WAVs, AVIs and Outlook files
  over 128 MB were cut to between 1 and 16 MB. ZIPs with more than 65,535 files are found too. A header that
  claims more than 128 MB is only believed if it holds up to a second look.
- **You can set the largest file to carve.** The choice is "Any size" unless you change it. Strata says how
  many files your limit left out or cut, and where the first of them are, and the audit log records the limit.
- **Cabinets (CAB), icons (ICO) and MP3s are carved.** A cabinet's checksums are checked and its signature
  is kept. An MP3 is listed from its tag, or from its first frame if it has none, to where its audio
  frames stop. On two used Windows 10 disks 945 of 947 cabinets, all 137 icons and all 24 MP3s came back
  exactly. The other two cabinets are stored in pieces.
- **Carved files say if their content was checked.** PNGs, ZIPs, gzip files and cabinets hold checksums,
  and a SQLite database says where its tables are. A carved file that does not agree with them is marked "damaged".
  For the other types Strata says that the content was not checked. "Length from the format's own
  structure" could be read as proof that the whole file was there. It only ever said how long the file
  was.

### Fixed

- **A deleted file's name was reported as a damaged registry hive.** Where only the name of a deleted
  hive is left in its folder, the Triage summary said that a hive "has a valid header but would not
  parse" and called it damage. Damage is only said now of a file that was read and has a valid header.
  Anything else that could not be read is listed apart, with the reason.
- **The Triage summary listed two hives of the same kind without telling them apart**, such as the SAM in
  use and the copy that Windows XP keeps in its repair folder. Each line has the path of its hive now,
  and says if that file was deleted.
- **"No Windows volume on this image" was shown for an AD1 of a Windows computer**, so Prefetch,
  shortcuts and the Recycle Bin could not be opened from the list of artifacts. They can be now, also
  on FAT and exFAT volumes.
- **Carving a whole image ignored "Unallocated space only".** The space of existing files was searched
  too, and every find was described as "not referenced by any directory entry". That space is left
  out now on every volume that Strata can read. The list says how many finds start outside the space of
  existing files, how many start in it, and where that could not be checked.
- **A deleted file was shown with another file's content.** Its record goes on saying where its content
  was after that space was given to another file. On NTFS and exFAT Strata only warned, the same for
  every deleted file, that this might be so. It checks now which existing file has the space, also on
  FAT, HFS+, ext2/3/4 and Btrfs. If all of it is another file's, Strata keeps the deleted file's name,
  dates and size, says so and names the file that has the space now. It no longer gives that content as the
  deleted file's in the byte view, the preview, hashes, exports and searches. An export has a line for
  it in its manifest, with the reason. A file whose space is only partly taken is read as before, with
  the general warning. **Look again** at deleted files that were exported, hashed or quoted from such a
  volume with an earlier version.
- **Carving left whole files out without saying so.** The faults below were found by carving a used
  Windows 10 disk with 0.27.3 and comparing every hash with the files still on it. Of 32,977 files of
  the types Strata carves, 23,061 came back exactly and 1,259 were missed. Now 32,585 come back exactly
  and 9 are missed, each of them stored in several pieces. **Look again** at carving done with an earlier version, above all where existing
  files were carved too.
  - A file that starts inside another carved file was dropped as part of it, although the length of the
    outer one came from its header alone and the rest of it could be long overwritten. It is listed now,
    marked "inside another", if it starts where a file can start.
  - Programs over 8 MB were never found, nor were SQLite databases, event logs, bitmaps and ZIPs of that
    size. See "Large files are carved whole" above.
  - Signed programs were cut off before their digital signature, so their hash was not the file's.
  - A carve ended at 20,000 files and did not say so. It lists up to 100,000 now, and says where it
    stopped if there are more.
- **Carved gzip files, rich text and shortcuts had the wrong end**, so their hash was almost never the
  file's. They were cut at a size limit, at the next file of the same type, or at the first closing
  brace of the text. They are read to their real end now. Where the rest was overwritten, the part that is
  left is listed and marked "partial", as photos were already.
- **Other data that starts like a JPEG or a gzip file was carved as one.** What follows the first three
  bytes is checked now.
- **Text that starts with "BM" was carved as a bitmap** if a plausible length followed. The rest of the
  bitmap's header is checked too.

### Changed

- **Carving is about ten times faster on a full disk, and much more than that on an empty one.** Strata
  searched every byte for the start of a file, and looks only at the places where a file can start now.
  With "Cluster aligned" unticked every byte is still searched.
- **"Cluster aligned" now also holds for a whole image**, which has no cluster size: files are looked for
  at the start of each 512-byte sector. Every byte was searched before, whether it was ticked or not.
- **A long list of carved files is drawn in parts**, with a button to show more.

### Validation

- **Examiner validation pack for 0.27.3**
  ([docs/validation/0.27.3.md](docs/validation/0.27.3.md)). New in it: what one more public image, an
  AD1 of a used Windows 11 computer, showed.

## [0.27.3] - 2027-01-01

This release only corrects faults.

All of these faults but the last were found by running 0.27.2, unchanged, on one more public image that
Strata had never been used on: an AD1 of a used Windows 11 computer. All but the first are in earlier
releases too.

**Look again at these, if done with 0.27.2 or earlier**: any AD1 of a Windows volume, and, with 0.27.2
only, a dirty registry hive whose newest changes were applied although Strata also said that a log
entry fails its data hash.

**Known limits:**

- **UFS disks made by FreeBSD 11.2** were not compared again for this release, because FreeBSD's
  archive, the only place that has that version, could still not be reached. They agreed in the
  checks of 0.25.0.
- **One public disk with Windows 11** that was chosen for the same check could not be downloaded
  yet, so it is not among those compared.
- The other limits named in the notes of 0.27.1 and 0.27.0 still hold.

### Fixed

- **Registry changes were applied after one that is damaged.** When the first change in one log could
  not be read, 0.27.2 applied those of the other log all the same and called the hive recovered.
  Nothing is applied across such a gap now, and Strata says which change is damaged and which later
  ones it left out.
- **AD1: the logs beside a registry hive were not found**, nor the "-wal" file beside a database.
  Strata said that there was no usable log and that the last changes could not be recovered, though
  the logs were in the image.
- **AD1: the Recycle Bin, the time zone and the Triage counts came out empty**, because the image puts
  names of its own above the folders of the volume.
- **AD1: named streams of files were not listed**, among them Zone.Identifier, which says that a file
  was downloaded. They are listed and can be opened now.
- **AD1: names left in a folder's index were listed as existing, empty files.** They are marked now as
  names only, with the dates and the size that the index held.
- **AD1: a date on a whole second** was shown as it stands in the image (20240331T203200), and left out
  of the timeline when Strata ran on Python 3.10 or earlier.
- **A damaged UDF disc could keep Strata busy for a long time.** A folder whose damaged record claims a
  size far beyond what was written was gone through four bytes at a time, once for each earlier state
  of the disc. What is listed is the same as before. Random damage in Strata's own tests found this
  one.

### Validation

- **Examiner validation pack for 0.27.2**
  ([docs/validation/0.27.2.md](docs/validation/0.27.2.md)). New in it: what eleven more public disks
  showed, six of Windows and five of recent Macs.

## [0.27.2] - 2026-12-31

This release only corrects faults.

These faults were found by running 0.27.1, unchanged, on eleven more public disks (six Windows, five
Mac), nine of which Strata had never been used on. All of them are in earlier releases too.

**Look again at these, if done with 0.27.1 or earlier**: anything taken from the registry of
Windows 8.1 or later when the hive was "dirty" (its newest changes were left out), any encrypted
volume of a Mac with a T2 chip or Apple silicon that was given up because of its password, and lists
read from an APFS volume that was still locked.

**Known limits:**

- **UFS disks made by FreeBSD 11.2** were not compared again for this release, because FreeBSD's
  archive, the only place that has that version, could still not be reached. They agreed in the
  checks of 0.25.0.
- **Two public disks with Windows 11** that were chosen for the same check could not be downloaded
  yet, so they are not among the eleven.
- The other limits named in the notes of 0.27.1 and 0.27.0 still hold.

### Fixed

- **The newest registry changes were left out.** Windows writes changes to a hive's transaction logs
  first, and to the hive some time later. Strata applied the logs only when they began exactly at the
  number in the hive, and otherwise said that the changes in between "have been overwritten". That
  was false: Windows reuses a log only when the hive holds all that came before, and leaves the
  number in the hive behind. On five of six Windows disks nearly every dirty hive was affected, and
  hours of changes were missing. They are applied now, and agree with another registry tool in every
  key and time on the two disks that were checked again. Nothing is applied across a gap between the
  entries of the logs, as before. Logs that are older than the hive, as in an image made while
  Windows was running, are not applied, since they would put older data back; Strata says so.
- **A Mac's encrypted volume whose key is tied to its security chip** (T2 or Apple silicon) answered
  "Incorrect password" to any password, the right one too. Strata says now that no password opens
  such a volume from an image, before and after one is tried.
- **A locked APFS volume looked empty.** Its lists said "No browser history found", "No messages" and
  the like, and a timeline was built with no files. Everything that reads such a volume says now that
  it is locked. A list that cannot be read, for this or another reason, keeps the reason on screen.
- **A healthy APFS volume could be called damaged, and its snapshots left out**, when the snapshots
  were listed: the block of the snapshot list was looked up as if it were an object's number.
- **Ordinary partitions were said to disagree with the partition table**, which "is the easier of the
  two to falsify": the Windows Recovery partition, Linux file systems and LUKS in an MBR's Linux
  partition, BitLocker in an MBR partition, and members of a Linux mirror. They are not remarked on
  now. The Microsoft Reserved partition, which never holds a file system, is no longer described as
  possibly damaged.
- **Deleted NTFS files whose list of file records is gone**: the records that still name the file as
  the one they belong to are looked for, and give its name, size and content where they have them.
  Where they do not, Strata says that the list is gone, not that a record is damaged.
- **A name in an NTFS folder whose file record is another file's by now**, as in an image made while
  the computer was in use, is listed, with what the folder says of it.
- **The time zone of a Mac** was not found on any APFS volume.
- **A startup item of a Mac that is a link** to a file on the same volume was reported as unreadable.

### Validation

- **Examiner validation pack for 0.27.1**
  ([docs/validation/0.27.1.md](docs/validation/0.27.1.md)). New in it: what eleven public disks that
  Strata had never been used on showed.

## [0.27.1] - 2026-12-30

This release only corrects faults. All of them were found by running 0.27.0, and then the corrected
version, on eleven public disks that Strata had never been used on. The most serious one, the empty
system volume of recent Macs, is in every earlier release too.

**Look again at these, if done with 0.27.0 or earlier** (details under Fixed): the system volume of a
Mac with macOS 11 or later, the snapshots of any Mac, the Recycle Bin of USB sticks and memory cards
(FAT and exFAT), the years of Linux text logs that repeat a part of themselves, and the content of
large deleted files on NTFS.

**Known limits:**

- **The sealed system volume of a Mac** could not be compared with another tool, as none of those
  used here reads it. Its files were checked against the hashes that Apple keeps in the volume.
- **UFS disks made by FreeBSD 11.2** were not compared again for this release, because FreeBSD's
  archive, the only place that has that version, could not be reached. They agreed in the
  checks of 0.25.0.
- The other limits named in the notes of 0.27.0 still hold.

### Fixed

These were found by running 0.27.0 on eight public disks that it had never been used on: two of
Windows computers, three of Linux computers, an external drive, the disks of a NAS and a recent Mac.

- **The system volume of a Mac with macOS 11 (2020) or later was shown as empty**, with a note that
  its catalog was damaged. Apple keeps that volume in a sealed form, which Strata did not read. It is
  now listed and read in full. On a macOS 26 disk, all 1,383,486 hashes that Apple keeps of its
  files match what Strata reads. Users' own files are on another volume, and were read before too.
- **APFS snapshots were never found on a real Mac disk.** The screen said that there were none. They
  are now listed and open, local Time Machine snapshots among them.
- **Damage on one APFS volume was reported on all volumes of the disk**, and their deleted files
  were said to be uncertain because of it.
- **The Recycle Bin of FAT and exFAT volumes was shown as empty.** Windows keeps no folder for each
  user there, and Strata looked only in those. This is the case for most USB sticks and memory
  cards. The same holds for the RECYCLED folder of older Windows versions.
- **Text logs of Linux could get wrong years.** The older form of a log line has no year. When a log
  held the same stretch twice, as after a crash, Strata took each repeat for another year. On one
  disk entries of 2020 were dated as far back as 2000.
- **Files that exist could be listed only under $OrphanFiles on ext volumes**, when an old folder
  that nothing names had left its place to a newer one. They are now listed in the folder they are
  in, and the old folder says whose its place is now.
- **A file whose map is damaged could be shown and hashed as zeros** on ext4, when a block of its
  map was empty. Strata now says that the content cannot be read, as Linux does.
- **More names of deleted files on ext volumes.** Those that are left in the index blocks of large
  folders are now listed. On three Linux disks there were about 22,000.
- **More names of deleted files on NTFS**: a name left in a folder's index is now listed when one or
  two of its times have been written over. Those times are left empty.
- **A Linux volume that was not shut down cleanly** was said to show all changes from its journal,
  also when some of them failed their checksum and were left out. The note now gives their number.
- **Linux swap partitions** were noted as damaged or of the wrong type. The note now says what they
  are.
- **Text files that begin with the word "From"** were listed as mailboxes.
- **Scheduled tasks** could say that the volume has no registry when only a restore point's copy of
  Windows had none.
- **Linux sign-ins:** the note about a file now says when it is only the last record that is cut
  short, and when the file is a deleted one.
- **One disk of a RAID 0, 5, 6 or 10 set, opened alone,** could be listed as if it held the whole
  of the set's volumes. It is now shown as a member of the set, when its records are at its end.
- **LVM thin volumes of some NAS devices** are still not read, but the note now gives the reason: the
  maker's own type of storage pool.

Three more public disks, two of Windows and one of Linux, were kept aside until all of the above was
corrected. They showed these four:

- **A deleted file on NTFS could be shown with another file's size and content.** The record of a
  large or much fragmented file points to further records. When one of those had been given to
  another file since, Strata took that file's content for the deleted one's. It now says that the
  content cannot be found, or how much of it can. On the disk this was so for 3 of 13,217 deleted
  files.
- **Older lines that were added to the end of a Linux text log** could put the lines before them in
  the year before.
- **Names of deleted files on ext volumes** that directly follow the index of a large folder are now
  listed, without a number.
- **An existing file on an ext volume could lose its dates in a list** when a damaged folder entry
  gives the same number as something else, as on a disk imaged while in use.

### Validation

- **Examiner validation pack for 0.27.0**
  ([docs/validation/0.27.0.md](docs/validation/0.27.0.md)). New in it: records of Macs, iPhones and
  Linux computers, more of Windows, and the Triage lists.

## [0.27.0] - 2026-12-28

This release reads twelve more kinds of record: four of Windows, four of Linux, and four of Macs,
some of them on iPhones too. Every list under Triage can now go into the case report, the
timeline and a file.

**Look again at these, if done with 0.26.1 or earlier** (details under Fixed): the Mail screen, which
did not say when it could not read a file, and dates of 1 January 1970 on Mac quarantine flags.

**Known limits:**

- **Defender's detections and PowerShell history** were each checked on one Windows 11 disk only.
  No other tool was found that reads Defender's detection files, so the ten detections there
  were compared with what Defender itself wrote to the Windows event log.
- **Messages on a Mac** were checked on one Mac, with five text messages. Photos and other files,
  reactions and edits were checked on iPhones only.
- **Background items of macOS 13 and 14.** No real sample of their list was found. It was compared
  with macOS's own only for macOS 15 and 26, and Strata says so on the screen.
- **A list shows what its record holds, not all that happened.** Each screen, and the
  report, says what its list leaves out.
- **UFS disks made by FreeBSD 11.2** were not compared again for this release, because FreeBSD's
  archive, the only place that has that version, could not be reached. They agreed in the
  checks of 0.25.0.
- **Deleted rows in SQLite databases.** Not every one is found, and one that was written over in part
  can look whole. Check a recovered row that matters against other evidence.
- The other limits named in the notes of 0.25.0 still hold.

### Added

- **Four records of Windows**, each with a screen under Triage. A row opens the file it was
  read from, and the screen says what is not in it.
  - **Last runs**: when each user last ran a program, from the Background Activity
    Moderator (BAM) in the registry, Windows 10 1709 and later.
  - **Camera & mic**: which program used the camera, microphone, location, contacts and
    more, when, and what the user allowed. From each user's registry and, on Windows 11,
    the database that keeps more than the last use.
  - **PowerShell**: the commands each user typed at a prompt. Single commands have no time.
  - **Defender**: what Microsoft Defender detected, the files with their hashes, the user and
    program, and what was done about it, from its detection history. Quarantined files and
    Defender's text logs are not read.
- **What a Linux computer recorded.** Triage has three new views, which work on every Linux
  volume Strata reads:
  - **Linux logs**: systemd's journal, and the text logs `syslog`, `messages`, `auth.log`,
    `secure` and others of `/var/log`, older compressed ones too, as one list by time. It can
    be narrowed to sign-ins, failed sign-ins, commands run as another user, and changes to
    accounts. Older text logs write no year and no time zone: such a line shows its time as
    written, marked "year worked out", and the view says which clock it is on.
  - **Sign-ins**: who was signed in, where from, and when and how it ended, failed attempts,
    and starts and stops of the computer, from `wtmp`, `btmp` and `lastlog`.
  - **Commands**: the histories of bash, zsh, fish and other shells, for every user. Most
    keep no times; the view says so and gives the time by which the last one was saved.

  Deleted files of these kinds are read too, and marked. On a used Ubuntu laptop, all 78,472
  entries of the journals agree with `journalctl` in the 11 fields compared. On that disk and
  that of a Raspberry Pi, all sign-ins and sessions agree with `last`, `utmpdump` and Dissect.
  Not read: journal files over 512 MB beyond that size, the text of messages in programs' own
  log files elsewhere, and the newer databases `wtmp.db` and `lastlog2.db`, which are named
  when present. Triage still names the Linux records that Strata does not read.
- **Safari's history and downloads (macOS and iOS).** The Browser screen lists each visit
  in `History.db`, with redirects, pages that did not load and those sent a form; what
  `History.plist` has from before 2014, which is one time for each address; and the
  downloads in `Downloads.plist`. Safari's profiles are named. "Recover deleted" finds
  deleted visits in the database and its `-wal` file, and the notes say which periods or
  addresses Safari itself records as deleted. Not read, and named when they are there:
  bookmarks, tabs, cookies and cache.
- **Messages of Apple's Messages app (macOS and iOS): iMessage, SMS and RCS.** A new entry
  under Triage lists each message of `chat.db` or `sms.db` with who sent it, the
  conversation, when it was sent, delivered and read, the files sent with it, reactions,
  and changes to a group. An edited message shows what it said before. What was unsent, is
  in "Recently Deleted" or was deleted and is still in the database is marked. Gaps in the
  numbering, which show that messages are gone, are named. Not read, and named when they
  are there: conversations archived as `.ichat` files. Names in Contacts are not looked up.
  Checked on iPhones with iOS 13, 16 and 17, and on one Mac with macOS 15.4, which had only
  five text messages and no files, reactions or edits.
- **App usage on Macs and iPhones, from KnowledgeC and Biome.** A new entry under Triage
  lists which apps and web pages were in front, from when to when, and apps installed or
  removed, for about the last month. A stay in front that both record is listed once and
  names each record that has it. What came from another device of the same Apple Account is
  marked with that device. Records that the system deleted are counted, and the other kinds
  of record in both, which are not shown, are named with how many there are.
- **Programs that start by themselves on a Mac.** A new entry under Triage lists launch
  agents, launch daemons and login items: the command, when it
  starts, for which user, and whether it is turned off, in its own file, by launchd or in the
  list of background items of macOS 13 and later. That list was compared with macOS's own
  for macOS 15 and 26; Strata says so when it is of another version. A deleted agent's or
  daemon's file that can still be read is marked. Not read, and named when they are there:
  cron tables, the rules of `emond`, `StartupItems`, `rc.local` and `launchd.conf`.
- **Triage lists in the case report, the timeline and a file.** Until now, what a list under
  Triage showed had to be copied across by hand. Every list there, from the Recycle Bin to
  the shell histories, now has two buttons:
  - **Choose rows for the report** shows the list as a table with a box on each row. Nothing
    goes into the report by itself. The report prints each chosen row with the file and the
    record it came from, who chose it and when the list was read, how many rows the list had,
    and what the list does not say. A row stays as it was read when the list is read again.
  - **Export this list** saves every row as CSV in a ZIP, with a text that explains the
    columns, says what the list does not hold and gives the SHA-256 of each file.

  **Build timeline** adds the times of the lists that have been read on that volume. It says
  how many each one gave, which rows have no time, and which lists were read since. It can
  show file times only, or one list only. A time goes in only when the record says that
  something happened then: an expiry date, a build date in a program, or an end that Strata
  worked out stays out. A program's last run is one event, not proof of every run. Times
  without a time zone are shown as written and placed as if they were UTC, and counted.
  Timelines built before stay as they are until built again. Tagged items across exhibits
  have file times only. The registry report is not one of these lists.

### Changed

- **Build timeline is much faster on an NTFS volume with many compressed files.** Strata
  decompressed every compressed file only to learn where on the disk it starts. This was so
  since 0.26.0. The timeline itself is the same: on two disks with 457,397 files, each file's
  place agrees with the one found before.

### Fixed

- A Mac quarantine flag set without a time was shown with one of 1 January 1970. It now
  says that the flag holds no time.
- The Mail screen passed over a file it could not read without a word, so a damaged mail
  store could be missing from the list. It now says how many files that was.
- An XFS volume whose damaged superblock gives no length for the log gave an error and
  could not be opened.
- Opening a damaged UFS volume could take minutes, when an inode was marked as a snapshot
  file or a folder's length led past the end of the disk.
- Damaged Btrfs and ext4 volumes could also take minutes, or give an error in place of the
  list of deleted files, when a block length or the number of inodes was damaged.

### Validation

- **Examiner validation pack for 0.26.1**
  ([docs/validation/0.26.1.md](docs/validation/0.26.1.md)). New in it: comparisons on used
  Windows 11, Linux and Mac disks, and deleted SQLite rows.

## [0.26.1] - 2026-12-28

This release only corrects faults. They were found by comparing Strata with other tools on
used Windows 11, Linux and Mac disks, and by reading its lists back in a browser. No new
kind of evidence is read.

**Look again at these, if done with 0.26.0 or earlier:**

- **Deleted rows in SQLite databases**, in the database view and in browser history. In all
  versions so far, most deleted rows were missed, and most of what was listed as recovered was
  not a row: pieces of other data, or rows that are still in the database. On the databases
  of four used computers and a phone, nearly all of about 10,000 entries read from free
  space were such pieces. Now:
  - every page that SQLite has given back is searched, not only a few. In twelve test
    databases, 9,835 of 12,000 deleted rows are found, where it was 300;
  - a row is listed only when its length and layout hold together, and not when it is still
    in the database;
  - a row of which only the start is left, or whose text is also in a row that is
    still there, says so;
  - the screens now warn that a recovered row can be incomplete or wrong, because parts of it
    may have been written over. In tests against 600 databases whose whole past was known,
    fewer than 1 in 10,000 of the rows listed held a wrong value.

  Do not rely on recovered rows from earlier versions; list them again. Saved Browser results
  are read anew. The rows of the database itself were right.
- **Lists and lookups in a case, with Python 3.12 or later** (every release). When two
  requests asked the case for the same thing at the same moment, each could take rows from
  the other. A list could come back short or with a row twice, a lookup could give another
  item's value, or an error could appear, and only the error was visible. It is rare in
  use. It touches what is read from the case: findings, tags, notes, recorded hashes, the
  case report. The evidence itself is not read this way.
  - **The audit log** could be reported as altered when nobody had altered it, either
    because it was misread, which passes when it is checked again, or because an entry had
    been chained to the wrong value, which stays. If a log made with an earlier version is
    reported as broken, this is one possible cause, and does not rule out the others.
  - Compare a report that matters with one written by this version.
- **Scheduled tasks on a computer with a `Windows.old` folder** (since 0.16.0). An upgrade
  leaves the Windows before it there. The task files in `Windows.old` were compared with the
  registry of the Windows in use. Ordinary tasks were reported as changed without Windows,
  which reads as tampering, and old tasks were shown with the creation and last run times of
  the present ones. A task whose file is missing from the Windows in use could go unreported
  because the old one still had it. Each Windows folder is now read with its own registry,
  and every row says which one it is from.
- **ShimCache and Amcache on such a computer.** Only one Windows folder on a volume was
  read, without saying so.
  On a used Windows 11 disk, 554 ShimCache entries of the earlier Windows were left out. All are
  now read, and each row says which one it is from. The same goes for **SRUM**.
- **Times in summer, on Linux and Mac disks.** The time zone found on such a disk was
  applied with its winter offset all year, so local times in summer were an hour out on the
  screen and in the case report. A zone that Strata had no offset for was offered as UTC.
  Strata now reads the zone's own file on the disk, with every change since 1970, and
  offers no offset if that file is missing. The times in UTC were right. In a case where
  such a zone was applied, apply it again.
- **Wallets and seed phrases.** The Crypto screen could miss a seed phrase, show a wrong
  one, or call another file a wallet. It now:
  - finds phrases written one word to a line when a word has three letters, phrases in a
    program's list with quotes, and phrases further into a file: it reads up to 64 MB of
    each file, where it had looked at the first 1 MB of text;
  - gives every stretch of words that passes the check. When words such as "wallet seed
    phrase" stood before a phrase, a stretch that passed by chance could be shown and the
    real phrase left out. Runs from the text of programs and web pages, which pass by
    chance too, are listed apart;
  - gives positions in the file. They were positions in text taken from it;
  - calls a Berkeley DB or SQLite file a Bitcoin Core wallet only when its content is one,
    and a JSON file a keystore only when it holds one;
  - says how many files were read, read in part or not readable, and what is not looked in;
  - no longer counts Ethereum-style addresses among those with a checksum that holds, and
    no longer writes private keys to the case. Cases where this screen found private keys
    with an earlier version still hold them: run it again to replace them.
- **LevelDB, on every system: local storage of Chrome, Edge, Discord and others.** Many
  keys were shown with eight stray bytes at the end, keys that had been deleted were shown
  as present with nothing in them, and values in UTF-16 were left out without a word: of 49
  keys in one Discord store, 7 were right. Older values of a key are now marked as such.
- **The date in a downloaded file's quarantine flag (Mac).** Details of a file showed it
  31 years late: a download of 2012 was dated 2043. The date in the flag itself, its bytes
  and the file's own dates were right. It is now called "Quarantine flag set", since
  programs also set the flag on files they write themselves, such as a browser's cache.
  The program's bundle identifier is shown apart from the event's.
- **Compressed files on Mac disks, opened one at a time.** macOS compresses many of its
  own files and keeps the small ones inside the file's record. On HFS+ and APFS, these
  could not be shown, exported or hashed from the file list: the export
  and hash gave an error, and the byte view stayed empty without saying why. On a used
  Mac's disk this was 148,064 of 207,374 compressed files. Searches, "hash everything" and
  the content index read them correctly. The byte view now also says why bytes are missing.
- **Deleted files on ext3 and ext4 volumes.** When a file's number had been used again,
  the content of an older file could be shown, hashed and exported under a newer deleted
  one, listed in $OrphanFiles. On a used Linux laptop this was 16 of 56,661 deleted files.
  A second fault left out deleted files whose numbers lie past the point the volume says is
  in use: 49 on the same disk.
- **Browser records from deleted files.** History, cookies, downloads and cache entries
  read from a deleted database or cache file were not marked as such.
- **Names that differ only in upper and lower case.** On Linux volumes "Cache" and
  "cache" are two files. A file looked for by its path, or the log beside a database, could
  be taken from the other one.
- **Browser cache.** Of more than 20,000 entries, those past the limit were reported as
  files that could not be read, and which were left out was a matter of chance. The latest
  20,000 are now listed, and the screen says how many there are.
- **Text in UTF-16.** The preview called text files and strings stored as UTF-16, as
  Windows often does, binary, and said that they held no printable text.

**Known limits:**

- **Deleted rows in SQLite databases.** Not every deleted row is found: in the twelve test
  databases 2,165 of 12,000 were not. A row that was written over in part with bytes that look
  right cannot be told from a whole one, so check a recovered row that matters against
  other evidence.
- **Mail and browser history on Mac disks.** The Mail screen left out Apple Mail's own
  messages (.emlx) without a word, and the Browser screen Safari's history. Strata does
  not list these yet; both screens now say how many there are and where. On a used Mac's
  disk that was 431 messages, next to the 146 that were listed.
- **What Linux itself keeps.** Strata does not read Linux's system journal, its logs,
  sign-in history, shell histories, desktop bin, recent files, SSH records, cron jobs,
  package history or saved networks. Nothing said so, and the Events and Recycle Bin screens
  only said that there was nothing. Triage now names those that are on the disk.
- **Damaged XFS and UFS volumes.** An XFS volume whose damaged superblock gives no length for the
  log gives an error and cannot be opened. A damaged UFS volume can take minutes to open.
- **Mac quarantine flags without a time** are shown with one of 1 January 1970. That date means
  that the program recorded none.
- **UFS and ZFS disks made by FreeBSD** were not compared again for this release, because
  FreeBSD's archive, where the disks come from, could not be reached. They agreed in the
  checks of 0.25.0.
- The other limits named in the notes of 0.25.0 still hold.

### Fixed

- The Browser screen took minutes on a large ext4 volume with many deleted files, and the
  file list was slow. Both are several times faster.
- An image made with Guymager and others showed when it was made as a number. It is now a
  date in UTC, and the drive's model and serial number are named.
- Discord and Spotify are named in the Browser screen.
- Firefox, Edge and Opera on macOS, and all browsers on Linux, are named in the Browser
  screen, where the name was missing. The number of databases counts those of browsers only.
- A page in Firefox's or Chrome's database that was never visited, such as a bookmark that
  came with the browser, was said to have the time of a last visit, with none shown. It now
  says that no visit is recorded.
- A ZFS pool with a damaged key record could give an error in place of its list of
  encrypted datasets.
- A Linux memory image whose kernel Strata cannot read was said to hold no Linux kernel.
  The message now says what was looked for.
- Events and shellbags from a `Windows.old` folder were read, but nothing on their rows
  told them from those of the Windows in use, which has logs and users of the same names. Rows
  now name the folder.
- A registry hive read with its transaction logs could be reported as having log entries
  "beyond a gap" that were not applied, when those entries were older and already in the
  hive. What was read from the hive was right.
- A deleted NTFS file with many names could be shown as empty although its content was
  still on the disk, when Windows had already shortened the file's list of records. This
  was one file of 24,872 on a used Windows 11 disk.

### Validation

- **Examiner validation pack for 0.26.0**
  ([docs/validation/0.26.0.md](docs/validation/0.26.0.md)). New in it: the screens, exports
  and the report, checked in a browser.

## [0.26.0] - 2026-12-28

This release corrects faults in the screens, the exports and the case report. What the
readers give was compared with what an examiner sees and saves, in a real browser, on two
disks whose content is known and on a public disk image of a used Windows XP PC. Some of the
faults gave wrong results without a word. No new kind of evidence is read.

**Look again at these, if done with 0.25.0 or earlier:**

- **Images reported as verified.** The case list and the case report showed an image as
  verified when its MD5 matched and its SHA-1 did not, or when damage was found in it. The
  message right after the check was correct. Both now give the whole verdict, with the
  stored and computed MD5 and SHA-1, and for a check made by an earlier version they
  take the damage it found from the case's audit log. Open the case and write the report
  again.
- **Cases with more than one exhibit.** If you chose another exhibit while a search,
  carving, mail, timeline or other list was still being made, the result was shown as
  the new exhibit's. Exports of bytes from the same place in two exhibits, or of another
  length, replaced one another. Files by type, saved searches and a search hit's own menu
  could open or export from the wrong exhibit. Make those lists and exports again.
- **Hashing everything, and the content index.** Both left files out by the size, date and
  name filters set on the Search screen, without saying so. If a filter may have been set,
  hash the volume and build the index again.
- **Files inside a ZIP** on a partition did not open, and the second of two with one name
  opened as the first.
- **Files opened in quick succession.** The details and bytes of the first could replace those
  of the last, beside the last one's preview, when the first took longer to read. Open a
  file again if you noted its details or bytes.
- **Compare**, if the second exhibit was added after the screen was first opened: both sides
  could be the same volume, with the answer that nothing differs. Compare them again.

**Known limits:**

- **The screens have not been checked against a used Windows 10 or 11 disk, or a used Mac disk.**
  The readers under them have been compared with other tools on such disks.
- **The screens for memory images** have not been checked in this way either.
- **Windows XP event logs (`.evt`) are not read.** The Events screen now names the ones it finds.
- The other limits named in the notes of 0.25.0 still hold.

### Fixed

- **Exports.** `manifest.csv` has a new last column that names the exhibit. An export of bytes
  cut short by the end of the image says so, and the audit log has what was asked for. A
  mark inside a file no longer offers its place as one on the disk.
- **Numbers.** Whole numbers past 9,007,199,254,740,992 in databases, the registry, the NTFS
  journals and plugin results were rounded. A `1.0` was shown as `1`, and no value (NULL) like
  an empty text.
- **Times.** Event logs, mail, marks, comparisons and the audit log name their time zone, and
  the event log and the timeline follow the one you chose. Prefetch shows every recorded
  run. The inspector shows when a file's record changed and when it was deleted.
- **Lists that are cut say so:** long texts, strings, mail, database rows, similar files, files
  by type and the audit log.
- **What could not be read is named:** browser databases, mail stores, registry hives, prefetch
  files, volumes, and the event logs of Windows XP (`.evt`), which
  Strata does not read. Before, they were left out of the list without a word.
- **Opening many files** from a large disk one after another no longer leaves the page waiting
  on "Reading…".
- **Browsing.** Cookies and downloads are shown where there is no history.
- **NTFS journals.** The records of one volume could be shown for another volume.
- **Amcache and SYSTEM.** A deleted copy of the hive could be read in place of the live one.
- **Techniques** in the report name the exhibit and the path of the file, not its number. The
  audit log says which exhibit each entry is of, and the report gives exact sizes.

### Validation

- **Examiner validation pack for 0.25.0**
  ([docs/validation/0.25.0.md](docs/validation/0.25.0.md)). New in it: the NTFS log
  applied, the timeline, NTFS volumes that must add up, and three more Windows 10 memory
  images.
- **Screens, exports and the report are checked in a browser** whenever they change
  (`tests/crosscheck_screens.py`): 67 checks of what is shown and saved against the disks.
  0.25.0 fails 48 of them. Most were written for faults already found by reading the code,
  so this is not how often 0.25.0 is wrong.

## [0.25.0] - 2026-12-27

This release corrects faults found by comparing Strata with other readers on whole public
disks and memory images. Several gave wrong results without a word. It also applies the
changes that are only in the log of an NTFS volume that was not closed cleanly.

**Look again at these, if read with 0.24.0 or earlier:**

- **Files opened, hashed or tagged inside a shadow copy or an APFS snapshot.** The bytes,
  event logs, databases, registry values, thumbnails, hashes and tags came from the same
  file on the volume as it is now, and so did exports from APFS snapshots. Open, hash
  and export them again.
- **Hashes of files in shadow copies made by Windows 8 or later.** Restore points leave most
  files outside Windows' own folders out; such a file reads as zeros or later data. Do
  not rely on such a hash unless 0.25.0 shows the file without a warning about this.
- **Hashes and tags of files on FAT and exFAT.** A file could be recorded with the hash or tag
  of a deleted one. Hash the volume again.
- **Paths below deleted folders on FAT and exFAT.** Files that are there could be listed under
  a deleted folder, and not where they are.
- **Deleted registry keys and values.** Many were missed, and some values were shown with
  content that was not theirs. Open Deleted again in any hive that matters.
- **NTFS volumes imaged from a running computer, after a crash or power cut, or after
  hibernation or Fast Startup.** The last changes were missing.
- **NTFS-compressed files whose clusters were overwritten, mostly deleted ones.** Content that
  was not the file's was shown, exported and hashed. Hash and export them again.
- **Exported folders that held two files with one path**, such as a deleted file and a later one
  of the same name. Only the last was kept. Export them again.
- **Local times in a case report**, in a zone with daylight saving. About half were an hour
  off; the UTC times were right. Write the report again if local times are quoted.
- **Timeline observations that a file seems backdated**, on NTFS files with several names (hard
  links). They could be raised wrongly or left out. Build the timeline again.
- **Raw memory images of Windows PCs** that opened as an empty disk, or that showed few
  processes or many "possibly hidden" ones. Open them again.
- **Compressed files on Mac disks** that were listed with size 0 or refused as damaged.
- **Paths on HFS+ with a "/" in a name.** It looked like another folder. Correct paths that
  are quoted.
- **Comparisons of two volumes with deleted files.** A changed file could be skipped when a deleted
  one had the same path.
- **File slack** on APFS, and on NTFS, ext and exFAT for files with space set aside beyond their
  end. It was shown at the wrong place.

Each is described below, with what gave no wrong result but did not work.

**Known limits:**

- **The log of an NTFS volume** is not used when a part that is needed is missing from it, and
  small files whose content is not in it are marked. The volume's note says so.
- **Windows memory**: processes, handles and the rest are read only for the Windows builds in
  Strata's table, or with that build's symbol file (PDB) given to it. For others it says
  that it does not know the build. On the Windows 10 builds 16299, 17134 and 17763,
  which are new in it, network connections and pages that Windows compressed in memory
  are not read, and Strata says so.
- **Files that a restore point left out** cannot be recovered from it.
- **No independent check exists for some results.** Deleted files on APFS, HFS+, XFS and Btrfs
  were checked only on volumes whose content was known, and ZFS could be compared with
  OpenZFS only.
- The other limits named in the notes of 0.24.0 still hold, apart from the log of NTFS
  volumes and deleted registry entries, which are put right here.

### Added

- **NTFS volumes that were not closed cleanly are read as Windows would recover them.** After a
  power cut, a crash, Fast Startup or when a running system is imaged, the last changes
  can be only in the volume's log (`$LogFile`). Strata now makes those changes in
  memory and undoes the ones that were not finished, so files made, renamed or deleted
  shortly before are shown as they were. The evidence is not changed. The volume's note
  says how many changes were made and what could not be. A log with a gap in the part
  that is needed is not used, and small files whose content is not in the log are
  marked. On a Windows 11 volume whose power was cut, all 325 files are now as Windows
  recovered them; 74 of them were missing or different before.
  **Look again at such volumes** if they were read with 0.24.0 or earlier.

### Fixed

- **Deleted registry keys and values were missed, and some values were shown with content
  that was not theirs.** Windows joins the space it frees in a hive, and Strata looked
  only at the start of each free area. On a public Windows 10 disk it now finds 283
  deleted keys where it found 115, and 2,230 values where it found 310. A deleted value
  whose content has been overwritten since now says so: before, what is in its place
  now was shown as its content (16 of the 310). A list that is cut because it is too
  long says so as well; it was cut at 5,000 without a word. Look again at Deleted in any
  hive that matters to a case. Keys and values that are not deleted were not affected.
- **Raw memory images of Windows PCs without a BIOS are recognised as memory** whatever
  the file is called, also when they are split into parts (`.001`, `.002`, ...). They were
  opened as a disk with nothing on it, unless the name ended in `.mem` or `.vmem`. The
  kernel of a Windows 10 build 17763 PC is in the table that processes, handles and the
  rest are read with.
- **Raw memory images whose tool left out the addresses of devices** are put together
  again. Some tools do not write the range below 4 GiB that belongs to devices, so on a
  PC with 4 GiB or more everything after it is at another address than its offset in the
  file. Strata took the offset for the address: on a public Windows 10 image it listed 7
  processes where there are 135, and named 61 others as possibly hidden. It now sees this in
  the page tables and says which range is missing; where it cannot tell, it says that the
  image is incomplete. Look again at raw images of 64-bit PCs with 4 GiB or more that
  showed few processes. Addresses behind the gap now differ from the file offsets.
- **Compressed files on Mac disks were refused although their content is there.** macOS
  also keeps the header of a compressed file (`com.apple.decmpfs`) in a stream or blocks
  of its own, as macOS 10.15's installer does for small files. Those files were listed with a
  size of 0 and called damaged; on a public macOS 10.15 disk that was 52,373 files.
  Saved versions of documents, whose content macOS keeps elsewhere, now show their size
  and say so. Look again at any APFS or HFS+ volume with files "flagged compressed".
- **On FAT and exFAT, files that are there could be listed under a deleted folder and not
  where they are.** A new folder can get the place on the disk that a deleted one had.
  File lists, searches, hash lists and the reports made from them went into the deleted
  folder first, listed the new folder's files under the deleted name, and then left them
  out where they are. On the tools partition of a used laptop that was so for 412 of 416
  files; none was missing, but the path was wrong. The timeline could have it too. Folders that
  are there now come first, and a deleted folder whose place was taken opens empty and says
  which folder is there now. Look again at paths below deleted folders on FAT and exFAT
  (USB sticks, memory cards, EFI partitions).
- **On FAT and exFAT, a file could be recorded with the hash of a deleted one.** The case kept
  hashes and tags by a file's first cluster. A deleted file and the file that has its place
  now have the same one, so both shared one entry: it had the path of one and the digests
  of whichever was hashed last, and a tag on one showed on the other. All empty files
  shared one entry too. Each now has its own. **Hash FAT and exFAT volumes again** in cases
  where a hash matters; doing so replaces the old entries. Hashes of exported files were
  right, and other file systems were not affected.
- **Tagged files, saved search hits, type mismatches and timeline events on XFS, Btrfs, ZFS,
  UDF, UFS, EROFS and ISO 9660 can be opened from their lists.** The details stayed empty
  with an error. On all file systems the list entry itself is now opened, with all its
  dates, and exporting tagged files from a disc (ISO 9660) works.
- **Comparing two volumes no longer skips a file when a deleted one has the same path.** Only one
  of the two was compared, so a change to the file that is there could be missed. The
  result also shows a changed created or accessed date, says how many folders could not
  be read, and says that content is not compared.
- **A file opened inside a shadow copy or an APFS snapshot is now the snapshot's everywhere.**
  The bytes, event logs, databases, registry values, thumbnails, hashes and tags of a
  file in a snapshot were those of the same file on the volume as it is now, and so
  were exports from APFS snapshots; nothing on the screen said so. The preview, and
  files and folders exported from shadow copies, were right. Going up a folder also
  left the snapshot without a word. Look again at what was opened or hashed inside a
  snapshot. Tags and bookmarks now keep which snapshot a file is in, in the lists and
  the report too, and hashes of files in a snapshot no longer replace those of the volume.
- **Strata says which files a shadow copy did not keep whole.** Since Windows 8, restore
  points leave most files outside Windows' own folders out. Such a file is still listed,
  but its content is zeros or later data, and its hash is not that of the file as it
  was. On one real disk that was 116,379 of 319,450 files. This is now
  said with the file and with its hash, and in the list written beside exported files.
- Opening a shadow copy for the first time no longer stops with an internal error.
- File slack is shown at its right place on APFS, and on NTFS, ext and exFAT where space is
  set aside beyond the end of a file.
- The list written beside exported files (manifest.csv) names each file that could not be
  exported, and says where one was not read to its end.
- **Exported files never replace one another.** When a folder held a deleted file and a file
  of the same name, or on Windows two names that differ only in case, exporting it wrote
  both to one place and only the last was left, though the manifest listed both. The second now
  gets a name of its own, such as "report (2).doc", and the manifest says which is which.
  Export such folders again.
- **Local times in the case report follow daylight saving, as on the screen.** The report applied
  one offset to every date, so in a zone with daylight saving about half of its local
  times were an hour off. The UTC time beside each was right, and so was the offset
  printed with it. Write the report again if local times from it are quoted. On the
  screen, only the hour after daylight saving ends was wrong once a year.
- The case report names the exhibit of each tagged file and bookmark, and prints the details of
  each audit entry in full; they were cut at 400 characters without a word.
- Hash lists written by Windows PowerShell (UTF-16) can be imported, and the first column of
  a list that starts with a byte order mark is no longer passed over.
- **Opening an E01 or Ex01 of a large disk takes far less memory and time.** The places of its
  chunks took about 4 GB of memory for each TB of the disk, so an image of several TB
  could fail to open or stop the computer. It is now about 0.15 GB for each TB of an
  E01. An E01 of a 500 GB disk opens in 2 seconds where it took 14.
- **A date in an event that is too large to be one is shown as its number.** It was left
  empty, as if the event had no such value.
- **A "/" in the name of a file on HFS+ is shown as ":"**, as macOS does in paths. Shown as
  "/" it looked like another folder in every path, export and report. On a public Mac
  disk that was 407 files and folders, web history saved by Safari among them.
- **NTFS-compressed files whose clusters were overwritten or damaged say so.** Mostly
  deleted files: other data in their clusters was run through the decompressor, and
  the result was shown, exported and hashed as the file's content without a word. The parts
  that cannot be decompressed now read as zeros, and the file's details say how many bytes
  that is. Files that are not damaged were not affected.
- **NTFS hard links: each name now has its own `$FILE_NAME` times**, in the timeline and
  its timestamp observations. A file with several names was given the times of one of them
  under every name, so an observation that a file seems backdated could be raised where the
  name's own times agree, or left out where they do not. On a public image of a Windows
  Vista PC, 22,204 names are hard links: 4,786 had the observation wrongly and 3,774 lacked
  it. Build the timeline again where such an observation matters to a case. The
  observation's text now also says how often installers and updates cause it.
- **The timeline lists the `$FILE_NAME` accessed and record-changed times**, which it left
  out without saying so.

### Validation

- **Examiner validation pack for 0.24.0**
  ([docs/validation/0.24.0.md](docs/validation/0.24.0.md)). New in it: the NTFS log, an
  NTFS volume that lost power, dynamic disks made by Windows 11, EROFS and NetBSD's
  journal.

## [0.24.0] - 2026-12-27

This release corrects places where Strata could show something as absent when it had
only not been looked at: in searches of the content index, in damaged registry hives, in
very deep folders and in the NTFS log. It also says when an NTFS volume was not closed
cleanly, and reads a few more kinds of disk.

**Look again at these, if read with 0.23.0 or earlier:**

- **"No matches" from the content index**, where there are files with more than 8 MB of
  text, files that could not be read, or exhibits of the case that were not indexed.
  Rebuild the index, or search the files themselves with "Read" set to the whole file.
- **Registry reports and artefacts from a damaged hive.** Keys and values that could not
  be read were left out without a word, and a section could be shown as empty.
- **Anything in folders more than 64 levels deep.** Searches, hashes, lists and the
  Windows records in them left it out; only the timeline said so.
- **The view of the NTFS log (`$LogFile`)**, in 0.8.0 to 0.23.0. It could miss more than
  half of the records and list a few that are not records at all.
- **NTFS volumes imaged from a running computer, after a power cut, or after Windows was
  hibernated or shut down with Fast Startup.** Recent files, renames and deletions can be
  missing, and no earlier release gave a warning.
- **UFS volumes of a NetBSD that crashed, or that were imaged while in use.** They could
  be shown as they were before the last changes.

Each is described below.

**Known limits:**

- **NTFS volumes that were not closed cleanly.** Strata now warns that the last changes
  can be only in the volume's log, but does not apply them. On a test disk whose power
  was cut while files were changing, 60 of the 325 files that Windows recovered are not
  listed and 14 are different.
- **The content index** still keeps only the first 8 MB of text of each file. Each search
  of it now says so where that matters.
- **Deleted registry keys and values**, in every release that lists them: some are missed,
  and a deleted value can be shown with content that is not its own. Windows joins freed
  areas of a hive that lie side by side, and Strata looks only at the start of each; where
  the place of a deleted value's content is in use again, it shows what is there now. On
  one public Windows 10 disk it lists 115 deleted keys of 283 that can be found and 310
  values of 2,230, and 16 of those 310 have content that is not theirs. The list also ends
  at 5,000 entries without saying so. Check a deleted entry that matters with another
  tool. Keys and values still in use are not affected.
- **QEMU disks with the older encryption** give no way to tell that a password is wrong,
  and snapshots inside an encrypted disk are listed but cannot be opened.
- **EROFS files compressed with Zstandard** were checked only on volumes built for the
  test.
- **Hardware RAID** was checked on sets whose records Linux wrote, not on disks from
  a real controller.
- **No independent check exists for some results.** ZFS could be compared with
  OpenZFS only. Deleted files on XFS, Btrfs, HFS+ and APFS were checked on volumes whose
  content was known, for lack of an accepted tool to compare with.
- The other limits named in the notes of 0.22.0 and 0.21.0 still hold, apart from
  those put right here and in 0.23.0.

### Added

- **More kinds of QEMU disk (QCOW2) are read**: encrypted ones, with their password (LUKS,
  and QEMU's older encryption, for which nothing can show that a password is wrong);
  clusters compressed with Zstandard; clusters stored in parts (extended L2 entries);
  and disks whose content is in a second file, which has to be beside them. They were
  refused before. Compared with QEMU, with no differences. The snapshots inside an
  encrypted disk are listed and cannot be opened.
- **Volumes spread over several disks that are encrypted, all or some, are read.** Systems are
  often set up with every disk encrypted by itself (LUKS) and one LVM volume group or
  one Btrfs volume over all of them. Choose the images in Assemble RAID set and ask
  what they say; Strata offers to open the encrypted disks as one. Unlock each, and
  what they hold together is listed as soon as its disks are open. Disks of the same
  volume that are not encrypted are read along with them. A Btrfs volume of
  which only one disk is unlocked now says so. Compared with Linux, with no
  differences.
- **EROFS is read**, the file system of many newer Android system partitions, also used
  for container and appliance images: files, folders, links, owners, times and
  extended attributes, with files compressed by LZ4, MicroLZMA, DEFLATE or
  Zstandard. A file that has no time of its own is shown with the time the volume
  was made, and its details say so. Compared with Linux itself on volumes of 16
  forms, and with fsck.erofs for MicroLZMA, with no differences. Zstandard was
  checked only on volumes built for the test.
- **Files that macOS compressed with LZBITMAP are read**, on APFS and HFS+. They were
  listed with a note that Strata does not read the method.
- **Earlier states of UDF discs written once are listed.** Nothing on a CD-R or DVD-R is
  erased: when files are changed or deleted on one written as a UDF drive, as
  Windows does with "like a USB flash drive", the disc gets a new table of where
  everything is, and the tables before it stay. Strata read the last alone. A folder
  "$Earlier states of the disc" now lists for each earlier table the files that no
  later one has the same, with their contents and when the table was written.
  Compared with Linux, which can be told to read a disc as it ended before, on
  discs built for the test.
- **The journal of NetBSD's UFS volumes is replayed.** On a volume that was not closed
  cleanly, the last changes can be in the journal alone. Strata applies them in
  memory and says so. The other form of the file system that NetBSD makes, with
  extended attributes, is read too.
  Compared with NetBSD 10.1, on volumes it was changing when the machine was
  switched off, with no differences.

### Fixed

- **The view of the NTFS log (`$LogFile`) missed more than half of the records**, in 0.8.0 to
  0.23.0, among them the file names in them, and could list a few that are not records at
  all. It lost its place where a page had been written over in part, did not know the
  copies that Windows keeps of the newest pages, and stopped at 200,000 records, which
  were not always the newest. On a Windows Vista disk it listed 190,082 of 443,901.
  **Look again at any NTFS log read with those versions.** The records now agree with
  what NTFS-3G's `ntfsrecover` lists, with no differences: 443,845 of them on that disk,
  and those of other published disks. No name is given any more for the operations that
  update a file name's times, which do not hold the name.
- **An NTFS volume that was not closed cleanly now says so**, as volumes with a journal on
  other systems did already. After a power cut, on an image made while Windows was
  running, or when it was hibernated or shut down with Fast Startup, the last changes can
  be only in the log. Strata does not replay that log, in any release: recent files,
  renames and deletions can be missing, and no earlier release said so. **Look again at
  such volumes.** The note is also given for a volume inside BitLocker or other
  encryption, for every file system, once it is unlocked.
- **A search of the content index says what the index does not hold.** It kept the first
  8 MB of text of each file, but said so only while it was built, and later searches were
  shown as complete, also where an exhibit of the case was not indexed at all or a file
  could not be read. **Look again at any "no matches" from the index, in all earlier
  releases**, where there are files with much text: search the files themselves with
  "Read" set to the whole file. An index from an earlier version says that it cannot
  tell, until it is rebuilt. An index of a whole disk no longer says that free space was
  never read when it held no text.
- **Damaged keys and values in a registry hive are reported.** They were left out without a
  word, in all earlier releases, and the registry report then called an empty section a
  key that held nothing. The report, the hive view, shellbags, ShimCache, Amcache, SRUM
  and scheduled tasks now say how much could not be read, and of which keys.
- **Folders nested more than 64 deep are searched, hashed and listed** like any other, as are
  the Windows records and mail in them. They were left out, and only the timeline said so. A
  folder that cannot be read is now noted with the volume's damage everywhere.
- **UFS volumes of a NetBSD that crashed, or that were imaged while in use,** could be
  shown as they were before their last changes. Strata said that the volume was not
  closed cleanly, but not that its journal held more.
- **Discs written once are no longer all reported as not closed.** Such a disc keeps a mark
  from when it was new, which says nothing of its state. When it was last written to
  is now taken from its last table.

### Validation

- **Dynamic disks made by Windows 11 were compared for the first time.** Simple, extended,
  spanned, striped and mirrored volumes, on MBR and GPT disks, are the same as Windows
  reads them, to the last byte, also with one of the disks missing where that is possible.
  Until now only disks made by Windows Server 2003 and 2008 had been compared.
- A new reference disk for later checks: an NTFS volume whose power was cut while files
  were changing, with a record of every change and of what Windows recovered.
- Both are compared with Windows on every change from now on. The NTFS log has every name
  of the changes that Windows recovered. Without the log replayed, which Strata does not
  do, 60 of the 325 files are not listed and 14 are different.
- **Examiner validation pack for 0.23.0**
  ([docs/validation/0.23.0.md](docs/validation/0.23.0.md)). New in it: UFS, LVM's own
  RAID, more RAID sets, Android super partitions, and Mac disks copied while in use.

## [0.23.0] - 2026-12-26

This release puts right the known limits that the notes of 0.22.0 named for damaged
volumes, corrects two kinds of volume that could be shown in an outdated state, and
reads more kinds of disk and more deleted files.

**Look again at these, if read with 0.22.0 or earlier:**

- **HFS+ volumes of a Mac that crashed, or that were imaged while in use.** The last
  changes were not shown, so recent files could be missing and deleted ones listed
  as present.
- **LVM volumes with a RAID 1 note (mirrors).** One could be read from a copy that
  Linux had given up on, and so be shown as it was before a disk failed.
- **Hashes and exports of files on damaged volumes** of ext2/3/4, XFS, HFS+ and APFS.
  A file whose list of blocks is damaged could be read with zeros or with content in
  the wrong place.
- **Btrfs volumes.** Content that does not match the volume's own checksums was given
  without saying so, also where a good copy was there.
- **Files on HFS+ and APFS that equal the hash of an empty file.** Three kinds of file
  that Strata cannot read were taken for empty ones.
- **BitLocker and LUKS2 volumes that refused a password you trust**, if their first
  sectors may be damaged.
- **Cases where deleted files matter**, on ext2/3/4, NTFS, HFS+ and APFS: more are
  listed than before.

Each is described below.

**Known limits:**

- **UFS on NetBSD.** The last changes to a volume that was not closed cleanly can be
  in its journal alone. That journal is not replayed; Strata says only that the
  volume was not unmounted cleanly. The form of UFS2 with extended attributes that
  NetBSD 10 can make is not recognised.
- **Write-once UDF discs (CD-R, DVD-R)**, in every release that reads UDF: only the
  newest state of the disc is listed, not earlier ones that are still on it. Such a
  disc can also be described as not closed properly when nothing is wrong with it.
- **Android "super" partitions**: a partition that holds EROFS is named, not read.
- **Hardware RAID** was checked on sets whose records Linux wrote, not on disks from
  a real controller.
- **No independent check exists for some results.** ZFS could be compared with
  OpenZFS only. For deleted files on XFS and Btrfs there is no accepted tool to
  compare with; they were checked on volumes whose content was known. So were
  deleted files on HFS+ and APFS, on volumes macOS made.
- The other limits named in the notes of 0.22.0 and 0.21.0 still hold, apart from
  those put right here.

### Added

- **UFS, the file system of FreeBSD, NetBSD and OpenBSD, is read**, both versions of
  it, and with it the disks of firewalls and storage systems built on FreeBSD. So is
  the partition table such systems keep inside one partition of the disk (a BSD
  disklabel). Files, folders, links, flags, extended attributes and snapshot files
  are shown, and names of deleted files that are still in their folder. UFS clears
  where a deleted file's content was, so that is not shown, and Strata says so.
  FreeBSD clears the names as well since July 2019 (11.3 and 12.1). A
  volume whose first superblock is lost opens by one of its copies.
  Compared with FreeBSD itself, and with Linux and Dissect on published disks of
  FreeBSD, NetBSD and OpenBSD, with no differences.
- **Snapshots kept inside a QCOW2 disk can be opened.** QEMU, Proxmox and libvirt can
  keep earlier states of a virtual disk inside its own file. Strata said how many
  there were but read only the current state. The disk's details now list each with
  its name and the time it was taken, and a button opens it as an exhibit beside
  the current disk, with its own digests. Compared byte for byte with QEMU's
  reading. The memory a snapshot of a running machine also holds is not read,
  and that is said.
- **Android images that were split for flashing are read as one.** Opening any part
  (`super.img_sparsechunk.0`, `.1` and so on) finds the others beside it by their
  numbers. Each opened alone before, with zeros where the other parts belong. The
  parts must follow one another, so files that only have similar names are not
  joined. A part that is missing or damaged is named. Compared with Android's own
  tools, with all the parts and with one gone.
- **The last changes to an HFS+ volume that was not closed cleanly are shown.** On a
  Mac that crashed, or a disk imaged while in use, the last changes can be in the
  volume's journal alone. Strata showed such a volume as it was before them, so
  recent files could be missing and deleted ones listed as present. The volume's
  details mentioned the journal, but nothing was said where the volumes are listed.
  Strata now replays the journal in memory, as macOS does when it mounts the
  volume, and says so. It says as well if the journal is damaged, or if another
  system used the volume since. The evidence is not changed.
- **The partitions inside an Android "super" partition are listed and open.** Since
  Android 10, system, vendor and product are kept as logical partitions inside one
  partition, which Strata showed as unknown. Each is now listed by its name, also
  where it is in several pieces, and the space that belongs to none is shown apart.
  If the descriptions for the two slots differ, both are listed and that is said.
  Damaged descriptions are read from their second copy. Changes that an update
  keeps in snapshots outside the partition are not read, and EROFS, the file system
  of many newer system partitions, is named but not read.
- **Unpartitioned space can be searched for lost volumes at every sector.** When an
  image is opened only the places where volumes usually start are looked at. The
  details of the unpartitioned space now have a button that reads all of it. What it
  finds is listed as a "Lost volume", kept with the case, and the search is logged.
  A volume whose first sectors are gone as well is not found this way.
- **CD images of whole sectors (`.bin`) are read when data comes after sound**, as on
  an enhanced music CD, and when the disc has several sessions or the image holds
  only one track of it. The sectors say where on the disc they are, so the `.cue` is
  not needed. A file whose content is in a session that the image does not hold is
  refused, with that reason.
- **BitLocker and LUKS2 volumes whose first sector or first header is lost are
  found and can be unlocked**, by the copies such volumes keep. The volume's entry
  says so. Checked on BitLocker volumes made by Windows 11 and LUKS2 volumes made by
  cryptsetup, with their first sectors wiped. LUKS1 keeps no copy.
- **Deleted files on HFS+ are listed**, in the folder they were in, or in
  `$OrphanFiles` when that is not known. macOS writes each change of the catalog to
  the volume's journal first, and the records found there, and in unused parts of
  the catalog, give the name, times, size and place of files that are gone. How far
  back that goes depends on how much was written since. Each says whether its
  blocks have been given to something else.
- **Deleted files on APFS are listed** in the same way. APFS writes a changed
  catalog block to a new place and leaves the old one until its space is used
  again, so the parts of the container that no file uses are gone through for
  them. This runs in the background. A block does not say which of a container's
  volumes it is from: where that cannot be told, it is left out and that is said.
  On an encrypted volume they are listed once it is unlocked.
- **More names of deleted files on NTFS**: those left at the end of a folder's own
  file record, where Windows keeps the index of a small folder. On a real Windows
  Vista disk 604 more names were found, next to 1,913 from the rest of the index.
- **Deleted files on ext2/3/4 whose folder is gone are listed**, in `$OrphanFiles` at
  the top of the volume. The inode tables, and the journal's older copies of them,
  are gone through for files that no folder names. Those with something left of
  their content come first. The others, of which ext3 and ext4 clear all but the
  times, the owner and the mode, are in a folder of their own there. Names are not
  known, so they are listed by inode number. A file that is in use and has lost its
  name, as when its folder is damaged, is listed too and is not called deleted.
  This runs in the background as it does for FAT. On the published ext3 image all
  23 such files that The Sleuth Kit finds are listed.
- **RAID 4 and linear sets are put together**, and RAID 5 with its parity on the
  first or last disk. A linear set holds its disks one after another.
- **Linux RAID sets made of other sets**, such as a stripe over mirrors, are put
  together too, up to three deep. "Read from the disks" in the RAID dialog finds
  the inner sets, then the ones they make. Checked, like the line above, against
  what Linux read from sets it made itself.
- **Linux RAID disks whose partition was deleted**, or whose partition table is
  gone, are found where the disk's own record of the set is near its start, where
  Linux puts it by default.
- **Disks from hardware RAID say so, and many can be put together.** "Read from the
  disks" reads the records of controllers that follow the DDF standard, as LSI and
  Dell PERC ones do, and Intel's (Rapid Storage): RAID 0, 1, 4, 5, 6 and 10. This was
  checked on 17 sets whose records Linux's mdadm wrote, not on disks from a real
  controller, so compare the result with what the controller showed where you can.
  RAID 50 and 60 are named, not read. Intel's records know the disks by the drives'
  serial numbers, which an image seldom has: Strata then tries the orders and takes
  the one in which the volumes can be read, and says so, or says that it cannot
  tell. Records of Adaptec, JMicron, LSI MegaRAID (IDE), NVIDIA, Promise, Silicon
  Image and VIA controllers are named, not read.
- **A single disk of such a set says so when opened**, and that what is shown of it
  is not to be relied on unless it is a mirror.
- **Windows Storage Spaces disks are named.** What the pool holds is not read.
- **LVM's own RAID volumes are read**: RAID 0, 4, 5, 6 and 10 in every layout LVM
  makes. With disks missing they are read from the others where those are enough,
  and the volume's note says what was worked out from parity. LVM volumes in
  stripes that were too large before are read as well.
- **LVM volumes with a cache on a faster disk are read as Linux reads them**, with
  the newer data in the cache in its place. Without the disk that has the cache, a
  volume is read only if the cache held nothing that the volume does not.
- **LVM thin volumes made over a volume outside their pool are read.** All of these
  were checked against what Linux read from volumes it made itself, with all disks
  and with any one or two of them missing.
- **Linux RAID 6 sets laid out as a RAID 5 with one more disk**, as a set can be after
  it was made from a RAID 5, are put together.

### Fixed

- **A Mac volume with case-sensitive names (HFSX) is no longer reported as at odds with
  the partition table.** The table has one type for both kinds of HFS+.
- **A Linux memory image with damaged page tables could use up the computer's memory**
  while the kernel's symbols were looked for. They are now looked for in parts.
- **A file whose list of blocks is damaged is no longer read with zeros, or with
  later content moved up, in the place of what is lost.** On ext2/3/4 and XFS the
  part that a damaged list described read as zeros, with a note on the file. On HFS+
  and APFS what came after a lost record was joined to what came before it, with no
  note. Such a file is now refused from that part on, with the reason, so it gets no
  hash that is not its own. The parts whose place is known can still be read.
  **Look again at hashes and exports of files on damaged volumes** of these kinds.
- **A right password or key is no longer called wrong because the first copy of a
  BitLocker or LUKS2 volume's key records is damaged.** Strata used the first copy
  that it could read, and did not check it. Each copy has a checksum, which is now
  checked, and a sound copy is used. When none is sound, the volume says so. **Try
  again volumes that refused a password you trust.** Undamaged volumes are not
  affected.
- **On HFS+ and APFS, three kinds of file no longer read as empty**: one compressed
  by a method Strata does not read (LZBITMAP), one flagged as compressed whose
  attribute is lost, and on HFS+ a hard link whose file is not found. Their details
  said so, but a hash, export or search took them for empty files. They are now
  refused with the reason.
- **An LVM mirror (RAID 1) is no longer read from a copy that was out of date.** Strata
  read the first copy that was there. Where Linux had given up on that one, as after
  its disk had failed and come back, or had not finished copying to it, the volume
  was shown as it was before, with no word of it. The records that Linux keeps of
  this are now followed, and the volume's note says which copy was read. **Look again
  at LVM volumes with a RAID 1 note**: only those with such a copy are affected.
- **Btrfs: content is checked against the checksums the volume keeps.** Where a part
  of a file does not match, and there is no other copy that does, the volume's
  damage list names the file and the place, and the content is given as it is on
  the disk. Where another copy matches, that one is read. Before, damaged content was
  given with no word of it, also where a good copy was there. Volumes made with
  xxHash checksums now have their records checked too.

### Validation

- **Examiner validation pack for 0.22.0**
  ([docs/validation/0.22.0.md](docs/validation/0.22.0.md)). New in it: user activity,
  whole operating system disks, and the project's own memory and Windows samples,
  each compared with other tools.

## [0.22.0] - 2026-12-26

This release is mostly corrections. Strata's results were compared with those of
other tools on public disks, registries and memory captures, and what was wrong is
put right here.

**Look again at these, if read with 0.21.0 or earlier:**

- **Opened folders (shellbags)**, on every version of Windows: when a folder was
  last opened, and folders that were missing or had no proper name.
- **Windows XP and Vista user activity**: the programs under UserAssist, and on XP
  most of the opened folders, were not listed.
- **The hostname in the registry report**, where it was missing.
- **Event logs that were cleared**: records left over in the file were listed as if
  they were current.
- **Windows memory captures**: DLLs, handles, memory regions (also those listed as
  possible injected code), and programs exported from memory.
- **Linux memory captures**: the environment variables of programs that change
  their own title, such as the SSH server.
- **Computers where Internet Explorer, or Edge before 2020, was used**: Strata does
  not read that history, and did not say so.
- **Disks of FreeBSD with ZFS** that were said to have no recognised file system.
- **Hashes of files on damaged volumes** that equal the hash of an empty file.
- **Formatted FAT and exFAT media**, such as memory cards, where names or times of
  earlier files matter.

Each is described below.

**Known limits:**

- **No independent check exists for some results.** ZFS could be compared with
  OpenZFS only. For deleted files on XFS and Btrfs there is no accepted tool to
  compare with; they were checked on volumes whose content was known.
- **Deleted files whose folder is gone** are looked for on NTFS, FAT and exFAT, not
  yet on ext2/3/4, HFS+ or APFS.
- **A file on a damaged volume whose list of blocks is damaged**, and not its own
  record, can still be read wrongly, so its hash is not that of the file. On
  ext2/3/4 and XFS there are zeros for what is missing, and a note on the file. On
  HFS+ and APFS what comes after a lost record is joined to what came before it,
  with no note. That was found by reading the code and shown on volumes built for
  the tests, not on a real one.
- **On HFS+ and APFS three kinds of file read as empty**, with the hash of an empty
  file: one compressed by a method Strata does not read (LZBITMAP), one flagged as
  compressed whose compression attribute is lost, and on HFS+ a hard link whose file
  is not found. The file's details show it, but its hash, export and search do not
  say so.
- **On a BitLocker or LUKS2 volume whose first copy of the key records is damaged**
  but can still be read, Strata uses that copy without checking its checksum. A right
  password or key can then be reported as wrong. Undamaged volumes are not affected.
- **On Btrfs, content that does not match the volume's own checksum** is given
  without saying so, also where another copy that matches is there. The volume's
  own records are checked, except on volumes made with xxHash checksums.
- **The Windows memory corrections** were measured on one Windows 11 capture. On the
  four public captures of Windows XP, Vista and 10 the results still agree with
  Volatility, apart from differences that are explained.
- The other limits named in the notes of 0.21.0 still hold.

### Look again, in detail

**Look again at shellbags (the list of opened folders) read with 0.21.0 or
earlier.** The time shown as "last opened" was the time the folder's own registry
key was written, which is also written when a folder inside it is opened. A folder
could so be shown as opened at a time when only one inside it was. A note above
the list said so in recent releases, but each line did not. Now "last opened" is
given only where Windows keeps it, for the latest folder in each folder. For the
others the list says that it is not recorded, and gives the time the key was
written as that. Folders' created and modified dates were right where shown.

**Look again at shellbags also for these**, found by comparing with RegRipper on
real computers' registries:

- **Windows XP**: Strata read only one of the two places XP keeps opened folders
  in, and missed the one for the computer's own drives. On one hive it listed 45
  folders of 721.
- **Folders opened inside ZIP files, on phones and cameras, and on FTP sites, and
  searches made in Explorer** had no name, or one or two odd characters for one.
  They are now named, with the dates Windows kept for them.
- **Names in Chinese, Japanese and similar scripts** were given as their short
  form, such as `58CD6~1`.
- **Dropbox's folder was called "Recent files"**, and Control Panel pages were not
  told apart. Names now come from what Windows itself records.
- Folders whose own registry key is gone, but which are still on the list of the
  folder above them, were left out.

- **"Users" in This PC on Windows XP** is the folder Shared Documents, and a user's
  name there is that user's Documents. They are now called that, and Network
  Connections in XP's Control Panel is named too.

**Look again at browser history where Internet Explorer, or Edge before 2020, was
used.** Strata does not read their history (`index.dat` and `WebCacheV01.dat`) and
did not say so. The browser page now says when a volume has it, and where, so that
it can be read with another tool.

**Look again at the registry report of Windows XP and Vista computers.** It listed
no programs under UserAssist, the record of what was started from the desktop and
Start menu, with how often and when last. They are now listed.

Two other things are put right in that report. The hostname was missing where
Windows spells the value `HostName`, as Windows 10 version 1709 does. A drive
letter of an opened TrueCrypt or VeraCrypt volume showed its target as odd
characters; it now says which it was.

**Look again at the processes of Windows memory captures where Strata lists odd
names or possible injected code.** A computer goes on running while its memory is
captured, so memory that Strata is led to can by then hold something else. Strata
took what was there as it was. On one Windows 11 capture, compared with MemProcFS
and Volatility:

- 15 DLLs and a few open objects and files had odd characters for a name. Their
  names are now left out, and Strata says why.
- 207 of about 42,000 open handles were not handles, and 9 memory regions were not
  regions. One of those was listed as possible injected code.
- Page tables of 5 processes held other data by then. A page table says where the
  memory of a process is, so what Strata showed at some of their addresses was
  other memory. Those addresses are now given as not known.
- 3 processes also listed memory regions of another process as theirs, 39 in all.

These are no longer listed, and a note on the process says that some were left out.

**Look again at programs and DLLs exported from a Windows memory capture** whose
data goes on in memory past what is in their file. Strata could put zeros or that
data where the next part of the file belongs, and say that it had been in memory.
On that capture this was 2 of 1,136 programs, by a few sectors each. Copies no
longer end with such data either, so some are shorter than before.

**Look again at event logs that were cleared.** Clearing a log leaves records in its
file that Windows no longer shows. Strata listed them as if they were current, and
did not say that the log marks itself as empty. They are still listed, as they can
matter, but each is now marked "left over", in the log and on the event timeline,
and a note on the log says so.

**Committed pages of memory regions are now shown for Windows 11 24H2 and later.**
They were left blank.

**Open again disks of FreeBSD with ZFS that Strata said had no recognised file
system.** FreeBSD makes the disks it publishes for virtual machines and clouds
with a tool that writes a ZFS pool's label in another order than ZFS does. Strata
did not see the pool, and said that the table declares FreeBSD ZFS but no
recognised file system starts there. It is now opened.

### Added

- **Folders on FAT and exFAT that nothing names any more are listed**, with what
  is in them, in a folder `$OrphanFiles` at the top of the volume. They are found
  in the free clusters, after the folder above them was deleted and written over,
  or after the volume was formatted again. Until now files in them could only be
  carved, without names or times. The search runs in the background when the
  volume is opened, and before searches, hashing and timelines; a case keeps its
  result. The folder's own name is not known, so it is called by its place.
  **Look again at memory cards and USB sticks that were formatted** where names
  or times of earlier files matter.

### Fixed

- **A file whose own record is damaged is refused, with the reason, and no longer
  read as empty.** The limit named in the notes of 0.21.0 is gone. It was seen on
  ext2/3/4 and XFS, where a damaged inode left the file listed with a size of 0 and
  with the hash of an empty file. The same is now refused on NTFS, APFS, UDF and
  ZFS. Such files are named among those that could not be hashed. **Look again at
  hashes of files on damaged volumes** where many files share the hash of an empty
  file (MD5 `d41d8cd98f00b204e9800998ecf8427e`). Sound volumes are not affected.
- **Linux memory: part of a program's title is no longer shown as an environment
  variable.** A program can write a title over its own command line, as the SSH
  server does, and a long one goes on into its environment. The end of the title
  was listed there as if it were a variable. The process now says that this has
  happened, and lists only the variables the title left. Command lines, and the
  environments of other programs, were right.

### Validation

- **Examiner validation pack for 0.21.0**
  ([docs/validation/0.21.0.md](docs/validation/0.21.0.md)). New in it: deleted
  files, damaged volumes, virtual machine disks, Apple and Android disk images,
  Windows dynamic disks, Btrfs over several disks, and shadow copies compared with
  Windows.

## [0.21.0] - 2026-12-26

**Look again at these, if read with 0.20.0 or earlier:**

- **Volumes with damage**: disks with bad sectors, incomplete images, media that
  was partly overwritten. Strata read around damaged parts of a volume's own
  records and mostly said nothing, so files could be missing from a listing or a
  search, or part of a file's content be wrong. Open the image again: damage is
  now shown, and more is read despite it. Results from sound volumes are not
  affected.
- **Btrfs volumes with damage, or with more disks missing than their RAID can do
  without.** A file whose records could not be read came out as zeros or empty.
  Hashes and exports of such files made with an earlier release may be wrong. They
  are now refused, with the reason.
- **NTFS volumes where deleted files matter.** Deleted files whose folder is gone
  too were not listed, searched or hashed, or were shown in a folder they were
  never in. They are now in `$OrphanFiles`. Files that are not deleted are not
  affected, unless the volume is damaged. The timeline also left out what was in
  deleted folders, on every file system.
- **Large NTFS volumes whose file table is in very many pieces**, and **ext4
  volumes made with the `meta_bg` option.** Files were missing, or wrong on ext4.
- **Windows dynamic disks.** Volumes that did not start at the beginning of the
  disk were missed, and a volume that goes on elsewhere was read as if it did not.
- **Disk images that were opened as raw data, with nothing recognised**: VDI disks
  that QEMU wrote, encrypted or sparse Apple images, and Android sparse images.
- **The first disk of a virtual machine that has snapshots.** It is the oldest
  state, and opened without a word about the later ones.

New are snapshots of virtual machines, Hyper-V disks copied while in use, Apple's
sparse and encrypted images, Windows dynamic disks, Btrfs over several disks,
and volumes whose first sectors or partition table are lost. Each is described
below.

**Known limits:**

- **Deleted files whose folder is gone** are looked for on NTFS only, not yet on
  FAT, exFAT, ext2/3/4, HFS+ or APFS.
- **A file whose own record is damaged reads as empty on ext2/3/4, XFS and UDF.**
  It is listed, and the volume says that the record is damaged, but the file is
  not refused as on Btrfs, so a hash of it is the hash of nothing.
- **Damage inside a file's own content** can only be noticed where the file system
  keeps checksums of it. NTFS, FAT, exFAT, ext, XFS, HFS+ and APFS have none.
  Use "Verify", which compares an image with the hashes taken when it was made.
- **Lost volumes** are looked for in the usual places, not in every sector.
  Encrypted volumes, and the parts of volumes made of several, are not opened by
  the copy of their first sectors.
- **Dynamic disks** were compared on disks that Windows Server 2003 R2 and 2008 R2
  made, not on ones from Windows 8 or later or on system disks. Storage Spaces are
  not read.
- **Btrfs over several disks** is not read where each disk is encrypted.
- **Virtual machine disks:** snapshots kept inside a QCOW2 file are named, not
  read. Snapshots as ESXi writes them were built for the tests, not taken from an
  ESXi host.
- **Encrypted Apple images** that open only with a certificate, or that use the
  encryption from before Mac OS X 10.5, are refused.

### Added

- **More deleted names on ext2/3/4**: names whose entry has lost its inode number,
  names a file had before it was renamed, and names whose number belongs to
  another file in the same folder now. Only the name is left of these, and that is
  said; they are no longer hashed as empty files.
- **Volumes that no partition table entry covers are found and opened**: after a
  partition was deleted, the table was wiped, or an earlier layout was replaced.
  They are listed as "Lost volume" with a note that says so. Until now this space
  could only be carved. The usual places are looked at (every sector of the first
  MiB, after each volume found, every MiB of the first GiB, every GiB up to 16 TiB),
  not every sector. What is left of a volume that no longer fits is named in the
  findings.
- **A volume whose first sectors are lost is opened by the copy it keeps of
  them.** NTFS, FAT32, exFAT, ext2/3/4, XFS, HFS+, APFS and Btrfs all have such
  copies. Until now nothing was recognised there, and the partition could only be
  carved. The partition's entry says which copy was used, and that a copy can be
  older than what was lost, or be from a volume that was there before. On
  ext2/3/4, lost records of where the inodes are come from their copies as well.
- **Windows dynamic disks are read.** Such a disk has a database of its own that
  says which volumes are on it; the partition table does not. Its volumes are
  now listed by the names and drive letters Windows gave them. Simple volumes,
  and one copy of a mirrored volume, open from a single disk. For volumes over
  several disks (spanned, striped, RAID 5), choose "Read from the disks" in the
  RAID dialog with the images of all of them. RAID 5 volumes are read with one
  disk missing. A volume that needs a disk that is not there is named, with the
  disk's name. **Look again at dynamic disks opened in earlier releases**: they
  showed the partition table's entry, so a volume that did not start at the
  beginning of the disk was missed, and one that goes on elsewhere was read as if
  it did not. Compared with Linux on 19 disks made by Windows Server
  (docs/CROSSCHECK-LDM-RESULTS.md).
- **Btrfs volumes over several disks are read**, as on home servers and some
  NASes: striped, mirrored, RAID 10, RAID 5 and RAID 6. Choose "Btrfs volume" in
  the RAID dialog with the images of the disks, or "Read from the disks". Until
  now only what one disk held whole could be read. With disks missing, what the
  volume keeps in copies or with parity is still read; a file that needs a
  missing disk is refused, not shown with a hole. A disk that was left out when
  the volume was last written is named, and the other copy is used. Compared with
  Linux on eight volumes over 25 disks (docs/CROSSCHECK-BTRFS-RESULTS.md).
- **Snapshots of virtual machines are read**: VMware (`.vmdk`, ESXi's among
  them), Hyper-V (`.avhdx`), VirtualBox (`.vdi`) and QEMU (`.qcow2` with a
  backing file). Such a file holds only what changed from another disk, and was
  refused; now it is read through the disks it was made from. Keep them in one
  folder and open the newest. A parent that has changed since, or is another
  disk, is refused by name. QEMU's format records only the name of the backing
  file, so there Strata says that this could not be checked. Compared with what
  QEMU and VirtualBox read, and on disks that Windows made
  (docs/CROSSCHECK-CHAINS-RESULTS.md).
- **Opening the first disk of a machine that has snapshots says so.** The file
  with the familiar name is the oldest state. It opened without a word before.
- **VMDK disks split into several files** (`-s001`, `-f001`) are read as one
  disk. One part opened by itself says that it is a part.
- **Hyper-V disks (VHDX) copied while the machine was running are read.** They
  were refused, because the newest changes to the disk's tables are only in its
  log. The log is now applied in memory, as Windows does when it opens the disk,
  and a note says so. The evidence file is not changed. The result is what
  Windows 11 itself read from five such copies, and what QEMU reads after it
  repairs one.
- **Apple's growing disk images are read**: `.sparseimage` files, `.asif` files
  (from macOS 26), and `.sparsebundle` folders, which Time Machine keeps on
  network disks. Where an `.asif` image says that parts were discarded, they read
  as zeros, and a note says that the file may still hold the old content. A sparse
  bundle is opened as one disk image: choose the folder in Strata's own file
  list, or the `Info.plist` inside it.
- **Encrypted Apple disk images are opened with their password**: `.dmg`,
  `.sparseimage` and `.sparsebundle`, with AES-128 or AES-256. Strata asks for the
  password each time and does not keep it. The case log says that the image was
  opened with one. Compared with what macOS 26 reads from images it encrypted
  (docs/CROSSCHECK-APPLE-RESULTS.md).
- **Android sparse images (`.simg`) are read.** Space that the image leaves out
  is shown as zeros, with a note, since nothing says what the device held there.
- **Apple disk images (`.dmg`) in several files, and ones with ADC compression,
  are read.** Both were refused.
- **"Verify" compares the checksums that a DMG or Android sparse image stores**
  with what is read, and says which partition does not match. Until now such an
  image was reported as storing nothing to compare.

### Fixed

- **On a damaged Btrfs volume, or one with too many disks missing, a file could be
  read as zeros or as empty** when the block that says where its content is, or
  the block with the file's own record, could not be read. Only the volume's own
  notice told of it. Such files are now refused with the reason, and hashes of
  them are not made. Sound volumes are not affected.
- On FAT, a deleted long name whose attributes had been cleared was listed as a
  file of 4 GB with an unreadable name. The file it belongs to now has that name.
- **Names of deleted files left in NTFS folder indexes are listed.** A folder's
  index keeps names, with sizes and times, long after the files are deleted and
  their records in the file table are used again. They are shown struck through in
  their folder, with what became of the file: its record belongs to another file
  now, or the file still exists under another name or in another folder. There is
  no content to such a name, and it is not hashed.
- **A file on NTFS whose own record is damaged is listed by name**, with the size
  and times that its folder has for it.
- **The timeline has the files in deleted folders.** It listed the folder and
  left out what was in it, on every file system. The listing, searches and hashes
  had them.
- **Deleted files on NTFS whose folder is gone too are listed.** When a folder
  is deleted, Windows sooner or later uses its record in the file table for
  something else. In every release so far, deleted files that had been in such a
  folder were not listed, searched or hashed, or were shown in a folder that they
  were never in. They are now in a folder named `$OrphanFiles`, which is what The
  Sleuth Kit calls it. On a disk of a Windows Vista computer that was in use for
  weeks this is 5,865 of 16,265 deleted files. Files whose folder's record is
  damaged are listed there as well. **Look again at NTFS volumes where deleted
  files matter.** Files that are not deleted are not affected, unless the volume
  is damaged.
- **A damaged volume now says that it is damaged.** In every release so far,
  Strata read around damaged or unreadable parts of a volume's own records and
  mostly said nothing, so a listing or a search could be missing files, or a file
  could be missing part of its content, without a word. Damage is now shown above
  the listing, in the folder tree, on the file it affects and with search
  results, and it is kept in the case, its audit log and its report. This covers
  NTFS, FAT, exFAT, ext2/3/4, XFS, Btrfs, ZFS, HFS, HFS+, APFS, ISO 9660 and UDF.
  Damage inside a file's own content is only noticed where the file system keeps
  checksums of it. **Look again at volumes with damage**: disks with bad sectors,
  incomplete images, media that was partly overwritten. Results from sound
  volumes are not affected.
- **More is read from damaged volumes.** NTFS: the volume's copy of the file
  table's first record is used when the record itself is damaged. FAT: the second
  copy of the allocation table is used where the first makes no sense. ext2/3/4:
  one damaged block of a folder no longer hides the names after it, and a file
  whose inode is damaged is listed by name. HFS+: one damaged part of the catalog
  no longer hides everything after it.
- **NTFS volumes whose file table is in very many pieces are read whole.** The
  part of the table described outside its first record was ignored, and files
  recorded there were not listed. **Look again at large, heavily fragmented NTFS
  volumes.**
- **ext4 volumes made with the `meta_bg` option are read.** Files outside the
  first groups were missing or wrong.
- **FAT32 volumes that use only one of their two allocation tables** are read
  from the one in use.
- **VDI disks that QEMU wrote were opened as raw data**, with the format's own
  header taken for the start of the disk, so no volume was found. The same goes
  for the content files of ESXi snapshots (`-sesparse.vmdk`), and for Parallels
  and QED disks, which are now named and refused.
- **Encrypted Apple disk images opened as raw data** if they were not of the
  usual kind (a `.sparseimage`, or one that can be written to), with nothing
  recognised. The same goes for Android sparse images. Both are now read.
- **A DMG can leave out space that was not in use when it was made.** Those parts
  read as zeros without a word. A note now says how much was left out, because
  zeros there do not show that the original disk held zeros.
- **When a case is opened, an exhibit in it that cannot be opened is named**, with
  the reason. It was left out without a word.

### Validation

- **Shadow copies are also compared with what Windows 11 reads from them**: four
  copies, with every file, its times and content, and every block. All agree but
  for blocks that no file uses, for which Windows gives no fixed answer
  (docs/CROSSCHECK.md).
- **Examiner validation pack for 0.20.0**
  ([docs/validation/0.20.0.md](docs/validation/0.20.0.md)). New in it: APFS and
  HFS+ compared with macOS itself, UDF with Linux and Windows, and LVM volumes
  over several disks.

## [0.20.0] - 2026-12-25

**Look again at these, if read with 0.19.0 or earlier:**

- **Any APFS disk (Macs since 2017).** Only the first volume of an APFS
  container was shown, and nothing said that there were others. A Mac's own disk
  has five or more, and its users' files are on the one named "Data". Open the
  image again: every volume is now listed. Files carved from the free space of
  such a disk may have been live files of a volume that was not shown.
- **Files on APFS that were copied in Finder, or saved by a program that swaps
  files when it saves.** They could read as empty, or as another file's content,
  so their contents and hashes may be wrong. Names, sizes and times were right.
  Hash and export them again.
- **Creation times of HFS+ files with several names (hard links).** The volume's
  creation time was shown in place of the file's.
- **APFS times before 1970.** They were shown as being in the 26th century.
- **Smaller:** the numbers of files and folders in an APFS volume's details were
  wrong, and on HFS+ the space of large extended attributes was searched as free
  space.
- **Discs and images that showed as unrecognised.** Those that have only UDF, as
  video DVDs, Blu-ray and Windows installation discs do, and disc images that
  keep whole sectors (`.bin`), can now be read.

New are UDF, `.bin` disc images, and LVM volumes that lie over several disks,
read from the images of all of them.

**Known limits:**

- **APFS and HFS+** were compared with macOS 26 itself, on volumes that it made
  for the purpose: names, contents, times, owners and places agree. That does
  not cover encrypted volumes, snapshots or a Mac's own system disk. Fusion
  Drives are not read.
- **UDF:** earlier versions of a disc that is written once are not read. Virtual
  and sparable partitions, as on CD-R and CD-RW, were checked only on volumes
  built for the tests. Where Windows deleted a file, its name and its content are
  listed apart, since Windows cuts the link between them.
- **`.bin` disc images:** only a first data track is read; later ones, which only
  the `.cue` file places, are not. The sectors' own error codes are not checked,
  and no image from a real CD burner was at hand.
- **LVM:** volume groups over several disks that are each encrypted are not read,
  nor are cached volumes and RAID 4, 5, 6 and 10 made by LVM itself.
- **Hyper-V disks (VHDX) copied while in use, and virtual machine snapshots** are
  not read yet.

### Added

- **Examiner validation pack for 0.19.0**
  ([docs/validation/0.19.0.md](docs/validation/0.19.0.md)). New in it: Linux
  LVM disks, Linux RAID, CD and DVD images, and Volume Shadow Copies and
  BitLocker To Go in the automatic runs.
- **UDF volumes are read**: video DVDs, Blu-ray discs, Windows installation
  discs, and USB sticks and camera cards formatted so. A disc that has only UDF
  showed as unrecognised. Deleted names are listed with what their file entries
  still say. Windows cuts the link between the two when it deletes; such files
  are in a folder at the top, whole but without their names. Named streams are
  listed and can be read. On a disc that has an ISO 9660 volume as well, the UDF
  names are shown, as Windows shows them, and a folder at the top holds the
  files that only the ISO 9660 volume lists. Checked against volumes that Linux
  wrote (docs/CROSSCHECK-UDF-RESULTS.md) and on two that Windows 11 made, one of
  them UDF 2.50, the arrangement Blu-ray discs use.
- **Disc images that keep whole sectors (`.bin`) are read.** Each 2352-byte
  sector holds 2048 bytes of data among codes and addresses, so such an image
  showed as unrecognised. Its data track is listed as a volume and read from
  the data alone, while the image, its hash and the places given in it stay
  those of the file. Sound after the data is listed as a part of its own.
- **LVM volume groups over several disks are read from all their images
  together.** Before, a volume with parts on two disks was named and not read.
  In the RAID dialog, choose the image of each disk and "Read from the disks":
  Strata finds which belong together and lists the volumes over all of them. The
  disks can themselves be in RAID sets, as in NAS boxes with drives of different
  sizes, where one volume lies over several sets of the same disks. A disk that
  is not there, or that two images are copies of, is said. Checked against
  Linux itself (docs/CROSSCHECK-LVM-RESULTS.md,
  docs/CROSSCHECK-MD-RESULTS.md).

### Fixed

**Look again at any Mac disk (APFS) read with 0.19.0 or earlier:**

- **Only the first volume of an APFS container was shown, and nothing said that
  there were others.** A Mac's own disk has five or more, and its users' files
  are on the one named "Data", which need not be the first. Every volume is now
  listed and read, with what macOS uses it for. They share the container's
  space, so carving now leaves out what any of them uses.
- **Copies made by cloning could read as empty, or as another file's content.**
  Finder clones a file when it is copied within a volume, and many programs
  exchange files when they save. Strata looked for the content under the file's
  own number, where such a file keeps it under another. Names, sizes and times
  were right; contents and hashes were not.
- HFS+: a file with several names (hard links) showed the volume's creation
  time as its own. It now shows when the file was created.
- APFS: times before 1970 were shown as being in the 26th century.
- HFS+: an extended attribute too large to be kept in the volume's own records
  is listed with its size, and the space that it takes is no longer searched as
  free space. Folders show their owner.
- The numbers of files and folders in an APFS volume's details were those of
  folders and links.

### Validation

- New reference disks made by Windows 11, for later checks: an NTFS volume with
  shadow copies, UDF volumes, and Hyper-V disks (VHDX), some of them copied
  while in use. Each comes with a record of what Windows
  itself reads from it. They change nothing in Strata by themselves.

## [0.19.0] - 2026-12-25

**Look again at these, if read with 0.18.0 or earlier:**

- **Positions in the image, in an unlocked LUKS or FileVault volume.** The
  position given for a file's bytes, and for a mark in the report, left out the
  volume's own header, usually 16 MB for LUKS2 and 2 MB for LUKS1. Contents and
  hashes were right. File positions are now right when the volume is opened
  again. Marks already made keep the old number: make them again if a report
  cites them.
- **RAID 0 sets made by Linux over disks of different sizes.** The end of the
  set was left out, with a note. Put the set together again with "Read from the
  disks".
- **Marks made after following a search hit or a carved item** while a file from
  the same volume was open. The viewer could show that file's bytes in place of
  the volume's. Check that such a mark names what you meant.
- **Positions of short symbolic links on ext2, ext3 and ext4.** They were made
  up: the target is kept in the inode. The target shown was right.
- **Disks and images that showed as unrecognised.** Linux LVM and RAID disks,
  and CD and DVD images, can now be read.

The three known faults named in the notes for 0.18.0 are the first, third and
fourth of these. A warning on EFI system partitions, that their boot record and
the partition table disagree, was false and is gone.

New are Linux LVM disks with snapshots and thin volumes, disks and sets of
Linux RAID, RAID 6 and RAID 10, and CD and DVD images (ISO 9660).

**Known limits:**

- **LVM** volumes that lie partly on a disk in another image are not read, nor
  are cached volumes, RAID 4, 5, 6 and 10 made by LVM itself, and snapshots
  whose store has filled up. Each is named with the reason. Volumes that were
  removed are not looked for.
- **RAID** sets are recognised only if Linux made them, as most NAS boxes do.
  Sets of a hardware controller must still be described by hand, and none was at
  hand to check. RAID 4, disks joined end to end, sets inside sets and Windows
  dynamic disks are not read. A RAID 0 set over disks of different sizes that is
  described by hand still ends with its smallest disk.
- **Disc images:** UDF, which video DVDs, Blu-ray and Windows installation discs
  use, is not read, and a disc that has only UDF shows as unrecognised. Images
  that keep the raw 2,352-byte sectors (`.bin`) and audio tracks are not read
  either.
- **LVM, RAID and discs** were checked against sets, volumes and discs made for
  the purpose with Linux's own tools, and three published Ubuntu discs, not
  against a real NAS or an old disc.
- **Positions in FileVault volumes** were checked on made-up volumes only.
- **Shadow copies:** the only other reader they are compared with is one whose
  description of the format Strata follows, so where that is wrong both can be.

### Added

- **Examiner validation pack for 0.18.0**
  ([docs/validation/0.18.0.md](docs/validation/0.18.0.md)). New in it: ZFS
  pools made by a NAS, BitLocker keys kept on the system drive, BitLocker To Go,
  kernel modules, open files and sockets from Linux memory, and Volume Shadow
  Copies.
- **CD and DVD images (ISO 9660) are read.** They showed as unrecognised.
  Windows (Joliet) and Linux (Rock Ridge) names are used where the disc has
  them. A disc written to more than once shows its last session, as a drive
  does, and a folder at the top lists what earlier sessions held and later
  ones replaced or removed; it is still whole. A file left out of one of the
  disc's lists of names, which some programs do not show, has a folder too, as
  have boot images. A disc image that can also start from a USB stick lists the
  disc itself beside its partitions. Checked against Linux
  (docs/CROSSCHECK-ISO-RESULTS.md). Not read yet: UDF, which video DVDs,
  Blu-ray and Windows installation discs use; the volume says so when it has
  it.
- **RAID 6 and RAID 10 sets** can be assembled, with disks missing as far as
  the set allows. What is rebuilt is said.
- **Disks from a Linux RAID are recognised**, as in most NAS boxes. A partition
  that is part of a set used to show as unrecognised; it now says which member
  of which set it is. If the set is a mirror, what the disk holds is listed and
  opens by itself, LVM on it included. "Read from the disks" in the RAID dialog
  works out the level, order, chunk size, layout and offsets from the disks
  themselves, in whatever order they are given, and says if one is missing, out
  of date or was still being rebuilt. Checked against sets made by Linux itself
  (docs/CROSSCHECK-MD-RESULTS.md).
- **Linux LVM disks.** The logical volumes of an LVM2 disk are listed by name
  after the partition they are on, and open like any partition: before, the
  disk showed as unrecognised. This includes LVM inside a LUKS partition, as
  most encrypted Linux systems are set up; its volumes appear once it is
  unlocked. Linear, striped, mirrored and RAID 1 volumes are read, in one piece
  or many, and a file's position on the disk is given for each piece. Snapshots
  open as the volume was when they were made, and thin volumes with the parts
  that were never written said to be stored nowhere. Cached volumes, other RAID
  levels, and volumes partly on a disk that is not in the image are named with
  the reason they are not read, and their raw bytes can still be searched and
  carved. Checked against Linux itself: every volume and file it wrote matches
  (docs/CROSSCHECK-LVM-RESULTS.md).

### Validation

- **Shadow copies are now compared with libvshadow** whenever the code that
  reads them changes: which there are, each one's whole content, and the files
  in it, on a volume Windows made and on 24 built to be hard to read. More real
  images are in the comparison too: a BitLocker To Go drive, and VHD, VHDX,
  VMDK and QCOW2 disks. No unexplained difference (docs/CROSSCHECK.md).

### Fixed

- **An EFI system partition no longer carries a warning** that its boot record
  and the partition table disagree. It is always FAT, so they do not.
- **RAID 0 sets that Linux made over disks of different sizes were cut
  short.** The set was taken to end with its smallest disk, with a note, and
  what Linux keeps on the rest of the larger ones was left out. It is read when
  the set is taken from the disks with "Read from the disks".
- **Going to a place in a volume while one of its files was open could show the
  file instead.** Following a search hit, a carved item or a mark to its bytes
  then landed at that offset in the open file, or on nothing at all for an image
  with no partition table. It now always shows the volume. Marks made from the
  viewer after such a jump named the file, not the volume.
- **A short symbolic link on ext2, ext3 or ext4 was given a place on the disk
  it does not have.** Its target is kept in the inode, and the text was also
  taken for a block number. The target itself was right. It is now shown as
  kept in the inode.
- **Places in the image were wrong for files and marks in an unlocked LUKS or
  FileVault volume.** The data of such a volume does not start where the volume
  does, and the position given for a file's bytes, and for a mark made in the
  volume, left that out: usually by 16 MB for LUKS2 and 2 MB for LUKS1. File
  contents and hashes were right. File positions now point at the encrypted
  bytes in the image, and a mark is given as an offset in the named volume,
  in the report too. Marks made earlier in such a volume keep the old number:
  read it as counting from the start of the volume, not the image, after
  taking off where the volume starts.

## [0.18.0] - 2026-12-25

**Look again at five kinds of evidence read with 0.17.0 or earlier:**

- **Volume Shadow Copies.** Strata found none on real Windows volumes, and gave
  no warning. If it said that a volume had none, open the volume again.
- **USB sticks and other removable drives encrypted with BitLocker To Go.**
  Strata could show one as a plain FAT32 volume with a few files, and not say
  that it was encrypted. Look again at any removable drive whose files include
  `BitLockerToGo.exe`: it can now be unlocked.
- **Images of a single encrypted volume**, with no partition table (BitLocker
  or LUKS). Once unlocked, the files were read correctly, but searches,
  carving, the hex view and exports of a range still read the encrypted bytes.
  They found nothing and gave no warning. Repeat them on such an image.
- **Disks that were GPT and were partitioned again as MBR.** Strata could show
  the old layout and leave out the real partitions. Look again at a disk whose
  GPT partitions were not recognised.
- **ZFS files, if who could open them matters.** Strata showed only the plain
  permissions of a file, and did not say that an access list decides instead.
  That concerns the Windows shares of a NAS, and pools from FreeBSD.

**The Triage view and the artefact list open again.** From 0.15.0 to 0.17.0
both gave an error on disk images. Nothing shown was wrong, the pages were not
shown, and each artefact's own page still worked.

New are BitLocker data drives opened with the key on the system drive, and
kernel modules, open files and sockets from Linux memory images.

**Known faults,** found too late for this release and in released versions
before it. Fixes are planned for the next release:

- **Image positions in an unlocked LUKS or FileVault volume.** The position in
  the image given for a file, and for a mark in the report, leaves out the
  volume's own header (usually 16 MB for LUKS2). Contents and hashes are right.
- **Going to a search hit** while a file from the same volume is open shows that
  file's bytes and not the volume's.
- **Short symbolic links on ext volumes** are given a position on the disk that
  they do not have: their target is kept in the inode.

**Known limits:**

- **Shadow copies** kept on another volume are not read, and deleted ones are
  not looked for. Windows can leave files out of a shadow copy on purpose, and
  Strata does not say so. In all but the newest one, space that was free when
  it was made can show later data. The check was on one public volume with two
  shadow copies, and on made-up layouts.
- **BitLocker To Go** was checked on one public drive with a readable
  volume in front, made by Windows. Other encryption methods, sizes and
  versions of Windows were not compared.
- **Disks with two partition tables that disagree:** the choice between them was
  checked on one public disk and on built ones. No real disk with a hybrid MBR
  was at hand. Strata names the table it did not use, and what it lists.
- **Results already saved** from an encrypted volume image are not made again by
  themselves.
- **BitLocker** keys on the system drive were checked with one Windows 11
  machine and four data drives, not with earlier versions of Windows. The keys
  Windows keeps for removable drives are not used: those still need their own
  password or recovery key.
- **Linux memory** is read for x86-64 kernels with type information (BTF). The
  kernels checked are from Debian and Ubuntu. A rootkit that also cleans up
  the other places Strata looks in would not show, so a list with nothing
  named as hidden is not proof that nothing is.
- **ZFS access lists** give users and groups as numbers, not names. One that
  was changed just before a power loss, and is only in the pool's log, is not
  shown as changed. Pools from illumos have not been tried, and TrueNAS is the
  only NAS product that has.

### Fixed

- **Searches of an unlocked volume image read the encrypted bytes.** This
  concerns an image that is a single BitLocker or LUKS volume, with no
  partition table. Once unlocked its files were listed and read correctly, but
  the hex view, searches, carving, exports of a range of bytes, the free-space
  part of the index and shadow copies still used the volume as it is stored,
  so they found nothing and gave no warning. It concerns 0.17.0 and earlier:
  repeat those steps on such an image. Encrypted partitions of a disk with a
  partition table were read correctly.
- **A disk partitioned again after being GPT could be shown by its old
  layout.** If the disk kept a sound GPT from earlier use, but its MBR is an
  ordinary one that lists the real partitions, Strata believed the GPT: the
  Windows volume of the public M57 "Terry" disk was not listed at all, and one
  unrecognised partition stood in its place. The MBR is now used, as Windows
  and Linux do, and the older GPT and what it lists are reported. It concerns
  0.17.0 and earlier: look again at a disk whose GPT partitions were not
  recognised. Disks with a GPT disk's own MBR, hybrid ones included, are read
  as before.
- **The Triage view and the list of artefacts failed on every disk image.**
  Since 0.15.0 both pages gave an error in place of their contents: the
  summary of what needs attention first (locked volumes, volumes Strata does
  not read, space outside partitions, files whose type does not match their
  name), and the list from which artefacts are chosen. Nothing they show was
  wrong; it was not shown. Each artefact's own page was not affected.
- **BitLocker To Go drives were shown as plain FAT32.** Windows leaves a small
  readable volume in front of an encrypted USB stick or other removable drive,
  holding only its reader program. Strata listed that volume's files, did not
  say that the drive was encrypted, and offered no way to unlock it. This
  concerns 0.17.0 and earlier: look again at any removable drive whose files
  include `BitLockerToGo.exe`. Checked on a
  public drive made by Windows (AES-CBC with the Elephant diffuser), which
  matches libbde byte for byte once unlocked.
- **Volume Shadow Copies were not found on real Windows volumes.** Strata
  looked for the list of snapshots in the wrong place, showed none, and gave no
  warning. This concerns 0.17.0 and every earlier version that lists shadow
  copies: if one of them said that a volume had none, look again. Snapshots are
  now listed with the identifier Windows itself shows, their time, and why they
  were made, and an older snapshot is read through the newer ones, as it has to
  be. Both snapshots of a public volume made by Windows match what libvshadow
  reads, byte for byte. A snapshot whose records are damaged is refused, and so
  is any older one that depends on it, since later data could otherwise be
  shown as old.
- **Linux memory images with a damaged symbol table** could make the process
  list fail with an error. The processes that can still be read are now
  listed.

### Added

- **ZFS access lists.** The details of a file show who may read, change or
  delete it, where ZFS keeps such a list: on the Windows shares of a NAS, and
  on FreeBSD. Users and groups are shown as numbers. Until now nothing said
  that a file had a list, and its plain permissions alone can mislead.
- ZFS pools made by a NAS (TrueNAS 27.0.1) were compared with what the NAS
  itself says of them: a RAID-Z of three disks, also with any one of them
  missing, and an encrypted mirror. The partitions of its disks are now named
  as ZFS and not as unknown.
- **Kernel modules, open files and sockets in Linux memory images.** Kernel
  modules come from four places side by side: the module list, `/sys/module`,
  the kernel's address lookup, and a scan of module memory. A module missing
  from some of them is named, since that is how a rootkit hides. A process
  shows its open files with their paths, how each was opened and where in the
  file it had got to. Network connections and sockets come from the kernel's
  own tables, for containers too, and from each process's open files. One
  that a process holds but the kernel's tables leave out is named.
- **BitLocker data drives opened with the key on the system drive.** Windows
  can open a second drive by itself, with a key it keeps in the system drive's
  registry. Unlock the system drive with its recovery key, and the unlock
  window of the data drive then offers to look for that key, also when the two
  drives are separate exhibits of the case. The case log says which drive and
  registry key it came from. A system drive opened with a key found in memory
  does not give these keys.
- **Examiner validation pack for 0.17.0**
  ([docs/validation/0.17.0.md](docs/validation/0.17.0.md)). New in it:
  BitLocker volumes from Windows 11, deleted files in small XFS folders, ZFS
  dRAID and FreeBSD pools, Linux processes, and Windows crash dumps.

## [0.17.0] - 2026-12-24

**Look again at three kinds of evidence read with 0.16.1 or earlier:**

- **BitLocker system drives of machines with a TPM.** Strata could refuse
  one even with the right recovery key. If it said "None of the three
  metadata copies parsed", that was Strata's fault and not the drive's or the
  key's: try it again.
- **XFS volumes.** Files deleted from small folders were not listed, and
  nothing said so.
- **ZFS pools from FreeBSD**, for deleted files: a file that is still there
  could be listed as deleted, and a deleted one under the wrong dataset.

New are processes from Linux memory images, network connections from Windows XP
ones, more kinds of Windows crash dump, and ZFS dRAID.

**Known limits:**

- **BitLocker** system drives with a TPM were checked by hand on one Windows
  11 machine. They still need the recovery key or another key that Strata
  can use: the TPM's own key cannot be had from an image. Volumes made by
  earlier versions of Windows were not part of this check.
- **Deleted files on XFS** are found for as long as their folder or the
  volume's log still has the name. In the check, 82 to 92 in 100 were listed,
  depending on the volume, and the content of about half to 60 in 100 of those
  had been written over. An XFS folder with no deleted files listed is not
  proof that nothing was deleted.
- **Linux memory** is read for x86-64 kernels with type information (BTF).
  Kernel modules, open files and sockets are not read yet.
- **ZFS** pools from illumos or made by a NAS product have not been tried.

### Fixed

- **ZFS: a file could be listed as deleted while it is still there**, on pools
  used with FreeBSD (TrueNAS CORE and pfSense are built on it). FreeBSD moves
  a file's time of creation back when the file is given an earlier date, and
  Strata took that for another file. For the same reason, deleted files could
  be shown under the wrong dataset. **Look again at deleted files of ZFS pools
  from FreeBSD.**
- **ZFS: the first listing of a pool could fail or be incomplete** when the
  app asked for two things at once: an error in the tree, or deleted files and
  snapshots missing until the folder was opened again.
- **ZFS log from FreeBSD**: a time of creation set just before a power loss is
  now replayed, and changed file flags are said.
- **BitLocker system drives of machines with a TPM could fail to unlock.**
  Strata recognised the drive but said "None of the three metadata copies
  parsed", and refused the right recovery key: it read only the first 4 KB of
  the key information, and the Windows 11 drive had 17 KB of it. If 0.16.1 or
  earlier said this of a drive, try it again.
- **A false warning on 64-bit complete crash dumps.** Strata said the header's
  page count (often 16,843,009) did not match the memory in the file: it read
  the count from the wrong place in the header. The memory itself was always
  read correctly.

### Added

- **XFS: files deleted from small folders are listed.** XFS keeps a small
  folder, up to about ten names, in a place where a deleted name was not found
  before, so **such folders looked as if nothing had been deleted. Look again
  at XFS volumes.** The names come from the end of the folder's record and
  from older entries in the volume's log. For a file that is still in the log,
  Strata also shows its size, owner, permissions and times as they were, and
  its content if the blocks were not used again. That includes files deleted
  from larger folders
  ([results](docs/CROSSCHECK-KNOWNXFS-FOLDERS-RESULTS.md)).
- **Linux processes in memory images** (x86-64). The running kernel's page
  tables, symbols and structure layout are all read from the image itself, so
  there is nothing to supply and nothing is guessed from a version number.
  Processes come from three places side by side: the kernel's task list, its
  PID table, and a scan of memory that also finds processes that have ended.
  One that is missing from some of them is named, since that is how a process
  is hidden. Each shows its parent, users, state and start, and for a running
  one its command line, environment, program and folder, read from its own
  memory. A program run straight from memory, with no file on disk, is named
  as Linux names it (`/memfd:name (deleted)`). Kernels built without type information (BTF), as most were before
  2020, are identified and refused with that reason. Compared with what Linux
  itself reported on a Debian 13 machine and on Ubuntu kernels from 5.15 to
  7.0, and with Volatility 3
  ([results](docs/CROSSCHECK-LINUXBOOT-RESULTS.md),
  [results](docs/CROSSCHECK-KNOWNLINUXMEM-RESULTS.md)). Kernel modules, open
  files and sockets are not read yet.
- **The Windows file cache in memory images.** *Files in memory* now also
  reads the views through which Windows caches each file. They are nearly
  always the same pages the list already had. Where the cache holds a page
  the file's data section does not show, the file gets a *File cache* row of
  its own, which can be exported by itself with a note of the ranges that came
  from memory
  ([results](docs/CROSSCHECK-FILES-RESULTS.md)).
- **More Windows crash dumps open as memory images:** live kernel dumps
  (such as Task Manager makes), and the kernel,
  kernel and user, and complete dumps that newer debuggers write. Every page
  of seven public sample dumps matches kdmp-parser
  ([results](docs/CROSSCHECK-DUMPS-RESULTS.md)). A dump that holds only
  kernel memory says so. Small and triage dumps, and kernel dumps from
  Windows 7 and earlier, are still refused.
- **Network connections in Windows XP memory images** (the SP2 and SP3
  builds in the public samples): TCP connections with both ends, and open
  sockets with when they were opened. Every row matches Volatility 2 on two
  real images; two rows it shows with impossible values are left out
  ([results](docs/CROSSCHECK-NETWORK-RESULTS.md)). As for other versions, the
  offsets are Strata's own per exact build and labelled so, and other builds
  are not read.
- **ZFS dRAID pools are read**, with one to three parity devices, with as many
  devices missing as the pool has parity, and with a failed disk whose content
  is on the pool's distributed spare. Open the disks together as a ZFS pool in
  Assemble RAID set.
- **All the free space of a ZFS pool can be searched for deleted files.**
  Strata searches the first 2 GB unasked. When there is more, the top folder
  says so, with a link that searches the rest. Files already listed keep their
  place, so bookmarks stay right, and the search is in the audit log.
- **ZFS pools from FreeBSD are checked against FreeBSD itself**
  ([results](docs/CROSSCHECK-KNOWNZFS-FREEBSD-RESULTS.md)), and FreeBSD's GPT
  partitions are named.
- **Examiner validation packs for 0.16.0 and 0.16.1**
  ([docs/validation/0.16.0.md](docs/validation/0.16.0.md),
  [docs/validation/0.16.1.md](docs/validation/0.16.1.md)). New in them: ZFS
  pools of several disks, encrypted or stopped by a power loss, scheduled
  tasks, SRUM and the search index, and Chrome and Firefox.
- **BitLocker checked against volumes Windows 11 made**
  ([docs/CROSSCHECK.md](docs/CROSSCHECK.md#bitlocker)): startup key files,
  suspended protection, FAT32 and exFAT, and volumes only partly encrypted
  or decrypted. Strata read all of them as Windows does. The machine's own
  system drive showed the fault listed under Fixed.
- **Addresses typed into Firefox** are now part of the check against a machine
  whose browsing is known; Strata reads them correctly.

## [0.16.1] - 2026-12-24

**Firefox results from 0.16.0 and earlier are incomplete.** The cache of
Firefox versions after 140 was not read, and downloads lacked their size, end
time and outcome. Read browser history again where Firefox matters to a case.
The Chrome fixes change what the list shows, not which visits or downloads
were found.

**Known limits:** cache entries that Firefox has encrypted are counted but not
read. Firefox records a page opened by another program and a form that was
sent both as "link", so Strata cannot tell them apart. The check was made with
Chrome 159 and Firefox 162 on one Windows 11 machine, without addresses typed
into Firefox and without profiles that use a password or sync.

### Fixed

- **The cache of current Firefox versions was not read**, only counted as
  files that could not be. Mozilla changed the format after Firefox 140.
  Entries without a body, such as redirects, were left out in every version.
  Both are now read; entries that Firefox has encrypted are said to be so.
  **Read browser history again where Firefox matters to a case**; saved
  results are marked as out of date.
- **Firefox downloads** now have their size, end time and whether they
  finished, and the time they started. Before, that time was when the address
  was last visited. How a Firefox page was reached is given in words, not as
  a number.
- **Chrome's "typed" is told apart.** Chrome says it of every page opened on
  purpose, such as the first page of a new profile when another program opened
  it. Visits that Chrome does not mark as from the address bar now say so.
- **Where a download was saved** is now shown in the list, for every browser.

### Added

- **Chrome and Firefox history is checked against a machine that wrote down
  what was done** ([how](docs/CROSSCHECK.md#chrome-and-firefox)): visits,
  downloads, cookies and cache, and that private windows leave none of them.

## [0.16.0] - 2026-12-24

**More of ZFS, and three new Windows artefacts.** No result from 0.15.2 is
known to be wrong. A ZFS pool that lost power, which 0.15.2 opened with a
note that its last changes were not shown, is worth opening again.

**Known limits of what is new:**

- **ZFS** was tested on pools made with OpenZFS 2.3 on Linux, and not on ones
  from FreeBSD, illumos or a NAS. dRAID and pools a disk was removed from are
  not read. At most 2 GB of free space is searched for older deleted files.
- **Encrypted ZFS datasets** are checked against the pool's checksums, but
  not against the signatures (MACs) that encryption adds. They are decrypted
  at about 4 MB a second, also with the native helper, so large files take a
  while.
- **A ZFS pool made over an exFAT, HFS or APFS volume** can still be shown as
  the older volume.
- **Scheduled tasks, SRUM and the search index** were compared on one
  Windows 11 machine used for two days. Mail in the search index was not
  checked, and other versions of Windows may differ. A program that ran for
  less than about a minute is listed in SRUM without what it read and wrote.

### Added

- **The log of a ZFS pool that lost power is replayed**, in memory, as Linux
  does when it imports the pool. Files written, changed, renamed or deleted
  in the last seconds are now shown, and before this Strata only said they
  were missing. Each file's details say what came from the log. The log does
  not record when a file was written, so Strata gives no time for that, and a
  new file's permissions can be wider than they were. Files deleted in the
  log are listed as deleted. Three pools, one of them encrypted, match what
  Linux made of them
  ([results](docs/CROSSCHECK-KNOWNZFS-LOG-RESULTS.md)). Changes to access
  lists are mentioned but not shown. If part of a log could not be applied,
  Strata says how many records, and in which dataset.
- **Encrypted ZFS datasets can be unlocked** with their passphrase, or with
  their key as a file or typed in. The window lists what is encrypted in the
  pool. One pool can hold datasets with different keys, so what you enter is
  tried on all of them and Strata says what is still locked. The rest of the
  pool can be read without a key. All six ciphers are read, and two pools
  match what Linux reported
  ([results](docs/CROSSCHECK-KNOWNZFS-LOCKED-RESULTS.md)). Keys are held for
  the session only. Deleted files in these datasets are found in the pool's
  last states, but not in its free space.
- **Scheduled tasks, SRUM and the Windows 11 search index**, three new
  artefacts in Triage. Each is checked against a Windows 11 machine that
  wrote down what was done on it.
  - *Tasks*: what each runs, when, as whom and when it last ran, from the
    task files, the registry and old `.job` files together. It says when a
    task is hidden from Windows' own tools, when its file was changed after
    it was registered, and when the file or the registry record is gone.
  - *SRUM*: what each program sent, received, read and wrote for each user,
    when it was last running and how long it was in focus, for about the
    last month or two.
  - *Search index*: the files, folders and mail Windows Search knows of, with
    dates, owner and the start of the text. Files no longer on the volume
    come first. The index of Windows 10 and earlier is not read here; it can
    be opened as a database.
- **ZFS pools of several disks are read**: stripes, mirrors, and RAID-Z1, 2
  and 3. Choose "ZFS pool" in "Assemble RAID set" and give the images you
  have, in any order; ZFS records on each disk how they fit together. RAID-Z
  is read with as many disks missing as it has parity, and where a disk has
  damaged content the parity is used to put it right, which the checksum of
  each block confirms. RAID-Z that was widened by a disk is read too, but not
  if it stopped part way. Eight pools of 42 disks match what Linux reported
  ([results](docs/CROSSCHECK-KNOWNZFS-DISKS-RESULTS.md)). dRAID is not read.
- **The examiner validation pack for 0.15.2**
  ([docs/validation/0.15.2.md](docs/validation/0.15.2.md)). New in it:
  Windows' own records checked against what was done on the machine, ZFS
  checked against Linux, and the results from earlier versions that need
  redoing.

## [0.15.2] - 2026-12-24

**Some results from 0.15.1 and earlier were wrong or incomplete and should
be redone.** If any of these matter to a case, run them again with this
version:

- **Shellbags, Amcache and ShimCache**: the newest changes could be missing
  from a machine that was imaged while running or lost power. Shellbags also
  gave wrong created, modified and accessed dates, and Amcache entries from
  recent Windows 11 were blank.
- **Any registry hive from a folder of files, a logical container or a FAT or
  exFAT volume**: its newest changes were not applied.
- **Shortcuts to files on a network share**: the folder and file name were
  missing.
- **The registry report**: USB storage had no "first seen" date, a made-up
  identifier could be shown as its serial number, and Windows 11 was called
  Windows 10.
- **Browser history**: visits could be missing, or have no address or time.
- **SRUM, Windows Search before Windows 11 and other ESE databases**: they
  could not be opened.

**Known limits of what is new:**

- **ZFS** is read from one device, or one side of a mirror. RAID-Z and
  encrypted datasets are not. It was tested on pools made with OpenZFS 2.3 on
  Linux, and not on ones from FreeBSD, illumos or a NAS.
- **A ZFS pool made over an exFAT, HFS or APFS volume** can still be shown as
  the older volume.
- **Windows' own records** were compared on one Windows 11 machine. Older
  versions of Windows may differ.

### Fixed

These were in 0.15.1 and in earlier versions. **If shortcuts, shellbags,
Amcache or the registry report matter to a case, run them again**; saved
results of the first three are marked as out of date.

- **The scan of a volume for shortcuts and jump lists ended in "Unknown
  route"** instead of showing what it had found.
- **The created, modified and accessed dates Windows keeps with an opened
  folder (shellbags) were wrong**: the date was read as the time and the time
  as the date, giving a plausible date years off, or none. They are in the
  shellbags results and the case file, not on the screen; when the folder was
  opened was right. Folders on a removable drive came under a meaningless
  identifier in place of the drive letter.
- **Shellbags, Amcache and ShimCache left out the newest changes** when these
  were still only in the registry's transaction logs, as on a machine that
  was running when it was imaged, or lost power. On our running test machine
  that was all of its shellbags. The logs are now replayed, as they already
  were for the registry itself, and a note says so.
- **Transaction logs were not found for a registry hive in a folder of files,
  a logical container or a FAT or exFAT volume.** The hive was shown without
  its newest changes, with a note that there was no log beside it.
- **The target of a shortcut to a file on a network share was given as the
  share only**, without the folder and file name.
- **Amcache entries from recent Windows 11 were blank.** It no longer records
  a path there, only the SHA-1 and the start of the name, which are now shown
  with a note.
- **"First seen" was always empty for USB storage**, and an identifier Windows
  makes up for a device without a serial number was shown as its serial
  number.
- **Windows 11 was called Windows 10** in the registry report, because the
  registry itself says so. The build number decides now, and a note says what
  the registry holds.
- **UserAssist's own totals were listed as programs that were run**, and drive
  letters of GPT disks were shown as unreadable characters.
- **ESE databases could not be opened at all.** SRUM (`SRUDB.dat`), Windows
  Search before Windows 11 and other databases of this kind ended in an
  error in every earlier version. They now open, with packed and very long
  values, several values in one column and rows in key order. A page or a
  value that cannot be read is said to be so. Every value is checked against
  Windows' own engine (`tests/crosscheck_ese.py`), at each page size.
- **Browser history could be missing visits**, in every earlier version.
  **Read browser history again if it matters to a case**; saved results are
  marked as out of date.
  - Changes still in a database's `-wal` file were not read. Firefox and some
    Chrome databases keep the newest there while the browser is open, or if
    it did not close normally. They are now read, and a note says so. Rows
    the `-wal` file deletes are listed as recovered.
  - Only 20,000 visits were read from each browser profile, without saying
    so, and not always the latest. All are now read, and when more than
    20,000 are found the list shows the latest and says how many there are.
  - Visits made before a browser update added a column had no address and no
    time.
- **The SQLite viewer** now uses the `-wal` file too, lists rows in order,
  and names every column of tables that have been changed. Long values in
  tables without row numbers were cut short or garbled.
- **A small FAT volume made over an old Btrfs volume opens as FAT.** In
  0.15.0 and 0.15.1 one of FAT12 was listed as FAT12, but opening it showed
  the files of the Btrfs volume that was there before. Listing and opening
  now agree, and show the newer one. This was tried on Linux with FAT12,
  FAT16, FAT32, ext4, XFS, Btrfs and ZFS, each made over each of the others.

### Added

- **ZFS pools on one device, or one side of a mirror, are read**: every
  dataset and snapshot, files with their owners, permissions, times and
  extended attributes, where each block is, and volumes (zvols), which are
  shown as files. A dataset is a folder of its parent and snapshots are in
  `.zfs/snapshot`, as on Linux. Each block is checked against the pool's own
  checksum, except BLAKE3, Skein and Edon-R ones, and content that does not
  match is refused. The volume's details name the computer that last used
  the pool. Pools made with OpenZFS 2.3 match what Linux reported about them
  in every one of over 121,000 checks
  ([results](docs/CROSSCHECK-KNOWNZFS-RESULTS.md)). Not read yet: RAID-Z
  and encrypted datasets.
  Files that are only in the log of a pool that lost power are not shown, and
  a note says so.
- **Deleted files on ZFS are listed**, with folders, datasets and snapshots.
  ZFS writes changes to new places and keeps a way into its last 32 to 128
  states, and Strata looks for what has gone since in each. It says between
  which times each file was deleted, and whether its content still matches
  the pool's own checksums. If it does, it is exactly as it was; a part that
  was written over is refused, not shown. Everything found on three pools
  matches what Linux had recorded before deleting it
  ([results](docs/CROSSCHECK-KNOWNZFS-GONE-RESULTS.md)). On a busy pool
  those states can cover only minutes.
- **Older deleted files on ZFS are found in free space**, where the pool's
  old records stay until the space is used again. When they were deleted is
  then not known, and one whose name is gone is listed by its number. Of 246
  deletions on three test pools 217 are now found, and all but 5 of the rest
  are a second name (hard link) of a file that stayed. Up to 2 GB of free
  space is searched, the gaps between what is in use first, and the top
  folder's details say if that was not all of it.
- **The registry report says more.** Local accounts now have their number,
  logon count, last logon, last failed logon, when the password was set and
  whether the account is disabled. UserAssist has run counts, last run and
  time in use; the Run dialog's history and recent documents are in order,
  latest first, with a time for the latest. USB storage devices have the dates
  first seen, last connected and last removed. Also new: the time zone,
  programs installed for one user, and the 32-bit start-up keys.
- **Windows' own records are checked against a machine that wrote down what
  was done on it**
  ([results](docs/CROSSCHECK-KNOWNARTEFACTS-RESULTS.md)): programs run,
  documents and folders opened, shortcuts, a USB disk, web pages, accounts and
  events on a Windows 11 machine, compared with what Strata reads from
  prefetch, event logs, the registry, shortcuts, jump lists, shellbags,
  ShimCache, Amcache and Edge.
- **LZ4, LZO, Snappy and Zstandard data with long runs of one pattern is
  unpacked much faster** where the native helper is not in use.
- **The examiner validation pack for 0.15.1**
  ([docs/validation/0.15.1.md](docs/validation/0.15.1.md)), which also
  covers 0.15.0. New in it: XFS, Btrfs, volumes that lost power and a
  Windows 11 hibernation file checked against what the machines that made
  them reported, and the results from earlier versions that need redoing.

## [0.15.1] - 2026-12-23

**Fixes one fault in 0.15.0: Windows XP memory images.** If you listed
processes from one with 0.15.0, list them again. Nothing else has changed.

### Fixed

- **Command lines and environments in Windows XP memory images are read
  again.** 0.15.0 refused nearly all of them, saying the page "holds other
  data": 75 of 77 on two public XP images. Its new check for a page that
  changed during capture did not allow for a size that XP records
  differently. Vista and later were not affected, and neither was 0.14.2.
  **If you listed processes from an XP memory image with 0.15.0, list them
  again.** The comparison with Volatility had counted these as pages only
  one tool could reach; it now fails on them.

## [0.15.0] - 2026-12-23

**Some results from 0.14.2 and earlier were wrong or incomplete and should
be redone.** If a case includes any of the following, process that evidence
again with this version, and redo any hashes, exports and searches that rest
on it:

- **Carved ZIP files**, which include .docx, .xlsx, .pptx, .jar and .apk: one
  that stores other ZIPs uncompressed was cut short, and one whose end was
  missing ran on into the next ZIP and hid that one from the list.
- **ext3 and ext4 volumes that lost power** or were not unmounted cleanly:
  recent files, renames and deletions could be missing, and files already
  deleted or renamed could still be shown. 0.14.2 said so in the volume's
  note; earlier versions did not.
- **Empty command lines and environments in memory images**: one shown as
  empty may have been unreadable instead.

**Known limits of what is new:**

- **XFS**: deleted files are listed only while their folder still holds the
  name. On the test volumes about three quarters were found in large folders
  and none in a small one, so a short list does not mean little was deleted.
- **Btrfs**: only volumes on one device are read in full. One spread over
  several devices is flagged, and files with a part on another device are
  refused. File content is not checked against the volume's own checksums,
  and opening a large volume has not been timed.
- **Plugins** are experimental. On Linux they need kernel 6.2 or later and
  are not run without it. On Windows a plugin is stopped from writing to
  evidence but not from using the network, so approve only plugins whose
  author you trust.
- **Hibernation files of Windows 8 and later** are read only for kernel
  builds in Strata's table, and have been checked against one machine,
  running Windows 11.

### Added

- **More fragmented files are rejoined when carving.** A PNG chunk or ZIP
  member broken in two places, a ZIP broken inside its own directory, and a
  PNG, ZIP or PDF whose gap holds another file of the same type now come out
  whole. As before, a file is rejoined only when its own checks bear it out:
  a PNG broken twice in one chunk must also have picture data that unpacks to
  exactly the picture's size, and a mended ZIP directory must agree with
  every member's own header. On a published 600 MB disk image, 19 fragmented
  files are rejoined where 12 were, and all 19 match the file system's copy
  exactly. Two PDFs laid out alike that could both claim one ending are left
  unconfirmed.
- **The examiner validation pack for 0.14.2**
  ([docs/validation/0.14.2.md](docs/validation/0.14.2.md)), from
  cross-check runs on the release tag. New in it: file systems, LUKS
  volumes and a Linux memory image checked against what the machines that
  made them reported, and the results from earlier versions that need
  redoing.
- **XFS and Btrfs volumes that lost power are shown as Linux would show
  them.** Their last changes are only in a log, which Linux replays when it
  mounts the volume. Strata now replays it in memory: the evidence is not
  changed, and a note says how much was applied. Six volumes stopped in the
  middle of over a thousand changes match what Linux showed after its own
  replay ([results](docs/CROSSCHECK-KNOWNLINUX-CRASHED-RESULTS.md)), as does
  an ext4 one. Where Linux stamps a file with the time of the replay, Strata
  keeps the time that is in the evidence.
- **Plugins (experimental)**: parsers written by others can be run on files
  in the evidence. They are off unless Strata is started with `--plugins`,
  and each one has to be approved at the command line; any change to it
  cancels the approval. A plugin runs in its own process, which the operating
  system stops from writing to files, and Strata compares every evidence file
  before and after. If that cannot be done, on Linux older than 6.2 for
  example, the plugin is not run. Results are always labelled as a plugin's
  and not checked by Strata, stay apart from Strata's own artefacts,
  timeline and search, and reach the report only when an examiner ticks
  them. Every run is kept in the case with the plugin's code and SHA-256
  ([docs/PLUGINS.md](docs/PLUGINS.md)).
- **Hibernation files of Windows 8 and later** (`hiberfil.sys`) now open
  as memory images. Where the header's fields are comes from the exact
  kernel build's public symbols: a file is read only when a build in
  Strata's table describes its header, and is not analysed if the kernel
  in its memory turns out to be another build. Windows leaves pages that
  are already safe in the page file out of a hibernation file; add the
  machine's page file and they are read from it, where the kernel's own
  page records say they are. Checked on a hibernated Windows 11 machine
  against what Windows itself reported: every one of 393,216 pages of
  known content reads back exactly
  ([docs/CROSSCHECK-KNOWNSTATE-HIBERFIL-RESULTS.md](docs/CROSSCHECK-KNOWNSTATE-HIBERFIL-RESULTS.md)).

- **Btrfs volumes on one device are read**: subvolumes and snapshots, files
  compressed with zlib, LZO or Zstandard, owners, permissions, times and
  extended attributes, with where each file is on the device. Three volumes
  match what Linux reported about them in all but one of some 69,600 checks,
  and in that one the content was already written over. Btrfs writes changes
  to new places and leaves the old tree blocks behind, and Strata lists
  deleted files, folders and subvolumes from those: all 809 that were
  deleted on the three volumes. It also says when a deleted file's space has
  been given to another.
- **XFS volumes are read**, versions 4 and 5: files, folders, links, owners,
  permissions, times and extended attributes, with where each file is on the
  volume. Four volumes match what Linux reported about them in every one of
  over 90,000 checks
  ([results](docs/CROSSCHECK-KNOWNLINUX-MORE-RESULTS.md)). Deleted files are
  listed by name for as long as the name is still in their folder, with
  their blocks where the inode still has them. XFS does not keep a deleted
  file's length, so the size shown is that of its blocks.

- **Deleted files on ext3 and ext4 are listed by name.** Linux wipes both
  the name and the file's block list when it deletes a file; Strata finds
  them in the journal's older copies, for as long as the journal keeps
  them, and says which transaction each came from and how many of the
  file's blocks have been given to another file since. An inode number that
  has been used again is not confused with the file that had it before.
  Against Linux's own record, all 33 files and folders deleted on the
  known-state ext3 and ext4 volumes are listed with the right name, size,
  owner, times and blocks. A file moved from one folder to another before
  it was deleted can be listed in both. ext2 has no journal, so there only
  names left by Linux before 5.13 can be found.

- **An ext volume that lost power is shown as Linux would show it.** Its
  last changes are only in the journal, and Strata now applies them in
  memory; the evidence is not written to. The volume's note says so, and
  how much was applied, as tools that do not replay the journal show such
  a volume differently. **Listings of such volumes made with earlier
  versions can lack recent files, renames and deletions.**

### Fixed

- **Carving could end a ZIP at another ZIP's end.** A ZIP that stores other
  ZIPs uncompressed was cut short at the first one's end, and one whose own
  end was gone ran on to the end of the next ZIP and hid that one from the
  list. The end record must now belong to the archive. A ZIP with no
  directory of its own left is not listed.
- **A process's command line could show as empty when the page holding
  it changed while memory was being captured.** Strata now checks that
  the block it reads is a process parameters block and, when it is not,
  says the parameters could not be read instead of showing an empty
  command line or environment.

## [0.14.2] - 2026-12-23

**Some results from 0.14.1 and earlier were wrong and should be redone.**
If a case includes any of the following, process that evidence again with
this version, and redo any hashes, exports and searches that rest on it:

- **Windows files compressed with Compact OS** (`compact /exe`, NTFS): read,
  hashed and exported as zeros.
- **Deleted files on FAT32** volumes with more than 65,536 clusters: could
  show another file's content.
- **LUKS2 volumes with 4096-byte sectors**: everything after the first 4096
  bytes was decrypted to noise.
- **Sparse files on ext2 and ext3**, where a hole is 256 blocks or longer:
  could be read short, with the content after the hole in the wrong place.

Details of each are below, with smaller corrections to owners, times and
permissions on ext volumes, hard links on NTFS, and deleted folders on FAT
and exFAT.

### Added

- **Strata is checked against what a Linux machine reported about
  itself**: ext4, ext3, ext2 and LUKS volumes it wrote
  ([results](docs/CROSSCHECK-KNOWNLINUX-RESULTS.md)), and its memory,
  captured with LiME
  ([results](docs/CROSSCHECK-KNOWNLINUXMEM-RESULTS.md)). It is the first
  real LiME image Strata has been checked on, and the first check that a
  LUKS2 volume's key is found in the memory of the machine that had it
  open. The check runs whenever these readers change.

- **Files compressed by Windows with Compact OS** (`compact /exe`, which
  Windows also uses for its own files on some machines) are now read. They
  were read, hashed and exported as zeros of the right length. All four
  methods (XPRESS4K, XPRESS8K, XPRESS16K and LZX) are read, checked against
  the content Windows itself returns. The file's details say which method
  was used. **Hashes and exports of such files made with earlier versions
  are wrong**; a file affected has a stream called `WofCompressedData`.

- **Compressed memory on Windows 11 (build 26300, x64)**: pages Windows
  had compressed in memory are now read for this kernel build, through
  the same store table as Windows 10, labelled as not from Microsoft's
  symbols. Windows 11 keeps the store differently (LZ4 instead of
  Xpress, and a moved index). On the known-state capture, 8,944 of
  13,094 compressed user pages are read and every one decompresses to a
  whole page. Windows reports nothing about what it compressed, so their
  contents have no ground truth: the counts are pinned as a self-check.
  Most of the pages not read belong to Microsoft Defender's process and
  were compressed last, as if Windows changed them while the capture ran.

- **The examiner validation pack for 0.14.1**
  ([docs/validation/0.14.1.md](docs/validation/0.14.1.md)), from
  cross-check runs on the release tag. New in it: the first comparison
  with a machine whose state was recorded (one Windows 11 virtual
  machine), and what fuzzing the readers with damaged input found.

- **A known-state check for file systems**: NTFS, exFAT and FAT32 disks
  written by Windows 11 are compared with what Windows itself reported about
  them: names, sizes, times, streams, content, positions on the disk, and
  deleted files
  ([docs/CROSSCHECK-KNOWNFS-RESULTS.md](docs/CROSSCHECK-KNOWNFS-RESULTS.md)).
  It found the problems fixed below, and runs with every change to a file
  system reader.

### Changed

- **An ext volume that was not unmounted cleanly now says so.** Its last
  changes are only in the journal, and Strata shows the volume without
  them. Before, it was shown as clean.
- **XFS and Btrfs volumes are now named** instead of being shown as
  unknown. Strata does not read them, and says so.
- **LUKS volumes Strata cannot decrypt are refused before a passphrase is
  tried**, with the reason: ciphers other than AES, integrity tags, and a
  re-encryption that was never finished. An unfinished re-encryption, or a
  volume with integrity tags, was reported as unlocked before.

### Fixed

- **LUKS2 volumes with 4096-byte sectors were decrypted wrongly.**
  Everything after the first 4096 bytes came out as noise, although the
  passphrase was accepted, so such a volume looked empty or damaged.
  cryptsetup makes volumes this way on disks with 4096-byte physical
  sectors without being asked. Listings, searches, carving and hashes of
  the decrypted contents of such a volume need redoing. LUKS1 volumes, and
  LUKS2 volumes with 512-byte sectors, were right.
- **Sparse files on ext2 and ext3 could be read wrongly.** Where a
  hole in a file was long enough to leave out a whole block of its block
  map (256 blocks or more), what came after was moved down into the hole
  and the file came out short. Hashes and exports of such
  files need redoing. ext4 files that use extents, as nearly all do, were
  right.
- **Owners on ext2, ext3 and ext4 above 65,535** were shown as another
  user: 70000 as 4464.
- **Times on ext2, ext3 and ext4** before 1970 were shown 136 years
  late, and times on ext4 after February 2106 136 years early; a time of
  exactly 1970-01-01 00:00:00 was shown as none. Times are now also shown to the
  microsecond where the volume keeps them.
- **Permissions on ext2, ext3 and ext4** now show set-user-ID,
  set-group-ID and sticky, and what a device, pipe or socket is. POSIX
  access lists have their names.
- **Deleted ext3 files recovered from the journal** could be given the
  wrong blocks when the block that mapped them had been used again. The
  journal's own copy of that block is now used where it has one.

- **Deleted files on FAT32**: when Windows deletes a file on FAT32 it clears
  the upper half of the file's first cluster number. On a volume with more
  than 65,536 clusters, which is most of them, Strata took what was left as
  the whole number, and so could show another file's content as the deleted
  file's. It now works out where the file can have been. A folder names its
  own place and is found for certain while it has not been written over. For
  a file, where more than one place fits, the nearest to the entry before it
  is taken, and the file's details say that it was a choice and between how
  many places. **Content recovered from FAT32 with earlier versions should
  be checked again.** The details also say when some of the clusters a
  deleted file is assumed to be in belong to other files now.

- **Deleted folders on FAT and exFAT**: a deleted folder whose clusters had
  been used again was listed from whatever they hold now, which could give
  a very large number of made-up entries. Such a folder is now shown empty.
  What a deleted folder still lists as present is now marked as deleted:
  Windows does not always write out that a folder was emptied first.

- **Hard links on NTFS**: a file with more than one name was listed once,
  and could be listed with the name of one link in the folder of another, a
  path that never existed. It is now listed under every name it has, and its
  details give them all. Folder listings and file counts can be higher than
  before for this reason. Windows system volumes have many hard links.

- **The label of a FAT volume** is now the one in its root folder, which
  Windows shows, not the copy in the boot sector, which Windows leaves as
  "NO NAME".

- Reading a large FAT file in parts is faster.

- **The reason for refusing an oversized request now reaches the
  browser.** Strata refuses a request body over 16 MB, or one of unknown
  length, without acting on it. It then closed the connection while the
  body was still arriving, so the browser could report a lost connection
  instead of the reason. The rest of the body is now discarded first,
  within a limit of size and time.

## [0.14.1] - 2026-12-23

### Added

- **Windows 11 memory (build 26300, x64)**: this kernel build is now in
  Strata's structure table, built from Microsoft's public symbols, so
  its processes, modules, handles, regions, hives and cached files are
  read. A memory image of a Windows 11 machine, made by the known-state
  script, was checked against what Windows itself reported at capture.
  All 552 checks agree, covering processes, command lines, loaded
  modules, environment, a held file, memory regions and registry values
  ([docs/CROSSCHECK-KNOWNSTATE-RESULTS.md](docs/CROSSCHECK-KNOWNSTATE-RESULTS.md)).
  Compressed memory is not read for this build yet.

- **Network connections on Windows 11 (build 26300)**: this build's
  tcpip.sys is now in Strata's network table. Like the others, it is
  labelled as not from Microsoft's symbols. On this build Windows 11
  tags TCP connections with a new pool tag (TTcb), so the table now
  records a build's own tag. Every listening socket, connection and UDP
  socket that Windows listed both before and after the known-state
  capture was found: 22 sockets, with the same owner, addresses, ports,
  state and creation time.

- **The examiner validation pack for 0.14.0**
  ([docs/validation/0.14.0.md](docs/validation/0.14.0.md)), from
  cross-check runs on the release tag. New in it: a self-check of the
  Windows 10 compressed store and page file entries on the public
  Windows 10 image (no other tool reads the store to compare with), and
  the limits of the new AFF4 memory, ARM64 and known-state work.
- **AFF4 data that has changed since it was imaged is reported.** Each
  block of an AFF4 file (disk or memory) is now checked against the
  checksum recorded when the image was made. Before, a changed byte in data
  stored uncompressed was shown without any warning.
- **Memory images and the native library are now fuzzed.** The readers for
  memory images, page tables, processes, handles, regions, cached files,
  network connections, registry hives, page files, the Windows 10
  compressed store and symbol files are run on thousands of damaged copies
  in CI, and the native library's decoders are compared with the Python
  ones on the same damaged input. The entries under Fixed came from this.
  The native library gave no different answer.

### Changed

- **NTFS volumes are listed about three times faster** when the native
  library is installed. The master file table is now read and decoded in
  blocks of 1,024 records by the native library. On a public Windows XP
  disk image (23,888 records, E01) the first listing went from about 0.65
  to 0.22 seconds; with its file table repeated to half a million records,
  from about 10 to 3 seconds.
  The listing itself is the same: records that need more than their own
  contents, and damaged ones, still go through the Python code, and the
  two were compared on public NTFS images and on thousands of damaged
  records with no difference. Without the native library nothing changes.

### Fixed

All of these are in 0.14.0 and earlier; most need a damaged or altered image to show.
The four public Windows memory images were read with the old and new
versions, and the differences are the ones described here.

- **One damaged file record no longer stops a whole NTFS volume from being
  listed.** If the last attribute in a record had its header cut off by the
  end of the record, listing the volume failed with an error. The rest of
  that record is now skipped, every other file is listed, and a finding
  says what was not read.
- **A damaged AFF4 image could show data at the wrong address.** Where a
  block held fewer bytes than it should, or the image's map pointed past
  the end of its data, everything after it in the same read moved forward
  into the gap. The gap now reads as zeros, what follows keeps its own
  address, and a finding says where. AFF4 images whose blocks are whole are
  not affected; the AFF4 reference images read exactly as before.
- **Possible injected code in very large memory regions was missed.** Only
  the first 256 MB of a region was looked at, and a larger one with its
  code further in was left out without a word. The pages actually in memory
  are now followed however large the region is, and a region not checked to
  its end is named.
- **A process's region tree or handle table that loops is reported.** Links
  that lead back to a region already read were skipped silently. This
  happens in real captures, as the tree changes while memory is being
  copied: two processes in the public Windows XP image have it. The process
  view now says that regions may be missing. Handles listed twice through a
  repeated table page are now listed once.
- **Damaged blocks in an XP hibernation file are reported.** Their pages
  were already read as absent, but nothing told the examiner so.
- **Exporting a file from memory no longer cuts or overfills it silently.**
  Files are written in pieces, so a large one no longer has to fit in
  memory; pages too far into the file to export (past 16 GB) are named in
  the note beside the copy. The list also says when a section is bigger
  than Strata follows, and when pages counted as in memory lie at addresses
  the image does not hold.
- **Windows is found when old page tables come first in memory.** Without a
  crash dump header, Strata tried only the first eight tables that looked
  like the kernel's. Leftover tables from exited processes could use those
  up, and the image was then reported as having no Windows kernel.
- **Damaged memory images no longer stall Strata or exhaust its memory.**
  Page tables that point at each other, a hive or bitmap with an impossible
  size, a hibernation file with a damaged block length or cut-off header,
  and a symbol file that repeats its blocks are each refused or read as far
  as they go, with the reason.

## [0.14.0] - 2026-12-21

### Added

- **ARM64 memory images (Windows on ARM)**: the page tables are walked,
  covering 4 KiB pages and 2 MiB and 1 GiB blocks, and the kernel build is
  identified. This works from a crash dump's header or from a scan for the
  self-referencing table. Pages that Windows on ARM had moved out of
  memory (in transition, in the page file, or shared) are reported as not
  read. This has been checked only on synthetic page tables, as there is
  no public ARM64 memory image. Structure reading (processes and the
  rest) needs that ARM64 kernel build's symbols, supplied as for any
  build not in Strata's table. For every architecture, a kernel image now
  counts only when its PE machine type matches the page table format it
  was found through.

- **Windows 10 and later page files** are now read beside the memory
  image, where before they were refused. These builds set a bit of the
  kernel's invalid-entry mask (read from the memory itself) in every
  entry for a page not in memory, and keep that bit's real value in the
  entry's swizzle bit. Strata now undoes this. Checked on the public
  Windows 10 image: every one of its 60,733 page file entries falls
  inside its page file, at the size the kernel records. That page file
  is not public, so the pages' contents have been checked only on
  synthetic tests. Windows 8 and 8.1 page files are still refused.

- **Windows 10 and 11 compressed memory**: pages Windows had compressed
  into its memory store (held by the MemCompression process) are now read
  wherever process memory is read, where before they showed as not in
  memory. On the public Windows 10 22H2 test image that is 73,607 user
  pages, each decompressing to exactly one 4 KiB page. A page whose
  compressed copy was itself paged out is reported as not read, with the
  reason counted in the process view. Microsoft's public symbols do not
  describe the store, so its offsets come from a table Strata keeps for
  each exact kernel build, checked against memory from that build, and
  the process view labels them as not from Microsoft's symbols. Builds
  not in that table say so and are not read; offsets are never borrowed
  from another build. The table has one build so far (Windows 10 22H2,
  19045, x64).

- **AFF4 memory images** as the pmem imagers (WinPmem, and its Linux and
  macOS siblings) write them now open as physical memory, where before
  they were refused as having no disk image. Addresses the imager did not
  capture, and pages it marked unreadable (common on Windows with
  virtualisation-based security), read as absent and are counted in the
  inspector. A page file the imager saved into the same image is offered
  in the page file list with the number the imager recorded, so pages
  swapped out at capture time are read from the copy taken at the same
  moment.

- **The examiner validation pack for 0.13.1**
  ([docs/validation/0.13.1.md](docs/validation/0.13.1.md)), from
  cross-check runs on the release tag. New in it: pages read from a page
  file compared with Volatility 3 on a real Windows XP memory image and
  the page file from the same machine's disk.

### Fixed

- **Windows 10 memory gave the wrong reason for some pages not in
  memory.** Demand-zero pages were shown as "in the page file", because
  of the invalid-entry mask described under page files above. So were entries that name no page file location
  (Windows looks those up in the process's region description) and page
  file page 1, which Windows uses as a marker. Each now has its own
  reason. The compressed store no longer counts the no-location entries
  as missing from its index.

## [0.13.1] - 2026-12-19

### Added

- **Memory images read pages the machine had moved to its page file.**
  Add the machine's disk (or its pagefile.sys) to the case beside the
  memory image, then choose its page file under Processes > Page file.
  Every memory view (processes, modules, DLLs, command lines, hives,
  regions, files) then reads those pages from the page file, including
  page tables that were paged out. Where each page file entry points is
  read from the exact kernel build's own symbols. Windows 8 and later,
  which can keep pages in a compressed store, are not read yet and say so.
  The page file on a disk is from when the disk was imaged, which may be
  later than the memory capture. The choice is in the case's audit log.
- **Windows XP hibernation files (hiberfil.sys) open as memory images**,
  including one whose header Windows cleared when the machine resumed
  (found from its first compressed block). Pages decompress as they are
  read; a block that does not decompress is reported and its pages read
  as absent. Vista and later hibernation files are refused, not guessed.

- **The examiner validation pack for 0.13.0**
  ([docs/validation/0.13.0.md](docs/validation/0.13.0.md)), from
  cross-check runs on the release tag. New in it: memory images compared
  with Volatility 3 (containers, kernel layouts, processes, modules,
  handles, hives, regions, files and network connections), the native
  sidecar compared with Strata's own code, and the public memory images
  with their hashes in the test data appendix.

### Fixed

- **A disk with an ordinary MBR and a leftover GPT at its back now shows
  its MBR partitions.** A disk once set up as GPT and later given an
  ordinary MBR can keep the old backup GPT in its last sectors. Strata
  used that backup GPT as the layout, so the real partitions (on the M57
  Patents image of Jo's laptop, the whole NTFS system volume) were not
  shown. A GPT found only at the back is now used only when sector 0 is
  the protective MBR a GPT disk carries; otherwise the MBR layout is shown
  with a note about the leftover GPT. Present in 0.13.0 and earlier.

## [0.13.0] - 2026-12-17

### Added

- **Network connections in Windows memory images** (issue 64). Lists TCP
  connections and TCP and UDP sockets with their addresses, ports, state,
  owning process and creation time. Microsoft's public symbols for
  tcpip.sys carry no structure layouts, so Strata reads them with its own
  offsets for each exact tcpip.sys build, checked against memory from a
  machine running that build, and the view says so. Every connection must
  belong to a process found in the image. Builds not in Strata's table
  (including Windows XP's) are not read. For the Windows Vista build only
  listening TCP sockets and UDP sockets are read: its connections' local
  addresses could not be confirmed.
- **Files cached in Windows memory images** (issue 64). Lists the files
  that processes held open or had mapped, with how many pages of each file
  (as data, and as a loaded program) were in memory, read through the
  kernel's own records for that exact Windows build. Any of them can be
  exported to the case's exports folder: pages that were not in memory are
  zeros, and a note beside the file lists the byte ranges that came from
  memory. The file manager's own cache is not read yet.
- **Encryption keys found in memory images** (issue 64). The memory view
  can search all captured memory for AES keys (found by their key
  schedules, nothing assumed about the operating system). A locked
  BitLocker or LUKS volume in the same case then offers to try them, and
  unlocks only if the volume's own check accepts one, including BitLocker
  volumes protected by a TPM alone. The keys are held for the session only
  and never written to the case; the log records a short fingerprint and
  where in memory the key was found.
- **Memory regions and possible injected code in Windows memory images**
  (issue 64). A process's view now lists its memory regions as the kernel
  records them: start and end, protection, private or mapped, committed
  pages and the mapped file. Regions that hold something and are either
  reserved as both writable and executable, or executable but not writable
  with a page written all the same, are listed separately as possible
  injected code, with their first bytes and whether they start with an
  executable header. Such regions are a lead to examine, not a verdict:
  script engines and .NET make them too.
- **Browse registry hives from Windows memory images** (issue 64).
  Selecting a hive in the Registry hives list opens it in the registry
  viewer, read from the captured memory, including the keys Windows keeps
  only in memory (such as CurrentControlSet). Keys and values on pages that
  were not captured are left out and the viewer says how many pages are
  missing; a value whose data was not captured is marked as not readable,
  never shown as empty. When a hive's file header was not captured and the
  kernel does not record its root key (as on Windows 10), the root key is
  taken from the hive itself: the one key marked as the root, and only if
  exactly one is; the viewer says so.
- **Registry hives in Windows memory images** (issue 64). The Processes
  view has a Registry hives list: every hive the kernel had loaded, with
  its path, when it was last written and how much of it was in the
  captured memory.
- **Open handles in Windows memory images** (issue 64). Selecting a
  process shows the handles it held: each one's type, granted access and
  what it refers to (a file with its device, a registry key's full path,
  another process or thread, or a named object). Parts of the handle table
  that were not captured are reported, not skipped silently.
- **Process tree in Windows memory images** (issue 64). The Processes view
  can show processes under their parents. A parent is named only when a
  process with the parent PID was created before the child: PIDs are
  reused, so a later holder of that PID is never shown as the parent, and
  the row says the parent is gone or its PID was reused.
- **Process environment variables in Windows memory images** (issue 64).
  Selecting a process shows its environment variables from its own block,
  including the per-drive current directories (names starting with "=").
  Where the block was not all captured, Strata says where it stops.
- **Process command lines in Windows memory images** (issue 64). Selecting
  a process shows its command line, image path and current directory, as
  the process itself recorded them, above its DLLs; where those pages were
  not captured, Strata says so.
- **Kernel modules and DLLs in Windows memory images** (issue 64). The
  Processes view has a Kernel modules list (the drivers the kernel had
  loaded), and selecting a process shows the DLLs its loader had loaded,
  each with base address, size, name and path. Both lists are the
  kernel's and the process's own, read with the exact build's layout and
  checked link by link; where a list breaks or its pages were not
  captured, Strata says so. For a 32-bit process on 64-bit Windows only
  the 64-bit DLLs are listed, and the view says so: the kernel's symbols
  do not define the 32-bit loader structures.
- **A kernel PDB you supply is kept in the case** (issue 64). For a Windows
  build that Strata does not ship symbols for, the structure layout read
  from your PDB is stored in the case with the file's name and SHA-256, so
  reopening the case does not ask for the PDB again.
- **Windows processes in memory images** (issue 64). Selecting a Windows
  memory image's physical memory now lists the processes on the kernel's
  active process list: PID, parent, name, creation and exit times, thread
  count and the address of each process object, read with the exact
  kernel build's structure layout (nothing is read without one). Every
  link in the list is checked both ways: where the list is cut or altered,
  or a page of it was not captured, that is reported where it happens, and
  the processes past the break are still listed, reached from the other
  end and marked so. Memory is also scanned for process objects by their
  pool allocations, each checked value by value through the same layout,
  and the two are shown side by side: a process found by the scan that is
  not on the list (it exited, or was unlinked to hide it) is reported,
  and stale copies of listed processes are marked as copies.
  Cross-checked against Volatility 3 on the public Windows images
  (docs/CROSSCHECK-PROCESSES-RESULTS.md).

- **Windows kernel structure layouts, for the exact kernel build only**
  (issue 64). Strata now ships the layouts of the kernel structures it
  will need for processes and modules (offsets, sizes and the addresses of
  the kernel's lists), generated from Microsoft's public symbols for each
  kernel build in the public test images, one file per exact build (PDB
  name, GUID and age). The inspector says whether the kernel in a memory
  image is one of them. For any other build you can give Strata that
  build's PDB: it is read locally, with no download and no extra
  software, refused unless its GUID and age are exactly the kernel's, and
  its path and SHA-256 are recorded in the case's audit log. A structure
  the PDB defines twice with different layouts is left out rather than
  guessed. Every structure, field and public symbol in those PDBs was
  compared with Volatility 3's own converter
  (docs/KERNEL-TABLE-RESULTS.md).

- **Memory images: the system they came from, found in the memory
  itself** (issue 64). For Windows, Strata now walks the page tables (x64,
  PAE and 32-bit) and identifies the exact kernel build from the kernel's
  own debug record (its symbol file name, GUID and age), accepting it only
  when the page tables map it inside the kernel image that names it. The
  inspector shows the system, the kernel build, where the kernel is loaded,
  the paging mode and the page table base, with where that came from. A
  crash dump header's page table base is checked before it is used. Pages
  Windows holds "in transition" are read and labelled as such. Linux
  images are recognised by their kernel version string. Cross-checked
  against Volatility 3 on XP, Vista and Windows 10 images
  (docs/CROSSCHECK-MEMORY-RESULTS.md). Processes and other structures come
  next.

- **The examiner validation pack for 0.12.0**
  ([docs/validation/0.12.0.md](docs/validation/0.12.0.md)), from
  cross-check runs on the release tag: original HFS, HFS+ made by macOS
  with compressed files, Apple Partition Map and the new carving rejoins
  are in it. The 0.11.0 pack now gives the right count of hash
  verification scenarios (129, not 130).

- **Memory images open as physical memory** (first step of memory
  forensics, issue 64): Windows crash dumps (32- and 64-bit, complete and
  bitmap dumps), LiME captures, and raw captures (recognised by the
  interrupt vector table at address 0, or a `.mem` / `.vmem` extension).
  The hex view and carving read physical addresses, addresses the capture
  holds no page for read as zeros, and the inspector shows how much was
  captured and what the dump header records (Windows build, architecture,
  kernel page table base), labelled as the header's claims. A dump cut short
  in copying, a bitmap or run total that disagrees with its header, and
  bytes after the last page are reported; overlapping LiME ranges and
  kernel, small and triage dumps are refused with the reason. Verify hashes
  the file as stored. Cross-checked byte for byte against Volatility 3 on
  public images (docs/CROSSCHECK-MEMORY-RESULTS.md). No processes or other
  memory analysis yet.

### Changed

- **Event logs and the memory key search are faster when the optional
  native module is installed.** Reading a Windows event log (the log view
  and the event-log sweep) is about 5x faster, and searching a memory
  image for encryption keys goes from about 40 seconds to about 1 second
  per GB. The results are the same as before, checked against the
  pure-Python code on public and synthetic logs and on deliberately
  damaged ones; a record the native code cannot decode exactly as Strata's
  own code would is decoded the usual way. No native module: no change in
  behaviour.
- **Compressed data reads much faster when the optional native module is
  installed.** NTFS compressed files (LZNT1), compressed prefetch files
  (LZXpress Huffman), Apple compressed files and disk images (LZVN and
  LZFSE), and AFF4 images with Snappy or LZ4 chunks are now decompressed by
  the native sidecar, as are the CRC-32C checks on VHDX metadata and the
  Fletcher-64 checks on every APFS block. Measured 20x to 140x faster than
  pure Python (tests/bench_native.py), with byte-identical output, checked
  against the pure-Python decoders on generated and deliberately damaged
  data. Damaged data is still reported with the same wording as before,
  because anything the native decoder refuses is decoded again in pure
  Python. No native module: no change in behaviour.

### Fixed

- **A damaged compressed prefetch file could stall the scan.** A corrupted
  length inside an LZXpress-compressed prefetch file could ask for a copy
  of up to 4 GiB, which Strata built byte by byte (minutes of work and
  gigabytes of memory) before cutting it to the file's real size. Only the
  bytes the file can hold are now produced; the decoded result is the same.
- **Creating a case no longer stalls on slow disks.** A new case's tables
  were written one commit at a time, over a hundred flushes to disk, which
  on Windows could take tens of seconds. The layout is now written in one
  step (about 20 flushes in all), and a layout that fails to write leaves
  nothing half-made.

## [0.12.0] - 2026-12-16

### Added

- **The examiner validation pack for 0.11.0**
  ([docs/validation/0.11.0.md](docs/validation/0.11.0.md)), from
  cross-check runs on the release tag: FileVault, Eric Zimmerman's tools
  and image hash verification against ewfverify are new in it.

- **Original HFS ("Mac OS Standard") volumes are now read**, as found on
  floppies, CDs and the disks of classic Mac OS machines: the folder tree,
  both forks (the resource fork as a stream), files in more than three
  pieces, Finder type and creator, and slack. HFS records times in the
  local time of the Mac that wrote them, so they are shown as recorded,
  with no time zone, and the volume's findings say so. Names are read as
  Mac Roman. An HFS+ volume stored inside an HFS wrapper (as Mac OS 8.1 to
  10.4 formatted disks for older Macs) is now opened too; before, neither
  was recognised. Cross-checked against hfsutils and machfs, which agree
  on every name, size and content, on dfVFS's public HFS test image and on
  volumes written by hfsutils and by machfs; the wrapper against The Sleuth
  Kit ([#50](https://github.com/switch-nz/strata/issues/50)).
- **HFS+ and APFS files compressed with decmpfs types 9 and 10 (stored
  uncompressed) are now read**; they were listed with no contents before.
  The layout is the one libfshfs and apfs-fuse read, and libfshfs agrees
  on the contents. LZBITMAP (types 13 and 14) is now named when a file uses
  it, though still not decompressed.
- **JPEG, GIF and PDF files split across unallocated space are now
  rejoined.** Until now only PNG and ZIP files were rejoined when another
  file's data sat in the middle of them, because only their checksums
  could confirm where the gap was. A PDF is now rejoined when every object
  and cross-reference section lands exactly where its cross-reference table
  records it with the gap out, and the compressed stream the gap falls in
  inflates whole; a break that nothing confirms is not joined. A GIF or
  JPEG is rejoined only across a gap that is plainly not picture data at
  both ends (empty, text, mostly zeros or another file's start), when its
  compressed data then decodes all the way to its end and exactly one way
  of rejoining it does: for a GIF, every picture's codes valid and coming
  to exactly its pixel count; for a JPEG, every block complete and every
  restart marker in place up to the end marker. PDF and GIF rejoins show
  "Rejoin confirmed by" with the check used (`verified_by`: `pdf_xref` or
  `gif_lzw`). A rejoined JPEG is not shown as confirmed (`split_by`:
  `jpeg_decode`, no `verified_by`): a JPEG has no checksum, and in tests
  with real camera photos a block of another photo from the same camera,
  left where one of the photo's own blocks was lost, sometimes decoded in
  its place. Its notice says what was checked and to look at the picture
  for a band or a brightness shift at the join. A gap made of other
  photos is not rejoined, and the photo is carved as before. On the DFTT
  carving test 2 image this takes the ext2 indirect blocks out of all six
  JPEG, GIF and PDF files, which now match their published hashes (one did
  before); on `nps-2009-canon2-gen6`, four of the photos carved as partial
  are now carved whole, the rest of each found past the photo written into
  their gap. Progressive JPEGs, PDFs with cross-reference streams, and
  JPEGs broken inside their headers are not rejoined.
- **Disks partitioned with an Apple Partition Map are now read**: the
  disks of Macs before the move to Intel, Mac-formatted iPods, and Mac CDs
  (maps counted in 512- or 2048-byte blocks). Each partition is listed with
  its name and type from the map; the map's own entry and driver
  partitions are labelled as such (and flagged if a filesystem is found
  in one anyway), and free space is shown as unpartitioned. Before, such a disk showed no
  partitions at all. A damaged map entry stops the map there, with a
  finding. A disk that carries both an MBR and a map (hybrid CD and USB
  images) is still shown by its MBR, with a finding that the map is there
  too. Cross-checked against libvsapm and The Sleuth Kit on dfVFS's
  apm.dmg, made by macOS, and on disks partitioned by parted.

### Fixed

- **Carving "unallocated space only" on an HFS+ volume carved the whole
  volume**, files in use included, because Strata had no list of the HFS+
  space in use and went on without one. HFS+ (and HFS) now give that list,
  and the carve's audit entry records how many ranges in use were left out.

- **HFS+ symbolic links were listed as ordinary files** holding the target
  path. They are now listed as symbolic links, as macOS, libfshfs and The
  Sleuth Kit show them. Found by cross-checking a volume made by macOS.

- **Every HFS+ or APFS file compressed into its resource fork with LZVN or
  LZFSE carried a false note** that its block table "lists one block more
  than its size implies". The table's last entry is where the data ends,
  as Apple and afsctool write it, not another block. The contents were
  read correctly.

- **The slack of an HFS+ file was reported in the wrong place** whenever
  the file's last run was longer than one block: the offset pointed into
  the file's own data. It now follows the file's last byte.

## [0.11.0] - 2026-12-16

### Changed

- **Exports now go into the case folder by default.** An export with no
  folder chosen is written to `exports` inside the case, not to a
  `strata-export` folder beside the evidence, so Strata no longer writes
  to the evidence media unless the examiner picks a folder there.

### Added

- **An examiner validation pack for each release**
  ([docs/validation](docs/validation/README.md)). One page per release
  says what Strata was cross-checked against, on which public test images
  (each listed with its sha256), what came out, what is not covered, and
  how to repeat every check on your own system, as an input to your own
  tool validation. It records cross-checking against other open-source
  tools, not an independent validation.

- **FileVault 2 volumes now unlock with a password or recovery key.** Both
  kinds macOS has written are read: encrypted APFS volumes (macOS 10.13
  on), and Core Storage volumes (Mac OS X 10.7 to macOS 10.12). An
  encrypted APFS volume was listed as empty before; a Core Storage volume
  was not recognised at all. A Core Storage system volume keeps its key
  material on the Recovery HD beside it, not in the volume: Strata finds
  that file (EncryptedRoot.plist.wipekey) on the same disk and logs which
  one it used, or takes a copy the examiner points it at. The case log
  records which user or recovery key unlocked the volume, as for BitLocker
  and LUKS. Checked against libfvde and libfsapfs on the dfVFS project's
  FileVault test volumes, which agree byte for byte. Not covered: Fusion
  Drives (Core Storage across two disks), and Macs whose key is held by
  the T2 or Apple silicon security chip with no password wrapping it
  ([#56](https://github.com/switch-nz/strata/issues/56)).
- **Photos whose end was overwritten are now carved as partial files
  instead of being left out.** A JPEG or PNG with no end, because another
  file was written over the rest of it or it was cut off, used to be
  refused, so the surviving picture was not listed at all. Strata now keeps
  the part that is checked to still be the photo and stops at the sector
  where it is not: for JPEG, the headers must parse and the compressed data
  is followed to the first sector that is empty, text, mostly zeros or the
  start of another file, the first marker that cannot be in it, or the point
  where a restart marker was due and never came; for PNG, every chunk up to
  the first that fails its CRC. Nothing is added to the bytes, so a viewer
  shows the lost part as missing. The hit is flagged "partial" and records
  why it stops (`partial.reason`), exports as `…-partial.jpg`, and is
  labelled so in marks; the carve's audit entry counts partial hits. A JPEG
  whose data turns into something else before a later end marker is now
  carved as partial too, where before it ran on to that marker with the
  other data inside it. On the camera card `nps-2009-canon2-gen6` this
  recovers the eight photos PhotoRec and Strata dropped; Foremost returns
  seven of them with part of the next file appended. To carve only whole
  files, send `"partial": false` with the carve request.
- A test that opens every supported evidence type, drives the whole
  application over it and confirms the evidence is byte-identical
  afterwards, with the same timestamps and permissions, and that nothing
  opened it for writing.

### Fixed

- **Strata refuses to write onto evidence.** An export, manifest, report
  or new case aimed at an evidence file, one of its segments or parent
  disks, or anywhere inside an evidence folder is refused before anything
  is written, including through a link. A folder opened with a trailing
  slash no longer puts its default case folder inside itself.

- **Verify no longer reports a clean match over a damaged E01 or Ex01.**
  Image verification was cross-checked against libewf's ewfverify on good
  and deliberately damaged images. Strata never matched a hash over the
  wrong bytes, but it missed damage to the image's structure: a missing,
  duplicated or misnumbered segment, a failed section or table checksum,
  a stored hash that was zeroed or cut off (shown as "no stored hash"),
  and a last segment that does not end properly. Each is now an integrity
  finding on the image, and a missing middle segment no longer shifts the
  data after it to the wrong offsets. Segments are ordered by the number
  inside each file, so renamed segments read correctly. Good SMART (.s01)
  and EWF-S01 images with incompressible data no longer read part of a
  chunk as zeros. The verify result now gives one verdict (verified,
  verified with findings, mismatch, or no stored hash) together with the
  findings, and the message after verifying says which.

- **Unlocking a LUKS2 volume with a password now takes seconds instead of
  many minutes when the native sidecar is installed.** Unlocking from the
  app never used the sidecar for the Argon2id key derivation that
  cryptsetup uses by default, so one volume could take over ten minutes;
  the sidecar now derives it (about 3 seconds for cryptsetup's 1 GiB
  default). The unlock progress bar no longer moves during that step. The
  keys are the same either way, and without the sidecar Strata still
  derives them in pure Python.

- **Exporting from an AD1 image works on Windows.** An item whose path
  holds a character Windows does not allow in a file name, such as the
  colons in an AD1's top folder, could not be exported there. The exported
  name now replaces those characters; the manifest keeps the original path.

- **A refused request on a network-served case now always gets its
  refusal.** When Strata is served to the network and a request was turned
  away (no access token, wrong host or origin), the connection was closed
  with the request's body still unread. On Windows that close becomes a
  reset, so the browser or script could see "connection aborted" instead
  of the 401, 403 or 421 explaining why. Strata now reads a small body (up
  to 64 KB) before closing; nothing about what is refused has changed.

Found by cross-checking against Eric Zimmerman's tools (PECmd, LECmd,
JLECmd, EvtxECmd, RBCmd, AppCompatCacheParser, AmcacheParser, MFTECmd) on
their published test files; see `docs/CROSSCHECK-EZ-RESULTS.md`.

- **ShimCache from Windows XP to 8.1 is now read.** Only the Windows 10
  and 11 layout was read. Windows 7 and 8 caches were taken for one another
  and gave no entries, or a thousand made of unrelated bytes; XP, Vista and
  Server 2003/2008 caches were not recognised. All are now read, 32- and
  64-bit, with whether the entry was executed where Windows 7 and 8 record
  it, and XP's cache is found under its own key. The Windows 10 format
  before the Creators Update is no longer labelled Windows 8.1.

- **Windows 7 and 8 jump lists now list their entries.** Their DestList
  (version 1) was reported as not implemented. And on Windows 10 and 11, an
  entry carrying a property store no longer throws the entries after it
  out of line.

- **Amcache from Windows 7, 8 and Server 2012 (the File layout) showed a
  timestamp as the file size and the size as the version.** The value
  numbers are now read as published: size, version, link date and the
  file's modified and created times.

- **Event logs: text with a quote or an ampersand lost the rest of the
  record.** Windows writes such characters as entity references; Strata
  stopped at the first one without saying so, dropping every later value
  of the record (HTTP headers in CAPI2 logs, command lines, XML in event
  data). They are now read in text and in attribute values.

- **Forwarded and exported event logs are now decoded.** Records written
  without templates (Windows Event Forwarding writes them so) showed no
  event id, provider, channel or data. All 653 records of the evtx crate's
  ForwardedEvents sample now read.

- **Event logs: a record with an impossible size no longer loses the rest
  of its chunk.** Reading resumes at the next record, and a finding says
  where (114 of 449 records were lost in one published sample).

- **Event data with the same name twice keeps both values** where they
  differ (Security 4648 has two LogonGuid values); the second was lost.

- **Event data of type SizeT is shown in hex** (`0x24c`), as Windows shows
  it, rather than in decimal.

- **Hexadecimal event data is shown as Windows shows it**, in lower case
  and without leading zeros: a logon ID reads `0x3e7`, not
  `0x00000000000003E7`, so it matches Event Viewer and other tools when
  searched for or compared side by side.

- **NTFS: a file name longer than its attribute's declared content** (seen
  in deleted records) is read whole rather than cut short.

## [0.10.0] - 2026-12-15

### Added

- **Files split into three or more fragments are now rejoined.** Until now
  only a file in exactly two pieces was rejoined; with more, the hit came
  out with the unrelated data between the pieces spliced into it. A PNG or
  ZIP is now rejoined across up to seven gaps in unallocated space, each
  gap placed only where it makes the chunk or member it breaks agree with
  its CRC, and the whole file is checked again at the end. Any type ended
  by a footer is split around every still-allocated extent between its
  header and footer, as it already was around one. A hit now lists every
  gap, and records which CRCs confirmed the rejoined file; a split around
  allocated extents that no CRC confirms is shown as unverified. A file
  found inside the gap of a rejoined file is no longer hidden as part of
  it. Two breaks inside one PNG chunk or one ZIP member are not attempted,
  and such a file is left as before
  ([#66](https://github.com/switch-nz/strata/issues/66)).
- **PNG and ZIP files split into two fragments in unallocated space are
  now rejoined.** Until now a gap was only recognised when it was a
  still-allocated extent; when both fragments, and the unrelated deleted
  data between them, sit in unallocated space, the hit came out with that
  data spliced into the middle. For PNG and ZIP, where the format carries
  CRCs, Strata now looks for the one sector-aligned gap whose removal makes
  every CRC agree and splits the hit there: a PNG's chunk CRCs, and a ZIP's
  member CRC (the gap's size is read from where the central directory says
  it starts against where it actually does). The hit is flagged
  "fragmented" as before, and records which check confirmed the split. A
  split that no CRC confirms is not made, and other types are left as
  before ([#66](https://github.com/switch-nz/strata/issues/66)).
- The comparison against independent readers (`tests/crosscheck.py`) now
  also runs over 28 published test images made by Windows, macOS, Linux,
  cameras, an iPod, FTK Imager and dc3dd (`--public`), and uses The Sleuth
  Kit as a second, separately written reference for NTFS, FAT, exFAT, ext and
  HFS+, libfsapfs for APFS, and libvsmbr and The Sleuth Kit for MBR
  partition tables. The first run is written up in
  `docs/CROSSCHECK-RESULTS.md`: containers, GPT, ext, exFAT, APFS and HFS+
  agree; it found three places where Strata reads FAT and MBR disks
  differently from Windows and both references, which are not fixed yet.
- The comparison against independent readers now covers artefacts as well
  as disks (`tests/crosscheck.py --artefacts`): registry hives against
  libregf, python-registry, regipy and Dissect; event logs against libevtx,
  python-evtx and Dissect; prefetch against libscca; shortcuts against
  liblnk; PST and OST against libpff; and Office 97-2003 files and jump
  lists against olefile and libolecf. It runs over 390 published test files
  from those projects and from Eric Zimmerman's tools. Shortcuts, OLE2
  files, mail stores and registry hives agree; the prefetch and event log
  faults it found are fixed below. Results are in
  `docs/CROSSCHECK-ARTEFACTS-RESULTS.md`.
- The comparison against independent tools now covers encryption, AFF4,
  carving, more mail and two real Windows XP disks: 14 BitLocker volumes
  (Windows Vista to 10) against Dissect, libbde and dislocker, 10 LUKS
  volumes against Dissect and libluksde, the 6 AFF4 reference images
  against pyaff4, the Enron PST and two Outlook.com OSTs against libpff,
  and carving against PhotoRec, Foremost and Scalpel on the DFTT carving
  tests (with their published answer keys) and two camera cards
  (`tests/crosscheck.py --carve`). The two Windows disks (about 69,000
  files and folders) agree with libfsntfs and The Sleuth Kit. The
  BitLocker, LUKS, AFF4 and carving faults it found are fixed below. Results are in
  `docs/CROSSCHECK-MORE-RESULTS.md`.

### Fixed

- **The browser history scan and the SQLite viewer work again.** Both
  failed as soon as they reached a SQLite database, so since 0.6.1 the
  browser history, downloads and cookies view found nothing, and opening
  a database in the SQLite viewer ended in an error. Nothing in a case
  was wrong; these views were simply unavailable.

- **Potentially damaged event log records are now marked.** Windows writes
  a record's size at both its ends; where the two differ, the record was cut
  short or partly overwritten, typically in a log recovered from a shadow
  copy, and its fields may mix in another record's bytes (a garbled
  provider or channel). Such a record is still shown, marked "potentially
  damaged" in the log viewer and the events timeline, with a finding for
  the log. Before, it looked like any other record; libevtx, python-evtx
  and Dissect do not show it at all.
- **Event data arrays read as their values.** An empty string in a string
  array kept no place, so the values after it shifted; arrays of booleans
  and of SIDs were shown as hexadecimal. They now read as the strings,
  true/false values and SIDs they hold, in order.
- **Carving now recovers camera photos, and sizes Office 97-2003 files.**
  Checked against PhotoRec, Foremost and Scalpel on published carving
  test images:
  - a JPEG holding an EXIF thumbnail or preview, which is nearly every
    camera photo, was not carved: Strata took the thumbnail's start for the
    start of the next file and gave up on the photo. What was carved
    instead was the smaller preview image stored inside it, from part-way
    into the file. On the two camera cards tested, every photo came out
    only as its preview; on the DFTT test, 2 of 4 photos were missed. The
    photos are now carved whole, from their real start;
  - DOC, XLS, PPT and MSG files are now cut to their real size, read from
    their own allocation table, instead of a fixed 4 MB or up to the next
    file's start; all three Office files on the DFTT test now match the
    published MD5s;
  - Windows Media (WMV, WMA, ASF) files and QuickTime movies that do not
    start with an `ftyp` box are now carved.
  On the DFTT carving test Strata now recovers 7 of the 8 published files
  exactly (PhotoRec 6, Foremost 4, Scalpel 2); the eighth is a WAV whose
  published copy has one byte more than its header declares.
- **LUKS2 volumes made by cryptsetup can now be unlocked.** Strata read
  the key size in the LUKS2 header as bits when cryptsetup writes bytes,
  so every real LUKS2 volume failed with an error before the password was
  even checked; and a passphrase that is not valid text could not be
  used. Both are fixed, and AES-ECB volumes are now read too. Ten
  cryptsetup-made LUKS1 and LUKS2 volumes (AES-XTS, AES-CBC with plain
  and ESSIV IVs, ECB, PBKDF2 and Argon2id, several key slots) now decrypt
  to the same bytes as Dissect does.
- **BitLocker volumes now read the way Windows shows them.** Checked
  against fourteen Windows-made volumes (Dissect's test data), read with
  Dissect, libbde and dislocker:
  - a startup key or recovery key file (`.BEK`) now unlocks the volume;
    Strata derived the key from it the way it does from a password, so it
    never did;
  - the BitLocker metadata areas now read as zeroes, as in every other
    tool, instead of as decrypted noise;
  - a volume Windows had only partly encrypted, or that uses "used disk
    space only" encryption (the Windows 10 and 11 default), is no longer
    decrypted where Windows never encrypted it: those blocks, which can
    hold old deleted data, used to read as noise and now read as they are
    on disk. Such volumes were also labelled "BitLocker To Go", which they
    are not;
  - a volume BitLocker was turned off on opens with no key;
  - Windows Vista BitLocker volumes are now recognised and unlocked.
- **AFF4 images written by Evimetry and the aff4 imagers are now read.**
  Strata refused all of the published AFF4 reference images: it looked
  for a stream's data only under the volume's own name, where pyaff4
  puts it, not under the stream's own name, where those tools do, and it
  read only zlib-compressed chunks, not Snappy or LZ4. Both are read now,
  and every reference image agrees with pyaff4 byte for byte and with the
  per-chunk MD5s the imager recorded. One volume of a striped set is
  still refused, rather than read with the other volume's data as zeroes;
  a pre-standard `.af4` image is refused with a reason instead of being
  opened as a raw disk.
- **Prefetch run counts and last-run times are now right for Windows XP,
  2003, Vista, 7 and 10.** Only Windows 8's layout was read correctly.
  Elsewhere the run count came from the wrong offset (0 for XP to 7 and for
  many Windows 10 files, or a nonsense figure such as 1,200,000,000), Vista
  and 7 showed a second "run time" made of unrelated bytes (often a date in
  1601), XP and 2003 listed no files or volumes at all, and on Vista and 7
  every volume after the first was misread. Each version is now read from
  where it keeps these fields. All 54 of Eric Zimmerman's published test
  prefetch files now agree with libscca.
- **Event log records now show their EventData and UserData values where
  they had been read as empty.** Most Security and Operational records
  carry their event data as a second template nested inside the first, and
  the first record in a chunk to use that template defines it in place.
  Strata did not step over that definition, so it read the field names but
  every value as empty: across the 43 published test logs compared, 6,915
  of 105,727 records. Found by comparing with python-evtx on those logs.
- **Event log chunks after a zeroed or damaged chunk are now read.** A chunk
  without a signature used to end the log, so every record after it was
  missing (on a log recovered from a shadow copy, 5 of 1,160 records; on
  one with a damaged chunk, 254 of 270). The chunk is now skipped, its
  records are still lost, and the log's findings say where it was. libevtx,
  python-evtx and Dissect all read past it the same way.
- **ZIP files with more than one member are carved.** Each member's local
  header repeats the ZIP signature, and carving treated the second one as
  the start of a new file, so the archive's end record was never in reach
  and the hit was dropped. Only single-member archives (and the trailing
  member of a longer one, when it happened to fall on a sector boundary)
  were being recovered.
- **Logical partitions are no longer missed when an extended boot record
  describes more than one.** Strata read only the first entry of each
  record as a partition and the second as the link to the next, so a disk
  edited to hold a partition in another entry (DFTT test image 1) showed
  four of its six partitions. Every entry is now read, as Windows, Linux
  and The Sleuth Kit do, and a finding names any record that is laid out
  differently from the standard. Disks examined before may have partitions
  that were not listed.
- **FAT short names are shown in lower case where Windows shows them so.**
  Windows NT and later store a name such as `desktop.ini` as `DESKTOP.INI`
  with a flag saying to show it in lower case; Strata ignored the flag and
  showed `DESKTOP.INI`. Names now match what the user saw, and what The
  Sleuth Kit and libfsfat report. Content was always right, but names and
  paths in earlier reports, exports and searches of FAT volumes may be in
  upper case.
- **A FAT volume shorter than its boot sector says is now read, not
  refused.** A volume imaged or partitioned without its last sectors (DFTT
  test image 6 is one sector short) gave "No supported filesystem found".
  It is now opened, as Windows, The Sleuth Kit and libfsfat do, as long as
  its data area starts inside it. The partition, and the volume's own
  findings, say how many sectors are missing and from which cluster
  content is absent, or that the missing part holds no cluster at all.
- **Damaged or deliberately malformed evidence no longer crashes the APFS,
  NTFS, registry hive and PST readers.** It is refused or skipped with a
  finding instead. An APFS image cut short inside a volume superblock or
  B-tree node is reported as unreadable rather than failing with an internal
  error. An NTFS compressed file whose header claims an implausible
  compression unit is reported as undecodable instead of exhausting memory.
  A registry value whose big-data cell is truncated reads as empty, and a
  PST whose index pages or contents tables are corrupt is opened with the
  damaged parts left out. All were found by coverage-guided fuzzing.
- **Malformed AFF4, Ex01, VHDX and LUKS images are refused or read with a
  finding instead of crashing or exhausting memory.** An AFF4 image whose
  Zip directory claims a member far larger than the file, or an impossible
  chunk size, no longer runs Strata out of memory, and trailing bytes that
  happen to look like a Zip end record no longer stop it opening. An Ex01
  that never says how many sectors make a chunk is read with the EnCase
  default of 64 sectors and a finding saying so, where every read used to
  fail. A VHDX with a short or impossible metadata item, a sector size
  other than 512 or 4096, a disk size over the 64 TiB the format allows,
  or a block or region offset past the end of the file is refused or
  reads the missing blocks as zeros with a finding. A LUKS1 header cut
  short, or LUKS2 metadata that is JSON but not in the shape LUKS2 gives
  it, is reported as an unusable header. A legacy Word, Excel or
  PowerPoint file (or any OLE2 compound file) whose allocation table chain
  loops no longer uses up memory and then shows as unreadable; it opens,
  with a finding. All were found by new fuzz targets, which also cover
  BitLocker.

### Security

- **Serving to the network now needs an access link.** With `--host` set
  to anything other than loopback, Strata makes a random access token at
  start-up and prints a link carrying it. Opening the link once lets that
  browser in; without it every page and API call is refused, so another
  machine on the network can no longer browse the examiner's disk, open
  evidence or export just by reaching the port. Scripts can send the token
  in an `X-Strata-Token` header, and `STRATA_TOKEN` sets a fixed token that
  survives restarts. `--no-token` restores the old open behaviour, with a
  warning at start-up. Running on loopback, the default, is unchanged.
- **Requests the engine cannot safely read are refused.** A request body
  over 16 MB is refused before it is read, so a client can no longer make
  the engine hold an arbitrary amount in memory. A body that is not a JSON
  object, an unreadable length or a chunked body is refused with a clear
  error, where before it was quietly treated as an empty request and acted
  on with defaults, or failed with an internal error.

## [0.9.1] - 2026-11-14

### Security

- **Text from evidence or a case file can no longer run as script in the
  interface.** An event log's event ID and record number, the audit log's
  entries as stored in a case file, and a folder name in the file browser
  were written into the page as they came; they are now shown as text. The
  interface's pages are also served with a Content-Security-Policy that runs
  only Strata's own script files, so text that reaches the page unescaped
  anywhere else is displayed rather than executed.
- **Unlocked BitLocker and LUKS volume keys are no longer saved in the case
  file.** The README always said they never were, but each unlock stored the
  volume key, so anyone holding a case could decrypt the volume. Keys now live
  only in memory for the session; reopening a case means unlocking again.
  Opening a case written by an earlier version removes any stored keys and
  wipes them from the file.
- **Crafted evidence can no longer make Strata exhaust memory**: an EWF2
  image with an inflated chunk count, a registry transaction log claiming a
  huge hive size, or an AFF4 member or chunk that inflates past its declared
  size is now refused with a finding. A truncated AFF4 deflate stream is
  reported instead of being read as short data.
- **PDF active content written with `#HH` name escapes (for example
  `/Java#53cript`) is now recognised and stripped** like the plain spelling.

## [0.9.0] - 2026-10-02

### Added

- **EWF2 (Ex01) images, as written by EnCase 7 and later, can be opened.**
  Previously detected and refused outright. Zlib-compressed, stored and
  pattern-fill (sparse) chunks are read, along with device and case
  metadata and MD5/SHA1 verification. This is not simply E01 with wider
  fields: EWF2 sections are read back-to-front (each one's descriptor sits
  at its own end and points to the previous section, not the next), and
  metadata uses a different text format. An encrypted volume, or one with
  bzip2-compressed chunks, is refused with the reason — EnCase 7 has never
  offered bzip2 as an option, and Ex01 encryption is undisclosed by
  Guidance Software. Tested on synthetic images, cross-checked against
  pyewf (libewf's own reference Python bindings); a real Ex01 written by
  EnCase itself has not been checked. EWF2 logical evidence (Lx01: files
  and folders, not a disk image) is not read.
- A repeatable comparison of Strata against independent readers
  (`tests/crosscheck.py`; libewf, libvhdi, libqcow, libvmdk, libvsgpt,
  libfsntfs, libfshfs, libfsext, libfsfat and qemu-img where installed). It
  reads the same image both ways, layer by layer, and lists every difference;
  the ones that are understood are recorded with their reasons and a new one
  fails the run. It can also be pointed at real images, with file and folder
  names withheld from its output. Synthetic images only so far; see
  `docs/CROSSCHECK.md`.
- **AFF4 disk images can be opened.** Both the single-stream and the more
  common Map-over-ImageStream shape are read, with zlib/Deflate-compressed
  or stored chunks; a gap in a Map (unallocated space) reads as zeros, a
  custom symbolic fill stream, or whatever `aff4:mapGapDefaultStream`
  names. A damaged chunk or bevy index reads as zeros and is reported,
  rather than failing the whole image. A striped or segmented multi-volume
  AFF4 set, and chunks compressed with anything other than Deflate, are
  refused with the reason. None of the byte-level format is documented by
  the published AFF4 Standard with full accuracy -- two details (the
  ImageStream bevy index layout, and the Deflate compression method's own
  URI) were corrected against bytes observed in real files written by
  pyaff4, the reference implementation. Tested on synthetic images only;
  images written by a real AFF4 imaging tool have not been checked.
- **LZFSE-compressed files are read on HFS+ and APFS.** Files macOS
  compresses with LZFSE (the method newer macOS versions prefer) were listed
  with a note and a volume finding but their content was not shown. They are
  now decompressed like zlib and LZVN ones. The decoder was checked against
  streams written by Apple's own reference encoder; only files stored raw
  (compression types 9 and 10) are still listed without content. A cached
  HFS+ or APFS filesystem tree is rebuilt the next time it is opened, so
  these files show their size. Tested on synthetic volumes only.
- **Apple disk images (DMG) can be opened.** Images with raw, zero-fill,
  zlib, bzip2, LZMA and LZFSE chunks are read like any other disk: the
  partitions and filesystems inside are found, and a damaged chunk reads as
  zeros and is reported. An encrypted or multi-file image, a sparse image,
  or one that uses ADC chunks is refused with the reason and what to do about
  it, rather than shown partly. Tested on synthetic images only; images
  written by Apple's own tools have not been checked.

### Fixed

- **Opening a folder on an HFS+ volume showed the volume's top level again,
  and search, hashing, indexing and tagging skipped HFS+ folders.** Each
  reader names its entries by its own key (the MFT record for NTFS, the inode
  for ext, the catalog node ID for HFS+), and most of the code looked for
  every key but HFS+'s. Expanding a folder in the tree listed the volume root
  instead of its contents (nested without end), a search, file-type check,
  hash or index run never went below the top folder, and an HFS+ file had no
  key to tag or hash it under. The key is now chosen in one place. A tagged
  HFS+ file can also be exported, which it could not be before: it is looked
  up again from its key. Checked in a browser on a synthetic HFS+ volume
  built with nested folders; the volume itself is unchanged.
- **A cut-off name in the evidence tree can be read in full.** The tree is
  narrow, so a long line such as a partition's "volume label ..." detail was
  shown with an ellipsis and the rest was unreachable. Hovering over a row now
  shows its full text.

- **A large HFS+ volume could list as empty.** The volume header holds only
  the first eight pieces of the catalog (the file that lists every folder and
  file) and of the attributes file; on a volume where either is in more
  pieces, the rest are recorded in the extents overflow file, which was not
  consulted. A folder whose entries lay in a later piece showed "Empty
  directory", the volume name and extended attributes could be missing, and
  nothing said so. Both files are now read in full. Checked against a
  synthetic volume built to the published layout and read by an independent
  reader (libfshfs); not yet against a large volume written by macOS.
- **Pressing Enter in a dialog cancelled it instead of submitting it.** In
  the BitLocker and LUKS unlock dialog, the examiner-name dialogs, New case,
  Open case, tagging, and every other dialog with a Cancel button, Enter in a
  text field pressed Cancel because Cancel comes first. Enter now confirms,
  and clicking Cancel still cancels.
- **An HFS+ volume's name was never shown.** The volume tree titled an HFS+
  partition only "Partition N", where NTFS, exFAT, FAT and ext volumes show
  their label. The name is now read from the catalog's root folder record
  (cheaply, without reading the whole catalog) and shown like the others.
- **A GPT partition was titled by its filesystem's label, not its own
  name.** The volume tree showed “Partition 3” and the filesystem's label,
  where Disk Management and FTK Imager show the name the partition table
  gives the partition. The tree now titles the partition with that name and
  shows the filesystem's label beside the size and type ("volume label …").
  A partition with no name of its own, as on an MBR disk, is still titled
  by its label.
- **The GPT's own tables were reported as unpartitioned space.** The space
  between the protective MBR and the first usable sector (the GPT header and
  partition array) was part of the first "Unpartitioned space" entry, and the
  backup header and array at the end of the disk made a trailing one even on
  a disk with no spare room. Space outside the GPT's usable range is no longer
  listed as unpartitioned; gaps between partitions and spare room inside the
  usable range still are.

## [0.8.0] - 2026-10-01

Adds RAID 0, 1 and 5 assembly, QCOW2 and VirtualBox VDI disk images,
BitLocker volumes with the Elephant diffuser, compressed files and hard links
on HFS+ and APFS, a reader for the NTFS log (`$LogFile`), a template editor
for on-disk structures, configurable folder columns, and a long list of fixes
to differencing VHDs, event logs and case notes. Most of the new readers have
been tested on synthetic images only; each entry says so. Upgrade from 0.7.0.
A previously cached filesystem tree is rebuilt the next time it is opened
(HFS+ and APFS listings now carry the size of compressed files and the
contents of hard links); a case that predates RAID sets gains a column the
first time it is opened. Nothing else in an existing case needs redoing.

### Added

- **RAID 0, 1 and 5 sets can be assembled from their member images.** Open
  or Add evidence has an "Assemble RAID set…" button: choose the level, chunk
  size and (for RAID 5) layout, then the members in the order they were in the
  set, each with the offset where its data starts. **Check** assembles the set
  and says what it found at the start of it, so a wrong chunk size, order or
  layout shows up before anything is added. The set becomes one exhibit, and
  the case stores its definition and the files it is made of, so the set is
  put together again when the case is reopened (and a member that has moved is
  named). A RAID 5 set missing one member is read by rebuilding the missing
  chunks from the others, and the exhibit says so. **Verify** also compares
  what the members hold: a mirror's members should be identical and a RAID 5
  row should XOR to zero, and where they do not, the ranges are listed as what
  was observed, without saying which member is right or that the set is wrong.
  Tested on synthetic sets only; the members can be raw images or any other
  image format Strata reads.

- **OST files written by Outlook 2013 and later can be read.** These use a
  64-bit "4k page" format with optionally-compressed data blocks that
  Microsoft's own [MS-PST] specification doesn't document at all; support
  is built against libyal/libpff's independently reverse-engineered format
  documentation instead. Tested on synthetic files only; no real OST file
  has been checked yet.
- **BitLocker volumes encrypted with the Elephant diffuser.** Vista and
  Windows 7 volumes using AES-CBC with the Elephant diffuser (encryption
  methods 0x8000/0x8001) are now decrypted, not just identified. Previously
  these volumes were refused outright.
- **A template editor for on-disk structures.** A new Templates tab lets an
  examiner define a structure without writing code: a name, and rows of
  offset, size, name, kind (little-endian integers, hex, signature, ASCII,
  UTF-16, GUID, raw bytes) and a note. Preview decodes the fields from the
  evidence at any offset, counted from the image or from a partition, and
  says which fields ran past the end of the evidence. Templates are kept in
  the case, under the name of whoever last saved them, so everyone who opens
  the case sees them. Saving checks every field, names are unique, and an edit
  made from an out-of-date copy is refused rather than overwriting a
  colleague's; every save and delete is in the audit log, and a deleted
  template is kept whole there.

- **The folder listing's columns can be chosen, and search has the rest of
  its filters.** A Columns button on the folder listing shows or hides each
  column (size, extension, signature, created, modified, accessed, MD5,
  SHA-256, and path in a listing of everything below a folder) and moves
  them earlier or later. The choice is saved with the case, so everyone who
  opens the case sees the same columns; with no case open it lasts until the
  page is reloaded. Search, indexing and hashing filters gain name, created
  and accessed date ranges and "hide deleted" (which switches off "deleted
  only", since both together could match nothing). A filter that is
  misspelt or could not match anything is now refused with the reason,
  instead of silently matching everything.
- **QCOW2 and VirtualBox VDI disk images can be opened.** Both were refused
  by name before. QCOW2 (versions 2 and 3, including compressed clusters) and
  VDI (dynamic and fixed) are read like any other disk, with unwritten space
  reading as zeros and anything odd in the file reported as a finding on the
  image. A disk that holds only a change from another disk, a QCOW2 with a
  backing file or a differencing or undo VDI, is refused with the reason
  rather than shown as though it were whole; so are encrypted QCOW2 disks
  and the QCOW2 variants Strata cannot read (external data file, subcluster
  tables, zstd compression). Tested on synthetic images only; DMG and AFF4
  are still refused.
- **Compressed files on HFS+ and APFS volumes are read.** Files that macOS
  compresses transparently (the `com.apple.decmpfs` attribute, with the data
  in the attribute or in the resource fork) showed as empty. Those compressed
  with zlib or LZVN now show their real size and content, so they can be
  viewed, hashed and searched; a block that cannot be decompressed reads as
  zeros and the file's details say so. Files compressed with LZFSE are listed
  with a note and a volume finding, and their content is not shown. Tested on
  synthetic volumes only.
- **HFS+ hard links show the file they stand for.** A hard link showed as an
  empty file. It now has the size, content, resource fork and attributes of
  the shared file, keeps its own name and times of creation, and says how many
  names share it. A link whose shared file is missing is reported as
  such. Directory hard links (as Time Machine makes) are listed with the
  folder they stand for, and are not opened as folders, so a link cannot make
  the tree loop. Tested on synthetic volumes; the layout was checked against
  an independent reader.
- **The NTFS log (`$LogFile`) can be read.** A new artefact, "NTFS log",
  shows the log's restart areas (whether the last shutdown was clean, log
  version, size) and its log records: LSN, transaction, the redo and undo
  operation (name and code), and the attribute they act on. Where a record
  adds, deletes or updates a file name and its payload is a plain
  `$FILE_NAME` that passes sanity checks, the name, the file it refers to and
  its four timestamps are shown too. Everything is shown as recorded: the log
  is a ring, so it is not a full history, and Strata does not infer a
  sequence of events from it. Torn pages are skipped and counted. Built from
  published third-party format descriptions and tested on synthetic logs
  only; it has not been checked against a real `$LogFile`.

### Fixed

- **HFS+ extended attributes were read from the wrong place in the record,
  so their sizes and values were wrong.** The value of an inline attribute
  starts sixteen bytes into its record, not twelve; `com.apple.quarantine`
  and similar attributes now show their real contents. Resource forks that
  continue in the extents overflow tree are also read in full.
- **Sweeping event logs across a volume could use large amounts of memory
  and could not be cancelled promptly.** Every log was read whole and every
  event kept before the newest were picked. Logs are now read a chunk at a
  time, only the newest events are kept, cancelling takes effect within a
  chunk, and a log that stops being readable partway keeps what was read and
  says so.
- **Events from deleted event logs were merged among the live ones with
  nothing to tell them apart.** The volume-wide Events timeline also read
  `.evtx` files that had been deleted, whose clusters may have been reused
  since, so an event could come from data that is not what the log once
  held. Those logs and each of their events are now marked "deleted", a note
  says why they need care, the log filter labels them, and a checkbox hides
  them. An unreadable deleted file says it is deleted, and a live log is
  listed before a deleted one at the same path.
- **A differencing VHD could show a stale file listing after its parent was
  replaced.** The saved listing of an NTFS volume was checked against the
  child disk's size and time only, but a differencing disk shows mostly what
  its parent holds. Replacing the parent with another disk of the same
  identifier left the old listing in place. Each parent's size and time are
  now part of the check, so a changed or missing parent rebuilds the listing;
  disks without a parent are checked exactly as before.
- **After reloading the page, every date fell back to UTC.** The time zone
  applied to a case was only loaded when a case or image was opened, not when
  the page was refreshed with one already open, so dates showed UTC (and
  notes disagreed with the report) until the zone was applied again. The
  applied zone is now restored on reload.
- **Case note times ignored the case's time zone and the time-display
  setting.** Notes always showed UTC, while every other date in the interface
  and the HTML report showed the applied zone, so one note could carry two
  different times. Notes now use the same display as everything else, and
  switch when the zone or the setting changes.
- **Text from an image was shown unescaped in the exhibit details, so a
  crafted name could run script in Strata.** The exhibit's name, format,
  acquisition fields (case and evidence numbers, examiner, tool), stored
  hashes and structural findings were written into the page as markup. A
  file name such as `<img src=x onerror=...>.vhd`, reachable now that a
  differencing disk's parent is opened by the name the disk records, executed
  when the exhibit was selected. Every one of these values is now shown as
  plain text.
- **The exhibit details did not show a differencing VHD's parent.** They now
  list the parent disk and how it was found.
- **A differencing VHD could read its parent from any file on the machine.**
  A disk records where its parent lives, and that path was followed. Only the
  file name it records is used now, and only in the disk's own folder, so a
  crafted disk cannot make Strata open other files. A symbolic link named
  like the parent is not followed either, and the refusal says so.
- **A differencing VHD's refusal did not say which file was at fault, and a
  wrong file could hide the right one.** A damaged or wrong parent was
  reported as if the child were damaged; and if one recorded name led to the
  wrong disk, the correct parent recorded elsewhere in the same disk was never
  tried. Every recorded name is now tried, and a refusal names each file it
  rejected and why.
- **A dynamic VHD read its own footer as disk data when a block ran into
  it**, and said nothing if a block ended exactly at the file's end. Reads
  now stop where the footer begins, and a block that would run past that
  point is reported.
- **A crafted VHD could use about eleven times its own size in memory just by
  being opened.** The block table is now stored compactly and read only as far
  as the disk's size needs.
- **Adding a differencing VHD to a case that held its parent moved the
  parent's tags onto the child.** The two show the same volume, but as
  different states of it, and the parent is still an exhibit. Tags now stay
  where they are between a disk, its parents and its other children; tags
  still follow a volume that is re-acquired as an unrelated image.
- **A case did not record which parent files a differencing VHD was read
  through.** They are now stored with the exhibit and written to the audit
  log when it is added and when it is opened.
- **The refusal for a VHD whose end of file is missing gave outdated advice**
  ("convert it"). It now says the file is probably truncated or damaged at
  the end and asks for a complete copy.
- **One odd event record could stop a whole volume's event logs being
  merged.** A record whose time was stored as something other than a
  timestamp made the merge fail for every log on the volume. Such a record
  now takes the time its log wrote it, and the rest are unaffected.
- **A single unusual event record made a whole log unreadable.** A provider
  name stored as a list, or a level written as a character that only looks
  like a digit, failed the entire log in both the log viewer and the volume
  timeline, though logs with such records opened before this version. They
  now read, with no description for an event whose provider is not a name.
- **An event log larger than 256 MiB was read only in part, without saying
  so.** Records past that point were missing from the volume timeline. The
  log's summary now says how much was read and that later records are not
  included.
- **The Events tab said "oldest first" above a list that shows the newest
  first.** The heading now says which.
- **Opening another case could leave the Notes panel showing the previous
  case's notes, and Withdraw or Edit then changed a different note in the new
  case.** Notes are now reloaded whenever a case or image is opened, and every
  change names the case the note was read from; a request from a page still
  showing another case is refused and the notes on screen are reloaded.
- **Notes could not be read or written in a case with no exhibit loaded**, so
  a new case, or one opened without evidence, showed "No notes" even when it
  held some. Notes belong to the case and now work there.
- **Two Strata instances editing the same note at once could split it in
  two, or lose a withdrawal.** The check and the write now happen under the
  case database's write lock, so exactly one edit wins.
- **Another examiner's withdrawal never appeared in your Notes panel until
  you acted on the note and were refused.** Withdrawals now refresh the
  panel, and an edit by someone else is no longer announced as "added 1
  item".
- **A refresh of the Notes panel discarded an edit in progress.** Your
  unsaved text now stays where it is; if the note was withdrawn or replaced
  meanwhile, the text is moved into the new-note box with a message.
- **A note longer than 20,000 characters was silently cut.** It is now
  refused, with a message, so a note never records less than its writer
  wrote.
- **The report showed an edited note under its creation time**, and lost the
  line breaks in earlier versions. It now says who wrote the current version
  and when, and keeps earlier versions' line breaks.

## [0.7.0] - 2026-09-28

Adds a cross-log event timeline with event ID descriptions, attributed case
notes, and dynamic/differencing VHD support; fixes a real-world NTFS bug
that could clutter the filesystem tree with tens of thousands of spurious
entries, several other correctness fixes, and much faster registry and
bulk-hashing work when the optional native module is installed. Upgrade
from 0.6.1. A previously cached NTFS filesystem tree is rebuilt the next
time it is opened; hashes of files with stale content past their valid
data length change the next time they are hashed (see *Fixed* below);
nothing else in an existing case needs redoing.

### Added

- **Event logs across a whole volume, on one timeline.** Triage has a new
  Events tab: every `.evtx` file on the volume is decoded and its records
  merged in time order, so a logon in Security sits beside the service it
  installed in System. It can be filtered by event ID, provider, text or
  log, and each log's record count, time span and any damage are shown. A
  log that could not be read is listed with the reason, not skipped.
- **Descriptions for well-known event IDs.** Records show a one-line
  description (for example "A service was installed", or "An account logged
  on (logon type 10: remote interactive (Remote Desktop))") from a table
  bundled with Strata, matched by provider as well as ID. They are Strata's
  own summaries, not the message text the source machine would show, and an
  event not in the table is shown without one.
- **Case notes, attributed to whoever writes them.** A new Notes module
  keeps notes in the case: each shows who wrote it and when. Editing a note
  keeps the earlier version, under its own writer's name, and withdrawing a
  note keeps it on the record marked as withdrawn, so nothing anyone wrote
  is lost or rewritten. Notes written by another examiner on the same case
  appear within a few seconds. Adding, editing and withdrawing are recorded
  in the audit log, and the HTML report has a Case notes section with every
  version and withdrawal.
- **Dynamic and differencing VHD disks are read.** Only fixed VHDs opened
  before; dynamic and differencing ones were refused. A dynamic disk is read
  through its block allocation table, with blocks never written reading as
  zeros. A differencing disk reads each sector from itself or from its
  parent, as the disk's own sector bitmaps say. The parent must be in the
  same folder, under the file name the disk records; a path recorded in the
  disk is never followed anywhere else, so a crafted disk cannot make
  Strata open other files. The disk is refused if the parent is missing or
  is not the exact disk it was made from. The exhibit's details name the parent and how it was found, and list
  both files.

### Changed

- **Opening a dirty registry hive is much faster when the optional native
  module is installed.** Validating a hive's transaction log before
  replaying it uses Marvin32, Windows' own checksum for the format; done in
  pure Python this could take the better part of a minute for a large,
  heavily dirty hive (one with tens of megabytes of unflushed log). The
  native sidecar from 0.5.1 now covers this too — measured over 500x faster
  on synthetic data, with byte-identical results. No native module: no
  change in behaviour, just the same pure-Python speed as before.
- **Bulk hashing (verify acquisition hashes, or hashing a folder or a whole
  volume) is much faster when the optional native module is installed.** The
  fuzzy hash computed alongside MD5/SHA-1/SHA-256 for every file is a
  per-byte pass that dominated the time on anything but small files — a
  single 20 MB file could take over ten seconds. The native sidecar now
  covers it too, measured over 50x faster end to end on synthetic data, with
  byte-identical results. No native module: no change in behaviour, just
  the same pure-Python speed as before.

### Fixed

- **Running "Windows event logs" from Run artefacts always failed.** The
  artefact asked the server for a volume's event logs, but the server only
  read one log at a time and refused the request. It now reads every event
  log on the volume (see *Added*).
- **Entries removed from the end of the audit log went unnoticed.** Deleting
  the newest entries, or all of them, still verified as intact. The case now
  records its last entry alongside the log, and each new entry chains from
  that record, so entries cut from the end are reported as a break (with
  what is missing) even after more entries have been written. Cases from
  earlier versions start recording from their next entry.
- **Two Strata instances on one case folder could break the audit chain.**
  Both could chain a new entry from the same previous one, which then
  verified as tampered although nothing had been altered. Writing an entry
  now takes the case database's write lock first, so entries from any number
  of instances form one chain.

- **The core sample judged each band of the strip on its first 4 KB.** On
  a large disk each band covers hundreds of megabytes, so a band that began
  with zeros and held encrypted data further in was drawn as zeroed. Anything
  up to 64 MB is now read and classified in full; above that, each band is
  classified from sixteen reads spread evenly across it. How much was read
  is shown beneath the strip ("all read", or a percentage, with the detail on
  hover), and the README now describes what is actually done.

- **Logical partitions on MBR disks were not listed.** Only the four primary
  entries of an MBR were read, so the volumes in an extended partition (the
  logical drives on many older Windows and Linux disks) never appeared; the
  extended partition showed as one volume with no filesystem. The chain of
  extended boot records is now followed and each logical partition is listed
  as MBR 5, MBR 6 and so on, and can be opened like any other volume. The
  extended partition is shown as their container, space inside it that no
  logical partition uses is shown as unused, and a broken or looping chain is
  reported as a finding.

- **NTFS and exFAT files returned stale disk content past their valid data
  length.** A file's valid data length marks where the data it actually
  wrote ends; Windows reads everything after it as zeros. Strata returned
  whatever the clusters held there, usually part of an earlier file, as this
  file's content, so previews, searches, exports and hashes differed from
  Windows and other tools. Those bytes now read as zeros. The file's details
  give the valid data length, and the runs still lead to the stale bytes in
  the hex view. **Hashes of such files change:** hashes stored in a case
  before this version keep their old values until the files are hashed again.

- **"Hash every file" left out files it could not read, and said nothing.**
  A file whose content could not be read was dropped from the results, and
  the count of hashed files gave no sign of it. Such files are now listed
  under "not hashed" with the reason, counted in the summary, and recorded in
  the audit log as `hash.failed`.
- **Hashing a very large file could run out of memory.** Each file was read
  whole before it was hashed. Files are now read and hashed 4 MB at a time,
  so memory use no longer depends on file size. The digests, including the
  fuzzy hash, are unchanged.

- **Regular-expression searches never looked at UTF-16LE text.** With Regex
  ticked, the encoding boxes were ignored and only single-byte text was
  searched, in raw media and in file contents alike, while the empty-result
  hint still suggested ticking UTF-16LE. A regex is now matched against
  UTF-16LE text too (at either byte alignment) when that box is ticked, and
  each hit says which encoding it was found in.
- **A raw search that reached its 5,000-hit limit stopped without saying
  so.** It now says the limit was reached and gives the offset up to which
  the results are complete. Terms later in the list are no longer the ones
  that lose out when the limit is reached.

- **A FAT file could be listed under another file's long name.** Long-name
  entries left behind by a deleted file were attached to whatever short entry
  followed them, so a live `B.TXT` could appear as the deleted file's long
  name. Long names are now attached only when their checksum matches the
  short name they were written for; one that doesn't is not shown against
  any file.

- **A single raw file with a numeric extension was reported as an incomplete
  split set.** Opening `capture.2024` on its own said piece `capture.0001` was
  missing and that the image started partway through a disk. With no other
  piece beside it, the finding now says only that the file is named like a
  piece and is read as a single image.

- **`--browser` opened the browser before the interface was listening**, so
  a fast browser could show "connection refused". It now opens once the port
  is accepting connections, and it also works with `--host 0.0.0.0` (it opens
  the interface on loopback). `--help` now describes the program and no
  longer lists Ex01, which is not read. `--read-only` is in the README.

- **A search for several terms lost hits where two terms matched at the same
  place.** Searching raw media for `pass` and `password` together reported
  only the `pass` hit wherever `password` appeared, so the longer term's hits
  were missing from the results and the saved search. Every term's hit is now
  kept.
- **Sparse NTFS files whose holes were larger than the volume read back
  empty.** A hole in a sparse file takes no space on disk and can span more
  clusters than the volume holds, but it was treated as a damaged run: the
  file's content after it was dropped and a finding wrongly said the run list
  was corrupt. Holes are now read as zeros whatever their length; a run that
  occupies clusters is still checked against the volume.
- **NTFS: a file whose attributes overflowed into another MFT record was
  also listed as a bogus file of its own**, named `<record number>` since it
  has no `$FILE_NAME`, cluttering the root of the filesystem tree. This
  happens for any file with an `$ATTRIBUTE_LIST` — heavily fragmented files,
  ones with many alternate data streams, or (what turned up the bug) a
  volume with enough files that its own directories need one. Found on a
  real multi-hundred-gigabyte NTFS volume, where it produced tens of
  thousands of spurious entries. A previously cached filesystem tree is
  rebuilt the next time it is opened.

## [0.6.1] - 2026-09-28

Adds reading of ANSI (32-bit) PST files and corrects how PST files that use
the cyclic ("high") encoding are decoded, which was wrong for Unicode files
as well. Upgrade from 0.6.0. A Mail result saved by 0.6.0 is discarded the
next time the exhibit's saved results are loaded (recorded in the audit log
as `artefact.reset`) and must be run again, since it listed such stores as
unreadable or decoded them wrongly; nothing else in an existing case needs
redoing.

### Added

- **ANSI (32-bit) PST files are read.** These are the files Outlook 97 to 2002
  wrote; they were refused outright. Folders, messages, attachment names and
  content now come out the same as for a Unicode PST. Text in an ANSI file is
  stored in a code page, so it is decoded with the code page each message
  declares, or Windows-1252 where none is given, and the file's finding says
  so. Checked against the published layouts and synthetic files only: no real
  ANSI file has been tried yet, so corroborate results with another tool.

### Fixed

- **PST files using cyclic encoding were read as garbage.** The "high
  encryption" method used a different calculation from the published one, so
  every block in such a file decoded wrongly. It now follows the published
  algorithm.
- **A damaged PST could crash the mail listing.** A folder name of the wrong
  type, or a B-tree entry too short to hold its fields, raised an error
  instead of being skipped. Found by fuzzing, which now covers PST files of
  both formats.

## [0.6.0] - 2026-09-26

Adds the reader for the browser cache that Chrome and Edge on Windows
actually write, so the Browser view now lists cached pages there. Upgrade
from 0.5.1. A Browser result saved by 0.5.1 is discarded the next time the
exhibit's saved results are loaded (recorded in the audit log as
`artefact.reset`) and must be run again, since it reported those cache
files as not parsed; nothing else in an existing case needs redoing.

### Added

- **Chromium blockfile cache.** The `data_0`–`data_3` and `f_XXXXXX` cache that
  Chrome and Edge on Windows write for web content is now read: URL, status,
  content type, body size, when it was fetched, created and last used, and how
  often it was refetched. Entries are found by reading the cache files
  themselves rather than the index, so ones the browser has already dropped
  (doomed, evicted, or in freed blocks) are listed too and marked as such.
  Only response headers and metadata are read, not cached bodies. Checked
  against real Chrome and Edge caches of known content. A Browser result saved
  by an earlier version is discarded and must be run again
  (recorded in the audit log as `artefact.reset`).

### Fixed

- **Cache status codes.** A cached response whose headers contained the text
  `HTTP/` (for example `Server: BaseHTTP/0.6`) showed no status. The status is
  now always taken from the status line.

## [0.5.1] - 2026-09-25

A fix release for the legacy Office and browser-cache readers shipped in
0.5.0, which were checked against real files for the first time and
corrected, plus an optional native crypto module for much faster
encrypted-volume work. Upgrade from 0.5.0. A Browser result saved by 0.5.0
is discarded the next time the exhibit's saved results are loaded
(recorded in the audit log as `artefact.reset`) and must be run again,
since it listed script bytecode and unusable addresses as cached pages;
nothing else in an existing case needs redoing.

### Changed

- **Encrypted-volume unlock and reading are much faster when the optional
  native crypto module is installed.** Each release carries it as a
  separate download, `strata-native-<version>.zip`; extract it into the
  Strata folder and it is used automatically. Unlocking a LUKS2 volume
  with heavy key-derivation settings drops from over a minute to a
  fraction of a second, and decrypted reads from LUKS2 and BitLocker
  images go from under 1 MB/s to tens of MB/s (measured on a 64 MiB
  image). Results are byte-identical to the built-in implementation, which
  is kept and used whenever the module is absent. The module checks
  itself against published test vectors (Argon2id, AES-CBC and AES-XTS)
  when it loads, and is not used if any of them fails.

### Fixed

- **Text from legacy Excel and PowerPoint files is now read correctly on
  real-world files, not only simple ones.** The 0.5.0 readers were checked
  against 244 files written by real Office and four faults were found and
  fixed. An Excel workbook whose string table held any rich-text or
  East Asian phonetic string came out as binary garbage from that string
  onward; those strings are now skipped over correctly, and text missing
  from the sample fell from 48% of cells to 12% (the rest is cell types not
  read yet, chiefly formula results). Sheets now carry their real names
  instead of "sheet 1", "sheet 2". A sheet record cut short no longer
  discards the whole workbook's properties. In PowerPoint only the first
  nested shape group on each slide was visited, so most decks yielded no
  text; slides with text now yield it (60 of 106 decks, up from 10, the
  rest having no slide text), and an unused slot in the file's index no
  longer raises a spurious finding.
- **Text from legacy Word files is cleaner and better attributed.** Checked
  against 144 real Word files. A file that holds both a `0Table` and a
  `1Table` stream now reads the one its header names, instead of whichever
  came first (which gave no text at all for the files where it was the
  stale one). Smart quotes, dashes and the ellipsis in 8-bit text now come
  out as those characters instead of raw control codes. A field now shows
  what Word displays, its result, and no longer prints its instruction
  (`HYPERLINK "…"`, `PAGE`, `FORMTEXT`) in the middle of the sentence;
  line breaks become line breaks and picture and footnote anchors are
  dropped, so no control characters reach the text. Text that lives in
  footnotes, headers and footers, comments, endnotes and text boxes is
  now listed as its own part instead of run on after the body (38 of 113
  files had such parts). Files whose words match an independent reader's
  exactly went from 41 to 67 (of about 93 compared).
- **Chromium cache listings no longer include script bytecode or show
  meaningless URLs.** The browser's compiled-script cache (`Code Cache`)
  uses the same file formats as its web cache and was being listed as
  cached pages; it is now left out. A cached page's address is now read
  from the entry's key the way Chromium reads it, so entries stored in a
  partitioned cache show the page's own address, and an entry whose key is
  not an address at all (the service worker script cache uses plain
  numbers) is shown with no URL and a note instead of a number posing as
  one. The raw key is kept alongside.

## [0.5.0] - 2026-09-25

A feature release: shadow copies and APFS snapshots can be opened and
browsed, two volumes (or a volume and one of its snapshots) can be diffed
per path, tags follow a volume re-acquired into another image, the body
text of legacy Word, Excel and PowerPoint files is read, and browser disk
caches are read alongside browser history. Upgrade from 0.4.0. A Browser
result saved by an earlier version is marked stale until it is run again,
since it has no cache entries; nothing else in an existing case needs
redoing, and an earlier version can still open a case this one has used.

### Added

- **Volume Shadow Copies can now be opened, not just listed.** Where an
  exhibit holds shadow copies, Strata shows each snapshot in the Shadow
  Copies pane with an Open button; opening one browses that snapshot's
  files and folders as a filesystem in its own right, reading through the
  block-redirect overlay to the differential store where a changed block
  was copied and falling through to the base volume where it was not.
  Hex, preview, export and folder export all read snapshot content, and
  the snapshot context is labelled throughout so results are never
  confused with the live volume
  ([#49](https://github.com/switch-nz/strata/issues/49)).
- **APFS snapshots can be listed and opened read-only.** On an APFS volume
  that has snapshots, a Snapshots list now shows each snapshot's name,
  creation time and transaction identifier, and a snapshot can be opened as a
  read-only view of the volume as it was at that point — files as they were,
  including ones later deleted or overwritten. A snapshot whose file contents
  were removed when the snapshot was made is reported as dataless and cannot
  be opened
  ([#51](https://github.com/switch-nz/strata/issues/51)).
- **Two volumes can be diffed, per path.** A new Diff tab picks any two
  loaded exhibits (or a volume and one of its own shadow-copy snapshots)
  and lists what was added, removed and changed between them — compared
  by path, with size and timestamps per side. Node numbers are ignored:
  the same volume acquired twice does not report every file as changed
  just because its MFT records moved. Snapshot reads come straight from
  the shadow-copy store, layered over the live volume
  ([#74](https://github.com/switch-nz/strata/issues/74)).
- **Tags follow a volume when it is re-acquired into another image.** Tags
  are keyed to the filesystem handle of the file they name, which is stable
  only within one image, so the same volume imaged again arrived with its
  tags left behind on the old exhibit. Each detected volume now records its
  filesystem's own identifier — an NTFS or exFAT serial, an ext4 or APFS
  UUID — and when a volume the case has seen before is acquired, its tags
  move to the new exhibit. A volume whose identifier matches several the
  case already holds is reported rather than guessed
  ([#82](https://github.com/switch-nz/strata/issues/82)).
- **Word documents in the legacy binary .doc format now yield their body
  text instead of nothing.** A .doc is a compound file whose text lives
  in the piece table named by the File Information Block, and until now
  Strata offered no text from it rather than text that might be wrong.
  The text is now decoded by following compressed (8-bit) and UTF-16
  pieces in document order, with carriage returns, form feeds and
  paragraph marks mapped to newlines. Whatever cannot be proven from the
  file is reported as a finding with the reason, and only text the
  format itself supports is offered
  ([#62](https://github.com/switch-nz/strata/issues/62)).
- **Excel workbooks in the legacy binary .xls format now yield their body
  text instead of nothing.** An .xls is a compound file whose text lives
  in the BIFF record stream, and until now Strata offered no text from
  it rather than text that might be wrong. The text is now decoded from
  the shared-string table and each sheet's cell records, laid out per
  sheet as the application shows them. Whatever cannot be proven from
  the file is reported as a finding with the reason, and only text the
  format itself supports is offered
  ([#62](https://github.com/switch-nz/strata/issues/62)).
- **PowerPoint presentations in the legacy binary .ppt format now yield
  their body text instead of nothing.** A .ppt is a compound file whose
  text lives in the slide records, and until now Strata offered no text
  from it rather than text that might be wrong. The text is now decoded
  via the Current User stream's edit history and the persist directory
  it points at, reading the newest edit of each slide so superseded text
  is not presented alongside the final one. Whatever cannot be proven
  from the file is reported as a finding with the reason, and only text
  the format itself supports is offered
  ([#62](https://github.com/switch-nz/strata/issues/62)).
- **Browser disk caches are now read alongside browser history.** Running
  the Browser artefact on a volume lists the cached pages, not just the
  visited ones: each Chromium Simple Cache entry and Firefox cache2 entry
  shows its URL, HTTP status, content type, last-modified and last-fetched
  times and fetch count, under a Cache category for each browser profile.
  The Chromium index and the older blockfile cache (`data_0`–`data_4`,
  `f_XXXXXX`) are recognised and counted but not parsed, and an entry too
  damaged to read is counted and reported rather than shown with guessed
  values.

## [0.4.0] - 2026-09-24

A feature release: split raw sets from FTK Imager, Guymager and `split`
open as one exhibit; BitLocker volumes with a clear-key or startup-key
protector unlock; and case folders are much smaller and indexed search much
faster, with a compressed content index, timelines that store each path
once, and a text extractor that finds UTF-16 text in any script without
indexing binary as text. Upgrade from 0.3.0. An existing content index is
converted when its case is opened, after which earlier versions cannot use
it; rebuild the index and timeline to get the new extractor and the smaller
timeline.

### Added

- **Split raw sets written by FTK Imager, Guymager and `dd` with `split`
  now open as one exhibit.** Only three-digit `.001`/`.002` naming was
  joined before, so a set numbered any other way opened as its first piece
  alone — a whole disk presented as a few gigabytes of it, with nothing on
  screen to say so. Guymager's `.0000` numbering (which widens for a disk
  needing more than 999 pieces), `split`'s default `.aa`/`.ab` suffixes and
  its `-d` numeric ones are now recognised alongside FTK Imager's `.001`,
  and a missing, wrongly sized or mixed-width piece raises a finding that
  names the piece the way that set numbers it. An image summary or info
  file sitting beside the pieces is not mistaken for one
  ([#45](https://github.com/switch-nz/strata/issues/45)).
- **A BitLocker volume with a clear-key or startup-key (.BEK) protector can
  now be unlocked.** Both protector types were already recognised but
  unusable: a clear-key protector — the volume left effectively
  unprotected, usually mid-encryption or with protection suspended — could
  never be tried because the unlock request always demanded a non-empty
  secret first, and a startup key was matched against the wrong on-disk
  protector-type value (`0x0002` instead of the real `0x0200`, confirmed
  against the published BitLocker format specification and cross-checked
  independently), so a real `.BEK`-protected volume never matched at all.
  A clear-key volume now unlocks with one click and no secret; a
  startup-key volume unlocks by pointing at its `.BEK` file
  ([#53](https://github.com/switch-nz/strata/issues/53)).
- **Compact** in the Cases view gives back disk space left by deleted and
  replaced work: it merges the content index and rewrites the case databases.
  Nothing recorded changes, and the audit log records the size before and
  after. It refuses, and changes nothing, when the disk has no room for the
  rewrite.

### Changed

- **The content index keeps its text compressed, and indexed search is much
  faster.** Each document's text is now stored once, zlib-compressed, instead
  of as a second uncompressed copy inside the search index, which typically
  makes the index about a third smaller. Searches find exactly the same hits
  in the same order. They are faster because a snippet is now cut from each
  hit's text only as far as the first place a term occurs, where before the
  whole of every matching document was re-read — a search whose hits include
  large files goes from tens of seconds to a few — and because counting what
  is indexed no longer reads every document (seconds, twice before every
  search, now instant). A snippet shows the passage around the first
  occurrence of a term; before, it could be a later passage FTS5 scored
  higher. An existing
  index is converted when its case is opened, and stays searchable until it
  is. Once converted, an earlier version of Strata cannot use the index: it
  reports that there is no index, and building one fails with "no such
  function: inflate". Nothing is damaged by trying. To go back to an earlier
  version, delete `cache/content-index.sqlite` in the case folder and build
  the index again there — it is derived entirely from the evidence.
- **Timelines take much less disk space.** A timeline stored every file's
  full path and name again on each of its events, and once more in its sort
  index; each is now stored once per file. The timeline shows the same
  events in the same order, and pages and filters at least as quickly. A
  timeline built by an earlier version is still read as it is, and takes
  the smaller form when it is next rebuilt.
- **Indexed text in scripts other than Latin is found more reliably, and
  binary noise no longer fills the index.** Text stored as UTF-16 is now
  found wherever it starts — before, a string beginning on an odd byte was
  missed entirely — in any script, including Chinese, Japanese, Korean,
  Cyrillic, Greek, Arabic, Hebrew, Devanagari and Thai. At the same time the
  extractor no longer keeps the plausible-looking characters that binary
  data, and text read one byte out of step, decode to: most of the non-Latin
  text in an index built before this was of that kind. ASCII text is found
  exactly as before. What is not caught is a random run of Chinese
  characters or Hangul, which cannot be told from real text without knowing
  which characters are common. Extracting text from a file takes a little
  longer, since it is read at both byte alignments, but with far less text
  to index, building an index is faster overall and the index is smaller.
  An index built before this keeps its text until it is rebuilt.
- **A full index keeps at most 8 MB of text from any one file.** Every byte is
  still read, but program binaries, browser cache blocks and `$MFT` produced
  tens of megabytes of text each, and the index over that text roughly
  doubled its size again. Files that reach the limit are counted and named
  as a finding, so what is not searchable is stated.

### Fixed

- **The content index now moves out of older case records.** Cases indexed
  before the index lived in the cache folder were meant to move it there when
  opened, but the request never reached the engine, so the whole index
  stayed inside `case.sqlite` and every rebuild added to it, taking the case
  record to many gigabytes. When the disk has no room for the move it is now
  deferred and recorded in the audit log, and a move that fails part way is
  recorded rather than dropped.
- **Removing an exhibit no longer leaves its timeline behind.** On Windows a
  timeline that was briefly open could not be deleted and was silently kept;
  deletion now retries, and opening a case removes derived files (timelines,
  directory caches) belonging to exhibits no longer in it, recorded in the
  audit log as `cache.swept`.
- Background tasks can be followed with a case open and no evidence loaded.

## [0.3.0] - 2026-09-23

A feature release: a read-only mode for exports and reports, fixed VHD
image support, Apple extended-attribute decoding on APFS and HFS+, ATT&CK
technique attribution for artefact rows, a confirmation before re-running
an artefact collector, and fragmented-file carving across a single gap.
Upgrade from 0.2.0.

### Added

- **A `--read-only` startup flag refuses export and report writing for the
  whole session.** With it set, every export route (single file, a whole
  folder, a raw byte range, the export manifest) and writing the HTML
  examination report are refused server-side with a clear error, whether
  the request comes from the interface or straight at the API — a denied
  attempt is recorded in the case's audit log the same as any other
  action. The matching interface controls (Export, Export and add,
  Export bytes, the Report button, the tagged-items export button) are
  hidden or disabled rather than left to fail silently. Nothing else
  changes: opening evidence, examining it, and writing to the case
  itself (tags, bookmarks, notes) are unaffected, and the flag defaults
  off ([#70](https://github.com/switch-nz/strata/issues/70)).
- **A fixed VHD (Virtual PC / Hyper-V, the Conectix footer format) now opens
  directly.** Its 512-byte footer is read from the end of the file and
  excluded from the exposed disk, so what is shown, hashed and carved is the
  virtual disk only, not the footer appended after it. A dynamic or
  differencing VHD is recognised from the same footer and refused by name,
  as before; a footer that fails its own checksum, or names a disk type
  this reader does not know, is refused rather than guessed at
  ([#46](https://github.com/switch-nz/strata/issues/46), fixed VHD only —
  dynamic and differencing VHD, and VHDX, remain out of scope here).
- **Extended attributes on APFS and HFS+ files are now decoded, not just
  listed.** APFS already walked a file's extended attributes but discarded
  their value, and HFS+ located the Attributes fork without ever opening
  it, so neither surfaced anything beyond an attribute's name and size.
  Both now read the value when it's stored inline, and decode the two most
  examination-relevant ones: `com.apple.quarantine` (Gatekeeper's download
  flag — agent, timestamp, event id) and
  `com.apple.metadata:kMDItemWhereFroms` (the URL a file was downloaded
  from, and often the page that linked to it). The file inspector's
  Extended Attributes section shows the decoded fields alongside the raw
  value, and notes plainly when a large, fork-based attribute's content
  wasn't captured.
- **A ShimCache entry (or any artefact row) can now be attributed to an
  ATT&CK technique, and that attribution shows in the report.** ATT&CK
  attribution existed only for tagged files; an artefact row like a
  ShimCache entry has no filesystem handle to tag, so there was no way
  to attribute one at all, and the report's ATT&CK section stayed
  empty for it. Right-clicking a ShimCache entry now offers "Attribute
  ATT&CK technique…", using the same picker and suggested-techniques
  catalogue tagging a file already has; the attribution appears in the
  ATT&CK tab and the report exactly as a file's would
  ([#63](https://github.com/switch-nz/strata/issues/63), the report
  half — the on-screen "examined, not run" caveat shipped earlier).
- **Re-running an artefact collector now asks first if it already has a
  result for that evidence item.** `save_artefact` replaces the earlier
  row silently, which is fine on a first pass and wrong once an examiner
  has worked from the earlier output. Running one again from the Run
  Artefacts picker now confirms first when a result already exists,
  and does nothing if declined
  ([#71](https://github.com/switch-nz/strata/issues/71)).
- **Carving now recovers a fragmented file split by exactly one gap of
  other data, for footer-terminated types.** A signature carver reads
  forward in a straight line, so a deleted file whose two fragments were
  separated by other data that later filled the space between them
  either carved with that unrelated data spliced into the middle, or
  missed the file entirely. When a header and its footer (PNG, JPEG,
  GIF, PDF, ZIP) are separated by exactly one still-allocated extent,
  the hit is now split into two fragments around it; exporting or
  marking it reads and concatenates the real fragments, skipping the
  gap, with a "fragmented" flag and a note on how many bytes were
  excluded. Two or more gaps, or a gap too close to the header or
  footer to leave room for it, are left as before, unsplit
  ([#66](https://github.com/switch-nz/strata/issues/66), two-fragment
  gap carving of footer-terminated types only).

## [0.2.0] - 2026-09-19

A feature and correctness release: fuzzy hashing and a Find Similar report,
LUKS2 Argon2 unlock, split raw sets, and PST attachment content, alongside a
large batch of parser correctness fixes across ext4, exFAT, FAT, EWF, AD1,
VMDK and the registry that closes out #19 in full. Upgrade from 0.1.2.

### Added

- **A fuzzy hash is now computed alongside MD5, SHA-1 and SHA-256, and a
  "Find similar" report groups files that are alike rather than
  identical.** Only exact-digest matches could ever be found before, so an
  edited or partially-overwritten copy of a file shared nothing with the
  original. Every hash run now also produces a ssdeep-compatible
  context-triggered piecewise hash; "Find similar" on the Hashes tab scores
  every pair of already-hashed files across evidence items and reports
  those above a similarity threshold, alongside the existing exact-digest
  "Find duplicates" ([#65](https://github.com/switch-nz/strata/issues/65),
  fuzzy hashing only; image similarity remains open — it needs pixel-level
  image decoding this codebase does not otherwise have a reason to carry).
- **Gallery thumbnails no longer load the full-size image for every
  picture.** A photo's own embedded EXIF thumbnail — what most camera
  and phone photos already carry, typically a few KB against a
  multi-MB original — is used when present. An image with no embedded
  thumbnail (a screenshot, a thumbnail-less JPEG) falls back to the
  full-size read exactly as before; nothing is invented for it
  ([#80](https://github.com/switch-nz/strata/issues/80)).
- **The Run Artefacts picker now hints at what is actually there before
  you run anything.** Recycle Bin, Prefetch and browser-profile presence
  are checked with one or two directory reads each — no parsing, no
  filesystem walk — and shown as "12 items found" / "3 .pf files found" /
  "2 browser profiles found" next to the matching row, so a full scan is
  a choice rather than a guess.
- **ext4 extended attributes beyond the inline file-data one are now
  read.** Only the in-inode `system.data` attribute (inline file content
  kept in the same entry format) was read; every other attribute — other
  in-inode entries, and anything in an external xattr block reached via
  `i_file_acl` — was invisible. Every attribute is now listed with its
  namespace prefix and value, size-capped, in the file inspector
  ([#52](https://github.com/switch-nz/strata/issues/52)).
- **A duplicate-files report finds a digest seen under more than one
  evidence item.** Digests were cached per file but never compared across
  evidence items, so a file appearing in two exhibits went unnoticed. "Find
  duplicates" on the Hashes tab groups files by digest and shows every
  exhibit and path that shares one — only among files a hash run has
  already covered, since nothing here hashes a file just to compare it
  ([#67](https://github.com/switch-nz/strata/issues/67)).

- **A PST attachment's content can now be viewed, not only its name and
  size.** The mail viewer listed every attachment's filename and size but
  had no way to read what was inside one. Clicking an attachment now
  fetches and decodes it on demand — shown inline for an image, as text
  for anything readable, or noted as binary of a given size and type
  otherwise — without decoding every attachment in every message up front
  ([#61](https://github.com/switch-nz/strata/issues/61), attachment
  content only; ANSI PST files and OST-specific structures remain open).
- **Hash-set matches now show in the folder and search views, not only in
  the hash run.** A file already hashed (in this or an earlier run) whose
  digest is in an imported hash set is flagged directly where it is found —
  the folder listing and a file-content or file-name search — instead of
  only in the Hash tab's own results
  ([#60](https://github.com/switch-nz/strata/issues/60)).
- **A registry value over 2 KB can now be fetched in full.** It was shown
  in the interface as its size only, with nothing behind it — the parser
  reads the full value already, the interface just had no way to ask for
  it. A "load" affordance on such a value now fetches and decodes it in
  full ([#79](https://github.com/switch-nz/strata/issues/79)).
- **Split raw sets** (`.001`, `.002`, …, or numbered from `.000`) are opened
  as one disk. Previously opening the first piece read that piece alone, with
  nothing to say the rest of the disk was missing. The set is joined whichever
  piece is opened. A missing piece is reported, and only the pieces before
  the gap are joined. A piece opened on its own because an earlier one is
  missing is reported as starting partway through the disk. A piece whose
  size differs from the others is reported, since data after it may be at the
  wrong offset ([#19](https://github.com/switch-nz/strata/issues/19)).

- **LUKS2 volumes with Argon2 keyslots unlock by password.** Argon2d,
  Argon2i and Argon2id (RFC 9106) are implemented in Python from the RFC's
  test vectors, so a LUKS2 volume whose keyslots use Argon2 now opens where
  it was previously refused. The derived key is cached per slot for the
  session, so reopening the volume does not pay the derivation cost again.
  Note that Argon2 key derivation in Python is slow: deriving a key with
  typical parameters (64 MiB, 3 passes) takes on the order of tens of
  seconds per attempt, and a progress bar shows the work.

### Changed

- **Building the content index no longer walks the whole tree into memory
  before indexing the first file.** Each file is now read and indexed as
  the walk reaches it. On a large collection this was measured at
  roughly 500 bytes and 8 µs per entry regardless of content size — about
  2.5 GB and 40+ seconds of walking alone at the 5,000,000-entry ceiling,
  before a single file was read ([#81](https://github.com/switch-nz/strata/issues/81)).
- **Scrubbing a large video or image no longer re-reads the whole file
  for every Range request.** `/api/file` read the file again, up to its
  256 MB stream cap, on each request; it now seeks directly to the
  requested bytes where the filesystem supports it, or reuses a small
  file's already-read content for the rest of the session, the same way
  the hex view already does
  ([#78](https://github.com/switch-nz/strata/issues/78)).
- **Times recorded with no time zone are no longer shown as UTC.** FAT
  timestamps, the DOS times inside shellbags, and exFAT timestamps whose
  entry records no valid UTC offset are local time on a clock whose zone the
  media does not say. They were marked and displayed as UTC, and converted to
  the chosen display zone as if they were. They are now shown exactly as
  recorded, with no zone, no conversion and no label, in the interface and
  the report. Deciding which zone they belong to is left to the examiner.
  The timeline still has to place them somewhere to sort them, and orders
  them as if they were UTC ([#19](https://github.com/switch-nz/strata/issues/19)).

### Fixed
- **A ShimCache entry proves a file was examined, not that it ran — but
  nothing said so next to the results.** The distinction was stated only in
  a help string shown before collection ran. It's now a standing note on
  the results themselves whenever any ShimCache entries are found
  ([#63](https://github.com/switch-nz/strata/issues/63)).
- Opening a tagged, deleted, contiguous exFAT file from the Tags panel (not
  exporting it — viewing it) could show the wrong content, for the same
  reason #94 fixed for export: the entry built for the hex view carried
  `deleted` but not `contiguous`. Both now travel with it.
- **The mail viewer crashed on a PST message with a sender or recipient.**
  PST gives a single formatted address string per field where mbox gives a
  list, and the viewer assumed every message used mbox's shape, so any PST
  message with a `From` or `To` failed to render at all. Both shapes are
  now handled.
- **A message's body was never shown.** mbox and PST both decode a
  message's text server-side already, but the mail viewer only ever listed
  headers — clicking a message did nothing. A message can now be opened to
  read its plain-text body (or, for an HTML-only message, its visible text
  with the markup stripped out — never rendered as HTML) and its attachment
  names
  ([#93](https://github.com/switch-nz/strata/issues/93)).
- **A tagged, deleted, contiguous exFAT file could export the wrong content.**
  exFAT reads a NoFatChain stream by its extent, not by walking the FAT —
  the same fix #91 made for FAT and ext4's `deleted` flag, but keyed on a
  different field this format never carried through a tag. Tagged items now
  record whether an exFAT stream is contiguous, so re-exporting one by
  handle alone reads it the way it needs to be read
  ([#94](https://github.com/switch-nz/strata/issues/94)).
- A damaged AD1's chunk size, if implausible, is no longer trusted for how
  much to allocate when a chunk fails to decompress; a header cut short
  before its own declared fields end is now refused instead of raising an
  unhandled error. A rejected AD1 no longer leaves its files held open,
  which on Windows kept them locked.
- A contiguous exFAT stream no longer builds one list entry per cluster to
  find its extent. A corrupted stream length on a large genuine volume could
  ask for hundreds of millions of entries, which was slow enough to look like
  a hang; the extent is now computed directly, regardless of its length
  ([#43](https://github.com/switch-nz/strata/issues/43)).
- **Exporting a tagged deleted file could silently export the wrong content.**
  "Export tagged items" sends a filesystem handle rather than a full listing
  entry, and the flag saying an item is deleted did not make the trip. A
  deleted file was then read as if it were live: on FAT this returned only
  its first cluster for anything spanning more than one, and on ext4 an
  unlinked inode whose blocks were already cleared exported as empty instead
  of recovering from the journal. Deleted status, and the modified/accessed/
  created times already recorded for the tag, now travel with the export, so
  the manifest is complete and the content is read the way a deleted entry
  needs to be
  ([#85](https://github.com/switch-nz/strata/issues/85)).
- **Previewing a case no longer writes to it.** Opening a case to peek at
  it — the case picker in the Open dialog — upgraded old schemas, created a
  `cache/` folder with an empty content index in it, and could add audit
  entries to the case record before anything was opened. On a read-only
  archive folder this made preview fail outright with a permission error.
  A preview is now read-only end to end: it changes nothing in the case
  folder, and a case there that predates some tables or columns is served
  as-is and left for the next full open to upgrade.

- **Sparse ext4 files read back wrong.** Where a file had a hole — a range
  never written, which reads as zeros — the data after the hole was shifted
  back into it and the end of the file was missing, so both the content and
  its hash were wrong. Holes now read as zeros in place, including a hole at
  the end of a file
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- **A truncated compressed chunk in an E01 was returned short, silently.**
  The part that did decompress was served as if it were the whole chunk, with
  no finding, and a read running across that chunk stopped there, so the rest
  of the image could not be read in that pass. Such a chunk is now reported,
  what decompressed is kept, and the missing remainder reads as zeros so
  everything after it stays at the right offset. A chunk whose compressed data
  is complete but missing its checksum is reported as unverified
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- **Deleted FAT long filenames were assembled out of order.** A deleted file
  whose long name spans more than one directory entry was shown with the
  pieces in the wrong order — `Removed document.txt` appeared as
  `ent.txtRemoved docum`. The pieces are now joined in the order they belong
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- **Slack for a deleted FAT file larger than one cluster was reported inside
  the file.** Deletion frees the file's cluster chain, and slack was worked
  out from that freed chain, so it pointed into the file's own content rather
  than past its end; the file's runs likewise showed only its first cluster.
  Both now follow the clusters the recovered content is read from. Where
  those clusters run off the end of the volume, or a live file's chain is
  broken short, no slack is reported, since where the file ends is unknown
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- **Files in an exFAT directory spanning several clusters could be missing.**
  A directory whose clusters are stored contiguously, without a FAT chain,
  was listed from its first cluster only, so anything recorded in its later
  clusters was not shown, searched or put on the timeline. Such a directory
  is now read in full
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- **ext4 inline files over 60 bytes, and inline directories, were misread.**
  With inline data, a small file or directory is kept inside its inode: the
  first 60 bytes in the block map and the rest in an extended attribute.
  Content past 60 bytes was taken from the wrong part of the inode, so the
  file read back wrong and hashed wrong, and an inline directory's entries
  were not listed. Both are now read from where ext4 stores them
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- **A file beside an E01 could stop the image opening.** Any file with the
  same name and a three-letter extension, such as `case.txt` next to
  `case.E01`, was taken as one of the image's segments. A lettered name only
  counts as a segment now once the set reaches `.E99`, the point where EWF
  moves on to lettered names, and only if the file is an EWF segment
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- A damaged ext4 extent tree whose index points back at itself, or at one
  node many times over, no longer hangs reading a file. Each node is read
  once, and a node at the wrong depth is ignored
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- A registry hive cut short no longer raises an error. One ending inside its
  base block opens with a finding that it holds no keys. Recovering deleted
  keys and values from one cut short part-way through its data stops at the
  end of what is there
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- **A truncated or damaged chunk in an AD1 file shifted every chunk after
  it.** AD1 stores a file's content in fixed-size compressed chunks, and a
  chunk that decompressed to less than its full size, or not at all, was
  appended as-is or served as its own raw compressed bytes, so every later
  chunk's data landed at the wrong offset, and hashing carried the same
  fault. Each chunk now keeps its own place: a chunk that could not be fully
  recovered is reported and the gap reads as zeros, without moving anything
  after it
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- **A damaged or hostile VMDK could hang or exhaust memory opening it.** A
  handful of header and grain-table fields — the descriptor's location, the
  grain size, the number of entries per grain table, and a compressed
  grain's declared size — were trusted outright. An implausible value in any
  of them could seek or allocate by that value directly, which crashed the
  open, exhausted memory, or in one case made every read across the disk
  slow enough to stall an examination. Each is now checked against what the
  file could plausibly hold; an extent whose layout is genuinely implausible
  is refused, and a field that only overruns the file is clipped and
  reported. A grain whose compressed data ends early is now also reported,
  rather than silently read as if it were complete
  ([#19](https://github.com/switch-nz/strata/issues/19)).

### Known issues

The known issues listed for 0.1.2 are resolved:
[#19](https://github.com/switch-nz/strata/issues/19) is closed, including
the two registry crashes on truncated hives it was tracking.

## [0.1.2] - 2026-09-17

A correctness release: exFAT timestamps, and damaged ext, NTFS and exFAT
volumes that could stop an examination. Upgrade from 0.1.1.

### Fixed

- exFAT timestamps were shifted by the time zone of the device that wrote
  them. An exFAT entry records local time together with that device's UTC
  offset, and the offset was ignored, so local time was shown as UTC. Times
  are now converted to UTC using the recorded offset. An entry that records
  no valid offset is still shown unadjusted and labelled UTC: treat those
  times as the device's local time
  ([#19](https://github.com/switch-nz/strata/issues/19)).
- An ext2, ext3 or ext4 volume whose journal is missing or damaged no longer
  raises an error when a deleted file's details or content are read, or when a
  file's journal history is asked for. It reports that no history was
  recovered instead
  ([#15](https://github.com/switch-nz/strata/issues/15)).
- An NTFS volume whose `$MFT` cannot be read no longer claims millions of
  records it does not have, which made listing it hang; the record count is
  held to what the volume can contain, with a finding when it had to be cut.
  A damaged MFT record is also no longer returned as a real one the second
  time it is looked up, which could stop a file's details from showing
  ([#15](https://github.com/switch-nz/strata/issues/15)).
- An exFAT volume whose boot sector claims more clusters than the image
  holds is read using what the image actually holds, with a finding, so a
  damaged boot sector can no longer exhaust memory
  ([#15](https://github.com/switch-nz/strata/issues/15)).

### Known issues

The known issues listed for 0.1.0 still apply, with two changes: exFAT
timestamps are now converted wherever the entry records a valid offset, and
the crashes and hangs tracked in
[#15](https://github.com/switch-nz/strata/issues/15) are fixed. Two registry
crashes on truncated hives remain
([#19](https://github.com/switch-nz/strata/issues/19)).

## [0.1.1] - 2026-09-17

A security and evidence-integrity release. Upgrade from 0.1.0.

### Security

- **A flat VMDK could make Strata read a file that is not part of the
  exhibit.** A flat VMDK is a descriptor plus a file holding the disk data,
  and the descriptor names that file. The name was followed wherever it led:
  to another file on the examiner's machine, which was then shown, hashed,
  searched and reported as the disk, or to a network path, which on Windows
  can send the examiner's credentials to that host. The data file is now read
  only from beside the descriptor, and any other name is refused before
  anything is touched
  ([GHSA-5ww2-4xpg-4jpq](https://github.com/switch-nz/strata/security/advisories/GHSA-5ww2-4xpg-4jpq)).
  If you opened flat VMDKs from an untrusted source with 0.1.0, check that
  each one's data file sat beside its descriptor.

### Fixed

- **Previewing or opening a file that is not a case could change it.** An
  empty file or any SQLite database — a browser history file, for example —
  had case tables written into it on preview, and was turned into a folder on
  opening. A case is now only a folder holding `case.sqlite`, recognised
  without writing to anything, and anything else is refused and left untouched
  ([#23](https://github.com/switch-nz/strata/issues/23)).

### Known issues

The known issues listed for 0.1.0 still apply.

## [0.1.0] - 2026-09-17

The first release. Everything is described in the [README](README.md). In
brief:

### Evidence

- EWF (`.E01`, `.L01`) including split segment sets; single-file raw/dd;
  VMDK (flat, sparse and stream-optimized); VHDX (fixed and dynamic);
  AccessData AD1.
- Size and offset fields in EWF segment files are bounded, so a damaged
  image records a finding instead of exhausting memory
  ([#14](https://github.com/switch-nz/strata/pull/14)).
- Logical evidence: a folder, a zip or a single file opened as an exhibit.
- MBR and GPT volume layout, including damaged tables and the gaps between
  partitions.
- Stored acquisition hashes recovered and re-verifiable; EWF chunk
  checksums checked as data is read.
- BitLocker and LUKS1 unlock by password or recovery key, held for the
  session only.

### Filesystems

- NTFS, FAT12/16/32, exFAT, ext2/3/4 with jbd2 journal recovery, APFS and
  HFS+/HFSX, parsed directly, with deleted entries, file slack and
  unallocated space reachable throughout.
- A contiguous exFAT run that claims more than the cluster heap holds is cut
  off at its end, with a finding
  ([#17](https://github.com/switch-nz/strata/pull/17)).

### Analysis

- Sixteen artefact parsers with a triage set, including `$UsnJrnl`,
  prefetch, LNK and Jump Lists, Recycle Bin, registry keys, shellbags,
  Amcache and ShimCache, browser history, event logs and a timeline.
- Registry hives with transaction-log replay and deleted key recovery.
- SQLite (with deleted record recovery), ESE, LevelDB, PST, mbox, Office
  documents, PDF, EXIF and cryptocurrency wallet material.
- Literal and regex search with stated coverage; signature carving (29
  built-in signatures); MD5, SHA-1 and SHA-256 hashing with hash sets;
  ATT&CK tagging.

### Interface and cases

- Hex view with the core sample, data interpreter and structure templates;
  directory listing and gallery; a preview pane that never executes active
  content.
- Six themes, including midnight, sepia and two high-contrast themes, chosen
  from a theme picker dialog
  ([#1](https://github.com/switch-nz/strata/pull/1),
  [#9](https://github.com/switch-nz/strata/pull/9)).
- Cases as folders with several exhibits and examiners, file extraction
  with a hashed manifest, a self-contained HTML report and a hash-chained,
  append-only audit log.

### Project

- CI on Linux, Windows and macOS across Python 3.8 to 3.13, with unit tests
  and a smoke test of the running app; `SECURITY.md`, `CONTRIBUTING.md` and
  issue templates ([#12](https://github.com/switch-nz/strata/pull/12)).
- Parser tests built from synthetic images, mutation fuzzing of the parsers,
  tests of the request gate, and CodeQL
  ([#13](https://github.com/switch-nz/strata/pull/13)).

### Not implemented

EWF v2 (Ex01), split raw sets, FileVault, BitLocker with the Elephant
diffuser, LUKS2 with Argon2, ANSI PST, `$LogFile`, carving across fragments,
and opening shadow copies (they are listed only).

### Known issues

Corroborate results in these areas with another tool before relying on them.

- **Some parsers return wrong or missing results without a warning**
  ([#19](https://github.com/switch-nz/strata/issues/19)):
  - exFAT timestamps ignore the recorded UTC offset but are labelled UTC.
  - Files in the later clusters of a contiguous exFAT directory are not
    listed.
  - Sparse ext4 files read back with their data at the wrong offsets; ext4
    inline files over 60 bytes, and inline directories, are misread.
  - Deleted FAT long filenames made of several parts are assembled out of
    order, and slack for a deleted multi-cluster FAT file is reported in the
    wrong place.
  - A truncated compressed EWF chunk is returned short, without a finding.
  - Opening the first segment of a split raw set reads that segment alone,
    with nothing to say the rest of the disk is missing. Join the segments
    first.
- A file with a three-letter extension beside an EWF image, such as
  `case.txt` next to `case.E01`, is taken as a segment and stops the image
  opening ([#19](https://github.com/switch-nz/strata/issues/19)).
- Some damaged images crash or hang a parser instead of recording a finding
  ([#15](https://github.com/switch-nz/strata/issues/15),
  [#19](https://github.com/switch-nz/strata/issues/19)).

[Unreleased]: https://github.com/switch-nz/strata/compare/v0.15.2...HEAD
[0.15.2]: https://github.com/switch-nz/strata/compare/v0.15.1...v0.15.2
[0.15.1]: https://github.com/switch-nz/strata/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/switch-nz/strata/compare/v0.14.2...v0.15.0
[0.14.2]: https://github.com/switch-nz/strata/compare/v0.14.1...v0.14.2
[0.14.1]: https://github.com/switch-nz/strata/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/switch-nz/strata/compare/v0.13.1...v0.14.0
[0.13.1]: https://github.com/switch-nz/strata/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/switch-nz/strata/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/switch-nz/strata/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/switch-nz/strata/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/switch-nz/strata/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/switch-nz/strata/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/switch-nz/strata/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/switch-nz/strata/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/switch-nz/strata/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/switch-nz/strata/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/switch-nz/strata/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/switch-nz/strata/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/switch-nz/strata/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/switch-nz/strata/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/switch-nz/strata/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/switch-nz/strata/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/switch-nz/strata/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/switch-nz/strata/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/switch-nz/strata/releases/tag/v0.1.0
