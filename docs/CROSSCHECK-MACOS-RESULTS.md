# macOS volumes: comparison results

`tests/crosscheck_macos.py`; macOS 26.7.3.

| Volume | Compared | Agree | Differ |
|---|---|---|---|
| Mac busy (copied in use) | contents | 981 | 0 |
| Mac busy (copied in use) | contents from the places given | 981 | 0 |
| Mac busy (copied in use) | contents read in ranges | 981 | 0 |
| Mac busy (copied in use) | copies with changes waiting in the journal | 1 | 0 |
| Mac busy (copied in use) | each path once | 1023 | 0 |
| Mac busy (copied in use) | extended attributes | 15 | 0 |
| Mac busy (copied in use) | folders | 1023 | 0 |
| Mac busy (copied in use) | journals replayed whole | 6 | 0 |
| Mac busy (copied in use) | modes and owners | 1023 | 0 |
| Mac busy (copied in use) | not called damaged | 6 | 0 |
| Mac busy (copied in use) | nothing reported wrong | 6 | 0 |
| Mac busy (copied in use) | paths macOS lists | 1023 | 0 |
| Mac busy (copied in use) | resource forks | 1023 | 0 |
| Mac busy (copied in use) | sizes | 981 | 0 |
| Mac busy (copied in use) | times | 4092 | 0 |
| Mac busy case (copied in use) | contents | 981 | 0 |
| Mac busy case (copied in use) | contents from the places given | 981 | 0 |
| Mac busy case (copied in use) | contents read in ranges | 981 | 0 |
| Mac busy case (copied in use) | copies with changes waiting in the journal | 1 | 0 |
| Mac busy case (copied in use) | each path once | 1023 | 0 |
| Mac busy case (copied in use) | extended attributes | 15 | 0 |
| Mac busy case (copied in use) | folders | 1023 | 0 |
| Mac busy case (copied in use) | journals replayed whole | 6 | 0 |
| Mac busy case (copied in use) | modes and owners | 1023 | 0 |
| Mac busy case (copied in use) | not called damaged | 6 | 0 |
| Mac busy case (copied in use) | nothing reported wrong | 6 | 0 |
| Mac busy case (copied in use) | paths macOS lists | 1023 | 0 |
| Mac busy case (copied in use) | resource forks | 1023 | 0 |
| Mac busy case (copied in use) | sizes | 981 | 0 |
| Mac busy case (copied in use) | times | 4092 | 0 |
| Mac case (APFS (Case-sensitive)) | contents | 1075 | 0 |
| Mac case (APFS (Case-sensitive)) | contents from the places given | 1071 | 0 |
| Mac case (APFS (Case-sensitive)) | contents read in ranges | 1075 | 0 |
| Mac case (APFS (Case-sensitive)) | deleted files listed | 40 | 0 |
| Mac case (APFS (Case-sensitive)) | deleted files' contents, or that they are replaced | 40 | 0 |
| Mac case (APFS (Case-sensitive)) | each path once | 1145 | 0 |
| Mac case (APFS (Case-sensitive)) | extended attributes | 28 | 0 |
| Mac case (APFS (Case-sensitive)) | folders | 1145 | 0 |
| Mac case (APFS (Case-sensitive)) | links known as links | 5 | 0 |
| Mac case (APFS (Case-sensitive)) | modes and owners | 1145 | 0 |
| Mac case (APFS (Case-sensitive)) | not called damaged | 1 | 0 |
| Mac case (APFS (Case-sensitive)) | nothing reported wrong | 1 | 0 |
| Mac case (APFS (Case-sensitive)) | paths macOS lists | 1145 | 0 |
| Mac case (APFS (Case-sensitive)) | sizes | 1075 | 0 |
| Mac case (APFS (Case-sensitive)) | targets of links | 5 | 0 |
| Mac case (APFS (Case-sensitive)) | the volume is listed | 1 | 0 |
| Mac case (APFS (Case-sensitive)) | times | 4579 | 0 |
| Mac case (APFS (Case-sensitive)) | times that macOS gives as 1970 | 1 | 0 |
| Mac first (APFS) | contents | 1075 | 0 |
| Mac first (APFS) | contents from the places given | 1071 | 0 |
| Mac first (APFS) | contents read in ranges | 1075 | 0 |
| Mac first (APFS) | deleted files listed | 40 | 0 |
| Mac first (APFS) | deleted files' contents, or that they are replaced | 40 | 0 |
| Mac first (APFS) | each path once | 1145 | 0 |
| Mac first (APFS) | extended attributes | 28 | 0 |
| Mac first (APFS) | folders | 1145 | 0 |
| Mac first (APFS) | links known as links | 5 | 0 |
| Mac first (APFS) | modes and owners | 1145 | 0 |
| Mac first (APFS) | not called damaged | 1 | 0 |
| Mac first (APFS) | nothing reported wrong | 1 | 0 |
| Mac first (APFS) | paths macOS lists | 1145 | 0 |
| Mac first (APFS) | sizes | 1075 | 0 |
| Mac first (APFS) | targets of links | 5 | 0 |
| Mac first (APFS) | the volume is listed | 1 | 0 |
| Mac first (APFS) | times | 4579 | 0 |
| Mac first (APFS) | times that macOS gives as 1970 | 1 | 0 |
| Mac open (APFS) | contents | 1075 | 0 |
| Mac open (APFS) | contents from the places given | 1071 | 0 |
| Mac open (APFS) | contents read in ranges | 1075 | 0 |
| Mac open (APFS) | each path once | 1144 | 0 |
| Mac open (APFS) | extended attributes | 28 | 0 |
| Mac open (APFS) | folders | 1144 | 0 |
| Mac open (APFS) | links known as links | 5 | 0 |
| Mac open (APFS) | modes and owners | 1144 | 0 |
| Mac open (APFS) | not called damaged | 1 | 0 |
| Mac open (APFS) | nothing reported wrong | 1 | 0 |
| Mac open (APFS) | paths macOS lists | 1144 | 0 |
| Mac open (APFS) | sizes | 1075 | 0 |
| Mac open (APFS) | targets of links | 5 | 0 |
| Mac open (APFS) | the volume is listed | 1 | 0 |
| Mac open (APFS) | times | 4575 | 0 |
| Mac open (APFS) | times that macOS gives as 1970 | 1 | 0 |
| Mac plus (Mac OS Extended) | contents | 1063 | 0 |
| Mac plus (Mac OS Extended) | contents from the places given | 1059 | 0 |
| Mac plus (Mac OS Extended) | contents read in ranges | 1063 | 0 |
| Mac plus (Mac OS Extended) | deleted files listed | 40 | 0 |
| Mac plus (Mac OS Extended) | deleted files' contents, or that they are replaced | 40 | 0 |
| Mac plus (Mac OS Extended) | each path once | 1127 | 0 |
| Mac plus (Mac OS Extended) | extended attributes | 11 | 0 |
| Mac plus (Mac OS Extended) | folders | 1127 | 0 |
| Mac plus (Mac OS Extended) | links known as links | 4 | 0 |
| Mac plus (Mac OS Extended) | modes and owners | 1127 | 0 |
| Mac plus (Mac OS Extended) | not called damaged | 1 | 0 |
| Mac plus (Mac OS Extended) | nothing reported wrong | 1 | 0 |
| Mac plus (Mac OS Extended) | paths macOS lists | 1127 | 0 |
| Mac plus (Mac OS Extended) | resource forks | 1127 | 0 |
| Mac plus (Mac OS Extended) | sizes | 1063 | 0 |
| Mac plus (Mac OS Extended) | targets of links | 4 | 0 |
| Mac plus (Mac OS Extended) | the volume is listed | 1 | 0 |
| Mac plus (Mac OS Extended) | times | 4502 | 0 |
| Mac plus (Mac OS Extended) | times that macOS gives as 1970 | 6 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | contents | 1063 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | contents from the places given | 1059 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | contents read in ranges | 1063 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | deleted files listed | 40 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | deleted files' contents, or that they are replaced | 40 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | each path once | 1127 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | extended attributes | 11 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | folders | 1127 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | links known as links | 4 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | modes and owners | 1127 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | not called damaged | 1 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | nothing reported wrong | 1 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | paths macOS lists | 1127 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | resource forks | 1127 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | sizes | 1063 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | targets of links | 4 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | the volume is listed | 1 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | times | 4502 | 0 |
| Mac plus case (Mac OS Extended (Case-sensitive)) | times that macOS gives as 1970 | 6 | 0 |
| Mac second (APFS) | contents | 1075 | 0 |
| Mac second (APFS) | contents from the places given | 1071 | 0 |
| Mac second (APFS) | contents read in ranges | 1075 | 0 |
| Mac second (APFS) | each path once | 1144 | 0 |
| Mac second (APFS) | extended attributes | 28 | 0 |
| Mac second (APFS) | folders | 1144 | 0 |
| Mac second (APFS) | links known as links | 5 | 0 |
| Mac second (APFS) | modes and owners | 1144 | 0 |
| Mac second (APFS) | not called damaged | 1 | 0 |
| Mac second (APFS) | nothing reported wrong | 1 | 0 |
| Mac second (APFS) | paths macOS lists | 1144 | 0 |
| Mac second (APFS) | sizes | 1075 | 0 |
| Mac second (APFS) | targets of links | 5 | 0 |
| Mac second (APFS) | the volume is listed | 1 | 0 |
| Mac second (APFS) | times | 4575 | 0 |
| Mac second (APFS) | times that macOS gives as 1970 | 1 | 0 |
| Mac secret (APFS) | contents | 1075 | 0 |
| Mac secret (APFS) | contents read in ranges | 1075 | 0 |
| Mac secret (APFS) | deleted files listed | 40 | 0 |
| Mac secret (APFS) | deleted files' contents, or that they are replaced | 40 | 0 |
| Mac secret (APFS) | each path once | 1145 | 0 |
| Mac secret (APFS) | extended attributes | 28 | 0 |
| Mac secret (APFS) | folders | 1145 | 0 |
| Mac secret (APFS) | links known as links | 5 | 0 |
| Mac secret (APFS) | modes and owners | 1145 | 0 |
| Mac secret (APFS) | not called damaged | 1 | 0 |
| Mac secret (APFS) | nothing reported wrong | 1 | 0 |
| Mac secret (APFS) | paths macOS lists | 1145 | 0 |
| Mac secret (APFS) | sizes | 1075 | 0 |
| Mac secret (APFS) | targets of links | 5 | 0 |
| Mac secret (APFS) | the volume is listed | 1 | 0 |
| Mac secret (APFS) | times | 4579 | 0 |
| Mac secret (APFS) | times that macOS gives as 1970 | 1 | 0 |
| Mac third (APFS (Case-sensitive)) | contents | 1075 | 0 |
| Mac third (APFS (Case-sensitive)) | contents from the places given | 1071 | 0 |
| Mac third (APFS (Case-sensitive)) | contents read in ranges | 1075 | 0 |
| Mac third (APFS (Case-sensitive)) | each path once | 1144 | 0 |
| Mac third (APFS (Case-sensitive)) | extended attributes | 28 | 0 |
| Mac third (APFS (Case-sensitive)) | folders | 1144 | 0 |
| Mac third (APFS (Case-sensitive)) | links known as links | 5 | 0 |
| Mac third (APFS (Case-sensitive)) | modes and owners | 1144 | 0 |
| Mac third (APFS (Case-sensitive)) | not called damaged | 1 | 0 |
| Mac third (APFS (Case-sensitive)) | nothing reported wrong | 1 | 0 |
| Mac third (APFS (Case-sensitive)) | paths macOS lists | 1144 | 0 |
| Mac third (APFS (Case-sensitive)) | sizes | 1075 | 0 |
| Mac third (APFS (Case-sensitive)) | targets of links | 5 | 0 |
| Mac third (APFS (Case-sensitive)) | the volume is listed | 1 | 0 |
| Mac third (APFS (Case-sensitive)) | times | 4575 | 0 |
| Mac third (APFS (Case-sensitive)) | times that macOS gives as 1970 | 1 | 0 |
