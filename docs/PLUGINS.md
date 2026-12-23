# Plugins

A plugin is a parser somebody other than the Strata project wrote. Use one to
read a file format Strata does not. **The plugin format is experimental** and
may change in a later version.

## Using one

1. **Read it first.** A plugin is Python code. Open `plugin.json` and
   `parser.py` and approve only what you trust.
2. **Approve it.** Strata records its SHA-256, and any later change to either
   file cancels the approval.

   ```bash
   python3 run.py --approve-plugin path/to/plugin --examiner "A. Examiner"
   ```

3. **Start Strata with `--plugins`.** Approved plugins appear on the Triage
   tab under their own heading, below the artefacts.

`--list-plugins` shows what is approved and `--forget-plugin ID` withdraws an
approval. A plugin can only be approved at the command line, never through
the web interface. `--plugins` and `--no-token` cannot be used together.

### What the results mean

Strata does not check whether a plugin is right. Its rows are always labelled
*Plugin result*, are never mixed with Strata's own artefacts, timeline or
search, and reach the report only if you tick them. Check a row against its
source file before relying on it.

Every run is kept in the case, with the plugin's code, its SHA-256, and the
path and SHA-256 of each file it was given, companions included. The audit log
records each start and how it ended. A run where a file failed or could not be
read, or a limit was reached, is marked **Incomplete**.

### What a plugin cannot do

A plugin runs in its own process. Before its code is loaded, the operating
system permanently stops that process writing to files, and Strata checks that
the block works. If it does not, the plugin is not run. The plugin asks Strata
for file contents and is not told where the evidence is. Strata compares the
size, modified time and permissions of every evidence file before and after,
and raises an alarm if any differ.

| System | Needed | Limits |
| --- | --- | --- |
| Linux | kernel 6.2 or later with Landlock, on x86-64 or ARM64 | |
| Windows | | Files Windows itself marks as open to low-trust programs (such as those under `AppData\LocalLow`) can still be written. Evidence files are held against that. An evidence *folder* on a FAT or exFAT drive cannot be used with plugins; an image file there can |
| macOS | | No memory limit is enforced |

Reading other files on the computer, and on Windows using the network, is
blocked only inside Python. That stops mistakes, not a determined attacker,
which is why reading the code first matters.

## Writing one

A plugin is a folder with two files. [`plugin-example`](plugin-example) is a
complete one, which reads bash history.

### plugin.json

| Key | |
| --- | --- |
| `api` | `1` |
| `id` | a to z, 0 to 9, `-` and `_`; 2 to 40 characters |
| `name`, `version`, `author` | shown with every result |
| `description` | optional, one line |
| `files` | which files to be given: `*.db` matches a name, `Chat/*/history.db` the end of a path. Case does not matter |
| `companions` | optional: endings of files that sit beside one, such as `-wal` |
| `columns` | what each row holds: `key`, `label`, and `type`, which is `text`, `number` or `time` |

### parser.py

One function, called once for each matching file, deleted ones included:

```python
from engine import sqlitedb

def parse(file):
    db = sqlitedb.open_db(file.read())
    for row in db.read_table("messages")["rows"]:
        yield {"time": row["sent"], "who": row["author"], "text": row["body"]}
```

| `file` has | |
| --- | --- |
| `name`, `path`, `size`, `deleted`, `created`, `modified`, `accessed` | as Strata lists the file |
| `read()` | all of it, up to 256 MB |
| `read_at(offset, length)` | part of it |
| `companion("-wal")` | the file beside it, or `None` |
| `note(text)` | tells the examiner something about this file |

- Yield a dictionary for each row, with the keys listed under `columns`. Add
  `"_offset"` with the byte offset in the file it came from, if there is one.
- Give a time as ISO 8601, ending in `Z` only if the source really records
  UTC.
- If a file is not what you expected, raise an exception that says so. An
  empty result reads as "nothing there".
- The standard library can be imported, apart from what opens files, starts
  programs or uses the network. So can Strata's readers: `sqlitedb`,
  `registry`, `evtx`, `leveldb`, `esedb`, `ole2`, `lnk`, `snappy` and
  `lzxpress`, all from `engine`.
- Limits: 5 minutes a file, 1 GB of memory, and 200,000 rows or 48 MB of text
  a run.

### Testing it

This runs a plugin on one file, under the same block, without approval or a
case, and prints the rows:

```bash
python3 run.py --test-plugin docs/plugin-example sample/.bash_history
```
