#!/usr/bin/env python3
"""Compare what Strata reads in the log of NTFS volumes ($LogFile) with
NTFS-3G's tools.

  python3 tests/crosscheck_ntfslog.py                 the published images of
                                                      tests/crosscheck_public.json
  python3 tests/crosscheck_ntfslog.py --public 'nps*' some of them
  python3 tests/crosscheck_ntfslog.py IMAGE...        other images

Every log record that ntfsrecover lists must be read here with the same
length, kind, transaction, previous LSN, operations and target, and nothing it
takes for a record may be missing unless it says itself that it is not one (it
goes on reading in the middle of old data after "Bad first record" and prints
what it finds there). How many Strata has and ntfsrecover does not is printed:
it leaves out what is left of the time before in pages written over in part,
and it does not get through some logs at all.

Whether a volume was closed cleanly must be what ntfs-3g.probe says.

The changes in the log are made as engine/fs/ntfsreplay.py makes them, and the
volume itself says whether that is right: a file record or index block that the
log has from its beginning on must come out as Windows wrote it to the disk, if
the change it was last written after is the last one the log has for it. What
the log does not have, the content of some small files, is not counted.

The tools get a file with the log and the volume's own tables in their
places and nothing else, so that they run on any image format and in little
space. Exits with 1 when anything differs. Needs ntfs-3g (apt)."""

import argparse
import collections
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]

import crosscheck_public as public                            # noqa: E402
from engine import ewf, logfile, volume                       # noqa: E402
from engine.fs import ntfs, ntfsreplay as replay              # noqa: E402

TABLES = 12                 # file records of the volume's own files
STEP = 1 << 22
FIELDS = {"client_data_length": "data_length", "record_type": "type",
          "transaction_id": "transaction",
          "client_previous_lsn": "client_previous_lsn",
          "redo_operation": "redo_op", "undo_operation": "undo_op",
          "redo_length": "redo_length", "undo_length": "undo_length",
          "target_vcn": "target_vcn"}
KINDS = {1: "standard", 2: "checkpoint"}
CLEAN, HIBERNATED, UNCLEAN = 0, 14, 15      # exit codes of ntfs-3g.probe


def skeleton(source, fs, path):
    """Write the volume with only its own tables in it."""
    size = fs.cluster_size
    with open(path, "wb") as out:
        out.truncate(source.size)

        def copy(at, length):
            length = min(length, source.size - at)
            for i in range(0, max(0, length), STEP):
                out.seek(at + i)
                out.write(source.read_at(at + i, min(STEP, length - i)))

        copy(0, 1 << 16)
        copy(source.size - 512, 512)
        for n in range(TABLES):
            rec = fs.record(n)
            for a in rec.attrs if rec else ():
                # Of the file table itself only the start.
                left = 1 << 20 if n == 0 and a.type_id == ntfs.DATA \
                    else source.size
                for lcn, count in a.runs:
                    if lcn is not None and left > 0:
                        copy(lcn * size, min(left, count * size))
                    left -= count * size


def unlogged(buf, differ):
    """Whether the places that differ are all in the content of small files."""
    if buf[:4] != b"FILE":
        return False
    fine = set()
    at, = struct.unpack_from("<H", buf, 20)
    while struct.unpack_from("<I", buf, at)[0] != 0xFFFFFFFF:
        kind, length = struct.unpack_from("<II", buf, at)
        if kind == ntfs.DATA and not buf[at + 8]:
            fine.update(range(at + struct.unpack_from("<H", buf, at + 20)[0],
                              at + length))
        at += length
    return fine.issuperset(differ)


def followed(source, fs, attr):
    """Counts of what became of the file records and index blocks that the log
    has from their beginning on."""
    log = replay._Reader(lambda at, n: fs.read_attr_range(attr, at, n),
                         attr.real_size, everything=True)
    order = sorted(log.records)
    at = len(order) - 1
    while at > 0 and log.after(order[at - 1]) == order[at]:
        at -= 1
    now, last, out = {}, {}, collections.Counter()
    for lsn in order[max(at, 0):]:
        if log.kind(lsn) != replay.STANDARD:
            continue
        r = replay._Record(log.records[lsn])
        op, data, _size, _other = r.side()
        if not r.lcns:
            continue
        place = r.lcns[0] * fs.cluster_size + r.index * 512
        begins = data and not r.at + r.offset
        if op in replay.ON_FILE:
            change, check, size = (replay.change_file, replay._attributes,
                                   fs.record_size)
            begins = begins and op == 2 and data[:4] == b"FILE"
        elif op in replay.ON_INDEX or op == replay.UPDATE_VALUE and begins \
                and data[:4] == b"INDX":
            change, check, size = (replay.change_index, replay._entries_fit,
                                   fs.index_size)
            begins = begins and op == replay.UPDATE_VALUE
        else:
            continue
        if begins:
            buf = now.get(place) or bytearray(size)
            buf[:len(data)] = data
            now[place] = buf
        elif now.get(place) is None:
            continue
        else:
            try:
                change(now[place], r)
                check(now[place])
            except replay._Refused:
                out["refused"] += 1
                now[place] = None
                continue
        if op not in (0x13, 0x14):      # these leave the LSN as it was
            last[place] = lsn
    for place, buf in now.items():
        if buf is None:
            continue
        disk = source.read_at(place, len(buf))
        disk = logfile.apply_fixups(disk) if disk[:4] == bytes(buf[:4]) \
            else None
        if disk is None or struct.unpack_from("<Q", disk, 8)[0] != last[place]:
            out["other"] += 1
            continue
        end = struct.unpack_from("<I", buf, 24)[0] if buf[:4] == b"FILE" \
            else 24 + struct.unpack_from("<I", buf, 28)[0]
        usa, count = struct.unpack_from("<HH", buf, 4)
        differ = [i for i in range(16, end) if buf[i] != disk[i]
                  and not usa <= i < usa + 2 * count]
        out["same" if not differ else "unlogged" if unlogged(buf, differ)
            else "differ"] += 1
    return out


def theirs(path, version):
    """({LSN: fields}, LSNs that ntfsrecover itself doubts, its last words if
    it gave up). A log that is full all round it reads again and again without
    an end, so it is stopped when it comes to a page for the third time."""
    ran = subprocess.Popen(
        ["ntfsrecover", "-n", "-b", "-v"] +
        (["-k"] if version.startswith("2.") else []) + [path],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    out, doubted, now, bad = {}, set(), None, False
    last, pages, round_again = b"", collections.Counter(), False
    for line in ran.stdout:
        if line.strip():
            last = line
        if line.startswith(b"* block "):
            pages[line] += 1
            if pages[line] == 3:
                round_again = True
                ran.kill()
                break
        if line.startswith(b"** Bad first record"):
            bad = True
        cells = line.split(None, 2)
        if len(cells) < 2:
            continue
        name = cells[0].decode("latin-1")
        if name == "this_lsn":
            lsn = int(cells[1], 16)
            if bad:
                doubted.add(lsn)
                now, bad = None, False
            else:
                now = out.setdefault(lsn, {})
        elif now is not None and name in FIELDS and name not in now:
            now[name] = int(cells[1], 16)
    ran.stdout.close()
    failed = ran.wait() and not round_again
    return out, doubted, last.decode("latin-1").strip() if failed else ""


def compare(path, name):
    """(volumes compared, differences) in an image."""
    try:
        img = ewf.open_image(path)
        layout = volume.scan(img)
    except Exception as exc:
        print("%s: not opened (%s)" % (name, str(exc)[:80]))
        return 0, 0
    volumes = bad = 0
    for p in layout["partitions"]:
        if p.get("detected") != "NTFS":
            continue
        source = volume.region(img, layout, p)
        where = "%s at %d" % (name, p["offset"])
        try:
            fs = ntfs.open_fs(source)
            attr = logfile.find(fs)
            closed = logfile.closed(fs)
        except ValueError as exc:
            print("%s: not opened (%s)" % (where, str(exc)[:80]))
            continue
        with tempfile.TemporaryDirectory() as d:
            only = os.path.join(d, "volume")
            skeleton(source, fs, only)
            code = subprocess.run(["ntfs-3g.probe", "--readwrite", only],
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE).returncode
            if code not in (CLEAN, HIBERNATED, UNCLEAN):
                print("%s: ntfs-3g cannot tell whether it was closed (%d); "
                      "here: %s" % (where, code, closed))
            elif (closed is True) != (code == CLEAN):
                bad += 1
                print("%s: DIFFERS: closed cleanly here %s, ntfs-3g.probe "
                      "gives %d" % (where, closed, code))
            volumes += 1
            try:
                report, records = logfile.read_volume(fs, attr)
            except (logfile.LogFileError, AttributeError) as exc:
                print("%s: closed cleanly %s; no log to read (%s)" % (
                    where, closed, exc))
                continue
            version = report["restart"][report["newest_restart"]]["version"] \
                if len(report["restart"]) > 1 \
                else report["restart"][0]["version"]
            them, doubted, end = theirs(only, version)
        try:
            made = followed(fs.disk, fs, attr)
            bad += made["differ"] + made["refused"]
            print("%s: changes followed to the end: %d file records and index "
                  "blocks are as on the disk, %d DIFFER, %d changes did not "
                  "fit; %d differ only in content the log leaves out; %d are "
                  "in another state on the disk" % (
                      where, made["same"], made["differ"], made["refused"],
                      made["unlogged"], made["other"]))
        except replay.NotUsable as exc:
            print("%s: changes not followed: %s" % (where, exc))
        seen, differ = set(), []
        for r in records:
            t = them.get(r["lsn"])
            if t is None:
                continue
            seen.add(r["lsn"])
            for a, b in FIELDS.items():
                want = KINDS.get(t.get(a)) if b == "type" else t.get(a)
                if b in r and r[b] != want:
                    differ.append((r["lsn"], b, r[b], want))
        lost = sorted(set(them) - seen)
        bad += len(differ) + len(lost)
        print("%s: log %s, closed cleanly %s; %d records agree, %d fields "
              "differ, %d only ntfsrecover lists, %d only Strata%s%s" % (
                  where, version, closed, len(seen), len(differ), len(lost),
                  len(records) - len(seen),
                  "; %d that ntfsrecover calls bad" % len(doubted - seen)
                  if doubted - seen else "",
                  "; ntfsrecover stopped: " + end if end else ""))
        for row in differ[:5]:
            print("    LSN %x %s: here %s, there %s" % row)
        for lsn in lost[:5]:
            print("    LSN %x: %s" % (lsn, them[lsn]))
    return volumes, bad


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.
                                 RawDescriptionHelpFormatter)
    ap.add_argument("images", nargs="*")
    ap.add_argument("--public", nargs="*", metavar="PATTERN")
    ap.add_argument("--cache", default=os.path.join(
        os.path.dirname(HERE), "crosscheck-cache"))
    a = ap.parse_args()
    work = [(path, os.path.basename(path)) for path in a.images]
    if a.public is not None or not a.images:
        work += [(image, image.id) for image in public.images(a.public)
                 if not image.entry.get("unlock")]
    volumes = bad = 0
    for path, name in work:
        if not isinstance(path, str):
            path = public.fetch(path, a.cache)
        got = compare(path, name)
        volumes, bad = volumes + got[0], bad + got[1]
        sys.stdout.flush()
    print("%d NTFS volumes, %d differences" % (volumes, bad))
    return 1 if bad or not volumes else 0


if __name__ == "__main__":
    sys.exit(main())
