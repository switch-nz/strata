import struct

from . import native

MASK = 0xFFFFFFFF
MARVIN_SEED = 0x82EF4D887A4E55C5

LOG_ENTRY_START = 512
HIVE_BASE_BLOCK = 4096
ENTRY_SIGNATURE = b"HvLE"
HIVE_SIGNATURE = b"regf"

def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & MASK

def _mix(lo, hi, val):
    lo = (lo + val) & MASK
    hi ^= lo
    lo = (_rotl(lo, 20) + hi) & MASK
    hi = _rotl(hi, 9) ^ lo
    lo = (_rotl(lo, 27) + hi) & MASK
    hi = _rotl(hi, 19)
    return lo, hi

def marvin32(data, seed=MARVIN_SEED):
    """Marvin32, seeded — Windows' checksum for registry hive and
    transaction-log entries. Dirty logs run to tens of megabytes, and this
    is a pure-Python fallback for a hash that mixes 4 bytes at a time, so
    the native sidecar (identical output, verified below and at its own
    load-time self-test) is used when available."""
    if native.available():
        try:
            return native.marvin32(bytes(data), seed)
        except native.NativeError:
            pass
    return _marvin32_py(data, seed)

def _marvin32_py(data, seed=MARVIN_SEED):
    lo = seed & MASK
    hi = (seed >> 32) & MASK
    n = len(data)
    whole = n - (n % 4)
    if whole:
        # Same as calling _mix(lo, hi, val) per word, inlined and fed from
        # one bulk unpack instead of 4 bytes' worth of Python-level call
        # overhead per word — the checksum can cover a whole dirty hive or
        # transaction log (tens of MB), where that overhead dominates.
        for (val,) in struct.iter_unpack("<I", memoryview(data)[:whole]):
            lo = (lo + val) & MASK
            hi ^= lo
            lo = (((lo << 20) & MASK | (lo >> 12)) + hi) & MASK
            hi = ((hi << 9) & MASK | (hi >> 23)) ^ lo
            lo = (((lo << 27) & MASK | (lo >> 5)) + hi) & MASK
            hi = (hi << 19) & MASK | (hi >> 13)
    i = whole
    rest = n - i
    if rest == 0:
        final = 0x80
    elif rest == 1:
        final = 0x8000 | data[i]
    elif rest == 2:
        final = 0x800000 | struct.unpack_from("<H", data, i)[0]
    else:
        final = (0x80000000 | (data[i + 2] << 16)
                 | struct.unpack_from("<H", data, i)[0])
    lo, hi = _mix(lo, hi, final)
    lo, hi = _mix(lo, hi, 0)
    return ((hi << 32) | lo) & 0xFFFFFFFFFFFFFFFF

def base_checksum(block):
    acc = 0
    for i in range(0, 508, 4):
        acc ^= struct.unpack_from("<I", block, i)[0]
    if acc == 0:
        return 1
    if acc == MASK:
        return MASK - 1
    return acc

def hive_sequences(hive):
    if len(hive) < HIVE_BASE_BLOCK or hive[:4] != HIVE_SIGNATURE:
        return None
    seq1, seq2 = struct.unpack_from("<II", hive, 4)
    hbins, = struct.unpack_from("<I", hive, 40)
    return seq1, seq2, hbins

def parse_log(raw):
    # "damaged" is the number of an entry that is there but cannot be used.
    out = {"entries": [], "findings": [], "base_sequence": None,
           "damaged": None}
    if len(raw) < LOG_ENTRY_START:
        out["findings"].append("The log is shorter than its own base block.")
        return out
    if raw[:4] == HIVE_SIGNATURE:
        seq1, _seq2 = struct.unpack_from("<II", raw, 4)
        out["base_sequence"] = seq1

    pos = LOG_ENTRY_START
    while pos + 40 <= len(raw):
        if raw[pos:pos + 4] != ENTRY_SIGNATURE:
            break
        size, flags, seq, hbins, pages = struct.unpack_from("<IIIII", raw,
                                                            pos + 4)
        want = out["base_sequence"]
        if want is not None:
            want += len(out["entries"])
        if seq == want:
            out["damaged"] = seq            # until it proves whole, below
        if size < 512 or size % 512 or pos + size > len(raw):
            out["findings"].append(
                "A log entry at 0x%X declares an implausible size (%d); the "
                "log was read up to that point." % (pos, size))
            break
        stored1, stored2 = struct.unpack_from("<QQ", raw, pos + 24)
        if marvin32(raw[pos + 40:pos + size]) != stored1:
            out["findings"].append(
                "A log entry at 0x%X fails its data hash and was not used. "
                "That is where this log stops being current." % pos)
            break
        if marvin32(raw[pos:pos + 32]) != stored2:
            out["findings"].append(
                "A log entry at 0x%X fails its header hash and was not used."
                % pos)
            break

        refs, ok = [], True
        need = 40 + pages * 8
        if need > size:
            out["findings"].append(
                "A log entry at 0x%X claims %d dirty pages, more than it has "
                "room for." % (pos, pages))
            break
        data_at = pos + need
        for k in range(pages):
            off, length = struct.unpack_from("<II", raw, pos + 40 + k * 8)
            if data_at + length > pos + size:
                out["findings"].append(
                    "A dirty page in the entry at 0x%X runs past the end of "
                    "it." % pos)
                ok = False
                break
            refs.append((off, length, data_at))
            data_at += length
        if not ok:
            break

        out["entries"].append({
            "sequence": seq, "flags": flags, "hbins_size": hbins,
            "pages": refs, "offset": pos, "size": size,
        })
        out["damaged"] = None
        pos += size
    return out

def _run(got):
    """The entries of one log that belong together: the first carries the
    number in the log's own base block, and each one after it follows on.
    Lower numbers behind them are left over from an earlier use of the file.
    Also returned: how many entries follow with a higher number, over a gap."""
    run, want = [], got["base_sequence"]
    for i, e in enumerate(got["entries"]):
        if e["sequence"] != want:
            return run, sum(1 for x in got["entries"][i:]
                            if x["sequence"] > want)
        run.append(e)
        want += 1
    return run, 0

def _key_times(data, start, end):
    """(offset, last written) of the key records in a range of a hive."""
    pos = data.find(b"nk", start, end)
    while pos >= 0:
        if pos % 8 == 4 and pos + 12 <= len(data):
            size, _sig, flags, when = struct.unpack_from("<iHHQ", data,
                                                         pos - 4)
            if size <= -80 and flags < 0x400 and (
                    0x01A0000000000000 < when < 0x0200000000000000):
                yield pos, when
        pos = data.find(b"nk", pos + 2, end)

def _hive_is_newer(hive, out, spans):
    """True when the pages the logs would replace hold a key changed later
    than any key the logs hold: the hive file was then written after its logs
    were, as happens when a disk is imaged while Windows is running."""
    ours = theirs = 0
    for start, end in spans:
        for pos, when in _key_times(hive, start, end):
            if hive[pos:pos + 10] != out[pos:pos + 10]:
                ours = max(ours, when)
        for _pos, when in _key_times(out, start, end):
            theirs = max(theirs, when)
    return bool(theirs) and ours > theirs

def recover(hive, logs):
    report = {"dirty": False, "recovered": False, "applied": [],
              "pages_written": 0, "bytes_written": 0, "findings": [],
              "primary": None, "secondary": None, "log_sequences": []}

    seqs = hive_sequences(hive)
    if seqs is None:
        report["findings"].append("This is not a registry hive.")
        return None, report
    seq1, seq2, hbins = seqs
    report["primary"], report["secondary"] = seq1, seq2
    report["dirty"] = seq1 != seq2

    entries, skipped, damaged = {}, 0, []
    for raw in logs or ():
        got = parse_log(raw)
        report["findings"].extend(got["findings"])
        run, over = _run(got)
        skipped += over
        if got["damaged"] is not None:
            damaged.append(got["damaged"])
        for e in run:
            entries.setdefault(e["sequence"], (e, raw))
    report["log_sequences"] = sorted(entries)

    if not report["dirty"]:
        report["findings"].append(
            "The hive was cleanly unmounted, so there is nothing to replay.")
        return None, report
    if not entries:
        report["findings"].append(
            "The hive is dirty and no usable transaction log was found "
            "beside it. What the last transaction changed is not recoverable "
            "from this evidence.")
        return None, report

    newer = [n for n in entries if n >= seq2]
    if not newer:
        report["findings"].append(
            "The hive is dirty, at sequence %d, and the logs beside it "
            "hold only older changes, up to %d, which it already has. "
            "What the last transaction changed is not recoverable from "
            "them." % (seq2, max(entries)))
        return None, report

    # Windows writes every change to a log first and to the hive some time
    # later. It starts a log from the beginning only once the hive holds all
    # that came before, but it does not bring the hive's own number up to
    # date then, so the first entry of a log is often well past that number.
    start = min(newer)
    ordered = []
    want = start
    while want in entries:
        ordered.append(entries[want])
        want += 1
    beyond = [n for n in entries if n >= want]
    if beyond and start != seq2:
        report["findings"].append(
            "The logs hold changes %d to %d and then %d to %d, and those in "
            "between are missing. Nothing is applied across a gap, so the "
            "hive is reported as it stands, dirty."
            % (start, want - 1, min(beyond), max(beyond)))
        return None, report
    # The first change of a log can be there and be damaged. Those after it,
    # in the other log, then follow a change that is missing.
    lost = [n for n in damaged if seq2 <= n < start and n not in entries]
    if lost:
        report["findings"].append(
            "Change %d is in a log but is damaged, so it cannot be read. The "
            "logs hold later ones, %d to %d. Nothing is applied across a "
            "gap, so the hive is reported as it stands, dirty, without them."
            % (max(lost), start, max(entries)))
        return None, report
    skipped += len(beyond)
    if skipped:
        report["findings"].append(
            "%d log entr%s beyond a gap in the sequence %s not applied."
            % (skipped, "y" if skipped == 1 else "ies",
               "was" if skipped == 1 else "were"))

    out = bytearray(hive)
    pages = written = 0
    last_seq = None
    spans = set()
    applied = []
    for entry, raw in ordered:
        need = HIVE_BASE_BLOCK + entry["hbins_size"]
        # A hive cannot sensibly grow by more than the log that grew it.
        limit = len(hive) + len(raw)
        if need > limit or any(HIVE_BASE_BLOCK + off + length > limit
                               for off, length, _ in entry["pages"]):
            report["findings"].append(
                "A log entry declares a hive size (%d bytes) out of "
                "proportion to the hive and its log; the log was not "
                "replayed." % need)
            return None, report
        if need > len(out):
            out.extend(bytes(need - len(out)))
        for off, length, at in entry["pages"]:
            dest = HIVE_BASE_BLOCK + off
            if dest + length > len(out):
                out.extend(bytes(dest + length - len(out)))
            out[dest:dest + length] = raw[at:at + length]
            spans.add((dest, dest + length))
            pages += 1
            written += length
        last_seq = entry["sequence"]
        applied.append(last_seq)

    if _hive_is_newer(hive, out, spans):
        report["findings"].append(
            "The hive holds keys changed after the last change in its logs, "
            "so it was written after them; a disk imaged while Windows was "
            "running looks like this. The logs were not applied, because "
            "they would put older data back. The hive is reported as it "
            "stands, and some of its newest changes may be incomplete.")
        return None, report
    if start != seq2:
        report["findings"].append(
            "The hive's own number is %d and its logs begin at %d. Windows "
            "reuses a log only when the hive already holds everything before "
            "it, so changes %d to %d were applied to the hive as it stands."
            % (seq2, start, start, last_seq))

    struct.pack_into("<II", out, 4, last_seq, last_seq)
    struct.pack_into("<I", out, 40, ordered[-1][0]["hbins_size"])
    struct.pack_into("<I", out, 508, base_checksum(bytes(out[:508])))

    report["recovered"] = True
    report["applied"] = applied
    report["pages_written"] = pages
    report["bytes_written"] = written
    report["sequence_after"] = last_seq
    return bytes(out), report

def summarise(report):
    if not report.get("dirty"):
        return "Cleanly unmounted; no replay needed."
    if report.get("recovered"):
        return ("Recovered from the transaction log: %d page(s), %d bytes, "
                "sequence %d to %d."
                % (report["pages_written"], report["bytes_written"],
                   report["secondary"], report["sequence_after"]))
    return ("Dirty, and nothing was applied from the logs present: shown as "
            "the hive file itself stands. Changes Windows had not yet written "
            "to it may be missing.")
