UNKNOWN = ("Where this file's content from offset %d on is cannot be told: what "
           "says so is damaged. Parts that are known can be read on their own.")


def known(run, at):
    """Refuse a run that stands for a part of a file nothing tells the place
    of. It is not a hole, which would read as zeros."""
    if run.get("unknown"):
        raise ValueError(UNKNOWN % at)


def slack_of(runs, size, unit):
    """What follows a file's last byte in the block (of `unit` bytes) it is
    in, or None. Runs may go on: space set aside for the file is no slack."""
    tail, at = size % unit, 0
    if not tail:
        return None
    for r in runs:
        if at < size <= at + r["length"]:
            if r.get("sparse") or r["offset"] is None:
                return None
            return {"offset": r["offset"] + size - at, "length": unit - tail}
        at += r["length"]
    return None


def read_runs(source, runs, off, length):
    if off < 0 or length <= 0:
        return b""
    out = bytearray()
    pos = 0
    # A source that decrypts per extent (an unlocked APFS volume) reads a
    # run with its own tweak; anything else is read by offset.
    read_run = getattr(source, "read_run", None)
    for r in runs:
        run_len = r["length"]
        if run_len <= 0:
            continue
        if pos + run_len <= off:
            pos += run_len
            continue
        skip = off - pos if off > pos else 0
        take = min(run_len - skip, length - len(out))
        if take <= 0:
            break
        known(r, pos)
        if r.get("sparse") or not r.get("initialised", True):
            out += b"\x00" * take
        else:
            out += read_run(r, skip, take) if read_run else \
                source.read_at(r["offset"] + skip, take)
        pos += run_len
        if len(out) >= length:
            break
    return bytes(out)
