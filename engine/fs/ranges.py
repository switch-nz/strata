UNKNOWN = ("Where this file's content from offset %d on is cannot be told: what "
           "says so is damaged. Parts that are known can be read on their own.")


def known(run, at):
    """Refuse a run that stands for a part of a file nothing tells the place
    of. It is not a hole, which would read as zeros."""
    if run.get("unknown"):
        raise ValueError(UNKNOWN % at)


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
