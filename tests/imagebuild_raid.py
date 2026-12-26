"""Split a disk image into the member images of a RAID set.

Written forwards (walk the rows, place each chunk) where engine.raid maps
backwards (from an array offset to a member), and with the parity placement
spelled out per layout, so the two do not share a mistake. The placement
tables the tests check against are in the md documentation's diagrams."""

# For each layout: which member holds parity in a row, and the members that
# hold data chunks 0, 1, 2, ... of that row, in order.
def parity_and_data(layout, row, n):
    if layout == "left-symmetric":
        pd = n - 1 - row % n
        order = [(pd + 1 + k) % n for k in range(n - 1)]
    elif layout == "right-symmetric":
        pd = row % n
        order = [(pd + 1 + k) % n for k in range(n - 1)]
    elif layout == "left-asymmetric":
        pd = n - 1 - row % n
        order = [d for d in range(n) if d != pd]
    elif layout == "right-asymmetric":
        pd = row % n
        order = [d for d in range(n) if d != pd]
    elif layout == "parity-last":
        pd, order = n - 1, list(range(n - 1))
    elif layout == "parity-first":
        pd, order = 0, list(range(1, n))
    else:
        raise ValueError(layout)
    return pd, order


def _xor(chunks):
    out = bytearray(len(chunks[0]))
    for c in chunks:
        for i, b in enumerate(c):
            out[i] ^= b
    return bytes(out)


def split(virtual, level, n, chunk=None, layout="left-symmetric", offset=0,
          fill=b"\xEE"):
    """Member images (bytes) for `virtual`. `offset` bytes of `fill` come
    before the data on every member, as a superblock or a controller's
    reserved area would."""
    if level == 1:
        return [fill * offset + virtual for _ in range(n)]
    if level == 6:
        return _split_six(virtual, n, chunk, layout, fill * offset)
    if level == 10:
        return _split_ten(virtual, n, chunk, layout, fill * offset)
    data_per_row = n if level == 0 else n - 1
    row_bytes = chunk * data_per_row
    virtual = virtual + bytes((-len(virtual)) % row_bytes)
    members = [bytearray(fill * offset) for _ in range(n)]
    for row in range(len(virtual) // row_bytes):
        pieces = [virtual[row * row_bytes + k * chunk:
                          row * row_bytes + (k + 1) * chunk]
                  for k in range(data_per_row)]
        if level == 0:
            for disk in range(n):
                members[disk] += pieces[disk]
        else:
            pd, order = parity_and_data(layout, row, n)
            for k, disk in enumerate(order):
                members[disk] += pieces[k]
            members[pd] += _xor(pieces)
    return [bytes(m) for m in members]


def _double(v):
    v <<= 1
    return v ^ 0x11D if v & 0x100 else v


def _split_six(virtual, n, chunk, layout, before):
    row_bytes = chunk * (n - 2)
    virtual = virtual + bytes((-len(virtual)) % row_bytes)
    members = [bytearray(before) for _ in range(n)]
    for row in range(len(virtual) // row_bytes):
        pieces = [virtual[row * row_bytes + k * chunk:][:chunk]
                  for k in range(n - 2)]
        p = row % n if layout.startswith("right") else n - 1 - row % n
        q = (p + 1) % n
        after = [(q + 1 + k) % n for k in range(n - 2)]
        order = after if not layout.endswith("asymmetric") else sorted(after)
        held = dict(zip(order, pieces))
        # Q by Horner's rule, from the last member after it to the first.
        total = bytearray(chunk)
        for d in reversed(after):
            total = bytearray(_double(a) ^ b for a, b in zip(total, held[d]))
        held[p], held[q] = _xor(pieces), bytes(total)
        for d in range(n):
            members[d] += held[d]
    return [bytes(m) for m in members]


def _split_ten(virtual, n, chunk, layout, before):
    kind, copies = layout.split("=")
    copies = int(copies)
    chunks = [virtual[i:i + chunk].ljust(chunk, b"\0")
              for i in range(0, len(virtual), chunk)]
    if kind == "near":
        flat = [c for c in chunks for _ in range(copies)]
        parts = [[flat[i:i + n] for i in range(0, len(flat), n)]]
    else:
        rows = [chunks[i:i + n] for i in range(0, len(chunks), n)]
        turned = [[[row[(d - f) % n] for d in range(n)] for row in rows]
                  for f in range(copies)]
        parts = turned if kind == "far" else [
            [turned[f][r] for r in range(len(rows)) for f in range(copies)]]
    out = [bytearray(before) for _ in range(n)]
    for rows in parts:
        for row in rows:
            for d in range(n):
                out[d] += row[d]
    return [bytes(m) for m in out]
