"""Bash history: one command to a line. When HISTTIMEFORMAT was set, the line
before a command is "#" and the Unix time it was entered."""

import datetime

EPOCH = datetime.datetime(1970, 1, 1)


def parse(file):
    data = file.read()
    at, when = 0, None
    for number, raw in enumerate(data.split(b"\n"), 1):
        start, at = at, at + len(raw) + 1
        if raw[:1] == b"#" and raw[1:].isdigit() and len(raw) <= 11:
            when = EPOCH + datetime.timedelta(seconds=int(raw[1:]))
            continue
        if raw.strip():
            yield {
                "line": number,
                "time": when.isoformat() + "Z" if when else None,
                "command": raw.decode("utf-8", "replace"),
                "_offset": start,
            }
        when = None
    if data and not data.endswith(b"\n"):
        file.note("The last line has no line ending, so it may be cut short.")
