"""The commands kept by the shells of Linux and macOS: bash, zsh, fish and
others that write one command to a line."""

import datetime
import re

MAX_FILE = 64 << 20
FILES = {
    ".bash_history": "bash", ".zsh_history": "zsh", ".zhistory": "zsh",
    ".histfile": "zsh", "fish_history": "fish", ".ash_history": "ash",
    ".sh_history": "sh", ".history": "shell", ".tcsh_history": "tcsh",
}
# What the shells call a history while they write it anew.
_NEW = re.compile(r"(\.bash_history|\.zsh_history)[-.](\d+\.tmp|new|\d+)$")

_ZSH = re.compile(rb": *(\d{9,11}):(\d+);")
_STAMP = re.compile(rb"#\+?(\d{9,11})$")
_FISH = re.compile(rb"- cmd: (.*)$")


def shell_of(name):
    """The shell that writes a file of this name, or None."""
    m = _NEW.match(name)
    return FILES.get(m.group(1) if m else name)


def _when(raw):
    return (datetime.datetime(1970, 1, 1)
            + datetime.timedelta(seconds=int(raw))).isoformat() + "Z"


def _text(raw):
    return raw.decode("utf-8", "backslashreplace")


def _unmetafied(raw):
    """zsh writes some bytes as 0x83 and the byte with a bit turned."""
    if b"\x83" not in raw:
        return raw
    out, i = bytearray(), 0
    while i < len(raw):
        if raw[i] == 0x83 and i + 1 < len(raw):
            i += 1
            out.append(raw[i] ^ 32)
        else:
            out.append(raw[i])
        i += 1
    return bytes(out)


def _zsh(lines):
    out, at = [], 0
    while at < len(lines):
        first, raw = at, lines[at]
        m = _ZSH.match(raw)
        if m:
            raw = raw[m.end():]
        # A line that ends in a backslash goes on in the next.
        while raw.endswith(b"\\") and at + 1 < len(lines):
            at += 1
            raw = raw[:-1] + b"\n" + lines[at]
        at += 1
        if raw.strip():
            row = {"line": first + 1, "command": _text(_unmetafied(raw))}
            if m:
                row["time"] = _when(m.group(1))
                row["seconds"] = int(m.group(2))
            out.append(row)
    return out


def _fish(lines):
    out = []
    for i, raw in enumerate(lines):
        m = _FISH.match(raw)
        if m:
            text = re.sub(rb"\\(.)", lambda x: {b"n": b"\n"}.get(
                x.group(1), x.group(1)), m.group(1))
            out.append({"line": i + 1, "command": _text(text)})
        elif out and raw.startswith(b"  when: ") \
                and re.match(rb"\d{9,11}$", raw[8:]):
            out[-1]["time"] = _when(raw[8:])
    return out


def _plain(lines):
    """bash and the others: with HISTTIMEFORMAT set, a line with the time
    stands before each command."""
    out, when = [], None
    for i, raw in enumerate(lines):
        m = _STAMP.match(raw)
        if m:
            when = _when(m.group(1))
        elif raw.strip():
            row = {"line": i + 1, "command": _text(raw)}
            if when:
                row["time"] = when
            # Only the first line of a command of several has a time.
            when = None
            out.append(row)
    return out


def commands(data, shell):
    """[{"line", "command", "time" if the file has one}] in the file's
    order, the oldest first."""
    lines = [x.rstrip(b"\r") for x in data.split(b"\n")]
    if shell == "fish":
        return _fish(lines)
    if shell == "zsh":
        return _zsh(lines)
    return _plain(lines)
