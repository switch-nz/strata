"""What was typed at a PowerShell prompt: the history PSReadLine keeps for
each user and each program that hosts PowerShell."""

FOLDER = "/psreadline/"
SUFFIX = "_history.txt"
MAX_FILE = 32 << 20


def wanted(path):
    low = (path or "").lower()
    return low.endswith(SUFFIX) and FOLDER in low


def host(name):
    """The program a history is of, from its file's name."""
    return name[:-len(SUFFIX)]


def commands(data):
    """The commands of a history, the oldest first. One of several lines is
    kept with "`" at the end of each line but its last."""
    for bom, kind in ((b"\xef\xbb\xbf", "utf-8-sig"),
                      (b"\xff\xfe", "utf-16")):
        if data.startswith(bom):
            text = data.decode(kind, "replace")
            break
    else:
        text = data.decode("utf-8", "replace")
    out, parts = [], []
    for line in text.replace("\r\n", "\n").split("\n"):
        if line.endswith("`"):
            parts.append(line[:-1])
            continue
        out.append("\n".join(parts + [line]))
        parts = []
    if parts:
        out.append("\n".join(parts))
    return [c for c in out if c.strip()]
