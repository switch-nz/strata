"""Turn unittest failures in a log into GitHub Actions error annotations,
so a failing test's name and the end of its traceback can be read from the
check run itself (annotations are served by the API; job logs are not
always reachable)."""

import re
import sys


def main(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    blocks = re.split(r"\n={60,}\n", text)
    shown = 0
    for block in blocks:
        m = re.match(r"(FAIL|ERROR): (.+)", block)
        if not m:
            continue
        body = block.split("\n-" * 1, 1)[-1]
        # The last block runs on into the summary and whatever the
        # interpreter printed at exit: keep the traceback only.
        body = re.split(r"\n-{60,}\nRan \d+ test", body)[0]
        lines = [l for l in body.splitlines() if l.strip() and
                 "ResourceWarning" not in l][-12:]
        msg = "%s: %s%%0A%s" % (m.group(1), m.group(2).strip(),
                                "%0A".join(lines))
        print("::error title=%s::%s" % (m.group(2).strip()[:120], msg))
        shown += 1
        if shown >= 10:
            break


if __name__ == "__main__":
    main(sys.argv[1])
