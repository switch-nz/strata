"""Cross-check Strata's network connections and sockets in memory
(engine/memnet.py) against Volatility 3's windows.netscan, on the public
memory images tests/crosscheck_memory.py pins.

Both tools find the objects by their pool tags; neither has Microsoft
symbols for tcpip.sys's structures (Strata keeps its own table per exact
tcpip.sys build, Volatility its own per Windows version). Rows are matched
by protocol, local address and port, remote address and port, and owning
PID; the state and creation time are compared. Known differences are
explained, not counted:

- Volatility adds an IPv4 row for every IPv6 socket bound to no address
  (taking it to be dual-stack); Strata shows the socket once, as the
  family it was opened with;
- Volatility keeps objects whose owner is not a process object it can
  read (PID shown as unreadable); Strata keeps only objects owned by a
  process object found in the image;
- Strata does not read a tcpip.sys build that is not in its table.

Volatility 3 does not read Windows XP's connections, so there the reference
is Volatility 2.6.1 (tests/vol2_setup.sh): its connscan and sockscan rows
must be the same objects, at the same physical addresses, with the same
values. It keeps rows Strata does not (explained): those whose PID, time or
protocol number no Windows can have written.

    python tests/crosscheck_network.py --images DIR --vol PYTHON \\
        [--vol2 DIR/vol2] [--pdb-dir DIR] [--results docs/CROSSCHECK-NETWORK-RESULTS.md]
"""

import argparse
import collections
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import ewf, kernelsyms, memnet, memvirt  # noqa: E402
import crosscheck_memory  # noqa: E402
import crosscheck_processes as cp  # noqa: E402
from crosscheck_modules import _num, _text  # noqa: E402


def strata(path):
    img = ewf.open_image(path)
    try:
        ident = memvirt.identify(img)
        if ident.get("os") != "Windows" or not ident.get("kernel"):
            return None, None
        layout = kernelsyms.lookup(ident["kernel"])
        return ident["kernel"]["symbol_key"], memnet.connections(
            img, ident, layout)
    finally:
        close = getattr(img, "close", None)
        if close:
            close()


def _addr(v):
    v = _text(v)
    if v in (None, "*"):
        return None
    return v


def _key(proto, local, lport, remote, rport, pid):
    return (proto, local, lport or 0, remote, rport or 0, pid)


def ours_rows(result):
    out = collections.defaultdict(list)
    for x in result.get("connections", []):
        out[_key(x["protocol"], x["local_address"], x["local_port"],
                 x["remote_address"], x["remote_port"], x["pid"])].append(x)
    return out


def vol_rows(rows):
    out = collections.defaultdict(list)
    for r in rows:
        proto = _text(r.get("Proto"))
        remote = _addr(r.get("ForeignAddr"))
        if proto and proto.startswith(("UDP", "TCP")) and \
                remote in ("0.0.0.0", "::") and \
                (_text(r.get("State")) == "LISTENING" or
                 proto.startswith("UDP")):
            remote = None
        try:
            pid = _num(r.get("PID"))
        except (TypeError, ValueError):
            pid = None
        out[_key(proto, _addr(r.get("LocalAddr")), _num(r.get("LocalPort")),
                 remote, _num(r.get("ForeignPort")), pid)].append(r)
    return out


def _time(v):
    v = _text(v)
    if not v:
        return None
    return v.replace("+00:00", "").replace(" ", "T").rstrip("Z")[:19]


def compare(ours, theirs, explained):
    diffs = []
    a, b = ours_rows(ours), vol_rows(theirs)
    v6_any = collections.Counter()
    for k, items in a.items():
        if k[0].endswith("v6") and k[1] == "::":
            v6_any[(k[0][:3], k[2], k[5])] += len(items)
    for key in sorted(set(a) | set(b), key=lambda k: tuple(
            "" if x is None else str(x) for x in k)):
        mine, vol = a.get(key, []), b.get(key, [])
        label = "%s %s:%s -> %s:%s PID %s" % key
        dual = 0
        if key[0].endswith("v4") and key[1] == "0.0.0.0" and \
                len(vol) > len(mine):
            dual = min(len(vol) - len(mine),
                       v6_any[(key[0][:3], key[2], key[5])])
        if dual:
            # Pair each of Strata's rows with a Volatility row of the same
            # creation time; the rest are Volatility's IPv4 rows for IPv6
            # sockets.
            left = list(vol)
            paired = []
            for x in mine:
                t = (x["created"] or "")[:19] or None
                hit = [r for r in left if _time(r.get("Created")) == t]
                if hit:
                    left.remove(hit[0])
                    paired.append((x, hit[0]))
            if len(paired) == len(mine) and len(left) == dual:
                explained.append("%s: %d of Volatility's rows are its IPv4 "
                                 "rows for IPv6 sockets bound to no "
                                 "address" % (label, dual))
                mine, vol = [x for x, _ in paired], [r for _, r in paired]
        if len(mine) == len(vol):
            for x, r in zip(sorted(mine, key=lambda x: x["created"] or ""),
                            sorted(vol, key=lambda r: _time(r.get("Created"))
                                   or "")):
                state = _text(r.get("State")) or None
                if (x["state"] or None) != state:
                    diffs.append("%s: state Strata %s, Volatility %s"
                                 % (label, x["state"], state))
                t1, t2 = (x["created"] or "")[:19] or None, \
                    _time(r.get("Created"))
                if t1 != t2:
                    diffs.append("%s: created Strata %s, Volatility %s"
                                 % (label, t1, t2))
            continue
        if not mine and key[0].endswith("v4") and key[1] == "0.0.0.0" and \
                v6_any[(key[0][:3], key[2], key[5])] >= len(vol):
            explained.append("%s: Volatility's IPv4 row for an IPv6 socket "
                             "bound to no address" % label)
            continue
        if not mine and key[5] is None:
            explained.append("%s: only Volatility, which keeps objects "
                             "whose owner is not a readable process" % label)
            continue
        diffs.append("%s: Strata %d, Volatility %d" % (label, len(mine),
                                                       len(vol)))
    return diffs


XP_PROFILES = {"win-xp-laptop-2005-06-25.img": "WinXPSP2x86",
               "jo-2009-12-11.winddramimage": "WinXPSP3x86"}


def vol2_rows(vol2, path, profile):
    """{physical address: (protocol number or None, local address, local
    port, remote address, remote port, PID, created)} from Volatility 2's
    connscan and sockscan."""
    out = {}
    for plugin in ("connscan", "sockscan"):
        run = subprocess.run([vol2, "-f",
                              cp.crosscheck_memory.for_reference(path),
                              "--profile=" + profile, plugin],
                             capture_output=True, text=True)
        if run.returncode:
            raise cp.ReferenceError_("Volatility 2 %s failed: %s" % (
                plugin, run.stderr.strip()[-800:]))
        for line in run.stdout.splitlines():
            w = line.split()
            if not w or not w[0].startswith("0x"):
                continue
            if plugin == "connscan":
                (la, lp), (ra, rp) = (x.rsplit(":", 1) for x in w[1:3])
                row = (None, la, int(lp), ra, int(rp), int(w[3]), None)
            else:
                # The protocol's name can hold spaces; the number is enough.
                created = "T".join(w[-3:-1])
                row = (int(w[3]), w[-4], int(w[2]), None, None, int(w[1]),
                       created)
            out[int(w[0], 16)] = row
    return out


def compare_xp(ours, theirs, explained):
    numbers = {v: k for k, v in memnet.IP_PROTOCOLS.items()}
    mine = {}
    for x in ours["connections"]:
        number = None
        if x["remote_address"] is None:
            name = x["protocol"]
            name = name[:-2] if name.endswith("v4") else name
            number = numbers.get(name) or int(name.rsplit(" ", 1)[1])
        mine[int(x["physical"], 16)] = (
            number, x["local_address"], x["local_port"],
            x["remote_address"], x["remote_port"], x["pid"],
            x["created"] and x["created"][:19])
    diffs = []
    for at in sorted(set(mine) | set(theirs)):
        a, b = mine.get(at), theirs.get(at)
        if a == b:
            continue
        if a is None:
            number, pid, created = b[0], b[5], b[6]
            if not pid or pid % 4 or pid >= memnet.MAX_PID or number == 0 or \
                    (created and not "1990" <= created[:4] < "2100"):
                explained.append("object at 0x%X: only Volatility 2 keeps "
                                 "it, with PID %d, protocol %s, created %s"
                                 % (at, pid, number, created))
                continue
        diffs.append("object at 0x%X: Strata %s, Volatility 2 %s"
                     % (at, a, b))
    return diffs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--images", required=True)
    ap.add_argument("--vol", required=True,
                    help="Python with volatility3 installed")
    ap.add_argument("--vol2", help="Volatility 2 (tests/vol2_setup.sh), "
                    "for the Windows XP images")
    ap.add_argument("--pdb-dir", default=os.path.join(
        tempfile.gettempdir(), "strata-pdbs"))
    ap.add_argument("--results")
    args = ap.parse_args(argv)
    failed = False
    rows = []
    symdir = tempfile.mkdtemp(prefix="strata-isf-")
    for name, digest in crosscheck_memory.PUBLIC.items():
        path = os.path.join(args.images, name)
        if not os.path.exists(path):
            print("%s: not present, skipped" % name)
            continue
        if cp.sha256(path) != digest:
            print("%s: SHA-256 differs from the pinned value, skipped"
                  % name)
            failed = True
            continue
        explained = []
        try:
            key, ours = strata(path)
            if key is None:
                print("%s: not Windows, skipped" % name)
                continue
            if ours.get("unavailable"):
                rows.append({"image": name, "key": key,
                             "tcpip": ours["tcpip"].get("key") or "-",
                             "counts": (0, 0), "diffs": [], "findings": [
                                 "not read by Strata: " + ours["unavailable"]]})
                print("%s: %s" % (name, ours["unavailable"]))
                continue
            if name in XP_PROFILES:
                if not args.vol2:
                    print("%s: needs --vol2, skipped" % name)
                    continue
                theirs = vol2_rows(args.vol2, path, XP_PROFILES[name])
                diffs = compare_xp(ours, theirs, explained)
            else:
                syms = cp.vol_symbols(args.vol, key, args.pdb_dir, symdir)
                theirs = cp.vol_run(args.vol, path, syms, "windows.netscan")
                diffs = compare(ours, theirs, explained)
        except Exception as exc:    # recorded in the results, then failed
            failed = True
            print("%s: %s: %s" % (name, type(exc).__name__, exc))
            rows.append({"image": name, "key": "-", "tcpip": "-",
                         "counts": (0, 0), "findings": [],
                         "diffs": ["could not be compared: %s: %s" % (
                             type(exc).__name__, exc)]})
            continue
        failed |= bool(diffs)
        findings = list(ours.get("findings", []))
        if explained:
            findings.append("%d explained differences:" % len(explained))
            findings += ["  " + e for e in explained]
        n = len(ours.get("connections", []))
        rows.append({"image": name, "key": key,
                     "tcpip": ours["tcpip"]["key"], "counts": (n, len(theirs)),
                     "findings": findings, "diffs": diffs})
        print("%s (%s): Strata %d / Volatility %d; %d differences"
              % (name, ours["tcpip"]["key"], n, len(theirs), len(diffs)))
        if theirs and name not in XP_PROFILES:
            print("  first Volatility row: %r" % (theirs[0],))
        for d in diffs[:200] + findings[:80]:
            print("  " + d)
    if args.results:
        write_results(args.results, rows)
    return 1 if failed else 0


def write_results(path, rows):
    lines = [
        "# Network connections in Windows memory, cross-checked",
        "",
        "Generated by `tests/crosscheck_network.py` "
        "(.github/workflows/kernel-symbols.yml). Strata's connections and "
        "sockets (`engine/memnet.py`, with its table of offsets per exact "
        "tcpip.sys build, `engine/nettables.json`) against Volatility 3's "
        "`windows.netscan`, and on Windows XP against Volatility 2.6.1's "
        "`connscan` and `sockscan`. Microsoft's public symbols for tcpip.sys carry "
        "no structure layouts, so neither tool's offsets come from "
        "Microsoft's symbols. Rows are matched by protocol, addresses, "
        "ports and owning PID; state and creation time are compared. "
        "Agreement is agreement, not verification against the machine.",
        "",
        "| image | tcpip.sys build | rows (Strata / Volatility) | "
        "differences | findings |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append("| `%s` | `%s` | %d / %d | %d | %d |" % (
            r["image"], r["tcpip"], r["counts"][0], r["counts"][1],
            len(r["diffs"]), len(r["findings"])))
    lines.append("")
    for r in rows:
        for d in r["diffs"][:200] + r["findings"][:200]:
            lines.append("- `%s`: %s" % (r["image"], d))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
