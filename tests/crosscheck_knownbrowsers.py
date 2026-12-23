"""Check what Strata reads from Chrome and Firefox against what was done in
them: the sample made by tests/knownstate/browsers.ps1 on a throwaway
Windows 11 machine, with the files taken off its disk by collect_browsers.py
(see tests/knownstate/README.md).

The reference is the script's record of what it did and the web server's log
of what it was asked for and when. Checked for each browser, through the same
server the browser talks to: every visit and no other, its time, title, count
and how the page was reached; the download; the cookie; the cache; and that a
page opened in a private window is nowhere.

    python tests/crosscheck_knownbrowsers.py --sample DIR
"""

import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from crosscheck_knownartefacts import (Strata, near, read_time,  # noqa: E402
                                       when)
from crosscheck_knownstate import Check  # noqa: E402

TITLES = {"start": "Start %s", "linked": "Linked %s \u65e5\u672c",
          "typed": "Typed %s", "arrived": "Arrived %s", "form": "Form %s",
          "found": "Found %s"}
# How each browser records a page reached so. Firefox has no kind of its own
# for a form or for a page another program opened: both are links.
HOW = {
    "chrome": {"command": "start page", "link": "link", "typed": "typed",
               "form": "form submit", "moved": "typed"},
    "firefox": {"command": "link", "link": "link", "typed": "typed",
                "form": "link", "moved": "redirect (temporary)",
                "download": "download"},
}


def check_browser(c, t, name, got):
    m = t["marker"]
    mine = "/%s/%s/" % (m, name)
    asked = collections.defaultdict(list)
    for s in t["served"]:
        if mine in s["url"]:
            asked[s["url"]].append(s["time"])
    did = [x for x in t["actions"] if x["browser"] == name and "url" in x]
    part = lambda k: [r for r in got[k] if mine in (r.get("url") or "")]

    a = name + " history"
    want = collections.defaultdict(list)
    for x in did:
        if x["what"] == "browse":
            want[x["url"]].append(x["how"])
            if x["url"].endswith("/moved.html"):
                want[x["url"].replace("/moved.", "/arrived.")].append("moved")
        elif x["what"] == "download" and name == "firefox":
            want[x["url"]].append("download")   # Firefox keeps a visit of it
    web = part("history")
    c(a, "visits", sorted(h["url"] for h in web)
      == sorted(u for u, hows in want.items() for _h in hows),
      "Strata %r" % [h["url"] for h in web])
    for url, hows in want.items():
        short = url.rsplit("/", 1)[-1][:30]
        hits = sorted((h for h in web if h["url"] == url),
                      key=lambda h: h["visited_at"] or "")
        for h, how, at in zip(hits, hows, sorted(asked[url])):
            c(a, short + " when", near(h["visited_at"], at, 2, 3),
              "Strata %s, asked for %s" % (h["visited_at"], when(at)))
            right = [HOW[name][how]]
            if name == "chrome" and how == "command":
                # Of the first page in a new profile Chrome says this.
                right.append("typed (not from the address bar)")
            c(a, short + " how", h["transition"] in right,
              "Strata %r, done by %s" % (h["transition"], how))
            if not (name == "firefox" and how in ("download",)):
                c(a, short + " visits counted",
                  h["visit_count"] == len(hits), "%r" % h["visit_count"])
            title = TITLES.get(short.split(".")[0])
            if title:
                c(a, short + " title", h["title"] == title % m,
                  "%r" % h["title"])

    a = name + " download"
    for x in did:
        if x["what"] != "download":
            continue
        hits = [d for d in part("downloads") if d["url"] == x["url"]]
        if not c(a, "listed once", len(hits) == 1, "%d times" % len(hits)):
            continue
        d, at = hits[0], asked[x["url"]][0]
        c(a, "size", d.get("bytes") == d.get("total_bytes") == x["bytes"],
          "%r" % d)
        # The second browser finds the first one's file there.
        leaf = x["url"].rsplit("/", 1)[-1]
        leaf = leaf if name == "chrome" else leaf.replace(".zip", "(1).zip")
        c(a, "saved to", d["target"] == "C:\\Users\\%s\\Downloads\\%s" % (
            t["system"]["user"], leaf), "%r" % d["target"])
        c(a, "started", near(d["started_at"], at, 2, 3),
          "Strata %s, asked for %s" % (d["started_at"], when(at)))
        c(a, "finished", near(d.get("finished_at"), at, 2, 5),
          "Strata %s, asked for %s" % (d.get("finished_at"), when(at)))

    a = name + " cookie"
    source = "firefox" if name == "firefox" else "chromium"
    hits = [k for k in got["cookies"]
            if k["name"] == "known-" + m and k["source"] == source]
    if c(a, "listed once", len(hits) == 1, "%d times" % len(hits)):
        k = hits[0]
        start = [v for u, v in asked.items() if u.endswith("/start.html")][0]
        c(a, "host and path", (k["host"], k["path"]) == ("localhost", "/"),
          "%r" % k)
        c(a, "set", near(k["created_at"], start[0], 2, 3), k["created_at"])
        life = read_time(k["expires_at"]) - read_time(k["created_at"])
        c(a, "expires", abs(life.total_seconds() - 8640000) < 3, "%s" % life)
        if name == "firefox":
            c(a, "value", k.get("value") == "value-" + m, "%r" % k)

    a = name + " cache"
    for url, times in asked.items():
        if url.endswith(".zip") or "/private." in url or \
                "favicon" in url:
            continue
        short = url.rsplit("/", 1)[-1][:30]
        hits = [k for k in part("cache") if k["url"] == url]
        if c(a, short, bool(hits), "not in Strata's result"):
            c(a, short + " answer", hits[0]["status"] == (
                302 if "/moved.html" in url else 200), "%r" % hits[0])
            # Firefox's time of fetching is when it began to, which can be
            # seconds before it asks the server, or none if it stored the
            # entry anew. The other time is when it had the answer.
            at = hits[0]["last_modified" if name == "firefox"
                         else "last_fetched"]
            c(a, short + " when", near(at, times[-1], 2, 3), "%r" % at)
            if name == "firefox" and hits[0]["last_fetched"]:
                at = hits[0]["last_fetched"]
                c(a, short + " begun", near(at, times[-1], 15, 3), "%r" % at)

    c(name + " private window", "opened", any(
        u.endswith("/private.html") for u in asked), "it was not")
    c(name + " private window", "nowhere", not [
        r for k in ("history", "downloads", "cache", "recovered")
        for r in got.get(k) or []
        if mine + "private" in (r.get("url") or "")], "found")


def check_sample(sample):
    with open(os.path.join(sample, "browsers.json"), encoding="utf-8") as f:
        t = json.load(f)
    c = Check()
    for x in t["actions"]:
        c("the run itself", "%s %s" % (x["browser"], x["what"]), x["ok"],
          x.get("error", ""))
    # Chrome counts on from the last time it took from the clock, so its
    # times can only be compared when nobody set the clock meanwhile.
    ahead = [s["time"] / 1e7 - s["steady"] / t["steady_per_second"]
             for s in t["served"]]
    c("the run itself", "clock held steady", max(ahead) - min(ahead) < 1,
      "moved by %.1f s" % (max(ahead) - min(ahead)))
    s = Strata(os.path.join(sample, "disk"))
    try:
        got = s.task("browser")
        for name in ("chrome", "firefox"):
            check_browser(c, t, name, got)
    finally:
        s.close()
    return t, c


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sample", required=True)
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    t, c = check_sample(args.sample)
    print("Chrome %s, Firefox %s (marker %s): %d checks agree, %d differ" % (
        t["system"]["chrome"], t["system"]["firefox"], t["marker"],
        sum(1 for r in c.rows if r[2]), len(c.failed)))
    for area, item, good, detail in c.rows:
        if not good:
            print("  DIFF %s %s: %s" % (area, item, str(detail)[:400]))
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
