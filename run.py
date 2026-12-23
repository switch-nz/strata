#!/usr/bin/env python3
"""Strata: an offline forensic image examiner.

Starts the local engine and serves the interface over HTTP."""

import argparse
import os
import re
import sys
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import server
from engine.server import serve

def browser_url(host, port, token=None):
    # A wildcard bind is not an address a browser can open; loopback reaches
    # it on this machine and is one of the hosts the server accepts.
    if host in ("", "0.0.0.0"):
        host = "127.0.0.1"
    elif host in ("::", "[::]"):
        host = "::1"
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    url = "http://%s:%d" % (host, port)
    if token:
        url += "/?token=%s" % token
    return url

def valid_token(token):
    # It travels in a URL and a cookie, and must be worth guessing against.
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{16,}", token or ""))

def open_browser(host, port):
    try:
        webbrowser.open(browser_url(host, port, server.access_token()))
    except Exception:
        pass

def manage_plugins(args):
    from engine import pluginlock, plugins
    try:
        if args.approve_plugin:
            p = plugins.approve(args.approve_plugin, args.examiner)
            print("Approved: %s %s, by %s" % (p["name"], p["version"],
                                              p["author"]))
            print("  id       %s" % p["id"])
            print("  SHA-256  %s" % p["sha256"])
            print("  reads    %s" % ", ".join(p["files"]))
            print("Any change to its files cancels this approval.")
            ok, how = pluginlock.probe()
            print("This computer can run plugins (%s). Start Strata with "
                  "--plugins to use them." % how if ok else
                  "NOTE: plugins cannot run on this computer: %s" % how)
        elif args.forget_plugin:
            if not plugins.forget(args.forget_plugin):
                return "No approved plugin \"%s\"." % args.forget_plugin
            print("Forgotten: %s" % args.forget_plugin)
        else:
            rows = plugins.listing()
            for p in rows:
                print("%s  %s %s  %s%s" % (
                    p["id"], p["name"], p["version"], p["sha256"],
                    "\n    " + p["problem"] if p.get("problem") else ""))
            if not rows:
                print("No plugins are approved.")
    except plugins.PluginError as exc:
        return str(exc)
    return 0

def test_plugin(folder, path):
    """For whoever writes a plugin: one file, no case, no approval."""
    import json
    from engine import plugins
    for stream in (sys.stdout, sys.stderr):     # a console may lack a letter
        stream.reconfigure(errors="backslashreplace")

    def source(p):
        size = os.path.getsize(p)

        def read_at(offset, length):
            with open(p, "rb") as fh:
                fh.seek(offset)
                return fh.read(length)
        return plugins.Source({"name": os.path.basename(p),
                               "path": "/" + os.path.basename(p),
                               "size": size}, read_at)

    try:
        plugin = plugins.load(folder)
        given = source(path)
        given.companions = {c: source(path + c)
                            for c in plugin["companions"]
                            if os.path.isfile(path + c)}
        if not plugins.wants(plugin, given.about):
            print("NOTE: \"files\" in plugin.json would not match this file.",
                  file=sys.stderr)
        got = plugins.run(plugin, [given], [path] + [
            path + c for c in given.companions])
    except (plugins.PluginError, plugins.EvidenceChanged, OSError) as exc:
        return str(exc)
    for row in got["rows"]:
        shown = dict(row["values"])
        if "offset" in row:
            shown["_offset"] = row["offset"]
        print(json.dumps(shown, ensure_ascii=False))
    for note in got["notes"]:
        print("NOTE: %s" % note["text"], file=sys.stderr)
    error = got["files"][0]["error"]
    print("%d rows. %s" % (len(got["rows"]),
                           "FAILED: %s" % error if error
                           else "Finished without errors."), file=sys.stderr)
    return 0 if got["complete"] else 1

def main():
    ap = argparse.ArgumentParser(prog="strata", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", nargs="?",
                    help="evidence to open at start: E01/L01, raw or split "
                         "raw, VMDK, VHD/VHDX, AD1, or a memory image "
                         "(crash dump, LiME, raw)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8722)
    ap.add_argument("--examiner", default=os.environ.get("STRATA_EXAMINER"),
                    help="recorded against every action in the audit log")
    ap.add_argument("--browser", action="store_true",
                    help="open a browser at the UI once the server is up")
    ap.add_argument("--no-browser", action="store_true",
                    help=argparse.SUPPRESS)
    ap.add_argument("--read-only", action="store_true",
                    help="refuse export and report writing for this run")
    ap.add_argument("--no-token", action="store_true",
                    help="with a non-loopback --host, serve with no access "
                         "token: anyone who can reach the port can drive "
                         "the engine")
    plug = ap.add_argument_group("plugins", "parsers written by others; "
                                 "off unless --plugins is given")
    plug.add_argument("--plugins", action="store_true",
                      help="let approved plugins be run")
    plug.add_argument("--approve-plugin", metavar="FOLDER",
                      help="approve the plugin in FOLDER exactly as it is "
                           "now, then exit. Read its parser.py first: "
                           "approve only what you trust")
    plug.add_argument("--forget-plugin", metavar="ID",
                      help="withdraw a plugin's approval, then exit")
    plug.add_argument("--list-plugins", action="store_true",
                      help="list approved plugins, then exit")
    plug.add_argument("--test-plugin", nargs=2, metavar=("FOLDER", "FILE"),
                      help="run the plugin in FOLDER on one file, print what "
                           "it returns, then exit")
    args = ap.parse_args()

    if args.test_plugin:
        sys.exit(test_plugin(*args.test_plugin))
    if args.approve_plugin or args.forget_plugin or args.list_plugins:
        sys.exit(manage_plugins(args))
    if args.plugins and args.no_token:
        sys.exit("--plugins cannot be used with --no-token: anyone who can "
                 "reach the port could run them.")

    if args.image and not os.path.isfile(args.image):
        sys.exit("No such file: %s" % args.image)

    token = os.environ.get("STRATA_TOKEN") or None
    if token and not valid_token(token):
        sys.exit("STRATA_TOKEN must be at least 16 characters, using only "
                 "letters, digits, '-' and '_'.")

    ready = open_browser if args.browser and not args.no_browser else None
    serve(args.host, args.port, args.image, args.examiner,
          read_only=args.read_only, on_ready=ready,
          require_token=not args.no_token,
          token=token, plugins=args.plugins)

if __name__ == "__main__":
    main()
