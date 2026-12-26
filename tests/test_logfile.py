"""The $LogFile parser (engine.logfile), fed synthetic logs from
imagebuild_logfile. tests/crosscheck_ntfslog.py compares what it reads in
logs that Windows wrote with what NTFS-3G's tools read there."""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_logfile as b                                # noqa: E402
import imagebuild_ntfs as ntfs                                # noqa: E402
from engine import logfile, volume                            # noqa: E402
from engine.ewf import OffsetReader                           # noqa: E402
from engine.fs.ntfs import open_fs                            # noqa: E402


def setUpModule():
    # The route test starts its own server; the notes API tests keep a shared
    # one whose port must be looked up again afterwards.
    import test_notes_api
    test_notes_api._PORT.clear()


def parse(data, **kw):
    return logfile.parse(lambda off, n: data[off:off + n], len(data), **kw)


ENTRY = b.index_entry(20, "secret.doc")
SPECS = [
    dict(redo_op=0x0E, undo_op=0x0F, redo=ENTRY, undo=ENTRY, tx=5, attr=3,
         lcns=[100], vcn=2),
    dict(redo_op=0x0C, undo_op=0x0D, redo=b.index_entry(21, "renamed.txt"),
         tx=6),
    dict(redo_op=0x1A, undo_op=0x00, tx=5),
    dict(type="checkpoint"),
]


class Restart(unittest.TestCase):

    def test_restart_area_fields(self):
        data, _ = b.logfile(SPECS)
        report, _recs = parse(data)
        self.assertEqual(len(report["restart"]), 2)
        r = report["restart"][0]
        self.assertTrue(r["valid"])
        self.assertEqual(r["version"], "1.1")
        self.assertTrue(r["clean_shutdown"])
        self.assertEqual(r["client_names"], ["NTFS"])
        self.assertEqual(r["seq_number_bits"], b.SEQ_BITS)
        self.assertEqual(r["open_count"], 1)
        self.assertEqual(report["findings"], [])

    def test_unclean_shutdown_is_a_finding(self):
        data, _ = b.logfile(SPECS, clean=False)
        report, _ = parse(data)
        self.assertTrue(any("did not shut down cleanly" in f
                            for f in report["findings"]))

    def test_one_torn_restart_page_leaves_the_other(self):
        data, _ = b.logfile(SPECS)
        torn = bytearray(data)
        torn[b.SECTOR - 2:b.SECTOR] = b"\x00\x00"
        report, recs = parse(bytes(torn))
        self.assertEqual(report["stats"]["restart_pages"], 1)
        self.assertEqual(report["newest_restart"], 1)
        self.assertEqual(len(recs), 4)

    def test_no_usable_restart_page_is_refused(self):
        data, _ = b.logfile(SPECS)
        torn = bytearray(data)
        for page in (0, 1):
            torn[page * b.PAGE + b.SECTOR - 2:page * b.PAGE + b.SECTOR] = \
                b"\x00\x00"
        with self.assertRaises(logfile.LogFileError):
            parse(bytes(torn))
        with self.assertRaises(logfile.LogFileError):
            parse(bytes(3 * b.PAGE))

    def test_unexpected_page_size_is_a_finding(self):
        data, _ = b.logfile(SPECS)
        data = b.restart_page(1, page_size=8192) * 2 + data[2 * b.PAGE:]
        report, _ = parse(data)
        self.assertTrue(any("8192" in f for f in report["findings"]))


class Records(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.data, cls.starts = b.logfile(SPECS)
        cls.report, cls.recs = parse(cls.data)

    def test_records_are_found_in_lsn_order(self):
        self.assertEqual([r["offset"] for r in self.recs], self.starts)
        self.assertEqual([r["lsn"] for r in self.recs],
                         sorted(r["lsn"] for r in self.recs))
        self.assertEqual([r["type"] for r in self.recs],
                         ["standard"] * 3 + ["checkpoint"])

    def test_operation_fields(self):
        r = self.recs[0]
        self.assertEqual((r["redo_op"], r["redo_name"]), (0x0E, "AddIndexEntryAllocation"))
        self.assertEqual((r["undo_op"], r["undo_name"]), (0x0F, "DeleteIndexEntryAllocation"))
        self.assertEqual(r["transaction"], 5)
        self.assertEqual(r["target_attribute"], 3)
        self.assertEqual(r["target_vcn"], 2)
        self.assertEqual(r["lcns"], [100])
        self.assertEqual(self.recs[2]["redo_name"], "CommitTransaction")

    def test_unknown_operation_keeps_its_code(self):
        data, _ = b.logfile([dict(redo_op=0x7F, undo_op=0)])
        _, recs = parse(data)
        self.assertEqual((recs[0]["redo_op"], recs[0]["redo_name"]),
                         (0x7F, "unknown"))

    def test_a_record_stands_where_its_lsn_says(self):
        data, _ = b.logfile([dict(redo_op=0, undo_op=0, lsn_shift=8)])
        report, recs = parse(data)
        self.assertEqual(len(recs), 0)
        self.assertEqual(report["stats"]["pages_without_records"], 1)

    def test_stats(self):
        st = self.report["stats"]
        self.assertEqual((st["records"], st["log_pages"], st["unused_pages"]),
                         (4, 1, 7))
        self.assertEqual(st["transactions"], 2)
        self.assertEqual(st["first_lsn"], self.recs[0]["lsn"])

    def test_no_sequence_is_reconstructed(self):
        for r in self.recs:
            for key in r:
                self.assertNotIn(key, ("timeline", "event", "summary"))


class Names(unittest.TestCase):

    def test_index_entry_payloads_give_name_times_and_references(self):
        _, recs = parse(b.logfile(SPECS)[0])
        got = recs[0]["names"]
        self.assertEqual([(n["from"], n["name"]) for n in got],
                         [("redo", "secret.doc"), ("undo", "secret.doc")])
        n = got[0]
        self.assertEqual((n["file_reference"], n["file_sequence"]), (20, 3))
        self.assertEqual((n["parent_reference"], n["parent_sequence"]), (5, 1))
        self.assertEqual(n["source"], "index entry")
        self.assertEqual(n["times"]["created"], "2019-05-05T05:05:05Z")

    def test_a_name_in_one_half_only(self):
        _, recs = parse(b.logfile(SPECS)[0])
        self.assertEqual([(n["from"], n["name"]) for n in recs[1]["names"]],
                         [("redo", "renamed.txt")])

    def test_a_name_is_not_taken_from_an_operation_that_does_not_carry_one(self):
        data, _ = b.logfile([dict(redo_op=0x07, undo_op=0x07, redo=ENTRY,
                                  undo=ENTRY)])
        _, recs = parse(data)
        self.assertNotIn("names", recs[0])

    def test_implausible_payloads_give_no_name(self):
        bad_time = bytearray(ENTRY)
        bad_time[16 + 8:16 + 16] = b"\xff" * 8
        short_key = bytearray(ENTRY)
        short_key[10:12] = b"\x10\x00"
        control = bytearray(ENTRY)
        control[16 + 66:16 + 68] = b"\x01\x00"
        overrun = bytearray(ENTRY)
        overrun[16 + 64] = 200
        for payload in (bytes(bad_time), bytes(short_key), bytes(control),
                        bytes(overrun), ENTRY[:30], bytes(80)):
            data, _ = b.logfile([dict(redo_op=0x0C, undo_op=0x0D,
                                      redo=payload)])
            _, recs = parse(data)
            self.assertNotIn("names", recs[0], payload[:12])

    def test_stats_count_names(self):
        report, _ = parse(b.logfile(SPECS)[0])
        self.assertEqual(report["stats"]["names"], 3)


class Pages(unittest.TestCase):

    def specs(self, n):
        return [dict(redo_op=0x0E, undo_op=0x0F, tx=i + 1,
                     redo=b.index_entry(30 + i, "file%d.txt" % i),
                     undo=b.index_entry(30 + i, "old" + "x" * (i % 7)))
                for i in range(n)]

    def test_records_that_run_into_the_next_page_are_joined(self):
        specs = self.specs(40)
        data, starts = b.logfile(specs, log_pages=6)
        report, recs = parse(data)
        self.assertGreater(report["stats"]["log_pages"], 2)
        self.assertEqual([r["offset"] for r in recs], starts)
        self.assertEqual([n["name"] for r in recs for n in r["names"][:1]],
                         ["file%d.txt" % i for i in range(40)])
        # at least one record really straddles a page boundary
        self.assertTrue(any(e // b.PAGE > s // b.PAGE and e % b.PAGE > 0x40
                            for s, e in zip(starts, starts[1:])))
        self.assertEqual(report["stats"]["incomplete"], 0)

    def test_torn_log_page_is_skipped_and_reported(self):
        data, _ = b.logfile(self.specs(40), log_pages=6)
        good, _ = parse(data)
        data, _ = b.logfile(self.specs(40), log_pages=6, tear_page=1)
        report, recs = parse(data)
        self.assertEqual(report["stats"]["torn_pages"], 1)
        self.assertLess(len(recs), good["stats"]["records"])
        self.assertTrue(any("update sequence check" in f
                            for f in report["findings"]))

    def test_unused_and_foreign_pages_are_counted_not_parsed(self):
        data, _ = b.logfile(SPECS, log_pages=6)
        data = bytearray(data)
        at = 6 * b.PAGE
        data[at:at + 4] = b"ABCD"
        report, recs = parse(bytes(data))
        st = report["stats"]
        self.assertEqual((st["unused_pages"], st["unrecognised_pages"]),
                         (6, 1))
        self.assertEqual(len(recs), 4)

    def test_copies_of_pages_not_yet_full_are_at_the_front(self):
        for version, first in (((1, 1), 4), ((2, 0), 34)):
            whole, starts = b.logfile(self.specs(40), first=first,
                                      version=version)
            expect = [r["lsn"] for r in parse(whole)[1]]
            self.assertEqual(len(expect), 40)
            last = starts[-1] // b.PAGE
            data, _ = b.logfile(self.specs(40), first=first, version=version,
                                copies=[(2, last)])
            report, recs = parse(data)
            self.assertEqual([r["lsn"] for r in recs], expect)
            self.assertEqual(report["stats"]["copied_pages"], 1)
            self.assertEqual(report["stats"]["incomplete"], 0)
            copied = [r["offset"] for r in recs if r.get("copy")]
            self.assertTrue(copied)
            self.assertTrue(all(at // b.PAGE == 2 for at in copied))

    def test_records_of_the_time_before_are_found_and_not_mixed_in(self):
        old, _ = b.logfile(self.specs(40), seq=7)
        new, starts = b.logfile(self.specs(9), seq=8)
        full = starts[-1] // b.PAGE         # this page is not full yet
        data = new[:(full + 1) * b.PAGE] + old[(full + 1) * b.PAGE:]
        report, recs = parse(data)
        by_time = {seq: [r for r in recs if r["lsn"] >> 24 == seq]
                   for seq in (7, 8)}
        self.assertEqual(len(by_time[8]), 9)
        self.assertGreater(len(by_time[7]), 5)
        self.assertEqual(len(recs), sum(map(len, by_time.values())))
        whole = {r["lsn"]: r for r in parse(old)[1]}
        for r in by_time[7]:
            self.assertEqual(r["names"], whole[r["lsn"]]["names"])
        self.assertEqual(report["stats"]["last_lsn"], by_time[8][-1]["lsn"])

    def test_a_record_whose_rest_was_written_over_is_not_made_up(self):
        old, starts = b.logfile(self.specs(40), seq=7)
        split = next(s for s, e in zip(starts, starts[1:])
                     if s // b.PAGE != e // b.PAGE and e % b.PAGE > 0x40)
        page = split // b.PAGE + 1
        new, _ = b.logfile(self.specs(40), seq=8)
        data = old[:page * b.PAGE] + new[page * b.PAGE:(page + 1) * b.PAGE] \
            + old[(page + 1) * b.PAGE:]
        report, recs = parse(data)
        self.assertNotIn(split, [r["offset"] for r in recs])
        self.assertGreaterEqual(report["stats"]["incomplete"], 1)

    def test_record_cap_is_reported(self):
        old = logfile.MAX_RECORDS
        logfile.MAX_RECORDS = 3
        try:
            report, recs = parse(b.logfile(self.specs(10))[0])
        finally:
            logfile.MAX_RECORDS = old
        self.assertEqual(len(recs), 3)
        self.assertTrue(report["stats"]["truncated"])
        self.assertTrue(any("not listed" in f for f in report["findings"]))
        self.assertEqual([r["names"][0]["name"] for r in recs],
                         ["file7.txt", "file8.txt", "file9.txt"])

    def test_progress_is_reported_and_bounded(self):
        calls = []
        data, _ = b.logfile(SPECS)
        parse(data * 1, progress=calls.append)
        self.assertTrue(all(0 <= c <= 1 for c in calls))


class Damage(unittest.TestCase):

    def test_random_damage_never_raises_anything_but_logfile_error(self):
        data, _ = b.logfile(SPECS + Pages.specs(None, 30), log_pages=6)
        rng = random.Random(4)
        for _ in range(400):
            mutated = bytearray(data)
            for _ in range(rng.randint(1, 30)):
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
            if rng.random() < 0.2:
                mutated = mutated[:rng.randrange(len(mutated))]
            try:
                parse(bytes(mutated))
            except logfile.LogFileError:
                pass


class Mem(object):
    bytes_per_sector = 512

    def __init__(self, d):
        self.d, self.size = d, len(d)

    def read_at(self, off, n):
        return self.d[off:off + n] if 0 <= off < self.size else b""


class ClosedOrNot(unittest.TestCase):
    """What is said of a volume whose last changes can be only in its log."""

    def note(self, log):
        layout = volume.scan(Mem(b.ntfs_with_logfile(log)))
        return layout["partitions"][0].get("note") or ""

    def test_a_volume_that_was_closed_has_no_note(self):
        self.assertEqual(self.note(b.logfile(SPECS, log_pages=1)[0]), "")

    def test_a_volume_still_in_use_has_one(self):
        for version in ((1, 1), (2, 0)):
            self.assertIn("not closed cleanly", self.note(b.logfile(
                SPECS, log_pages=1, clean=False, version=version)[0]))

    def test_no_client_is_closed_too(self):
        log = bytearray(b.logfile(SPECS, log_pages=1, clean=False)[0])
        for page in (0, b.PAGE):
            log[page + 0x30 + 12:page + 0x30 + 14] = b"\xff\xff"
        self.assertEqual(self.note(bytes(log)), "")

    def test_an_empty_log_has_nothing_to_say(self):
        for log in (b"\xff" * 5 * b.PAGE, bytes(5 * b.PAGE),
                    b"CHKD" + bytes(5 * b.PAGE - 4)):
            self.assertEqual(self.note(log), "")

    def test_a_log_that_cannot_be_read_is_said(self):
        log = b"\x11" * (2 * b.PAGE) + b.logfile(
            SPECS, log_pages=1)[0][2 * b.PAGE:]
        self.assertIn("cannot be told", self.note(log))

    def test_the_inside_of_an_unlocked_volume(self):
        img = Mem(b.ntfs_with_logfile(
            b.logfile(SPECS, log_pages=1, clean=False)[0]))
        layout = volume.Layout({"partitions": [
            {"offset": 512, "slot": "1", "detected": "BitLocker",
             "note": "before"}]})
        volume.note_inside(layout, 512, img)
        volume.note_inside(layout, 512, img)
        said = layout["partitions"][0]["note"]
        self.assertTrue(said.startswith("before This NTFS volume was not"))
        self.assertEqual(said.count("not closed cleanly"), 1)
        self.assertTrue(volume.changed(layout, 512))
        volume.locked(layout, 512)
        self.assertEqual(layout["partitions"][0]["note"], "before")
        self.assertFalse(volume.changed(layout, 512))


class OnAVolume(unittest.TestCase):

    def test_read_through_an_ntfs_volume(self):
        data, _ = b.logfile(SPECS, log_pages=1)
        img = b.ntfs_with_logfile(data)
        fs = open_fs(OffsetReader(Mem(img), 0, len(img)))
        attr = logfile.find(fs)
        self.assertIsNotNone(attr)
        report, recs = logfile.read_volume(fs, attr)
        expect, _ = parse(data)
        self.assertEqual(report["stats"], expect["stats"])
        self.assertEqual([r["lsn"] for r in recs], [r["lsn"] for r in parse(data)[1]])
        self.assertEqual(recs[0]["names"][0]["name"], "secret.doc")

    def test_a_volume_whose_log_is_empty_is_refused_not_guessed(self):
        class Fs(object):
            def record(self, n):
                return None
        self.assertIsNone(logfile.find(Fs()))
        with self.assertRaises(logfile.LogFileError):
            parse(b"")


class Route(unittest.TestCase):
    """The artefact route, through the real server on an NTFS image."""

    def test_read_then_page_and_filter(self):
        import http.client
        import json
        import shutil
        import socket
        import tempfile
        import threading
        import time
        from engine import server

        d = tempfile.mkdtemp(prefix="strata-logfile-route-")
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        img = os.path.join(d, "disk.img")
        data, _ = b.logfile(SPECS, log_pages=1)
        with open(img, "wb") as fh:
            fh.write(b.ntfs_with_logfile(data))
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        ready = threading.Event()
        threading.Thread(target=server.serve, daemon=True, kwargs={
            "host": "127.0.0.1", "port": port,
            "on_ready": lambda h, p: ready.set()}).start()
        ready.wait(10)
        cookie = []

        def call(method, path, body=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            host = "127.0.0.1:%d" % port
            h = {"Content-Type": "application/json", "Host": host,
                 "Origin": "http://" + host}
            if cookie:
                h["Cookie"] = cookie[0]
            c.request(method, path, json.dumps(body) if body is not None
                      else None, h)
            r = c.getresponse()
            raw = r.read()
            if r.getheader("Set-Cookie"):
                cookie[:] = [r.getheader("Set-Cookie").split(";")[0]]
            c.close()
            if "json" in (r.getheader("Content-Type") or ""):
                return json.loads(raw)
            return None

        call("GET", "/")
        opened = call("POST", "/api/open", {
            "path": img, "case_path": os.path.join(d, "case"),
            "examiner": "T"})
        self.assertTrue(opened["open"], opened)
        self.assertFalse(call("GET", "/api/logfile")["loaded"])
        task = call("POST", "/api/logfile", {"part": 0})
        for _ in range(200):
            t = call("GET", "/api/task?id=" + task["id"])
            if t.get("state") != "running":
                break
            time.sleep(0.05)
        self.assertEqual(t["state"], "done", t)
        self.assertTrue(t["result"]["present"], t["result"])
        self.assertEqual(t["result"]["records"], 4)
        got = call("GET", "/api/logfile?limit=2")
        self.assertEqual((got["total"], len(got["records"])), (4, 2))
        self.assertIn("CommitTransaction", got["operations"])
        found = call("GET", "/api/logfile?q=renamed")
        self.assertEqual(found["total"], 1)
        only = call("GET", "/api/logfile?op=CommitTransaction")
        self.assertEqual(only["total"], 1)
        self.assertEqual(only["records"][0]["transaction"], 5)


if __name__ == "__main__":
    unittest.main()
