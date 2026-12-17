"""The native EVTX record decoder (native/src/evtx.rs) vs the pure-Python
one (engine.evtx), on synthetic logs carrying every substitution value
type, embedded binary XML, and on damaged copies of them. The whole parse
result (records, fields, summaries, descriptions, findings and their order)
must be identical either way.

Skips when the sidecar is absent (CI's pure-Python job); the sidecar job
runs it against the built library. Standard library only."""

import os
import random
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_evtx as build                           # noqa: E402
from engine import evtx, native                           # noqa: E402

NATIVE = native.available()
SEC = "Microsoft-Windows-Security-Auditing"


def _pure_spans(cdata, findings):
    for rp, size in evtx._record_spans(cdata, findings):
        yield rp, size, None


def pure(fn, *args, **kw):
    """fn(*args) with the native decoder switched off."""
    saved = evtx._spans
    evtx._spans = _pure_spans
    try:
        return fn(*args, **kw)
    except Exception as exc:                  # noqa: BLE001 -- compared
        return ("raised", type(exc).__name__, str(exc))
    finally:
        evtx._spans = saved


def _norm(v):
    """NaN never equals itself, so it is compared as a marker; key order is
    compared too (dicts are turned into lists of items)."""
    if isinstance(v, float) and v != v:
        return ("NaN",)
    if isinstance(v, dict):
        return [(k, _norm(x)) for k, x in v.items()]
    if isinstance(v, (list, tuple)):
        return [_norm(x) for x in v]
    return v


def both(fn, *args, **kw):
    try:
        got = fn(*args, **kw)
    except Exception as exc:                  # noqa: BLE001 -- compared
        got = ("raised", type(exc).__name__, str(exc))
    return _norm(got), _norm(pure(fn, *args, **kw))


def scan(data):
    s = evtx.LogScan(lambda o, n: data[o:o + n], len(data))
    return [list(s.records()), s.findings, s.chunks]


# One raw value per type, plus short and odd ones.
_RAWS = [
    (0x00, b""), (0x01, "h\u00e9llo\u4e16".encode("utf-16-le") + b"\0\0"),
    (0x01, b"\x00\xd8"), (0x01, b"\x00\xd8A"), (0x01, b"A\x00\x00\xdc"),
    (0x01, b"A"), (0x02, b"caf\xe9\0"), (0x03, b"\xff"), (0x03, b""),
    (0x04, b"\x07"), (0x04, b""), (0x05, b"\xff\xff"), (0x06, b"\x10\x12"),
    (0x06, b"\x01"), (0x07, b"\xfe\xff\xff\xff"), (0x08, b"\x01\x02\x03\x04"),
    (0x09, b"\xff" * 8), (0x0A, b"\x01" * 8), (0x0B, struct.pack("<f", 1.5)),
    (0x0B, struct.pack("<f", 3.0)), (0x0B, b"\x00\x00\xc0\x7f"),
    (0x0C, struct.pack("<d", 0.1)), (0x0C, struct.pack("<d", 1e300)),
    (0x0C, struct.pack("<d", -0.0)), (0x0C, b"\x00" * 7),
    (0x0D, b"\x00\x00\x00\x00"), (0x0D, b"\x02\x00\x00\x00"),
    (0x0E, b""), (0x0E, b"\xde\xad"), (0x0F, bytes(range(16))),
    (0x0F, bytes(15)), (0x10, b""), (0x10, b"\x00\x01" * 6),
    (0x11, struct.pack("<Q", build.filetime(2024, 3, 1, 9, 5) + 1234567)),
    (0x11, b"\x00" * 8), (0x11, b"\xff" * 8), (0x11, b"\x01"),
    (0x12, struct.pack("<8H", 2024, 3, 5, 1, 9, 8, 7, 6)), (0x12, b"\x01"),
    (0x13, b"\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x01\x00\x00\x00"
           b"\x02\x00\x00\x00\x03\x00\x00\x00\xf4\x01\x00\x00"),
    (0x13, b"\x01\x02\x00\x00"), (0x14, b"\x10\x00\x00\x00"),
    (0x15, b"\x10" * 8), (0x1F, b"\x01\x02"), (0x1F, b""),
    (0x81, "a\0\0b\0".encode("utf-16-le")), (0x81, b""),
    (0x82, b"x\0y"), (0x84, b"\x01\x02\x03"), (0x86, b"\x01\x00\x02"),
    (0x8B, struct.pack("<ff", 1.0, 2.5)), (0x8D, b"\x00\x00\x00\x00\x01\x00"
                                                 b"\x00\x00"),
    (0x8F, bytes(32)), (0x91, struct.pack("<QQ", 0, 10 ** 17)),
    (0x93, b"\x01\x01\x00\x00\x00\x00\x00\x05\x12\x00\x00\x00\xff"),
    (0x94, b"\x01\x00\x00\x00"), (0xA1, b"\x01\x02"),
]


def _value_logs(rng, n):
    """Template logs whose four substitutions take random values."""
    logs = []
    for _ in range(n):
        recs = []
        for _ in range(rng.randint(1, 6)):
            recs.append(build.template_record(
                [rng.choice(_RAWS) for _ in range(4)]))
        logs.append(build.template_log(recs, provider=None))
    return logs


def _inline_logs():
    ev = [
        build.event(4624, SEC, "2024-03-01T10:00:00.000Z",
                    data={"TargetUserName": "bob", "IpAddress": "10.0.0.5",
                          "Quote": 'say "hi" & go'}),
        build.event(4688, SEC, "2024-03-01T10:05:00.000Z",
                    data={"NewProcessName": "C:\\Windows\\cmd.exe"}),
        build.event(1102, "Microsoft-Windows-Eventlog",
                    "2024-03-01T11:00:00.000Z", level=0),
        build.event(7, "x", "2024-03-01T11:00:00.000Z",
                    data={"Dup": "a", "Dup ": "b"}),
    ]
    return [build.build_log(ev), build.build_log_chunks([ev[:2], ev[2:]]),
            build.nested_template_log("Status", "0x00000000"),
            build.nested_template_log("TargetUserName", "bob")]


def _used(data):
    """File offsets of the bytes in use: each chunk's records and, for the
    template logs, the template definition."""
    spots = []
    pos = evtx.HEADER_SIZE
    while pos + evtx.CHUNK_SIZE <= len(data):
        free, = struct.unpack_from("<I", data, pos + 0x30)
        spots.extend(range(pos + 512, pos + min(free, evtx.CHUNK_SIZE)))
        spots.extend(range(pos + build.TEMPLATE_AT,
                           pos + build.TEMPLATE_AT + 0x200))
        pos += evtx.CHUNK_SIZE
    return spots


def _damaged(rng, data, count):
    """Copies with a few bytes changed where records and templates are."""
    spots = _used(data)
    out = []
    for _ in range(count):
        d = bytearray(data)
        for _ in range(rng.randint(1, 4)):
            d[rng.choice(spots)] = rng.getrandbits(8)
        out.append(bytes(d))
    return out


def _custom_template_log(body, values_list):
    """A template log whose template is `body(p)` (a _TemplatePayload),
    one record per entry of `values_list`."""
    def definition(_provider):
        p = build._TemplatePayload(build.TEMPLATE_AT + 24)
        body(p)
        data = bytes(p.b)
        return (struct.pack("<I", 0) + bytes(16)
                + struct.pack("<I", len(data)) + data)
    saved = build._template_definition
    build._template_definition = definition
    try:
        return build.template_log(
            [build.template_record(v) for v in values_list])
    finally:
        build._template_definition = saved


def _sub(p, index, vtype):
    p.b += bytes([0x0D]) + struct.pack("<HB", index, vtype)


I16 = (0x06, struct.pack("<H", 5))
ZERO = (0x06, struct.pack("<H", 0))
FLT = (0x0C, struct.pack("<d", 1.5))
STR = (0x01, "y".encode("utf-16-le"))
TRUE = (0x0D, b"\x01\x00\x00\x00")


def _corner_logs():
    """Records that take the paths where the native decoder hands the
    record back to Python, and their neighbours."""
    def text_after_sub(p):          # str + int: TypeError (unless falsy)
        p.open_el("Event")
        _sub(p, 0, 0x06)
        p._string("x")
        p.b += b"\x04\x04\x00"

    def sub_after_sub(p):           # "%s%s" % (prev, val)
        p.open_el("Event")
        _sub(p, 0, 0x06)
        _sub(p, 1, 0x01)
        p.b += b"\x04\x04\x00"

    def charref(p):
        p.open_el("Event")
        p.b += b"\x08" + struct.pack("<H", 0xD800)
        p.b += b"\x08" + struct.pack("<H", 0x41)
        p.b += b"\x04\x00"

    def cut_sub(p):                 # struct.error at the end of the template
        p.open_el("Event")
        p.b += b"\x0d\x00"

    def data_names(p):              # Data/@Name from a substitution
        p.open_el("Event")
        for i in (0, 1):
            p.b += bytes([0x41]) + struct.pack("<HI", 0, 0)
            p._name("Data")
            p.b += struct.pack("<I", 0) + b"\x06"
            p._name("Name")
            _sub(p, i, 0x06)
            p.b += b"\x02"
            p._string("v")
            p.b += b"\x04"
        p.b += b"\x04\x00"

    def duplicates(p):              # the same path twice: _put's equality
        p.open_el("Event")
        for i in (0, 1):
            p.sub_text_el("Same", i, 0x06)
        p.b += b"\x04\x00"

    vals = [[I16, STR], [ZERO, STR], [FLT, STR], [STR, FLT], [TRUE, I16],
            [I16, TRUE], [FLT, I16], [I16, I16], [STR, STR],
            [(0x81, "a\0b".encode("utf-16-le")),
             (0x81, "a\0b".encode("utf-16-le"))],
            [(0x8C, struct.pack("<d", float("nan"))),
             (0x8C, struct.pack("<d", float("nan")))]]
    return [_custom_template_log(body, vals)
            for body in (text_after_sub, sub_after_sub, charref, cut_sub,
                         data_names, duplicates)]


@unittest.skipUnless(NATIVE, "native sidecar not available")
class Identical(unittest.TestCase):

    def test_corner_cases(self):
        for data in _corner_logs():
            self.check(data)

    def check(self, data):
        got, want = both(evtx.parse, data)
        self.assertEqual(got, want)
        got, want = both(scan, data)
        self.assertEqual(got, want)

    def test_inline_and_nested_logs(self):
        for data in _inline_logs():
            self.check(data)

    def test_every_value_type(self):
        rng = random.Random(0xE7)
        for data in _value_logs(rng, 60):
            self.check(data)

    def test_damaged_logs(self):
        rng = random.Random(0xE8)
        logs = _inline_logs() + _value_logs(rng, 10)
        for data in logs:
            for d in _damaged(rng, data, 25):
                self.check(d)

    def test_max_records_and_offset(self):
        data = build.build_log_chunks([
            [build.event(i, SEC, "2024-03-01T10:00:00.000Z")
             for i in range(5)]] * 3)
        for kw in ({"max_records": 3}, {"max_records": 7, "offset": 2},
                   {"offset": 14}):
            got, want = both(evtx.parse, data, **kw)
            self.assertEqual(got, want, kw)


if __name__ == "__main__":
    unittest.main()
