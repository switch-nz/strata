import os
import random
import sys
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import carvepdf                                       # noqa: E402

S = 512


def _noise(n, seed):
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(n))


def _flate(raw, extra=b"", indirect=None):
    """(dictionary, stream data) of a FlateDecode stream; indirect is the
    'N 0 R' to give /Length instead of the number."""
    comp = zlib.compress(raw)
    length = indirect if indirect else b"%d" % len(comp)
    return b"<< /Filter /FlateDecode /Length " + length + extra + b" >>", comp


def _pdf(objs, tail=b"", header=b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"):
    """A PDF with a classic xref table from objs, [(dictionary or body,
    stream data or None)] numbered from 1, in order. Returns (bytes,
    offsets of the objects)."""
    out, offs = bytearray(header), []
    for num, (body, stream) in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % num + body
        if stream is not None:
            out += b"\nstream\n" + stream + b"\nendstream"
        out += b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\n" % (len(objs) + 1)
    out += b"startxref\n%d\n%%%%EOF\n" % xref
    return bytes(out) + tail, offs


def _sample(seed=1, streams=(2500, 3000, 1800)):
    """Catalog, pages, three Flate streams (random bytes: they do not
    compress, so each spans several sectors) and a small info object."""
    objs = [(b"<< /Type /Catalog /Pages 2 0 R >>", None),
            (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None)]
    for i, n in enumerate(streams):
        d, comp = _flate(_noise(n, seed * 10 + i))
        objs.append((d, comp))
    objs.append((b"<< /Producer (strata test) >>", None))
    return _pdf(objs)


def _insert(data, at, sizes, seed=7):
    """data with noise of the given sizes inserted at the offsets in at
    (offsets in data, ascending)."""
    out, prev = b"", 0
    for i, (a, n) in enumerate(zip(at, sizes)):
        out += data[prev:a] + _noise(n, seed + i)
        prev = a
    return out + data[prev:]


def _apply(data, cuts):
    for e1, gap in cuts:
        data = data[:e1] + data[e1 + gap:]
    return data


def _inside(offs, k, n=1):
    """The n-th sector boundary after the start of object k's stream."""
    return (offs[k] // S + 1 + n) * S


class Rejoin(unittest.TestCase):

    def test_a_contiguous_pdf_needs_no_cut(self):
        pdf, _ = _sample()
        self.assertEqual(carvepdf.pdf_split(pdf, 0, S), [])
        self.assertEqual(carvepdf.pdf_split(pdf, 0, S, confirm=True), [])

    def test_one_gap_in_a_flate_stream(self):
        pdf, offs = _sample()
        at = _inside(offs, 3)              # third object: a 3000-byte stream
        self.assertLess(at, offs[4])
        data = _insert(pdf, [at], [2 * S])
        self.assertEqual(carvepdf.pdf_split(data, 0, S), [(at, 2 * S)])
        self.assertEqual(carvepdf.pdf_split(data, 0, S, confirm=True),
                         [(at, 2 * S)])

    def test_a_gap_just_after_a_streams_header_sector(self):
        pdf, offs = _sample(seed=2)
        at = _inside(offs, 2, 0)
        data = _insert(pdf, [at], [S])
        cuts = carvepdf.pdf_split(data, 0, S)
        self.assertEqual(_apply(data, cuts), pdf)

    def test_three_gaps_in_three_streams(self):
        pdf, offs = _sample(seed=3)
        at = [_inside(offs, k) for k in (2, 3, 4)]
        data = _insert(pdf, at, [S, 3 * S, 2 * S])
        cuts = carvepdf.pdf_split(data, 0, S)
        self.assertEqual(cuts, [(at[0], S), (at[1], 3 * S),
                                (at[2], 2 * S)])
        self.assertEqual(_apply(data, cuts), pdf)

    def test_a_pdf_that_starts_part_way_into_a_sector(self):
        pdf, offs = _sample(seed=4)
        phase = 100
        at = _inside(offs, 3) - phase       # (phase + at) % S == 0
        data = _insert(pdf, [at], [S])
        self.assertEqual(carvepdf.pdf_split(data, phase, S), [(at, S)])
        # The same bytes read as if they started on a sector boundary
        # have no boundary where the gap is: nothing is confirmed.
        self.assertIsNone(carvepdf.pdf_split(data, 0, S))

    def test_a_gap_in_a_non_stream_object_with_one_boundary(self):
        # A text object that straddles exactly one sector boundary: the
        # gap can only be there.
        objs = [(b"<< /Type /Catalog /Pages 2 0 R >>", None),
                (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None)]
        pad = 0
        while True:
            pdf, offs = _pdf(objs + [(b"<< /A (" + b"a" * pad + b") >>",
                                      None),
                                     (b"<< /B (" + b"b" * 300 + b") >>",
                                      None)])
            if offs[2] % S == S - 100:
                break
            pad += 1
            objs[1] = (b"<< /Type /Pages /Kids [3 0 R] /Count 1 /X ("
                       + b"x" * pad + b") >>", None)
        # offs[3] is now past the next boundary; object 3 holds exactly one.
        at = (offs[2] // S + 1) * S
        self.assertLess(at, offs[3])
        self.assertEqual(offs[3] // S * S, at)
        data = _insert(pdf, [at], [2 * S])
        self.assertEqual(carvepdf.pdf_split(data, 0, S), [(at, 2 * S)])

    def test_two_boundaries_in_a_non_stream_object_is_not_confirmed(self):
        objs = [(b"<< /Type /Catalog /Pages 2 0 R >>", None),
                (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None),
                (b"<< /Long (" + b"t" * 1400 + b") >>", None),
                (b"<< /Producer (strata test) >>", None)]
        pdf, offs = _pdf(objs)
        at = (offs[2] // S + 1) * S
        self.assertGreater(offs[3] - at, S)     # two boundaries at least
        data = _insert(pdf, [at], [S])
        self.assertIsNone(carvepdf.pdf_split(data, 0, S))

    def test_a_gap_in_a_raw_stream_is_not_confirmed(self):
        objs = [(b"<< /Type /Catalog /Pages 2 0 R >>", None),
                (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None),
                (b"<< /Length 2000 >>", _noise(2000, 5)),
                (b"<< /Producer (strata test) >>", None)]
        pdf, offs = _pdf(objs)
        at = _inside(offs, 2)
        self.assertLess(at, offs[3])
        data = _insert(pdf, [at], [S])
        self.assertIsNone(carvepdf.pdf_split(data, 0, S))

    def test_an_indirect_length_is_read_from_its_object(self):
        d, comp = _flate(_noise(2600, 8), indirect=b"4 0 R")
        objs = [(b"<< /Type /Catalog /Pages 2 0 R >>", None),
                (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None),
                (d, comp),
                (b"%d" % len(comp), None),
                (b"<< /Producer (strata test) >>", None)]
        pdf, offs = _pdf(objs)
        at = _inside(offs, 2)
        self.assertLess(at, offs[3])
        data = _insert(pdf, [at], [S])
        self.assertEqual(carvepdf.pdf_split(data, 0, S), [(at, S)])

    def test_an_incremental_update_is_followed_through_prev(self):
        base, offs = _sample(seed=5)
        old_xref = base.index(b"\nxref\n") + 1
        update = bytearray(base)
        new = len(update)
        update += b"7 0 obj\n<< /Note (update) >>\nendobj\n"
        xref = len(update)
        update += b"xref\n7 1\n%010d 00000 n \n" % new
        update += (b"trailer\n<< /Size 8 /Root 1 0 R /Prev %d >>\n"
                   % old_xref)
        update += b"startxref\n%d\n%%%%EOF\n" % xref
        update = bytes(update)
        at = _inside(offs, 3)
        data = _insert(update, [at], [2 * S])
        self.assertEqual(carvepdf.pdf_split(data, 0, S), [(at, 2 * S)])
        self.assertEqual(carvepdf.pdf_split(update, 0, S, confirm=True), [])

    def test_cross_reference_streams_are_not_attempted(self):
        pdf, offs = _sample()
        data = _insert(pdf, [_inside(offs, 3)], [S])
        self.assertIsNone(carvepdf.pdf_split(
            data.replace(b"/Type /Catalog", b"/Type /XRef"), 0, S))


class Refusals(unittest.TestCase):

    def test_a_wrong_object_offset_with_no_gap_is_not_confirmed(self):
        pdf, offs = _sample()
        bad = pdf.replace(b"%010d 00000 n" % offs[3],
                          b"%010d 00000 n" % (offs[3] + 1))
        self.assertNotEqual(bad, pdf)
        self.assertIsNone(carvepdf.pdf_split(bad, 0, S, confirm=True))

    def test_a_wrong_startxref_is_not_confirmed(self):
        pdf, _ = _sample()
        n = pdf.rindex(b"startxref\n") + 10
        bad = pdf[:n] + b"7" + pdf[n:]
        self.assertIsNone(carvepdf.pdf_split(bad, 0, S))
        self.assertIsNone(carvepdf.pdf_split(bad, 0, S, confirm=True))

    def test_two_gaps_in_one_stream_are_not_confirmed(self):
        pdf, offs = _sample(seed=6)
        a = _inside(offs, 3)
        data = _insert(pdf, [a, a + S], [S, S])
        self.assertIsNone(carvepdf.pdf_split(data, 0, S))

    def test_a_gap_inside_the_xref_table_is_not_confirmed(self):
        pdf, _ = _sample(seed=6)
        at = (pdf.index(b"\nxref\n") // S + 1) * S
        if at < len(pdf) - 20:
            self.assertIsNone(carvepdf.pdf_split(_insert(pdf, [at], [S]),
                                                 0, S))

    def test_a_corrupt_stream_is_not_confirmed(self):
        pdf, offs = _sample(seed=9)
        at = _inside(offs, 3)
        data = bytearray(_insert(pdf, [at], [S]))
        data[at + S + 300] ^= 0xFF           # damage the stream itself
        self.assertIsNone(carvepdf.pdf_split(bytes(data), 0, S))

    def test_sections_that_all_point_on_do_not_run_away(self):
        # Each section's /Prev names the next sector, so every later
        # section is a candidate from every earlier one: the chains to try
        # grow exponentially. The search gives up quickly instead.
        import time
        out = bytearray(b"%PDF-1.4\n")
        out += b" " * (S - len(out))
        for i in range(30):
            sec = (b"xref\n0 1\n0000000000 65535 f \ntrailer\n"
                   b"<< /Size 1 /Prev %d >>\nstartxref\n0\n%%%%EOF\n"
                   % (S * (i + 2)))
            out += sec + b" " * (S - len(sec))
        out += (b"xref\n0 1\n0000000000 65535 f \ntrailer\n"
                b"<< /Size 1 /Prev 512 >>\nstartxref\n512\n%%EOF")
        t = time.time()
        self.assertIsNone(carvepdf.pdf_split(bytes(out), 0, S))
        self.assertLess(time.time() - t, 5)

    def test_junk_never_raises(self):
        for blob in (b"", b"%PDF-", b"%PDF-1.4\nstartxref\n0\n%%EOF\n",
                     b"%PDF-1.4\nxref\ntrailer\n<<\n",
                     b"%PDF-1.4\n" + _noise(3000, 1) + b"startxref\n9\n%%EOF"):
            self.assertIsNone(carvepdf.pdf_split(blob, 0, S))


class RejoinNeverWrong(unittest.TestCase):
    """PDFs cut at random sectors with noise between the pieces. Some
    cannot be rejoined (two breaks in one stream, a break in the xref
    table, a break after a stream with several boundaries left); none may
    be rejoined wrongly."""

    def test_random_gaps(self):
        rng = random.Random(77)
        rejoined = refused = 0
        for trial in range(40):
            sizes = [rng.choice([700, 1500, 2600, 4000])
                     for _ in range(rng.randint(2, 5))]
            pdf, offs = _sample(seed=trial, streams=sizes)
            sectors = (len(pdf) - 30) // S
            cuts = sorted(rng.sample(range(1, sectors + 1),
                                     min(sectors, rng.randint(1, 4))))
            data = _insert(pdf, [c * S for c in cuts],
                           [rng.randint(1, 4) * S for _ in cuts],
                           seed=trial)
            got = carvepdf.pdf_split(data, 0, S, confirm=True)
            if got is None:
                refused += 1
                continue
            self.assertEqual(_apply(data, got), pdf, (trial, cuts, got))
            rejoined += 1
        self.assertGreater(rejoined, 12)
        self.assertGreater(refused, 0)


if __name__ == "__main__":
    unittest.main()
