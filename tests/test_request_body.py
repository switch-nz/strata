"""Request bodies (engine.server Handler._body): the length is checked
before anything is read, so a client cannot make the engine read an
unbounded body into memory, and a body that is not a JSON object is refused
rather than treated as an empty request."""

import http.client
import json
import os
import socket
import sys
import threading
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import server                                         # noqa: E402


class Bodies(unittest.TestCase):

    def setUp(self):
        saved_bound = dict(server._BOUND)
        saved_token = server.access_token()
        self.addCleanup(lambda: server._BOUND.update(saved_bound))
        self.addCleanup(lambda: server.set_access_token(saved_token))
        self.httpd = server._Server(("127.0.0.1", 0), server.Handler)
        self.port = self.httpd.server_address[1]
        server.set_bound_address("127.0.0.1", self.port)
        server.set_access_token(None)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def post(self, body=b"", headers=None, path="/api/state"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.putrequest("POST", path, skip_accept_encoding=True)
        h = {"Host": "127.0.0.1:%d" % self.port,
             "Content-Type": "application/json"}
        h.update(headers if headers is not None
                 else {"Content-Length": str(len(body))})
        for k, v in h.items():
            c.putheader(k, v)
        c.endheaders()
        if body:
            c.send(body)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def test_oversized_body_refused_unread(self):
        # Claims far more than it sends: refused on the header alone.
        r, data = self.post(headers={
            "Content-Length": str(server.MAX_BODY + 1)})
        self.assertEqual(r.status, 413)
        self.assertIn("larger than", json.loads(data)["error"])
        self.assertEqual(r.getheader("Connection"), "close")

    def test_non_numeric_length_refused(self):
        for v in ("abc", "-5", "1e3", "12 34"):
            r, _ = self.post(headers={"Content-Length": v})
            self.assertEqual(r.status, 400, v)

    def test_chunked_body_refused(self):
        r, _ = self.post(headers={"Transfer-Encoding": "chunked"})
        self.assertEqual(r.status, 411)

    def test_invalid_json_refused(self):
        for b in (b"{not json", b"[1, 2]", b"\"text\"", b"null"):
            r, _ = self.post(b)
            self.assertEqual(r.status, 400, b)

    def test_object_and_empty_bodies_reach_the_api(self):
        for b in (b"{}", b""):
            r, _ = self.post(b, path="/api/no-such-route")
            self.assertNotIn(r.status, (400, 411, 413), b)
        r, _ = self.post(headers={}, path="/api/no-such-route")
        self.assertNotIn(r.status, (400, 411, 413))

    def test_body_at_the_limit_is_read(self):
        old = server.MAX_BODY
        server.MAX_BODY = 64
        self.addCleanup(setattr, server, "MAX_BODY", old)
        body = json.dumps({"pad": "x" * 40}).encode()
        self.assertLessEqual(len(body), 64)
        r, _ = self.post(body, path="/api/no-such-route")
        self.assertNotIn(r.status, (400, 413))
        r, _ = self.post(json.dumps({"pad": "x" * 60}).encode())
        self.assertEqual(r.status, 413)

    def exchange(self, headers, body):
        """Send everything, then read to the end of the connection. A reset
        at any point raises."""
        with socket.create_connection(("127.0.0.1", self.port), 10) as c:
            c.sendall(("POST /api/state HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                       "Content-Type: application/json\r\n%s\r\n\r\n"
                       % (self.port, headers)).encode())
            c.sendall(body)
            c.shutdown(socket.SHUT_WR)
            got = b""
            while True:
                piece = c.recv(65536)
                if not piece:
                    return got
                got += piece

    def test_refusal_reaches_a_client_that_sends_the_whole_body(self):
        # Closing with the body unread resets the connection, and the client
        # sees that instead of the reason.
        size = server.MAX_BODY + 1
        got = self.exchange("Content-Length: %d" % size, b"x" * size)
        self.assertTrue(got.startswith(b"HTTP/1.1 413 "), got[:60])
        self.assertIn(b"larger than", got)

    def test_refusal_of_a_chunked_body_reaches_the_client(self):
        body = b"800000\r\n" + b"x" * 0x800000 + b"\r\n0\r\n\r\n"
        got = self.exchange("Transfer-Encoding: chunked", body)
        self.assertTrue(got.startswith(b"HTTP/1.1 411 "), got[:60])

    def test_client_that_never_sends_the_body_is_refused_and_closed(self):
        self.addCleanup(setattr, server, "_LINGER_SECONDS",
                        server._LINGER_SECONDS)
        server._LINGER_SECONDS = 0.2
        with socket.create_connection(("127.0.0.1", self.port), 10) as c:
            c.sendall(("POST /api/state HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                       "Content-Length: %d\r\n\r\n"
                       % (self.port, server.MAX_BODY + 1)).encode())
            got = b""
            while True:
                piece = c.recv(65536)
                if not piece:
                    break
                got += piece
        self.assertTrue(got.startswith(b"HTTP/1.1 413 "), got[:60])


class Endless:
    """A client that never stops sending. Counts what is read from it."""

    def __init__(self):
        self.taken = 0

    def read1(self, n):
        self.taken += n
        return b"x" * n


class DiscardLimits(unittest.TestCase):
    """What the server reads is measured on its own side. What the client
    sees when it is cut off depends on timing: the end of the connection or
    a reset, whichever it reads first."""

    def discard(self, length=None):
        ours, theirs = socket.socketpair()
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        h = types.SimpleNamespace(connection=ours, rfile=Endless())
        server._discard_unread_body(h, length)
        return h.rfile.taken

    def limits(self, size, seconds):
        for name, value in (("_LINGER_BYTES", size),
                            ("_LINGER_SECONDS", seconds)):
            self.addCleanup(setattr, server, name, getattr(server, name))
            setattr(server, name, value)

    def test_stops_at_the_byte_limit(self):
        self.limits(100000, 60)
        self.assertEqual(self.discard(), 100000)
        self.assertEqual(self.discard(1 << 40), 100000)

    def test_stops_at_the_length_the_client_gave(self):
        self.limits(100000, 60)
        self.assertEqual(self.discard(70000), 70000)

    def test_stops_at_the_time_limit(self):
        self.limits(1 << 60, 0.2)
        self.assertGreater(self.discard(), 0)       # and returns at all


if __name__ == "__main__":
    unittest.main()
