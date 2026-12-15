"""Network access token (engine.server): a non-loopback bind requires a
random token on every request, given once through the access link (which
sets a cookie) or as an X-Strata-Token header. A loopback bind, or
--no-token, requires none.
"""

import http.client
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import server                                         # noqa: E402
import run                                                        # noqa: E402


class _Headers(dict):
    def get(self, key, default=None):
        return dict.get(self, key, default)


class _StateMixin(unittest.TestCase):
    """Restore the module-level bind and token so nothing leaks into the
    gate tests that build a Handler without serve()."""

    def setUp(self):
        saved_bound = dict(server._BOUND)
        saved_token = server.access_token()
        self.addCleanup(lambda: server._BOUND.update(saved_bound))
        self.addCleanup(lambda: server.set_access_token(saved_token))


class Configure(_StateMixin):

    def test_loopback_bind_needs_no_token(self):
        for host in ("127.0.0.1", "localhost", "::1", "[::1]", None):
            self.assertIsNone(server.configure_access(host))
            self.assertEqual(server.access_banner(host or "127.0.0.1", 8722),
                             [])

    def test_network_bind_gets_a_random_token(self):
        a = server.configure_access("0.0.0.0")
        b = server.configure_access("0.0.0.0")
        self.assertTrue(a and b)
        self.assertNotEqual(a, b)
        self.assertGreaterEqual(len(a), 32)
        self.assertEqual(server.configure_access("10.0.0.5"),
                         server.access_token())

    def test_given_token_is_used(self):
        self.assertEqual(server.configure_access("0.0.0.0", token="abc"),
                         "abc")

    def test_no_token_opts_out_with_a_warning(self):
        self.assertIsNone(server.configure_access("0.0.0.0",
                                                  require_token=False))
        lines = server.access_banner("0.0.0.0", 8722)
        self.assertEqual(len(lines), 1)
        self.assertIn("WARNING", lines[0])
        self.assertIn("--no-token", lines[0])

    def test_banner_prints_the_link(self):
        server.configure_access("0.0.0.0", token="T0K")
        text = "\n".join(server.access_banner("0.0.0.0", 8722))
        self.assertIn(":8722/?token=T0K", text)
        self.assertIn("http://127.0.0.1:8722/?token=T0K", text)
        server.configure_access("10.0.0.5", token="T0K")
        text = "\n".join(server.access_banner("10.0.0.5", 9000))
        self.assertIn("http://10.0.0.5:9000/?token=T0K", text)
        self.assertNotIn("127.0.0.1", text)

    def test_access_link_brackets_ipv6(self):
        self.assertEqual(server.access_link("fe80::1", 8722, "x"),
                         "http://[fe80::1]:8722/?token=x")


class TokenAllowed(_StateMixin):

    def setUp(self):
        super().setUp()
        server.set_bound_address("0.0.0.0", 8722)
        server.set_access_token("secret-token")

    def test_no_token_refused(self):
        self.assertFalse(server.token_allowed(_Headers()))

    def test_wrong_token_refused(self):
        self.assertFalse(server.token_allowed(
            _Headers({"X-Strata-Token": "nope"})))
        self.assertFalse(server.token_allowed(
            _Headers({"Cookie": "strata_token_8722=nope"})))

    def test_header_accepted(self):
        self.assertTrue(server.token_allowed(
            _Headers({"X-Strata-Token": "secret-token"})))

    def test_cookie_accepted_among_others(self):
        self.assertTrue(server.token_allowed(_Headers(
            {"Cookie": "strata_sid=abc; strata_token_8722=secret-token"})))

    def test_cookie_for_another_port_refused(self):
        self.assertFalse(server.token_allowed(
            _Headers({"Cookie": "strata_token_9000=secret-token"})))

    def test_nothing_required_when_unset(self):
        server.set_access_token(None)
        self.assertTrue(server.token_allowed(_Headers()))


class OverHttp(_StateMixin):
    """A real Handler behind a socket. It listens on loopback but believes
    it is bound to 0.0.0.0, which is what decides the token."""

    def setUp(self):
        super().setUp()
        self.httpd = server._Server(("127.0.0.1", 0), server.Handler)
        self.port = self.httpd.server_address[1]
        server.set_bound_address("0.0.0.0", self.port)
        server.configure_access("0.0.0.0", token="good-token")
        t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        t.start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def get(self, path, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": "127.0.0.1:%d" % self.port}
        h.update(headers or {})
        c.request("GET", path, headers=h)
        r = c.getresponse()
        body = r.read()
        c.close()
        return r, body

    def test_page_without_token_is_refused(self):
        r, body = self.get("/")
        self.assertEqual(r.status, 401)
        self.assertIn("text/html", r.getheader("Content-Type"))
        self.assertIn(b"access link", body)
        self.assertIsNone(r.getheader("Set-Cookie"))

    def test_api_without_token_is_refused(self):
        r, body = self.get("/api/state")
        self.assertEqual(r.status, 401)
        self.assertIn(b"access link", body)

    def test_wrong_token_link_is_refused(self):
        r, _ = self.get("/?token=bad-token")
        self.assertEqual(r.status, 401)

    def test_link_sets_cookie_and_drops_token_from_url(self):
        r, _ = self.get("/?token=good-token")
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/")
        cookie = r.getheader("Set-Cookie")
        self.assertIn("strata_token_%d=good-token" % self.port, cookie)
        self.assertIn("HttpOnly", cookie)
        r, _ = self.get("/", {"Cookie": cookie.split(";")[0]})
        self.assertEqual(r.status, 200)

    def test_link_keeps_other_query_parameters(self):
        r, _ = self.get("/index.html?a=1&token=good-token&b=2")
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/index.html?a=1&b=2")

    def test_link_redirect_stays_on_this_host(self):
        for path, want in (("///evil.example/x?token=good-token",
                            "/evil.example/x"),
                           ("/%0d%0aSet-Cookie:x=1?token=good-token",
                            "/%0d%0aSet-Cookie:x=1"),
                           ("/a\\b?token=good-token", "/a%5Cb")):
            r, _ = self.get(path)
            self.assertEqual(r.status, 303, path)
            self.assertEqual(r.getheader("Location"), want)

    def test_header_reaches_the_api(self):
        r, _ = self.get("/api/state", {"X-Strata-Token": "good-token"})
        self.assertNotEqual(r.status, 401)

    def test_host_gate_still_applies_with_a_good_token(self):
        r, _ = self.get("/?token=good-token", {"Host": "evil.example"})
        self.assertEqual(r.status, 421)

    def test_post_without_token_is_refused(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST", "/api/close", body=b"{}",
                  headers={"Host": "127.0.0.1:%d" % self.port,
                           "Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        c.close()
        self.assertEqual(r.status, 401)


class RunCli(unittest.TestCase):

    def test_browser_url_carries_the_token(self):
        self.assertEqual(run.browser_url("0.0.0.0", 8722, "abc"),
                         "http://127.0.0.1:8722/?token=abc")
        self.assertEqual(run.browser_url("127.0.0.1", 8722, None),
                         "http://127.0.0.1:8722")

    def test_fixed_token_must_be_url_and_cookie_safe(self):
        self.assertTrue(run.valid_token("abcdefghij-_KLMN0123"))
        for bad in ("", "short", "has space in it here", "semi;colon-token-x",
                    "a" * 15):
            self.assertFalse(run.valid_token(bad), bad)


if __name__ == "__main__":
    unittest.main()
