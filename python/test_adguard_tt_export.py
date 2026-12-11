"""Tests for the Python version against a fake AdGuard server. Run:
    python3 -m unittest discover -s python
"""

import base64
import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import adguard_tt_export as m

LOCATIONS = {"locations": [
    {"id": "gb", "country_code": "GB", "city_name": "London", "premium_only": False,
     "endpoints": [{"domain_name": "gb.example", "remote_identifier": "x.adguard.io",
                    "ipv4_address": "203.0.113.10", "alt_ipv4_address": None, "ipv6_address": None}],
     "relay_endpoints": []},
    {"id": "jp", "country_code": "JP", "city_name": "Tokyo", "premium_only": True,
     "endpoints": [{"domain_name": "jp.example", "ipv4_address": "203.0.113.20"}]},
]}


class Fake(BaseHTTPRequestHandler):
    polls = 0

    def log_message(self, *a):
        pass

    def send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/oauth/device_authorization":
            f = self.form()
            if f.get("client_id") != m.CLIENT_ID:
                return self.send(400, {"error": "invalid_request"})
            return self.send(200, {"device_code": "dc1", "user_code": "ABCD", "expires_in": 30, "interval": 0,
                                   "verification_uri_complete": "https://auth.example/device_code?user_code=ABCD"})
        if u.path == "/oauth/token":
            f = self.form()
            want = "Basic " + base64.b64encode((m.CLIENT_ID + ":").encode()).decode()
            if self.headers.get("Authorization") != want or f.get("device_code") != "dc1":
                return self.send(401, {"error": "invalid_client"})
            Fake.polls += 1
            if Fake.polls < 2:
                return self.send(400, {"error": "authorization_pending"})
            return self.send(200, {"access_token": "at1"})
        if u.path == "/api/v1/proxy_credentials":
            if q.get("token") != "vt1" or not q.get("app_id"):
                return self.send(401, {})
            return self.send(200, {"result": {"username": "user1", "credentials": "pw1", "expires_in_sec": 604800}})
        self.send(404, {})

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/account/api/1.0/products/licenses/vpn.json":
            if self.headers.get("Authorization") != "Bearer at1":
                return self.send(401, {})
            return self.send(200, {"token": "vt1", "tokens": [
                {"token": "vt1", "license_status": "VALID", "time_expires_iso": "2030-12-24T00:00:00Z"}]})
        if u.path == "/api/v2/locations/android":
            if q.get("token") != "vt1":
                return self.send(403, {})
            return self.send(200, LOCATIONS)
        self.send(404, {})


class FlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{cls.srv.server_port}"
        m.API_BASE = m.AUTH_BASE = base
        m.POLL_INTERVAL = 0.01

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_full_export(self):
        with tempfile.TemporaryDirectory() as d:
            state, out = os.path.join(d, "state.json"), os.path.join(d, "out.json")
            with contextlib.redirect_stderr(io.StringIO()):
                m.main(["-state", state, "-o", out, "-no-browser"])
            obs = json.load(open(out))["outbounds"]
            self.assertEqual([o["tag"] for o in obs], ["🇬🇧 London"])  # premium Tokyo skipped
            self.assertEqual(obs[0], {
                "type": "trusttunnel", "tag": "🇬🇧 London", "server": "203.0.113.10", "server_port": 443,
                "username": "user1", "password": "pw1",
                "tls": {"enabled": True, "server_name": "gb.example", "insecure": True}})
            st = json.load(open(state))
            self.assertEqual(st["vpn_token"], "vt1")
            self.assertEqual(len(st["app_id"]), 16)
            self.assertEqual(oct(os.stat(state).st_mode & 0o777), "0o600")

            # second run: no sign-in, saved password reused, -premium adds Tokyo
            Fake.polls = -100  # a sign-in now would never finish
            with contextlib.redirect_stderr(io.StringIO()):
                m.main(["-state", state, "-o", out, "-premium"])
            self.assertEqual(len(json.load(open(out))["outbounds"]), 2)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                m.main(["status", "-state", state])
            self.assertIn("Proxy username is the VPN token: no", buf.getvalue())
            self.assertNotIn("pw1", buf.getvalue())
            Fake.polls = 0


class BuildTest(unittest.TestCase):
    def test_names_and_options(self):
        locs = [{"country_code": "nl", "city_name": "Amsterdam",
                 "endpoints": [{"domain_name": "a", "ipv4_address": "1.1.1.1", "ipv6_address": "2001:db8::1"},
                               {"server_name": "b", "alt_ipv4_address": "1.1.1.2"},
                               {"ipv4_address": "1.1.1.3"}],
                 "relay_endpoints": [{"domain_name": "r", "ipv4_address": "1.1.1.9"}]}]
        tags = [o["tag"] for o in m.build(locs, "u", "p", relay=True, ipv6=True)]
        self.assertEqual(tags, ["🇳🇱 Amsterdam", "🇳🇱 Amsterdam IPv6", "🇳🇱 Amsterdam 2", "🇳🇱 Amsterdam relay"])

    def test_reads_go_state_time(self):
        st = {"proxy_password": "x", "proxy_fetched_at": "2099-01-01T00:00:00.123456789Z",
              "proxy_expires_in_sec": 1}
        self.assertGreater(m.proxy_remaining(st), 0)


if __name__ == "__main__":
    unittest.main()
