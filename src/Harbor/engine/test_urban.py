"""Unit and protocol integration tests for urban_client and urban_proxy (stdlib only)."""

from __future__ import annotations

import base64
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import urban_client as uc
import urban_proxy as up


def _make_server(name: str, host: str, port: int, cc: str = "AU", weight: int = 1, sig_ttl_s: float = 1800.0):
    return {
        "name": name,
        "weight": weight,
        "signature": f"sig-{name}",
        "signatureExpirationTime": (time.time() + sig_ttl_s) * 1000.0,
        "country": {"code": {"iso2": cc, "iso3": "AUS"}},
        "address": {"primary": {"host": host, "port": port}},
    }


class ClientUnitTests(unittest.TestCase):
    def test_ssrf_blocks_non_https_and_private_ips(self):
        with self.assertRaises(uc.UrbanError):
            uc._assert_allowed("http://api-pro.urban-vpn.com/rest/v1")
        with self.assertRaises(uc.UrbanError):
            uc._assert_allowed("https://evil.example.com/rest/v1")

        for bad_ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1"):
            fake_info = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (bad_ip, 443))]
            uc._invalidate_dns("api-pro.urban-vpn.com", 443)
            with mock.patch("socket.getaddrinfo", return_value=fake_info):
                with self.assertRaises(uc.UrbanError):
                    uc._assert_allowed("https://api-pro.urban-vpn.com/rest/v1")

    def test_endpoint_options_filters_private_ips_by_default(self):
        srv = _make_server("p-local", "127.0.0.1", 8081)
        self.assertEqual(uc.UrbanClient.endpoint_options(srv), [])
        self.assertEqual(
            uc.UrbanClient.endpoint_options(srv, allow_private=True),
            [("http", "127.0.0.1", 8081)],
        )

    def test_token_reauth_on_401_and_countries_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "session.json"
            client = uc.UrbanClient(cache_path=cache_file)
            # Seed a stale server-revoked auth_token with expired=False (no expirationTime).
            client.auth_token = {"value": "revoked-anon", "expired": False}
            client.save()

            calls = []

            def fake_request(method, base, path, *, body=None, headers=None, timeout=15):
                calls.append((method, path, (headers or {}).get("Authorization")))
                if path.endswith("/users/anonymous"):
                    return {"value": "fresh-anon", "expired": False}
                if path == "/security/tokens/accs":
                    if headers["Authorization"] == "Bearer revoked-anon":
                        raise uc.UrbanHTTPError(401, "revoked auth token")
                    return {
                        "token": {
                            "value": "sec-jwt-1",
                            "expirationTime": (time.time() + 3600) * 1000,
                            "expired": False,
                        }
                    }
                if path == "/entrypoints/countries":
                    return {
                        "countries": {
                            "elements": [
                                {
                                    "title": "Australia",
                                    "code": {"iso2": "AU", "iso3": "AUS"},
                                    "accessType": "ACCESSIBLE",
                                    "servers": {
                                        "elements": [
                                            _make_server("p-au1", "1.1.1.1", 8081),
                                            _make_server("p-au2", "8.8.8.8", 8081),
                                        ]
                                    },
                                }
                            ]
                        }
                    }
                raise AssertionError(f"unexpected path: {path}")

            with mock.patch("urban_client._request", side_effect=fake_request):
                cc1, s1 = client.pick_endpoint("australia", exclude={("1.1.1.1", 8081)})
                cc2, s2 = client.pick_endpoint("AUS", exclude={("1.1.1.1", 8081)})

            self.assertEqual(cc1, "AU")
            self.assertEqual(s1["name"], "p-au2")
            self.assertEqual(cc2, "AU")
            self.assertEqual(s2["name"], "p-au2")
            # /entrypoints/countries must be fetched only ONCE thanks to caching.
            country_fetches = [c for c in calls if c[1] == "/entrypoints/countries"]
            self.assertEqual(len(country_fetches), 1)
            self.assertEqual(client.auth_token["value"], "fresh-anon")


class UpstreamConcurrencyTests(unittest.TestCase):
    def test_sticky_refresh_rotation_and_thundering_herd_reject(self):
        s1 = _make_server("p-au1", "127.0.0.1", 19001)
        s2 = _make_server("p-au2", "127.0.0.1", 19002)
        servers = [s1, s2]

        fake_client = mock.MagicMock()
        fake_client.signature_valid.return_value = True
        fake_client.endpoint_options.side_effect = (
            lambda srv, allow_private=False: uc.UrbanClient.endpoint_options(srv, allow_private=allow_private)
        )

        pick_calls = 0
        tok_calls = 0
        lock = threading.Lock()

        def pick_endpoint(country=None, *, exclude=(), prefer_not=(), allow_private=None):
            nonlocal pick_calls
            with lock:
                pick_calls += 1
            time.sleep(0.01)
            avoid = set(exclude) | set(prefer_not)
            for srv in servers:
                hp = (srv["address"]["primary"]["host"], srv["address"]["primary"]["port"])
                if hp not in avoid:
                    return "AU", srv
            return "AU", servers[0]

        def get_proxy_token(sig):
            nonlocal tok_calls
            with lock:
                tok_calls += 1
                n = tok_calls
            return {"value": f"tok-{sig}-{n}", "expirationTime": (time.time() + 1800) * 1000}

        fake_client.pick_endpoint.side_effect = pick_endpoint
        fake_client.get_proxy_token.side_effect = get_proxy_token

        upstream = up.UrbanUpstream(
            "AU", rotate_seconds=0, client=fake_client, prewarm_count=0, allow_private_upstream=True
        )
        try:
            h1, p1, a1 = upstream.endpoint()
            self.assertEqual((h1, p1), ("127.0.0.1", 19001))
            self.assertEqual(pick_calls, 1)
            self.assertEqual(tok_calls, 1)

            # Force token expiry with --rotate 0: must refresh ONLY token on SAME server!
            upstream._expires = time.monotonic() - 1.0
            h1b, p1b, a1b = upstream.endpoint()
            self.assertEqual((h1b, p1b), ("127.0.0.1", 19001))
            self.assertNotEqual(a1, a1b)
            self.assertEqual(pick_calls, 1)  # Did NOT switch server!
            self.assertEqual(tok_calls, 2)

            # Enable --rotate 5 and simulate rotation deadline: must switch to the OTHER server!
            upstream.rotate_seconds = 5
            upstream._bound_at = time.monotonic() - 6.0
            hr, pr, _ = upstream.endpoint()
            self.assertEqual((hr, pr), ("127.0.0.1", 19002))
            self.assertEqual(pick_calls, 2)

            # Thundering herd: 16 threads simultaneously reject 127.0.0.1:19002.
            barrier = threading.Barrier(16)
            results = []
            res_lock = threading.Lock()

            def worker():
                barrier.wait()
                r = upstream.reject("127.0.0.1", 19002, "HTTP 407")
                with res_lock:
                    results.append(r)

            threads = [threading.Thread(target=worker) for _ in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5)

            self.assertEqual(len(results), 16)
            for h, p, _ in results:
                self.assertEqual((h, p), ("127.0.0.1", 19001))
            # All 16 threads coalesced into a SINGLE pick_endpoint switch!
            self.assertEqual(pick_calls, 3)
        finally:
            upstream.close()


class _EchoTargetServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _EchoTargetHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                try:
                    self.request.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            self.request.sendall(b"ECHO:" + data)


class _MockUpstreamServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, expected_token: str, *, reject_all: bool = False, fragment_connect: bool = False):
        self.expected_auth = base64.b64encode(f"{expected_token}:1".encode()).decode()
        self.reject_all = reject_all
        self.fragment_connect = fragment_connect
        self.seen_requests: list[bytes] = []
        super().__init__(("127.0.0.1", 0), _MockUpstreamHandler)


class _MockUpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        srv: _MockUpstreamServer = self.server  # type: ignore[assignment]
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            try:
                chunk = self.request.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            buf.extend(chunk)
        head, _, rest = bytes(buf).partition(b"\r\n\r\n")
        srv.seen_requests.append(head)

        want_line = f"proxy-authorization: basic {srv.expected_auth}".encode().lower()
        authed = any(line.lower() == want_line for line in head.split(b"\r\n")[1:])
        if srv.reject_all or not authed:
            self.request.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            return

        req_line = head.split(b"\r\n", 1)[0]
        method, target, _ = req_line.split(b" ", 2)
        if method == b"CONNECT":
            host, _, port_s = target.decode().rpartition(":")
            dest = socket.create_connection((host, int(port_s)), timeout=5)
            try:
                if srv.fragment_connect:
                    self.request.sendall(b"HTTP/1.1 200 Connection ")
                    time.sleep(0.01)
                    self.request.sendall(b"established\r\nX-Upstream: mock\r\n\r\n")
                else:
                    self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if rest:
                    dest.sendall(rest)
                up._relay(self.request, dest)
            finally:
                dest.close()
        else:
            cl = 0
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    cl = int(line.partition(b":")[2].strip())
            body = bytearray(rest)
            while len(body) < cl:
                chunk = self.request.recv(65536)
                if not chunk:
                    break
                body.extend(chunk)
            payload = f"method={method.decode()} target={target.decode()} len={len(body)}".encode()
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Connection: close\r\n"
                b"Content-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload
            )
            self.request.sendall(resp)


class ProxyProtocolIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.echo_srv = _EchoTargetServer(("127.0.0.1", 0), _EchoTargetHandler)
        self.echo_port = self.echo_srv.server_address[1]
        threading.Thread(
            target=self.echo_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()

        self.bad_up = _MockUpstreamServer("tok-bad", reject_all=True)
        self.good_up = _MockUpstreamServer("tok-good", fragment_connect=True)
        threading.Thread(
            target=self.bad_up.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        threading.Thread(
            target=self.good_up.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()

        s_bad = _make_server("p-bad", "127.0.0.1", self.bad_up.server_address[1])
        s_good = _make_server("p-good", "127.0.0.1", self.good_up.server_address[1])

        fake_client = mock.MagicMock()
        fake_client.signature_valid.return_value = True
        fake_client.endpoint_options.side_effect = (
            lambda srv, allow_private=False: uc.UrbanClient.endpoint_options(srv, allow_private=allow_private)
        )

        def pick_endpoint(country=None, *, exclude=(), prefer_not=(), allow_private=None):
            excluded = set(exclude)
            for s in (s_bad, s_good):
                hp = ("127.0.0.1", s["address"]["primary"]["port"])
                if hp not in excluded:
                    return "AU", s
            return "AU", s_good

        def get_proxy_token(sig):
            tok = "tok-bad" if sig == "sig-p-bad" else "tok-good"
            return {"value": tok, "expirationTime": (time.time() + 1800) * 1000}

        fake_client.pick_endpoint.side_effect = pick_endpoint
        fake_client.get_proxy_token.side_effect = get_proxy_token

        self.upstream = up.UrbanUpstream(
            "AU", client=fake_client, prewarm_count=2, allow_private_upstream=True
        )
        self.proxy = up.ProxyServer(("127.0.0.1", 0), up.Handler, upstream=self.upstream)
        self.proxy_port = self.proxy.server_address[1]
        threading.Thread(
            target=self.proxy.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()

    def tearDown(self):
        self.upstream.close()
        for srv in (self.proxy, self.bad_up, self.good_up, self.echo_srv):
            srv.shutdown()
            srv.server_close()

    def test_connect_failover_fragmented_headers_pipelining_and_half_close(self):
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=5) as s:
            req = (
                f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.echo_port}\r\n\r\n"
                f"hello-tunnel"
            ).encode()
            s.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += s.recv(4096)
            head, _, tail = buf.partition(b"\r\n\r\n")
            self.assertIn(b"200 Connection Established", head)
            s.shutdown(socket.SHUT_WR)
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                tail += chunk
            self.assertEqual(tail, b"ECHO:hello-tunnel")

    def test_large_plain_post_streams_without_deadlock_and_strips_hop_headers(self):
        payload = b"x" * 300_000
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=10) as s:
            head = (
                f"POST http://example.com/upload HTTP/1.1\r\n"
                f"Host: example.com\r\n"
                f"Proxy-Authorization: Basic c3RhbGU6MQ==\r\n"
                f"Proxy-Connection: keep-alive\r\n"
                f"Connection: keep-alive\r\n"
                f"Content-Length: {len(payload)}\r\n\r\n"
            ).encode()
            s.sendall(head + payload[:10_000])
            time.sleep(0.02)
            s.sendall(payload[10_000:])
            resp = b""
            while True:
                c = s.recv(65536)
                if not c:
                    break
                resp += c

        self.assertIn(b"HTTP/1.1 200 OK", resp)
        self.assertIn(b"method=POST target=http://example.com/upload len=300000", resp)
        forwarded_head = self.good_up.seen_requests[-1].lower()
        self.assertEqual(forwarded_head.count(b"proxy-authorization:"), 1)

    def test_self_loop_and_direct_browser_hit_rejected_with_400(self):
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=5) as s:
            s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{self.proxy_port}\r\n\r\n".encode())
            resp = s.recv(4096)
        self.assertTrue(resp.startswith(b"HTTP/1.1 400 Bad Request"))

        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=5) as s:
            s.sendall(
                f"CONNECT 127.0.0.1:{self.proxy_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.proxy_port}\r\n\r\n".encode()
            )
            resp = s.recv(4096)
        self.assertTrue(resp.startswith(b"HTTP/1.1 400 Bad Request"))

    def test_duplicate_port_bind_rejected(self):
        with self.assertRaises(OSError):
            dup = up.ProxyServer(("127.0.0.1", self.proxy_port), up.Handler, upstream=self.upstream)
            dup.server_close()

    def test_relay_exits_on_idle_timeout(self):
        a1, a2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        try:
            with mock.patch.object(up, "RELAY_IDLE_TIMEOUT", 0.05):
                t0 = time.monotonic()
                up._relay(a1, b1)
                elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.5)
        finally:
            for sock in (a1, a2, b1, b2):
                sock.close()


if __name__ == "__main__":
    unittest.main()
