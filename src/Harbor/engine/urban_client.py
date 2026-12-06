"""Urban VPN protocol client - reverse engineered from the Chrome extension v5.14.4.

No browser, no extension, no app: this speaks the public API that the extension
itself uses. Verified live against Urban's servers.

Flow:
  B1 POST {account}/registrations/clientApps/URBAN_VPN_BROWSER_EXTENSION/users/anonymous
       body {"clientApp":{"name","browser"}}
       -> {"type":"anonm","value":"<authToken>","owner":{"type":"ANONYMOUS"},"expired":false}
          (anonymous signup, no account needed; no expirationTime, just an `expired` flag)
  B2 POST {security}/security/tokens/accs
       header Authorization: Bearer <authToken>
       body {"type":"accs","clientApp":{"name"}}
       -> {"token":{...}} == {"type":"accs","value":"<JWT>","expirationTime":<ms>,
           "features":[{"key":"autoserver"}],"locations":[{"countryCode":".."}],...}
  B3 GET  {stats}/entrypoints/autoserver | countries | streamingservers
       header Authorization: Bearer <securityToken>, X-Client-App, Accept: application/json
       server = {"name":"p-au22","address":{"primary":{"host":"..","port":8081}},
                 "signature":"<base64>","country":{"code":{"iso2":"AU"}}, ...}
  B4 POST {security}/security/tokens/accs-proxy
       header Authorization: Bearer <securityToken>      <-- required; the extension's
                                                              interceptor adds it silently
       body {"type":"accs-proxy","clientApp":{"name"},"signature":"<B3.signature>"}
       -> {"value":"<proxyToken>"}

Use the proxy with:
    host:port           = B3.address.primary.host / .port   (usually :8081, scheme http)
    Proxy-Authorization = Basic base64("<proxyToken>:1")    <-- password is always "1"
"""

from __future__ import annotations

import gzip
import http.client
import ipaddress
import json
import os
import secrets
import select
import socket
import ssl
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

CLIENT_APP = "URBAN_VPN_BROWSER_EXTENSION"
BROWSER = "CHROME"

ACCOUNT_API = "https://api-pro.urban-vpn.com/rest/v1"
SECURITY_API = "https://api-pro.urban-vpn.com/rest/v1"
STATS_API = "https://stats.urban-vpn.com/api/rest/v2"

# Only these hosts may ever be contacted by this module.
ALLOWED_HOSTS = frozenset({"api-pro.urban-vpn.com", "stats.urban-vpn.com"})
ALLOWED_ENTRYPOINTS = frozenset({"autoserver", "countries", "streamingservers"})
CACHEABLE_ENTRYPOINTS = frozenset({"countries", "streamingservers"})

CACHE_NAME = ".urban_session.json"
CACHE_DIR = Path(__file__).resolve().parent

DNS_CACHE_TTL = 60.0
KEEPALIVE_MAX_AGE = 50.0
ENTRYPOINT_CACHE_TTL = 600.0
TOKEN_SKEW_SECONDS = 60.0
SIGNATURE_SKEW_SECONDS = 90.0


class UrbanError(RuntimeError):
    pass


class UrbanHTTPError(UrbanError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _is_public_ip(raw_ip: str) -> bool:
    ip = ipaddress.ip_address(raw_ip)
    return not (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


_DNS_LOCK = threading.Lock()
_DNS_CACHE: dict[tuple[str, int], tuple[float, list[tuple[int, int, int, tuple]]]] = {}


def _resolve_validated(hostname: str, port: int, *, force: bool = False):
    """Resolve hostname and verify every returned IP is globally routable."""
    now = time.monotonic()
    key = (hostname, port)
    if not force:
        with _DNS_LOCK:
            cached = _DNS_CACHE.get(key)
            if cached and cached[0] > now:
                return cached[1]

    try:
        infos = socket.getaddrinfo(
            hostname, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
    except OSError as exc:
        raise UrbanError(f"DNS lookup failed for {hostname}: {exc}") from None

    if not infos:
        raise UrbanError(f"DNS lookup returned no addresses for {hostname}")

    validated = []
    for family, socktype, proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if not _is_public_ip(ip_str):
            raise UrbanError(f"refusing private/reserved address for {hostname}: {ip_str}")
        validated.append((family, socktype, proto, sockaddr))

    with _DNS_LOCK:
        _DNS_CACHE[key] = (now + DNS_CACHE_TTL, validated)
    return validated


def _invalidate_dns(hostname: str, port: int) -> None:
    with _DNS_LOCK:
        _DNS_CACHE.pop((hostname, port), None)


def _assert_allowed(url: str) -> tuple[str, int, str]:
    """Reject anything that is not https to a whitelisted public host (anti-SSRF)."""
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https":
        raise UrbanError(f"refusing non-https URL: {url}")
    if p.hostname not in ALLOWED_HOSTS:
        raise UrbanError(f"refusing non-whitelisted host: {p.hostname}")
    port = p.port or 443
    _resolve_validated(p.hostname, port)
    target_path = p.path or "/"
    if p.query:
        target_path = f"{target_path}?{p.query}"
    return p.hostname, port, target_path


_SSL_LOCK = threading.Lock()
_SSL_CONTEXT: ssl.SSLContext | None = None


def _get_ssl_context() -> ssl.SSLContext:
    """Reuse a single SSLContext so OS cert stores and TLS sessions are cached."""
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        with _SSL_LOCK:
            if _SSL_CONTEXT is None:
                _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


class _VerifiedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to pre-validated public IPs (no DNS TOCTOU)."""

    def connect(self) -> None:
        if self.host not in ALLOWED_HOSTS:
            raise UrbanError(f"refusing non-whitelisted host: {self.host}")
        addrs = _resolve_validated(self.host, self.port)
        last_err: OSError | None = None
        raw_sock: socket.socket | None = None
        for family, socktype, proto, sockaddr in addrs:
            s: socket.socket | None = None
            try:
                s = socket.socket(family, socktype, proto)
                s.settimeout(self.timeout)
                try:
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                s.connect(sockaddr)
                raw_sock = s
                break
            except OSError as exc:
                last_err = exc
                if s is not None:
                    s.close()
        if raw_sock is None:
            _invalidate_dns(self.host, self.port)
            raise UrbanError(f"cannot connect to {self.host}:{self.port}: {last_err}") from None
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except OSError as exc:
            raw_sock.close()
            raise UrbanError(f"TLS handshake failed for {self.host}: {exc}") from None


def _is_conn_alive(conn: http.client.HTTPSConnection) -> bool:
    sock = conn.sock
    if sock is None:
        return False
    try:
        r, _, x = select.select([sock], [], [sock], 0)
        return not r and not x
    except (OSError, ValueError):
        return False


_POOL_LOCK = threading.Lock()
_HTTPS_POOL: dict[tuple[str, int], list[tuple[float, _VerifiedHTTPSConnection]]] = {}
_MAX_POOL_PER_HOST = 4


def _checkout_https(host: str, port: int, timeout: float) -> tuple[_VerifiedHTTPSConnection, bool]:
    now = time.monotonic()
    key = (host, port)
    stale: list[_VerifiedHTTPSConnection] = []
    chosen: _VerifiedHTTPSConnection | None = None
    with _POOL_LOCK:
        bucket = _HTTPS_POOL.get(key)
        while bucket:
            ts, conn = bucket.pop()
            if now - ts <= KEEPALIVE_MAX_AGE and _is_conn_alive(conn):
                chosen = conn
                break
            stale.append(conn)
    for c in stale:
        try:
            c.close()
        except OSError:
            pass
    if chosen is not None:
        if chosen.sock is not None:
            chosen.sock.settimeout(timeout)
        chosen.timeout = timeout
        return chosen, True
    return _VerifiedHTTPSConnection(host, port, timeout=timeout, context=_get_ssl_context()), False


def _checkin_https(host: str, port: int, conn: _VerifiedHTTPSConnection) -> None:
    if conn.sock is None:
        return
    evicted: _VerifiedHTTPSConnection | None = None
    with _POOL_LOCK:
        bucket = _HTTPS_POOL.setdefault((host, port), [])
        if len(bucket) >= _MAX_POOL_PER_HOST:
            _, evicted = bucket.pop(0)
        bucket.append((time.monotonic(), conn))
    if evicted is not None:
        try:
            evicted.close()
        except OSError:
            pass


def _request(method: str, base: str, path: str, *, body=None, headers=None, timeout: float = 15):
    url = base + path
    host, port, target_path = _assert_allowed(url)
    data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
    hdrs = {
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Connection": "keep-alive",
    }
    if data is not None:
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(data))
    if headers:
        hdrs.update(headers)

    for attempt in (1, 2):
        conn, reused = (_checkout_https(host, port, timeout)
                        if attempt == 1
                        else (_VerifiedHTTPSConnection(
                            host, port, timeout=timeout, context=_get_ssl_context()
                        ), False))
        try:
            conn.request(method, target_path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
        except UrbanError:
            conn.close()
            raise
        except (http.client.HTTPException, OSError) as exc:
            conn.close()
            if reused and attempt == 1:
                continue
            raise UrbanError(f"{method} {url} failed: {exc}") from None

        will_close = resp.will_close
        if will_close:
            conn.close()
        else:
            _checkin_https(host, port, conn)

        if raw and (resp.getheader("Content-Encoding") or "").lower() == "gzip":
            try:
                raw = gzip.decompress(raw)
            except (OSError, EOFError) as exc:
                raise UrbanError(f"{method} {url} returned invalid gzip body: {exc}") from None

        if resp.status >= 400:
            raise UrbanHTTPError(
                resp.status,
                f"{method} {url} -> {resp.status} {resp.reason}: {raw[:400]!r}",
            )

        if not raw:
            return {}
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise UrbanError(f"{method} {url} returned invalid JSON: {exc}") from None

    raise UrbanError(f"{method} {url} failed after retry")


def _cache_path() -> Path:
    path = (CACHE_DIR / CACHE_NAME).resolve()
    if path.parent != CACHE_DIR:  # defensive: never escape our own directory
        raise UrbanError("cache path escaped its directory")
    return path


class UrbanClient:
    def __init__(self, cache_path: Path | None = None, *, allow_private: bool = False):
        self._lock = threading.RLock()
        self._path = cache_path if cache_path is not None else _cache_path()
        self._allow_private = allow_private
        self.auth_token = None      # {"value", "expirationTime"?, "expired"}
        self.security_token = None
        self._entrypoint_cache: dict[str, tuple[float, dict]] = {}
        self._load()

    # ---- persistence -------------------------------------------------
    def _load(self):
        with self._lock:
            if not self._path.is_file():
                return
            try:
                d = json.loads(self._path.read_text("utf-8"))
            except (OSError, ValueError):
                return
            if isinstance(d, dict):
                self.auth_token = d.get("auth_token")
                self.security_token = d.get("security_token")

    def save(self):
        with self._lock:
            payload = json.dumps(
                {"auth_token": self.auth_token, "security_token": self.security_token},
                indent=2,
            )
            parent = self._path.parent
            tmp_path: str | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    "w", encoding="utf-8", dir=parent, prefix=".urban_tmp_", delete=False
                ) as tmp:
                    tmp_path = tmp.name
                    tmp.write(payload)
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
                os.replace(tmp_path, self._path)
            except OSError:
                if tmp_path:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                raise

    @staticmethod
    def _valid(tok, skew_seconds: float = TOKEN_SKEW_SECONDS) -> bool:
        """Auth tokens carry `expired`; security tokens carry `expirationTime` in ms."""
        if not isinstance(tok, dict) or not tok.get("value") or tok.get("expired"):
            return False
        exp = tok.get("expirationTime")
        if exp is None:
            return True
        try:
            return float(exp) > (time.time() + skew_seconds) * 1000.0
        except (TypeError, ValueError):
            return False

    @staticmethod
    def signature_valid(server: dict | None, skew_seconds: float = SIGNATURE_SKEW_SECONDS) -> bool:
        """Check whether a server descriptor still has a non-expired signature."""
        if not isinstance(server, dict) or not server.get("signature"):
            return False
        exp = server.get("signatureExpirationTime")
        if exp is None:
            return True
        try:
            return float(exp) > (time.time() + skew_seconds) * 1000.0
        except (TypeError, ValueError):
            return False

    # ---- B1 ----------------------------------------------------------
    def register_anonymous(self):
        with self._lock:
            body = _request(
                "POST", ACCOUNT_API,
                f"/registrations/clientApps/{CLIENT_APP}/users/anonymous",
                body={"clientApp": {"name": CLIENT_APP, "browser": BROWSER}},
            )
            if not body.get("value"):
                raise UrbanError(f"anonymous registration returned no token: {body}")
            self.auth_token = body
            self.security_token = None
            self.save()
            return self.auth_token

    # ---- B2 ----------------------------------------------------------
    def get_security_token(self, *, force: bool = False):
        with self._lock:
            if not force and self._valid(self.security_token):
                return self.security_token
            if not self._valid(self.auth_token):
                self.register_anonymous()

            for attempt in (1, 2):
                try:
                    body = _request(
                        "POST", SECURITY_API, "/security/tokens/accs",
                        body={"type": "accs", "clientApp": {"name": CLIENT_APP}},
                        headers={"Authorization": f"Bearer {self.auth_token['value']}"},
                    )
                    break
                except UrbanHTTPError as exc:
                    if exc.status in (401, 403) and attempt == 1:
                        # Cached anonymous auth_token was revoked server-side; re-register.
                        self.register_anonymous()
                        continue
                    raise

            token = body.get("token") or body
            if not isinstance(token, dict) or not token.get("value"):
                raise UrbanError(f"security token request failed: {body}")
            self.security_token = token
            self.save()
            return token

    def _authed_request(self, method: str, api_base: str, path: str, *, body=None, headers=None):
        """Send an API call authenticated with security_token, refreshing once on 401/403."""
        for attempt in (1, 2):
            sec_val = self.get_security_token(force=(attempt > 1))["value"]
            hdrs = {"Authorization": f"Bearer {sec_val}"}
            if headers:
                hdrs.update(headers)
            try:
                return _request(method, api_base, path, body=body, headers=hdrs)
            except UrbanHTTPError as exc:
                if exc.status in (401, 403) and attempt == 1:
                    continue
                raise

    # ---- B3 ----------------------------------------------------------
    def _entrypoint(self, name: str, *, force: bool = False):
        if name not in ALLOWED_ENTRYPOINTS:
            raise UrbanError(f"unknown entrypoint: {name}")
        cacheable = name in CACHEABLE_ENTRYPOINTS
        if cacheable and not force:
            with self._lock:
                cached = self._entrypoint_cache.get(name)
                if cached and cached[0] > time.monotonic():
                    return cached[1]

        data = self._authed_request(
            "GET", STATS_API, f"/entrypoints/{name}",
            headers={
                "X-Client-App": CLIENT_APP,
                "pragma": "no-cache",
                "cache-control": "no-cache",
            },
        )
        if cacheable:
            with self._lock:
                self._entrypoint_cache[name] = (time.monotonic() + ENTRYPOINT_CACHE_TTL, data)
        return data

    def get_countries(self, *, force: bool = False):
        data = self._entrypoint("countries", force=force)
        if not force:
            elements = data.get("countries", {}).get("elements") or []
            sample = next(
                (s for c in elements for s in (c.get("servers", {}).get("elements") or [])),
                None,
            )
            if sample is not None and not self.signature_valid(sample):
                data = self._entrypoint("countries", force=True)
        return data

    def get_autoserver(self):
        return self._entrypoint("autoserver", force=True)

    def get_streaming_servers(self, *, force: bool = False):
        return self._entrypoint("streamingservers", force=force)

    # ---- B4 ----------------------------------------------------------
    def get_proxy_token(self, signature: str):
        body = self._authed_request(
            "POST", SECURITY_API, "/security/tokens/accs-proxy",
            body={"type": "accs-proxy", "clientApp": {"name": CLIENT_APP},
                  "signature": signature},
        )
        if not body.get("value"):
            raise UrbanError(f"proxy token request failed: {body}")
        return body

    # ---- helpers -----------------------------------------------------
    @staticmethod
    def _weighted_choice(servers: list[dict]) -> dict:
        if len(servers) == 1:
            return servers[0]
        weights = []
        total = 0
        for s in servers:
            try:
                w = max(int(s.get("weight") or 1), 1)
            except (TypeError, ValueError):
                w = 1
            weights.append(w)
            total += w
        pick = secrets.randbelow(total)
        acc = 0
        for s, w in zip(servers, weights):
            acc += w
            if pick < acc:
                return s
        return servers[-1]

    def _usable_for(self, server: dict, blocked: set[tuple[str, int]], allow_private: bool) -> bool:
        opts = self.endpoint_options(server, allow_private=allow_private)
        return bool(opts) and any((h, p) not in blocked for _, h, p in opts)

    def find_server(self, country_code: str | None, server_name: str) -> dict | None:
        """Re-fetch a specific server descriptor by name so its signature stays fresh."""
        elements = self.get_countries(force=True).get("countries", {}).get("elements") or []
        want_cc = (country_code or "").strip().lower()
        for c in elements:
            cc = c.get("code", {}).get("iso2", "")
            if want_cc and cc.lower() != want_cc:
                continue
            for srv in c.get("servers", {}).get("elements") or []:
                if srv.get("name") == server_name and self.signature_valid(srv):
                    return srv
        return None

    def pick_endpoint(
        self,
        country: str | None = None,
        *,
        exclude=(),
        prefer_not=(),
        allow_private: bool | None = None,
    ):
        """Return (country_code, server_dict) for the auto server or a named country."""
        allow_priv = self._allow_private if allow_private is None else allow_private
        excluded = set(exclude)
        avoid = excluded | set(prefer_not)

        if country is None:
            auto_srv = self.get_autoserver().get("server")
            if auto_srv and self._usable_for(auto_srv, avoid, allow_priv):
                return auto_srv["country"]["code"]["iso2"], auto_srv
            auto_cc = (
                auto_srv.get("country", {}).get("code", {}).get("iso2")
                if isinstance(auto_srv, dict) else None
            )
            if auto_cc:
                try:
                    return self.pick_endpoint(
                        auto_cc, exclude=excluded, prefer_not=prefer_not, allow_private=allow_priv
                    )
                except UrbanError:
                    pass
            # Fall back across all accessible countries before reusing an excluded auto server.
            elements = self.get_countries().get("countries", {}).get("elements") or []
            pool = [
                (c["code"]["iso2"], srv)
                for c in elements
                for srv in (c.get("servers", {}).get("elements") or [])
                if self._usable_for(srv, avoid, allow_priv)
            ]
            if not pool:
                pool = [
                    (c["code"]["iso2"], srv)
                    for c in elements
                    for srv in (c.get("servers", {}).get("elements") or [])
                    if self._usable_for(srv, excluded, allow_priv)
                ]
            if pool:
                idx = secrets.randbelow(len(pool))
                return pool[idx]
            if auto_srv and self.endpoint_options(auto_srv, allow_private=allow_priv):
                return auto_srv["country"]["code"]["iso2"], auto_srv
            raise UrbanError("no usable auto server found")

        needle = country.strip().lower()
        for c in self.get_countries().get("countries", {}).get("elements") or []:
            code = c.get("code") or {}
            cc = (code.get("iso2") or "").lower()
            cc3 = (code.get("iso3") or "").lower()
            title = (c.get("title") or "").lower()
            if needle in (cc, cc3, title):
                servers = [
                    s for s in (c.get("servers", {}).get("elements") or [])
                    if self.endpoint_options(s, allow_private=allow_priv)
                ]
                if not servers:
                    continue
                tier1 = [s for s in servers if self._usable_for(s, avoid, allow_priv)]
                tier2 = tier1 or [s for s in servers if self._usable_for(s, excluded, allow_priv)]
                candidates = tier2 or servers
                return code["iso2"], self._weighted_choice(candidates)
        raise UrbanError(f"country not found: {country}")

    @staticmethod
    def endpoint_options(server: dict, *, allow_private: bool = False):
        """Return [(scheme, host, port)] candidates parsed from a server entry."""
        if not isinstance(server, dict):
            return []
        cfg = server.get("portRange") or {}
        try:
            lo, hi = int(cfg.get("from") or 0), int(cfg.get("to") or 0)
        except (TypeError, ValueError):
            lo, hi = 0, 0
        scheme = str(server.get("scheme") or "http").lower()
        if scheme not in ("http", "https"):
            scheme = "http"
        address = server.get("address") or {}
        addrs = [address.get("primary")]
        addrs += address.get("secondary") or []
        out = []
        seen = set()
        for addr in addrs:
            if not isinstance(addr, dict):
                continue
            host = str(addr.get("host") or "").strip()
            if not host:
                continue
            if not allow_private:
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    pass
                else:
                    if not _is_public_ip(host):
                        continue
            if hi >= lo > 0:
                port = lo + secrets.randbelow(hi - lo + 1)
            else:
                try:
                    port = int(addr.get("port") or 0)
                except (TypeError, ValueError):
                    port = 0
            if 1 <= port <= 65535 and (scheme, host, port) not in seen:
                seen.add((scheme, host, port))
                out.append((scheme, host, port))
        return out


def main():
    """CLI: inspect the endpoints available to an anonymous client."""
    import argparse

    ap = argparse.ArgumentParser(description="Urban VPN protocol client")
    ap.add_argument("--list-countries", action="store_true")
    ap.add_argument("--autoserver", action="store_true")
    ap.add_argument("--country", help="show servers for one country")
    ap.add_argument("--proxy-token", action="store_true",
                    help="fetch a live proxy token for the chosen server")
    ap.add_argument("--reauth", action="store_true",
                    help="force registering a fresh anonymous user")
    ap.add_argument("--json", action="store_true",
                    help="print machine-readable JSON (used by the Harbor client)")
    args = ap.parse_args()

    c = UrbanClient()
    if args.reauth:
        c.register_anonymous()
    c.get_security_token()

    chosen_server = None
    if args.autoserver or not (args.list_countries or args.country):
        s = c.get_autoserver()["server"]
        chosen_server = s
        print(f"auto server: {s['name']} ({s['country']['code']['iso2']}) "
              f"{c.endpoint_options(s)}")

    if args.list_countries:
        elements = sorted(c.get_countries()["countries"]["elements"], key=lambda x: x["title"])
        if args.json:
            print(json.dumps([
                {
                    "code": e["code"]["iso2"],
                    "name": e["title"],
                    "servers": len(e["servers"]["elements"]),
                    "access": e["accessType"],
                }
                for e in elements
            ]))
        else:
            for e in elements:
                print(f"  {e['code']['iso2']}  {e['title']:<32} "
                      f"{len(e['servers']['elements']):>2} servers  {e['accessType']}")

    if args.country:
        cc, server = c.pick_endpoint(args.country)
        chosen_server = server
        print(f"{cc}/{server['name']} options={c.endpoint_options(server)}")

    if args.proxy_token and chosen_server is not None:
        tok = c.get_proxy_token(chosen_server["signature"])
        print(f"  proxy token acquired ({len(tok['value'])} chars), password='1'")


if __name__ == "__main__":
    main()
