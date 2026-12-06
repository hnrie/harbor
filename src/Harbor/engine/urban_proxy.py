"""Urban VPN -> local HTTP/HTTPS proxy, using the API only.

No extension, no desktop app, no browser. Urban VPN's extension is just a thin
client over the API this module speaks (see urban_client.py): it points Chrome at
one of Urban's proxy servers and answers the 407 with a per-user token.

This program does the same thing outside the browser and exposes a normal HTTP
proxy on localhost, so curl, a browser, or any app can use it.

    python urban_proxy.py --country AU            # bind 127.0.0.1:8899
    curl -x http://127.0.0.1:8899 https://api.ipify.org

Options:
    --country CC      ISO2 code or "auto"        (default: auto = nearest server)
    --host ADDR       listen address             (default: 127.0.0.1)
    --port N          listen port                (default: 8899)
    --rotate SECONDS  switch to a new server every N seconds (default: 0 = never)
"""

from __future__ import annotations

import argparse
import base64
import os
import select
import selectors
import socket
import socketserver
import threading
import time

import urban_client as uc

BUFSIZE = 131072
MAX_HEADER_BYTES = 65536
HEADER_TIMEOUT = 30.0
CONNECT_TIMEOUT = 10.0
RELAY_IDLE_TIMEOUT = 60.0
HALF_CLOSE_TIMEOUT = 5.0

UPSTREAM: "UrbanUpstream | None" = None


def _configure_socket(sock: socket.socket, *, timeout: float | None = None) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass
    sock.settimeout(timeout)


def _is_socket_alive(sock: socket.socket) -> bool:
    try:
        r, _, x = select.select([sock], [], [sock], 0)
        return not r and not x
    except (OSError, ValueError):
        return False


def _close_quietly(sock: socket.socket | None) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


class UrbanUpstream:
    """Holds the current proxy server, fresh proxy token, and warm TCP pool."""

    TOKEN_TTL = 300.0        # refresh proxy token early
    SOFT_REFRESH_LEAD = 45.0 # proactive background refresh window during active traffic
    BAN_TTL = 300.0          # cooldown for servers that fail or reject credentials
    POOL_MAX_AGE = 20.0      # max idle lifetime of pre-warmed upstream TCP sockets

    def __init__(
        self,
        country: str,
        rotate_seconds: int = 0,
        *,
        client: uc.UrbanClient | None = None,
        prewarm_count: int = 3,
        allow_private_upstream: bool = False,
    ):
        self.country = country
        self.rotate_seconds = max(0, int(rotate_seconds))
        self._client = (
            client
            if client is not None
            else uc.UrbanClient(allow_private=allow_private_upstream)
        )
        self._prewarm_count = max(0, int(prewarm_count))
        self._allow_private = allow_private_upstream

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._cc: str | None = None
        self._server: dict | None = None
        self._host: str | None = None
        self._port: int | None = None
        self._auth: str | None = None
        self._expires = 0.0
        self._bound_at = 0.0
        self._banned: dict[tuple[str, int], float] = {}
        self._refreshing = False
        self._closed = False

        self._pool_lock = threading.Lock()
        self._pool_target: tuple[str, int] | None = None
        self._pool: list[tuple[float, socket.socket]] = []
        self._warming = 0

    # -- token & server selection ---------------------------------------
    def _prune_bans_locked(self, now: float) -> set[tuple[str, int]]:
        expired = [ep for ep, until in self._banned.items() if until <= now]
        for ep in expired:
            del self._banned[ep]
        return set(self._banned.keys())

    def _has_usable_locked(self, now: float) -> bool:
        if self._host is None or self._port is None or self._auth is None:
            return False
        if (self._host, self._port) in self._banned and self._banned[(self._host, self._port)] > now:
            return False
        if now >= self._expires:
            return False
        if self.rotate_seconds and (now - self._bound_at) >= self.rotate_seconds:
            return False
        return True

    def _needs_soft_refresh_locked(self, now: float) -> bool:
        if self._expires - now <= self.SOFT_REFRESH_LEAD:
            return True
        if self.rotate_seconds > 15 and (self.rotate_seconds - (now - self._bound_at)) <= 10.0:
            return True
        return False

    def _compute_expiry(self, now_mono: float, tok_obj: dict) -> float:
        ttl = float(self.TOKEN_TTL)
        exp_ms = tok_obj.get("expirationTime") if isinstance(tok_obj, dict) else None
        if exp_ms is not None:
            try:
                wall_left = (float(exp_ms) / 1000.0) - time.time() - 60.0
                ttl = max(15.0, min(ttl, wall_left))
            except (TypeError, ValueError):
                pass
        return now_mono + ttl

    @staticmethod
    def _encode_auth(token: str) -> str:
        return base64.b64encode(f"{token}:1".encode("utf-8")).decode("ascii")

    def _fetch_next(
        self,
        *,
        force_new_server: bool,
        prefer_rotate: bool,
        banned: set[tuple[str, int]],
        cur_cc: str | None,
        cur_server: dict | None,
        cur_host: str | None,
        cur_port: int | None,
        cur_bound_at: float,
    ):
        # Sticky refresh: when not rotating and current server is healthy, refresh only the token.
        can_reuse = (
            not force_new_server
            and not prefer_rotate
            and cur_server is not None
            and cur_host is not None
            and cur_port is not None
            and (cur_host, cur_port) not in banned
        )
        if can_reuse:
            srv = cur_server
            if not self._client.signature_valid(srv):
                srv = self._client.find_server(cur_cc, srv.get("name", ""))
            if srv is not None and self._client.signature_valid(srv):
                try:
                    tok_obj = self._client.get_proxy_token(srv["signature"])
                    now_m = time.monotonic()
                    return (
                        cur_cc,
                        srv,
                        cur_host,
                        cur_port,
                        self._encode_auth(tok_obj["value"]),
                        self._compute_expiry(now_m, tok_obj),
                        cur_bound_at,
                    )
                except uc.UrbanError:
                    pass  # Fall through to picking a fresh server.

        prefer_not = {(cur_host, cur_port)} if (prefer_rotate and cur_host and cur_port) else set()
        country_arg = None if self.country in ("auto", "") else self.country
        cc, server = self._client.pick_endpoint(
            country_arg,
            exclude=banned,
            prefer_not=prefer_not,
            allow_private=self._allow_private,
        )
        all_opts = self._client.endpoint_options(server, allow_private=self._allow_private)
        options = [o for o in all_opts if (o[1], o[2]) not in banned and (o[1], o[2]) not in prefer_not]
        if not options:
            options = [o for o in all_opts if (o[1], o[2]) not in banned]
        if not options:
            options = all_opts
        if not options:
            raise uc.UrbanError(f"no usable endpoint for {server.get('name')}")

        _scheme, host, port = options[0]
        tok_obj = self._client.get_proxy_token(server["signature"])
        now_m = time.monotonic()
        if (host, port) != (cur_host, cur_port):
            print(f"[urban] bound {cc}/{server['name']} -> {host}:{port}", flush=True)
        return (
            cc,
            server,
            host,
            port,
            self._encode_auth(tok_obj["value"]),
            self._compute_expiry(now_m, tok_obj),
            now_m,
        )

    def _do_refresh(self, *, force_new_server: bool, prefer_rotate: bool) -> None:
        with self._cond:
            now = time.monotonic()
            banned = self._prune_bans_locked(now)
            snap = (self._cc, self._server, self._host, self._port, self._bound_at)
        try:
            next_state = self._fetch_next(
                force_new_server=force_new_server,
                prefer_rotate=prefer_rotate,
                banned=banned,
                cur_cc=snap[0],
                cur_server=snap[1],
                cur_host=snap[2],
                cur_port=snap[3],
                cur_bound_at=snap[4],
            )
        except Exception:
            with self._cond:
                self._refreshing = False
                self._cond.notify_all()
            raise

        cc, srv, host, port, auth, expires, bound_at = next_state
        with self._cond:
            self._cc = cc
            self._server = srv
            self._host = host
            self._port = port
            self._auth = auth
            self._expires = expires
            self._bound_at = bound_at
            self._refreshing = False
            self._cond.notify_all()
        self._set_pool_target(host, port)

    def _bg_refresh_worker(self, prefer_rotate: bool) -> None:
        try:
            self._do_refresh(force_new_server=False, prefer_rotate=prefer_rotate)
        except Exception as exc:
            print(f"[urban] background refresh warning: {exc}", flush=True)

    # -- warm TCP socket pool -------------------------------------------
    def _set_pool_target(self, host: str, port: int) -> None:
        if self._closed:
            return
        to_close: list[socket.socket] = []
        with self._pool_lock:
            if self._pool_target != (host, port):
                self._pool_target = (host, port)
                to_close = [s for _, s in self._pool]
                self._pool.clear()
        for s in to_close:
            _close_quietly(s)
        self._trigger_replenish()

    def _evict_pool_for(self, host: str, port: int) -> None:
        to_close: list[socket.socket] = []
        with self._pool_lock:
            if self._pool_target == (host, port):
                self._pool_target = None
                to_close = [s for _, s in self._pool]
                self._pool.clear()
        for s in to_close:
            _close_quietly(s)

    def _trigger_replenish(self) -> None:
        if self._closed or self._prewarm_count <= 0:
            return
        to_spawn = 0
        with self._pool_lock:
            if self._pool_target is None:
                return
            now = time.monotonic()
            fresh = [(ts, s) for ts, s in self._pool if now - ts <= self.POOL_MAX_AGE]
            stale = [s for ts, s in self._pool if now - ts > self.POOL_MAX_AGE]
            self._pool = fresh
            deficit = self._prewarm_count - (len(self._pool) + self._warming)
            if deficit > 0:
                to_spawn = deficit
                self._warming += to_spawn
            target = self._pool_target
        for s in stale:
            _close_quietly(s)
        for _ in range(to_spawn):
            threading.Thread(
                target=self._warm_one, args=(target,), daemon=True
            ).start()

    def _warm_one(self, target: tuple[str, int]) -> None:
        sock: socket.socket | None = None
        try:
            if not self._closed:
                sock = socket.create_connection(target, timeout=CONNECT_TIMEOUT)
                _configure_socket(sock, timeout=None)
        except OSError:
            _close_quietly(sock)
            sock = None
        finally:
            keep = False
            with self._pool_lock:
                self._warming = max(0, self._warming - 1)
                if (
                    sock is not None
                    and not self._closed
                    and self._pool_target == target
                    and len(self._pool) < self._prewarm_count
                ):
                    self._pool.append((time.monotonic(), sock))
                    keep = True
            if sock is not None and not keep:
                _close_quietly(sock)

    def _pop_pooled_socket(self, host: str, port: int) -> socket.socket | None:
        now = time.monotonic()
        stale: list[socket.socket] = []
        chosen: socket.socket | None = None
        with self._pool_lock:
            if self._pool_target == (host, port):
                while self._pool:
                    ts, sock = self._pool.pop()
                    if now - ts <= self.POOL_MAX_AGE and _is_socket_alive(sock):
                        chosen = sock
                        break
                    stale.append(sock)
        for s in stale:
            _close_quietly(s)
        if chosen is not None:
            self._trigger_replenish()
        return chosen

    # -- public API -----------------------------------------------------
    def endpoint(self, force: bool = False) -> tuple[str, int, str]:
        """Return (host, port, basic_auth_value) for the current upstream."""
        do_sync = False
        prefer_rotate = False
        spawn_bg = False
        bg_rotate = False

        with self._cond:
            now = time.monotonic()
            self._prune_bans_locked(now)

            if force:
                while self._refreshing:
                    self._cond.wait()
                now = time.monotonic()
                self._prune_bans_locked(now)
                self._refreshing = True
                do_sync = True
                prefer_rotate = True
            else:
                if not self._has_usable_locked(now):
                    while self._refreshing:
                        self._cond.wait()
                    now = time.monotonic()
                    self._prune_bans_locked(now)
                    if self._has_usable_locked(now):
                        return self._host, self._port, self._auth  # type: ignore[return-value]
                    prefer_rotate = bool(
                        self.rotate_seconds
                        and self._host is not None
                        and (now - self._bound_at) >= self.rotate_seconds
                    )
                    self._refreshing = True
                    do_sync = True
                else:
                    res = (self._host, self._port, self._auth)
                    if not self._refreshing and self._needs_soft_refresh_locked(now):
                        self._refreshing = True
                        spawn_bg = True
                        bg_rotate = bool(
                            self.rotate_seconds
                            and (self.rotate_seconds - (now - self._bound_at)) <= 10.0
                        )

        if spawn_bg:
            threading.Thread(
                target=self._bg_refresh_worker, args=(bg_rotate,), daemon=True
            ).start()
            return res  # type: ignore[return-value]

        if do_sync:
            self._do_refresh(force_new_server=force, prefer_rotate=prefer_rotate)
            with self._cond:
                return self._host, self._port, self._auth  # type: ignore[return-value]

        return res  # type: ignore[return-value]

    def reject(self, host: str, port: int, reason: str = "refused credentials") -> tuple[str, int, str]:
        """Mark (host, port) unhealthy and return another server without thundering-herd storms."""
        self._evict_pool_for(host, port)
        with self._cond:
            now = time.monotonic()
            self._prune_bans_locked(now)
            self._banned[(host, port)] = now + self.BAN_TTL

            # If a concurrent thread already switched to a different healthy server, reuse it.
            if (self._host, self._port) != (host, port) and self._has_usable_locked(now):
                return self._host, self._port, self._auth  # type: ignore[return-value]

            while self._refreshing:
                self._cond.wait()

            now = time.monotonic()
            self._prune_bans_locked(now)
            if (self._host, self._port) != (host, port) and self._has_usable_locked(now):
                return self._host, self._port, self._auth  # type: ignore[return-value]

            print(f"[urban] upstream {host}:{port} {reason}, switching", flush=True)
            self._refreshing = True

        self._do_refresh(force_new_server=True, prefer_rotate=True)
        with self._cond:
            return self._host, self._port, self._auth  # type: ignore[return-value]

    def connect_upstream(self, host: str, port: int) -> tuple[socket.socket, bool]:
        """Return (connected_socket, was_from_warm_pool)."""
        pooled = self._pop_pooled_socket(host, port)
        if pooled is not None:
            pooled.settimeout(CONNECT_TIMEOUT)
            return pooled, True
        self._trigger_replenish()
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        _configure_socket(sock, timeout=CONNECT_TIMEOUT)
        return sock, False

    def close(self) -> None:
        self._closed = True
        with self._pool_lock:
            self._pool_target = None
            socks = [s for _, s in self._pool]
            self._pool.clear()
        for s in socks:
            _close_quietly(s)


def _http_error(code: int, title: str, detail: str) -> bytes:
    body = detail.encode("utf-8", errors="replace")
    return (
        f"HTTP/1.1 {code} {title}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Connection: close\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode("ascii") + body


def _bad_gateway(reason: str) -> bytes:
    return _http_error(502, "Bad Gateway", reason)


def _status_code(status_line: bytes) -> int:
    parts = status_line.split(None, 2)
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return 0


def _is_refused(status_line: bytes) -> bool:
    return _status_code(status_line) in (407, 403)


def _split_head(buf: bytes | bytearray) -> tuple[bytes, bytes] | None:
    idx = buf.find(b"\r\n\r\n")
    if idx != -1:
        return bytes(buf[:idx]), bytes(buf[idx + 4:])
    idx = buf.find(b"\n\n")
    if idx != -1:
        return bytes(buf[:idx]).replace(b"\n", b"\r\n"), bytes(buf[idx + 2:])
    return None


def _parse_connect_target(raw_target: bytes) -> tuple[str, int] | None:
    try:
        text = raw_target.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        host = text[1:end]
        rest = text[end + 1:]
        if not rest:
            port_s = "443"
        elif rest.startswith(":"):
            port_s = rest[1:]
        else:
            return None
        host_fmt = f"[{host}]"
    elif ":" in text:
        host, _, port_s = text.rpartition(":")
        host_fmt = host
    else:
        host = text
        host_fmt = host
        port_s = "443"
    if not host or any(ch.isspace() or ch in "/\\" for ch in host):
        return None
    try:
        port = int(port_s)
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None
    return f"{host_fmt}:{port}", port


def _relay(sock_a: socket.socket, sock_b: socket.socket) -> None:
    """Bidirectional zero-allocation socket relay with idle timeout and half-close support."""
    sock_a.settimeout(RELAY_IDLE_TIMEOUT)
    sock_b.settimeout(RELAY_IDLE_TIMEOUT)
    buf = bytearray(BUFSIZE)
    view = memoryview(buf)
    sel = selectors.DefaultSelector()
    sel.register(sock_a, selectors.EVENT_READ, sock_b)
    sel.register(sock_b, selectors.EVENT_READ, sock_a)
    half_closed = False
    try:
        while sel.get_map():
            wait = HALF_CLOSE_TIMEOUT if half_closed else RELAY_IDLE_TIMEOUT
            events = sel.select(timeout=wait)
            if not events:
                return
            for key, _ in events:
                src: socket.socket = key.fileobj  # type: ignore[assignment]
                dst: socket.socket = key.data
                try:
                    n = src.recv_into(view)
                except OSError:
                    return
                if n == 0:
                    try:
                        sel.unregister(src)
                    except (KeyError, ValueError):
                        pass
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    half_closed = True
                    continue
                try:
                    dst.sendall(view[:n])
                except OSError:
                    return
    finally:
        sel.close()


class Handler(socketserver.BaseRequestHandler):
    @property
    def _upstream(self) -> UrbanUpstream:
        up = getattr(self.server, "upstream", None) or UPSTREAM
        if up is None:
            raise uc.UrbanError("proxy upstream not initialized")
        return up

    def handle(self):
        _configure_socket(self.request, timeout=HEADER_TIMEOUT)
        parsed = self._read_head()
        if parsed is None:
            return
        head_block, leftover = parsed
        lines = head_block.split(b"\r\n")
        parts = lines[0].split(b" ")
        if len(parts) != 3 or not parts[2].upper().startswith(b"HTTP/"):
            self._send_raw(_http_error(400, "Bad Request", "malformed HTTP request line"))
            return

        method, raw_target, version = parts
        method_up = method.upper()
        if method_up == b"CONNECT":
            parsed_target = _parse_connect_target(raw_target)
            if parsed_target is None:
                self._send_raw(_http_error(400, "Bad Request", "invalid CONNECT target"))
                return
            target_str, _ = parsed_target
            if self._is_self_target(target_str):
                self._send_raw(_http_error(400, "Bad Request", "refusing proxy loop to self"))
                return
            try:
                upstream = self._upstream
                host, port, auth = upstream.endpoint()
            except Exception as exc:
                self._fail(f"upstream unavailable: {exc}")
                return
            self._do_connect(upstream, target_str, leftover, host, port, auth)
        else:
            kept_blob, host_hdr, content_len, is_chunked = self._prepare_plain_headers(lines[1:])
            host_hdr_s = host_hdr.decode("latin1", errors="ignore")
            if raw_target.startswith(b"/"):
                if not host_hdr or self._is_self_target(host_hdr_s):
                    self._send_raw(_http_error(
                        400, "Bad Request",
                        "This port is an HTTP proxy. Configure it as a proxy (e.g. curl -x http://127.0.0.1:8899 https://api.ipify.org).\n",
                    ))
                    return
                raw_target = b"http://" + host_hdr + raw_target
            else:
                low_t = raw_target.lower()
                if low_t.startswith(b"http://"):
                    authority = raw_target[7:].split(b"/", 1)[0].decode("latin1", errors="ignore")
                    if self._is_self_target(authority):
                        self._send_raw(_http_error(400, "Bad Request", "refusing proxy loop to self"))
                        return
            try:
                upstream = self._upstream
                host, port, auth = upstream.endpoint()
            except Exception as exc:
                self._fail(f"upstream unavailable: {exc}")
                return
            self._do_plain(
                upstream, method, raw_target, version, kept_blob, content_len, is_chunked, leftover, host, port, auth
            )

    def _send_raw(self, data: bytes) -> None:
        try:
            self.request.sendall(data)
        except OSError:
            pass

    def _is_self_target(self, host_port: str) -> bool:
        try:
            srv_host, srv_port = self.server.server_address[:2]
        except Exception:
            return False
        hp = host_port.strip().lower()
        local_names = {str(srv_host).lower(), "127.0.0.1", "localhost", "[::1]", "::1"}
        if srv_host in ("0.0.0.0", "::"):
            local_names.update({"0.0.0.0", "::"})
        return any(hp == f"{name}:{srv_port}" for name in local_names)

    def _read_head(self) -> tuple[bytes, bytes] | None:
        buf = bytearray()
        while True:
            split = _split_head(buf)
            if split is not None:
                return split
            if len(buf) > MAX_HEADER_BYTES:
                self._send_raw(_http_error(431, "Request Header Fields Too Large", "headers too large"))
                return None
            try:
                chunk = self.request.recv(BUFSIZE)
            except OSError:
                return None
            if not chunk:
                if buf:
                    self._send_raw(_http_error(400, "Bad Request", "incomplete HTTP headers"))
                return None
            buf.extend(chunk)

    def _read_upstream_connect_head(self, up: socket.socket) -> tuple[bytes, bytes] | None:
        buf = bytearray()
        while len(buf) <= MAX_HEADER_BYTES:
            split = _split_head(buf)
            if split is not None:
                return split
            chunk = up.recv(4096)
            if not chunk:
                return None
            buf.extend(chunk)
        return None

    def _do_connect(
        self,
        upstream: UrbanUpstream,
        target_str: str,
        client_leftover: bytes,
        host: str,
        port: int,
        auth: str,
    ):
        target_b = target_str.encode("ascii")
        for attempt in (1, 2):
            used_pooled = True
            while True:
                try:
                    up, was_pooled = (
                        upstream.connect_upstream(host, port)
                        if used_pooled
                        else (socket.create_connection((host, port), timeout=CONNECT_TIMEOUT), False)
                    )
                    if not was_pooled:
                        _configure_socket(up, timeout=CONNECT_TIMEOUT)
                except OSError as exc:
                    if attempt == 1:
                        try:
                            host, port, auth = upstream.reject(host, port, f"unreachable ({exc})")
                        except Exception as r_exc:
                            self._fail(f"cannot reach upstream {host}:{port}: {r_exc}")
                            return
                        break
                    self._fail(f"cannot reach upstream {host}:{port}: {exc}")
                    return

                req_bytes = (
                    b"CONNECT " + target_b + b" HTTP/1.1\r\n"
                    b"Host: " + target_b + b"\r\n"
                    b"Proxy-Authorization: Basic " + auth.encode("ascii") + b"\r\n"
                    b"Proxy-Connection: keep-alive\r\n\r\n"
                )
                try:
                    up.sendall(req_bytes)
                    resp_split = self._read_upstream_connect_head(up)
                except OSError as exc:
                    _close_quietly(up)
                    if was_pooled and used_pooled:
                        used_pooled = False
                        continue
                    if attempt == 1:
                        try:
                            host, port, auth = upstream.reject(host, port, f"dropped CONNECT ({exc})")
                        except Exception as r_exc:
                            self._fail(f"upstream failed during CONNECT: {r_exc}")
                            return
                        break
                    self._fail(f"upstream error during CONNECT: {exc}")
                    return

                if resp_split is None:
                    _close_quietly(up)
                    if was_pooled and used_pooled:
                        used_pooled = False
                        continue
                    if attempt == 1:
                        try:
                            host, port, auth = upstream.reject(host, port, "closed before status")
                        except Exception as r_exc:
                            self._fail(f"upstream closed CONNECT: {r_exc}")
                            return
                        break
                    self._fail("upstream closed connection during CONNECT")
                    return

                resp_head, up_leftover = resp_split
                status_line = resp_head.split(b"\r\n", 1)[0]
                code = _status_code(status_line)
                if code == 200:
                    try:
                        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        if up_leftover:
                            self.request.sendall(up_leftover)
                        if client_leftover:
                            up.sendall(client_leftover)
                        _relay(self.request, up)
                    except OSError:
                        pass
                    finally:
                        _close_quietly(up)
                    return

                _close_quietly(up)
                if _is_refused(status_line) and attempt == 1:
                    try:
                        host, port, auth = upstream.reject(host, port, f"HTTP {code}")
                    except Exception as r_exc:
                        self._fail(f"upstream refused CONNECT and switch failed: {r_exc}")
                        return
                    break

                self._fail(f"upstream refused CONNECT: {status_line[:120]!r}")
                return

    @staticmethod
    def _prepare_plain_headers(header_lines: list[bytes]) -> tuple[bytes, bytes, int, bool]:
        """Strip hop-by-hop headers and extract (kept_headers_blob, host_hdr, content_len, is_chunked)."""
        drop = {"proxy-authorization", "proxy-connection", "connection", "keep-alive"}
        for line in header_lines:
            if b":" in line:
                k, _, v = line.partition(b":")
                if k.strip().lower() == b"connection":
                    for tok in v.split(b","):
                        tok_s = tok.strip().lower().decode("latin1", errors="ignore")
                        if tok_s:
                            drop.add(tok_s)

        kept: list[bytes] = []
        host_val = b""
        content_len = 0
        is_chunked = False
        skip_folded = False
        for line in header_lines:
            if not line:
                continue
            if line[:1] in (b" ", b"\t"):
                if not skip_folded:
                    kept.append(line)
                continue
            if b":" not in line:
                skip_folded = False
                kept.append(line)
                continue
            k, _, v = line.partition(b":")
            k_low = k.strip().lower()
            v_strip = v.strip()
            if k_low == b"host" and not host_val:
                host_val = v_strip
            elif k_low == b"content-length":
                try:
                    content_len = max(0, int(v_strip))
                except ValueError:
                    pass
            elif k_low == b"transfer-encoding" and b"chunked" in v_strip.lower():
                is_chunked = True

            k_str = k_low.decode("latin1", errors="ignore")
            if k_str in drop:
                skip_folded = True
            else:
                skip_folded = False
                kept.append(line)

        blob = (b"\r\n".join(kept) + b"\r\n") if kept else b""
        return blob, host_val, content_len, is_chunked

    def _await_plain_status(
        self, up: socket.socket, pump_body: bool
    ) -> tuple[bytes, bool]:
        """Read until upstream sends its HTTP status line, optionally streaming large request bodies."""
        resp_buf = bytearray()
        streamed_body = False
        if not pump_body:
            while b"\r\n" not in resp_buf and len(resp_buf) <= MAX_HEADER_BYTES:
                chunk = up.recv(BUFSIZE)
                if not chunk:
                    break
                resp_buf.extend(chunk)
            return bytes(resp_buf), False

        sel = selectors.DefaultSelector()
        sel.register(up, selectors.EVENT_READ, "up")
        sel.register(self.request, selectors.EVENT_READ, "client")
        body_buf = bytearray(BUFSIZE)
        body_view = memoryview(body_buf)
        try:
            while b"\r\n" not in resp_buf and len(resp_buf) <= MAX_HEADER_BYTES:
                events = sel.select(timeout=HEADER_TIMEOUT)
                if not events:
                    raise TimeoutError("timed out waiting for upstream HTTP response")
                for key, _ in events:
                    if key.data == "up":
                        chunk = up.recv(BUFSIZE)
                        if not chunk:
                            return bytes(resp_buf), streamed_body
                        resp_buf.extend(chunk)
                    else:
                        n = self.request.recv_into(body_view)
                        if n == 0:
                            try:
                                sel.unregister(self.request)
                            except (KeyError, ValueError):
                                pass
                            try:
                                up.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                        else:
                            up.sendall(body_view[:n])
                            streamed_body = True
        finally:
            sel.close()
        return bytes(resp_buf), streamed_body

    def _do_plain(
        self,
        upstream: UrbanUpstream,
        method: bytes,
        raw_target: bytes,
        version: bytes,
        kept_blob: bytes,
        content_len: int,
        is_chunked: bool,
        leftover: bytes,
        host: str,
        port: int,
        auth: str,
    ):
        if is_chunked:
            pump_body = not leftover.endswith(b"0\r\n\r\n")
        else:
            pump_body = content_len > len(leftover)

        req_line = method + b" " + raw_target + b" " + version + b"\r\n"

        for attempt in (1, 2):
            used_pooled = True
            while True:
                try:
                    up, was_pooled = (
                        upstream.connect_upstream(host, port)
                        if used_pooled
                        else (socket.create_connection((host, port), timeout=CONNECT_TIMEOUT), False)
                    )
                    if not was_pooled:
                        _configure_socket(up, timeout=HEADER_TIMEOUT)
                    else:
                        up.settimeout(HEADER_TIMEOUT)
                except OSError as exc:
                    if attempt == 1:
                        try:
                            host, port, auth = upstream.reject(host, port, f"unreachable ({exc})")
                        except Exception as r_exc:
                            self._fail(f"cannot reach upstream {host}:{port}: {r_exc}")
                            return
                        break
                    self._fail(f"cannot reach upstream {host}:{port}: {exc}")
                    return

                out_head = (
                    req_line
                    + b"Proxy-Authorization: Basic " + auth.encode("ascii") + b"\r\n"
                    + b"Proxy-Connection: close\r\n"
                    + b"Connection: close\r\n"
                    + kept_blob
                    + b"\r\n"
                )
                streamed_more = False
                try:
                    up.sendall(out_head + leftover)
                    initial_resp, streamed_more = self._await_plain_status(up, pump_body)
                except OSError as exc:
                    _close_quietly(up)
                    if was_pooled and used_pooled and not streamed_more:
                        used_pooled = False
                        continue
                    if attempt == 1 and not streamed_more:
                        try:
                            host, port, auth = upstream.reject(host, port, f"error ({exc})")
                        except Exception as r_exc:
                            self._fail(f"upstream failed: {r_exc}")
                            return
                        break
                    self._fail(f"upstream request error: {exc}")
                    return

                if not initial_resp:
                    _close_quietly(up)
                    if was_pooled and used_pooled and not streamed_more:
                        used_pooled = False
                        continue
                    if attempt == 1 and not streamed_more:
                        try:
                            host, port, auth = upstream.reject(host, port, "empty response")
                        except Exception as r_exc:
                            self._fail(f"upstream closed without response: {r_exc}")
                            return
                        break
                    self._fail("upstream closed connection without response")
                    return

                status_line = initial_resp.split(b"\r\n", 1)[0]
                if _is_refused(status_line):
                    _close_quietly(up)
                    if attempt == 1 and not streamed_more:
                        try:
                            host, port, auth = upstream.reject(host, port, f"HTTP {_status_code(status_line)}")
                        except Exception as r_exc:
                            self._fail(f"upstream refused request and switch failed: {r_exc}")
                            return
                        break
                    self._fail(f"upstream refused request: {status_line[:120]!r}")
                    return

                try:
                    self.request.sendall(initial_resp)
                    _relay(self.request, up)
                except OSError:
                    pass
                finally:
                    _close_quietly(up)
                return

    def _fail(self, reason: str):
        print(f"[urban] {reason}", flush=True)
        self._send_raw(_bad_gateway(reason))


class ProxyServer(socketserver.ThreadingTCPServer):
    # On Windows, SO_REUSEADDR allows port hijacking by duplicate instances; use exclusive bind there.
    allow_reuse_address = os.name != "nt"
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True, *, upstream=None):
        self.upstream = upstream
        host = server_address[0]
        if ":" in str(host):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        if self.address_family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()

    def handle_error(self, request, client_address):
        import sys
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def _format_listen_url(host: str, port: int) -> str:
    return f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"


def main():
    global UPSTREAM
    ap = argparse.ArgumentParser(description="Urban VPN -> local HTTP proxy (API only)")
    ap.add_argument("--country", default="auto", help="ISO2 code or 'auto'")
    ap.add_argument("--host", default="127.0.0.1", help="listen address (default loopback)")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--rotate", type=int, default=0, metavar="SECONDS",
                    help="switch to a new server every N seconds")
    args = ap.parse_args()

    UPSTREAM = UrbanUpstream(args.country, args.rotate)
    try:
        host, port, _auth = UPSTREAM.endpoint()
    except Exception as exc:                     # surface provider errors plainly
        UPSTREAM.close()
        print(f"[urban] cannot start: {type(exc).__name__}: {exc}", flush=True)
        return 1
    print(f"[urban] ready via {host}:{port}", flush=True)

    try:
        server = ProxyServer((args.host, args.port), Handler, upstream=UPSTREAM)
    except OSError as exc:
        UPSTREAM.close()
        print(f"[urban] cannot bind {args.host}:{args.port}: {exc}", flush=True)
        return 1

    listen_url = _format_listen_url(args.host, server.server_address[1])
    print(f"[urban] listening on {listen_url}  "
          f"(curl -x {listen_url} https://api.ipify.org)", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\n[urban] stopping")
    finally:
        server.server_close()
        UPSTREAM.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
