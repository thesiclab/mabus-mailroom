"""`mabus-mailroom google-auth-adapter`: the gateway-side Google credential service.

One process, one Unix socket (``/run/mabus-google-auth/api.sock``), one caller: the write door
(``serve --http-writes --google-auth-socket ...``, uid mabus-mailroom-door, checked with
SO_PEERCRED). The door sends Google API requests it cannot authenticate itself:

    {GET|POST|PATCH|DELETE} /gmail/v1/users/me/messages?q=...
    x-mailroom-alias: work
    content-type: application/json

and the adapter answers with Google's status, content-type and body. Everything credential-shaped
stays here: the OAuth client and each account's refresh token are read from the systemd
credentials directory (:class:`~mabus_mailroom.tokenstore.CredentialsDirStore`, files
``mailroom-client`` and ``mailroom-account-<alias>``, or one ``authorized_user`` file per account
under the second name, which brings its own client), access tokens are refreshed in memory and
attached as ``Authorization: Bearer ...``, and the refresh itself is a POST to the token family
on the same way out. There are two ways to Google:

- through the mabus gate (the default): the adapter opens no network connection of its own, only the
  gate's Unix socket, authenticated with its signed run token (refreshed through the mint's refresh
  socket, never a stale fixed copy);
- ``--direct``: the adapter calls Google's three API hosts itself over TLS, and no other host. It then
  checks each call against the exact list the gate would have checked (``googlewire.DIRECT_CALLS``).

A rotated refresh token lives in memory only: the credentials store is
read-only, exactly like the read-only service copy.

The door can never reach ``/token``, never name a host, never add a header the adapter did not
build, and never leave the fixed Google path families: targets are validated against the same
table the gate's ``google-api`` verb enforces. Redirects are refused, not followed; writes are
never retried; 401 on a read refreshes the access token and repeats that read exactly once.
"""

from __future__ import annotations

import asyncio
import base64
import grp
import json
import logging
import os
import pwd
import signal
import socket
import ssl
import stat
import struct
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx

from .config import Account, Config
from .oauth import AccessTokenCache, OAuthClient, OAuthError, ReauthRequired
from .tokenstore import CLIENT_KEY, CredentialsDirStore, StoreError, TokenStore, account_key
from . import googlewire as gw

log = logging.getLogger("mabus_mailroom")

RUN_TOKEN_MARGIN = 120.0        # refresh this close to expiry
REFRESH_POLL = 30.0             # the background refresher's tick
REFRESH_BACKOFF = (30.0, 60.0, 120.0, 300.0)
GATE_TIMEOUT = httpx.Timeout(120.0, connect=10.0)
STOP_GRACE = 10.0               # how long a running request may still take when the adapter stops


# One authorized_user file: what it must hold, and the keys that tell it from a file with only a refresh token.
LOGIN_FIELDS = ("client_id", "client_secret", "refresh_token")
OWN_CLIENT_KEYS = {"type", "client_id", "client_secret"}


class AdapterError(Exception):
    """Startup-time failure with a message safe to print."""


def token_claim(token: str, name: str):
    """One claim from a JWT payload, UNVERIFIED (refresh scheduling only; the gate verifies)."""
    try:
        payload = token.split(".")[1]
        value = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return value.get(name)
    except (IndexError, ValueError, TypeError):
        return None


def default_token_file() -> str:
    d = os.environ.get("CREDENTIALS_DIRECTORY")
    if not d:
        raise AdapterError("no $CREDENTIALS_DIRECTORY: the unit needs LoadCredential=run-token")
    return os.path.join(d, "run-token")


class RunTokenSource:
    """The signed run token from ``$CREDENTIALS_DIRECTORY/run-token``, refreshed, never fixed.

    Refresh goes to the mint's refresh socket (one JSON line in, one out) and only ever replaces
    the token in memory. A refused or failed refresh keeps the current token: it stays valid
    until ``exp`` and the gate is the authority anyway. Retries back off, so a token the mint
    will not refresh (a fixed service identity) cannot turn into a busy loop.
    """

    def __init__(self, token: str, refresh_socket: str | None = None, clock=time.time):
        self._token = token
        self._socket = refresh_socket
        self._clock = clock
        self._lock = asyncio.Lock()
        self._failures = 0
        self._last_attempt = 0.0

    def _expires_at(self) -> float | None:
        exp = token_claim(self._token, "exp")
        return float(exp) if isinstance(exp, (int, float)) else None

    def _due(self) -> bool:
        exp = self._expires_at()
        if exp is None:
            return False
        return self._clock() >= exp - RUN_TOKEN_MARGIN

    def _backoff(self) -> float:
        return REFRESH_BACKOFF[min(self._failures, len(REFRESH_BACKOFF) - 1)]

    async def get(self) -> str:
        async with self._lock:
            if self._due() and self._clock() >= self._last_attempt + self._backoff():
                await self._refresh_once()
            return self._token

    async def _refresh_once(self) -> bool:
        self._last_attempt = self._clock()
        if not self._socket:
            return False
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(self._socket), timeout=5.0)
        except (OSError, asyncio.TimeoutError) as exc:
            self._failures += 1
            log.warning("run-token refresh connect failed (%s); keeping the current token", type(exc).__name__)
            return False
        try:
            writer.write(json.dumps({"op": "refresh", "token": self._token}).encode() + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
        except (OSError, asyncio.TimeoutError) as exc:
            self._failures += 1
            log.warning("run-token refresh failed (%s); keeping the current token", type(exc).__name__)
            return False
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        try:
            resp = json.loads(line or b"{}")
        except ValueError:
            resp = {}
        if not isinstance(resp, dict) or "token" not in resp:
            self._failures += 1
            reason = str(resp.get("error"))[:200] if isinstance(resp, dict) else "malformed answer"
            log.warning("run-token refresh refused (%s); keeping the current token", reason or "no token")
            return False
        self._token = resp["token"]
        self._failures = 0
        log.info("run token refreshed (exp %s)", token_claim(self._token, "exp"))
        return True

    async def run(self, stop: asyncio.Event) -> None:
        """Background refresher: refresh when due, at most at the backoff pace."""
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=REFRESH_POLL)
            except asyncio.TimeoutError:
                pass
            if stop.is_set():
                return
            if self._due() and self._clock() >= self._last_attempt + self._backoff():
                async with self._lock:
                    await self._refresh_once()


class GoogleWay:
    """What both ways to Google share: one request, a capped answer, no redirect followed."""

    def __init__(self, inner: httpx.AsyncBaseTransport, base_url: str = ""):
        self._client = httpx.AsyncClient(transport=inner, base_url=base_url, timeout=GATE_TIMEOUT,
                                         follow_redirects=False, trust_env=False)

    def check(self, method: str, target: str, body: bytes) -> None:
        """Raise TargetRefused for a call this way does not allow. The gate checks for itself."""

    async def _fetch(self, method: str, family: str, target: str, url: httpx.URL | str, headers: dict[str, str],
                     body: bytes) -> httpx.Response:
        path, _, query = target.partition("?")
        cap = gw.FAMILY_RESPONSE_CAPS[family]
        content_read = family == gw.FAMILY_DRIVE and method == "GET" and (
            path.endswith("/export") or "media" in parse_qs(query).get("alt", ()))
        if content_read:
            from .service import DRIVE_CONTENT_BYTES
            cap = min(cap, DRIVE_CONTENT_BYTES)
        async with self._client.stream(method, url, content=body or None, headers=headers) as response:
            data = bytearray()
            async for chunk in response.aiter_bytes(65536):
                if len(chunk) > cap - len(data):
                    status = 413 if content_read else 502
                    return httpx.Response(status, content=_error_body(status, "response over the byte limit"),
                                          headers={"content-type": "application/json"})
                data.extend(chunk)
            return httpx.Response(response.status_code, content=bytes(data),
                                  headers={"content-type": response.headers.get("content-type", "application/json")})

    async def aclose(self) -> None:
        await self._client.aclose()


def _family(target: str) -> str:
    family = gw.family_of(target.partition("?")[0])
    if family is None:
        raise AdapterError("unrecognized Google destination")
    return family


def _headers(content_type: str | None, authorization: str | None) -> dict[str, str]:
    return {**({"content-type": content_type} if content_type else {}),
            **({"authorization": authorization} if authorization else {})}


class GateClient(GoogleWay):
    """Google calls as ``{METHOD} /google-api{google-path-with-query}`` on the gate socket.

    Exactly three headers are ever sent: the run token (``x-mabus-token``), the body's
    content-type, and — for the API families only — the Google ``Authorization`` the adapter
    itself built. Redirects are never followed; nothing here invents a host or a path.
    """

    def __init__(self, inner: httpx.AsyncBaseTransport, tokens: RunTokenSource):
        super().__init__(inner, "http://mabus-gate")
        self._tokens = tokens

    async def call(self, method: str, target: str, *, body: bytes = b"",
                   content_type: str | None = None, authorization: str | None = None) -> httpx.Response:
        headers = {gw.TOKEN_HEADER: await self._tokens.get(), **_headers(content_type, authorization)}
        return await self._fetch(method, _family(target), target, gw.GATE_ROUTE + target, headers, body)


class GoogleHostsTransport(httpx.AsyncBaseTransport):
    """The only network connections of ``--direct``: HTTPS to Google's three API hosts, certificates checked against
    the system's CAs."""

    def __init__(self, inner: httpx.AsyncBaseTransport | None = None):
        self._inner = inner or httpx.AsyncHTTPTransport(verify=ssl.create_default_context(), trust_env=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if url.scheme != "https" or url.port is not None or url.host not in gw.FAMILY_HOSTS.values():
            raise httpx.UnsupportedProtocol("not one of Google's API hosts")
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class DirectClient(GoogleWay):
    """Google calls straight to Google. The path picks the host; no caller can name one."""

    def __init__(self, inner: httpx.AsyncBaseTransport | None = None):
        super().__init__(GoogleHostsTransport(inner))

    def check(self, method: str, target: str, body: bytes) -> None:
        gw.check_direct_call(method, target, body)

    async def call(self, method: str, target: str, *, body: bytes = b"",
                   content_type: str | None = None, authorization: str | None = None) -> httpx.Response:
        family = _family(target)
        url = httpx.URL(scheme="https", host=gw.FAMILY_HOSTS[family], raw_path=target.encode("ascii"))
        return await self._fetch(method, family, target, url, _headers(content_type, authorization), body)


class TokenUrlTransport(httpx.AsyncBaseTransport):
    """Puts the OAuth token endpoint itself onto the same way out: the adapter's own refresh calls.

    ``oauth.AccessTokenCache`` posts to ``https://oauth2.googleapis.com/token``; this transport
    is the only way out for that request, mapping it to the token family (form body,
    no Authorization header — client credentials stay in the body).
    """

    def __init__(self, gate: GateClient | DirectClient):
        self._gate = gate

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or request.url.host != "oauth2.googleapis.com" \
                or request.url.raw_path != b"/token":
            return httpx.Response(400, json={"error": {"code": 400,
                                                       "message": "this transport only serves POST /token"}})
        body = await gw.request_body(request)
        resp = await self._gate.call(request.method, "/token", body=body,
                                     content_type=request.headers.get("content-type"))
        return httpx.Response(resp.status_code, headers=dict(resp.headers), content=resp.content)


def _error_body(status: int, message: str, reason: str = "mabusGoogleAuth") -> bytes:
    return json.dumps({"error": {"code": status, "message": message[:500],
                                 "errors": [{"reason": reason}]}}).encode()


class _Refused(Exception):
    def __init__(self, status: int, message: str, reason: str = "badRequest"):
        super().__init__(message)
        self.status = status
        self.message = message
        self.reason = reason


class GoogleAuthApp:
    """The adapter's request logic, socket-free: (method, target, headers, body) -> response.

    Everything the socket layer does is parse; everything this class does is policy and
    credentials, so tests drive it directly (or through an httpx.MockTransport standing in for
    the gate) with no socket anywhere.
    """

    def __init__(self, config: Config, gate: GateClient | DirectClient, caches: dict[str, AccessTokenCache],
                 unavailable: dict[str, str] | None = None,
                 oauth_http: httpx.AsyncClient | None = None):
        self._config = config
        self._gate = gate
        self._caches = caches
        self._unavailable = unavailable or {}
        self._oauth_http = oauth_http

    @classmethod
    def open(cls, config: Config, store: TokenStore, gate: GateClient | DirectClient) -> "GoogleAuthApp":
        """Read the sealed credentials and build the token caches.

        An account's file holds its refresh token and uses the shared client, or it is a whole ``authorized_user``
        login with its own client. An incomplete login is refused, never completed from the shared client.
        """
        try:
            client_data = store.get(CLIENT_KEY)
        except StoreError as exc:
            raise AdapterError(f"cannot read the OAuth client credential: {exc}") from exc
        if not config.accounts:
            raise AdapterError("no accounts configured; the adapter serves nothing")
        oauth_http = httpx.AsyncClient(transport=TokenUrlTransport(gate), timeout=GATE_TIMEOUT,
                                       follow_redirects=False)
        caches: dict[str, AccessTokenCache] = {}
        unavailable: dict[str, str] = {}
        for alias in config.accounts:
            try:
                secret = store.get(account_key(alias))
            except StoreError as exc:
                log.warning("account %s: credentials unreadable: %s", alias, exc)
                unavailable[alias] = f"credentials unreadable ({str(exc)[:150]})"
                continue
            own = {k: secret.get(k) for k in LOGIN_FIELDS} if secret and secret.keys() & OWN_CLIENT_KEYS else None
            missing = [k for k, v in (own or {}).items() if not v or not isinstance(v, str)]
            if missing:
                problem = f"the authorized_user file has no {', '.join(missing)}"
            elif not secret or not secret.get("refresh_token"):
                problem = "no sealed refresh token"
            elif not own and not client_data:
                problem = "no OAuth client credential sealed (mailroom-client)"
            else:
                problem = None
            if problem:
                log.warning("account %s: %s; its calls will be refused", alias, problem)
                unavailable[alias] = problem
                continue
            client = OAuthClient(own["client_id"], own["client_secret"]) if own else OAuthClient(**client_data)

            def on_rotate(new_rt: str, _alias=alias, _secret=secret) -> None:
                # Read-only store: the rotation cannot be saved, so this raises out to
                # AccessTokenCache's tolerated warning (same as the read-only service copy) and
                # the new token keeps working in memory. No secret is ever written to a file.
                store.set(account_key(_alias), {**_secret, "refresh_token": new_rt})

            caches[alias] = AccessTokenCache(oauth_http, client, secret["refresh_token"], on_rotate)
        if not client_data and not caches:
            raise AdapterError("no OAuth client credential sealed (mailroom-client) and no complete authorized_user "
                               "file; run export-credential client and seal it for this service")
        return cls(config, gate, caches, unavailable, oauth_http)

    async def aclose(self) -> None:
        if self._oauth_http is not None:
            await self._oauth_http.aclose()

    # ------------------------------------------------------------------ policy

    def _account_for(self, headers: list[tuple[str, str]]) -> tuple[str, Account]:
        alias = gw.header_value(headers, gw.ALIAS_HEADER)
        if not alias:
            raise _Refused(400, f"every request needs an {gw.ALIAS_HEADER} header naming the account")
        acc = self._config.accounts.get(alias)
        if acc is None:
            known = ", ".join(sorted(self._config.accounts)) or "(none configured)"
            raise _Refused(403, f"unknown account {alias!r}; known aliases: {known}", "unknownAlias")
        return alias, acc

    def _check_family(self, method: str, target: str) -> str:
        """Frontend-leg validation, with the status each refusal deserves."""
        try:
            path, _query = gw.check_target(target)
        except gw.TargetRefused as exc:
            raise _Refused(400, str(exc)) from None
        family = gw.family_of(path)
        if family is None:
            raise _Refused(404, "path is outside the served Google API families", "notFound")
        if family == gw.FAMILY_TOKEN:
            raise _Refused(403, "the OAuth token endpoint is not served to callers", "forbidden")
        if method not in gw.FAMILY_METHODS[family]:
            raise _Refused(405, f"{method} is not served for the {family} family", "httpMethodNotAllowed")
        return family

    @staticmethod
    def _check_grant(family: str, acc: Account, method: str, target: str) -> None:
        if family == gw.FAMILY_CALENDAR and not acc.can_calendar:
            raise _Refused(403, f"account {acc.alias!r} has no calendar grant", "insufficientPermissions")
        if method != "GET" and family == gw.FAMILY_CALENDAR and not acc.can_calendar_write:
            raise _Refused(403, "account has no Calendar write grant", "insufficientPermissions")
        if method != "GET" and family == gw.FAMILY_GMAIL:
            resource = target.partition("?")[0].removeprefix("/gmail/v1/users/me/")
            allowed = ((resource == "drafts" and acc.can_draft) or
                       (resource in ("messages/send", "drafts/send") and acc.can_send))
            if method != "POST" or not allowed:
                raise _Refused(403, "account has no grant for this Gmail write", "insufficientPermissions")
        if family in (gw.FAMILY_DRIVE, gw.FAMILY_UPLOAD) and not acc.can_drive:
            raise _Refused(403, f"account {acc.alias!r} has no Drive grant", "insufficientPermissions")

    # ------------------------------------------------------------------ one request

    async def handle(self, method: str, target: str, headers: list[tuple[str, str]],
                     body: bytes) -> tuple[int, str, bytes]:
        """Answer one frontend request. Never raises; never puts a token in the answer."""
        try:
            return await self._handle(method, target, headers, body)
        except _Refused as exc:
            return exc.status, "application/json", _error_body(exc.status, exc.message, exc.reason)
        except ReauthRequired as exc:
            return 401, "application/json", _error_body(
                401, f"{exc}; the owner re-runs `mabus-mailroom add` where the token store is writable",
                "reauthRequired")
        except OAuthError:
            return 502, "application/json", _error_body(502, "Google credential renewal failed")
        except httpx.HTTPError as exc:
            return 502, "application/json", _error_body(502, f"the gate or Google is unreachable ({type(exc).__name__})")
        except Exception as exc:  # noqa: BLE001 - one answer, never a traceback to the caller
            log.error("adapter request failed (%s)", type(exc).__name__)
            return 500, "application/json", _error_body(500, f"internal error ({type(exc).__name__})")

    async def _handle(self, method: str, target: str, headers: list[tuple[str, str]],
                      body: bytes) -> tuple[int, str, bytes]:
        family = self._check_family(method, target)
        alias, acc = self._account_for(headers)
        self._check_grant(family, acc, method, target)
        content_type = gw.header_value(headers, "content-type")
        if not gw.content_type_allowed(family, content_type, bool(body)):
            raise _Refused(400, f"content-type {content_type!r} is not accepted for the {family} family")
        if len(body) > gw.FAMILY_BODY_CAPS[family]:
            raise _Refused(413, f"body over the {family} family's cap")
        try:
            self._gate.check(method, target, body)
        except gw.TargetRefused as exc:
            raise _Refused(403, str(exc), "forbidden") from None
        if alias not in self._caches:
            return 503, "application/json", _error_body(
                503, f"account {alias!r}: {self._unavailable.get(alias, 'no credential')}")

        cache = self._caches[alias]

        async def _call(access_token: str) -> httpx.Response:
            return await self._gate.call(method, target, body=body,
                                         content_type=content_type if body else None,
                                         authorization=f"Bearer {access_token}")

        resp = await _call(await cache.get())
        if resp.status_code == 401 and method == "GET":
            # A read may repeat exactly once after a forced refresh; a write never repeats.
            resp = await _call(await cache.get(True))
        if 300 <= resp.status_code < 400:
            # Never followed; a redirect here means something is wrong upstream, not a hop to take.
            return 502, "application/json", _error_body(502, "the upstream answered a redirect; refusing it")
        if len(resp.content) > gw.FAMILY_RESPONSE_CAPS[family]:
            return 502, "application/json", _error_body(502, "upstream response over the family's cap")
        return resp.status_code, resp.headers.get("content-type") or "application/json", resp.content


# ---------------------------------------------------------------- socket layer

def peer_uid(sock: socket.socket) -> int | None:
    """The connecting process's uid from the kernel (SO_PEERCRED)."""
    try:
        data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", data)
        return uid
    except OSError:
        return None


def _gid_of(group: str) -> int:
    try:
        return grp.getgrnam(group).gr_gid
    except KeyError:
        raise AdapterError(f"socket group {group!r} does not exist") from None


def prepare_socket(path: str, mode: int = 0o660, group: str | int | None = None) -> socket.socket:
    """Bind the frontend socket: refuse if a live adapter already serves it, clear a dead one."""
    p = Path(path)
    if not p.parent.is_dir():
        raise AdapterError(f"socket directory {p.parent} does not exist (RuntimeDirectory for this service)")
    if p.exists() or p.is_symlink():
        try:
            is_socket = stat.S_ISSOCK(p.stat().st_mode)
        except OSError as exc:
            raise AdapterError(f"{path} exists but cannot be inspected ({exc}); refusing to start") from None
        if not is_socket:
            raise AdapterError(f"{path} exists and is not a socket; refusing to replace it")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(1.0)
        try:
            probe.connect(path)
        except ConnectionRefusedError:
            p.unlink()                      # a dead adapter's leftover
        except OSError as exc:
            raise AdapterError(f"{path} already exists and cannot be probed ({exc}); refusing to start") from None
        else:
            raise AdapterError(f"{path} is already being served by another adapter; refusing to start")
        finally:
            probe.close()
    gid = group if isinstance(group, int) else (_gid_of(group) if group is not None else -1)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(path)
    os.chmod(path, mode)
    if gid != -1:
        os.chown(path, -1, gid)
    sock.listen(128)
    return sock


def resolve_frontend_uid(value: str) -> int:
    """A uid number or a user name; the only peer the adapter will talk to."""
    if value.isdigit():
        return int(value)
    try:
        return pwd.getpwnam(value).pw_uid
    except KeyError:
        raise AdapterError(f"frontend uid {value!r} is neither a number nor a known user") from None


def _early_refusal(family: str | None, length: int) -> tuple[int, str] | None:
    """Refusals the socket layer answers before reading a body it would only discard."""
    if family is None:
        return 404, "path is outside the served Google API families"
    if family == gw.FAMILY_TOKEN:
        return 403, "the OAuth token endpoint is not served to callers"
    if length > gw.FAMILY_BODY_CAPS[family]:
        return 413, "body over the family's cap"
    return None


async def _connection(app: GoogleAuthApp, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      allowed_uids: set[int], idle_timeout: float = 75.0) -> None:
    peer = peer_uid(writer.get_extra_info("socket"))
    if peer is None or peer not in allowed_uids:
        writer.write(gw.response_bytes(403, _error_body(403, "this socket serves one configured caller"),
                                       keep_alive=False))
        await writer.drain()
        writer.close()
        return
    try:
        while True:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=idle_timeout)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError,
                    ConnectionError, OSError):
                return
            try:
                method, target, headers = gw.parse_head(head)
            except gw.WireError as exc:
                writer.write(gw.response_bytes(exc.status, _error_body(exc.status, exc.msg), keep_alive=False))
                await writer.drain()
                return
            if gw.header_value(headers, "transfer-encoding") is not None:
                writer.write(gw.response_bytes(400, _error_body(400, "transfer-encoding is not accepted"),
                                               keep_alive=False))
                await writer.drain()
                return
            raw_len = gw.header_value(headers, "content-length")
            if raw_len is None:
                length = 0  # RFC 9112 §6.3: neither framing header means no request body.
            elif raw_len.isascii() and raw_len.isdecimal():
                length = int(raw_len)
            else:
                writer.write(gw.response_bytes(400, _error_body(400, "malformed content-length"), keep_alive=False))
                await writer.drain()
                return
            try:
                family = gw.family_of(gw.check_target(target)[0])
            except gw.TargetRefused:
                family = None
            refusal = _early_refusal(family, length)
            if refusal is not None:
                status, message = refusal
                writer.write(gw.response_bytes(status, _error_body(status, message), keep_alive=False))
                await writer.drain()
                return
            try:
                body = await asyncio.wait_for(reader.readexactly(length), timeout=idle_timeout) if length else b""
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                return
            status, content_type, out = await app.handle(method, target, headers, body)
            keep = "close" not in (gw.header_value(headers, "connection") or "").lower()
            writer.write(gw.response_bytes(status, out, content_type, keep_alive=keep))
            await writer.drain()
            if not keep:
                return
    except ConnectionError:
        return
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass


async def serve(app: GoogleAuthApp, path: str, allowed_uids: set[int], mode: int = 0o660,
                group: str | int | None = None, stop: asyncio.Event | None = None) -> None:
    """Bind and serve until `stop` is set (SIGTERM/SIGINT for the CLI)."""
    sock = prepare_socket(path, mode, group)
    stop = stop or asyncio.Event()
    open_connections: dict[asyncio.Task, asyncio.StreamReader] = {}

    async def connection(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        open_connections[task] = reader
        try:
            await _connection(app, reader, writer, allowed_uids)
        finally:
            del open_connections[task]

    server = await asyncio.start_unix_server(connection, sock=sock)
    log.info("serving %s for uid(s) %s", path, sorted(allowed_uids))
    try:
        await stop.wait()
    finally:
        server.close()
        # The door keeps idle connections open. End those now; a running request may finish its answer.
        for reader in open_connections.values():
            reader.feed_eof()
        if open_connections:
            _, late = await asyncio.wait(list(open_connections), timeout=STOP_GRACE)
            for task in late:
                task.cancel()
            await asyncio.gather(*late, return_exceptions=True)
        await server.wait_closed()
        try:
            os.unlink(path)
        except OSError:
            pass


# ---------------------------------------------------------------- CLI

def cmd_google_auth_adapter(args) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="mabus-mailroom google-auth-adapter %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # never log search queries or resource URLs
    if args.home:
        os.environ["MABUS_MAILROOM_HOME"] = args.home
    try:
        cfg = Config.load()
        tokens = None
        if not args.direct:
            token_file = args.token_file or default_token_file()
            token = Path(token_file).read_text(encoding="ascii").strip()
            if not token:
                raise AdapterError(f"{token_file} is empty; the unit needs a signed run token")
            tokens = RunTokenSource(token, args.refresh_socket)
        frontend_uid = resolve_frontend_uid(args.frontend_uid)
        store = CredentialsDirStore(args.credentials_dir)

        async def main() -> None:
            gate = GateClient(gw.unix_async_transport(args.gate_socket), tokens) if tokens else DirectClient()
            stop = asyncio.Event()
            for sig in (signal.SIGTERM, signal.SIGINT):    # signal.signal would not wake an idle event loop
                asyncio.get_running_loop().add_signal_handler(sig, stop.set)
            app = GoogleAuthApp.open(cfg, store, gate)
            refresh_task = asyncio.create_task(tokens.run(stop)) if tokens else None
            try:
                await serve(app, args.socket, {frontend_uid}, args.socket_mode, args.socket_group, stop)
            finally:
                if refresh_task:
                    refresh_task.cancel()
                await app.aclose()
                await gate.aclose()

        asyncio.run(main())
    except (AdapterError, OSError, StoreError, ValueError) as exc:
        print(f"mabus-mailroom google-auth-adapter: {exc}", file=sys.stderr)
        return 1
    return 0
