"""The wire rules shared by the two halves of the Google gateway split.

`mabus-mailroom google-auth-adapter` (the gateway-side credential service) accepts Google API
paths from the write door and forwards them to the mabus gate as `/google-api<google path>`;
`serve --http-writes --google-auth-socket ...` (the door) validates the Google URLs its own
clients build before they leave as adapter requests. Both sides enforce the same fixed table,
mirrored from the gate's `google-api` verb, so nothing can reach a family the verb refuses.

This module is deliberately stdlib-only: the request parsing and path rules are testable
without httpx installed.
"""

from __future__ import annotations

import json
import re
from typing import NamedTuple

# The route on the gate (signed run-token scope) and the framework's header names/defaults.
GATE_ROUTE = "/google-api"
GATE_SOCKET_DEFAULT = "/run/mabus-gate/api.sock"
REFRESH_SOCKET_DEFAULT = "/run/mabus-mint/refresh.sock"
TOKEN_HEADER = "x-mabus-token"          # framework common.paths.TOKEN_HEADER for prefix "mabus"
ALIAS_HEADER = "x-mailroom-alias"       # door -> adapter: which account's grant to use

ADAPTER_SOCKET_DEFAULT = "/run/mabus-google-auth/api.sock"
FRONTEND_UID_DEFAULT = "mabus-mailroom-door"

# Google path families, longest prefixes first. Exactly these reach the gate; anything else is
# refused before a socket is touched. The host each family lives on is fixed by the gate verb.
FAMILY_TOKEN = "token"        # oauth2.googleapis.com: POST /token, the adapter's own OAuth refresh
FAMILY_GMAIL = "gmail"        # gmail.googleapis.com
FAMILY_CALENDAR = "calendar"  # www.googleapis.com
FAMILY_DRIVE = "drive"        # www.googleapis.com
FAMILY_UPLOAD = "upload"      # www.googleapis.com (multipart uploads)

FAMILY_PREFIXES: tuple[tuple[str, str], ...] = (
    (FAMILY_UPLOAD, "/upload/drive/v3/"),
    (FAMILY_CALENDAR, "/calendar/v3/"),
    (FAMILY_DRIVE, "/drive/v3/"),
    (FAMILY_GMAIL, "/gmail/v1/users/me/"),
    (FAMILY_TOKEN, "/token"),
)

FAMILY_HOSTS = {
    FAMILY_TOKEN: "oauth2.googleapis.com",
    FAMILY_GMAIL: "gmail.googleapis.com",
    FAMILY_CALENDAR: "www.googleapis.com",
    FAMILY_DRIVE: "www.googleapis.com",
    FAMILY_UPLOAD: "www.googleapis.com",
}

# Which host may ask for which family (the door's clients build absolute Google URLs).
HOST_FAMILIES = {
    "gmail.googleapis.com": (FAMILY_GMAIL,),
    "www.googleapis.com": (FAMILY_CALENDAR, FAMILY_DRIVE, FAMILY_UPLOAD),
}

# Methods per family, as the gate's verb accepts them (PUT and everything else is refused there).
FAMILY_METHODS = {
    FAMILY_TOKEN: ("POST",),
    FAMILY_GMAIL: ("GET", "POST", "PATCH", "DELETE"),
    FAMILY_CALENDAR: ("GET", "POST", "PATCH", "DELETE"),
    FAMILY_DRIVE: ("GET", "POST", "PATCH"),
    FAMILY_UPLOAD: ("POST", "PATCH"),
}

# Body and response caps per family, mirroring the gate's verb so callers are cut at the door.
FAMILY_BODY_CAPS = {
    FAMILY_TOKEN: 8 * 1024,
    FAMILY_CALENDAR: 1024 * 1024,
    FAMILY_DRIVE: 1024 * 1024,
    FAMILY_GMAIL: 16 * 1024 * 1024,
    FAMILY_UPLOAD: 16 * 1024 * 1024,
}
FAMILY_RESPONSE_CAPS = {
    FAMILY_TOKEN: 64 * 1024,
    FAMILY_CALENDAR: 8 * 1024 * 1024,
    FAMILY_GMAIL: 64 * 1024 * 1024,
    FAMILY_DRIVE: 64 * 1024 * 1024,
    FAMILY_UPLOAD: 64 * 1024 * 1024,
}

# The exact calls Mailroom makes. With --direct no gate checks a call, so the adapter allows only these: no Drive, no
# deleting of mail, no settings. `params` are the allowed query keys, `body` the allowed top-level JSON fields.
_ID = r"[A-Za-z0-9_-]{1,128}"
_MAIL = "/gmail/v1/users/me/"
_CALENDARS = "/calendar/v3/calendars/"
_CAL_ID = r"(?:primary|(?:[A-Za-z0-9._-]|%25|%23|%2[Bb]){1,200}(?:%40|@)[A-Za-z0-9.-]{1,120})"
_EVENTS = _CALENDARS + _CAL_ID + "/events"
_EVENT = _EVENTS + r"/[A-Za-z0-9_-]{1,1024}"
_EVENT_FIELDS = ("summary", "start", "end", "description", "location", "attendees")
DIRECT_BODY_CAP = 1024 * 1024       # a message has at most 100,000 characters and no attachments


class Call(NamedTuple):
    method: str
    path: str
    params: tuple[str, ...] = ()
    body: tuple[str, ...] = ()


DIRECT_CALLS = (
    Call("GET", _MAIL + "messages", ("q", "maxResults")),
    Call("GET", _MAIL + "messages/" + _ID, ("format", "metadataHeaders")),
    Call("GET", _MAIL + f"messages/{_ID}/attachments/[A-Za-z0-9_-]+"),
    Call("GET", _MAIL + "threads/" + _ID, ("format",)),
    Call("GET", _MAIL + "labels"),
    Call("GET", _MAIL + "drafts/" + _ID, ("format", "metadataHeaders")),
    Call("POST", _MAIL + "drafts", body=("message",)),
    Call("POST", _MAIL + "drafts/send", body=("id",)),
    Call("POST", _MAIL + "messages/send", body=("raw", "threadId")),
    Call("GET", "/calendar/v3/users/me/calendarList", ("maxResults", "pageToken")),
    Call("GET", _EVENTS, ("timeMin", "timeMax", "singleEvents", "orderBy", "maxResults")),
    Call("GET", _EVENT),
    Call("POST", _EVENTS, ("sendUpdates",), _EVENT_FIELDS),
    Call("PATCH", _EVENT, ("sendUpdates",), _EVENT_FIELDS + ("attendeesOmitted",)),
    Call("DELETE", _EVENT, ("sendUpdates",)),
)
_QUERY_VALUE_RE = re.compile(r"(?:[A-Za-z0-9._~+:-]|%[A-Fa-f0-9]{2})*")

MAX_TARGET = 8192
MAX_HEAD = 32 * 1024
MAX_HEADERS = 100

# request-target characters: pchar set plus '%'; the query may also carry '/' and '?' separators.
_BAD_TARGET_RE = re.compile(r"[\s\\#\"<>^`{|}\x00-\x1f\x7f]")
_PCT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
# Percent-encoded dot/slash/backslash anywhere in the *path*: refuse rather than wonder what an
# upstream would normalize it to. Legitimate Google ids never need them (unreserved chars stay
# literal; calendar ids are fully quoted, so '.' '/' '\' arrive as themselves, encoded only when
# they are part of the id text, which _CAL_ID_RE already forbids for '/' and '\').
_PCT_DOT_RE = re.compile(r"%2e", re.I)
_PCT_SLASH_RE = re.compile(r"%2f", re.I)
_PCT_BACKSLASH_RE = re.compile(r"%5c", re.I)


class TargetRefused(Exception):
    """A request target (or method) outside the fixed families. The message is safe to log."""


def family_of(path: str) -> str | None:
    """The family a Google path belongs to, or None when it starts with none of the prefixes."""
    for family, prefix in FAMILY_PREFIXES:
        if (path == prefix if family == FAMILY_TOKEN else path.startswith(prefix) and len(path) > len(prefix)):
            return family
    return None


def check_target(target: str) -> tuple[str, str]:
    """Split and validate an origin-form request target; returns (path, query).

    Raises TargetRefused for anything the adapter must not put on the wire: absolute-form or
    asterisk targets, odd characters, dot segments, doubled slashes, or percent-encoded
    separators in the path. This mirrors the gate's own parse, so a refusal here never reaches
    a place that might interpret it differently.
    """
    if not target.startswith("/"):
        raise TargetRefused("request target must be origin-form (a path), not an absolute URL")
    if len(target) > MAX_TARGET:
        raise TargetRefused(f"request target longer than {MAX_TARGET} characters")
    if _BAD_TARGET_RE.search(target):
        raise TargetRefused("request target has characters that are not allowed")
    if _PCT_RE.search(target):
        raise TargetRefused("request target has a malformed percent-escape")
    path, _, query = target.partition("?")
    if "//" in path:
        raise TargetRefused("path has an empty segment")
    if f"/../" in f"{path}/" or path.endswith("/..") or path.startswith("../"):
        raise TargetRefused("path has a dot-dot segment")
    if f"/./" in f"{path}/" or path.endswith("/.") or path.startswith("./"):
        raise TargetRefused("path has a dot segment")
    if _PCT_DOT_RE.search(path) or _PCT_SLASH_RE.search(path) or _PCT_BACKSLASH_RE.search(path):
        raise TargetRefused("path has a percent-encoded separator")
    return path, query


def check_call(method: str, target: str) -> tuple[str, str, str]:
    """Validate method + target together; returns (family, path, query).

    The token family is included here (the adapter itself calls it); callers that must not
    reach it refuse FAMILY_TOKEN separately.
    """
    method = method.upper()
    if method not in ("GET", "POST", "PATCH", "DELETE", "HEAD", "PUT", "OPTIONS", "CONNECT"):
        raise TargetRefused(f"method {method!r} is not an HTTP token")
    path, query = check_target(target)
    family = family_of(path)
    if family is None:
        raise TargetRefused("path is outside the served Google API families")
    if method not in FAMILY_METHODS[family]:
        raise TargetRefused(f"{method} is not served for the {family} family")
    return family, path, query


def _unique_fields(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


def check_direct_call(method: str, target: str, body: bytes) -> None:
    """Raise TargetRefused unless this is one of DIRECT_CALLS. The messages never repeat a query or a body."""
    path, _, query = target.partition("?")
    call = next((c for c in DIRECT_CALLS if c.method == method and re.fullmatch(c.path, path)), None)
    if call is None:
        raise TargetRefused("this Google call is not one Mailroom makes")
    for pair in query.split("&") if query else ():
        key, eq, value = pair.partition("=")
        if not eq or key not in call.params or not _QUERY_VALUE_RE.fullmatch(value):
            raise TargetRefused("unsupported query parameter for this Google call")
    if not call.body:
        if body:
            raise TargetRefused("this Google call takes no body")
        return
    if len(body) > DIRECT_BODY_CAP:
        raise TargetRefused("body over the size limit of this Google call")
    try:
        fields = json.loads(body, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        fields = None
    if not isinstance(fields, dict) or not fields.keys() <= set(call.body):
        raise TargetRefused("unsupported body for this Google call")


def check_frontend_call(method: str, target: str) -> tuple[str, str, str]:
    """check_call minus /token: the door may never ask for the OAuth token endpoint."""
    family, path, query = check_call(method, target)
    if family == FAMILY_TOKEN:
        raise TargetRefused("the OAuth token endpoint is not served to callers")
    return family, path, query


def check_host_call(host: str, method: str, target: str) -> tuple[str, str, str]:
    """The door-side check: the Google host a client URL names must match the path's family.

    oauth2.googleapis.com is refused here outright: the door holds no tokens, so it has no
    business at the token endpoint.
    """
    families = HOST_FAMILIES.get((host or "").lower())
    if not families:
        raise TargetRefused(f"host {host!r} is not a served Google API host")
    family, path, query = check_frontend_call(method, target)
    if family not in families:
        raise TargetRefused(f"host {host!r} does not serve the {family} family")
    return family, path, query


def content_type_allowed(family: str, content_type: str | None, has_body: bool) -> bool:
    """Body content types the gate's verb accepts, checked fail-fast on the adapter side."""
    if not has_body:
        return True
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if family == FAMILY_TOKEN:
        return ct == "application/x-www-form-urlencoded"
    if family == FAMILY_UPLOAD:
        return ct in ("application/json", "multipart/related")
    return ct == "application/json"


async def request_body(request) -> bytes:
    """A request's full body from its stream, httpx's one way of handing it to a transport.

    Works for buffered and async streams alike; everything the mailroom clients send is bytes
    (JSON bodies and Drive multipart payloads), so this never blocks on real I/O.
    """
    return await request.aread()



def unix_async_transport(path: str):
    """Connect to the specified Unix socket only; there is no TCP fallback."""
    import httpx
    return httpx.AsyncHTTPTransport(uds=path)


# ---------------------------------------------------------------- request parsing (adapter socket)

_TOKEN_RE = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


class WireError(Exception):
    """A malformed frontend request. .status is the HTTP status to answer with."""

    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status
        self.msg = msg


def parse_head(head: bytes) -> tuple[str, str, list[tuple[str, str]]]:
    """Parse one request head (bytes through the final CRLFCRLF, which may be absent here).

    Strict: exactly three parts on the request line, HTTP/1.1 only, no obs-fold, single
    Content-Length, no Transfer-Encoding. Header names are lower-cased; order is kept.
    """
    lines = head.split(b"\r\n")
    parts = lines[0].split()
    if len(parts) != 3:
        raise WireError(400, "malformed request line")
    method, target, version = (p.decode("latin-1") for p in parts)
    if not re.fullmatch(r"[A-Z]{3,20}", method):
        raise WireError(400, "malformed method")
    if version != "HTTP/1.1":
        raise WireError(505, "only HTTP/1.1 is spoken")
    headers: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in lines[1:]:
        if not raw:
            continue
        if raw[:1] in (b" ", b"\t"):
            raise WireError(400, "obsolete header folding is not accepted")
        name, sep, value = raw.partition(b":")
        if not sep or not _TOKEN_RE.fullmatch(name):
            raise WireError(400, "malformed header")
        n = name.decode("latin-1").lower()
        v = value.strip(b" \t").decode("latin-1")
        if n in seen:
            if n == "content-length":
                raise WireError(400, "malformed content-length")
            raise WireError(400, f"duplicate header {n}")
        seen.add(n)
        headers.append((n, v))
        if len(headers) > MAX_HEADERS:
            raise WireError(431, "too many headers")
    return method, target, headers


def header_value(headers: list[tuple[str, str]], name: str) -> str | None:
    """Single header value by lower-cased name, or None. Duplicates were refused at parse."""
    n = name.lower()
    for k, v in headers:
        if k == n:
            return v
    return None


REASONS = {200: "OK", 204: "No Content", 400: "Bad Request", 403: "Forbidden", 404: "Not Found",
           405: "Method Not Allowed", 408: "Request Timeout", 411: "Length Required", 413: "Payload Too Large",
           414: "URI Too Long", 431: "Request Header Fields Too Large", 500: "Internal Server Error",
           502: "Bad Gateway", 503: "Service Unavailable", 505: "HTTP Version Not Supported"}


def response_bytes(status: int, body: bytes, content_type: str = "application/json",
                   keep_alive: bool = True) -> bytes:
    """A whole HTTP/1.1 response: only content-type and content-length ever leave the adapter."""
    head = (
        f"HTTP/1.1 {status} {REASONS.get(status, 'Status')}\r\n"
        f"content-type: {content_type}\r\ncontent-length: {len(body)}\r\n"
        f"connection: {'keep-alive' if keep_alive else 'close'}\r\n\r\n"
    )
    return head.encode("latin-1") + body
