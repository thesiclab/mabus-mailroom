"""Account routing, permission gating and fan-out search.

This layer holds every rule; the server module is a thin MCP wrapper over it
(it only borrows the SDK's ToolError base class), and the tests drive it with
fake Gmail clients.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import datetime as _dt
import time
from email.message import EmailMessage
from email.utils import getaddresses
from typing import Protocol

from mcp.server.mcpserver.exceptions import ToolError as _MCPToolError

from .config import ALL, Account, Config
from .content import (DEFAULT_LIMITS, Limits, attachment_kind, cap_field, clean_text, decode_text_bytes,
                      find_part, header_map, html_to_text, message_full, message_summary, pdf_available,
                      pdf_to_text, raw_addresses, truncate, wrap_untrusted)
from .gmail import GmailError


class ToolError(_MCPToolError):
    """A problem the model can fix (bad alias, not permitted, bad input).

    Subclasses the MCP SDK's ToolError so that, raised from a tool or a resolver,
    it becomes an ``isError`` result the model can read.
    """


class GmailLike(Protocol):
    async def list_message_ids(self, query: str, max_results: int) -> list[str]: ...
    async def get_message(self, message_id: str, fmt: str = "full") -> dict: ...
    async def raw_headers(self, path: str) -> list[tuple[str, str]]: ...
    async def get_thread(self, thread_id: str) -> dict: ...
    async def list_labels(self) -> list[dict]: ...
    async def create_draft(self, raw_b64url: str, thread_id: str | None = None) -> dict: ...
    async def get_draft(self, draft_id: str) -> dict: ...
    async def send_message(self, raw_b64url: str, thread_id: str | None = None) -> dict: ...
    async def send_draft(self, draft_id: str) -> dict: ...
    async def get_attachment(self, message_id: str, attachment_id: str, max_bytes: int) -> dict: ...


_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def _check_id(value: str, what: str, source: str = "search or get_thread") -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ToolError(f"{what} must be the id string returned by {source}")
    return value


# Whose mail a message is (mail_for): who it is addressed to, delivered to and sent from.
DELIVERY_HEADERS = ("delivered-to", "x-original-to")
ADDRESSED_HEADERS = ("from", "to", "cc", *DELIVERY_HEADERS)
# A limited agent's search always looks at this many of Gmail's answers, never at a number the agent chose: how many
# come back would tell about hidden mail.
LIMITED_SEARCH_WINDOW = 100


def _addresses(headers: list[tuple[str, str]], names: tuple[str, ...]) -> list[str]:
    return [address for name, value in headers if name in names for address in raw_addresses(value)]


def _not_found() -> GmailError:
    return GmailError(404, "Requested entity was not found.")


class CalendarLike(Protocol):
    async def list_calendars(self) -> list[dict]: ...
    async def list_events(self, calendar_id: str, time_min: str, time_max: str, max_results: int) -> list[dict]: ...
    async def get_event(self, calendar_id: str, event_id: str) -> dict: ...
    async def create_event(self, calendar_id: str, body: dict, send_updates: str = "none") -> dict: ...
    async def patch_event(self, calendar_id: str, event_id: str, body: dict, send_updates: str = "none") -> dict: ...
    async def delete_event(self, calendar_id: str, event_id: str, send_updates: str = "none") -> dict: ...


class DriveLike(Protocol):
    async def search(self, query: str, page_size: int) -> dict: ...
    async def get_file(self, file_id: str) -> dict: ...
    async def read_media(self, file_id: str, max_bytes: int) -> bytes: ...
    async def export(self, file_id: str, mime_type: str, max_bytes: int) -> bytes: ...
    async def create_file(self, name: str, mime_type: str, content: bytes) -> dict: ...
    async def update_file(self, file_id: str, name: str | None, mime_type: str, content: bytes | None) -> dict: ...
    async def copy_file(self, file_id: str, name: str | None) -> dict: ...
    async def trash_file(self, file_id: str) -> dict: ...
    async def share_file(self, file_id: str, role: str, principal_type: str, email: str | None,
                         send_notification_email: bool) -> dict: ...


# "primary" or a calendar id as Google returns them (an address, or a group/import id ending in a Google domain)
_CAL_ID_RE = re.compile(r"^(primary|[A-Za-z0-9._%+#-]{1,200}@[A-Za-z0-9.-]{1,120})$")
CAL_ID_CHARS = 321          # the longest id _CAL_ID_RE accepts: list_calendars never shows one list_events refuses
MAX_EVENT_DAYS = 62
MAX_EVENTS = 250
EVENT_DESCRIPTION_CHARS = 600

# calendar writes (`add <alias> --calendar-write`, scope calendar.events)
EVENT_SUMMARY_CHARS = 500
EVENT_LOCATION_CHARS = 500
EVENT_WRITE_DESCRIPTION_CHARS = 8000
MAX_ATTENDEES = 50
SEND_UPDATES = ("none", "all", "externalOnly")
RESPONSE_STATUSES = ("accepted", "declined", "tentative", "needsAction")
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TZ_RE = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")
_EMAIL_RE = re.compile(r"^[^\s@,;]{1,64}@[^\s@,;]{1,255}$")

# Drive (`add <alias> --drive`, scope drive.file): v1 is text and Google Docs export only
DRIVE_QUERY_CHARS = 1000
DRIVE_NAME_CHARS = 255
DRIVE_CONTENT_BYTES = 2 * 1024 * 1024   # the v1 Drive cap, reads and writes
GOOGLE_DOC_MIME = "application/vnd.google-apps.document"
_TEXT_EXTRA_MIMES = ("application/json", "application/xml", "application/yaml", "application/x-yaml",
                     "application/javascript", "application/x-sh", "text/csv")
DRIVE_SHARE_ROLES = ("reader", "commenter", "writer")
DRIVE_SHARE_TYPES = ("user", "anyone")
DRIVE_MIME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+\-/]{2,99}$")


def _parse_when(value: str, what: str) -> _dt.datetime:
    """YYYY-MM-DD (midnight in the server's own time zone, so "today" is the local day) or an RFC 3339 time with an
    offset or Z."""
    if not isinstance(value, str) or len(value) > 40:
        raise ToolError(f"{what} must be YYYY-MM-DD or an RFC 3339 time such as 2026-11-28T00:00:00-07:00")
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return _dt.datetime.fromisoformat(value).astimezone()
        t = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ToolError(f"{what} must be YYYY-MM-DD or an RFC 3339 time such as 2026-11-28T00:00:00-07:00") from None
    if t.tzinfo is None:
        raise ToolError(f"{what} needs a time-zone offset (or Z)")
    return t


def _when(v: dict | None) -> dict:
    v = v or {}
    if "date" in v:
        return {"date": cap_field(v.get("date"), 40)}
    return {"date_time": cap_field(v.get("dateTime"), 40), **({"time_zone": cap_field(v["timeZone"], 64)} if v.get("timeZone") else {})}


def _event_view(e: dict, limits: Limits, *, with_link: bool = False) -> dict:
    """The bounded view of one event, for reads and for write results alike."""
    view = {
        "id": cap_field(e.get("id"), 128),
        "summary": cap_field(e.get("summary"), limits.subject_chars),
        "start": _when(e.get("start")), "end": _when(e.get("end")),
        "all_day": "date" in (e.get("start") or {}),
        "location": cap_field(e.get("location"), limits.header_chars),
        "description": cap_field(e.get("description"), EVENT_DESCRIPTION_CHARS),
        "status": cap_field(e.get("status"), 16),
        "organizer": cap_field((e.get("organizer") or {}).get("email"), 200),
        "attendees": len(e.get("attendees") or []),
        "transparency": cap_field(e.get("transparency"), 16),
    }
    if with_link:
        view["html_link"] = cap_field(e.get("htmlLink"), 500)
    return view


def _drive_file_view(f: dict, limits: Limits) -> dict:
    return {
        "id": cap_field(f.get("id"), 128),
        "name": cap_field(f.get("name"), limits.header_chars),
        "mime_type": cap_field(f.get("mimeType"), 100),
        "size": cap_field(f.get("size"), 32),
        "created_time": cap_field(f.get("createdTime"), 40),
        "modified_time": cap_field(f.get("modifiedTime"), 40),
        "web_view_link": cap_field(f.get("webViewLink"), 500),
        "trashed": bool(f.get("trashed")),
        "owners": [cap_field((o or {}).get("emailAddress"), 200) for o in (f.get("owners") or [])[:5]],
    }


class RateLimiter:
    """Sliding one-minute window over tool calls (MCP spec: servers rate-limit tools)."""

    def __init__(self, per_minute: int = 120):
        self.per_minute = per_minute
        self._calls: list[float] = []

    def check(self) -> None:
        now = time.monotonic()
        self._calls = [t for t in self._calls if now - t < 60]
        if len(self._calls) >= self.per_minute:
            raise ToolError(f"rate limit: more than {self.per_minute} Mabus Mailroom calls in a minute; wait and retry")
        self._calls.append(now)


class MultiGmail:
    def __init__(self, config: Config, clients: dict[str, GmailLike], limits: Limits = DEFAULT_LIMITS,
                 concurrency: int = 8, rate_limiter: RateLimiter | None = None, read_only: bool = False,
                 unavailable: dict[str, str] | None = None, calendars: dict[str, CalendarLike] | None = None,
                 drives: dict[str, DriveLike] | None = None, send_as: dict[str, str] | None = None,
                 mail_for: dict[str, tuple[str, ...]] | None = None):
        self.config = config
        # alias -> the only addresses whose mail this agent sees in that account; unset means all of it
        self.mail_for = {alias: frozenset(a.lower() for a in own) for alias, own in (mail_for or {}).items()}
        if self.mail_for:
            if unknown := self.mail_for.keys() - config.accounts.keys():
                raise ValueError(f"mail_for names unknown accounts: {', '.join(sorted(unknown))}")
        # alias -> From address (a "Send mail as" address of that Gmail account); unset means the account's own
        self.send_as = send_as or {}
        self.calendars = calendars or {}
        self.drives = drives or {}
        self.unavailable = unavailable or {}
        self.clients = clients
        self.limits = limits
        self.read_only = read_only
        self._sem = asyncio.Semaphore(concurrency)
        self._rate = rate_limiter or RateLimiter()

    # ------------------------------------------------------------ routing

    def account(self, alias: str, *, allow_all: bool = False) -> Account:
        if alias == ALL:
            if allow_all:
                raise AssertionError("caller handles 'all'")
            raise ToolError("'all' is only accepted by search; name one account alias")
        acc = self.config.accounts.get(alias)
        if acc is not None and alias in self.unavailable:
            raise ToolError(f"account {alias!r} is unavailable: {self.unavailable[alias]}")
        if acc is None or alias not in self.clients:
            known = ", ".join(sorted(self.config.accounts)) or "(none configured)"
            raise ToolError(f"unknown account {alias!r}; known aliases: {known}")
        return acc

    async def _call(self, coro):
        async with self._sem:
            return await coro

    async def _fetch(self, alias: str, coro) -> dict:
        """A Gmail read by id. For a limited agent an id Gmail does not know answers exactly like a hidden one."""
        try:
            return await self._call(coro)
        except GmailError as exc:
            if alias in self.mail_for and exc.status in (400, 404):
                raise _not_found() from None
            raise

    async def _visible(self, alias: str, message_id: str) -> bool:
        """Whether a limited agent may see the message, decided by its headers as they were sent."""
        try:
            headers = await self._call(self.clients[alias].raw_headers(f"messages/{message_id}"))
        except GmailError as exc:
            if exc.status in (400, 404):
                return False
            raise
        return not self.mail_for[alias].isdisjoint(_addresses(headers, ADDRESSED_HEADERS))

    async def _visible_ids(self, alias: str, ids: list[str], wanted: int) -> list[str]:
        """The first `wanted` visible ids."""
        found: list[str] = []
        while ids and len(found) < wanted:
            size = max(wanted - len(found), 8)
            batch, ids = ids[:size], ids[size:]
            seen = await asyncio.gather(*(self._visible(alias, i) for i in batch))
            found += [i for i, visible in zip(batch, seen) if visible]
        return found[:wanted]

    async def _message(self, alias: str, message_id: str, fmt: str) -> dict:
        if alias in self.mail_for and not await self._visible(alias, message_id):
            raise _not_found()
        return await self._fetch(alias, self.clients[alias].get_message(message_id, fmt))

    def _full(self, alias: str, msg: dict, budget: int) -> tuple[dict, int]:
        view, used = message_full(alias, msg, budget, self.limits)
        if alias in self.mail_for:  # why this agent sees it, when To and Cc do not say so
            for name in DELIVERY_HEADERS:
                values = [h.get("value") or "" for h in (msg.get("payload") or {}).get("headers") or []
                          if (h.get("name") or "").lower() == name]
                if values:
                    view["headers"][name] = cap_field(", ".join(values), self.limits.header_chars)
        return view, used

    # ------------------------------------------------------------ tools

    def list_accounts(self) -> list[dict]:
        self._rate.check()
        return [
            {"alias": a.alias, "email": self.send_as.get(a.alias) or a.email, "mode": a.mode,
             "can_draft": a.can_draft and not self.read_only,
             "can_send": a.can_send and not self.read_only}
            for a in sorted(self.config.accounts.values(), key=lambda a: a.alias)
        ]

    async def _search_one(self, alias: str, query: str, max_results: int) -> list[dict]:
        client = self.clients[alias]
        limited = alias in self.mail_for
        if limited:
            # A bracket or an open quote would leave the group below: the number of answers would tell about hidden mail.
            if any(c in query for c in "(){}") or query.count('"') % 2:
                raise ToolError("this account's search takes no brackets or open quotes; use plain terms, \"quotes\" and OR")
            terms = " ".join(f"{op}:{a}" for a in sorted(self.mail_for[alias]) for op in ("to", "cc", "deliveredto", "from"))
            query = f"{{{terms}}} ({query})" if query.strip() else f"{{{terms}}}"
        ids = await self._call(client.list_message_ids(query, LIMITED_SEARCH_WINDOW if limited else max_results))
        if limited:  # the search terms only narrow; this check decides
            ids = await self._visible_ids(alias, ids, max_results)
        msgs = await asyncio.gather(*(self._call(client.get_message(i, "metadata")) for i in ids))
        return [message_summary(alias, m, self.limits) for m in msgs]

    async def search(self, query: str, account: str, max_results: int = 20) -> str:
        self._rate.check()
        if not isinstance(query, str) or len(query) > 1000:
            raise ToolError("query must be a Gmail search string of at most 1000 characters")
        max_results = max(1, min(int(max_results), self.limits.max_search_results))
        errors: list[dict] = []
        if account == ALL:
            aliases = [a for a in sorted(self.config.accounts) if a in self.clients]
            errors += [{"account": a, "error": f"unavailable: {r}"} for a, r in sorted(self.unavailable.items())]
            if not aliases and not errors:
                raise ToolError("no accounts configured; run `mabus-mailroom add <alias>`")
        else:
            aliases = [self.account(account).alias]
        results = await asyncio.gather(
            *(self._search_one(a, query, max_results) for a in aliases), return_exceptions=True
        )
        merged: list[dict] = []
        for alias, res in zip(aliases, results):
            if isinstance(res, BaseException):
                errors.append({"account": alias, "error": _short_error(res)})
            else:
                merged.extend(res)
        merged.sort(key=lambda m: (m["internal_date"], m["account"], m["id"] or ""), reverse=True)
        data = {
            "query": query,
            "accounts": aliases,
            "returned": min(len(merged), max_results),
            "messages": merged[:max_results],
            "errors": errors,
        }
        return wrap_untrusted("search", data)

    async def get_message(self, account: str, message_id: str) -> str:
        self._rate.check()
        acc = self.account(account)
        _check_id(message_id, "message_id")
        msg = await self._message(acc.alias, message_id, "full")
        view, _ = self._full(acc.alias, msg, self.limits.response_chars)
        return wrap_untrusted("message", view)

    async def get_thread(self, account: str, thread_id: str) -> str:
        self._rate.check()
        acc = self.account(account)
        _check_id(thread_id, "thread_id")
        thread = await self._fetch(acc.alias, self.clients[acc.alias].get_thread(thread_id))
        messages = thread.get("messages") or []
        if acc.alias in self.mail_for:
            visible = await self._visible_ids(acc.alias, [m["id"] for m in messages], len(messages))
            messages = [m for m in messages if m["id"] in visible]
            if not messages:
                raise _not_found()
        budget = self.limits.response_chars
        views = []
        for msg in messages:
            view, used = self._full(acc.alias, msg, budget)
            budget -= used
            views.append(view)
        data = {"account": acc.alias, "thread_id": thread.get("id"), "message_count": len(views), "messages": views}
        return wrap_untrusted("thread", data)

    async def list_labels(self, account: str) -> str:
        self._rate.check()
        acc = self.account(account)
        labels = await self._call(self.clients[acc.alias].list_labels())
        data = {
            "account": acc.alias,
            "labels": sorted(
                ({"id": l.get("id"), "name": (l.get("name") or "")[:200], "type": l.get("type")} for l in labels),
                key=lambda l: (l["type"] != "system", l["name"].lower()),
            ),
        }
        # Label names are user/third-party controlled too (filters can create them).
        return wrap_untrusted("labels", data)

    # ------------------------------------------------------------ outgoing mail

    def _validate_outgoing(self, to: str, subject: str, body: str, cc: str, bcc: str) -> list[str]:
        for name, value in (("to", to), ("cc", cc), ("bcc", bcc), ("subject", subject)):
            if not isinstance(value, str) or "\r" in value or "\n" in value:
                raise ToolError(f"{name} must be a single line")
            if len(value) > 2000:
                raise ToolError(f"{name} is too long")
        if not isinstance(body, str) or len(body) > self.limits.max_draft_body_chars:
            raise ToolError(f"body must be text of at most {self.limits.max_draft_body_chars} characters")
        return self._check_recipients([to, cc, bcc])

    def _check_recipients(self, fields: list[str]) -> list[str]:
        recipients = [addr for _, addr in getaddresses([f for f in fields if f and f.strip()]) if addr]
        if not recipients or any("@" not in r for r in recipients):
            raise ToolError("give at least one valid recipient address in to, cc or bcc")
        if len(recipients) > self.limits.max_recipients:
            raise ToolError(f"too many recipients ({len(recipients)}); the limit is {self.limits.max_recipients}")
        return recipients

    async def _build(self, to, subject, body, cc, bcc, reply_to_message_id, alias: str) -> tuple[str, str | None]:
        msg = EmailMessage()
        if alias in self.send_as:
            msg["From"] = self.send_as[alias]
        msg["To"] = to
        if cc:
            msg["Cc"] = cc
        if bcc:
            msg["Bcc"] = bcc
        msg["Subject"] = subject
        thread_id = None
        if reply_to_message_id:
            _check_id(reply_to_message_id, "reply_to_message_id")
            original = await self._message(alias, reply_to_message_id, "metadata")
            headers = header_map(original.get("payload") or {})
            mid = headers.get("message-id")
            if mid and "\n" not in mid and "\r" not in mid:
                msg["In-Reply-To"] = mid
                refs = headers.get("references", "")
                msg["References"] = f"{refs} {mid}".strip() if "\n" not in refs and "\r" not in refs else mid
            thread_id = original.get("threadId")
        msg.set_content(body)
        return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii"), thread_id

    def _draft_account(self, account: str) -> Account:
        acc = self.account(account)
        if self.read_only:
            raise ToolError("this server was started with --read-only; drafts are disabled")
        if not acc.can_draft:
            raise ToolError(
                f"account {acc.alias!r} is read-only. To allow drafts, the owner runs "
                f"`mabus-mailroom add {acc.alias} --drafts` (re-authorizes with the gmail.compose scope)."
            )
        return acc

    def send_account(self, account: str) -> Account:
        """Gate for both send tools; called before asking the human and again before sending."""
        acc = self.account(account)
        if self.read_only:
            raise ToolError("this server was started with --read-only; sending is disabled")
        if not acc.can_send:
            raise ToolError(
                f"account {acc.alias!r} is not allowed to send (mode: {acc.mode}). To allow it, the owner runs "
                f"`mabus-mailroom add {acc.alias} --send`."
            )
        return acc

    async def create_draft(self, account: str, to: str, subject: str, body: str, cc: str = "", bcc: str = "",
                           reply_to_message_id: str = "") -> str:
        self._rate.check()
        acc = self._draft_account(account)
        self._validate_outgoing(to, subject, body, cc, bcc)
        client = self.clients[acc.alias]
        raw, thread_id = await self._build(to, subject, body, cc, bcc, reply_to_message_id, acc.alias)
        draft = await self._call(client.create_draft(raw, thread_id))
        return f"Draft created in account {acc.alias!r} (draft id {draft.get('id')}). It has NOT been sent."

    def preview_send(self, account: str, to: str, subject: str, body: str, cc: str = "", bcc: str = "",
                     reply_to_message_id: str = "") -> str:
        """Validate a send and return the text shown to the human for confirmation."""
        acc = self.send_account(account)
        recipients = self._validate_outgoing(to, subject, body, cc, bcc)
        if reply_to_message_id:
            _check_id(reply_to_message_id, "reply_to_message_id")
        preview = body if len(body) <= 1500 else body[:1500] + f"\n[... {len(body) - 1500} more characters]"
        lines = [
            f"SEND a real email from {self.send_as.get(acc.alias) or acc.email or acc.alias} (account '{acc.alias}')?",
            f"To: {to}",
            *([f"Cc: {cc}"] if cc else []),
            *([f"Bcc: {bcc}"] if bcc else []),
            f"Subject: {subject}",
            f"Recipients: {len(recipients)}" + (" (reply in existing thread)" if reply_to_message_id else ""),
            "",
            clean_text(preview),
        ]
        return "\n".join(lines)

    async def send_message(self, account: str, to: str, subject: str, body: str, cc: str = "", bcc: str = "",
                           reply_to_message_id: str = "") -> str:
        self._rate.check()
        acc = self.send_account(account)
        recipients = self._validate_outgoing(to, subject, body, cc, bcc)
        client = self.clients[acc.alias]
        raw, thread_id = await self._build(to, subject, body, cc, bcc, reply_to_message_id, acc.alias)
        sent = await self._call(client.send_message(raw, thread_id))
        return (f"SENT from account {acc.alias!r} to {len(recipients)} recipient(s). "
                f"Message id {sent.get('id')}, thread {sent.get('threadId')}.")

    async def _draft_recipients(self, acc: Account, draft_id: str) -> tuple[dict, list[str]]:
        _check_id(draft_id, "draft_id")
        if acc.alias in self.mail_for:  # only a draft from this agent's own address
            headers = await self._fetch(acc.alias, self.clients[acc.alias].raw_headers(f"drafts/{draft_id}"))
            if _addresses(headers, ("from",)) != [(self.send_as.get(acc.alias) or acc.email).lower()]:
                raise _not_found()
        draft = await self._fetch(acc.alias, self.clients[acc.alias].get_draft(draft_id))
        headers = header_map((draft.get("message") or {}).get("payload") or {})
        for k in ("to", "cc", "bcc"):
            if "\n" in headers.get(k, "") or "\r" in headers.get(k, ""):
                raise ToolError("draft has malformed recipient headers")
        recipients = self._check_recipients([headers.get("to", ""), headers.get("cc", ""), headers.get("bcc", "")])
        return headers, recipients

    async def preview_send_draft(self, account: str, draft_id: str) -> str:
        acc = self.send_account(account)
        headers, recipients = await self._draft_recipients(acc, draft_id)
        lines = [
            f"SEND existing draft {draft_id} from {acc.email or acc.alias} (account '{acc.alias}')?",
            f"To: {cap_field(headers.get('to'), 1000)}",
            *([f"Cc: {cap_field(headers.get('cc'), 1000)}"] if headers.get("cc") else []),
            *([f"Bcc: {cap_field(headers.get('bcc'), 1000)}"] if headers.get("bcc") else []),
            f"Subject: {cap_field(headers.get('subject'), 500)}",
            f"Recipients: {len(recipients)}",
            "Open the draft in Gmail to read the full body before confirming.",
        ]
        return "\n".join(lines)

    async def send_draft(self, account: str, draft_id: str) -> str:
        self._rate.check()
        acc = self.send_account(account)
        _, recipients = await self._draft_recipients(acc, draft_id)  # re-check right before sending
        sent = await self._call(self.clients[acc.alias].send_draft(draft_id))
        return (f"SENT draft {draft_id} from account {acc.alias!r} to {len(recipients)} recipient(s). "
                f"Message id {sent.get('id')}.")

    # ------------------------------------------------------------ attachments

    # ------------------------------------------------------------ calendar (read-only, calendar.readonly)

    def calendar_account(self, alias: str) -> Account:
        acc = self.account(alias)
        if not acc.can_calendar or acc.alias not in self.calendars:
            raise ToolError(f"account {alias!r} has no calendar permission; the owner re-runs "
                            f"`mabus-mailroom add {alias} --calendar` (adds the read-only calendar.readonly scope)")
        return acc

    async def list_calendars(self, account: str) -> str:
        self._rate.check()
        acc = self.calendar_account(account)
        items = await self._call(self.calendars[acc.alias].list_calendars())
        more = bool(getattr(items, "truncated", False))
        cals = [{"id": cap_field(c.get("id"), CAL_ID_CHARS), "summary": cap_field(c.get("summary"), self.limits.subject_chars),
                 "primary": bool(c.get("primary")), "access_role": cap_field(c.get("accessRole"), 32),
                 "time_zone": cap_field(c.get("timeZone"), 64)} for c in items]
        return wrap_untrusted("calendars", {"account": acc.alias, "calendars": cals, "truncated": more})

    async def list_events(self, account: str, start: str, end: str, calendar_id: str = "primary",
                          max_results: int = 50) -> str:
        self._rate.check()
        acc = self.calendar_account(account)
        if not isinstance(calendar_id, str) or not _CAL_ID_RE.fullmatch(calendar_id):
            raise ToolError("calendar_id must be 'primary' or an id from list_calendars")
        t0, t1 = _parse_when(start, "start"), _parse_when(end, "end")
        if t1 <= t0:
            raise ToolError("end must be after start")
        if t1 - t0 > _dt.timedelta(days=MAX_EVENT_DAYS):
            raise ToolError(f"at most {MAX_EVENT_DAYS} days per call")
        n = max(1, min(int(max_results), MAX_EVENTS))
        items = await self._call(self.calendars[acc.alias].list_events(
            calendar_id, t0.isoformat(), t1.isoformat(), n))
        events = []
        for e in items[:n]:
            if e.get("status") == "cancelled":
                continue
            events.append(_event_view(e, self.limits))
        # one response stays within the same budget as the mail tools (limits.response_chars): later events are
        # dropped and the answer says so
        truncated = bool(getattr(items, "truncated", False)) or len(items) > n
        while events and len(json.dumps(events, ensure_ascii=False, indent=1)) > self.limits.response_chars:
            events.pop()
            truncated = True
        data = {"account": acc.alias, "calendar_id": calendar_id, "start": t0.isoformat(), "end": t1.isoformat(),
                "returned": len(events), "truncated": truncated, "events": events}
        return wrap_untrusted("events", data)

    # ------------------------------------------------------------ calendar writes (calendar.events)

    def calendar_write_account(self, alias: str) -> Account:
        """Gate for the calendar write tools; every call checks the grant again."""
        acc = self.account(alias)
        if self.read_only:
            raise ToolError("this server was started with --read-only; calendar writes are disabled")
        if not acc.can_calendar_write or acc.alias not in self.calendars:
            raise ToolError(f"account {alias!r} has no calendar-write permission; the owner re-runs "
                            f"`mabus-mailroom add {alias} --calendar-write` (adds the calendar.events scope)")
        return acc

    def _check_calendar_write_args(self, calendar_id: str, send_updates: str) -> None:
        if not isinstance(calendar_id, str) or not _CAL_ID_RE.fullmatch(calendar_id):
            raise ToolError("calendar_id must be 'primary' or an id from list_calendars")
        if send_updates not in SEND_UPDATES:
            raise ToolError(f"send_updates must be one of {', '.join(SEND_UPDATES)}")

    def _check_event_text(self, summary: str | None, description: str | None, location: str | None,
                          *, need_summary: bool) -> None:
        if need_summary and (not isinstance(summary, str) or not summary.strip()):
            raise ToolError("summary is required: a short single-line title for the event")
        for name, value, cap, single in (("summary", summary, EVENT_SUMMARY_CHARS, True),
                                         ("location", location, EVENT_LOCATION_CHARS, True),
                                         ("description", description, EVENT_WRITE_DESCRIPTION_CHARS, False)):
            if value is None:
                continue
            if not isinstance(value, str):
                raise ToolError(f"{name} must be text")
            if single and ("\r" in value or "\n" in value):
                raise ToolError(f"{name} must be a single line")
            if len(value) > cap:
                raise ToolError(f"{name} is too long (at most {cap} characters)")

    def _check_attendees(self, attendees) -> list[dict] | None:
        if attendees is None:
            return None
        if not isinstance(attendees, (list, tuple)):
            raise ToolError("attendees must be a list of email addresses")
        if len(attendees) > MAX_ATTENDEES:
            raise ToolError(f"too many attendees ({len(attendees)}); the limit is {MAX_ATTENDEES}")
        out = []
        for a in attendees:
            if not isinstance(a, str) or not _EMAIL_RE.fullmatch(a.strip()) or a != a.strip():
                raise ToolError(f"attendee {a!r} is not an email address")
            out.append({"email": a})
        return out

    def _event_when(self, value: str | None, what: str, time_zone: str | None) -> dict | None:
        """One start/end for a write: YYYY-MM-DD (all-day) or an RFC 3339 time, plus an optional IANA time zone."""
        if value is None:
            return None
        if not isinstance(value, str) or len(value) > 40:
            raise ToolError(f"{what} must be YYYY-MM-DD or an RFC 3339 time with offset")
        if _DATE_ONLY_RE.fullmatch(value):
            return {"date": value}
        out = {"dateTime": _parse_when(value, what).isoformat()}
        if time_zone:
            out["timeZone"] = time_zone
        return out

    def _check_time_zone(self, time_zone) -> None:
        if time_zone in (None, ""):
            return
        if not isinstance(time_zone, str) or not _TZ_RE.fullmatch(time_zone):
            raise ToolError("time_zone must be an IANA zone name such as America/Denver")

    async def create_event(self, account: str, calendar_id: str = "primary", summary: str | None = None,
                           start: str | None = None, end: str | None = None, time_zone: str | None = None,
                           description: str | None = None, location: str | None = None,
                           attendees=None, send_updates: str = "none") -> str:
        self._rate.check()
        acc = self.calendar_write_account(account)
        self._check_calendar_write_args(calendar_id, send_updates)
        self._check_event_text(summary, description, location, need_summary=True)
        self._check_time_zone(time_zone)
        if start is None or end is None:
            raise ToolError("start and end are required (YYYY-MM-DD or an RFC 3339 time)")
        t0, t1 = _parse_when(start, "start"), _parse_when(end, "end")
        if bool(_DATE_ONLY_RE.fullmatch(start)) != bool(_DATE_ONLY_RE.fullmatch(end)):
            raise ToolError("an all-day event takes date-only start and end (YYYY-MM-DD for both)")
        if t1 <= t0:
            raise ToolError("end must be after start")
        if t1 - t0 > _dt.timedelta(days=MAX_EVENT_DAYS):
            raise ToolError(f"at most {MAX_EVENT_DAYS} days per event")
        body: dict = {"summary": summary}
        body["start"], body["end"] = self._event_when(start, "start", time_zone), self._event_when(end, "end", time_zone)
        if description is not None:
            body["description"] = description
        if location is not None:
            body["location"] = location
        invited = self._check_attendees(attendees)
        if invited is not None:
            body["attendees"] = invited
        created = await self._call(self.calendars[acc.alias].create_event(calendar_id, body, send_updates))
        return wrap_untrusted("event", {"account": acc.alias, "calendar_id": calendar_id,
                                        "created": True, "event": _event_view(created, self.limits, with_link=True)})

    async def update_event(self, account: str, event_id: str, calendar_id: str = "primary",
                           summary: str | None = None, start: str | None = None, end: str | None = None,
                           time_zone: str | None = None, description: str | None = None,
                           location: str | None = None, attendees=None, send_updates: str = "none") -> str:
        self._rate.check()
        acc = self.calendar_write_account(account)
        _check_id(event_id, "event_id", "list_events")
        self._check_calendar_write_args(calendar_id, send_updates)
        self._check_time_zone(time_zone)
        self._check_event_text(summary, description, location, need_summary=False)
        body: dict = {}
        if summary is not None:
            body["summary"] = summary
        if description is not None:
            body["description"] = description
        if location is not None:
            body["location"] = location
        if start is not None:
            body["start"] = self._event_when(start, "start", time_zone)
        if end is not None:
            body["end"] = self._event_when(end, "end", time_zone)
        invited = self._check_attendees(attendees)
        if invited is not None:
            body["attendees"] = invited
        if not body:
            raise ToolError("give at least one change: summary, start, end, time zone, description, location or attendees")
        # only the whole series in v1: no instance id, no recurrence field is ever sent
        cal = self.calendars[acc.alias]
        await self._whole_event(cal, calendar_id, event_id)
        updated = await self._call(cal.patch_event(calendar_id, event_id, body, send_updates))
        return wrap_untrusted("event", {"account": acc.alias, "calendar_id": calendar_id,
                                        "updated": True, "event": _event_view(updated, self.limits, with_link=True)})

    async def _whole_event(self, cal: CalendarLike, calendar_id: str, event_id: str) -> dict:
        event = await self._call(cal.get_event(calendar_id, event_id))
        if event.get("recurringEventId"):
            raise ToolError("individual occurrences cannot be edited; use the whole series id")
        return event

    async def delete_event(self, account: str, event_id: str, calendar_id: str = "primary",
                           send_updates: str = "none") -> str:
        self._rate.check()
        acc = self.calendar_write_account(account)
        _check_id(event_id, "event_id", "list_events")
        self._check_calendar_write_args(calendar_id, send_updates)
        cal = self.calendars[acc.alias]
        await self._whole_event(cal, calendar_id, event_id)
        await self._call(cal.delete_event(calendar_id, event_id, send_updates))
        return wrap_untrusted("event", {"account": acc.alias, "calendar_id": calendar_id,
                                        "event_id": event_id, "deleted": True})

    async def respond_to_event(self, account: str, event_id: str, response_status: str,
                               calendar_id: str = "primary", send_updates: str = "none") -> str:
        self._rate.check()
        acc = self.calendar_write_account(account)
        _check_id(event_id, "event_id", "list_events")
        self._check_calendar_write_args(calendar_id, send_updates)
        if response_status not in RESPONSE_STATUSES:
            raise ToolError(f"response_status must be one of {', '.join(RESPONSE_STATUSES)}")
        event = await self._whole_event(self.calendars[acc.alias], calendar_id, event_id)
        current = event.get("attendees") or []
        mine = None
        for a in current:
            if a.get("self") or (acc.email and str(a.get("email", "")).lower() == acc.email.lower()):
                mine = a
                break
        if mine is None:
            raise ToolError(f"account {acc.alias!r} is not an attendee of event {event_id}; there is nothing to respond to")
        # Google's attendeesOmitted flag updates this participant, rather than
        # replacing a possibly truncated (or concurrently changed) attendee list.
        updated = await self._call(self.calendars[acc.alias].patch_event(
            calendar_id, event_id, {"attendeesOmitted": True, "attendees": [
                {"email": mine["email"], "responseStatus": response_status}]}, send_updates))
        return wrap_untrusted("event", {"account": acc.alias, "calendar_id": calendar_id,
                                        "responded": response_status,
                                        "event": _event_view(updated, self.limits, with_link=True)})

    # ------------------------------------------------------------ drive (drive.file)

    def drive_account(self, alias: str) -> Account:
        acc = self.account(alias)
        if not acc.can_drive or acc.alias not in self.drives:
            raise ToolError(f"account {alias!r} has no Drive permission; the owner re-runs "
                            f"`mabus-mailroom add {alias} --drive` (adds the drive.file scope)")
        return acc

    def drive_write_account(self, alias: str) -> Account:
        acc = self.drive_account(alias)
        if self.read_only:
            raise ToolError("this server was started with --read-only; Drive writes are disabled")
        return acc

    def _check_drive_id(self, file_id: str) -> str:
        if not isinstance(file_id, str) or not _ID_RE.match(file_id):
            raise ToolError("file_id must be the id string returned by drive_search or drive_get_file")
        return file_id

    def _check_drive_name(self, name: str | None) -> None:
        if name is None:
            return
        if not isinstance(name, str) or not name.strip() or "\r" in name or "\n" in name:
            raise ToolError("name must be a non-empty single line")
        if len(name) > DRIVE_NAME_CHARS:
            raise ToolError(f"name is too long (at most {DRIVE_NAME_CHARS} characters)")

    def _check_drive_text_mime(self, mime_type: str) -> None:
        if not isinstance(mime_type, str) or not mime_type.startswith("text/") \
                or not DRIVE_MIME_RE.fullmatch(mime_type):
            raise ToolError("mime_type must be a text/* type such as text/plain (v1 writes text files only)")

    def _check_drive_content(self, content: str) -> None:
        if not isinstance(content, str):
            raise ToolError("content must be text")
        if len(content.encode("utf-8")) > DRIVE_CONTENT_BYTES:
            raise ToolError(f"content is larger than the {DRIVE_CONTENT_BYTES // (1024 * 1024)} MiB cap")

    async def drive_search(self, account: str, query: str, max_results: int = 20) -> str:
        self._rate.check()
        acc = self.drive_account(account)
        if not isinstance(query, str) or len(query) > DRIVE_QUERY_CHARS:
            raise ToolError(f"query must be a Drive search string of at most {DRIVE_QUERY_CHARS} characters")
        n = max(1, min(int(max_results), self.limits.max_search_results))
        data = await self._call(self.drives[acc.alias].search(query, n))
        files = [_drive_file_view(f, self.limits) for f in (data.get("files") or [])[:n]]
        return wrap_untrusted("drive_files", {"account": acc.alias, "query": query, "returned": len(files),
                                              "more": bool(data.get("nextPageToken")), "files": files})

    async def drive_get_file(self, account: str, file_id: str) -> str:
        self._rate.check()
        acc = self.drive_account(account)
        self._check_drive_id(file_id)
        meta = await self._call(self.drives[acc.alias].get_file(file_id))
        return wrap_untrusted("drive_file", {"account": acc.alias, "file": _drive_file_view(meta, self.limits)})

    async def drive_read_file(self, account: str, file_id: str) -> str:
        self._rate.check()
        acc = self.drive_account(account)
        self._check_drive_id(file_id)
        drive = self.drives[acc.alias]
        meta = await self._call(drive.get_file(file_id))
        mime = meta.get("mimeType") or ""
        if mime == GOOGLE_DOC_MIME:
            raw = await self._call(drive.export(file_id, "text/plain", DRIVE_CONTENT_BYTES))
            note = "exported from Google Docs as plain text"
        elif mime.startswith("text/") or mime in _TEXT_EXTRA_MIMES:
            raw = await self._call(drive.read_media(file_id, DRIVE_CONTENT_BYTES))
            note = None
        else:
            raise ToolError(f"v1 reads text files and Google Docs exports only; this file is {mime[:100] or 'of an unknown type'}. "
                            "Use drive_get_file for its metadata.")
        text, truncated = truncate(clean_text(raw.decode("utf-8", "replace")), self.limits.attachment_text_chars)
        data = {"account": acc.alias, "file": _drive_file_view(meta, self.limits),
                "text": text, "text_truncated": truncated, **({"note": note} if note else {})}
        return wrap_untrusted("drive_content", data)

    async def drive_create_file(self, account: str, name: str, content: str = "",
                                mime_type: str = "text/plain") -> str:
        self._rate.check()
        acc = self.drive_write_account(account)
        self._check_drive_name(name)
        self._check_drive_text_mime(mime_type)
        self._check_drive_content(content)
        created = await self._call(self.drives[acc.alias].create_file(
            name, mime_type, content.encode("utf-8")))
        return wrap_untrusted("drive_file", {"account": acc.alias, "created": True,
                                             "note": "the file is private until you share it",
                                             "file": _drive_file_view(created, self.limits)})

    async def drive_update_file(self, account: str, file_id: str, name: str | None = None,
                                content: str | None = None, mime_type: str = "text/plain") -> str:
        self._rate.check()
        acc = self.drive_write_account(account)
        self._check_drive_id(file_id)
        self._check_drive_name(name)
        if name is None and content is None:
            raise ToolError("give a new name, new text content, or both")
        if content is not None:
            self._check_drive_text_mime(mime_type)
            self._check_drive_content(content)
        updated = await self._call(self.drives[acc.alias].update_file(
            file_id, name, mime_type if content is not None else "text/plain",
            content.encode("utf-8") if content is not None else None))
        return wrap_untrusted("drive_file", {"account": acc.alias, "updated": True,
                                             "file": _drive_file_view(updated, self.limits)})

    async def drive_copy_file(self, account: str, file_id: str, name: str | None = None) -> str:
        self._rate.check()
        acc = self.drive_write_account(account)
        self._check_drive_id(file_id)
        self._check_drive_name(name)
        copied = await self._call(self.drives[acc.alias].copy_file(file_id, name))
        return wrap_untrusted("drive_file", {"account": acc.alias, "copied": True,
                                             "file": _drive_file_view(copied, self.limits)})

    async def drive_trash_file(self, account: str, file_id: str) -> str:
        self._rate.check()
        acc = self.drive_write_account(account)
        self._check_drive_id(file_id)
        trashed = await self._call(self.drives[acc.alias].trash_file(file_id))
        return wrap_untrusted("drive_file", {"account": acc.alias, "trashed": True,
                                             "note": "moved to trash; emptying the trash stays with the owner",
                                             "file": _drive_file_view(trashed, self.limits)})

    async def drive_share_file(self, account: str, file_id: str, role: str, principal_type: str = "user",
                               email: str | None = None, send_notification_email: bool = False) -> str:
        self._rate.check()
        acc = self.drive_write_account(account)
        self._check_drive_id(file_id)
        if role not in DRIVE_SHARE_ROLES:
            raise ToolError(f"role must be one of {', '.join(DRIVE_SHARE_ROLES)}; ownership never moves")
        if principal_type not in DRIVE_SHARE_TYPES:
            raise ToolError(f"type must be one of {', '.join(DRIVE_SHARE_TYPES)}")
        if principal_type == "user":
            if not isinstance(email, str) or not _EMAIL_RE.fullmatch(email or ""):
                raise ToolError("sharing with one user needs their email address")
        elif email:
            raise ToolError("type 'anyone' takes no email address")
        permission = await self._call(self.drives[acc.alias].share_file(
            file_id, role, principal_type, email if principal_type == "user" else None,
            bool(send_notification_email)))
        return wrap_untrusted("drive_permission", {
            "account": acc.alias, "file_id": file_id,
            "permission": {"id": cap_field(permission.get("id"), 128),
                           "role": cap_field(permission.get("role"), 32),
                           "type": cap_field(permission.get("type"), 32),
                           "email_address": cap_field(permission.get("emailAddress"), 200)}})

    async def get_attachment(self, account: str, message_id: str, part_id: str) -> str:
        self._rate.check()
        acc = self.account(account)
        _check_id(message_id, "message_id")
        if not isinstance(part_id, str) or not re.match(r"^[0-9][0-9.]{0,30}$", part_id):
            raise ToolError("part_id must be the part_id listed under attachments by get_message")
        client = self.clients[acc.alias]
        msg = await self._message(acc.alias, message_id, "full")
        part = find_part(msg.get("payload") or {}, part_id)
        if part is None:
            raise ToolError(f"message {message_id} has no attachment with part_id {part_id}")
        body = part.get("body") or {}
        size = int(body.get("size") or 0)
        mime = part.get("mimeType") or ""
        info = {"account": acc.alias, "message_id": message_id, "part_id": part_id,
                "filename": cap_field(part.get("filename"), 255), "mime_type": cap_field(mime, 100), "size": size}
        kind = attachment_kind(mime, part.get("filename") or "")

        def meta_only(reason: str) -> str:
            return wrap_untrusted("attachment", {**info, "text": None, "note": reason})

        if kind == "other":
            return meta_only("no text extract for this file type; metadata only")
        if kind == "pdf" and not pdf_available():
            return meta_only("PDF text extraction needs the optional 'pypdf' package; metadata only")
        cap = self.limits.attachment_download_bytes
        if size > cap:
            return meta_only(f"larger than the {cap // (1024 * 1024)} MB download cap; metadata only")
        if body.get("data"):
            data = _b64url(body["data"])
        elif body.get("attachmentId"):
            fetched = await self._call(client.get_attachment(message_id, body["attachmentId"], cap))
            data = _b64url(fetched.get("data") or "")
        else:
            return meta_only("attachment has no content")
        if len(data) > cap:
            return meta_only(f"larger than the {cap // (1024 * 1024)} MB download cap; metadata only")

        limit = self.limits.attachment_text_chars
        note = None
        if kind == "pdf":
            try:
                text, pages = await asyncio.wait_for(
                    asyncio.to_thread(pdf_to_text, data, self.limits.pdf_max_pages, limit), timeout=20)
                note = f"PDF with {pages} page(s); text from up to {self.limits.pdf_max_pages} pages"
            except asyncio.TimeoutError:
                return meta_only("PDF text extraction timed out; metadata only")
            except Exception as exc:  # malformed or hostile PDF
                return meta_only(f"could not extract PDF text ({type(exc).__name__}); metadata only")
        else:
            text = decode_text_bytes(data)
            if kind == "html":
                text = html_to_text(text)
        text, truncated = truncate(clean_text(text), limit)
        return wrap_untrusted("attachment", {**info, "text": text, "text_truncated": truncated,
                                             **({"note": note} if note else {})})


def _b64url(data: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    except (ValueError, TypeError):
        return b""


def _short_error(exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}"
    return text[:300]
