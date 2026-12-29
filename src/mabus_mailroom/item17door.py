"""`mabus-mailroom item17-door`: serve MCP to the callers of an Item 17 door, each with its own view.

Item 17 checks the caller and names it in a header. The header is only worth something because systemd's socket lets
nobody but Item 17's gateway connect. The operator's session and installed jobs get every account, and a send is
confirmed by the human. An enrolled workload gets only what the workloads file gives it, without that confirmation,
because a workload has no human to ask. Everybody else is refused.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import socket
import sys
from contextlib import AsyncExitStack
from pathlib import Path

from .config import Config, ConfigError
from .server import build_server
from .service import MultiGmail

PREFIX_RE = re.compile(r"[a-z][a-z0-9-]{0,30}")
WORKLOAD_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")   # Item 17's rule for a workload name
ADDRESS_RE = re.compile(r"[^\s@<>,;:\"()]+@[^\s@<>,;:\"()]+")

log = logging.getLogger("mabus_mailroom")


def load_workloads(path: str, config: Config) -> dict[str, dict]:
    """The view of each workload. Anything unexpected is refused: a misspelled `mail_for` would show a whole mailbox."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read the workloads file {path}: {exc}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected an object of workload names")
    for name, view in data.items():
        if not WORKLOAD_RE.fullmatch(name):
            raise ConfigError(f"{path}: {name!r} is not a workload name")
        if not isinstance(view, dict) or not {"accounts"} <= view.keys() <= {"accounts", "send_as", "mail_for"}:
            raise ConfigError(f"{path}: {name}: expected accounts, and optionally send_as and mail_for")
        accounts, send_as, mail_for = view["accounts"], view.get("send_as", {}), view.get("mail_for", {})
        if not isinstance(accounts, list) or not accounts or any(a not in list(config.accounts) for a in accounts):
            raise ConfigError(f"{path}: {name}: accounts must be a list of configured aliases")
        if (not isinstance(send_as, dict) or not isinstance(mail_for, dict)
                or not send_as.keys() | mail_for.keys() <= set(accounts)):
            raise ConfigError(f"{path}: {name}: send_as and mail_for take aliases from this workload's accounts")
        if not all(isinstance(own, list) and own for own in mail_for.values()):
            raise ConfigError(f"{path}: {name}: mail_for needs a list of addresses for each alias")
        for address in (*send_as.values(), *(a for own in mail_for.values() for a in own)):
            if not isinstance(address, str) or not ADDRESS_RE.fullmatch(address):
                raise ConfigError(f"{path}: {name}: {address!r} is not a plain mail address")
    return data


def workload_service(service: MultiGmail, view: dict) -> MultiGmail:
    """One workload's mail and calendars. It gets no Drive, which `mail_for` could not limit."""
    aliases = view["accounts"]
    config = Config(store=service.config.store, accounts={a: service.config.accounts[a] for a in aliases},
                    path=service.config.path)
    return MultiGmail(config, {a: service.clients[a] for a in aliases},
                      calendars={a: service.calendars[a] for a in aliases if a in service.calendars},
                      send_as=view.get("send_as"),
                      mail_for={a: tuple(own) for a, own in view.get("mail_for", {}).items()})


def caller_of(headers: list[tuple[bytes, bytes]], name: bytes) -> tuple[str, str] | None:
    """The kind and id in Item 17's caller header, or None unless there is exactly one that is well-formed."""
    values = [v for k, v in headers if k.lower() == name]
    if len(values) != 1:
        return None
    try:
        caller = json.loads(base64.b64decode(values[0], altchars=b"-_", validate=True))
    except (ValueError, RecursionError):
        return None
    if (not isinstance(caller, dict) or caller.keys() != {"kind", "id"}
            or not all(isinstance(v, str) and v for v in caller.values())):
        return None
    return caller["kind"], caller["id"]


class CallerViews:
    """ASGI app: each request goes to the MCP app of its caller, or gets 403 before any MCP code runs."""

    def __init__(self, prefix: str, everyone, workloads: dict):
        self.header = f"x-{prefix}-door-caller".encode()
        self.everyone = everyone
        self.workloads = workloads

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            raise RuntimeError("only HTTP is served on the door's socket")
        kind, name = caller_of(scope["headers"], self.header) or (None, None)
        app = self.everyone if kind in ("session", "job") else self.workloads.get(name) if kind == "workload" else None
        if app is not None:
            return await app(scope, receive, send)
        log.warning("refused a caller of kind %s", kind if kind == "workload" else "unknown")
        body = b'{"error": "Mailroom has no view for this caller"}'
        await send({"type": "http.response.start", "status": 403,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


async def serve(service: MultiGmail, workloads: dict[str, dict], prefix: str, sock: socket.socket) -> None:
    import uvicorn

    async with AsyncExitStack() as stack:
        async def app(server, stateless: bool):
            built = server.streamable_http_app(stateless_http=stateless, json_response=stateless)
            await stack.enter_async_context(server.session_manager.run())
            return built

        everyone = await app(build_server(service), False)
        # A workload's client sends single requests through Item 17's relay, which passes on no MCP session header.
        views = {name: await app(build_server(workload_service(service, view), confirm_send=False), True)
                 for name, view in workloads.items()}
        config = uvicorn.Config(CallerViews(prefix, everyone, views), lifespan="off", log_level="warning")
        await uvicorn.Server(config).serve(sockets=[sock])


def systemd_socket() -> socket.socket:
    """The one Unix socket systemd passes in. Its unit decides who may connect, before this program runs."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise ConfigError("item17-door is started by a systemd socket unit with exactly one ListenStream=")
    sock = socket.socket(fileno=3)
    if sock.family != socket.AF_UNIX:
        raise ConfigError("item17-door serves a Unix socket only: any local user can connect to a port")
    return sock


def cmd_item17_door(args) -> int:
    from .gateway import build_gateway_service
    from .googlewire import unix_async_transport

    if not PREFIX_RE.fullmatch(args.prefix):
        raise ConfigError("--prefix takes the name Item 17 is installed with")
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="mabus-mailroom item17-door %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # request URLs may carry mail search text
    config = Config.load()
    if not config.accounts:
        raise ConfigError("no accounts are configured")
    workloads = load_workloads(args.workloads, config) if args.workloads else {}
    sock = systemd_socket()

    async def main() -> None:
        service, close = build_gateway_service(config, unix_async_transport(args.google_auth_socket))
        try:
            await serve(service, workloads, args.prefix, sock)
        finally:
            await close()

    asyncio.run(main())
    return 0
