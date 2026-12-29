"""Command line: mabus-mailroom add | list | remove | serve | google-auth-adapter."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import secrets
import stat
import sys
import webbrowser
from pathlib import Path

import httpx

from . import __version__
from . import googlewire as gw
from .config import (KNOWN_SCOPES, MODE_DRAFTS, MODE_READONLY, MODE_SCOPES, MODE_SEND, SCOPE_CALENDAR_EVENTS,
                     SCOPE_CALENDAR_READONLY, SCOPE_COMPOSE, SCOPE_DRIVE_FILE, SCOPE_READONLY, WRITE_SCOPES,
                     WRITE_SCOPE_LABELS, Account, Config, ConfigError, validate_alias)
from .gmail import GmailClient
from .oauth import (OAuthClient, OAuthError, build_auth_url, exchange_code, make_pkce_pair, revoke_token,
                    wait_for_redirect)
from .tokenstore import CLIENT_KEY, StoreError, account_key, open_store, resolve_store_kind


def _err(msg: str) -> int:
    print(f"mabus-mailroom: {msg}", file=sys.stderr)
    return 1


def _command_settings(args) -> dict:
    """Settings for the 'command' store from `add` flags (names and options only, never secrets)."""
    settings: dict = {"preset": args.store_preset}
    if args.store_vault:
        settings["vault"] = args.store_vault
    env = {}
    for pair in args.store_env or []:
        k, sep, v = pair.partition("=")
        if not sep or not k:
            raise StoreError(f"--store-env needs KEY=VALUE, got {pair!r}")
        if any(w in k.upper() for w in ("TOKEN", "SECRET", "PASSWORD", "SESSION", "KEY_")) and "PROVIDER" not in k.upper():
            raise StoreError(f"--store-env {k}: put secrets in your shell environment, not in Mabus Mailroom's config")
        env[k] = v
    if env:
        settings["env"] = env
    for op in ("get", "set", "delete"):
        cmd = getattr(args, f"store_{op}", None)
        if cmd:
            settings[op] = cmd
    return settings


def _open_store(cfg: Config, requested: str | None = None, args=None):
    kind = resolve_store_kind(requested, cfg.store)
    if kind == "command" and not cfg.command_store:
        if args is None or not getattr(args, "store_preset", None):
            raise StoreError("the command store needs --store-preset (proton-pass, 1password, bitwarden or custom)")
        cfg.command_store = _command_settings(args)
    store = open_store(kind, cfg.command_store)
    if cfg.store == "auto":
        cfg.store = kind
    return store


# ----------------------------------------------------------------------------- add


def cmd_add(args) -> int:
    alias = validate_alias(args.alias)
    cfg = Config.load()
    store = _open_store(cfg, args.store, args)

    client_data = store.get(CLIENT_KEY)
    if args.client_file:
        data = json.loads(Path(args.client_file).expanduser().read_text(encoding="utf-8"))
        client = OAuthClient.from_google_json(data)
        store.set(CLIENT_KEY, client.to_dict())
        print("Stored your OAuth client in the token store. You may delete the downloaded JSON file now.")
    elif client_data:
        client = OAuthClient(**client_data)
    else:
        return _err("no OAuth client yet: pass --client-file path/to/client_secret.json (a Desktop app client)")

    mode = MODE_SEND if args.send else MODE_DRAFTS if args.drafts else MODE_READONLY
    scopes = list(MODE_SCOPES[mode])
    if args.calendar_write:
        # calendar.events also covers reading events; calendar.readonly keeps calendarList.list working
        scopes += [SCOPE_CALENDAR_EVENTS, SCOPE_CALENDAR_READONLY]
    elif args.calendar:
        scopes += [SCOPE_CALENDAR_READONLY]
    if args.drive:
        scopes.append(SCOPE_DRIVE_FILE)
    verifier, challenge = make_pkce_pair()
    state = secrets.token_urlsafe(24)

    def on_ready(port: int) -> None:
        on_ready.redirect = f"http://127.0.0.1:{port}"
        url = build_auth_url(client, on_ready.redirect, scopes, state, challenge, args.login_hint)
        print(f"\nAuthorize account '{alias}' ({mode}). Open this URL in a browser on THIS machine:\n\n{url}\n", file=sys.stderr)
        if args.port:
            print(f"(Headless? From your desktop: ssh -L {port}:127.0.0.1:{port} <this-host>, then open the URL.)", file=sys.stderr)
        if not args.no_browser:
            webbrowser.open(url)

    try:
        code = wait_for_redirect(args.port or 0, state, args.timeout, on_ready)
    except OAuthError as exc:
        return _err(str(exc))

    async def finish() -> int:
        async with httpx.AsyncClient(timeout=30) as http:
            tokens = await exchange_code(http, client, code, verifier, on_ready.redirect)
            granted = set((tokens.get("scope") or "").split())
            if SCOPE_READONLY not in granted:
                await revoke_token(http, tokens["refresh_token"])
                return _err("the gmail.readonly permission was not granted; nothing was saved")
            final_mode = mode
            if mode != MODE_READONLY and SCOPE_COMPOSE not in granted:
                print("The compose permission was not granted; saving this account as read-only.", file=sys.stderr)
                final_mode = MODE_READONLY
            if args.calendar and SCOPE_CALENDAR_READONLY not in granted:
                print("The calendar permission was not granted; saving this account without calendar access.",
                      file=sys.stderr)
            if args.calendar_write and SCOPE_CALENDAR_EVENTS not in granted:
                print("The calendar-write permission was not granted; saving this account without calendar write "
                      "access (event reads stay only if calendar.readonly was granted).", file=sys.stderr)
            if args.drive and SCOPE_DRIVE_FILE not in granted:
                print("The Drive permission was not granted; saving this account without Drive access.",
                      file=sys.stderr)
            access = tokens["access_token"]

            async def fixed(_force: bool) -> str:
                return access

            profile = await GmailClient(http, fixed).profile()
            email = profile.get("emailAddress", "")
            for other in cfg.accounts.values():
                if other.alias != alias and other.email.lower() == email.lower():
                    print(f"Note: {email} is also configured as '{other.alias}'.", file=sys.stderr)
            # No revoke of a previous token here: Google revokes the whole grant for this
            # user and project, which would also kill the token we just received.
            kept = sorted(granted & KNOWN_SCOPES)
            store.set(account_key(alias), {"refresh_token": tokens["refresh_token"], "scopes": kept})
            cfg.accounts[alias] = Account(alias=alias, email=email, mode=final_mode, scopes=kept)
            cfg.save()
            print(f"Added '{alias}' = {email} ({final_mode}). Tokens are in the {store.name} store.")
            return 0

    try:
        return asyncio.run(finish())
    except (OAuthError, httpx.HTTPError) as exc:
        return _err(str(exc))


# ----------------------------------------------------------------------------- list / remove


def cmd_list(args) -> int:
    cfg = Config.load()
    if not cfg.accounts:
        print("No accounts. Add one with: mabus-mailroom add <alias> --client-file client_secret.json")
        return 0
    print(f"store: {cfg.store}   config: {cfg.path}")
    for a in sorted(cfg.accounts.values(), key=lambda a: a.alias):
        print(f"  {a.alias:<16} {a.email:<40} {a.mode}{' +calendar' if a.can_calendar else ''}")
    return 0


def cmd_remove(args) -> int:
    alias = validate_alias(args.alias)
    cfg = Config.load()
    if alias not in cfg.accounts:
        return _err(f"no account {alias!r}")
    store = _open_store(cfg)
    secret = store.get(account_key(alias))
    email = cfg.accounts[alias].email.lower()
    shared = [a.alias for a in cfg.accounts.values() if a.alias != alias and email and a.email.lower() == email]
    if shared and not args.keep_grant:
        print(f"Not revoking at Google: the same address is also '{', '.join(shared)}', "
              "and revoking would cut that alias off too.")
    elif secret and secret.get("refresh_token") and not args.keep_grant:
        async def rev() -> bool:
            async with httpx.AsyncClient(timeout=30) as http:
                return await revoke_token(http, secret["refresh_token"])
        try:
            ok = asyncio.run(rev())
        except httpx.HTTPError:
            ok = False
        print("Revoked the grant at Google." if ok else
              "Could not revoke at Google (already revoked or offline); remove it at myaccount.google.com/permissions.")
    store.delete(account_key(alias))
    del cfg.accounts[alias]
    cfg.save()
    if not cfg.accounts:
        store.delete(CLIENT_KEY)
        print("That was the last account; the stored OAuth client was deleted too.")
    print(f"Removed '{alias}'.")
    return 0


# ----------------------------------------------------------------------------- serve


LOOPBACK_HOSTS = ("127.0.0.1", "::1")


def parse_http_listen(value: str) -> tuple[str, int]:
    """--http HOST:PORT, loopback only: the HTTP transport has no client authentication of its own, so it is meant to
    sit behind something that does (a gateway on the same machine)."""
    host, sep, port = value.rpartition(":")
    host = host.strip("[]")
    if not sep or host not in LOOPBACK_HOSTS or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ConfigError("--http takes 127.0.0.1:PORT or [::1]:PORT (loopback only)")
    return host, int(port)


def cmd_serve(args) -> int:
    from .server import build_server, build_service

    listen = parse_http_listen(args.http) if args.http else None
    if listen and args.no_confirm_send and not args.http_writes:
        return _err("--http serves read-only; --no-confirm-send does not apply")
    if args.http_writes and not listen:
        return _err("--http-writes needs --http 127.0.0.1:PORT (writes over stdio need only --no-confirm-send)")
    if args.http_writes and not args.no_confirm_send:
        return _err("--http-writes is allowed only with --no-confirm-send: the caller must have its own approval "
                    "step in front of the port (here: an operating-system limit on who may connect)")
    if args.http_writes and args.read_only:
        return _err("--http-writes and --read-only contradict each other: --read-only serves no write tools")
    if args.http_writes and not args.google_auth_socket:
        return _err("--http-writes needs --google-auth-socket PATH: the write door keeps no Google credentials and "
                    "no direct network path; the gateway-side adapter serves them "
                    "(mabus-mailroom google-auth-adapter)")
    if args.google_auth_socket and not (listen and args.http_writes):
        return _err("--google-auth-socket is the write door's only way out: it applies only together with "
                    "--http and --http-writes")
    if args.http_writes and not args.http_peer_user:
        return _err("--http-writes needs --http-peer-user USER: the write port answers one local user only (the "
                    "gateway's), checked by the kernel's owner of each caller's socket, never only a firewall rule")
    if args.http_peer_user and not args.http_writes:
        return _err("--http-peer-user applies only together with --http-writes")
    peer_uid = None
    if args.http_peer_user:
        from .gateway import PEER_HOST, PeerUserError, resolve_peer_uid
        if listen[0] != PEER_HOST:
            return _err("--http-peer-user needs --http 127.0.0.1:PORT (the caller check reads the IPv4 table)")
        try:
            peer_uid = resolve_peer_uid(args.http_peer_user)
        except PeerUserError as e:
            return _err(str(e))
    read_only = args.read_only or (listen is not None and not args.http_writes)
    gateway = bool(args.google_auth_socket)

    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="mabus-mailroom %(levelname)s %(message)s")
    if gateway:
        logging.getLogger("httpx").setLevel(logging.WARNING)  # request URLs may carry mail search text
    cfg = Config.load()
    # The gateway door opens no token store at all: credentials live in the google-auth adapter.
    store = None if gateway else (_open_store(cfg) if cfg.accounts else None)

    async def main() -> None:
        if gateway:
            from .gateway import build_gateway_service, run_guarded_http
            from .googlewire import unix_async_transport
            service, close_transports = build_gateway_service(
                cfg, unix_async_transport(args.google_auth_socket), read_only=read_only)
            try:
                server = build_server(service, confirm_send=not args.no_confirm_send)
                await run_guarded_http(server, listen[0], listen[1], peer_uid)
            finally:
                await close_transports()
            return
        async with httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=10.0)) as http:
            if store is None:
                from .service import MultiGmail
                service = MultiGmail(cfg, {}, read_only=True)
            else:
                service = build_service(cfg, store, http, read_only=read_only)
            server = build_server(service, confirm_send=not args.no_confirm_send)
            if listen:
                await server.run_streamable_http_async(host=listen[0], port=listen[1])
            else:
                await server.run_stdio_async()

    asyncio.run(main())
    return 0


# ----------------------------------------------------------------------------- gateway adapter


def cmd_google_auth_adapter(args) -> int:
    from .googleadapter import cmd_google_auth_adapter as run

    return run(args)


def cmd_item17_door(args) -> int:
    from .item17door import cmd_item17_door as run

    return run(args)


# ----------------------------------------------------------------------------- service copies

def cmd_export_credential(args) -> int:
    """Print ONE stored secret (the OAuth client, or one account's refresh token) as JSON on stdout, for a pipe into a
    sealing tool (systemd-creds encrypt). Refused unless stdout is a pipe, so it never lands on a screen, in a file
    or in the journal. Without --write-service, any account or token holding a write scope (gmail.compose,
    calendar.events, drive.file) is refused: a service copy is read-only. --write-service allows exactly those
    three, for a guarded write service whose port only a trusted caller can reach."""
    if sys.stdout.isatty():
        return _err("export-credential writes a secret: pipe it into the sealing tool, never to a terminal")
    try:
        mode = os.fstat(sys.stdout.fileno()).st_mode
    except (OSError, ValueError):
        mode = 0
    if not stat.S_ISFIFO(mode):
        # a `> file` redirect would leave the secret in a file at the shell's umask; a socket may be journald
        return _err("export-credential writes a secret: pipe it into the sealing tool, never into a file")
    cfg = Config.load()
    if args.what == "client":
        key = CLIENT_KEY
    else:
        alias = validate_alias(args.what)
        if alias not in cfg.accounts:
            return _err(f"no account {alias!r}")
        if not args.write_service:
            held = [s for s in WRITE_SCOPES if s in cfg.accounts[alias].scopes]
            if held:
                return _err(_write_scope_refusal("account", alias, held))
        key = account_key(alias)
    value = _open_store(cfg).get(key)
    if not value:
        return _err(f"nothing stored under {key}")
    if args.what != "client" and not isinstance(value.get("scopes"), list):
        return _err(f"the stored token of {args.what!r} records no scopes; re-add the account read-only first")
    if args.what != "client" and any(not isinstance(s, str) or s not in KNOWN_SCOPES for s in value["scopes"]):
        return _err("stored token carries an unrecognized scope; reauthorize with only Mailroom's documented grants")
    if args.what != "client" and not args.write_service:
        held = [s for s in WRITE_SCOPES if s in value["scopes"]]
        if held:
            return _err(_write_scope_refusal("token", args.what, held))
    sys.stdout.write(json.dumps(value, separators=(",", ":")))
    sys.stdout.flush()
    return 0


def _write_scope_refusal(kind: str, name: str, held: list[str]) -> str:
    """The v0.3.0 refusal, word for word, when gmail.compose is the only write scope held."""
    label = " and ".join(WRITE_SCOPE_LABELS[s] for s in held)
    if kind == "account":
        if held == [SCOPE_COMPOSE]:
            return (f"account {name!r} holds the {label} grant; a service copy is read-only, "
                    f"so re-add it read-only (`mabus-mailroom add {name}` without --drafts or --send) first")
        return (f"account {name!r} holds the {label} grant; a service copy is read-only, "
                f"so re-add it without the write flags (`mabus-mailroom add {name}` with neither --send nor "
                f"--calendar-write nor --drive) first")
    if held == [SCOPE_COMPOSE]:
        return (f"the stored token of {name!r} carries the {label} grant; a service copy is read-only, "
                f"so re-add the account read-only first")
    return (f"the stored token of {name!r} carries the {label} grant; a service copy is read-only, "
            f"so re-add the account without the write flags first")


def cmd_service_config(args) -> int:
    """Print the non-secret config for a service copy: the named accounts, their mode and granted scopes, store
    'credentials' (secrets come from systemd credentials, never from this file). Without --write-service the copy
    is read-only, exactly as v0.3.0 printed it; with --write-service the real mode and all granted scopes, for a
    guarded write service whose port only a trusted caller can reach."""
    cfg = Config.load()
    out = {"version": 1, "store": "credentials", "accounts": {}}
    for alias in args.aliases.split(","):
        alias = validate_alias(alias.strip())
        acc = cfg.accounts.get(alias)
        if acc is None:
            return _err(f"no account {alias!r}")
        if args.write_service:
            out["accounts"][alias] = {"email": acc.email, "mode": acc.mode,
                                      "scopes": sorted(set(acc.scopes) & KNOWN_SCOPES)}
        else:
            out["accounts"][alias] = {"email": acc.email, "mode": MODE_READONLY,
                                      "scopes": sorted(set(acc.scopes) & {SCOPE_READONLY, SCOPE_CALENDAR_READONLY})}
    print(json.dumps(out, indent=2))
    return 0


# ----------------------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mabus-mailroom", description="Mabus Mailroom: an MCP server for several Gmail accounts.")
    p.add_argument("--version", action="version", version=f"mabus-mailroom {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("add", help="authorize a Gmail account under an alias (re-run to change its mode)")
    a.add_argument("alias")
    m = a.add_mutually_exclusive_group()
    m.add_argument("--drafts", action="store_true", help="also allow creating drafts (gmail.compose); default is read-only")
    m.add_argument("--send", action="store_true", help="allow drafts AND sending real email (gmail.compose)")
    cal = a.add_mutually_exclusive_group()
    cal.add_argument("--calendar", action="store_true",
                     help="also allow READING Google Calendar (calendar.readonly); independent of the mail mode")
    cal.add_argument("--calendar-write", action="store_true",
                     help="also allow WRITING Google Calendar events (calendar.events; includes event reads)")
    a.add_argument("--drive", action="store_true",
                   help="also allow Google Drive for files this app created or the user opened with it (drive.file)")
    a.add_argument("--client-file", help="Desktop-app OAuth client JSON from Google Cloud (needed the first time)")
    a.add_argument("--store", choices=["auto", "keyring", "file", "command"], default=None,
                   help="where tokens live (first run only): OS keychain, encrypted file, or a password manager CLI")
    a.add_argument("--store-preset", choices=["proton-pass", "1password", "bitwarden", "custom"],
                   help="password manager for --store command")
    a.add_argument("--store-vault", help="vault name for --store command (default: mabus-mailroom)")
    a.add_argument("--store-env", action="append", metavar="KEY=VALUE",
                   help="extra non-secret environment for the CLI, e.g. PROTON_PASS_KEY_PROVIDER=fs")
    a.add_argument("--store-get", help="custom preset: command that prints the secret for {item}")
    a.add_argument("--store-set", help="custom preset: command that reads the secret for {item} from stdin")
    a.add_argument("--store-delete", help="custom preset: command that deletes {item}")
    a.add_argument("--port", type=int, default=0, help="fixed loopback port (for SSH forwarding); default random")
    a.add_argument("--no-browser", action="store_true", help="print the URL instead of opening a browser")
    a.add_argument("--login-hint", help="pre-select this Google address on the consent screen")
    a.add_argument("--timeout", type=float, default=300, help="seconds to wait for the browser (default 300)")
    a.set_defaults(func=cmd_add)

    ls = sub.add_parser("list", help="show configured accounts")
    ls.set_defaults(func=cmd_list)

    for name in ("remove", "revoke"):
        r = sub.add_parser(name, help="revoke an account's grant at Google and delete its tokens")
        r.add_argument("alias")
        r.add_argument("--keep-grant", action="store_true", help="only delete local tokens, do not revoke at Google")
        r.set_defaults(func=cmd_remove)

    s = sub.add_parser("serve", help="run the MCP server on stdio (MCP clients start this)")
    s.add_argument("--read-only", action="store_true", help="disable drafts and sending for every account")
    s.add_argument("--no-confirm-send", action="store_true",
                   help="do not ask the human (MCP elicitation) before each send; rely on the client's own approval")
    s.add_argument("--http", metavar="127.0.0.1:PORT",
                   help="serve MCP over streamable HTTP on a loopback address instead of stdio (read-only unless "
                        "--http-writes)")
    s.add_argument("--http-writes", action="store_true",
                   help="with --http and --no-confirm-send: serve the write tools too, for a guarded door. The port "
                        "has no client authentication of its own; it is safe only when the operator limits who may "
                        "connect (a firewall rule admitting one user, for example)")
    s.add_argument("--http-peer-user", metavar="USER",
                   help="with --http-writes (required): the only local user (name or uid) whose connections the "
                        "write port answers, told by the kernel's owner of the caller's socket; every other caller "
                        "gets 403 before any tool runs")
    s.add_argument("--google-auth-socket", metavar="PATH",
                   help="with --http-writes: the google-auth adapter's Unix socket "
                        "(/run/mabus-google-auth/api.sock). The write door then keeps no Google credentials at all "
                        "and its only way to Google is that socket (gateway mode)")
    s.set_defaults(func=cmd_serve)

    g = sub.add_parser("google-auth-adapter",
                       help="run the gateway-side Google credential adapter (a system service, not for interactive "
                            "use): serves one Unix socket, one caller")
    g.add_argument("--socket", metavar="PATH",
                   default=os.environ.get("MABUS_GOOGLE_AUTH_SOCKET", gw.ADAPTER_SOCKET_DEFAULT),
                   help="socket to serve the write door on (default: %(default)s)")
    g.add_argument("--socket-mode", type=lambda s: int(s, 8), default=0o660,
                   help="socket permission bits, octal (default: 0660: the door's group connects, nobody else)")
    g.add_argument("--socket-group", metavar="GROUP",
                   help="group name or gid that owns the socket with the adapter (default: the service's own group)")
    g.add_argument("--frontend-uid", metavar="UID",
                   default=os.environ.get("MABUS_GOOGLE_AUTH_FRONTEND_UID", gw.FRONTEND_UID_DEFAULT),
                   help="user (or uid) of the only peer served, from SO_PEERCRED (default: %(default)s)")
    g.add_argument("--direct", action="store_true",
                   help="call Google itself over TLS instead of through a gate: only Google's three API hosts and only "
                        "the mail and calendar calls Mailroom makes, no Drive. The gate and run-token options are not used")
    g.add_argument("--gate-socket", metavar="PATH",
                   default=os.environ.get("MABUS_GATE_SOCKET", gw.GATE_SOCKET_DEFAULT),
                   help="the mabus gate's socket, the way to Google without --direct (default: %(default)s)")
    g.add_argument("--refresh-socket", metavar="PATH",
                   default=os.environ.get("MABUS_REFRESH_SOCKET", gw.REFRESH_SOCKET_DEFAULT),
                   help="the mint's refresh socket for the signed run token (default: %(default)s)")
    g.add_argument("--token-file", metavar="PATH",
                   help="the signed run token (default: $CREDENTIALS_DIRECTORY/run-token, LoadCredential=run-token)")
    g.add_argument("--credentials-dir", metavar="DIR",
                   help="systemd credentials directory with mailroom-client and mailroom-account-<alias> "
                        "(default: $CREDENTIALS_DIRECTORY)")
    g.add_argument("--home", metavar="DIR", help="config directory (same as MABUS_MAILROOM_HOME)")
    g.set_defaults(func=cmd_google_auth_adapter)

    d = sub.add_parser("item17-door",
                       help="serve MCP on a systemd Unix socket behind an Item 17 door, with a view per caller")
    d.add_argument("--prefix", required=True, help="the name Item 17 is installed with, used in its header names")
    d.add_argument("--workloads", metavar="FILE",
                   help="JSON file with the accounts, send_as and mail_for of each enrolled workload; without it "
                        "every workload is refused")
    d.add_argument("--google-auth-socket", metavar="PATH", default=gw.ADAPTER_SOCKET_DEFAULT,
                   help="the google-auth adapter's Unix socket, the only way to Google (default: %(default)s)")
    d.set_defaults(func=cmd_item17_door)

    e = sub.add_parser("export-credential", help="print one stored secret as JSON into a pipe (for sealing)")
    e.add_argument("what", help="'client' or an account alias")
    e.add_argument("--write-service", action="store_true",
                   help="allow the gmail.compose, calendar.events and drive.file grants, for a guarded write service "
                        "copy (without it, any write grant is refused)")
    e.set_defaults(func=cmd_export_credential)

    sc = sub.add_parser("service-config", help="print the non-secret config of a service copy")
    sc.add_argument("--aliases", required=True, help="comma-separated account aliases")
    sc.add_argument("--write-service", action="store_true",
                    help="print the real mode and granted scopes (for a guarded write service copy), not the "
                         "read-only view")
    sc.set_defaults(func=cmd_service_config)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ConfigError, StoreError, OAuthError) as exc:
        return _err(str(exc))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
