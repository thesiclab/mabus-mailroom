"""The Google gateway split: the write door and the google-auth adapter, all offline.

The door and adapter normally use ``httpx.MockTransport`` in these tests. Socket framing
tests put the real adapter connection on a local Unix socket, still with a fake mabus gate.
Real Gmail/Calendar/Drive client classes exercise the paths, methods, content types and
error mapping used in production.
"""

import asyncio
import base64
import json
import os
import time
from urllib.parse import parse_qsl

import httpx
import pytest
from mcp import Client
from conftest import unwrap
from fakes import config_with, make_msg

from mabus_mailroom import cli, gateway, server
from mabus_mailroom import googleadapter as ga
from mabus_mailroom import googlewire as gw
from mabus_mailroom.config import (MODE_READONLY, MODE_SEND, SCOPE_CALENDAR_EVENTS, SCOPE_CALENDAR_READONLY,
                                   SCOPE_DRIVE_FILE)
from mabus_mailroom.calendar import CalendarClient, CalendarError
from mabus_mailroom.drive import DriveClient, DriveError
from mabus_mailroom.gmail import GmailClient, GmailError
from mabus_mailroom.service import ToolError
from mabus_mailroom.tokenstore import CLIENT_KEY, CredentialsDirStore, account_key

RUN_TOKEN = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJtYWJ1czpkb29yOmdvb2dsZS1hcGkifQ.sig"
WRITE_TOOLS = {'create_draft', 'send_message', 'send_draft', 'create_event', 'update_event', 'delete_event',
               'respond_to_event', 'drive_create_file', 'drive_update_file', 'drive_trash_file',
               'drive_copy_file', 'drive_share_file'}


def config():
    cfg = config_with(home=MODE_SEND, other=MODE_READONLY)
    cfg.accounts['home'].scopes += [SCOPE_CALENDAR_EVENTS, SCOPE_CALENDAR_READONLY, SCOPE_DRIVE_FILE]
    return cfg


def seal(tmp_path, aliases=('home', 'other'), client=True):
    """A real CredentialsDirStore over a temp directory: mailroom-client + one file per alias."""
    d = tmp_path / 'creds'
    d.mkdir(exist_ok=True)
    if client:
        (d / 'mailroom-client').write_text(json.dumps({'client_id': 'cid-1', 'client_secret': 'csecret-1'}))
    for a in aliases:
        (d / f'mailroom-account-{a}').write_text(json.dumps({'refresh_token': f'rt-{a}', 'scopes': []}))
    return CredentialsDirStore(str(d))


class FakeGate:
    """Stands in for the mabus gate: records what left, answers like Google.

    * access: refresh token -> the access token Google hands out for it
    * fail_refresh: refresh tokens Google rejects (invalid_grant)
    * stale: access tokens that get exactly one 401 before working
    * answer: optional callable(method, google_path) -> httpx.Response | None
    """

    def __init__(self, access=None, fail_refresh=(), stale=(), answer=None):
        self.calls = []
        self.access = access or {}
        self.fail_refresh = set(fail_refresh)
        self.stale = set(stale)
        self.answer = answer

    def handler(self, request: httpx.Request) -> httpx.Response:
        target = request.url.raw_path.decode('ascii')
        self.calls.append({'method': request.method, 'target': target,
                           'token': request.headers.get(gw.TOKEN_HEADER),
                           'auth': request.headers.get('authorization'),
                           'ct': request.headers.get('content-type'),
                           'body': request.content})
        assert target.startswith(gw.GATE_ROUTE + '/')
        if target == gw.GATE_ROUTE + '/token':
            assert request.headers.get('authorization') is None, "client credentials ride in the body"
            form = dict(parse_qsl(request.content.decode()))
            if form.get('grant_type') != 'refresh_token':
                return httpx.Response(400, json={'error': 'unsupported_grant_type'})
            if form.get('refresh_token') in self.fail_refresh:
                return httpx.Response(400, json={'error': 'invalid_grant'})
            return httpx.Response(200, json={'access_token': self.access[form['refresh_token']],
                                             'expires_in': 3600, 'token_type': 'Bearer'})
        gpath = target[len(gw.GATE_ROUTE):]
        auth = request.headers.get('authorization') or ''
        if auth.removeprefix('Bearer ') in self.stale:
            self.stale.discard(auth.removeprefix('Bearer '))
            return httpx.Response(401, json={'error': {'code': 401, 'message': 'Invalid Credentials'}})
        if self.answer is not None:
            resp = self.answer(request.method, gpath)
            if resp is not None:
                return resp
        return httpx.Response(200, json={'gateway': gpath})

    def api_calls(self, prefix=''):
        return [c for c in self.calls if c['target'] != gw.GATE_ROUTE + '/token'
                and c['target'][len(gw.GATE_ROUTE):].startswith(prefix)]

    def token_calls(self):
        return [c for c in self.calls if c['target'] == gw.GATE_ROUTE + '/token']


def make_app(tmp_path, fg, cfg=None):
    gate = ga.GateClient(httpx.MockTransport(fg.handler), ga.RunTokenSource(RUN_TOKEN, None))
    app = ga.GoogleAuthApp.open(cfg or config(), seal(tmp_path), gate)
    return app, gate


def door_over_app(app):
    """A MockTransport that behaves like the adapter's frontend leg, minus the socket."""
    seen = []

    async def handler(request: httpx.Request) -> httpx.Response:
        headers = [(k.lower(), v) for k, v in request.headers.items()]
        seen.append(headers)
        body = await gw.request_body(request)
        status, ctype, out = await app.handle(request.method, request.url.raw_path.decode('ascii'),
                                              headers, body)
        return httpx.Response(status, headers={'content-type': ctype}, content=out)

    return httpx.MockTransport(handler), seen


async def test_adapter_forwards_gmail_calendar_and_drive(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home', 'rt-other': 'at-other'})
    app, gate = make_app(tmp_path, fg)
    try:
        status, ctype, body = await app.handle('GET', '/gmail/v1/users/me/messages?q=inbox&maxResults=20',
                                               [('x-mailroom-alias', 'home')], b'')
        assert json.loads(body) == {'gateway': '/gmail/v1/users/me/messages?q=inbox&maxResults=20'}
        assert ctype == 'application/json'
        call = fg.api_calls('/gmail')[0]
        assert call['method'] == 'GET'
        assert call['target'] == '/google-api/gmail/v1/users/me/messages?q=inbox&maxResults=20'
        assert call['auth'] == 'Bearer at-home'      # the adapter's own Google token
        assert call['token'] == RUN_TOKEN            # the signed run token, gate leg only
        assert call['ct'] is None
        # the adapter refreshed the access token itself, through the gate's token family
        tok = fg.token_calls()
        assert len(tok) == 1 and tok[0]['ct'] == 'application/x-www-form-urlencoded'
        assert b'refresh_token=rt-home' in tok[0]['body'] and b'client_secret=csecret-1' in tok[0]['body']

        status, _, _ = await app.handle('GET', '/calendar/v3/users/me/calendarList',
                                        [('x-mailroom-alias', 'home')], b'')
        assert status == 200
        assert fg.api_calls('/calendar')[0]['target'] == '/google-api/calendar/v3/users/me/calendarList'

        status, _, _ = await app.handle('POST', '/upload/drive/v3/files?uploadType=multipart&fields=id',
                                        [('x-mailroom-alias', 'home'),
                                         ('content-type', 'multipart/related; boundary=b')],
                                        b'--b\r\ncontent\r\n--b--')
        assert status == 200
        up = fg.api_calls('/upload')[0]
        assert up['ct'].startswith('multipart/related') and b'content' in up['body']
        assert up['auth'] == 'Bearer at-home'
    finally:
        await app.aclose()
        await gate.aclose()


async def test_two_aliases_use_two_credentials(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home', 'rt-other': 'at-other'})
    app, gate = make_app(tmp_path, fg)
    try:
        for alias in ('home', 'other'):
            status, _, _ = await app.handle('GET', '/gmail/v1/users/me/labels',
                                            [('x-mailroom-alias', alias)], b'')
            assert status == 200
        assert [c['auth'] for c in fg.api_calls()] == ['Bearer at-home', 'Bearer at-other']
        assert len(fg.token_calls()) == 2          # one refresh per account, not one shared
    finally:
        await app.aclose()
        await gate.aclose()


async def test_frontend_cannot_reach_token_or_leave_the_families(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home'})
    app, gate = make_app(tmp_path, fg)
    try:
        async def answer(method, target, headers=(), body=b''):
            return await app.handle(method, target, list(headers), body)

        status, _, body = await answer('POST', '/token',
                                       [('x-mailroom-alias', 'home'),
                                        ('content-type', 'application/x-www-form-urlencoded')],
                                       b'grant_type=refresh_token&refresh_token=rt-home')
        assert status == 403 and 'not served to callers' in json.loads(body)['error']['message']
        assert fg.token_calls() == []              # nothing reached the gate

        for target in ('/admin/directory/v1/users', '/gmail/v1/users/me', '/contactsv3/other'):
            status, _, _ = await answer('GET', target, [('x-mailroom-alias', 'home')])
            assert status == 404, target
        for target in ('//gmail/v1/users/me/x', '/gmail/v1/users/me/../me/x', '/gmail%2fv1/users/me/x',
                       '/gmail/v1/users/me/x%2e%2e/y', 'http://www.googleapis.com/calendar/v3/',
                       '/calendar/v3/calendars/a%2f b/events', '/gmail/v1/users/me/x#f'):
            status, _, _ = await answer('GET', target, [('x-mailroom-alias', 'home')])
            assert status == 400, target
        status, _, _ = await answer('DELETE', '/drive/v3/files/F')          # drive has no DELETE verb
        assert status == 405
        status, _, _ = await answer('PUT', '/gmail/v1/users/me/drafts/D')
        assert status == 405
        status, _, _ = await answer('CONNECT', '/gmail/v1/users/me/x')
        assert status == 405
        status, _, body = await answer('GET', '/gmail/v1/users/me/messages', [('x-mailroom-alias', 'who')])
        assert status == 403 and 'unknown account' in json.loads(body)['error']['message']
        status, _, _ = await answer('GET', '/gmail/v1/users/me/messages')   # no alias header
        assert status == 400
        # a calendar or Drive path needs the account's grant
        status, _, body = await answer('GET', '/calendar/v3/users/me/calendarList',
                                       [('x-mailroom-alias', 'other')])
        assert status == 403 and 'no calendar grant' in json.loads(body)['error']['message']
        status, _, _ = await answer('GET', '/drive/v3/files', [('x-mailroom-alias', 'other')])
        assert status == 403
        status, _, _ = await answer('POST', '/gmail/v1/users/me/messages/send', [('x-mailroom-alias', 'other')])
        assert status == 403 and not fg.token_calls()
        status, _, _ = await answer('POST', '/gmail/v1/users/me/labels', [('x-mailroom-alias', 'home')])
        assert status == 403 and not fg.token_calls()
        # headers the frontend invented are dropped, not forwarded: the adapter builds its own
        await answer('GET', '/gmail/v1/users/me/labels',
                     [('x-mailroom-alias', 'home'), ('authorization', 'Bearer stolen'),
                      ('x-mabus-token', 'forged'), ('host', 'evil.example')])
        call = fg.api_calls('/gmail')[0]
        assert call['auth'] == 'Bearer at-home' and call['token'] == RUN_TOKEN
        # a body content type the family does not take is refused before the gate
        status, _, _ = await answer('POST', '/gmail/v1/users/me/drafts',
                                    [('x-mailroom-alias', 'home'), ('content-type', 'text/plain')], b'x')
        assert status == 400
        assert len(fg.api_calls()) == 1
    finally:
        await app.aclose()
        await gate.aclose()


async def test_adapter_error_shapes(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home'}, fail_refresh={'rt-other'},
                  answer=lambda m, p: httpx.Response(302, headers={'location': 'https://elsewhere/'})
                  if p.startswith('/calendar/') else None)
    app, gate = make_app(tmp_path, fg)
    try:
        # a revoked refresh token becomes a 401 that says what the owner must do
        status, _, body = await app.handle('GET', '/gmail/v1/users/me/labels',
                                           [('x-mailroom-alias', 'other')], b'')
        assert status == 401
        error = json.loads(body)['error']
        assert error['errors'][0]['reason'] == 'reauthRequired' and 'mabus-mailroom add' in error['message']

        # an upstream redirect is refused, never followed
        status, _, body = await app.handle('GET', '/calendar/v3/users/me/calendarList',
                                           [('x-mailroom-alias', 'home')], b'')
        assert status == 502 and 'redirect' in json.loads(body)['error']['message']
        assert all(c['target'] == '/google-api/calendar/v3/users/me/calendarList' for c in fg.api_calls())

        # a body over the family cap is cut at the door
        status, _, _ = await app.handle('POST', '/calendar/v3/calendars/primary/events',
                                        [('x-mailroom-alias', 'home'),
                                         ('content-type', 'application/json')],
                                        b'{"pad":"' + b'a' * (1024 * 1024) + b'"}')
        assert status == 413

        # an upstream status and body pass through as Google shaped them
        fg.answer = lambda m, p: httpx.Response(500, json={'error': {'code': 500, 'message': 'backendError'}}) \
            if p.startswith('/gmail/') else None
        status, _, body = await app.handle('GET', '/gmail/v1/users/me/labels',
                                           [('x-mailroom-alias', 'home')], b'')
        assert status == 500 and json.loads(body)['error']['message'] == 'backendError'

        # the gate being down is a 502, not a crash
        def unreachable(request):
            raise httpx.ConnectError('gate is down')

        gate2 = ga.GateClient(httpx.MockTransport(unreachable), ga.RunTokenSource(RUN_TOKEN, None))
        app2 = ga.GoogleAuthApp.open(config(), seal(tmp_path), gate2)
        status, _, body = await app2.handle('GET', '/gmail/v1/users/me/labels',
                                            [('x-mailroom-alias', 'home')], b'')
        assert status == 502 and 'unreachable' in json.loads(body)['error']['message']
        await app2.aclose()
        await gate2.aclose()
    finally:
        await app.aclose()
        await gate.aclose()


async def test_a_read_repeats_once_on_401_a_write_never(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home'}, stale={'at-home'})
    app, gate = make_app(tmp_path, fg)
    try:
        status, _, _ = await app.handle('GET', '/gmail/v1/users/me/messages',
                                        [('x-mailroom-alias', 'home')], b'')
        assert status == 200
        assert len(fg.api_calls()) == 2 and len(fg.token_calls()) == 2   # initial + forced refresh

        fg.calls.clear()
        fg.stale.add('at-home')                    # the write gets its own 401
        status, _, _ = await app.handle('POST', '/gmail/v1/users/me/drafts',
                                        [('x-mailroom-alias', 'home'),
                                         ('content-type', 'application/json')],
                                        json.dumps({'message': {'raw': 'abc'}}).encode())
        assert status == 401
        assert len(fg.api_calls()) == 1 and fg.token_calls() == []       # cached token, one write, no retry
    finally:
        await app.aclose()
        await gate.aclose()


async def test_no_token_ever_comes_back(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home'}, fail_refresh={'rt-other'})
    app, gate = make_app(tmp_path, fg)
    secrets = (RUN_TOKEN, 'at-home', 'rt-home', 'rt-other', 'csecret-1', 'cid-1')
    try:
        answers = [
            await app.handle('GET', '/gmail/v1/users/me/messages', [('x-mailroom-alias', 'home')], b''),
            await app.handle('GET', '/gmail/v1/users/me/labels', [('x-mailroom-alias', 'other')], b''),
            await app.handle('POST', '/token', [('x-mailroom-alias', 'home')], b''),
            await app.handle('GET', '/no/such/path', [('x-mailroom-alias', 'home')], b''),
        ]
        for status, ctype, body in answers:
            blob = body + ctype.encode()
            for secret in secrets:
                assert secret.encode() not in blob, secret
            assert b'access_token' not in blob
    finally:
        await app.aclose()
        await gate.aclose()


def authorized_user(tmp_path, alias, **changes):
    """Replace one account's file by a whole authorized_user login; a change to None leaves the field out."""
    login = {'type': 'authorized_user', 'client_id': f'cid-{alias}', 'client_secret': f'csecret-{alias}',
             'refresh_token': f'rt-{alias}', **changes}
    (tmp_path / 'creds' / f'mailroom-account-{alias}').write_text(
        json.dumps({k: v for k, v in login.items() if v is not None}))


@pytest.mark.parametrize('shared_client', [True, False])
async def test_adapter_takes_an_authorized_user_file(tmp_path, shared_client):
    """Its own client is used for it; an account in the two-file form still uses the shared one."""
    fg = FakeGate(access={'rt-home': 'at-home', 'rt-other': 'at-other'})
    store = seal(tmp_path, client=shared_client)
    authorized_user(tmp_path, 'home')
    gate = ga.GateClient(httpx.MockTransport(fg.handler), ga.RunTokenSource(RUN_TOKEN, None))
    app = ga.GoogleAuthApp.open(config(), store, gate)
    try:
        status = {a: (await app.handle('GET', '/gmail/v1/users/me/labels', [('x-mailroom-alias', a)], b''))[0]
                  for a in ('home', 'other')}
        forms = [dict(parse_qsl(c['body'].decode())) for c in fg.token_calls()]
        clients = {f['refresh_token']: (f['client_id'], f['client_secret']) for f in forms}
        assert status == {'home': 200, 'other': 200 if shared_client else 503}
        assert clients == {'rt-home': ('cid-home', 'csecret-home'),
                           **({'rt-other': ('cid-1', 'csecret-1')} if shared_client else {})}
    finally:
        await app.aclose()
        await gate.aclose()


@pytest.mark.parametrize('field', ['client_id', 'client_secret', 'refresh_token'])
@pytest.mark.parametrize('value', [None, '', 7])
async def test_adapter_refuses_an_incomplete_authorized_user_file(tmp_path, field, value):
    """The shared client is there, but never fills the gap, and the other account keeps working."""
    fg = FakeGate(access={'rt-other': 'at-other'})
    store = seal(tmp_path)
    authorized_user(tmp_path, 'home', **{field: value})
    gate = ga.GateClient(httpx.MockTransport(fg.handler), ga.RunTokenSource(RUN_TOKEN, None))
    app = ga.GoogleAuthApp.open(config(), store, gate)
    try:
        status, _, body = await app.handle('GET', '/gmail/v1/users/me/labels', [('x-mailroom-alias', 'home')], b'')
        assert status == 503 and fg.calls == []
        message = json.loads(body)['error']['message']
        assert message.endswith(f'the authorized_user file has no {field}')
        assert not any(v in message for v in ('cid-', 'csecret-', 'rt-'))
        status, _, _ = await app.handle('GET', '/gmail/v1/users/me/labels', [('x-mailroom-alias', 'other')], b'')
        assert status == 200
    finally:
        await app.aclose()
        await gate.aclose()


async def test_adapter_startup_guards(tmp_path):
    gate = ga.GateClient(httpx.MockTransport(FakeGate().handler), ga.RunTokenSource(RUN_TOKEN, None))
    # no OAuth client sealed
    with pytest.raises(ga.AdapterError, match='mailroom-client'):
        ga.GoogleAuthApp.open(config(), seal(tmp_path, client=False), gate)
    # no accounts at all
    with pytest.raises(ga.AdapterError, match='no accounts'):
        ga.GoogleAuthApp.open(config_with(), seal(tmp_path), gate)
    # an alias without a sealed credential is refused per call, not at startup
    cfg = config_with(home=MODE_SEND, stray=MODE_SEND)
    app = ga.GoogleAuthApp.open(cfg, seal(tmp_path, aliases=('home',)), gate)
    status, _, body = await app.handle('GET', '/gmail/v1/users/me/labels',
                                       [('x-mailroom-alias', 'stray')], b'')
    assert status == 503 and 'no sealed refresh token' in json.loads(body)['error']['message']
    await app.aclose()
    await gate.aclose()


def test_adapter_cli_refuses_to_start_without_a_token(tmp_path, capsys):
    missing = str(tmp_path / 'missing-run-token')
    assert cli.main(['google-auth-adapter', '--frontend-uid', '12345', '--token-file', missing]) == 1
    assert 'missing-run-token' in capsys.readouterr().err


def test_adapter_cli_refuses_an_unknown_frontend_uid(tmp_path, capsys):
    (tmp_path / 'run-token').write_text(RUN_TOKEN)
    assert cli.main(['google-auth-adapter', '--frontend-uid', 'no-such-user-name',
                     '--token-file', str(tmp_path / 'run-token')]) == 1
    assert 'neither a number nor a known user' in capsys.readouterr().err


# ------------------------------------------------------------------ the run token

def jwt(exp=None):
    def b64(part):
        return base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b'=').decode()
    return f"{b64({'alg': 'EdDSA'})}.{b64({'exp': exp} if exp is not None else {})}.sig"


class FakeRefresh(ga.RunTokenSource):
    """RunTokenSource with the socket I/O swapped for a script of outcomes."""

    def __init__(self, token, outcomes=(), clock=time.time):
        super().__init__(token, None, clock=clock)
        self.outcomes = list(outcomes)
        self.attempts = []

    async def _refresh_once(self):
        self.attempts.append(self._token)
        if self.outcomes and self.outcomes[0] is not None:
            self._token = self.outcomes.pop(0)
            self._failures = 0
            return True
        if self.outcomes:
            self.outcomes.pop(0)
        self._failures += 1
        return False


async def test_run_token_refreshes_near_expiry_and_keeps_a_refused_one():
    now = 1000.0
    clock = lambda: now  # noqa: E731
    fresh = jwt(exp=now + 900)
    src = FakeRefresh(jwt(exp=now + 60), outcomes=[fresh], clock=clock)
    assert await src.get() == fresh                              # inside the margin: refreshed first
    assert await src.get() == fresh and len(src.attempts) == 1   # not again immediately
    assert ga.token_claim(fresh, 'exp') == now + 900
    assert ga.token_claim('not-a-jwt', 'exp') is None

    refused = FakeRefresh(jwt(exp=now + 30), outcomes=[None], clock=clock)
    assert await refused.get() == jwt(exp=now + 30) and refused.attempts  # refusal keeps the token

    assert await FakeRefresh('no.exp.here', clock=clock).get() == 'no.exp.here'  # nothing to schedule
    assert not FakeRefresh(jwt(exp=now + 800), clock=clock).attempts             # young enough


def test_run_token_backoff_grows():
    assert ga.RunTokenSource('x', None)._backoff() == ga.REFRESH_BACKOFF[0]
    src = ga.RunTokenSource('x', None)
    src._failures = 2
    assert src._backoff() == ga.REFRESH_BACKOFF[2]


# ------------------------------------------------------------------ the door (frontend) side

async def test_door_transport_sends_only_what_it_may(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home'})
    app, gate = make_app(tmp_path, fg)
    inner, seen = door_over_app(app)
    try:
        async with httpx.AsyncClient(transport=gateway.GoogleAuthTransport('home', inner)) as http:
            gmail = GmailClient(http, gateway._no_token)
            assert await gmail.list_message_ids('from:bob', 5) == []   # the fake gate has no messages
        headers = dict(seen[-1])
        assert headers.get('x-mailroom-alias') == 'home'
        assert 'authorization' not in headers                # the placeholder never leaves the door
        call = fg.api_calls('/gmail')[0]
        assert call['method'] == 'GET'
        assert call['target'].startswith('/google-api/gmail/v1/users/me/messages?')
    finally:
        await app.aclose()
        await gate.aclose()


async def test_door_clients_gmail_calendar_drive_end_to_end(tmp_path):
    def google(method, path):
        if path.startswith('/gmail/v1/users/me/messages/'):
            return httpx.Response(200, json=make_msg('m1', 1700000000))
        if path.startswith('/gmail/v1/users/me/messages'):
            return httpx.Response(200, json={'messages': [{'id': 'm1'}]})
        if method == 'POST' and path.startswith('/gmail/v1/users/me/drafts'):
            return httpx.Response(200, json={'id': 'D1'})
        if path.startswith('/calendar/v3/users/me/calendarList'):
            return httpx.Response(200, json={'items': [{'id': 'primary', 'primary': True}]})
        if 'alt=media' in path:
            return httpx.Response(200, content=b'fixture text')
        if path.startswith('/upload/drive/v3/files'):
            return httpx.Response(200, json={'id': 'F', 'name': 'n', 'mimeType': 'text/plain'})
        return None

    fg = FakeGate(access={'rt-home': 'at-home'}, answer=google)
    app, gate = make_app(tmp_path, fg)
    inner, _ = door_over_app(app)
    try:
        async with httpx.AsyncClient(transport=gateway.GoogleAuthTransport('home', inner)) as http:
            gmail = GmailClient(http, gateway._no_token)
            calendar = CalendarClient(http, gateway._no_token)
            drive = DriveClient(http, gateway._no_token)
            assert await gmail.list_message_ids('in:anywhere', 5) == ['m1']
            assert (await gmail.get_message('m1'))['id'] == 'm1'
            assert await gmail.create_draft('cmF3', None) == {'id': 'D1'}
            assert (await calendar.list_calendars())[0]['id'] == 'primary'
            assert await drive.read_media('F', 1024) == b'fixture text'
            assert (await drive.create_file('n', 'text/plain', b'abc'))['id'] == 'F'
            up = fg.api_calls('/upload')[0]
            assert up['method'] == 'POST' and up['ct'].startswith('multipart/related') and b'abc' in up['body']
        assert fg.api_calls()
        assert all(c['auth'] == 'Bearer at-home' for c in fg.api_calls())
        assert all(c['token'] == RUN_TOKEN for c in fg.calls)
    finally:
        await app.aclose()
        await gate.aclose()


async def test_drive_content_is_capped_before_buffering_the_whole_gate_reply(tmp_path):
    class Oversized(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(33):
                yield b'x' * 65536
            pytest.fail('adapter read beyond the 2 MiB limit')

    fg = FakeGate(access={'rt-home': 'at-home'}, answer=lambda method, path: httpx.Response(200, stream=Oversized()))
    app, gate = make_app(tmp_path, fg)
    try:
        status, _, _ = await app.handle('GET', '/drive/v3/files/F?alt=media', [('x-mailroom-alias','home')], b'')
        assert status == 413
    finally:
        await app.aclose()
        await gate.aclose()


async def test_door_maps_google_errors(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home'},
                  answer=lambda m, p: httpx.Response(404, json={'error': {'code': 404,
                                                                          'message': 'Not Found'}}))
    app, gate = make_app(tmp_path, fg)
    inner, _ = door_over_app(app)
    try:
        async with httpx.AsyncClient(transport=gateway.GoogleAuthTransport('home', inner)) as http:
            gmail = GmailClient(http, gateway._no_token)
            with pytest.raises(GmailError) as caught:
                await gmail.list_message_ids('x', 5)
            assert caught.value.status == 404 and 'Not Found' in str(caught.value)
            with pytest.raises(DriveError):
                await DriveClient(http, gateway._no_token).search('name', 5)
            with pytest.raises(CalendarError):
                await CalendarClient(http, gateway._no_token).list_calendars()
    finally:
        await app.aclose()
        await gate.aclose()


async def test_door_refuses_hosts_outside_the_families(tmp_path):
    app, gate = make_app(tmp_path, FakeGate(access={'rt-home': 'at-home'}))
    inner, _ = door_over_app(app)
    try:
        async with httpx.AsyncClient(transport=gateway.GoogleAuthTransport('home', inner)) as http:
            for url in ('https://oauth2.googleapis.com/token', 'https://example.com/gmail/v1/users/me/labels',
                        'https://www.googleapis.com/gmail/v1/users/me/labels',
                        'http://gmail.googleapis.com/gmail/v1/users/me/labels',
                        'https://gmail.googleapis.com:444/gmail/v1/users/me/labels',
                        'https://user@gmail.googleapis.com/gmail/v1/users/me/labels'):
                with pytest.raises(gateway.GatewayMisdirect) as refusal:
                    await http.get(url, params={'q': 'private-search'})
                assert 'private-search' not in str(refusal.value)
    finally:
        await app.aclose()
        await gate.aclose()


async def test_gateway_service_search_send_and_read_only(tmp_path):
    def google(method, path):
        if path.startswith('/gmail/v1/users/me/messages/'):
            return httpx.Response(200, json=make_msg('m1', 1700000000))
        if path.startswith('/gmail/v1/users/me/messages'):
            return httpx.Response(200, json={'messages': [{'id': 'm1'}]})
        if method == 'POST' and path.startswith('/gmail/v1/users/me/drafts'):
            return httpx.Response(200, json={'id': 'D1'})
        if path.startswith('/calendar/v3/users/me/calendarList'):
            return httpx.Response(200, json={'items': [{'id': 'primary', 'primary': True}]})
        return None

    fg = FakeGate(access={'rt-home': 'at-home', 'rt-other': 'at-other'}, answer=google)
    app, gate = make_app(tmp_path, fg)
    inner, _ = door_over_app(app)
    service, close = gateway.build_gateway_service(config(), inner)
    try:
        kind, data = unwrap(await service.search('subject:hi', 'home', 5))
        assert kind == 'search' and data['messages'][0]['id'] == 'm1'
        assert 'Draft created' in await service.create_draft('home', 'to@example.com', 's', 'b')
        assert [a['alias'] for a in service.list_accounts()] == ['home', 'other']
        with pytest.raises(ToolError, match='calendar permission'):
            await service.list_calendars('other')
        await service.list_calendars('home')          # granted for 'home'
    finally:
        await close()
        await app.aclose()
        await gate.aclose()

    service_ro, close_ro = gateway.build_gateway_service(config(), inner, read_only=True)
    try:
        with pytest.raises(ToolError, match='read-only'):
            await service_ro.create_draft('home', 'to@example.com', 's', 'b')
    finally:
        await close_ro()


async def test_gateway_service_scopes_decide_calendar_and_drive_clients():
    cfg = config_with(home=MODE_SEND, other=MODE_READONLY)
    service, close = gateway.build_gateway_service(
        cfg, httpx.MockTransport(lambda r: httpx.Response(500, json={})))
    try:
        assert set(service.clients) == {'home', 'other'}
        assert service.calendars == {} and service.drives == {}
    finally:
        await close()


def test_gateway_mode_opens_no_token_store(monkeypatch):
    monkeypatch.setattr(server.Config, 'load', classmethod(lambda cls: config()))

    def no_store(_cfg):
        raise AssertionError('the gateway door must not open a token store')

    monkeypatch.setattr(cli, '_open_store', no_store)
    names = set()

    async def capture(s, host, port, uid):
        assert (host, port, uid) == ('127.0.0.1', 15161, 4242)
        async with Client(s) as client:
            names.update(t.name for t in (await client.list_tools()).tools)

    monkeypatch.setattr(gateway, 'run_guarded_http', capture)
    assert cli.main(['serve', '--http', '127.0.0.1:15161', '--http-writes', '--no-confirm-send',
                     '--google-auth-socket', '/nonexistent-door.sock', '--http-peer-user', '4242']) == 0
    assert WRITE_TOOLS <= names


def test_gateway_flag_combinations(capsys):
    assert cli.main(['serve', '--http', '127.0.0.1:15161', '--http-writes', '--no-confirm-send']) == 1
    assert '--google-auth-socket' in capsys.readouterr().err
    assert cli.main(['serve', '--google-auth-socket', '/x']) == 1
    assert 'only together with' in capsys.readouterr().err
    assert cli.main(['serve', '--http', '127.0.0.1:15161', '--google-auth-socket', '/x']) == 1
    assert 'only together with' in capsys.readouterr().err
    assert cli.main(['serve', '--http', '127.0.0.1:15161', '--http-writes', '--no-confirm-send',
                     '--google-auth-socket', '/x', '--read-only']) == 1
    assert 'contradict each other' in capsys.readouterr().err
    door = ['serve', '--http', '127.0.0.1:15161', '--http-writes', '--no-confirm-send', '--google-auth-socket', '/x']
    assert cli.main(door) == 1
    assert '--http-peer-user' in capsys.readouterr().err
    assert cli.main(door + ['--http-peer-user', '0']) == 1
    assert 'must not be root' in capsys.readouterr().err
    assert cli.main(door + ['--http-peer-user', 'no-such-user-mailroom-test']) == 1
    assert 'neither a number nor a known user' in capsys.readouterr().err
    assert cli.main(['serve', '--http', '[::1]:15161', '--http-writes', '--no-confirm-send',
                     '--google-auth-socket', '/x', '--http-peer-user', '4242']) == 1
    assert 'needs --http 127.0.0.1:PORT' in capsys.readouterr().err
    assert cli.main(['serve', '--http', '127.0.0.1:15161', '--http-peer-user', '4242']) == 1
    assert 'only together with --http-writes' in capsys.readouterr().err


# ------------------------------------------------------------------ the write port's caller check (review S1)

def _tcp_table(tmp_path, rows):
    """A /proc/net/tcp double: rows of (local, remote, state, uid)."""
    lines = ['  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode']
    for i, (loc, rem, st, uid) in enumerate(rows):
        lines.append(f'   {i}: {gateway._proc_addr(*loc)} {gateway._proc_addr(*rem)} {st} 00000000:00000000 '
                     f'00:00000000 00000000 {uid:5d}        0 {1000 + i} 1 0000000000000000 20 4 30 10 -1')
    p = tmp_path / 'tcp'
    p.write_text('\n'.join(lines) + '\n')
    return str(p)


CALLER, PORT = ('127.0.0.1', 40312), ('127.0.0.1', 15161)


def test_peer_uid_reads_the_callers_socket_owner(tmp_path):
    table = _tcp_table(tmp_path, [(PORT, CALLER, '01', 990),        # the door's own accepted socket
                                  (CALLER, PORT, '01', 4242),       # the caller's socket
                                  (('127.0.0.1', 40313), PORT, '01', 1001)])
    assert gateway.peer_uid(CALLER, PORT, table) == 4242
    assert gateway.peer_uid(('127.0.0.1', 40313), PORT, table) == 1001
    assert gateway.peer_uid(('127.0.0.1', 1), PORT, table) is None
    assert gateway.peer_uid(None, PORT, table) is None
    assert gateway.peer_uid(CALLER, PORT, str(tmp_path / 'missing')) is None
    # not ESTABLISHED, or two rows for one 4-tuple: no answer
    assert gateway.peer_uid(CALLER, PORT, _tcp_table(tmp_path, [(CALLER, PORT, '06', 4242)])) is None
    assert gateway.peer_uid(CALLER, PORT, _tcp_table(tmp_path, [(CALLER, PORT, '01', 4242),
                                                                (CALLER, PORT, '01', 1001)])) is None


async def _call(guard, client, server_addr=PORT):
    sent, reached = [], []

    async def app(scope, receive, send):
        reached.append(scope['type'])
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'ok'})

    guard.app = app

    async def receive():
        return {'type': 'http.request', 'body': b'', 'more_body': False}

    async def send(msg):
        sent.append(msg)

    await guard({'type': 'http', 'client': client, 'server': server_addr}, receive, send)
    return sent[0]['status'], reached


async def test_write_port_answers_only_the_gateway_uid(tmp_path):
    table = _tcp_table(tmp_path, [(CALLER, PORT, '01', 4242), (('127.0.0.1', 40313), PORT, '01', 1001)])
    guard = gateway.PeerUidGuard(None, 4242, table)
    assert await _call(guard, CALLER) == (200, ['http'])
    assert await _call(guard, ('127.0.0.1', 40313)) == (403, [])     # another local user (agent)
    assert await _call(guard, ('127.0.0.1', 40399)) == (403, [])     # not in the table: unknown is refused
    assert await _call(guard, None) == (403, [])
    with pytest.raises(RuntimeError):
        await guard({'type': 'websocket', 'client': CALLER, 'server': PORT}, None, None)


async def test_write_port_refuses_a_real_other_uid_connection():
    """End to end on a real loopback socket: the caller is this process, so its uid passes and any
    other uid is refused."""
    import os
    import socket
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)
    cli_sock = socket.create_connection(srv.getsockname())
    conn, _ = srv.accept()
    try:
        client, here = conn.getpeername(), conn.getsockname()
        assert gateway.peer_uid(client, here) == os.getuid()
        assert await _call(gateway.PeerUidGuard(None, os.getuid()), client, here) == (200, ['http'])
        assert await _call(gateway.PeerUidGuard(None, os.getuid() + 1), client, here) == (403, [])
    finally:
        for s in (conn, cli_sock, srv):
            s.close()


# ------------------------------------------------------------------ wire rules and parsing

@pytest.fixture
async def adapter_socket(tmp_path):
    fg = FakeGate(access={'rt-home': 'at-home'})
    app, gate = make_app(tmp_path, fg)
    path = str(tmp_path / 'api.sock')

    async def connection(reader, writer):
        await ga._connection(app, reader, writer, {os.getuid()})

    try:
        async with await asyncio.start_unix_server(connection, path=path):
            yield path, fg
    finally:
        await app.aclose()
        await gate.aclose()


async def test_adapter_accepts_get_without_content_length(adapter_socket):
    path, fg = adapter_socket
    target = '/gmail/v1/users/me/labels'
    async with httpx.AsyncClient(transport=gw.unix_async_transport(path)) as client:
        response = await client.get(f'http://adapter{target}', headers={gw.ALIAS_HEADER: 'home'})
    assert 'content-length' not in response.request.headers
    assert response.status_code == 200
    call, = fg.api_calls()
    assert (call['method'], call['target'], call['body']) == ('GET', gw.GATE_ROUTE + target, b'')


async def test_adapter_accepts_post_with_content_length(adapter_socket):
    path, fg = adapter_socket
    target = '/gmail/v1/users/me/drafts'
    payload = b'{"message":{"raw":"dGVzdA"}}'
    async with httpx.AsyncClient(transport=gw.unix_async_transport(path)) as client:
        response = await client.post(f'http://adapter{target}', content=payload,
                                     headers={gw.ALIAS_HEADER: 'home', 'content-type': 'application/json'})
    assert response.status_code == 200
    call, = fg.api_calls()
    assert (call['method'], call['target'], call['body']) == ('POST', gw.GATE_ROUTE + target, payload)


@pytest.mark.parametrize(('framing', 'message'), [
    *((b'Content-Length: ' + value + b'\r\n', 'malformed content-length')
      for value in (b'', b'-1', b'1 2', b'abc', b'+5', b'0, 0', b'\xb2')),
    (b'Content-Length: 0\r\ncontent-length: 0\r\n', 'malformed content-length'),
    (b'Transfer-Encoding: chunked\r\n', 'transfer-encoding is not accepted'),
])
async def test_adapter_refuses_unsupported_framing(adapter_socket, framing, message):
    path, fg = adapter_socket
    reader, writer = await asyncio.open_unix_connection(path)
    try:
        writer.write(b'GET /gmail/v1/users/me/labels HTTP/1.1\r\nHost: adapter\r\n'
                     b'X-Mailroom-Alias: home\r\nConnection: close\r\n' + framing + b'\r\n')
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=5)
    finally:
        writer.close()
        await writer.wait_closed()
    head, body = response.split(b'\r\n\r\n', 1)
    assert head.startswith(b'HTTP/1.1 400 ')
    assert json.loads(body)['error']['message'] == message
    assert not fg.calls


def test_credential_file_names_match_the_sealed_layout():
    assert CredentialsDirStore.file_name(CLIENT_KEY) == 'mailroom-client'
    assert CredentialsDirStore.file_name(account_key('work')) == 'mailroom-account-work'


def test_early_refusals_before_a_body_is_read():
    assert ga._early_refusal(None, 0) == (404, 'path is outside the served Google API families')
    assert ga._early_refusal(gw.FAMILY_TOKEN, 0)[0] == 403
    assert ga._early_refusal(gw.FAMILY_GMAIL, 0) is None
    assert ga._early_refusal(gw.FAMILY_CALENDAR, gw.FAMILY_BODY_CAPS[gw.FAMILY_CALENDAR] + 1)[0] == 413


def test_response_shape_leaks_no_headers():
    out = gw.response_bytes(200, b'{}', 'application/json', keep_alive=True)
    head, body = out.split(b'\r\n\r\n', 1)
    assert body == b'{}'
    lines = [line.decode() for line in head.split(b'\r\n')]
    assert lines[0] == 'HTTP/1.1 200 OK'
    assert sorted(lines[1:]) == ['connection: keep-alive', 'content-length: 2', 'content-type: application/json']


def test_prepare_socket_needs_a_directory(tmp_path):
    with pytest.raises(ga.AdapterError, match='does not exist'):
        ga.prepare_socket(str(tmp_path / 'no' / 'such' / 'dir' / 'api.sock'))


def test_frontend_uid_resolution():
    assert ga.resolve_frontend_uid('12345') == 12345
    with pytest.raises(ga.AdapterError, match='neither a number'):
        ga.resolve_frontend_uid('no-such-user-name')
