"""`google-auth-adapter --direct` against a fake Google on this machine, over real TLS. No test reaches Google."""

import asyncio
import datetime as dt
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl

import httpcore
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from test_google_gateway import config, seal

from mabus_mailroom import googleadapter as ga
from mabus_mailroom import googlewire as gw

HOSTS = ('oauth2.googleapis.com', 'gmail.googleapis.com', 'www.googleapis.com')
HOME = [('x-mailroom-alias', 'home')]
JSON = [*HOME, ('content-type', 'application/json')]
MAIL = '/gmail/v1/users/me/'
EVENTS = '/calendar/v3/calendars/primary/events'


def certificate(folder, names):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'fake Google')])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    path = folder / 'fake-google.pem'
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(path)


class ToFakeGoogle(httpcore.AsyncNetworkBackend):
    """Every connection lands on the fake; TLS still checks the certificate for the name that was asked for."""

    def __init__(self, port):
        self.port = port
        self.asked = []
        self.real = httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.asked.append((host, port))
        return await self.real.connect_tcp('127.0.0.1', self.port, timeout)

    async def sleep(self, seconds):
        await self.real.sleep(seconds)


class FakeGoogle:
    def __init__(self):
        self.calls = []
        self.answers = {}           # path -> (status, extra header lines, body)

    async def serve(self, reader, writer):
        try:
            while True:
                method, target, headers = gw.parse_head(await reader.readuntil(b'\r\n\r\n'))
                body = await reader.readexactly(int(gw.header_value(headers, 'content-length') or 0))
                path = target.partition('?')[0]
                self.calls.append({'host': gw.header_value(headers, 'host'), 'method': method, 'target': target,
                                   'headers': dict(headers), 'body': body})
                default = b'{"access_token": "at-1", "expires_in": 3600}' if path == '/token' else b'{"ok": true}'
                status, extra, out = self.answers.get(path, (200, '', default))
                writer.write(f'HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{extra}'
                             f'content-length: {len(out)}\r\n\r\n'.encode() + out)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    def seen(self):
        return [(c['host'], c['method'], c['target']) for c in self.calls]


@pytest.fixture
async def direct(tmp_path, request):
    """(app, fake Google, the hosts asked for); the parameter is the names in the fake's certificate."""
    pem = certificate(tmp_path, getattr(request, 'param', HOSTS))
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(pem)
    fake = FakeGoogle()
    server = await asyncio.start_server(fake.serve, '127.0.0.1', 0, ssl=server_tls)
    transport = httpx.AsyncHTTPTransport(verify=ssl.create_default_context(cafile=pem), trust_env=False)
    backend = ToFakeGoogle(server.sockets[0].getsockname()[1])
    transport._pool._network_backend = backend
    client = ga.DirectClient(transport)
    app = ga.GoogleAuthApp.open(config(), seal(tmp_path), client)
    try:
        yield app, fake, backend.asked
    finally:
        await app.aclose()
        await client.aclose()
        server.close()


def message(answer):
    return json.loads(answer[2])['error']['message']


async def test_a_normal_call_refreshes_the_token_and_goes_to_the_right_host(direct):
    app, fake, asked = direct
    assert await app.handle('GET', MAIL + 'messages?q=from%3Abob&maxResults=5', HOME, b'') \
        == (200, 'application/json', b'{"ok": true}')
    assert (await app.handle('GET', '/calendar/v3/users/me/calendarList?maxResults=250', HOME, b''))[0] == 200
    assert fake.seen() == [(HOSTS[0], 'POST', '/token'),
                           (HOSTS[1], 'GET', MAIL + 'messages?q=from%3Abob&maxResults=5'),
                           (HOSTS[2], 'GET', '/calendar/v3/users/me/calendarList?maxResults=250')]
    assert asked == [(h, 443) for h in HOSTS]
    token, mail, calendar = fake.calls
    assert dict(parse_qsl(token['body'].decode())) == {'client_id': 'cid-1', 'client_secret': 'csecret-1',
                                                       'grant_type': 'refresh_token', 'refresh_token': 'rt-home'}
    assert 'authorization' not in token['headers']
    assert mail['headers']['authorization'] == calendar['headers']['authorization'] == 'Bearer at-1'
    assert not {gw.TOKEN_HEADER, gw.ALIAS_HEADER} & {k for c in fake.calls for k in c['headers']}


async def test_an_expired_token_is_refreshed_once_for_a_read_and_never_for_a_write(direct):
    app, fake, _ = direct
    fake.answers = {MAIL + p: (401, '', b'{}') for p in ('labels', 'messages/send')}
    assert (await app.handle('GET', MAIL + 'labels', HOME, b''))[0] == 401
    assert [t for _, _, t in fake.seen()] == ['/token', MAIL + 'labels'] * 2
    fake.calls.clear()
    assert (await app.handle('POST', MAIL + 'messages/send', JSON, b'{"raw": "abc"}'))[0] == 401
    assert [t for _, _, t in fake.seen()] == [MAIL + 'messages/send']


@pytest.mark.parametrize('url', ['https://example.com/token', 'https://accounts.google.com/', 'http://www.googleapis.com/',
                                 'https://www.googleapis.com:8443/', 'https://www.googleapis.com.example.com/',
                                 'https://drive.googleapis.com/'])
async def test_any_other_host_is_refused_before_a_connection(direct, url):
    app, fake, asked = direct
    with pytest.raises(httpx.UnsupportedProtocol, match="not one of Google's API hosts"):
        await app._gate._client.get(url)
    assert (asked, fake.calls) == ([], [])


@pytest.mark.parametrize('path', ['/token', MAIL + 'labels'])
@pytest.mark.parametrize('to', ['https://example.com/', 'https://www.googleapis.com/calendar/v3/users/me/calendarList'])
async def test_a_redirect_is_refused_also_to_an_allowed_host(direct, path, to):
    app, fake, asked = direct
    fake.answers = {path: (302, f'location: {to}\r\n', b'')}
    assert (await app.handle('GET', MAIL + 'labels', HOME, b''))[0] == 502
    assert fake.seen()[-1][2] == path and set(asked) <= {(h, 443) for h in HOSTS[:2]}


@pytest.mark.parametrize('method, target, body, status', [
    ('GET', '/token', b'', 403),
    ('GET', '/oauth2/v3/userinfo', b'', 404),
    ('GET', 'https://example.com/', b'', 400),
    ('GET', MAIL + '../../x', b'', 400),
    ('GET', MAIL + 'settings/filters', b'', 403),
    ('GET', MAIL + 'messages/a/b', b'', 403),
    ('DELETE', MAIL + 'messages/abc', b'', 403),
    ('GET', '/drive/v3/files', b'', 403),
    ('DELETE', '/calendar/v3/calendars/primary', b'', 403),
    ('POST', '/calendar/v3/calendars/primary/acl', b'{}', 403),
    ('GET', MAIL + 'messages?q=a&access_token=x', b'', 403),
    ('GET', MAIL + 'labels?alt=media', b'', 403),
    ('GET', MAIL + 'labels', b'{}', 403),
    ('POST', MAIL + 'messages/send', b'{"raw": "a", "labelIds": []}', 403),
    ('POST', MAIL + 'messages/send', b'{"raw": "a", "raw": "b"}', 403),
    ('POST', MAIL + 'messages/send', b'[]', 403),
    ('POST', MAIL + 'drafts', b'{"message": "' + b'a' * gw.DIRECT_BODY_CAP + b'"}', 403),
])
async def test_a_call_outside_the_list_is_refused_before_a_connection(direct, method, target, body, status):
    app, fake, asked = direct
    answer = await app.handle(method, target, JSON, body)
    assert answer[0] == status, message(answer)
    assert (asked, fake.calls) == ([], [])


@pytest.mark.parametrize('method, target, body', [
    ('GET', MAIL + 'messages/abc?format=metadata&metadataHeaders=From&metadataHeaders=To', b''),
    ('GET', MAIL + 'messages/abc/attachments/ANG_-x', b''),
    ('GET', MAIL + 'threads/abc?format=full', b''),
    ('GET', MAIL + 'drafts/r-1?format=raw', b''),
    ('POST', MAIL + 'drafts', b'{"message": {"raw": "abc"}}'),
    ('POST', MAIL + 'drafts/send', b'{"id": "r-1"}'),
    ('POST', MAIL + 'messages/send', b'{"raw": "abc", "threadId": "t"}'),
    ('GET', '/calendar/v3/calendars/team%40group.calendar.google.com/events?timeMin=2026-12-01T00%3A00%3A00Z&maxResults=5', b''),
    ('GET', EVENTS + '/ev1', b''),
    ('POST', EVENTS + '?sendUpdates=none', b'{"summary": "x", "start": {}, "end": {}}'),
    ('PATCH', EVENTS + '/ev1?sendUpdates=all', b'{"attendeesOmitted": true, "attendees": []}'),
    ('DELETE', EVENTS + '/ev1?sendUpdates=none', b''),
])
async def test_the_calls_mailroom_makes_pass(direct, method, target, body):
    app, fake, _ = direct
    answer = await app.handle(method, target, JSON if body else HOME, body)
    assert answer[0] == 200, message(answer)
    assert (fake.calls[-1]['method'], fake.calls[-1]['target'], fake.calls[-1]['body']) == (method, target, body)


@pytest.mark.parametrize('direct', [['example.com']], indirect=True)
async def test_a_certificate_for_another_name_is_refused(direct):
    app, fake, _ = direct
    assert (await app.handle('GET', MAIL + 'labels', HOME, b''))[0] == 502
    assert fake.calls == []


def test_the_program_starts_without_a_gate_and_stops_with_an_open_connection(tmp_path):
    """The real command: no run token, one idle connection of the door, SIGTERM."""
    seal(tmp_path)
    home = tmp_path / 'home'
    home.mkdir()
    (home / 'config.json').write_text(json.dumps({'store': 'credentials', 'accounts': {
        'home': {'email': 'home@example.com', 'mode': 'readonly'}}}))
    path = tmp_path / 'api.sock'
    env = {'PATH': os.environ['PATH'], 'PYTHONPATH': str(Path(ga.__file__).parents[1]), 'PYTHONUNBUFFERED': '1'}
    with subprocess.Popen([sys.executable, '-m', 'mabus_mailroom', 'google-auth-adapter', '--direct', '--home', str(home),
                           '--credentials-dir', str(tmp_path / 'creds'), '--socket', str(path),
                           '--frontend-uid', str(os.getuid())], env=env, stderr=subprocess.PIPE, text=True) as program:
        try:
            for line in program.stderr:
                if 'serving' in line:
                    break
            assert path.stat().st_mode & 0o777 == 0o660
            with socket.socket(socket.AF_UNIX) as door:
                door.settimeout(5)
                door.connect(str(path))
                door.sendall(b'GET /drive/v3/files HTTP/1.1\r\nx-mailroom-alias: home\r\n\r\n')
                assert door.recv(4096).startswith(b'HTTP/1.1 403 ')
                program.send_signal(signal.SIGTERM)
                assert program.wait(5) == 0
            assert not path.exists()
        finally:
            program.kill()
