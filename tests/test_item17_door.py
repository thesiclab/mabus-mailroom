"""The Item 17 door command: a real Unix socket, fake Gmail clients."""

import asyncio
import base64
import json
import socket
from contextlib import asynccontextmanager

import httpx
import pytest
from fakes import MODE_SEND, FakeGmail, config_with, make_msg

from mabus_mailroom import cli, item17door
from mabus_mailroom.config import ConfigError
from mabus_mailroom.service import MultiGmail

HEADER = "X-Example-Door-Caller"
VIEWS = {
    "chief": {"accounts": ["boss", "team"]},
    "support": {"accounts": ["team"], "send_as": {"team": "help@example.com"}, "mail_for": {"team": ["help@example.com"]}},
}
MAIL = {"to": "a@example.net", "subject": "s", "body": "b"}


def encoded(caller) -> str:
    return base64.urlsafe_b64encode(json.dumps(caller).encode()).decode()


class Gmail(FakeGmail):
    async def raw_headers(self, path):
        return [(h["name"].lower(), h["value"]) for h in self.messages[path.split("/")[1]]["payload"]["headers"]]


class Door:
    def __init__(self, path, gmail):
        self.gmail = gmail
        self.http = httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(path)), base_url="http://127.0.0.1:15100")

    async def post(self, headers, method, params=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        return await self.http.post("/mcp", json=body, headers=[("Accept", "application/json, text/event-stream"), *headers])

    async def tool(self, workload, name, **args):
        r = await self.post([(HEADER, encoded({"kind": "workload", "id": workload}))], "tools/call",
                            {"name": name, "arguments": args})
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        return bool(result.get("isError")), "".join(c["text"] for c in result["content"])


@asynccontextmanager
async def door(tmp_path):
    hidden, shown = make_msg("m1", 2), make_msg("m2", 1)
    shown["payload"]["headers"][1]["value"] = "help@example.com"
    gmail = {"boss": Gmail([make_msg("b1", 1)]), "team": Gmail([hidden, shown])}
    service = MultiGmail(config_with(boss=MODE_SEND, team=MODE_SEND), gmail)
    path = tmp_path / "m.sock"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(path))
        sock.listen()
        task = asyncio.create_task(item17door.serve(service, VIEWS, "example", sock))
        client = Door(path, gmail)
        try:
            yield client
        finally:
            await client.http.aclose()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_each_workload_gets_only_its_own_view(tmp_path):
    async with door(tmp_path) as d:
        assert "boss@example.com" in (await d.tool("chief", "list_accounts"))[1]
        _, accounts = await d.tool("support", "list_accounts")
        assert "help@example.com" in accounts and "boss" not in accounts
        assert (await d.tool("support", "get_message", account="boss", message_id="b1"))[0]
        assert (await d.tool("support", "get_message", account="team", message_id="m1"))[0]
        assert not (await d.tool("support", "get_message", account="team", message_id="m2"))[0]
        assert not (await d.tool("chief", "get_message", account="team", message_id="m1"))[0]


@pytest.mark.asyncio
async def test_a_workload_sends_from_its_own_address_without_a_question(tmp_path):
    async with door(tmp_path) as d:
        assert not (await d.tool("support", "send_message", account="team", **MAIL))[0]
        [(raw, _)] = d.gmail["team"].sent
        assert b"From: help@example.com" in base64.urlsafe_b64decode(raw + "==")


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["session", "job"])
async def test_session_and_jobs_get_every_account_and_a_send_needs_the_human(tmp_path, kind):
    async with door(tmp_path) as d:
        who = [(HEADER, encoded({"kind": kind, "id": "support"}))]
        hello = await d.post(who, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                 "clientInfo": {"name": "t", "version": "1"}})
        assert hello.status_code == 200
        who += [("Mcp-Session-Id", hello.headers["mcp-session-id"]), ("MCP-Protocol-Version", "2025-06-18")]
        listed = await d.post(who, "tools/call", {"name": "list_accounts", "arguments": {}})
        assert "boss@example.com" in listed.text and "team@example.com" in listed.text
        sent = await d.post(who, "tools/call", {"name": "send_message", "arguments": {"account": "team", **MAIL}})
        assert "Not sent" in sent.text and d.gmail["team"].sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize("headers", [
    [], [(HEADER, "")], [(HEADER, "not base64!")], [(HEADER, encoded([]))], [(HEADER, encoded({"kind": "session"}))],
    [(HEADER, encoded({"kind": "session", "id": ""}))], [(HEADER, encoded({"kind": "session", "id": "a", "more": 1}))],
    [(HEADER, encoded({"kind": "service", "id": "chief"}))], [(HEADER, encoded({"kind": ["session"], "id": "a"}))],
    [(HEADER, encoded({"kind": "workload", "id": "other"}))], [("X-Other-Door-Caller", encoded({"kind": "session", "id": "a"}))],
    [(HEADER, encoded({"kind": "session", "id": "a"})), (HEADER, encoded({"kind": "workload", "id": "chief"}))],
])
async def test_every_other_caller_is_refused(tmp_path, headers):
    async with door(tmp_path) as d:
        for method in ("initialize", "tools/list"):
            assert (await d.post(headers, method)).status_code == 403


@pytest.mark.parametrize("views, message", [
    ([], "object of workload names"), ({"A b": {"accounts": ["team"]}}, "not a workload name"),
    ({"a": {}}, "expected accounts"), ({"a": {"accounts": ["team"], "mail-for": {}}}, "expected accounts"),
    ({"a": {"accounts": []}}, "configured aliases"), ({"a": {"accounts": ["other"]}}, "configured aliases"),
    ({"a": {"accounts": [["team"]]}}, "configured aliases"),
    ({"a": {"accounts": ["team"], "send_as": {"boss": "a@example.com"}}}, "this workload's accounts"),
    ({"a": {"accounts": ["team"], "mail_for": {"team": []}}}, "list of addresses"),
    ({"a": {"accounts": ["team"], "mail_for": {"team": "a@example.com"}}}, "list of addresses"),
    ({"a": {"accounts": ["team"], "mail_for": {"team": ["Help <a@example.com>"]}}}, "plain mail address"),
    ({"a": {"accounts": ["team"], "send_as": {"team": "a@example.com\nBcc: b@example.com"}}}, "plain mail address"),
])
def test_a_wrong_workloads_file_is_refused(tmp_path, views, message):
    file = tmp_path / "workloads.json"
    file.write_text(json.dumps(views))
    with pytest.raises(ConfigError, match=message):
        item17door.load_workloads(str(file), config_with(boss=MODE_SEND, team=MODE_SEND))
    file.write_text(json.dumps(VIEWS))
    assert item17door.load_workloads(str(file), config_with(boss=MODE_SEND, team=MODE_SEND)) == VIEWS


def test_the_command_needs_systemds_socket(isolated_home, capsys, monkeypatch):
    monkeypatch.delenv("LISTEN_PID", raising=False)
    config = config_with(team=MODE_SEND)
    config.path = isolated_home / "config.json"
    config.save()
    assert cli.main(["item17-door", "--prefix", "example"]) != 0
    assert "systemd socket unit" in capsys.readouterr().err
