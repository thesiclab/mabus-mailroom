"""mail_for: an agent sees only the mail of its own address in a shared mailbox. The real Gmail client talks to a fake
Gmail that ignores the search query, as an escaped query would."""

import json

import httpx
import pytest
from conftest import unwrap
from fakes import MODE_SEND, b64, config_with
from mcp import Client

from mabus_mailroom.gmail import GmailClient, GmailError
from mabus_mailroom.server import build_server
from mabus_mailroom.service import MultiGmail, ToolError

OWN = "help@example.com"
OTHER = "legal@example.com"
MISSING = "nosuchmessage"


def msg(mid, *headers, thread=None):
    return {"id": mid, "threadId": thread or f"t-{mid}", "internalDate": "1", "snippet": f"snippet-{mid}",
            "payload": {"mimeType": "multipart/mixed", "headers": [{"name": n, "value": v} for n, v in headers], "parts": [
                {"partId": "0", "mimeType": "text/plain", "body": {"data": b64(f"body-{mid}")}},
                {"partId": "1", "mimeType": "text/plain", "filename": "a.txt", "body": {"data": b64(f"file-{mid}")}}]}}


VISIBLE = {
    "to": [("From", "a@customer.test"), ("To", OWN)],
    "cc": [("From", "a@customer.test"), ("To", OTHER), ("Cc", f"b@customer.test, Help <{OWN}>")],
    "delivered": [("From", "a@customer.test"), ("To", "list@customer.test"), ("Delivered-To", OWN)],
    "original": [("From", "a@customer.test"), ("To", "list@customer.test"), ("X-Original-To", OWN)],
    "sent": [("From", f"Help <{OWN}>"), ("To", "a@customer.test")],
    "upper": [("From", "a@customer.test"), ("To", "HELP@Example.COM")],
    "second-line": [("From", "a@customer.test"), ("To", OTHER), ("To", OWN)],
}
HIDDEN = {
    "other": [("From", "a@customer.test"), ("To", OTHER)],
    "display-name": [("From", "a@customer.test"), ("To", f'"{OWN}" <x@evil.test>')],
    "bare-name": [("From", "a@customer.test"), ("To", f"{OWN} <x@evil.test>")],
    "sender-name": [("From", f'"{OWN}" <x@evil.test>'), ("To", OTHER)],
    "comment": [("From", "a@customer.test"), ("To", f"{OTHER} ({OWN})")],
    "look-alike": [("From", "a@customer.test"), ("To", f"{OWN}.evil.test")],
    "prefix": [("From", "a@customer.test"), ("To", f"not{OWN}")],
    "plus": [("From", "a@customer.test"), ("To", "help+x@example.com")],
    "unicode": [("From", "a@customer.test"), ("To", "help@example.\u212aom")],
    "subject": [("From", "a@customer.test"), ("To", OTHER), ("Subject", OWN), ("Reply-To", OWN)],
    "no-headers": [],
    "malformed": [("From", "a@customer.test"), ("To", f"<{OTHER}> <{OWN}>")],
}


class Gmail:
    def __init__(self, messages, drafts=()):
        self.messages = {m["id"]: m for m in messages}
        self.drafts = dict(drafts)
        self.queries, self.writes = [], []

    def __call__(self, request):
        path = request.url.path.removeprefix("/gmail/v1/users/me/").split("/")
        params = request.url.params
        if request.method == "POST":
            self.writes.append(("/".join(path), json.loads(request.content)))
            return httpx.Response(200, json={"id": "new", "threadId": "t"})
        if path == ["messages"]:
            self.queries.append(params["q"])
            return httpx.Response(200, json={"messages": [{"id": i} for i in self.messages][:int(params["maxResults"])]})
        if path[0] == "threads":
            found = [m for m in self.messages.values() if m["threadId"] == path[1]]
            found = found and {"id": path[1], "messages": found}
        elif path[0] == "drafts":
            found = self.drafts.get(path[1])
            found = found and {"id": path[1], "message": self.cut(found, params)}
        else:
            found = self.messages.get(path[1])
            found = found and self.cut(found, params)
        if not found:
            return httpx.Response(404, json={"error": {"message": "Requested entity was not found."}})
        return httpx.Response(200, json=found)

    @staticmethod
    def cut(message, params):
        """format=metadata answers only the headers that were asked for."""
        headers = (message.get("payload") or {}).get("headers")
        if params.get("format") != "metadata" or not headers:
            return message
        asked = {h.lower() for h in params.get_list("metadataHeaders")}
        return {**message, "payload": {"headers": [h for h in headers if h.get("name", "to").lower() in asked]}}


def service(gmail, limited=True):
    async def token(_force):
        return "synthetic"
    http = httpx.AsyncClient(transport=httpx.MockTransport(gmail))
    return MultiGmail(config_with(team=MODE_SEND), {"team": GmailClient(http, token)}, send_as={"team": OWN},
                      mail_for={"team": (OWN,)} if limited else None)


def everything():
    return Gmail([msg(i, *h) for i, h in (VISIBLE | HIDDEN).items()])


async def refusal(call):
    with pytest.raises(GmailError) as e:
        await call
    return str(e.value)


async def found(svc, query, **kw):
    return {m["id"] for m in unwrap(await svc.search(query, "team", **kw))[1]["messages"]}


@pytest.mark.parametrize("query", ["", "invoice", "x OR in:anywhere", f"to:{OTHER}"])
async def test_search_checks_every_result(query):
    svc = service(everything())
    out = await svc.search(query, "team", 50)
    assert {m["id"] for m in unwrap(out)[1]["messages"]} == set(VISIBLE)
    assert not any(f"snippet-{i}\"" in out for i in HIDDEN)
    assert {m["id"] for m in unwrap(await svc.search(query, "all", 50))[1]["messages"]} == set(VISIBLE)


async def test_search_keeps_the_query_in_its_own_group():
    gmail = everything()
    svc = service(gmail)
    await svc.search("x OR in:anywhere", "team")
    assert gmail.queries == [f"{{to:{OWN} cc:{OWN} deliveredto:{OWN} from:{OWN}}} (x OR in:anywhere)"]
    for query in ("x) OR (in:anywhere", "x} {y", 'x" OR in:anywhere'):
        out = unwrap(await svc.search(query, "team"))[1]
        assert out["messages"] == [] and "no brackets" in out["errors"][0]["error"]
    assert len(gmail.queries) == 1


@pytest.mark.parametrize("mid", VISIBLE)
async def test_visible_message_reads_replies_and_attachment(mid):
    gmail = everything()
    svc = service(gmail)
    assert unwrap(await svc.get_message("team", mid))[1]["body"] == f"body-{mid}"
    assert unwrap(await svc.get_attachment("team", mid, "1"))[1]["text"] == f"file-{mid}"
    await svc.create_draft("team", "a@customer.test", "s", "b", reply_to_message_id=mid)
    await svc.send_message("team", "a@customer.test", "s", "b", reply_to_message_id=mid)
    assert [w[0] for w in gmail.writes] == ["drafts", "messages/send"]


@pytest.mark.parametrize("mid", HIDDEN)
async def test_hidden_message_answers_like_a_missing_one(mid):
    gmail = everything()
    svc = service(gmail)
    for call in (lambda i: svc.get_message("team", i),
                 lambda i: svc.get_attachment("team", i, "1"),
                 lambda i: svc.get_attachment("team", i, "9"),
                 lambda i: svc.create_draft("team", "a@customer.test", "s", "b", reply_to_message_id=i),
                 lambda i: svc.send_message("team", "a@customer.test", "s", "b", reply_to_message_id=i)):
        assert await refusal(call(mid)) == await refusal(call(MISSING))
    assert await refusal(svc.get_thread("team", f"t-{mid}")) == await refusal(svc.get_thread("team", MISSING))
    assert gmail.writes == []


@pytest.mark.parametrize("payload", [None, {}, {"headers": None}, {"headers": [{"name": "To"}]},
                                     {"headers": [{"value": OWN}]}, {"headers": [{"name": "To", "value": 7}]}])
async def test_unreadable_headers_hide_the_message_and_not_the_others(payload):
    svc = service(Gmail([{"id": "bad", "threadId": "t", "payload": payload}, msg("ok", *VISIBLE["to"], thread="t")]))
    assert await found(svc, "") == {"ok"}
    assert [m["id"] for m in unwrap(await svc.get_thread("team", "t"))[1]["messages"]] == ["ok"]
    assert await refusal(svc.get_message("team", "bad")) == await refusal(svc.get_message("team", MISSING))


async def test_mixed_thread_returns_only_the_visible_messages():
    svc = service(Gmail([msg("a", *VISIBLE["to"], thread="T"), msg("b", *HIDDEN["other"], thread="T"),
                         msg("c", *VISIBLE["sent"], thread="T")]))
    out = await svc.get_thread("team", "T")
    data = unwrap(out)[1]
    assert [m["id"] for m in data["messages"]] == ["a", "c"] and data["message_count"] == 2
    assert "body-b" not in out and OTHER not in out


async def test_only_a_draft_from_the_own_address_is_sent():
    to = ("To", "a@customer.test")
    drafts = {"own": msg("m1", ("From", f"Help <{OWN}>"), to), "legal": msg("m2", ("From", OTHER), to, ("Cc", OWN)),
              "name": msg("m3", ("From", f'"{OWN}" <{OTHER}>'), to), "two": msg("m4", ("From", f"{OTHER}, {OWN}"), to),
              "none": msg("m5", to), "bad": {"id": "m6"}}
    gmail = Gmail([], drafts)
    svc = service(gmail)
    missing = await refusal(svc.send_draft("team", MISSING))
    for draft in ("legal", "name", "two", "none", "bad"):
        assert await refusal(svc.send_draft("team", draft)) == missing
        assert await refusal(svc.preview_send_draft("team", draft)) == missing
    assert gmail.writes == []
    assert (await svc.send_draft("team", "own")).startswith("SENT")
    assert gmail.writes == [("drafts/send", {"id": "own"})]


async def test_agent_reads_the_same_answer_over_mcp():
    async with Client(build_server(service(everything()), confirm_send=False)) as client:
        for tool, key, hidden in (("get_message", "message_id", "other"), ("get_thread", "thread_id", "t-other")):
            answers = [await client.call_tool(tool, {"account": "team", key: i}) for i in (hidden, MISSING)]
            assert all(a.is_error for a in answers)
            assert answers[0].content[0].text == answers[1].content[0].text


async def test_without_the_setting_the_whole_mailbox_is_open():
    gmail = everything()
    gmail.drafts = {"legal": msg("m2", ("From", OTHER), ("To", "a@customer.test"))}
    svc = service(gmail, limited=False)
    assert await found(svc, "(x) OR y", max_results=50) == set(VISIBLE | HIDDEN)
    assert gmail.queries == ["(x) OR y"]
    assert unwrap(await svc.get_message("team", "other"))[1]["body"] == "body-other"
    await svc.create_draft("team", "a@customer.test", "s", "b", reply_to_message_id="other")
    assert (await svc.send_draft("team", "legal")).startswith("SENT")


def test_a_limit_on_an_unknown_account_does_not_start():
    with pytest.raises(ValueError, match="unknown accounts: taem"):
        MultiGmail(config_with(team=MODE_SEND), {}, mail_for={"taem": (OWN,)})
