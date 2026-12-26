"""mail_for: an agent sees only the mail of its own address in a shared mailbox. The real Gmail client talks to a fake
Gmail that ignores the search query, as an escaped query would, and answers decoded headers in every format but raw."""

import base64
import json
import random
import time
from email.header import decode_header, make_header

import httpx
import pytest
from conftest import unwrap
from fakes import MODE_SEND, b64, config_with
from mcp import Client

from mabus_mailroom.content import raw_addresses
from mabus_mailroom.gmail import RAW_HEAD_BYTES, GmailClient, GmailError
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
    "self-named": [("From", "a@customer.test"), ("To", f"{OWN} <{OWN}>")],
    "other-self-named": [("From", "a@customer.test"), ("To", f"Help <{OWN}>, b@customer.test <b@customer.test>")],
    "semicolon": [("From", "a@customer.test"), ("To", f"{OTHER}; {OWN}")],
    "trailing-comma": [("From", "a@customer.test"), ("To", f"{OWN},")],
    "folded": [("From", "a@customer.test"), ("To", f"{OTHER},\r\n\tHelp\r\n <{OWN}>")],
    "group": [("From", "a@customer.test"), ("To", f"Team: {OTHER}, {OWN};")],
    "encoded-names": [("From", "a@customer.test"), ("To", f"=?utf-8?q?M=C3=BCller=2C_J?= <{OTHER}>, =?utf-8?b?w6k=?= <{OWN}>")],
    "comma-in-encoded-name": [("From", "a@customer.test"), ("To", f"=?utf-8?q?Doe,_J?= <{OTHER}>, {OWN}")],
    "brackets-in-encoded-name": [("From", "a@customer.test"), ("To", f"=?utf-8?q?Bob_(Sales)?= <{OTHER}>, {OWN}")],
}
# An outsider's display name that reads as our address once it is decoded, kept by a department that replies.
NAMES = (f"é, {OWN}, b", f"é, {OWN},", f"é <{OWN}>, b", f"é; {OWN}; b", f'é", {OWN}, "b', f"é), {OWN}, (b", OWN, f"{OWN},")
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
    "own-first": [("From", "a@customer.test"), ("To", f"<{OWN}> <{OTHER}>")],
    "escaped-quote": [("From", "a@customer.test"), ("To", f'"a\\", {OWN}, \\"" <x@evil.test>')],
    "open-quote": [("From", "a@customer.test"), ("To", f'"a, {OWN}')],
    "open-comment": [("From", "a@customer.test"), ("To", f"{OWN}, (a")],
    "quote-in-encoded-name": [("From", "a@customer.test"), ("To", f'=?utf-8?q?"?=, {OWN}, "b" <x@evil.test>')],
    "bracket-in-encoded-name": [("From", "a@customer.test"), ("To", f"=?utf-8?q?(?=, {OWN}, ) <x@evil.test>")],
    "route": [("From", "a@customer.test"), ("To", f"<@{OWN}:x@evil.test>")],
    "two-ats": [("From", "a@customer.test"), ("To", f"{OWN}@evil.test")],
    "nul": [("From", "a@customer.test"), ("To", f"{OWN}\x00.evil.test")],
    "space": [("From", "a@customer.test"), ("To", f"{OWN} .evil.test")],
    "in-body": [("From", "a@customer.test"), ("To", f"{OTHER}\r\n\r\nTo: {OWN}")],
    **{f"name-{n}-{kind}": [("From", OTHER), ("To", f"=?utf-8?{kind}?{word}?= <x@evil.test>")]
       for n, name in enumerate(NAMES)
       for kind, word in (("b", base64.b64encode(name.encode()).decode()),
                          ("q", "".join(f"={c:02X}" for c in name.encode())))},
}


def decoded(value):
    """As Gmail's metadata and full formats may answer it: one line, encoded names decoded, nothing quoted."""
    return str(make_header(decode_header(" ".join(value.split("\r\n\r\n")[0].split()))))


class Slow(httpx.AsyncByteStream):
    """An answer in small pieces that counts what was read."""

    def __init__(self, data, gmail):
        self.data, self.gmail = data, gmail

    async def __aiter__(self):
        for i in range(0, len(self.data), 1000):
            self.gmail.streamed += 1000
            yield self.data[i:i + 1000]


class Gmail:
    def __init__(self, messages, drafts=(), decode=True):
        self.messages = {m["id"]: m for m in messages}
        self.drafts = dict(drafts)
        self.decode = decode
        self.queries, self.writes, self.streamed = [], [], 0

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
            found = [self.cut(m, params) for m in self.messages.values() if m["threadId"] == path[1]]
            found = found and {"id": path[1], "messages": found}
        elif path[0] == "drafts":
            found = self.drafts.get(path[1])
            found = found and {"id": path[1], "message": self.cut(found, params)}
        else:
            found = self.messages.get(path[1])
            found = found and self.cut(found, params)
        if not found:
            return httpx.Response(404, json={"error": {"message": "Requested entity was not found."}})
        if params.get("format") == "raw":
            return httpx.Response(200, stream=Slow(json.dumps(found, indent=2).encode(), self))
        return httpx.Response(200, json=found)

    def cut(self, message, params):
        headers = message["payload"]["headers"]
        if params.get("format") == "raw":
            text = "".join(f"{h['name']}: {h['value']}\r\n" for h in headers) + f"\r\nTo: {OWN}\r\n" + message.get("text", "")
            return {"id": message["id"], "snippet": f'"raw": "{b64(f"To: {OWN}")}"',
                    "raw": message.get("raw", b64(text.encode("utf-8", "surrogateescape")))}
        if self.decode:
            headers = [{**h, "value": decoded(h["value"])} for h in headers]
        if params.get("format") != "metadata":
            return {**message, "payload": {**message["payload"], "headers": headers}}
        asked = {h.lower() for h in params.get_list("metadataHeaders")}
        return {**message, "payload": {"headers": [h for h in headers if h["name"].lower() in asked]}}


def service(gmail, limited=True):
    async def token(_force):
        return "synthetic"
    http = httpx.AsyncClient(transport=httpx.MockTransport(gmail))
    return MultiGmail(config_with(team=MODE_SEND), {"team": GmailClient(http, token)}, send_as={"team": OWN},
                      mail_for={"team": (OWN,)} if limited else None)


def everything(decode=True):
    return Gmail([msg(i, *h) for i, h in (VISIBLE | HIDDEN).items()], decode=decode)


async def refusal(call):
    with pytest.raises(GmailError) as e:
        await call
    return str(e.value)


async def found(svc, query, **kw):
    return {m["id"] for m in unwrap(await svc.search(query, "team", **kw))[1]["messages"]}


@pytest.mark.parametrize("decode", [True, False])
@pytest.mark.parametrize("query", ["", "invoice", "x OR in:anywhere", f"to:{OTHER}"])
async def test_search_checks_every_result(query, decode):
    svc = service(everything(decode))
    out = await svc.search(query, "team", 50)
    assert {m["id"] for m in unwrap(out)[1]["messages"]} == set(VISIBLE)
    assert not any(f"snippet-{i}\"" in out for i in HIDDEN)
    assert "evil.test" not in out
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


async def test_the_number_of_results_does_not_tell_about_hidden_mail():
    hidden = [msg(f"h{n}", *HIDDEN["display-name"]) for n in range(30)]
    visible = [msg(f"v{n}", *VISIBLE["to"]) for n in range(3)]
    for mailbox in (hidden + visible, visible, visible[:1] + hidden + visible[1:]):
        svc = service(Gmail(mailbox))
        for n in (1, 2, 3, 20):
            data = unwrap(await svc.search("x", "team", max_results=n))[1]
            assert data["returned"] == len(data["messages"]) == min(n, 3)
    svc = service(Gmail(hidden))
    assert [unwrap(await svc.search("x", "team", max_results=n))[1]["returned"] for n in (1, 2, 50)] == [0, 0, 0]


@pytest.mark.parametrize("mid", VISIBLE)
async def test_visible_message_reads_replies_and_attachment(mid):
    gmail = everything()
    svc = service(gmail)
    assert unwrap(await svc.get_message("team", mid))[1]["body"] == f"body-{mid}"
    assert unwrap(await svc.get_attachment("team", mid, "1"))[1]["text"] == f"file-{mid}"
    await svc.create_draft("team", "a@customer.test", "s", "b", reply_to_message_id=mid)
    await svc.send_message("team", "a@customer.test", "s", "b", reply_to_message_id=mid)
    assert [w[0] for w in gmail.writes] == ["drafts", "messages/send"]


@pytest.mark.parametrize("decode", [True, False])
@pytest.mark.parametrize("mid", HIDDEN)
async def test_hidden_message_answers_like_a_missing_one(mid, decode):
    gmail = everything(decode)
    svc = service(gmail)
    for call in (lambda i: svc.get_message("team", i),
                 lambda i: svc.get_attachment("team", i, "1"),
                 lambda i: svc.get_attachment("team", i, "9"),
                 lambda i: svc.create_draft("team", "a@customer.test", "s", "b", reply_to_message_id=i),
                 lambda i: svc.send_message("team", "a@customer.test", "s", "b", reply_to_message_id=i)):
        assert await refusal(call(mid)) == await refusal(call(MISSING))
    assert await refusal(svc.get_thread("team", f"t-{mid}")) == await refusal(svc.get_thread("team", MISSING))
    assert gmail.writes == []


@pytest.mark.parametrize("raw", ["", "!", None, 7, b64(f"To: {OWN}"), b64(f"To {OWN}\r\n\r\n"), b64(b"\xff\x00\r\n\r\n"),
                                 b64(f"X: {'x' * RAW_HEAD_BYTES}\r\nTo: {OWN}\r\n\r\n")])
async def test_unreadable_headers_hide_the_message_and_not_the_others(raw):
    svc = service(Gmail([{**msg("bad", *VISIBLE["to"], thread="t"), "raw": raw}, msg("ok", *VISIBLE["to"], thread="t")]))
    assert await found(svc, "") == {"ok"}
    assert [m["id"] for m in unwrap(await svc.get_thread("team", "t"))[1]["messages"]] == ["ok"]
    assert await refusal(svc.get_message("team", "bad")) == await refusal(svc.get_message("team", MISSING))


async def test_only_the_headers_of_a_large_message_are_downloaded():
    gmail = Gmail([{**msg("big", *HIDDEN["other"]), "text": "x" * 5_000_000}])
    await refusal(service(gmail).get_message("team", "big"))
    assert 0 < gmail.streamed <= 3000


async def test_a_failed_check_is_an_error_and_never_an_answer():
    gmail = everything()

    def busy(request):
        return httpx.Response(429) if request.url.params.get("format") == "raw" else gmail(request)
    svc = service(busy)
    data = unwrap(await svc.search("", "team"))[1]
    assert data["messages"] == [] and "429" in data["errors"][0]["error"]
    assert "429" in await refusal(svc.get_message("team", "to"))
    assert "429" in await refusal(svc.get_thread("team", "t-to"))


async def test_the_answer_shows_the_delivery_header_that_made_it_visible():
    svc = service(everything())
    assert unwrap(await svc.get_message("team", "original"))[1]["headers"]["x-original-to"] == OWN
    assert "x-original-to" not in unwrap(await service(everything(), limited=False).get_message("team", "original"))[1]["headers"]


@pytest.mark.parametrize("piece", ['"', '\\"', '"\\"', "(", "a@", f"{OWN} <", f"{OWN},", "=?a?q?", "=?", "<", ";:", " \t", '"a"'])
def test_a_hostile_header_is_read_fast(piece):
    value = (piece * RAW_HEAD_BYTES)[:RAW_HEAD_BYTES]
    start = time.perf_counter()
    raw_addresses(value)
    raw_addresses('"' + value)
    assert time.perf_counter() - start < 2


def test_no_header_breaks_the_parser():
    rng = random.Random(1)
    pieces = ['"', "\\", "(", ")", "<", ">", ",", ";", ":", " ", "\r\n ", OWN, "x@evil.test", "=?a?q?", "?=", "\udcff", "a"]
    for _ in range(5000):
        value = "".join(rng.choices(pieces, k=rng.randrange(12)))
        assert all(isinstance(a, str) for a in raw_addresses(value))
        assert OWN not in raw_addresses(f"=?utf-8?b?{b64(value.encode('utf-8', 'surrogateescape'))}?= <x@evil.test>")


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
              "none": msg("m5", to), "bad": {**msg("m6", ("From", OWN), to), "raw": "!"},
              "encoded": msg("m7", ("From", f"=?utf-8?b?{b64(f'é <{OWN}>')}?= <{OTHER}>"), to)}
    gmail = Gmail([], drafts)
    svc = service(gmail)
    missing = await refusal(svc.send_draft("team", MISSING))
    for draft in ("legal", "name", "two", "none", "bad", "encoded"):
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
    assert await found(svc, "(x) OR y", max_results=50) == set(list(gmail.messages)[:50])
    assert gmail.queries == ["(x) OR y"]
    assert unwrap(await svc.get_message("team", "other"))[1]["body"] == "body-other"
    await svc.create_draft("team", "a@customer.test", "s", "b", reply_to_message_id="other")
    assert (await svc.send_draft("team", "legal")).startswith("SENT")


def test_a_limit_on_an_unknown_account_does_not_start():
    with pytest.raises(ValueError, match="unknown accounts: taem"):
        MultiGmail(config_with(team=MODE_SEND), {}, mail_for={"taem": (OWN,)})
