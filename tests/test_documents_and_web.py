import httpx
import pytest
from ddgs.exceptions import DDGSException

from agentic_cyberguard.tools import documents, lookup_cve, search_policies, search_web, web


def fake_client(monkeypatch, module, handler):
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(module, "client", httpx.Client(base_url="http://test", transport=transport))


def chunks(score):
    chunk = {"text": "Keep logs one year.", "source": "Operations/log.pdf", "page": 3, "score": score}
    return lambda request: httpx.Response(200, json={"chunks": [chunk]})


def unreachable(request):
    raise httpx.ConnectError("refused")


def test_policy_passages_and_sources(call, monkeypatch, trust_all):
    fake_client(monkeypatch, documents, chunks(0.7))
    text, result = call(search_policies, query="log retention")
    assert "Operations/log.pdf, page 3" in text and not result.empty
    assert result.sources[0]["page"] == 3


def test_weak_policy_match_is_flagged(call, monkeypatch, trust_all):
    fake_client(monkeypatch, documents, chunks(0.3))
    text, result = call(search_policies, query="cafeteria menu")
    assert result.empty and text.startswith("WEAK MATCH")


@pytest.mark.parametrize("handler", [unreachable, lambda request: httpx.Response(500)])
def test_policy_service_failure(call, monkeypatch, handler):
    fake_client(monkeypatch, documents, handler)
    _, result = call(search_policies, query="logs")
    assert not result.ok


@pytest.mark.parametrize("message, ok", [("No results found.", True), ("timed out", False)])
def test_web_search_without_results_or_failing(call, monkeypatch, message, ok):
    class FailingSearch:
        def __init__(self, **kwargs): ...

        def text(self, *args, **kwargs):
            raise DDGSException(message)

    monkeypatch.setattr(web, "DDGS", FailingSearch)
    _, result = call(search_web, query="x")
    assert result.ok is ok and result.empty is ok


def test_cve_invalid_unknown_and_unavailable(call, monkeypatch):
    web._fetch_cve.cache_clear()
    assert not call(lookup_cve, cve_id="log4shell")[1].ok
    fake_client(monkeypatch, web, lambda request: httpx.Response(200, json={"vulnerabilities": []}))
    assert call(lookup_cve, cve_id="CVE-2020-99999")[1].empty
    fake_client(monkeypatch, web, lambda request: httpx.Response(503))
    assert not call(lookup_cve, cve_id="CVE-2020-88888")[1].ok


@pytest.mark.live
@pytest.mark.parametrize("query, source", [
    ("What happens to user accounts that haven't been used in more than three months?", "account-management"),
    ("How long must logs be kept?", "log-management"),
])
def test_live_policies(call, query, source):
    text, result = call(search_policies, query=query)
    assert result.ok and not result.empty, text
    assert any(source in s["source"] for s in result.sources)


@pytest.mark.live
def test_live_policies_out_of_scope(call):
    assert call(search_policies, query="What is the cafeteria menu today?")[1].empty


@pytest.mark.live
def test_live_cve(call):
    text, result = call(lookup_cve, cve_id="cve-2024-3400")
    assert result.ok, text
    assert f"[{result.sources[0]['url']}]" in text  # the exact citation is given
    assert "PAN-OS" in text and result.data["cisa_exploited_since"]


def test_an_empty_web_search_is_tried_twice(call, monkeypatch):
    replies = [DDGSException("No results found."), [{"title": "t", "href": "https://x.y", "body": "b"}]]

    class Unsteady:
        def __init__(self, **kwargs): ...

        def text(self, *args, **kwargs):
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

    monkeypatch.setattr(web, "DDGS", Unsteady)
    _, result = call(search_web, query="x")
    assert result.ok and result.sources and not replies


@pytest.mark.live
def test_live_web(call):
    text, result = call(search_web, query="CVE-2024-3400 PAN-OS advisory")
    assert result.ok and result.sources, text
    assert all(s["url"].startswith("http") for s in result.sources)
