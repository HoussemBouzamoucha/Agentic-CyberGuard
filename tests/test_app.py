"""The interface, with a fake team of agents."""

import threading
from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from agentic_cyberguard import agents, config

APP = str(Path(__file__).resolve().parents[1] / "app.py")
STEP = {
    "at": 1.0, "agent": "sql", "kind": "tool", "tool": "query_database", "ok": True,
    "seconds": 0.1, "args": {"sql": "SELECT 1"}, "observation": "n\n16",
}  # fmt: skip
REVIEW = {
    "at": 2.0,
    "agent": "reflection",
    "kind": "review",
    "ok": False,
    "problems": ["61 is wrong"],
}
SOURCES = [
    {"type": "document", "source": "Access/account.pdf", "page": 3},
    {"type": "sql", "query": "SELECT 1", "rows": 1, "as_of": "2026-12-15"},
    {"type": "web", "title": "NVD", "url": "https://nvd.nist.gov/x"},
]


class FakeGuard:
    asked: list = []
    error: Exception | None = None
    answer: dict = {}
    wait: threading.Event | None = None
    built: list = []

    def __init__(self, architecture):
        FakeGuard.built.append(architecture)

    def ask(self, question, conversation, on_event):
        FakeGuard.asked.append((question, conversation))
        events = [
            {
                "at": 0.0,
                "agent": "user",
                "kind": "question",
                "text": question.replace("hunter2", "[removed]"),
            },
            STEP,
            REVIEW,
        ]
        for event in events:
            on_event(event)
        if FakeGuard.wait:
            FakeGuard.wait.wait(5)
        if FakeGuard.error:
            raise FakeGuard.error
        fields = {"text": "16 accounts, ~$5", "ok": True, "review": "corrected", "sources": SOURCES}
        return agents.Answer(
            **{**fields, "events": events, "llm_calls": 6, "run_id": "r1", **FakeGuard.answer}
        )


@pytest.fixture
def page(monkeypatch):
    monkeypatch.setattr(agents, "CyberGuard", FakeGuard)
    monkeypatch.setattr(config, "RAG_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(FakeGuard, "asked", [])
    monkeypatch.setattr(FakeGuard, "built", [])
    for name in config.API_KEY_NAMES.values():
        monkeypatch.setenv(name, "test")
    st.cache_resource.clear()
    st.cache_data.clear()
    yield AppTest.from_file(APP, default_timeout=20).run()
    st.cache_resource.clear()
    st.cache_data.clear()


def everything(page) -> str:
    kinds = ("markdown", "caption", "code", "text", "warning", "error", "title")
    return "\n".join(str(e.value) for kind in kinds for e in page.get(kind))


def test_a_question_shows_answer_sources_steps_and_review(page):
    page.chat_input[0].set_value("How many accounts?").run()
    assert not page.exception
    text = everything(page)
    for part in (
        "How many accounts?",
        r"16 accounts, \~\$5",
        "account.pdf",
        "SELECT 1",
        "Corrected after review",
        "61 is wrong",
        "6 LLM requests",
        "queries the database: result received",
    ):
        assert part in text, part


def test_the_conversation_keeps_its_id_until_a_new_one_starts(page):
    page.chat_input[0].set_value("one").run()
    page.chat_input[0].set_value("two").run()
    assert len(page.chat_message) == 4
    page.button[0].click().run()
    assert not page.chat_message
    page.chat_input[0].set_value("three").run()
    first, second, third = (conversation for _, conversation in FakeGuard.asked)
    assert first == second != third


def test_changing_the_architecture_starts_a_new_conversation(page):
    page.chat_input[0].set_value("one").run()
    page.radio[0].set_value("single").run()
    assert not page.chat_message
    page.chat_input[0].set_value("two").run()
    assert FakeGuard.built == ["multi", "single"]
    assert FakeGuard.asked[0][1] != FakeGuard.asked[1][1]


def test_an_example_asks_its_question(page):
    next(b for b in page.button if "Investigation" in b.label).click().run()
    assert FakeGuard.asked[0][0] == "Investigate incident INC-012."


def test_a_blocked_question_and_its_warning_are_visible(page, monkeypatch):
    monkeypatch.setattr(
        FakeGuard,
        "answer",
        {
            "text": "Blocked.",
            "ok": False,
            "sources": [],
            "review": "skipped",
            "warnings": ["A secret was removed."],
        },
    )
    page.chat_input[0].set_value("my password is hunter2").run()
    assert page.error[0].value == "Blocked." and page.warning[0].value == "A secret was removed."
    assert "hunter2" not in everything(page)


def test_a_crash_is_reported_without_details(page, monkeypatch):
    monkeypatch.setattr(FakeGuard, "error", KeyError("internal detail"))
    page.chat_input[0].set_value("q").run()
    assert "Unexpected error" in page.error[0].value and "internal detail" not in everything(page)
    assert not page.chat_input[0].disabled


def test_missing_keys_are_named(page, monkeypatch):
    monkeypatch.setenv("SQL_Agent", "")
    page.run()
    assert "SQL_Agent" in page.error[0].value and not page.chat_input


def test_citations_become_links_only_when_verified(page):
    # The page has been run, so its functions can be read from the file.
    source = Path(APP).read_text(encoding="utf-8")
    scope: dict = {"re": __import__("re")}
    start = source.index("def to_markdown")
    exec(source[start : source.index("def describe")], scope)
    show = scope["to_markdown"]
    assert show("[https://nvd.nist.gov/a~b]") == "[[nvd.nist.gov]](https://nvd.nist.gov/a~b)"
    assert (
        show("[https://bad.example/x (source not verified)]")
        == "[https://bad.example/x (source not verified)]"
    )
    assert show("`$x` ~1") == r"`$x` \~1"
