"""The harness and the five agents, with a scripted model: no request leaves the machine."""

import json
import re
import threading
import time

import httpx
import openai
import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from agentic_cyberguard import harness
from agentic_cyberguard.agents import ALL_PROMPTS, SOURCE_TOOLS, CyberGuard
from agentic_cyberguard.config import API_KEY_NAMES
from agentic_cyberguard.llm import make_llm
from agentic_cyberguard.security import limits
from agentic_cyberguard.tools import documents, query_database

PASSED = '{"ok": true, "problems": []}'


class ScriptedModel(BaseChatModel):
    """Plays its steps in order. A step is a text, a list of tool calls, or an exception."""

    steps: list
    seen: list = []
    offered: list = []

    @property
    def _llm_type(self):
        return "scripted"

    def bind_tools(self, tools, **kwargs):
        return self.bind(tools=[tool.name for tool in tools])

    def _generate(self, messages, stop=None, run_manager=None, tools=(), **kwargs):
        self.seen.append(messages)
        self.offered.append(list(tools))
        step = self.steps.pop(0) if self.steps else "nothing left in the script"
        if isinstance(step, Exception):
            raise step
        usage = {"input_tokens": 10, "output_tokens": 2, "total_tokens": 12}
        if isinstance(step, str):
            message = AIMessage(step, usage_metadata=usage)
        else:
            calls = [
                {"name": name, "args": args, "id": f"{id(step)}-{n}"}
                for n, (name, args) in enumerate(step)
            ]
            message = AIMessage("", tool_calls=calls, usage_metadata=usage)
        return ChatResult(generations=[ChatGeneration(message=message)])


@pytest.fixture
def team(tmp_path, monkeypatch, trust_all):
    monkeypatch.setattr(harness, "RETRY_SECONDS", 0)
    chunk = {"text": "Disable after 90 days.", "source": "A/account.pdf", "page": 3, "score": 0.8}
    transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"chunks": [chunk]}))
    monkeypatch.setattr(documents, "client", httpx.Client(base_url="http://t", transport=transport))

    def _team(**scripts):
        scripts.setdefault("reflection", [PASSED] * 10)
        models = {
            name: ScriptedModel(steps=scripts.get(name, []), seen=[], offered=[])
            for name in API_KEY_NAMES
        }
        return CyberGuard(models.__getitem__, tmp_path), models

    return _team


def ask_for(tool_name, text="x"):
    return [(tool_name, {"request": text})]


def select(sql):
    return [("query_database", {"sql": sql})]


def http_error(kind, status, text):
    response = httpx.Response(status, request=httpx.Request("POST", "http://t"))
    return kind(text, response=response, body=None)


def test_two_sources_are_combined_and_traced(team, tmp_path):
    guard, _ = team(
        orchestrator=[
            ask_for("ask_document_agent") + ask_for("ask_sql_agent"),
            "Three accounts break the rule.",
        ],
        documents=[[("search_policies", {"query": "inactive accounts"})], "90 days [account.pdf, p. 3]"],
        sql=[select("SELECT username FROM accounts"), "j.novak [SQL: accounts]"],
    )
    answer = guard.ask("Who breaks the inactivity rule?")
    assert answer.ok and answer.text == "Three accounts break the rule."
    assert {source["type"] for source in answer.sources} == {"document", "sql"}
    assert (answer.llm_calls, answer.input_tokens, answer.output_tokens) == (7, 70, 14)
    lines = (tmp_path / f"{answer.run_id}.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["kind"] for line in lines] == [event["kind"] for event in answer.events]
    assert {event["agent"] for event in answer.events} >= {"orchestrator", "documents", "sql"}


def test_the_single_agent_uses_every_source_itself(tmp_path, team):
    _, models = team()  # its policy service and settings
    models["single"].steps = [
        [("search_policies", {"query": "inactive accounts"}), select("SELECT 1 AS n")[0]],
        "Rule [account.pdf, p. 3], data [SQL: accounts].",
    ]
    guard = CyberGuard(models.__getitem__, tmp_path, architecture="single")
    answer = guard.ask("Who breaks the rule?")
    assert answer.ok and answer.review == "passed" and answer.llm_calls == 3
    assert {source["type"] for source in answer.sources} == {"document", "sql"}
    assert set(models["single"].offered[0]) == SOURCE_TOOLS
    assert not models["orchestrator"].seen and not models["sql"].seen


def test_the_single_agent_can_search_again_to_correct(tmp_path, team):
    problem = '{"ok": false, "problems": ["the date is missing"], "search_needed": true}'
    _, models = team(reflection=[problem])
    models["single"].steps = [
        select("SELECT 1 AS n"), "Draft [SQL: accounts].",
        select("SELECT 2 AS n"), "Corrected [SQL: accounts].",
    ]  # fmt: skip
    answer = CyberGuard(models.__getitem__, tmp_path, architecture="single").ask("q")
    assert answer.review == "corrected" and answer.text.startswith("Corrected")
    assert len(answer.consulted) == 2


def test_the_single_agent_stops_at_its_limit(tmp_path, team):
    _, models = team()
    models["single"].steps = [select(f"SELECT {n}") for n in range(5)] + ["Partial [SQL: accounts]."]
    answer = CyberGuard(models.__getitem__, tmp_path, architecture="single").ask("q")
    assert answer.ok and models["single"].offered[-1] == []


def test_unknown_or_impossible_settings_are_refused(tmp_path):
    for settings in ({"architecture": "x"}, {"architecture": "single", "sources": ("sql",)}):
        with pytest.raises(ValueError):
            CyberGuard(lambda name: None, tmp_path, **settings)


def test_tracer_delegates_and_passes_sources_up(team):
    guard, models = team(
        orchestrator=[ask_for("investigate_incident", "INC-012"), "Report"],
        tracer=[ask_for("ask_sql_agent"), ask_for("ask_document_agent"), "Trace report"],
        sql=[select("SELECT * FROM incidents WHERE incident_id = 'INC-012'"), "record"],
        documents=[[("search_policies", {"query": "reporting"})], "rule"],
    )
    answer = guard.ask("Trace INC-012")
    assert answer.ok and {source["type"] for source in answer.sources} == {"document", "sql"}
    assert models["orchestrator"].seen[1][-1].text == "Trace report"
    assert "investigate_incident" not in models["tracer"].offered[0]


def test_each_agent_only_gets_its_own_tools(team):
    guard, models = team(
        orchestrator=[ask_for("ask_sql_agent"), "done"],
        sql=[[("search_web", {"query": "x"})], "cannot"],
    )
    answer = guard.ask("q")
    assert models["sql"].offered[0] == ["query_database"]
    assert any(e.get("tool") == "search_web" and not e["ok"] for e in answer.events)


def test_failed_sql_is_corrected(team):
    guard, models = team(
        orchestrator=[ask_for("ask_sql_agent"), "16 accounts"],
        sql=[select("SELECT COUNT(*) FROM users"), select("SELECT COUNT(*) FROM accounts"), "16"],
    )
    assert guard.ask("How many accounts?").ok
    assert "no such table" in models["sql"].seen[1][-1].text


def test_agent_must_answer_at_its_call_limit(team):
    guard, models = team(
        orchestrator=[ask_for("ask_sql_agent"), "done"],
        sql=[select("SELECT 1"), select("SELECT 2"), "partial answer"],
    )
    assert guard.ask("q").ok
    assert models["sql"].offered[-1] == [] and "last step" in models["sql"].seen[-1][0].text


def test_question_budget_leaves_a_call_for_the_answer(team, monkeypatch):
    monkeypatch.setattr(limits, "MAX_RUN_LLM_CALLS", 3)
    guard, _ = team(
        orchestrator=[ask_for("ask_sql_agent"), "Out of budget, here is what I know."],
        sql=[select("SELECT 1"), "never reached"],
    )
    answer = guard.ask("q")
    assert answer.ok and answer.llm_calls == 3
    assert any("budget" in event.get("observation", "") for event in answer.events)


def test_repeated_call_is_blocked(team):
    guard, _ = team(
        orchestrator=[ask_for("ask_sql_agent"), "done"],
        sql=[select("SELECT 1"), select("SELECT 1"), "ok"],
    )
    answer = guard.ask("q")
    assert any("already made" in event.get("observation", "") for event in answer.events)


def test_temporary_error_is_retried_and_counted(team):
    guard, _ = team(orchestrator=[http_error(openai.RateLimitError, 429, "slow down"), "Hello"])
    answer = guard.ask("Hi")
    assert answer.ok and answer.llm_calls == 2


@pytest.mark.parametrize("kind, status, text, expected", [
    (openai.RateLimitError, 429, "free-models-per-day", "daily request limit"),
    (openai.AuthenticationError, 401, "no", "key"),
    (openai.NotFoundError, 404, "Provider returned error", "not available at the moment"),
])
def test_permanent_error_is_not_retried(team, kind, status, text, expected):
    guard, _ = team(orchestrator=[http_error(kind, status, text)])
    answer = guard.ask("Hi")
    assert not answer.ok and expected in answer.text and answer.llm_calls == 1


def test_one_failing_agent_does_not_stop_the_answer(team):
    guard, models = team(
        orchestrator=[ask_for("ask_web_agent"), "The web agent is unavailable."],
        web=[http_error(openai.AuthenticationError, 401, "no")],
    )
    assert guard.ask("q").ok
    assert models["orchestrator"].seen[1][-1].text.startswith("ERROR")


def test_memory_is_per_conversation_and_limited(team, caplog):
    guard, models = team(orchestrator=[f"answer {n}" for n in range(6)])
    for n in range(5):
        guard.ask(f"question {n}", "a")
    texts = [message.text for message in models["orchestrator"].seen[-1][1:]]
    assert texts[0] == "question 1" and texts[-1] == "question 4"
    guard.ask("other", "b")
    assert len(models["orchestrator"].seen[-1]) == 2


def test_sources_of_an_earlier_question_are_not_repeated(team, caplog):
    guard, _ = team(
        orchestrator=[ask_for("ask_sql_agent"), "one", "two"],
        sql=[select("SELECT 1"), "ok"],
    )
    assert guard.ask("first").sources
    assert guard.ask("second").sources == []
    assert not caplog.records  # e.g. warnings about saving tool results in the memory


def test_parallel_questions_keep_separate_traces(team):
    guard, _ = team(orchestrator=["same"] * 4)
    answers = []
    threads = [
        threading.Thread(target=lambda n=n: answers.append(guard.ask(f"q{n}", str(n))))
        for n in range(4)
    ]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert len({answer.run_id for answer in answers}) == 4
    assert all(answer.llm_calls == 1 for answer in answers)


def test_only_cited_sources_are_shown_without_duplicates(team, monkeypatch):
    chunks = [
        {"text": f"part {n}", "source": "A/account.pdf", "page": page, "score": 0.8}
        for n, page in enumerate((3, 3, 7))
    ]
    guard, _ = team(
        orchestrator=[ask_for("ask_document_agent") + ask_for("ask_sql_agent"), "90 [account.pdf, p. 3]"],
        documents=[[("search_policies", {"query": "x"})], "90 days"],
        sql=[select("SELECT 1"), "one"],
    )
    transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"chunks": chunks}))
    monkeypatch.setattr(documents, "client", httpx.Client(base_url="http://t", transport=transport))
    answer = guard.ask("q")
    assert [source.get("page", "sql") for source in answer.sources] in ([3, "sql"], ["sql", 3])
    assert len(answer.consulted) == 3


def test_no_policy_value_is_given_to_the_agents():
    """A limit must come from the documents, never from our own instructions."""
    for text in (*ALL_PROMPTS, query_database.description):
        assert not re.search(r"\d+\s*(days?|months?|weeks?|hours?|years?)\b", text)


def test_a_model_that_never_answers_is_abandoned(team, monkeypatch):
    monkeypatch.setattr(limits, "MAX_LLM_SECONDS", 0.3)
    guard, models = team(orchestrator=["late", "in time"])
    generate, calls = ScriptedModel._generate, []

    def slow_once(self, *args, **kwargs):
        calls.append(1)
        result = generate(self, *args, **kwargs)
        if len(calls) == 1:
            time.sleep(1)
        return result

    monkeypatch.setattr(ScriptedModel, "_generate", slow_once)
    answer = guard.ask("Hi")
    assert answer.text == "in time" and answer.llm_calls == 2
    assert any("TimeoutError" in event.get("error", "") for event in answer.events)


def test_a_model_is_ready_for_several_threads(monkeypatch):
    monkeypatch.setenv(API_KEY_NAMES["sql"], "test")
    assert "_serialized" in vars(make_llm("sql"))
