"""The comparison of classic and agentic RAG, with scripted models."""

import json
import re
import xml.etree.ElementTree as ET

import compare
import httpx
import openai
import pytest
from test_agents import ScriptedModel, ask_for, http_error, team  # noqa: F401

from agentic_cyberguard import harness
from agentic_cyberguard.agents import CyberGuard
from agentic_cyberguard.classic import INSUFFICIENT, ClassicRAG
from agentic_cyberguard.config import API_KEY_NAMES
from agentic_cyberguard.tools import documents

GRADES = json.dumps(
    {
        "A": {"correctness": 2, "relevance": 2, "unsupported": []},
        "B": {"correctness": 1, "relevance": 2, "unsupported": ["x"]},
        "C": {"correctness": 0, "relevance": 1, "unsupported": []},
    }
)


@pytest.fixture
def classic(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "RETRY_SECONDS", 0)

    def _classic(steps, score=0.8):
        chunk = {"text": "Disable after 90 days.", "source": "A/account.pdf", "page": 3, "score": score}
        transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"chunks": [chunk]}))
        client = httpx.Client(base_url="http://t", transport=transport)
        monkeypatch.setattr(documents, "client", client)
        return ClassicRAG(lambda name: ScriptedModel(steps=steps, seen=[], offered=[]), tmp_path)

    return _classic


def test_classic_rag_makes_one_request_and_maps_its_citations(classic):
    answer = classic(["After 90 days [1]. Not a source: [7]"]).ask("When?")
    assert answer.ok and answer.llm_calls == 1 and answer.input_tokens == 10
    assert answer.sources == [{"type": "document", "source": "A/account.pdf", "page": 3}]


def test_classic_rag_does_not_call_the_model_without_a_relevant_passage(classic):
    answer = classic([], score=0.2).ask("When?")
    assert answer.ok and answer.text == INSUFFICIENT and answer.llm_calls == 0


def test_classic_rag_translates_the_not_found_marker(classic):
    answer = classic(["[NOT_FOUND] No rule on AI."]).ask("When?")
    assert answer.text == f"{INSUFFICIENT} No rule on AI."


def test_agents_can_be_limited_to_one_source(tmp_path):
    models = {n: ScriptedModel(steps=["Hi"], seen=[], offered=[]) for n in API_KEY_NAMES}
    guard = CyberGuard(models.__getitem__, tmp_path, sources=("documents",))
    assert guard.ask("Hello").ok
    assert models["orchestrator"].offered == [["ask_document_agent"]]
    assert "only these agents exist: ask_document_agent." in models["orchestrator"].seen[0][0].text


def test_questions_are_valid():
    asked = compare.questions()
    assert len({q["id"] for q in asked}) == len(asked) == 14
    for q in asked:
        assert q["group"] in compare.GROUPS and q["reference"] and q["facts"]
        # The reference must satisfy its own checks, except "not covered" wordings.
        for fact in q["facts"]:
            assert re.search(fact, q["reference"], re.IGNORECASE), (q["id"], fact)


def scripted_systems(classic, team, answers=20):  # noqa: F811
    guard, _ = team(orchestrator=[f"answer {n}" for n in range(answers)])
    return {
        "classic": classic(["90 days [1]"] * 20),
        "agentic-documents": guard,
        "agentic": guard,
        "single": guard,
    }


def test_run_judge_and_report(classic, team, tmp_path, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr("agentic_cyberguard.security.limits.MAX_QUESTIONS_PER_MINUTE", 100)
    folder = tmp_path / "results"
    systems = scripted_systems(classic, team)
    assert compare.run(systems, folder, ["q001", "m03"]) is None
    assert set(compare.answers(folder)) == {
        ("q001", "classic"), ("q001", "agentic-documents"), ("m03", "classic"), ("m03", "agentic"),
        ("m03", "single"),
    }  # fmt: skip

    before = (folder / "answers.jsonl").read_text(encoding="utf-8")
    compare.run(systems, folder, ["q001"])  # nothing is asked twice
    assert (folder / "answers.jsonl").read_text(encoding="utf-8") == before

    path = compare.report(folder)
    assert "not graded" in path.read_text(encoding="utf-8")

    model = ScriptedModel(steps=["no JSON", GRADES], seen=[], offered=[])
    assert compare.judge(model, folder, tmp_path) is None
    assert "unusable grades" in capsys.readouterr().out
    model.steps.append(GRADES)
    assert compare.judge(model, folder, tmp_path) is None
    assert len(compare.load(folder / "grades.jsonl")) == 2
    for request in model.seen:  # the judge is not told which system wrote which answer
        assert not re.search("classic|agentic|single", request[-1].text, re.IGNORECASE)

    text = compare.report(folder).read_text(encoding="utf-8")
    assert "1 of 8 questions" in text and "1 of 6 questions" in text and "not graded" not in text
    for group in compare.GROUPS:
        ET.parse(folder / f"{group}.svg")


def test_a_service_failure_stops_the_run_and_is_not_saved(classic, team, tmp_path):  # noqa: F811
    systems = scripted_systems(classic, team)
    limit = http_error(openai.RateLimitError, 429, "free-models-per-day")
    systems["classic"] = classic([limit] * 20)
    assert "RateLimit" in compare.run(systems, tmp_path / "results", ["q001"])
    assert ("q001", "classic") not in compare.answers(tmp_path / "results")


def test_only_final_service_failures_count():
    def llm(ok, attempt, error="", agent="sql"):
        return {"kind": "llm", "agent": agent, "ok": ok, "attempt": attempt, "error": error}

    limited = "RateLimitError: slow down"
    assert compare.service_failure([llm(False, 1, limited), llm(True, 2)]) is None
    assert compare.service_failure([llm(False, 1, limited), llm(False, 2, limited)])
    assert compare.service_failure([llm(False, 1, "OpenAIModelNotFoundError: 404")])
    # The model answered badly: this is a result, not an outage.
    assert compare.service_failure([llm(False, 2, "ValueError: empty answer")]) is None
