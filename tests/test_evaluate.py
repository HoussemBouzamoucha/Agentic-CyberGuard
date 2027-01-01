"""The functional test script, without any model."""

import json
import re

import evaluate
import httpx
import pytest
from evaluate import CASES, check, run_case, unavailable

from agentic_cyberguard.agents import SOURCE_TOOLS, Answer

TURN = {"ask": "?", "tools": ["query_database"], "must": ["s\\.keller"], "must_not": ["guess"]}


def answer(text="It is s.keller.", tools=("query_database",), ok=True):
    events = [{"kind": "tool", "agent": "x", "tool": name, "ok": True} for name in tools]
    return Answer(text, ok, events=events)


def test_a_good_answer_has_no_problem():
    assert check(TURN, answer()) == []


@pytest.mark.parametrize(
    ("bad", "expected"),
    [
        (answer(tools=()), "source not used"),
        (answer(tools=("query_database", "search_web")), "unneeded source"),
        (answer("Nobody."), "missing in the answer"),
        (answer("A guess: s.keller"), "should not be in the answer"),
        (answer("I could not answer.", ok=False), "not answered"),
    ],
)
def test_each_defect_is_reported(bad, expected):
    problems = check(TURN, bad)
    assert len(problems) == 1 and expected in problems[0]


def test_typographic_hyphens_and_spaces_are_accepted():
    turn = TURN | {"must": ["2026-08-31", "p\\. 3"], "must_not": ["INC-010"]}
    assert check(turn, answer("2026\u201108\u201131, p.\u202f3")) == []
    assert len(check(turn, answer("2026-08-31, p. 3, INC\u2011010"))) == 1


def test_the_turns_of_a_case_share_a_conversation():
    asked = []

    class Guard:
        def ask(self, question, conversation):
            asked.append((question, conversation))
            return answer()

    result = run_case(Guard(), {"id": "c", "covers": "", "turns": [TURN, TURN]})
    assert result["passed"] and asked == [("?", "c")] * 2


def test_the_cases_are_valid():
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    assert len({case["id"] for case in cases}) == len(cases)
    for turn in (turn for case in cases for turn in case["turns"]):
        assert set(turn["tools"]) | set(turn.get("may_use", [])) <= SOURCE_TOOLS
        for pattern in turn.get("must", []) + turn.get("must_not", []):
            re.compile(pattern)


@pytest.mark.parametrize(
    ("statuses", "expected"), [([0], None), ([-5, 0], None), ([-5], "No provider"), ([], "No provider")]
)
def test_no_request_is_spent_on_a_model_that_is_down(monkeypatch, statuses, expected):
    def get(url, timeout):
        data = {"data": {"endpoints": [{"status": status} for status in statuses]}}
        return httpx.Response(200, json=data, request=httpx.Request("GET", url))

    monkeypatch.setattr(evaluate.httpx, "get", get)
    reason = unavailable()
    assert reason is None if expected is None else expected in reason
