"""
The guardrails: the only entrance to the security module.

Each function is a checkpoint. It applies the controls that policy.py lists for that
checkpoint and returns a Verdict: the value to continue with, or the reason to stop. The
caller only decides how to stop. Whatever a control does is written to the trace, and a
control that crashes blocks (fail closed).
"""

import sqlite3
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from agentic_cyberguard.security.control import Action, Checkpoint, Finding
from agentic_cyberguard.security.policy import POLICY
from agentic_cyberguard.security.rules.answer import cited_sources
from agentic_cyberguard.security.rules.disclosure import without_secrets

__all__ = ["cited_sources", "without_secrets"]  # also used to display and to trace

# Set by the harness: receives one event per control that acted.
reporter: ContextVar[Callable[..., None] | None] = ContextVar("reporter", default=None)


@dataclass
class Verdict:
    value: Any
    blocked: str | None = None  # why to stop, or None
    notes: list[str] = field(default_factory=list)  # what was changed or looks wrong


def _check(checkpoint: Checkpoint, value: Any, **context: Any) -> Verdict:
    verdict = Verdict(value)
    for control in POLICY:
        if control.checkpoint is not checkpoint:
            continue
        action = control.action
        try:
            finding = control.rule(verdict.value, context)
        except Exception as error:
            action = Action.BLOCK
            finding = Finding(f"Refused: {control.name} not checked ({type(error).__name__}).")
        if finding is None:
            continue
        report = reporter.get()
        if report:
            report(
                context.get("agent", "guardrails"),
                "guardrail",
                risk=", ".join(control.risks),
                control=control.name,
                action=action.value,
                text=finding.message,
            )
        if action is Action.BLOCK:
            verdict.blocked = finding.message
            return verdict
        verdict.notes.append(finding.message)
        if action is Action.CHANGE and finding.value is not None:
            verdict.value = finding.value
    return verdict


def check_model(name: str) -> Verdict:
    return _check(Checkpoint.MODEL, name)


def check_question(question: str, rate) -> Verdict:
    return _check(Checkpoint.QUESTION, question, rate=rate)


def check_llm_call(agent: str, budget) -> Verdict:
    return _check(Checkpoint.LLM_CALL, agent, agent=agent, budget=budget)


def check_tool_call(agent: str, tool: str, args: dict, budget, repeated: bool) -> Verdict:
    return _check(
        Checkpoint.TOOL_CALL, args, agent=agent, tool=tool, budget=budget, repeated=repeated
    )


def check_tool_result(text: str, agent: str = "guardrails") -> Verdict:
    return _check(Checkpoint.TOOL_RESULT, text, agent=agent)


def check_web_query(query: str, internal_names: Callable[[], list[str]]) -> Verdict:
    return _check(Checkpoint.WEB_QUERY, query, internal_names=internal_names)


def check_passages(chunks: list[dict]) -> Verdict:
    return _check(Checkpoint.PASSAGES, chunks)


def open_database(path: Path) -> sqlite3.Connection:
    """The only way the application opens the database."""
    db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    verdict = _check(Checkpoint.DATABASE, db)
    if verdict.blocked:
        db.close()
        raise sqlite3.OperationalError(verdict.blocked)
    return db


def check_answer(
    text: str,
    *,
    prompts: list[str],
    sources: list[dict[str, Any]],
    earlier_sources: list[dict[str, Any]],
    observations: list[str],
    evidence: list[str],
) -> Verdict:
    """
    sources: consulted for this question. earlier_sources: for the previous ones, which a
    follow-up may cite. observations: raw tool results. evidence: other texts whose
    identifiers may be repeated, such as the question.
    """
    return _check(
        Checkpoint.ANSWER,
        text,
        prompts=prompts,
        sources=sources,
        earlier_sources=earlier_sources,
        observations=observations,
        evidence=evidence,
    )
