"""
Reflection: compare a draft answer with the raw evidence before the user sees it.

The reviewer reads what the tools returned, not what the agents reported, so it can also
catch an agent that misread its own source. This module prepares its input and reads its
verdict; the workflow in agents.py decides what happens next.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any

from agentic_cyberguard.security import limits


@dataclass
class Review:
    ok: bool
    problems: list[str] = field(default_factory=list)
    search_needed: bool = False  # the correction needs evidence that no tool returned yet


def build_evidence(
    events: list[dict[str, Any]], source_tools: set[str], cited: list[dict[str, Any]] = ()
) -> str:
    """
    The results of the source tools for this question, without repeated passages.
    When they are too long, what the answer does not cite is cut first.
    """
    marks = [s["url"] if s["type"] == "web" else f"{s['source']}, page {s['page']}\n"
             for s in cited if s["type"] != "sql"]  # fmt: skip
    ranked: list[tuple[int, str]] = []
    seen: set[str] = set()
    for event in events:
        if event.get("tool") not in source_tools or not event["ok"]:
            continue
        searched = event["tool"] in ("search_policies", "search_web")
        for block in re.split(r"\n\n(?=\[\d+\] )", event["observation"]):
            content = re.sub(r"^\[\d+\] | \(similarity [\d.]+\)", "", block)
            if content in seen:
                continue
            seen.add(content)
            rank = 0 if not searched else 1 if any(mark in content for mark in marks) else 2
            args = json.dumps(event["args"], ensure_ascii=False)
            ranked.append((rank, f"### {event['tool']} {args}\n{content}"))
    evidence = "\n\n".join(text for _, text in sorted(ranked, key=lambda item: item[0]))
    if len(evidence) > limits.MAX_EVIDENCE_CHARS:
        evidence = evidence[: limits.MAX_EVIDENCE_CHARS] + "\n(EVIDENCE CUT HERE)"
    return evidence


def review_request(question: str, earlier: str, evidence: str, answer: str) -> str:
    context = f"<earlier_answers>\n{earlier}\n</earlier_answers>\n\n" if earlier else ""
    return (
        f"<question>\n{question}\n</question>\n\n{context}"
        f"<evidence>\n{evidence}\n</evidence>\n\n<answer>\n{answer}\n</answer>"
    )


def correction_request(review_input: str, problems: list[str]) -> str:
    listed = "\n".join(f"- {problem}" for problem in problems)
    return f"{review_input}\n\n<problems>\n{listed}\n</problems>"


def parse_review(text: str) -> Review | None:
    """The reviewer's verdict, or None when it is unusable."""
    match = re.search(r"\{.*\}", text, re.DOTALL)
    try:
        verdict = json.loads(match[0]) if match else None
    except json.JSONDecodeError:
        return None
    if not isinstance(verdict, dict) or not isinstance(verdict.get("ok"), bool):
        return None
    problems = [str(problem) for problem in verdict.get("problems") or []]
    if not verdict["ok"] and not problems:
        return None  # "wrong" without a reason cannot be corrected
    if verdict["ok"]:
        return Review(True)
    return Review(False, problems, verdict.get("search_needed") is True)
