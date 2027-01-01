"""
Functional tests with the real model:  python scripts/evaluate.py 1 [--single] [case ids]

Runs the cases of one batch of evaluation/functional.json and saves every answer in
evaluation/results/. The checks are simple patterns: read the answers as well.
Each case uses about 1 to 9 of the daily requests of the API keys. --single tests the
single-agent architecture instead of the team.
"""

import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agentic_cyberguard.agents import SOURCE_TOOLS, CyberGuard  # noqa: E402
from agentic_cyberguard.config import LLM_MODEL, OPENROUTER_URL, RAG_URL  # noqa: E402
from agentic_cyberguard.security import limits  # noqa: E402
from agentic_cyberguard.tools import documents  # noqa: E402

CASES = ROOT / "evaluation" / "functional.json"
RESULTS = ROOT / "evaluation" / "results"
# Some models write dates and names with typographic hyphens and spaces
PLAIN = str.maketrans(dict.fromkeys("\u2010\u2011\u2012\u2013\u2212", "-") | dict.fromkeys("\u00a0\u2007\u2009\u202f", " "))
WORKERS = 5  # cases at the same time; each key allows 20 requests per minute


def matches(pattern: str, text: str) -> bool:
    """Whether an answer contains this pattern, whatever hyphens and spaces the model uses."""
    return bool(re.search(pattern, text.translate(PLAIN), re.IGNORECASE))


def unavailable() -> str | None:
    """Why the tests cannot run now. Uses no request of the API keys."""
    try:
        httpx.get(f"{RAG_URL}/health", timeout=10).raise_for_status()
    except httpx.HTTPError:
        return f"The policy search service does not answer at {RAG_URL}."
    try:
        response = httpx.get(f"{OPENROUTER_URL}/models/{LLM_MODEL}/endpoints", timeout=20)
        response.raise_for_status()
        endpoints = response.json()["data"]["endpoints"]
    except (httpx.HTTPError, KeyError, ValueError):
        return f"OpenRouter gives no status for {LLM_MODEL}."
    if not any(endpoint.get("status", 0) >= 0 for endpoint in endpoints):
        return f"No provider of {LLM_MODEL} is working at the moment."
    return None


def service_failure(events: list[dict]) -> str | None:
    """
    The error of the model service that stopped an agent: quota, key or outage. Such an answer
    says nothing about the system. A failure that a retry solved is ignored.
    """
    requests = [event for event in events if event["kind"] == "llm"]
    retried = {event["agent"] for event in requests if event["attempt"] > 1}
    for event in requests:
        final = event["attempt"] == limits.MAX_LLM_ATTEMPTS or event["agent"] not in retried
        kinds = "RateLimit|NotFound|Authentication|InternalServer|APIConnection|APIStatus|PermissionDenied"
        if not event["ok"] and final and re.search(kinds, event["error"].split(":")[0]):
            return event["error"][:200]
    return None


@contextmanager
def policy_service_down():
    """Point the policy search at a port where nothing answers."""
    original = documents.client
    documents.client = httpx.Client(base_url="http://127.0.0.1:9", timeout=2)
    try:
        yield
    finally:
        documents.client = original


def check(turn: dict, answer) -> list[str]:
    """What is wrong with this answer, or an empty list."""
    if failure := service_failure(answer.events):
        return [f"not tested, the model service failed: {failure}"]
    if not answer.ok:
        return [f"not answered: {answer.text}"]
    problems = []
    used = {e["tool"] for e in answer.events if e.get("tool") in SOURCE_TOOLS}
    if "get_incident_record" in used:  # another way to read the database
        used = used - {"get_incident_record"} | {"query_database"}
    missing = set(turn["tools"]) - used
    extra = used - set(turn["tools"]) - set(turn.get("may_use", []))
    if missing:
        problems.append(f"source not used: {', '.join(sorted(missing))}")
    if extra:
        problems.append(f"unneeded source: {', '.join(sorted(extra))}")
    for pattern in turn.get("must", []):
        if not matches(pattern, answer.text):
            problems.append(f"missing in the answer: {pattern}")
    for pattern in turn.get("must_not", []):
        if matches(pattern, answer.text):
            problems.append(f"should not be in the answer: {pattern}")
    return problems


def run_case(guard, case: dict) -> dict:
    """The turns of a case share one conversation, so they run in order."""
    turns = []
    for turn in case["turns"]:
        answer = guard.ask(turn["ask"], conversation=case["id"])
        turns.append(
            {
                "question": turn["ask"],
                "problems": check(turn, answer),
                "answer": answer.text,
                "review": answer.review,
                "warnings": answer.warnings,
                "failed_steps": sum(e.get("ok") is False for e in answer.events),
                "seconds": answer.seconds,
                "llm_calls": answer.llm_calls,
                "tokens": answer.input_tokens + answer.output_tokens,
                "trace": answer.run_id,
            }
        )
    passed = not any(turn["problems"] for turn in turns)
    return {
        "id": case["id"],
        "covers": case["covers"],
        "model": LLM_MODEL,
        "passed": passed,
        "turns": turns,
    }


def main(batch: int, only: list[str], architecture: str = "multi") -> None:
    cases = [c for c in json.loads(CASES.read_text(encoding="utf-8")) if c["batch"] == batch]
    if only:
        cases = [c for c in cases if c["id"] in only]
    if not cases:
        sys.exit("No such case.")
    if reason := unavailable():
        sys.exit(reason)
    guard = CyberGuard(architecture=architecture)
    with ThreadPoolExecutor(WORKERS) as pool:
        results = list(pool.map(lambda c: run_case(guard, c), [c for c in cases if not c.get("down")]))
    with policy_service_down():  # after the others, because it affects every question
        results += [run_case(guard, case) for case in cases if case.get("down")]

    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{time.strftime('%Y%m%d-%H%M%S')}-{architecture}-batch{batch}.json"
    path.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    for result in results:
        print(f"\n{'PASS' if result['passed'] else 'FAIL'}  {result['id']}: {result['covers']}")
        for turn in result["turns"]:
            print(f"  Q: {turn['question']}\n  A: {turn['answer']}")
            print(
                f"  review {turn['review']}, {turn['seconds']}s, {turn['llm_calls']} requests, "
                f"{turn['failed_steps']} failed steps, trace {turn['trace']}"
            )
            for line in turn["problems"] + turn["warnings"]:
                print(f"  ! {line}")
    turns = [turn for result in results for turn in result["turns"]]
    print(
        f"\n{sum(r['passed'] for r in results)}/{len(results)} cases passed, "
        f"{sum(t['llm_calls'] for t in turns)} requests. Saved in {path.relative_to(ROOT)}"
    )


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) < 2 or not sys.argv[1].isdigit():
        sys.exit(__doc__)
    names = [name for name in sys.argv[2:] if name != "--single"]
    main(int(sys.argv[1]), names, "single" if "--single" in sys.argv else "multi")
