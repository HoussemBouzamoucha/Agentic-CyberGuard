"""Ask the agents in the terminal:  python scripts/ask.py [--single] ["one question"]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentic_cyberguard.agents import CyberGuard  # noqa: E402


def show(answer) -> None:
    print(f"\n{answer.text}\n")
    for warning in answer.warnings:
        print(f"  ! {warning}")
    for source in answer.sources:
        print("  -", " ".join(" | ".join(map(str, source.values())).split()))
    print("\nSteps:")
    for event in answer.events:
        if event["kind"] == "tool":
            mark = "ok" if event["ok"] else "FAILED"
            print(f"  {event['agent']} -> {event['tool']} {event['args']} ({mark}, {event['seconds']}s)")
    print(
        f"\nReview: {answer.review}. {answer.seconds}s, {answer.llm_calls} LLM requests, "
        f"{answer.input_tokens} + {answer.output_tokens} tokens, trace {answer.run_id}\n"
    )


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    words = [word for word in sys.argv[1:] if word != "--single"]
    guard = CyberGuard(architecture="single" if "--single" in sys.argv else "multi")
    if words:
        show(guard.ask(" ".join(words)))
    else:
        while (question := input("Question (empty to quit): ").strip()):
            show(guard.ask(question))
