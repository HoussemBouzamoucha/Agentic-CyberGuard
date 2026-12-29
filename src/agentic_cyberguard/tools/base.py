"""
The result every tool returns.

LangChain tools here use response_format="content_and_artifact": the LLM reads
`content`, while the harness keeps the ToolResult for tracing and citations.
Tools never raise on expected failures; they return ok=False with a message
the agent can act on.
"""

import functools
import time
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class ToolResult:
    ok: bool
    content: str
    sources: list[dict[str, Any]] = field(default_factory=list)
    data: Any = None
    empty: bool = False  # worked, but found nothing useful: worth reformulating
    seconds: float = 0.0


def failure(message: str) -> ToolResult:
    return ToolResult(ok=False, content=f"ERROR: {message}")


def tool_output(function: Callable[..., ToolResult]) -> Callable[..., tuple[str, ToolResult]]:
    """Time the call and return the (content, artifact) pair LangChain expects."""

    @functools.wraps(function)
    def wrapper(*args, **kwargs) -> tuple[str, ToolResult]:
        started = time.perf_counter()
        result = function(*args, **kwargs)
        result.seconds = round(time.perf_counter() - started, 3)
        return result.content, result

    return wrapper
