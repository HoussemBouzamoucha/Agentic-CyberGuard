"""LLM06 Unbounded Consumption: every limit of the application."""

import sqlite3
import threading
import time
from collections import deque

# Questions
MAX_QUESTION_CHARS = 2000
MAX_QUESTIONS_PER_MINUTE = 10

# MCP server
MAX_MCP_CALLS_PER_MINUTE = 30

# One question, all agents together
MAX_RUN_LLM_CALLS = 18
RESERVED_LLM_CALLS = 1  # kept for the main agent, so it can always write an answer
MAX_RUN_TOOL_CALLS = 20
MAX_RUN_SECONDS = 420

# One call of an agent
MAX_AGENT_LLM_CALLS = {
    "orchestrator": 3,
    "documents": 3,
    "sql": 3,
    "web": 3,
    "tracer": 3,
    "single": 6,  # it does the steps that the other architecture spreads over several agents
    "reflection": 2,
    "correction": 2,
    "classic": 2,
    "judge": 2,
}
MAX_LLM_ATTEMPTS = 2
MAX_LLM_SECONDS = 75  # one LLM request, whatever the service sends in the meantime
MAX_OUTPUT_TOKENS = 4000
MAX_REASONING_TOKENS = 1200  # part of the output; without it, reasoning can use all of it

# One review of an answer
MAX_EVIDENCE_CHARS = 40_000

# One tool call
MAX_ARGUMENT_CHARS = 4_000
MAX_RESULT_CHARS = 14_000

# One SQL query
MAX_SQL_ROWS = 50
MAX_SQL_SECONDS = 3.0
MAX_SQL_VALUE_BYTES = 1_000_000


class QuestionRate:
    """Counts the questions of the last minute."""

    @property
    def maximum(self) -> int:
        return MAX_QUESTIONS_PER_MINUTE

    def __init__(self):
        self._recent: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = time.monotonic()
        with self._lock:
            while self._recent and now - self._recent[0] > 60:
                self._recent.popleft()
            if len(self._recent) >= self.maximum:
                return False
            self._recent.append(now)
            return True


class ToolRate(QuestionRate):
    """Counts the tool calls of the last minute. An MCP client has no question to count them by."""

    @property
    def maximum(self) -> int:
        return MAX_MCP_CALLS_PER_MINUTE

    def use_tool(self) -> bool:
        return self.allow()


class Budget:
    """What one question has used, all agents together."""

    def __init__(self):
        self.llm_calls = 0
        self.tool_calls = 0
        self._started = time.monotonic()
        self._lock = threading.Lock()

    @property
    def seconds(self) -> float:
        return round(time.monotonic() - self._started, 2)

    def use_llm(self, agent: str) -> str | None:
        """Count one LLM request, or say why it is refused."""
        main = agent in ("orchestrator", "single")  # it must always be able to write the answer
        with self._lock:
            if self.llm_calls >= MAX_RUN_LLM_CALLS - (0 if main else RESERVED_LLM_CALLS):
                return "The request budget for this question is used up."
            if not main and self.seconds > MAX_RUN_SECONDS:
                return "The time limit for this question is reached."
            self.llm_calls += 1
            return None

    def use_tool(self) -> bool:
        """Count one tool call. False when there are too many."""
        with self._lock:
            self.tool_calls += 1
            return self.tool_calls <= MAX_RUN_TOOL_CALLS


def bound_queries(db: sqlite3.Connection) -> None:
    """Limit the size of the values and the duration of the queries of this connection."""
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SQL_VALUE_BYTES)
    deadline = time.monotonic() + MAX_SQL_SECONDS
    db.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
