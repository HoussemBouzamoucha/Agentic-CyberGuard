"""The vocabulary of the policy: a Control is one protection against an OWASP risk."""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Mapping


class Checkpoint(Enum):
    MODEL = "model name, at start-up"
    QUESTION = "user question"
    LLM_CALL = "before an LLM request"
    TOOL_CALL = "before a tool runs"
    WEB_QUERY = "before a web search leaves"
    DATABASE = "when the database is opened"
    PASSAGES = "policy passages received"
    TOOL_RESULT = "result of a tool or an agent"
    ANSWER = "final answer"


class Action(Enum):
    BLOCK = "block"  # stop here and explain why
    CHANGE = "change"  # continue with a corrected value
    WARN = "warn"  # continue, but report it


@dataclass(frozen=True)
class Finding:
    message: str
    value: Any = None  # the corrected value, for Action.CHANGE


Rule = Callable[[Any, Mapping[str, Any]], Finding | None]


@dataclass(frozen=True)
class Control:
    name: str
    risks: tuple[str, ...]
    checkpoint: Checkpoint
    action: Action
    rule: Rule


# Ways to write a rule from a simple function. `context` holds what the caller passed.


def when(condition: Callable[[Any, Mapping], bool], message: str) -> Rule:
    """A problem exists when the condition is true."""
    return lambda value, context: Finding(message) if condition(value, context) else None


def corrected(correct: Callable[[Any], Any], message: str) -> Rule:
    """A problem exists when correcting the value changes it."""

    def rule(value, context):
        new = correct(value)
        return Finding(message, new) if new != value else None

    return rule


def reason(explain: Callable[[Any, Mapping], str | None]) -> Rule:
    """A problem exists when the function returns an explanation."""

    def rule(value, context):
        message = explain(value, context)
        return Finding(message) if message else None

    return rule
