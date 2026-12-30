"""
The harness around every agent: retries, error handling and tracing. It calls the
guardrails before every LLM request and around every tool call.

A Run covers one user question. The Harness middleware is attached to each
agent and records every LLM request and tool call in the current Run.
"""

import json
import threading
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable

import openai
from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, SystemMessage, ToolMessage

from agentic_cyberguard.config import HISTORY_TURNS, TRACES_DIR
from agentic_cyberguard.security import guardrails, limits

RETRY_SECONDS = 6  # free models ask for about 5 when overloaded

ANSWER_NOW = (
    "\n\nThis is your last step: no more tool calls. Answer from what you already have, "
    "and say clearly what is missing."
)


class AgentError(RuntimeError):
    """An agent could not finish. The message is safe to show to the user."""


@dataclass
class Run:
    question: str
    folder: Path = TRACES_DIR
    id: str = field(default_factory=lambda: time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6])
    events: list[dict[str, Any]] = field(default_factory=list)
    budget: limits.Budget = field(default_factory=limits.Budget)
    input_tokens: int = 0
    output_tokens: int = 0
    on_event: Callable[[dict[str, Any]], None] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def seconds(self) -> float:
        return self.budget.seconds

    def record(self, agent: str, kind: str, **details: Any) -> None:
        event = {
            "at": self.seconds,
            "agent": agent,
            "kind": kind,
            **guardrails.without_secrets(details),
        }
        with self._lock:
            self.events.append(event)
            self.input_tokens += details.get("input_tokens", 0)
            self.output_tokens += details.get("output_tokens", 0)
            # Written at once, so the trace survives a crash.
            self.folder.mkdir(parents=True, exist_ok=True)
            with (self.folder / f"{self.id}.jsonl").open("a", encoding="utf-8") as file:
                file.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
            if self.on_event:
                self.on_event(event)


_current: ContextVar[Run] = ContextVar("run")


def current_run() -> Run:
    return _current.get()


@contextmanager
def start_run(
    question: str,
    folder: Path = TRACES_DIR,
    on_event: Callable[[dict[str, Any]], None] | None = None,
):
    run = Run(question, folder, on_event=on_event)
    token = _current.set(run)
    reporting = guardrails.reporter.set(run.record)
    run.record("user", "question", text=question)
    try:
        yield run
    finally:
        guardrails.reporter.reset(reporting)
        _current.reset(token)


def recent_turns(messages: list[AnyMessage], turns: int) -> list[AnyMessage]:
    """Keep the current question and the last `turns` ones before it."""
    starts = [i for i, message in enumerate(messages) if isinstance(message, HumanMessage)]
    return messages[starts[-(turns + 1)] :] if len(starts) > turns + 1 else messages


def _this_turn(messages: list[AnyMessage]) -> list[AnyMessage]:
    return recent_turns(messages, 0)


def _explain(error: Exception) -> tuple[str, bool]:
    """(message for the user, whether a retry can help)."""
    if isinstance(error, openai.AuthenticationError):
        return "The API key of this agent was rejected.", False
    if isinstance(error, openai.RateLimitError):
        if "per-day" in str(error):
            return "The daily request limit of this agent's API key is reached.", False
        return "The model is rate-limited. Try again in a minute.", True
    if isinstance(error, (TimeoutError, openai.APITimeoutError, openai.APIConnectionError)):
        return "The model service did not answer in time.", True
    if isinstance(error, openai.InternalServerError):
        return "The model service is unavailable.", True
    if isinstance(error, openai.NotFoundError):  # also when its only provider is down
        return "The model is not available at the moment. Try again later.", False
    if isinstance(error, openai.APIStatusError):
        return f"The model service refused the request (HTTP {error.status_code}).", False
    # OpenRouter can answer HTTP 200 with an error or no message in the body.
    if isinstance(error, (ValueError, TypeError, KeyError)):
        return "The model service returned an unusable answer.", True
    raise error


def _within_time(function, argument):
    """
    Call function(argument), but give up after MAX_LLM_SECONDS. The HTTP timeout is not
    enough: it restarts each time the service sends a sign of life.
    """
    outcome: dict[str, Any] = {}

    def work():
        try:
            outcome["result"] = function(argument)
        except Exception as error:
            outcome["error"] = error

    # copy_context: the call must still belong to the current run.
    thread = threading.Thread(target=copy_context().run, args=(work,), daemon=True)
    thread.start()
    thread.join(limits.MAX_LLM_SECONDS)
    if thread.is_alive():
        raise TimeoutError(f"no answer after {limits.MAX_LLM_SECONDS} seconds")
    if "error" in outcome:
        raise outcome["error"]
    return outcome["result"]


class Harness(AgentMiddleware):
    def __init__(self, agent: str):
        super().__init__()
        self.agent = agent
        self.max_calls = limits.MAX_AGENT_LLM_CALLS[agent]

    @property
    def name(self) -> str:
        return f"harness_{self.agent}"

    # --- LLM requests ---

    def wrap_model_call(self, request, handler):
        messages = recent_turns(request.messages, HISTORY_TURNS)
        done = sum(isinstance(message, AIMessage) for message in _this_turn(messages))
        last = done >= self.max_calls - 1
        request = request.override(messages=messages)
        if last:
            prompt = (request.system_prompt or "") + ANSWER_NOW
            request = request.override(system_message=SystemMessage(prompt), tools=[])

        response = self._call(request, handler, last)
        if last:
            for message in response.result:
                message.tool_calls = []
        return response

    def _call(self, request, handler, last: bool):
        run = current_run()
        for attempt in range(1, limits.MAX_LLM_ATTEMPTS + 1):
            refused = guardrails.check_llm_call(self.agent, run.budget).blocked
            if refused:
                raise AgentError(refused)
            started = time.perf_counter()
            try:
                response = _within_time(handler, request)
                message = response.result[0]
                if not message.text.strip() and (last or not message.tool_calls):
                    ended = message.response_metadata.get("finish_reason")
                    raise ValueError(f"empty answer (finish reason: {ended})")
            except Exception as error:
                reason, can_retry = _explain(error)
                run.record(
                    self.agent,
                    "llm",
                    ok=False,
                    attempt=attempt,
                    seconds=round(time.perf_counter() - started, 3),
                    error=f"{type(error).__name__}: {str(error)[:500]}",
                )
                if not can_retry or attempt == limits.MAX_LLM_ATTEMPTS:
                    raise AgentError(reason) from error
                time.sleep(RETRY_SECONDS)
                continue
            usage = message.usage_metadata or {}
            run.record(
                self.agent,
                "llm",
                ok=True,
                attempt=attempt,
                seconds=round(time.perf_counter() - started, 3),
                model=message.response_metadata.get("model_name", ""),
                finish_reason=message.response_metadata.get("finish_reason", ""),
                input_tokens=usage.get("input_tokens", 0),
                output_tokens=usage.get("output_tokens", 0),
                text=message.text,
                tool_calls=[{"name": c["name"], "args": c["args"]} for c in message.tool_calls],
            )
            return response

    # --- Tool calls ---

    def wrap_tool_call(self, request, handler):
        call = request.tool_call
        started = time.perf_counter()
        refused = guardrails.check_tool_call(
            self.agent, call["name"], call["args"], current_run().budget, self._repeated(request)
        ).blocked
        if refused:
            message = self._error(call, refused)
        else:
            try:
                message = handler(request)
            except Exception as error:  # a bug in one tool must not end the whole run
                message = self._error(call, f"The tool failed ({type(error).__name__}).")
        checked = guardrails.check_tool_result(message.text, self.agent)
        content = f"ERROR: {checked.blocked}" if checked.blocked else checked.value
        if content != message.text:
            message.content = content

        result = message.artifact
        if result:  # what is kept and shown must be as clean as what the model reads
            result = replace(
                result,
                content=message.text,
                sources=guardrails.without_secrets(result.sources),
                data=None,
            )
            message.artifact = result
        current_run().record(
            self.agent,
            "tool",
            tool=call["name"],
            args=call["args"],
            ok=result.ok if result else message.status != "error",
            empty=bool(result and result.empty),
            seconds=round(time.perf_counter() - started, 3),
            observation=message.text,
            sources=result.sources if result else [],
        )
        return message

    @staticmethod
    def _error(call, reason: str) -> ToolMessage:
        return ToolMessage(
            f"ERROR: {reason}", tool_call_id=call["id"], name=call["name"], status="error"
        )

    @staticmethod
    def _repeated(request) -> bool:
        call = request.tool_call
        messages = _this_turn(request.state["messages"])
        finished = {
            message.tool_call_id for message in messages if isinstance(message, ToolMessage)
        }
        return any(
            earlier["id"] in finished
            and (earlier["name"], earlier["args"]) == (call["name"], call["args"])
            for message in messages
            if isinstance(message, AIMessage)
            for earlier in message.tool_calls
        )
