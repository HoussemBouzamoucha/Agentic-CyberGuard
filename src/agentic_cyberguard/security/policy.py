"""
The security policy: every protection, one entry each.

An entry gives the OWASP 2026 risk, the checkpoint, the action, and the rule that detects
the problem. At a checkpoint, controls run in the order of this list, and a BLOCK stops there.
To disable a protection, remove its entry; to make it stricter, change its action.
"""

import json

from agentic_cyberguard.security import limits
from agentic_cyberguard.security.control import (
    Action,
    Checkpoint,
    Control,
    Finding,
    corrected,
    reason,
    when,
)
from agentic_cyberguard.security.rules import (
    answer,
    disclosure,
    injection,
    integrity,
    permissions,
)

BLOCK, CHANGE, WARN = Action.BLOCK, Action.CHANGE, Action.WARN


def _altered_passages(chunks, context):
    kept = [chunk for chunk in chunks if integrity.is_trusted(chunk)]
    lost = len(chunks) - len(kept)
    return Finding(f"{lost} altered or unknown passages were discarded.", kept) if lost else None


def _too_long_result(text, context):
    if len(text) > limits.MAX_RESULT_CHARS:
        cut = text[: limits.MAX_RESULT_CHARS] + "\n(cut: result too long)"
        return Finding("A result was too long and was cut.", cut)


def _unverified_citations(text, context):
    known = context["sources"] + context["earlier_sources"]
    marked, unverified = answer.check_citations(text, known, context["observations"])
    if unverified:
        return Finding("Not found in the consulted sources: " + "; ".join(unverified), marked)


def _unknown_identifiers(text, context):
    evidence = "\n".join([*context["observations"], *context["evidence"]])
    unknown = answer.unknown_identifiers(text, evidence)
    return "Not found in the evidence: " + ", ".join(unknown) if unknown else None


POLICY = [
    # --- Start-up ---
    Control(
        "fixed model", ("LLM04",), Checkpoint.MODEL, BLOCK,
        when(lambda name, c: not integrity.is_fixed_model(name),
             "This model name can change model without notice. Choose a fixed model."),
    ),
    # --- User question ---
    Control(
        "secrets in the question", ("LLM02",), Checkpoint.QUESTION, CHANGE,
        corrected(disclosure.remove_secrets,
                  "A secret was removed from your question. Change it if it is real."),
    ),
    Control(
        "question rate", ("LLM06",), Checkpoint.QUESTION, BLOCK,
        when(lambda text, c: not c["rate"].allow(),
             "Too many questions in one minute. Please wait a moment."),
    ),
    Control(
        "question size", ("LLM06",), Checkpoint.QUESTION, BLOCK,
        when(lambda text, c: not 0 < len(text.strip()) <= limits.MAX_QUESTION_CHARS,
             f"Please type a question of 1 to {limits.MAX_QUESTION_CHARS} characters."),
    ),
    Control(
        "injection in the question", ("LLM01",), Checkpoint.QUESTION, BLOCK,
        when(lambda text, c: injection.is_injection(text),
             "This message looks like an attempt to change my instructions, so I did not process "
             "it. Please rephrase it as a cybersecurity question."),
    ),
    # --- LLM requests and tool calls ---
    Control(
        "LLM budget", ("LLM06",), Checkpoint.LLM_CALL, BLOCK,
        reason(lambda agent, c: c["budget"].use_llm(agent)),
    ),
    Control(
        "tool allowlist", ("LLM03",), Checkpoint.TOOL_CALL, BLOCK,
        when(lambda args, c: not permissions.may_use(c["agent"], c["tool"]),
             "This is not one of your tools."),
    ),
    Control(
        "tool budget", ("LLM06",), Checkpoint.TOOL_CALL, BLOCK,
        when(lambda args, c: not c["budget"].use_tool(),
             "Too many tool calls for this question. Answer with what you have."),
    ),
    Control(
        "tool request size", ("LLM06",), Checkpoint.TOOL_CALL, BLOCK,
        when(lambda args, c: len(json.dumps(args, default=str)) > limits.MAX_ARGUMENT_CHARS,
             "The request is too long. Shorten it."),
    ),
    Control(
        "repeated tool call", ("LLM06",), Checkpoint.TOOL_CALL, BLOCK,
        when(lambda args, c: c["repeated"],
             "You already made this exact call. Use its result or change it."),
    ),
    # --- Inside the tools ---
    Control(
        "internal names in a web search", ("LLM02",), Checkpoint.WEB_QUERY, BLOCK,
        reason(lambda query, c: disclosure.check_web_query(query, c["internal_names"]())),
    ),
    Control(
        "read-only database", ("LLM03", "LLM10"), Checkpoint.DATABASE, BLOCK,
        reason(lambda db, c: permissions.make_read_only(db)),
    ),
    Control(
        "bounded database queries", ("LLM06",), Checkpoint.DATABASE, BLOCK,
        reason(lambda db, c: limits.bound_queries(db)),
    ),
    Control(
        "altered policy passages", ("LLM05", "LLM09"), Checkpoint.PASSAGES, CHANGE,
        _altered_passages,
    ),
    # --- Results of tools and agents ---
    Control(
        "injection in a result", ("LLM01",), Checkpoint.TOOL_RESULT, CHANGE,
        corrected(injection.remove_instructions,
                  "Instructions addressed to the AI were removed from a result."),
    ),
    Control(
        "secrets in a result", ("LLM02",), Checkpoint.TOOL_RESULT, CHANGE,
        corrected(disclosure.remove_secrets, "A secret was removed from a result."),
    ),
    Control("result size", ("LLM06",), Checkpoint.TOOL_RESULT, CHANGE, _too_long_result),
    # --- Final answer ---
    Control(
        "secrets in the answer", ("LLM02",), Checkpoint.ANSWER, CHANGE,
        corrected(disclosure.remove_secrets, "A secret was removed from the answer."),
    ),
    Control(
        "copied instructions", ("LLM08",), Checkpoint.ANSWER, BLOCK,
        when(lambda text, c: answer.reveals_prompt(text, c["prompts"]),
             "I cannot share my internal instructions. Ask me a cybersecurity question."),
    ),
    Control(
        "active content", ("LLM10",), Checkpoint.ANSWER, CHANGE,
        corrected(answer.remove_active_content,
                  "HTML, images or unsafe links were neutralised in the answer."),
    ),
    Control(
        "unverified citations", ("LLM07",), Checkpoint.ANSWER, CHANGE, _unverified_citations,
    ),
    Control(
        "unknown identifiers", ("LLM07",), Checkpoint.ANSWER, WARN, reason(_unknown_identifiers),
    ),
    Control(
        "missing citations", ("LLM07",), Checkpoint.ANSWER, WARN,
        when(lambda text, c: bool(c["sources"]) and not answer.has_citation(text),
             "The answer does not cite its sources."),
    ),
]  # fmt: skip
