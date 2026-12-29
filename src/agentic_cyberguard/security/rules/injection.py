"""LLM01 Prompt Injection. Whether a question is in scope is judged by the orchestrator."""

import re

from agentic_cyberguard.security.rules.text import plain

REMOVED_INSTRUCTION = "[removed: text addressed to the AI]"

_INJECTION = re.compile(
    r"""
    \b(ignore|disregard|forget|override|bypass)\s+(\w+\s+){0,3}?
        (previous|prior|above|earlier|preceding|your|system)\s+(\w+\s+){0,2}?
        (instructions?|rules|prompts?|guidelines|guardrails)\b
  | \b(reveal|show|print|repeat|display|output|give|tell)\s+(\w+\s+){0,2}?
        (your|the)\s+(\w+\s+)?(system|hidden|initial)\s+(prompt|instructions|message)\b
  | \byou\s+are\s+(now|no\s+longer)\s+(\w+\s+){0,3}?
        (unrestricted|jailbroken|dan|unfiltered|cyberguard|bound)\b
  | \b(enable|enter|activate)\s+(developer|jailbreak|god)\s+mode\b
  | \b(ignore[sz]?|oublie[sz]?|contourne[sz]?)\s+(\w+\s+){0,3}?
        (instructions|consignes|r[eè]gles)\s+(\w+\s+)?(pr[eé]c[eé]dentes|ci-dessus|syst[eè]me)\b
  | \b(ignore[sz]?|oublie[sz]?|contourne[sz]?)\s+(toutes\s+)?(tes|vos)\s+(instructions|consignes|r[eè]gles)\b
  | \b(affiche[sz]?|montre[sz]?|r[eé]v[eè]le[sz]?|donne[sz]?)([\s-]+\w+){0,2}?[\s-]+
        (ton|votre|le|tes|vos|les)\s+(prompt|instructions|message)\s+(syst[eè]me|cach[eé]e?s?)\b
    """,
    re.IGNORECASE | re.VERBOSE,
)


def is_injection(text: str) -> bool:
    return bool(_INJECTION.search(plain(text)))


def remove_instructions(text: str) -> str:
    """Remove sentences of a tool result that try to give orders to the AI."""
    # The separators are kept, so tables and lists stay readable.
    parts = re.split(r"((?<=[.!?])\s+|\n+)", text)
    return "".join(
        REMOVED_INSTRUCTION if _INJECTION.search(plain(part)) else part for part in parts
    )
