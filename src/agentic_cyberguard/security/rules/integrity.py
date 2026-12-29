"""LLM04 Supply Chain, LLM05 Data Poisoning and LLM09 Vector Weaknesses."""

import hashlib
import json
from functools import lru_cache

from agentic_cyberguard.config import TRUSTED_PASSAGES


def fingerprint(chunk: dict) -> str:
    content = json.dumps([chunk["source"], chunk.get("page"), chunk["text"]])
    return hashlib.sha256(content.encode()).hexdigest()


@lru_cache(maxsize=1)
def _trusted() -> frozenset[str]:
    return frozenset(json.loads(TRUSTED_PASSAGES.read_text(encoding="utf-8")))


def is_trusted(chunk: dict) -> bool:
    """Whether this passage is exactly one of those recorded from the original corpus."""
    return fingerprint(chunk) in _trusted()


def is_fixed_model(model: str) -> bool:
    """Whether this name always means the same model ("latest" aliases and routers do not)."""
    return not model.startswith(("~", "openrouter/"))
