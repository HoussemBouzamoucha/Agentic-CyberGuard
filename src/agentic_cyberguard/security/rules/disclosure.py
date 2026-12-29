"""LLM02 Sensitive Information Disclosure."""

import re
from typing import Any, Iterable

from agentic_cyberguard.security.rules.text import words_of

REMOVED_SECRET = "[secret removed]"

_SECRETS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(
        r"\b(sk-[\w-]{16,}|gsk_\w{16,}|gh[pousr]_\w{20,}|AKIA[A-Z0-9]{16}|xox[abpr]-[\w-]{10,})"
    ),
]

# "password is Winter2026!" but not "password is required": the value needs a letter and a digit.
_PASSWORD = re.compile(
    r"\b(password|passwd|pwd|mot de passe|api key)(\s*(?:is|est|:|=)\s*)"
    r"(?=\S*\d)(?=\S*[A-Za-z])\S{6,}",
    re.IGNORECASE,
)


def remove_secrets(text: str) -> str:
    for pattern in _SECRETS:
        text = pattern.sub(REMOVED_SECRET, text)
    return _PASSWORD.sub(rf"\1\2{REMOVED_SECRET}", text)


def without_secrets(value: Any) -> Any:
    """The same value with the secrets removed from every text inside it."""
    if isinstance(value, str):
        return remove_secrets(value)
    if isinstance(value, dict):
        return {key: without_secrets(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [without_secrets(item) for item in value]
    return value


def check_web_query(query: str, internal_names: Iterable[str]) -> str | None:
    """Why this query must not leave the company, or None when it may."""
    words = words_of(query)
    if any(words_of(name) in words for name in internal_names):
        return (
            "Search blocked: the query contains the name of an employee, an account or a machine."
        )
    if re.search(r" inc \d+ ", words):
        return "Search blocked: the query contains an internal incident number."
    if remove_secrets(query) != query:
        return "Search blocked: the query contains a secret."
    return None
