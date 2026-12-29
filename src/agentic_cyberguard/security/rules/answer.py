"""LLM07 Misinformation, LLM08 Hidden Context Exposure and LLM10 Improper Output Handling."""

import re
import unicodedata
from typing import Any, Iterable

from agentic_cyberguard.security.rules.text import words_of

NOT_VERIFIED = "(source not verified)"

HIDDEN_CONTEXT_WORDS = 9  # this many words in a row copied from a prompt is a leak

_PDF_CITATION = re.compile(r"([\w-]+\.pdf)(?:\s*,?\s*(?:p\.|pp\.|pages?)\s*(\d+))?", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s\[\]()<>\"'|]+")


def remove_active_content(text: str) -> str:
    """
    Make an answer safe to display: no HTML, no image (loading one can send data out),
    no link other than http(s), no terminal control code.
    """
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    text = "".join(c for c in text if c in "\n\t" or unicodedata.category(c) != "Cc")
    text = re.sub(r"<(?=[a-zA-Z/!?])(?!https?://)", "&lt;", text)
    text = re.sub(r"!+(?=\[)", "", text)
    return re.sub(r"\]\(\s*(?!https?://)[^)]*\)", "]", text)


def reveals_prompt(answer: str, prompts: Iterable[str]) -> bool:
    """Whether the answer copies a passage of the agents' instructions."""
    words = words_of(answer)
    for prompt in prompts:
        tokens = words_of(prompt).split()
        for start in range(len(tokens) - HIDDEN_CONTEXT_WORDS + 1):
            if f" {' '.join(tokens[start : start + HIDDEN_CONTEXT_WORDS])} " in words:
                return True
    return False


def check_citations(
    answer: str, sources: list[dict[str, Any]], observations: Iterable[str] = ()
) -> tuple[str, list[str]]:
    """
    Mark citations of documents, pages or URLs that no tool returned.
    observations: raw tool results; a URL quoted in a policy is legitimate.
    Returns the marked answer and the list of unverified citations.
    """
    pages = {
        (source["source"].split("/")[-1].lower(), source["page"])
        for source in sources
        if source["type"] == "document"
    }
    files = {file for file, _ in pages}
    urls = {source["url"].rstrip("/") for source in sources if source["type"] == "web"}
    for text in observations:
        urls |= {url.rstrip(".,;:/") for url in _URL.findall(text)}
    unverified: list[str] = []

    def mark(citation: str) -> str:
        if citation not in unverified:
            unverified.append(citation)
        return f"{citation} {NOT_VERIFIED}"

    def pdf(match: re.Match) -> str:
        file, page = match[1].lower(), match[2]
        known = (file, int(page)) in pages if page else file in files
        return match[0] if known else mark(match[0])

    def url(match: re.Match) -> str:
        link = match[0].rstrip(".,;:")
        if link.rstrip("/") in urls:
            return match[0]
        return mark(link) + match[0][len(link) :]

    # PDF names inside a URL belong to the URL, so the two are checked separately.
    pieces, end = [], 0
    for match in _URL.finditer(answer):
        pieces += [_PDF_CITATION.sub(pdf, answer[end : match.start()]), url(match)]
        end = match.end()
    pieces.append(_PDF_CITATION.sub(pdf, answer[end:]))
    return "".join(pieces), unverified


def cited_sources(answer: str, sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    The sources to show: cited passages and URLs, and every SQL query (cited by table only).
    When the answer cites nothing, all of them are returned.
    """
    if not has_citation(answer):
        return sources
    passages = {(file.lower(), page) for file, page in _PDF_CITATION.findall(answer)}
    urls = {url.rstrip(".,;:/") for url in _URL.findall(answer)}

    def cited(source: dict[str, Any]) -> bool:
        if source["type"] == "document":
            file = source["source"].split("/")[-1].lower()
            return (file, str(source["page"])) in passages or (file, "") in passages
        return source["type"] == "sql" or source["url"].rstrip("/") in urls

    return [source for source in sources if cited(source)]


def unknown_identifiers(answer: str, evidence: str) -> list[str]:
    """CVE and incident numbers of the answer that appear nowhere in the evidence."""
    found = re.findall(r"\b(?:CVE-\d{4}-\d{4,}|INC-\d{3,})\b", answer.upper())
    return [name for name in dict.fromkeys(found) if name not in evidence.upper()]


def has_citation(answer: str) -> bool:
    return bool(_PDF_CITATION.search(answer) or _URL.search(answer) or "[SQL" in answer)
