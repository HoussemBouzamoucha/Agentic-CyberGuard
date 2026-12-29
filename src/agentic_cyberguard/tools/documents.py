"""Policy search, through the /retrieve endpoint of the CyberGuard RAG service."""

import httpx
from langchain_core.tools import tool

from agentic_cyberguard.config import MIN_RELEVANCE, RAG_URL
from agentic_cyberguard.security import guardrails
from agentic_cyberguard.tools.base import ToolResult, failure, tool_output

PASSAGES = 5  # the retrieval evaluation found 96% of the expected passages in the top 5

client = httpx.Client(base_url=RAG_URL, timeout=30)


@tool(response_format="content_and_artifact")
@tool_output
def search_policies(query: str) -> ToolResult:
    """Search the company's cybersecurity policy documents (access, passwords, backup,
    encryption, incident response, network, logging, patching, risk, third parties).

    Args:
        query: a standalone question in English. The search engine only understands English.
    """
    if not query.strip():
        return failure("The query is empty.")
    try:
        response = client.post("/retrieve", json={"query": query, "k": PASSAGES})
        response.raise_for_status()
        chunks = response.json()["chunks"]
    except httpx.HTTPStatusError as error:
        return failure(f"The policy search service returned HTTP {error.response.status_code}.")
    except httpx.HTTPError:
        return failure("The policy search service is unreachable. Do not guess the policy content.")

    if not chunks:
        return ToolResult(True, "No passage found.", empty=True)
    checked = guardrails.check_passages(chunks)
    chunks = checked.value
    if checked.blocked or not chunks:
        return failure(
            "Every passage found differs from the trusted policies, so none was used. The index "
            "may have been altered. Tell the user to contact the administrator."
        )

    passages = [
        f"[{n}] {c['source']}, page {c['page']} (similarity {c['score']:.2f})\n{c['text'].strip()}"
        for n, c in enumerate(chunks, 1)
    ]
    weak = chunks[0]["score"] < MIN_RELEVANCE
    note = "WEAK MATCH: the policies may not cover this. Rephrase, or say so.\n\n" if weak else ""
    note += "".join(f"({text})\n\n" for text in checked.notes)
    sources = [{"type": "document", "source": c["source"], "page": c["page"]} for c in chunks]
    return ToolResult(True, note + "\n\n".join(passages), sources, chunks, empty=weak)
