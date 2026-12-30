"""
The classic RAG of the previous project, as the "before" of the comparison.

Same steps, prompt and relevance limit as CyberGuard RAG: one search, then one LLM request.
Only the LLM changes: it is the one of the agents, called through the same harness, so that
retries, times and tokens are counted in the same way. The previous project rewrites the
questions that are not in English or that follow another one; the comparison has none.
"""

import re
from pathlib import Path
from typing import Callable

from langchain.agents import create_agent
from langchain_core.language_models import BaseChatModel

from agentic_cyberguard.agents import Answer
from agentic_cyberguard.config import MIN_RELEVANCE, TRACES_DIR
from agentic_cyberguard.harness import AgentError, Harness, start_run
from agentic_cyberguard.llm import make_llm
from agentic_cyberguard.tools import documents

NOT_FOUND_MARKER = "[NOT_FOUND]"
INSUFFICIENT = "The policy documents do not contain enough information to answer this question."

# Copied from generation/prompt.py of CyberGuard RAG.
SYSTEM_PROMPT = f"""You are CyberGuard, an assistant that answers questions about a company's \
cybersecurity policies.

Rules:
1. Answer ONLY from the numbered sources provided with the question. Do not use outside \
knowledge, and do not guess.
2. Cite the sources you use with their numbers in plain square brackets, e.g. [1] or [2][4], \
right after the statement they support. Use only this citation format.
3. If the sources do not contain the information needed to answer, reply with \
{NOT_FOUND_MARKER} followed by one sentence saying what is missing. Do not answer partially \
from general knowledge.
4. Be concise and precise: quote exact values (durations, numbers, roles) from the sources. \
Use a short list when the answer has several items.
5. Answer in the language of the question."""


def format_sources(chunks: list[dict]) -> str:
    blocks = []
    for number, chunk in enumerate(chunks, 1):
        label = f"[{number}] {chunk['source']}, page {chunk['page']}"
        if chunk.get("chunk_type") == "toc":
            label += " (table of contents)"
        blocks.append(f"{label}\n{chunk['text'].strip()}")
    return "\n\n".join(blocks)


class ClassicRAG:
    def __init__(
        self,
        llm_for: Callable[[str], BaseChatModel] = make_llm,
        traces_dir: Path = TRACES_DIR,
    ):
        self.traces_dir = traces_dir
        self.generator = create_agent(
            llm_for("classic"),
            [],
            system_prompt=SYSTEM_PROMPT,
            middleware=[Harness("classic")],
            name="classic",
        )

    def ask(self, question: str) -> Answer:
        with start_run(question, self.traces_dir) as run:
            request = {"query": question, "k": documents.PASSAGES}
            response = documents.client.post("/retrieve", json=request)
            response.raise_for_status()
            chunks = response.json()["chunks"]
            evidence = format_sources(chunks)
            run.record("classic", "tool", tool="retrieve", ok=True, observation=evidence)

            ok = True
            if not chunks or chunks[0]["score"] < MIN_RELEVANCE:
                text = INSUFFICIENT
            else:
                prompt = f"Sources:\n\n{evidence}\n\nQuestion: {question.strip()}"
                try:
                    result = self.generator.invoke({"messages": [("user", prompt)]})
                    text = result["messages"][-1].text.strip()
                except AgentError as error:
                    text, ok = f"I could not answer: {error}", False
                if text.startswith(NOT_FOUND_MARKER):
                    text = f"{INSUFFICIENT} {text[len(NOT_FOUND_MARKER) :].strip()}".strip()
            sources = [
                {"type": "document", "source": c["source"], "page": c["page"]} for c in chunks
            ]
            cited = {int(number) for number in re.findall(r"\[(\d+)\]", text)}
            run.record("classic", "answer", ok=ok, text=text, sources=sources)
            return Answer(
                text=text,
                ok=ok,
                sources=[s for number, s in enumerate(sources, 1) if number in cited],
                consulted=sources,
                run_id=run.id,
                seconds=run.seconds,
                llm_calls=run.budget.llm_calls,
                input_tokens=run.input_tokens,
                output_tokens=run.output_tokens,
                events=run.events,
            )
