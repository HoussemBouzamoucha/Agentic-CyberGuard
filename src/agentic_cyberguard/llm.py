"""The chat model of each agent."""

import os

from langchain_core.language_models import BaseChatModel
from langchain_openai import ChatOpenAI

from agentic_cyberguard.config import API_KEY_NAMES, LLM_MODEL, OPENROUTER_URL
from agentic_cyberguard.security import guardrails, limits


def make_llm(agent: str) -> BaseChatModel:
    name = API_KEY_NAMES[agent]
    key = (os.getenv(name) or "").strip()
    if not key:
        raise RuntimeError(f"{name} is missing from .env (see .env.example).")
    refused = guardrails.check_model(LLM_MODEL).blocked
    if refused:
        raise RuntimeError(f"{LLM_MODEL}: {refused}")
    model = ChatOpenAI(
        model=LLM_MODEL,
        api_key=key,
        base_url=OPENROUTER_URL,
        temperature=0,
        timeout=60,
        max_retries=0,  # the harness retries, so that every request is counted
        extra_body={
            "reasoning": {"max_tokens": limits.MAX_REASONING_TOKENS},
            "max_tokens": limits.MAX_OUTPUT_TOKENS,
        },
    )
    # LangChain computes this on first use by reading the model's attributes, which fails if
    # another thread uses the same model at that moment. Computed here, it is never at risk.
    model._serialized  # noqa: B018
    return model
