"""
Web interface of the agents:  streamlit run app.py

It only displays: questions go through CyberGuard.ask, so the guardrails, the limits and the
review apply here as they do in the terminal.
"""

import os
import re
import sys
import threading
import time
import uuid
from pathlib import Path

import httpx
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from agentic_cyberguard import agents, config  # noqa: E402
from agentic_cyberguard.security import limits  # noqa: E402

NAMES = {
    "user": "You",
    "orchestrator": "Orchestrator",
    "documents": "Document Agent",
    "sql": "SQL Agent",
    "web": "Web Agent",
    "tracer": "Incident Tracer",
    "single": "Single agent",
    "reflection": "Reviewer",
    "correction": "Correction",
    "guardrails": "Guardrails",
}
ACTIONS = {
    "ask_document_agent": "asks the Document Agent",
    "ask_sql_agent": "asks the SQL Agent",
    "ask_web_agent": "asks the Web Agent",
    "investigate_incident": "starts the Incident Tracer",
    "get_incident_record": "reads the incident record",
    "search_policies": "searches the policies",
    "query_database": "queries the database",
    "search_web": "searches the web",
    "lookup_cve": "looks up a CVE",
}
ARCHITECTURES = {"multi": "Team of agents", "single": "Single agent"}
REVIEWS = {
    "passed": "✅ Checked against the sources",
    "corrected": "✏️ Corrected after review",
    "failed": "⚠️ The review found problems",
    "skipped": "➖ Not reviewed",
}
EXAMPLES = {
    "📄 Policies": "How often must passwords be changed?",
    "🗄️ Database": "Which incidents are still open?",
    "🌐 Web": "Is CVE-2024-3400 actively exploited?",
    "🔗 Combined": "What is our policy on inactive accounts, and which active accounts break it?",
    "🔎 Investigation": "Investigate incident INC-012.",
}


class Job:
    """One question answered in a thread, so the page can show the steps meanwhile."""

    def __init__(self, guard: agents.CyberGuard, question: str, conversation: str):
        self.question = question
        self.events: list[dict] = []
        self.answer: agents.Answer | None = None
        self.error = ""
        self._thread = threading.Thread(target=self._work, args=(guard, conversation), daemon=True)
        self._thread.start()

    def _work(self, guard: agents.CyberGuard, conversation: str) -> None:
        try:
            self.answer = guard.ask(self.question, conversation, self.events.append)
        except Exception as error:  # shown on the page instead of being lost with the thread
            self.error = f"Unexpected error ({type(error).__name__})."

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    @property
    def shown_question(self) -> str:
        """The question as recorded in the trace, where secrets have been removed."""
        return self.events[0]["text"] if self.events else "…"


@st.cache_resource(show_spinner="Starting the agents...")
def load_guard(architecture: str) -> agents.CyberGuard:
    return agents.CyberGuard(architecture=architecture)


@st.cache_data(ttl=15, show_spinner=False)
def rag_is_up() -> bool:
    try:
        return httpx.get(f"{config.RAG_URL}/health", timeout=2).is_success
    except httpx.HTTPError:
        return False


# --- Text ---


def to_markdown(text: str) -> str:
    """Show the text as written: '$' is not a formula and '~217 days' is not struck through."""
    # A citation such as [https://nvd.nist.gov/...] becomes a short link, unless it is unverified.
    text = re.sub(
        r"\[(https?://([^/\]\s]+)[^\]\s]*)\](?!\(| \(source not verified)", r"[[\2]](\1)", text
    )
    parts = re.split(r"(```.*?```|`[^`\n]*`|\]\(https?://[^)\s]*\))", text, flags=re.DOTALL)
    return "".join(
        part if i % 2 else re.sub(r"(?<!\\)([$~])", r"\\\1", part) for i, part in enumerate(parts)
    )


def describe(event: dict) -> str:
    """One line for a step. Tool steps are recorded when they end."""
    name = NAMES.get(event["agent"], event["agent"])
    kind = event["kind"]
    if kind == "tool":
        result = "result received" if event["ok"] else "failed"
        return f"**{name}** {ACTIONS.get(event['tool'], event['tool'])}: {result}"
    if kind == "llm":
        if not event["ok"]:
            return f"**{name}**: the model failed to answer"
        calls = [call["name"] for call in event.get("tool_calls") or []]
        if calls:
            return f"**{name}** " + ", ".join(ACTIONS.get(c, c) for c in dict.fromkeys(calls)) + "…"
        return f"**{name}** has finished writing"
    if kind == "review":
        return f"**{name}** " + ("found no problem" if event["ok"] else "found problems")
    if kind in ("question", "answer"):
        return ""
    return f"**{name}**: {event.get('control', kind)}"


# --- Parts of the page ---


def show_sources(sources: list[dict]) -> None:
    if not sources:
        st.caption("No source was used.")
    for source in sources:
        if source["type"] == "document":
            st.markdown(f"📄 `{source['source']}`, page {source['page']}")
        elif source["type"] == "web":
            st.markdown("🌐 Web page")
            st.link_button(source["title"][:90] or source["url"], source["url"])
        else:
            st.markdown(f"🗄️ Database, {source['rows']} row(s), data as of {source['as_of']}")
            st.code(source["query"], language="sql", wrap_lines=True)


def show_steps(events: list[dict]) -> None:
    for event in events:
        line = describe(event)
        if not line:
            continue
        duration = f" · {event['seconds']:.1f} s" if "seconds" in event else ""
        st.markdown(f"`{event['at']:6.1f} s` {line}{duration}")
        if event["kind"] == "tool":
            with st.popover("Request and result"):
                st.json(event["args"])
                st.text(event["observation"])
        elif event["kind"] == "review":
            for problem in event["problems"]:
                st.markdown(f"- {to_markdown(problem)}")
        elif event.get("error"):
            st.caption(event["error"])


def show_answer(answer: agents.Answer) -> None:
    if answer.ok:
        st.markdown(to_markdown(answer.text))
    else:
        st.error(to_markdown(answer.text), icon="🚫")
    for warning in answer.warnings:
        st.warning(to_markdown(warning), icon="🛡️")
    tokens = answer.input_tokens + answer.output_tokens
    st.caption(
        f"{REVIEWS[answer.review]} · {answer.seconds:.0f} s · {answer.llm_calls} LLM requests · "
        f"{tokens:,} tokens"
    )
    if answer.sources:
        with st.expander(f"Sources ({len(answer.sources)})"):
            show_sources(answer.sources)
    with st.expander("Agent steps"):
        show_steps(answer.events)
        st.caption(f"Full trace: traces/{answer.run_id}.jsonl")


def follow(job: Job) -> None:
    """Show the steps of a running question. If the page reruns, it simply starts again here."""
    with st.status("The agents are working...", expanded=True) as status:
        shown = 0
        while job.running or shown < len(job.events):
            while shown < len(job.events):
                if line := describe(job.events[shown]):
                    st.markdown(line)
                shown += 1
            time.sleep(0.3)
        status.update(label="Done", state="complete")


def new_conversation() -> None:
    st.session_state.conversation = uuid.uuid4().hex
    st.session_state.history = []


def sidebar(busy: bool) -> None:
    with st.sidebar:
        st.button("New conversation", on_click=new_conversation, disabled=busy, width="stretch")
        st.radio(
            "Architecture",
            ARCHITECTURES,
            format_func=ARCHITECTURES.get,
            key="architecture",
            on_change=new_conversation,  # each architecture has its own memory
            disabled=busy,
        )
        st.subheader("Examples")
        for label, question in EXAMPLES.items():
            if st.button(label, help=question, disabled=busy, width="stretch"):
                st.session_state.asked = question
        st.subheader("Status")
        st.markdown(f"{'🟢' if rag_is_up() else '🔴'} Policy search service")
        st.markdown(f"{'🟢' if config.DB_PATH.exists() else '🔴'} Company database")
        if not rag_is_up():
            st.caption("Policy questions need the CyberGuard RAG service (see README).")
        st.caption(f"Model: {config.LLM_MODEL}")
        answers = [answer for _, answer in st.session_state.history]
        if answers:
            st.subheader("This conversation")
            left, right = st.columns(2)
            left.metric("LLM requests", sum(a.llm_calls for a in answers))
            right.metric("Tokens", f"{sum(a.input_tokens + a.output_tokens for a in answers):,}")
        st.caption(
            f"Limits per question: {limits.MAX_RUN_LLM_CALLS} LLM requests, "
            f"{limits.MAX_RUN_SECONDS // 60} minutes. Company data is invented, dated "
            f"{config.DATA_AS_OF}."
        )


# --- Page ---

st.set_page_config(page_title="AgenticCyberGuard", page_icon="🛡️", layout="wide")
if "history" not in st.session_state:
    new_conversation()
state = st.session_state

st.title("🛡️ AgenticCyberGuard")
st.caption("Answers from the security policies, the company database and the web.")

missing = sorted({name for name in config.API_KEY_NAMES.values() if not os.getenv(name)})
if missing:
    st.error(f"Missing from the .env file: {', '.join(missing)}. See .env.example.")
    st.stop()

job: Job | None = state.get("job")
sidebar(busy=job is not None)

for question, answer in state.history:
    with st.chat_message("user"):
        st.markdown(to_markdown(question))
    with st.chat_message("assistant"):
        show_answer(answer)

typed = st.chat_input(
    "Ask about policies, accounts, assets, incidents or threats",
    max_chars=limits.MAX_QUESTION_CHARS,
    disabled=job is not None,
)
asked = typed or state.pop("asked", None)
if asked and job is None:
    state.job = Job(load_guard(state.architecture), asked, state.conversation)
    st.rerun()

if error := state.pop("error", ""):
    st.error(error)

if job is not None:
    while not job.events and job.running:
        time.sleep(0.05)
    with st.chat_message("user"):
        st.markdown(to_markdown(job.shown_question))
    with st.chat_message("assistant"):
        follow(job)
    if job.answer:
        state.history.append((job.shown_question, job.answer))
    else:
        state.error = job.error
    del state.job
    st.rerun()
