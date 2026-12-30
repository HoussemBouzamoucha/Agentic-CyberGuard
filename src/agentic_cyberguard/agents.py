"""
The multi-agent system: an orchestrator, three source agents and the Incident Tracer,
inside a workflow that reviews every answer. CyberGuard(architecture="single") replaces the
team with one agent, to compare the two architectures.

    orchestrate -> review -> secure
                      \\-> correct -/     (only when the review finds a problem)

    guard = CyberGuard()
    answer = guard.ask("Which accounts break the inactivity policy?")
    print(answer.text, answer.sources)
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from langchain.agents import create_agent
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, AnyMessage, ToolMessage
from langchain_core.tools import BaseTool, tool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, MessagesState, StateGraph

from agentic_cyberguard import prompts
from agentic_cyberguard.config import HISTORY_TURNS, TRACES_DIR
from agentic_cyberguard.harness import AgentError, Harness, current_run, recent_turns, start_run
from agentic_cyberguard.llm import make_llm
from agentic_cyberguard.reflection import (
    Review,
    build_evidence,
    correction_request,
    parse_review,
    review_request,
)
from agentic_cyberguard.security import guardrails, limits
from agentic_cyberguard.tools import (
    get_incident_record,
    lookup_cve,
    query_database,
    search_policies,
    search_web,
)
from agentic_cyberguard.tools.base import ToolResult, failure, tool_output

ALL_PROMPTS = [
    prompts.ORCHESTRATOR,
    prompts.DOCUMENTS,
    prompts.SQL,
    prompts.WEB,
    prompts.TRACER,
    prompts.SINGLE,
    prompts.REFLECTION,
    prompts.CORRECTION,
]
# Tools that read a source, as opposed to delegating to another agent.
SOURCE_TOOLS = {
    tool.name
    for tool in (get_incident_record, lookup_cve, query_database, search_policies, search_web)
}

SOURCES = ("documents", "sql", "web")
RESTRICTED = "\n- In this session only these agents exist: {}. The other sources are not available."

MAX_PAST_SOURCES = 60


@dataclass
class Answer:
    text: str
    ok: bool
    sources: list[dict[str, Any]] = field(default_factory=list)  # those the answer cites
    consulted: list[dict[str, Any]] = field(default_factory=list)  # everything the tools returned
    run_id: str = ""
    seconds: float = 0.0
    llm_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    events: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)  # from the guardrails and the review
    review: str = "skipped"  # "passed", "corrected", "failed" (problems remain) or "skipped"


class State(MessagesState):
    """Saved after each step. `messages` and `past_sources` are the conversation's memory."""

    past_sources: list[dict[str, Any]]
    # About the current question only
    sources: list[dict[str, Any]]
    problems: list[str]
    search_needed: bool
    review: str
    notes: list[str]
    ok: bool


def collect_sources(messages: list[AnyMessage]) -> list[dict[str, Any]]:
    """Sources of every tool result, without duplicates, in order."""
    found: list[dict[str, Any]] = []
    for message in messages:
        if isinstance(message, ToolMessage) and message.artifact:
            artifact = message.artifact  # a dict once it has been saved in the memory
            sources = artifact["sources"] if isinstance(artifact, dict) else artifact.sources
            for source in sources:
                if source not in found:
                    found.append(source)
    return found


def as_tool(name: str, description: str, agent) -> BaseTool:
    """Let another agent delegate a request to `agent`."""

    @tool_output
    def delegate(request: str) -> ToolResult:
        try:
            messages = agent.invoke({"messages": [("user", request)]})["messages"]
        except AgentError as error:
            return failure(str(error))
        return ToolResult(True, messages[-1].text, collect_sources(messages))

    return tool(name, description=description, response_format="content_and_artifact")(delegate)


class CyberGuard:
    def __init__(
        self,
        llm_for: Callable[[str], BaseChatModel] = make_llm,
        traces_dir: Path = TRACES_DIR,
        sources: tuple[str, ...] = SOURCES,
        architecture: str = "multi",
    ):
        """
        architecture: "multi", an orchestrator and specialised agents, or "single", one agent
        that uses every source itself.
        sources: which source agents exist ("multi" only). The Incident Tracer needs them all.
        """
        if architecture not in ("multi", "single"):
            raise ValueError(f"Unknown architecture: {architecture}")
        if architecture == "single" and tuple(sources) != SOURCES:
            raise ValueError("The single agent always has every source.")
        self.traces_dir = traces_dir
        self._rate = limits.QuestionRate()

        def build(name: str, prompt: str, tools: list[BaseTool]):
            return create_agent(
                llm_for(name),
                tools,
                system_prompt=prompt,
                middleware=[Harness(name)],
                checkpointer=False,  # only the workflow has a memory
                name=name,
            )

        if architecture == "single":
            # Same sources, same review, same guardrails: only who does the work changes.
            tools = [search_policies, query_database, get_incident_record, lookup_cve, search_web]
            self.orchestrator = build("single", prompts.SINGLE, tools)
            searching_corrector = build("single", prompts.CORRECTION, tools)
        else:
            self.orchestrator, delegates = self._team(build, sources)
            searching_corrector = build("correction", prompts.CORRECTION, delegates)
        self.reviewer = build("reflection", prompts.REFLECTION, [])
        # Most corrections only rewrite: without tools, they cannot ask again for known facts.
        self.corrector = build("correction", prompts.CORRECTION, [])
        self.searching_corrector = searching_corrector

        workflow = StateGraph(State)
        workflow.add_node("orchestrate", self._orchestrate)
        workflow.add_node("review", self._review)
        workflow.add_node("correct", self._correct)
        workflow.add_node("secure", self._secure)
        workflow.add_edge(START, "orchestrate")
        workflow.add_edge("orchestrate", "review")
        workflow.add_conditional_edges(
            "review",
            lambda state: "correct" if state["problems"] else "secure",
            ["correct", "secure"],
        )
        workflow.add_edge("correct", "secure")
        workflow.add_edge("secure", END)
        memory = InMemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=[ToolResult]))
        self.workflow = workflow.compile(checkpointer=memory)

    @staticmethod
    def _team(build, sources: tuple[str, ...]):
        """The orchestrator with its specialised agents, and the source agents alone."""
        every_delegate = {
            "documents": as_tool(
                "ask_document_agent",
                "Ask what the company's cybersecurity policies say.",
                build("documents", prompts.DOCUMENTS, [search_policies]),
            ),
            "sql": as_tool(
                "ask_sql_agent",
                "Ask about the company's accounts, assets (computers, servers, network devices) "
                "and incidents: facts, lists, counts, dates.",
                build("sql", prompts.SQL, [query_database]),
            ),
            "web": as_tool(
                "ask_web_agent",
                "Ask for current public information: CVE details, active exploitation, advisories, "
                "news. Never include employee names, usernames, hostnames or incident details.",
                build("web", prompts.WEB, [lookup_cve, search_web]),
            ),
        }
        delegates = [every_delegate[source] for source in SOURCES if source in sources]
        main_prompt, main_tools = prompts.ORCHESTRATOR, list(delegates)
        if len(delegates) == len(SOURCES):
            tracer = as_tool(
                "investigate_incident",
                "Investigate an incident across all sources: timeline, likely cause, policy "
                "violations. Give the incident id, or describe the incident to find.",
                build("tracer", prompts.TRACER, [get_incident_record, *delegates]),
            )
            main_tools.append(tracer)
        else:
            main_prompt += RESTRICTED.format(", ".join(agent.name for agent in delegates))
        return build("orchestrator", main_prompt, main_tools), delegates

    # --- Steps of the workflow ---

    def _orchestrate(self, state: State) -> dict[str, Any]:
        messages = self.orchestrator.invoke({"messages": state["messages"]})["messages"]
        return {
            "messages": messages[len(state["messages"]) :],
            "sources": collect_sources(recent_turns(messages, 0)),
            "problems": [],
            "search_needed": False,
            "review": "skipped",
            "notes": [],
        }

    def _review_input(self, state: State) -> str:
        current = recent_turns(state["messages"], 0)
        recent = recent_turns(state["messages"], HISTORY_TURNS)
        earlier = [m.text for m in recent[: -len(current)] if m.type == "ai" and m.text]
        cited = guardrails.cited_sources(state["messages"][-1].text, state["sources"])
        evidence = build_evidence(current_run().events, SOURCE_TOOLS, cited)
        return review_request(
            current[0].text, "\n\n".join(earlier), evidence, state["messages"][-1].text
        )

    def _review(self, state: State) -> dict[str, Any]:
        """Compare the draft with the evidence. Without evidence, there is nothing to compare."""
        if not state["sources"]:
            return {}
        review: Review | None = None
        try:
            request = {"messages": [("user", self._review_input(state))]}
            review = parse_review(self.reviewer.invoke(request)["messages"][-1].text)
        except AgentError:
            pass  # out of budget or service failure: the draft is kept, and the user is told
        if review is None:
            return {"notes": ["The answer could not be double-checked against its sources."]}
        current_run().record("reflection", "review", ok=review.ok, problems=review.problems)
        return {
            "problems": review.problems,
            "search_needed": review.search_needed,
            "review": "passed" if review.ok else "failed",
        }

    def _correct(self, state: State) -> dict[str, Any]:
        draft = state["messages"][-1]
        request = correction_request(self._review_input(state), state["problems"])
        try:
            corrector = self.searching_corrector if state["search_needed"] else self.corrector
            messages = corrector.invoke({"messages": [("user", request)]})["messages"]
        except AgentError:
            return {"notes": ["The review found problems: " + " ".join(state["problems"])]}
        extra = [s for s in collect_sources(messages) if s not in state["sources"]]
        return {
            "messages": [AIMessage(messages[-1].text, id=draft.id)],  # replaces the draft
            "sources": state["sources"] + extra,
            "review": "corrected",
        }

    def _secure(self, state: State) -> dict[str, Any]:
        """The guardrails come last, so they also check a corrected answer."""
        messages, sources = state["messages"], state["sources"]
        past = state.get("past_sources") or []
        current = recent_turns(messages, 0)
        earlier = messages[: len(messages) - len(current)]
        events = current_run().events
        checked = guardrails.check_answer(
            messages[-1].text,
            prompts=ALL_PROMPTS,
            sources=sources,
            earlier_sources=past,  # a follow-up may cite what an earlier answer found
            observations=[e["observation"] for e in events if e.get("tool") in SOURCE_TOOLS],
            evidence=[message.text for message in (*earlier, current[0])],
        )
        text = checked.blocked or checked.value
        return {
            "messages": [AIMessage(text, id=messages[-1].id)],  # the memory holds this version
            "past_sources": (past + [s for s in sources if s not in past])[-MAX_PAST_SOURCES:],
            "notes": state["notes"] + checked.notes,
            "ok": not checked.blocked,
        }

    def ask(
        self,
        question: str,
        conversation: str = "default",
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> Answer:
        """
        Answer one question. Questions with the same `conversation` share a memory.
        on_event receives each step as it is recorded, possibly from another thread.
        """
        with start_run(question, self.traces_dir, on_event) as run:
            sources, notes, review = [], [], "skipped"
            try:
                asked = guardrails.check_question(question, self._rate)
                notes += asked.notes
                if asked.blocked:
                    text, ok = asked.blocked, False
                else:
                    state = self.workflow.invoke(
                        {"messages": [("user", asked.value)]},
                        {"configurable": {"thread_id": conversation}},
                    )
                    text, ok, sources = state["messages"][-1].text, state["ok"], state["sources"]
                    review = state["review"]
                    notes += state["notes"]
            except AgentError as error:
                text, ok = f"I could not answer: {error}", False
            run.record("orchestrator", "answer", ok=ok, text=text, sources=sources)
            return Answer(
                text=text,
                ok=ok,
                sources=guardrails.cited_sources(text, sources),
                consulted=sources,
                run_id=run.id,
                seconds=run.seconds,
                llm_calls=run.budget.llm_calls,
                input_tokens=run.input_tokens,
                output_tokens=run.output_tokens,
                events=run.events,
                warnings=notes,
                review=review,
            )
