# AgenticCyberGuard

Agentic RAG over three sources: security policies, a company database and the web.

**Status:** database, tools, harness, agents, security layer, reflection, web interface and MCP server
done. Functional tests with a real model: 11 cases of 12 pass. The comparison with the classic RAG is in progress.

## Agents

| Agent | Role | Tools |
|---|---|---|
| Orchestrator | Chooses the agents, combines their results, remembers the conversation | the four agents below |
| Document | What the policies say | `search_policies` |
| SQL | Accounts, assets and incidents | `query_database` |
| Web | Public information and CVEs | `lookup_cve`, `search_web` |
| Incident Tracer | Investigates an incident: timeline, cause, policy violations | `get_incident_record`, and the Document, SQL and Web agents |

All agents use the same model (`LLM_MODEL`) through OpenRouter, each with its own key.

**Second architecture.** `CyberGuard(architecture="single")` replaces the team with one agent that has
the five source tools. The review, the guardrails and the memory are the same. Choose it in the page, or
add `--single` to `scripts/ask.py` and `scripts/evaluate.py`.

## Reflection

```
question -> orchestrate -> review -> secure -> answer
                              \-> correct -/
```

A reviewer compares the draft with the raw tool results. If it finds a problem, the answer is corrected
once, and the guardrails check the result. This costs one LLM request, plus one for a correction, or
more if evidence is missing and an agent must be called. Answers that used no source are not reviewed.

## Harness

`harness.py` wraps every agent. Limits are in `config.py`.

- **Budgets:** 3 LLM requests per agent call; 18 requests, 20 tool calls and 7 minutes per question. An agent
  on its last request loses its tools and must answer with what it has.
- **Errors:** one retry on temporary errors, none when a daily limit is reached or a key is refused.
  A failing agent returns an error to its caller instead of stopping the question.
- **Repeated tool calls** are blocked and long results are cut.
- **Trace:** every request, tool call, observation, source, duration and token count goes to
  `traces/<run>.jsonl`.

A question on one source normally takes 5 LLM requests, including the review.

## Security

The agents are protected against the **OWASP Top 10 for LLM Applications 2026**. The controls are
plain code, so they add no LLM request. [SECURITY.md](SECURITY.md) lists each risk, its controls,
its tests and what remains; [report.md](report.md) explains them in detail.

## Tools

| Tool | Source | Owner agent |
|---|---|---|
| `search_policies` | 19 policy PDFs, through `POST /retrieve` of the CyberGuard RAG service | Document |
| `query_database` | SQLite: `accounts`, `assets`, `incidents` (read-only) | SQL |
| `search_web` | DuckDuckGo search (`ddgs`), no key needed | Web |
| `get_incident_record` | Everything recorded about one incident, with a fixed read-only query | Incident Tracer |
| `lookup_cve` | NVD record of a CVE, with CISA's "actively exploited" flag | Web |

Each tool returns text for the LLM and a `ToolResult` (status, sources, data, duration) for tracing.
Expected failures come back as `ERROR: ...` text, so an agent can react to them.

## MCP server

`scripts/mcp_server.py` gives the five tools above to any MCP client (Claude Desktop, Claude Code, an
IDE), over stdio. The client uses its own LLM, so no OpenRouter key is needed. Calls pass the same
guardrails as those of the agents. Client configuration, with the real path of the project:

```json
{
  "mcpServers": {
    "cyberguard": {
      "command": "C:\\path\\to\\AgenticCyberGuard\\.venv\\Scripts\\python.exe",
      "args": ["C:\\path\\to\\AgenticCyberGuard\\scripts\\mcp_server.py"]
    }
  }
}
```

The client's LLM reads what the tools return, including the content of the database.
`search_policies` needs the policy service (see Setup).

## Setup

```
python -m venv .venv
.venv\Scripts\activate
pip install --require-hashes -r requirements.lock
copy .env.example .env
python scripts/create_db.py
streamlit run app.py
```

Put the OpenRouter keys in `.env` before starting. The page opens at <http://localhost:8501> and is
reachable only from this computer. To use the terminal instead: `python scripts/ask.py "question"`.

`search_policies` needs the service from the previous project
([CyberGuard-RAG](https://github.com/HoussemBouzamoucha/CyberGuard-RAG)), in that folder:

```
docker build -t cyberguard-rag .
docker run -p 127.0.0.1:8000:8000 cyberguard-rag
```

The service needs about a minute to start. Check it at <http://localhost:8000/health>.

## Database

`db/schema.sql` creates the tables and `db/seed.sql` fills them with invented data. The data is a
snapshot dated **2026-12-15**; queries use that date as "today", so answers do not change over time.
Some records break the policies on purpose, for example active accounts unused for over 90 days.

`query_database` opens the file read-only, and an SQLite authorizer rejects anything but reading.
Results stop at 50 rows and queries at 3 seconds.

## Tests

```
pytest            # offline
pytest -m live    # needs the RAG service and internet access
python scripts/evaluate.py 1    # functional tests, batch 1, 2 or 3, with the real model
```

The functional tests use about 25 of the daily LLM requests per batch. Their questions are in
`evaluation/functional.json` and the answers are saved in `evaluation/results/`.

## Comparison with the classic RAG

```
python scripts/compare.py run       # about 130 LLM requests, can continue on another day
python scripts/compare.py judge     # 14 requests
python scripts/compare.py report    # tables and charts in evaluation/comparison/<model>/
```

Both scripts use the model named by `LLM_MODEL` in `.env`. They need the policy service.
