# Security: OWASP Top 10 for LLM Applications 2026

Reference: <https://genai.owasp.org/top-10-for-llm-applications-2026/>

Each control is plain code unless marked (prompt). Triggered controls are written to the trace with
their risk number, and those that change the question or the answer also warn the user. Attack tests
are in `tests/test_owasp.py`, `tests/test_guardrails.py` and `tests/test_sql.py`.

| Risk | Controls | What remains |
|---|---|---|
| **LLM01 Prompt Injection** | Injection patterns (English, French, hidden characters) block the question. The same patterns are removed from every tool result and agent report. Agents treat results as data (prompt) | Reworded or other-language injections can pass. Their effect is limited by LLM03 |
| **LLM02 Sensitive Information Disclosure** | Recognisable keys and passwords are removed from the question, tool results, sources, answer, memory and trace. Web searches with internal names or incident numbers are refused | No login: every user, and every MCP client on this computer, can query the whole database. An MCP client sends what it reads to its own LLM. Questions and data are sent to OpenRouter and the model's provider |
| **LLM03 Excessive Agency** | Each agent has an allowlist enforced at run time. The single agent of the second architecture has every source tool, so an injection in a web page reaches an agent that can also read the database; internal names are still refused in web searches. All tools only read. The database is opened read-only, with an authorizer. The tracer cannot call itself, and reads the database directly only through one fixed query. MCP clients get the source tools only, never an agent | None of the agents can act, so there is nothing to approve by hand |
| **LLM04 Supply Chain** | Versions and hashes are locked in `requirements.lock`. Model names that can change without notice are refused | The model provider itself is trusted. Pillow 13.0.0, required by Streamlit, has a medium vulnerability (CVE-2026-137940) without a published fix; the application processes no image |
| **LLM05 Data and Model Poisoning** | Every policy passage is compared with a fingerprint recorded from the original corpus; an altered or added passage is discarded. The database is rebuilt from reviewed scripts | Fingerprints prove a passage is unchanged, not that it was right. Database rows have no fingerprint |
| **LLM06 Unbounded Consumption** | Limits on question length, questions per minute, LLM requests, tool calls, time, output tokens, SQL rows and SQL time. MCP clients have a limit of calls per minute | Questions per minute are counted for the whole application, not per user |
| **LLM07 Misinformation** | Cited files, pages and URLs must come from a consulted source. CVE and incident numbers must appear in the evidence. Missing citations are reported. Weak policy matches are flagged. A reviewer model compares each sourced answer with the raw evidence (reflection) | The reviewer is a model and can miss an error. A corrected answer is not reviewed a second time |
| **LLM08 Hidden Context Exposure** | Prompts contain no secret or internal name, and no protection depends on them staying hidden. An answer copying them is withheld | A translated or summarised prompt is not detected; it would reveal nothing sensitive |
| **LLM09 Vector and Embedding Weaknesses** | Same fingerprints as LLM05, checked after retrieval. A minimum similarity flags weak matches. Similarity scores are not shown as sources | An added passage cannot be read, but could push a real one out of the results |
| **LLM10 Improper Output Handling** | HTML, images, non-web links and terminal codes are neutralised in answers. SQL written by the model only runs through the read-only guard. The web page shows raw tool results as plain text | |

## Where the code is

Everything is in `src/agentic_cyberguard/security/`:

| To change | Edit |
|---|---|
| What is checked, where, and whether to block, change or warn | `policy.py` |
| A number: length, requests, time, rows | `limits.py` |
| The tools an agent may use | `rules/permissions.py` |
| How a problem is detected | `rules/` |

`guardrails.py` is the only entrance. The agents, the harness and the tools import `guardrails` and
`limits` and nothing else from this package; a test checks it. They only choose *when* to call a
checkpoint; the policy decides what is checked and what happens.

The fingerprints of the policy passages are in `data/trusted_passages.json`.

## Routine

```
pytest                                                                 # attack tests included
uvx pip-audit -r requirements.lock --disable-pip                       # known vulnerabilities
uv pip compile requirements.txt --generate-hashes --universal --python-version 3.11 -o requirements.lock
python scripts/trust_corpus.py "path/to/CyberGuard RAG"                # after an intended corpus change
```
