"""
Read-only SQL over the company database.

The LLM writes the query. Safety does not depend on it: the
guardrails open the database so that it can only be read.
"""

import sqlite3
from contextlib import closing

from langchain_core.tools import tool

from agentic_cyberguard.config import DATA_AS_OF, DB_PATH, PROJECT_ROOT
from agentic_cyberguard.security import guardrails, limits
from agentic_cyberguard.tools.base import ToolResult, failure, tool_output

SCHEMA = (PROJECT_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")


def internal_names() -> list[str]:
    """Usernames, people and hostnames: what must never appear in a web search."""
    with closing(guardrails.open_database(DB_PATH)) as db:
        people = db.execute("SELECT full_name FROM accounts WHERE account_type != 'service'")
        names = [name for (name,) in people]
        names += [" ".join(reversed(name.split())) for name in names]
        others = "SELECT username FROM accounts UNION SELECT hostname FROM assets"
        return names + [name for (name,) in db.execute(others)]


def _cell(value) -> str:
    return "NULL" if value is None else str(value).replace("|", "\\|").replace("\n", " ")


def _run(sql: str) -> ToolResult:
    if not DB_PATH.exists():
        return failure("The database does not exist. Run: python scripts/create_db.py")
    try:
        with closing(guardrails.open_database(DB_PATH)) as db:
            cursor = db.execute(sql)
            columns = [column[0] for column in cursor.description or []]
            rows = cursor.fetchmany(limits.MAX_SQL_ROWS + 1)
    except (sqlite3.Error, sqlite3.Warning) as error:
        reason = str(error)
        if "not authorized" in reason or "prohibited" in reason:
            return failure("Only SELECT queries on accounts, assets and incidents are allowed.")
        if "interrupted" in reason:
            return failure(
                f"The query took more than {limits.MAX_SQL_SECONDS:.0f} seconds. Simplify it."
            )
        return failure(f"SQL error: {reason}. Fix the query and try again.")
    if not columns:
        return failure("Write one SELECT query.")

    truncated = len(rows) > limits.MAX_SQL_ROWS
    rows = rows[: limits.MAX_SQL_ROWS]
    sources = [{"type": "sql", "query": sql, "rows": len(rows), "as_of": DATA_AS_OF}]
    if not rows:
        return ToolResult(True, "The query returned no rows.", sources, [], empty=True)
    lines = [" | ".join(columns), " | ".join("---" for _ in columns)]
    lines += [" | ".join(_cell(value) for value in row) for row in rows]
    if truncated:
        lines.append(
            f"(only the first {limits.MAX_SQL_ROWS} rows are shown: use COUNT or a filter)"
        )
    # A list of tuples, not dicts: joins can return two columns with the same name.
    return ToolResult(True, "\n".join(lines), sources, {"columns": columns, "rows": rows})


@tool_output
def _query_database(sql: str) -> ToolResult:
    return _run(sql)


query_database = tool(
    "query_database",
    description=(
        "Run one read-only SQLite SELECT query on the company's accounts, assets and incidents. "
        "Joins, filters and aggregations are allowed.\n"
        f"The data is a snapshot dated {DATA_AS_OF}: use '{DATA_AS_OF}' as today's date, never "
        f"date('now'). Compute date limits with date('{DATA_AS_OF}', '-N days').\n\nSchema:\n{SCHEMA}"
    ),
    response_format="content_and_artifact",
)(_query_database)
