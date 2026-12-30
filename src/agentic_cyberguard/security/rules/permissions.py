"""LLM03 Excessive Agency: least privilege for the agents and for SQL."""

import sqlite3

# The only tools each agent may run.
AGENT_TOOLS = {
    "orchestrator": {
        "ask_document_agent",
        "ask_sql_agent",
        "ask_web_agent",
        "investigate_incident",
    },
    "documents": {"search_policies"},
    "sql": {"query_database"},
    "web": {"lookup_cve", "search_web"},
    "tracer": {
        "get_incident_record",
        "ask_document_agent",
        "ask_sql_agent",
        "ask_web_agent",
    },
    # The other architecture: one agent with every source.
    "single": {
        "search_policies",
        "query_database",
        "get_incident_record",
        "lookup_cve",
        "search_web",
    },
    "reflection": set(),
    "correction": {"ask_document_agent", "ask_sql_agent", "ask_web_agent"},
    # Clients of the MCP server: the sources, never an agent, which would use the LLM quota.
    "mcp": {
        "search_policies",
        "query_database",
        "get_incident_record",
        "lookup_cve",
        "search_web",
    },
}


def may_use(agent: str, tool: str) -> bool:
    return tool in AGENT_TOOLS[agent]


def read_only(action, arg1, arg2, _database, _trigger) -> int:
    """SQLite authorizer: reading the data is allowed, and nothing else."""
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and not (arg1 or "").lower().startswith("sqlite_"):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() != "load_extension":
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def make_read_only(db: sqlite3.Connection) -> None:
    db.set_authorizer(read_only)
