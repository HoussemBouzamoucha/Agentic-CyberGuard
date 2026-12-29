"""
The complete record of one incident, for the Incident Tracer.

The query is fixed: the model only chooses the incident. It cannot forget a field, such
as the CVE or the expiry date of an account, that changes the conclusion.
"""

import re
import sqlite3
from contextlib import closing
from datetime import datetime

from langchain_core.tools import tool

from agentic_cyberguard.config import DATA_AS_OF, DB_PATH
from agentic_cyberguard.security import guardrails
from agentic_cyberguard.tools.base import ToolResult, failure, tool_output

INCIDENT = "SELECT * FROM incidents WHERE incident_id = ?"
ASSET = "SELECT * FROM assets WHERE asset_id = ?"
ACCOUNT = "SELECT * FROM accounts WHERE account_id = ?"
RELATED = """
    SELECT i.*, a.hostname, p.username AS involved_username
    FROM incidents i JOIN assets a USING (asset_id)
    LEFT JOIN accounts p ON p.account_id = i.involved_account_id
    WHERE i.incident_id != :incident_id
      AND (i.asset_id = :asset_id OR i.involved_account_id = :involved_account_id)
    ORDER BY i.occurred_at"""


def _section(title: str, row: dict) -> str:
    lines = [f"{key}: {'not recorded' if value is None else value}" for key, value in row.items()]
    return f"## {title}\n" + "\n".join(lines)


def _elapsed(start: str, end: str) -> str:
    delta = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    return f"{delta.days} days {delta.seconds // 3600} hours"


@tool(response_format="content_and_artifact")
@tool_output
def get_incident_record(incident_id: str) -> ToolResult:
    """Get everything the company recorded about one incident: the incident, its asset, the
    asset's owner, the involved account, who reported it, and related incidents.

    Args:
        incident_id: for example INC-001.
    """
    incident_id = incident_id.strip().upper()
    if not re.fullmatch(r"INC-\d{3,}", incident_id):
        return failure("An incident id looks like INC-001. Use ask_sql_agent to find it.")
    if not DB_PATH.exists():
        return failure("The database does not exist. Run: python scripts/create_db.py")
    try:
        with closing(guardrails.open_database(DB_PATH)) as db:
            db.row_factory = sqlite3.Row
            found = db.execute(INCIDENT, (incident_id,)).fetchone()
            if found is None:
                return ToolResult(True, f"{incident_id} does not exist.", empty=True)
            incident = dict(found)
            asset = dict(db.execute(ASSET, (incident["asset_id"],)).fetchone())
            people = {
                "Owner of the asset": asset["owner_id"],
                "Involved account": incident["involved_account_id"],
                "Reported by": incident["reported_by"],
            }
            accounts = {
                role: dict(db.execute(ACCOUNT, (account_id,)).fetchone())
                for role, account_id in people.items()
                if account_id is not None
            }
            related = [dict(row) for row in db.execute(RELATED, incident)]
    except sqlite3.Error as error:
        return failure(f"The incident could not be read ({error}).")

    sections = [
        _section(f"Incident {incident_id}", incident),
        "## Delays\n"
        f"from occurrence to detection: {_elapsed(incident['occurred_at'], incident['detected_at'])}\n"
        f"from detection to report: {_elapsed(incident['detected_at'], incident['reported_at'])}",
        _section("Affected asset", asset),
        *(_section(role, account) for role, account in accounts.items()),
        *(_section(f"Related incident {row['incident_id']}", row) for row in related),
    ]
    if not related:
        sections.append("## Related incidents\nnone share this asset or account")
    sources = [{"type": "sql", "query": f"record of {incident_id}", "rows": 1, "as_of": DATA_AS_OF}]
    return ToolResult(True, "\n\n".join(sections), sources, incident)
