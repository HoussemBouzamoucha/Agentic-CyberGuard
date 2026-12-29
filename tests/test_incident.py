import re

import pytest
from test_agents import ask_for, team  # noqa: F401

from agentic_cyberguard.tools import get_incident_record, sql
from agentic_cyberguard.tools import incident as incident_tool


@pytest.fixture(autouse=True)
def same_database(monkeypatch, database):
    monkeypatch.setattr(incident_tool, "DB_PATH", database)


def test_the_record_holds_every_fact_of_the_case(call):
    text, result = call(get_incident_record, incident_id="inc-012")
    for fact in (
        "cve_id: CVE-2024-3400", "platform: Palo Alto PAN-OS 10.2", "expires_on: 2026-08-31",
        "privileges_reviewed_on: 2026-05-12", "detected_at: 2026-12-08 16:05",
        "detection to report: 1 days 17 hours", "Related incident INC-011", "contained_at: not recorded",
    ):
        assert fact in text, fact
    assert result.ok and result.sources[0]["type"] == "sql"


def test_every_column_is_returned(call):
    text, _ = call(get_incident_record, incident_id="INC-012")
    columns = re.findall(r"^    (\w+) +(?:TEXT|INTEGER)", sql.SCHEMA, re.M)
    assert len(columns) > 30 and all(f"{column}: " in text for column in columns)


def test_incident_without_account_or_relation(call):
    text, result = call(get_incident_record, incident_id="INC-010")
    assert result.ok and "Involved account" not in text and "none share" in text


@pytest.mark.parametrize("wrong", ["12", "INC-012' OR '1'='1", ""])
def test_invalid_ids_are_refused(call, wrong):
    assert not call(get_incident_record, incident_id=wrong)[1].ok


def test_unknown_incident(call):
    assert call(get_incident_record, incident_id="INC-999")[1].empty


def test_the_tracer_uses_the_record_and_others_cannot(team):  # noqa: F811
    record = [("get_incident_record", {"incident_id": "INC-012"})]
    guard, models = team(
        orchestrator=[ask_for("investigate_incident", "INC-012"), "CVE-2024-3400 [SQL: incidents]"],
        tracer=[record, "CVE-2024-3400"],
    )
    answer = guard.ask("Trace INC-012")
    assert answer.warnings == [] and answer.review == "passed"
    assert "CVE-2024-3400" in models["reflection"].seen[0][-1].text
    assert "get_incident_record" not in models["orchestrator"].offered[0]
