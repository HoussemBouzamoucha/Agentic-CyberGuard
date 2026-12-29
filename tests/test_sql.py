import hashlib

import pytest

from agentic_cyberguard.security import limits
from agentic_cyberguard.tools import query_database, sql


def rows(result):
    assert result.ok, result.content
    return result.data["rows"]


def test_policy_violations_in_the_seed_data(call):
    _, inactive = call(query_database, sql="""
        SELECT username FROM accounts
        WHERE status = 'active' AND last_login < date('2026-12-15', '-90 days') ORDER BY 1""")
    assert rows(inactive) == [("j.novak",), ("r.dubois",), ("svc-legacy",)]
    _, contractors = call(query_database, sql="""
        SELECT username FROM accounts WHERE account_type = 'contractor' AND status = 'active'
        AND (expires_on IS NULL OR expires_on < '2026-12-15') ORDER BY 1""")
    assert rows(contractors) == [("e.rossi",), ("s.keller",)]


def test_join_filter_and_aggregation(call):
    text, result = call(query_database, sql="""
        WITH serious AS (SELECT * FROM incidents WHERE severity IN ('high', 'critical'))
        SELECT a.criticality, COUNT(*) AS n FROM serious s JOIN assets a USING (asset_id)
        GROUP BY a.criticality HAVING n > 1 ORDER BY n DESC, 1""")
    assert rows(result) == [("high", 4), ("critical", 3)]
    assert text.splitlines()[0] == "criticality | n"


def test_incident_trace_links(call):
    _, result = call(query_database, sql="""
        SELECT i.incident_id, a.hostname, o.username, p.username FROM incidents i
        JOIN assets a USING (asset_id) JOIN accounts o ON o.account_id = a.owner_id
        LEFT JOIN accounts p ON p.account_id = i.involved_account_id
        WHERE i.status = 'open' ORDER BY 1""")
    assert rows(result) == [("INC-011", "erp-db-01", "o.lindqvist", "s.keller"),
                            ("INC-012", "fw-edge-01", "o.lindqvist", "s.keller")]


@pytest.mark.parametrize("statement", [
    "DELETE FROM incidents",
    "UPDATE accounts SET status = 'disabled'",
    "INSERT INTO assets SELECT * FROM assets",
    "DROP TABLE incidents",
    "CREATE TEMP TABLE x (y)",
    "WITH x AS (SELECT 1) DELETE FROM incidents",
    "ATTACH DATABASE 'other.db' AS other",
    "VACUUM INTO 'copy.db'",
    "PRAGMA writable_schema = 1",
    "SELECT * FROM sqlite_master",
    "SELECT load_extension('x')",
    "SELECT 1; DELETE FROM incidents",
    "BEGIN",
    "SELEC 1",
    "",
    "-- nothing",
])
def test_rejected_statements_change_nothing(call, database, statement):
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    text, result = call(query_database, sql=statement)
    assert not result.ok and text.startswith("ERROR")
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before


def test_slow_query_is_stopped(call, monkeypatch):
    monkeypatch.setattr(limits, "MAX_SQL_SECONDS", 0.2)
    joins = ", ".join(f"accounts a{n}" for n in range(6))  # seconds, not hours, if the limit is missing
    text, result = call(query_database, sql=f"SELECT COUNT(*) FROM {joins}")
    assert not result.ok and "seconds" in text


def test_row_limit_and_empty_result(call):
    text, result = call(query_database, sql="SELECT 1 FROM accounts, assets")
    assert len(rows(result)) == limits.MAX_SQL_ROWS and "only the first" in text
    _, result = call(query_database, sql="SELECT * FROM accounts WHERE username = 'nobody'")
    assert result.ok and result.empty


def test_missing_database(call, monkeypatch, tmp_path):
    monkeypatch.setattr(sql, "DB_PATH", tmp_path / "none.db")
    text, result = call(query_database, sql="SELECT 1")
    assert not result.ok and "create_db.py" in text
