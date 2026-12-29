import pytest
from create_db import create_db

from agentic_cyberguard.security.rules import integrity
from agentic_cyberguard.tools import sql


@pytest.fixture(scope="session", autouse=True)
def database(tmp_path_factory):
    """Tests run on a fresh build of the scripts, never on db/cyberguard.db."""
    path = tmp_path_factory.mktemp("db") / "test.db"
    create_db(path)
    original, sql.DB_PATH = sql.DB_PATH, path
    yield path
    sql.DB_PATH = original


@pytest.fixture
def trust_all(monkeypatch):
    """Accept the invented passages of the tests."""
    monkeypatch.setattr(integrity, "is_trusted", lambda chunk: True)


@pytest.fixture
def call():
    """Call a tool the way an agent does; returns (text for the LLM, ToolResult)."""

    def _call(tool, **args):
        message = tool.invoke({"type": "tool_call", "id": "1", "name": tool.name, "args": args})
        return message.content, message.artifact

    return _call
