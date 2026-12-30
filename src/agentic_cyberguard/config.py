"""Settings, read from the environment or the .env file at the project root."""

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

RAG_URL = os.getenv("RAG_URL", "http://127.0.0.1:8000")
DB_PATH = Path(os.getenv("DB_PATH") or PROJECT_ROOT / "db" / "cyberguard.db")

# The seed data is a snapshot. Queries use this date instead of the real one,
# so "inactive for 90 days" gives the same answer whenever it is asked.
DATA_AS_OF = "2026-12-15"

# Below this similarity the policies probably do not cover the question
# (measured by the retrieval evaluation of the CyberGuard RAG project).
MIN_RELEVANCE = 0.45

# LLM, through OpenRouter. Every agent uses the same model, each with its own key.
OPENROUTER_URL = "https://openrouter.ai/api/v1"
LLM_MODEL = os.getenv("LLM_MODEL", "nvidia/nemotron-3.5-super-vl:free")
API_KEY_NAMES = {
    "orchestrator": "CyberGuardOrchestrator",
    "documents": "Document_Agent",
    "sql": "SQL_Agent",
    "web": "Web_Agent",
    "tracer": "Incident_Tracer",
    "single": "Web_Agent",  # the single-agent architecture replaces the five agents above
    # Steps of the orchestrator's own work, so they use its key.
    "reflection": "CyberGuardOrchestrator",
    "correction": "CyberGuardOrchestrator",
    # Only for the comparison (scripts/compare.py): the least used keys.
    "classic": "Document_Agent",
    "judge": "Incident_Tracer",
}

HISTORY_TURNS = 3  # earlier questions the orchestrator remembers

# Fingerprints of the policy passages we trust, written by scripts/trust_corpus.py
TRUSTED_PASSAGES = PROJECT_ROOT / "data" / "trusted_passages.json"
TRACES_DIR = PROJECT_ROOT / "traces"
