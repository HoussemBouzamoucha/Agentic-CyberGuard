"""
Record the fingerprint of every policy passage we trust (OWASP LLM05 and LLM09).

    python scripts/trust_corpus.py "path/to/CyberGuard RAG"

Run it only after an intended change of the corpus, and review what changed.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentic_cyberguard.config import TRUSTED_PASSAGES  # noqa: E402
from agentic_cyberguard.security.rules.integrity import fingerprint  # noqa: E402

CHUNKS = "data/processed/chunks/chunk_semantic_adjusted_2.jsonl"

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    lines = (Path(sys.argv[1]) / CHUNKS).read_text(encoding="utf-8").splitlines()
    new = sorted({fingerprint(json.loads(line)) for line in lines if line.strip()})
    old = json.loads(TRUSTED_PASSAGES.read_text()) if TRUSTED_PASSAGES.exists() else []
    TRUSTED_PASSAGES.write_text(json.dumps(new, indent=0) + "\n", encoding="utf-8")
    print(f"{len(new)} trusted passages: {len(set(new) - set(old))} added, "
          f"{len(set(old) - set(new))} removed")
