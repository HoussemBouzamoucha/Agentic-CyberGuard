"""Create (or recreate) the SQLite database from db/schema.sql and db/seed.sql."""

import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentic_cyberguard.config import DB_PATH, PROJECT_ROOT  # noqa: E402


def create_db(path: Path = DB_PATH) -> None:
    # Build next to the target and swap it in, so a failed build keeps the old one.
    building = path.with_suffix(".building")
    building.unlink(missing_ok=True)
    with closing(sqlite3.connect(building)) as db:
        for name in ("schema.sql", "seed.sql"):
            db.executescript((PROJECT_ROOT / "db" / name).read_text(encoding="utf-8"))
        db.commit()
        broken = db.execute("PRAGMA foreign_key_check").fetchall()
        if broken:
            raise SystemExit(f"Broken foreign keys: {broken}")
    os.replace(building, path)


if __name__ == "__main__":
    create_db()
    print(f"Created {DB_PATH}")
