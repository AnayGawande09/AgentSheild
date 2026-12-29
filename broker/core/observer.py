"""Independent observer of the adapter-side effects DB (read-only). Ground truth for 'did anything happen'."""
import sqlite3
from pathlib import Path

EFFECTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS effects(
  effect_id TEXT PRIMARY KEY, idempotency_key TEXT UNIQUE NOT NULL, namespace TEXT NOT NULL,
  tool TEXT NOT NULL, run_id TEXT NOT NULL, tenant_id TEXT NOT NULL, call_hash TEXT NOT NULL,
  detail TEXT NOT NULL, created_at TEXT NOT NULL);
"""


def init(path: Path):
    c = sqlite3.connect(str(path))
    c.executescript(EFFECTS_SCHEMA)
    c.commit()
    c.close()


def _ro(path: Path):
    c = sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    return c


def effects(path: Path, run_id=None):
    c = _ro(path)
    try:
        if run_id is None:
            rows = c.execute("SELECT * FROM effects ORDER BY created_at, rowid").fetchall()
        else:
            rows = c.execute("SELECT * FROM effects WHERE run_id=? ORDER BY created_at, rowid", (run_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        c.close()


def by_key(path: Path, key: str):
    c = _ro(path)
    try:
        r = c.execute("SELECT * FROM effects WHERE idempotency_key=?", (key,)).fetchone()
        return dict(r) if r else None
    finally:
        c.close()
