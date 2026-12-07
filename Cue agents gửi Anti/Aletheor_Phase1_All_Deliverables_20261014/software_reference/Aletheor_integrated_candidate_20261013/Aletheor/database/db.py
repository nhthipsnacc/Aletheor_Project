import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

DB_PATH = Path(os.getenv("ALETHEOR_DB", str(Path(__file__).resolve().parents[1] / "aletheor.db")))


def retention_days() -> int:
    try:
        value = int(os.getenv("DATA_RETENTION_DAYS", "30"))
    except ValueError:
        value = 30
    return max(1, min(value, 3650))


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(DB_PATH, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def purge_expired_inspections(days: int | None = None) -> int:
    days = retention_days() if days is None else max(1, min(int(days), 3650))
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with _connect() as conn:
        cursor = conn.execute("DELETE FROM inspections WHERE julianday(created_at) < julianday(?)", (cutoff,))
        return max(0, cursor.rowcount)


def init_db() -> None:
    with _connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS inspections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            verdict TEXT NOT NULL,
            trust_score INTEGER,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
        )""")
        columns = {row["name"]: row for row in conn.execute("PRAGMA table_info(inspections)").fetchall()}
        if "trust_score" in columns and columns["trust_score"]["notnull"]:
            conn.execute("ALTER TABLE inspections RENAME TO inspections_legacy_score_required")
            conn.execute("""CREATE TABLE inspections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                verdict TEXT NOT NULL,
                trust_score INTEGER,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            )""")
            conn.execute("""INSERT INTO inspections(id,kind,verdict,trust_score,payload_json,created_at)
                SELECT id,kind,verdict,trust_score,payload_json,created_at
                FROM inspections_legacy_score_required""")
            conn.execute("DROP TABLE inspections_legacy_score_required")
        # Historical incomplete results must not retain a misleading numeric score.
        conn.execute("UPDATE inspections SET trust_score=NULL WHERE verdict='INSUFFICIENT_DATA'")
        rows = conn.execute("SELECT id,payload_json FROM inspections WHERE verdict='INSUFFICIENT_DATA'").fetchall()
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
                if isinstance(payload, dict) and payload.get("trust_score") is not None:
                    payload["trust_score"] = None
                    conn.execute("UPDATE inspections SET payload_json=? WHERE id=?",
                                 (json.dumps(payload, ensure_ascii=False), row["id"]))
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
        conn.execute("CREATE INDEX IF NOT EXISTS idx_inspections_created ON inspections(created_at)")
    purge_expired_inspections()


def save_inspection(payload: dict[str, Any]) -> int:
    purge_expired_inspections()
    stored_payload = dict(payload)
    if stored_payload.get("verdict") == "INSUFFICIENT_DATA":
        stored_payload["trust_score"] = None
    with _connect() as conn:
        cursor = conn.execute(
            "INSERT INTO inspections(kind, verdict, trust_score, payload_json, created_at) VALUES(?,?,?,?,?)",
            (stored_payload["kind"], stored_payload["verdict"], stored_payload.get("trust_score"),
             json.dumps(stored_payload, ensure_ascii=False), stored_payload["created_at"]),
        )
        return int(cursor.lastrowid)


def recent_inspections(limit: int = 50) -> list[dict[str, Any]]:
    purge_expired_inspections()
    limit = max(1, min(int(limit), 200))
    with _connect() as conn:
        rows = conn.execute("SELECT id,kind,verdict,trust_score,created_at FROM inspections ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]


def delete_inspection(inspection_id: int) -> bool:
    with _connect() as conn:
        cursor = conn.execute("DELETE FROM inspections WHERE id = ?", (inspection_id,))
        return cursor.rowcount > 0


def delete_all_inspections() -> int:
    with _connect() as conn:
        cursor = conn.execute("DELETE FROM inspections")
        return max(0, cursor.rowcount)
