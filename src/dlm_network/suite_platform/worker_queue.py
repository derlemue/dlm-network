"""Dauerhafte SQLite-Job-Queue für die isolierte Trennung von `suite-api` und `suite-engine`."""

from __future__ import annotations

import json
import sqlite3
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class WorkerQueue:
    """Thread-sichere SQLite-Queue (`data/suite_queue.db`) für verteilte Engine-Worker."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=10.0)
        con.row_factory = sqlite3.Row
        return con

    def _init_db(self) -> None:
        with self._lock, self._conn() as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    module_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    command_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'queued',
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    returncode INTEGER,
                    worker_id TEXT,
                    log_tail TEXT DEFAULT ''
                )
                """
            )
            con.commit()

    def enqueue(self, *, module_id: str, action_id: str, label: str, command: list[str]) -> dict[str, Any]:
        jid = f"qjob_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
        now = _now_iso()
        with self._lock, self._conn() as con:
            con.execute(
                """
                INSERT INTO jobs (job_id, module_id, action_id, label, command_json, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'queued', ?)
                """,
                (jid, module_id, action_id, label, json.dumps(command), now),
            )
            con.commit()
        return {
            "job_id": jid,
            "module_id": module_id,
            "action_id": action_id,
            "label": label,
            "command_display": " ".join(command),
            "status": "queued",
            "created_at": now,
            "queued_for_worker": True,
        }

    def claim_next(self, worker_id: str = "suite-engine") -> Optional[dict[str, Any]]:
        with self._lock, self._conn() as con:
            row = con.execute(
                "SELECT * FROM jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            now = _now_iso()
            cur = con.execute(
                "UPDATE jobs SET status = 'running', started_at = ?, worker_id = ? WHERE job_id = ? AND status = 'queued'",
                (now, worker_id, row["job_id"]),
            )
            con.commit()
            if cur.rowcount == 0:
                return None
            return {
                "job_id": row["job_id"],
                "module_id": row["module_id"],
                "action_id": row["action_id"],
                "label": row["label"],
                "command": json.loads(row["command_json"]),
            }

    def complete(self, job_id: str, *, returncode: int, log_tail: str = "") -> None:
        status = "completed" if returncode == 0 else "failed"
        with self._lock, self._conn() as con:
            con.execute(
                "UPDATE jobs SET status = ?, finished_at = ?, returncode = ?, log_tail = ? WHERE job_id = ?",
                (status, _now_iso(), int(returncode), log_tail[-8000:], job_id),
            )
            con.commit()

    def stats(self) -> dict[str, int]:
        with self._lock, self._conn() as con:
            rows = con.execute("SELECT status, COUNT(*) AS cnt FROM jobs GROUP BY status").fetchall()
        out = {"queued": 0, "running": 0, "completed": 0, "failed": 0}
        for r in rows:
            out[str(r["status"])] = int(r["cnt"])
        return out

    def list_jobs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock, self._conn() as con:
            rows = con.execute(
                "SELECT job_id, module_id, action_id, label, status, created_at, started_at, finished_at, returncode, worker_id "
                "FROM jobs ORDER BY created_at DESC LIMIT ?",
                (max(1, min(100, int(limit))),),
            ).fetchall()
        return [dict(r) for r in rows]
