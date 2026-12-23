"""Dauerhafte SQLite-Job-Queue für die isolierte Trennung von `suite-api` und `suite-engine`."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional


from dlm_network.utils import local_now_iso, local_stamp


def _now_iso() -> str:
    return local_now_iso()


class WorkerQueue:
    """Thread-sichere SQLite-Queue (`state/suite_queue.db`) für verteilte Engine-Worker."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        """Transaktion mit garantiertem Schließen (`with sqlite3.Connection` allein schließt nicht)."""
        con = sqlite3.connect(str(self.db_path), timeout=15.0)
        try:
            con.row_factory = sqlite3.Row
            with con:
                yield con
        finally:
            con.close()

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
        jid = f"qjob_{local_stamp()}_{secrets.token_hex(3)}"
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

    def recover_orphans(self, worker_id: str) -> int:
        """Markiert `running`-Jobs dieses Workers nach einem Neustart als `failed` (kein automatischer Neustart)."""
        note = "[WORKER RESTART] Job wurde durch einen Neustart des Workers unterbrochen."
        with self._lock, self._conn() as con:
            cur = con.execute(
                "UPDATE jobs SET status = 'failed', finished_at = ?, returncode = -1, "
                "log_tail = COALESCE(log_tail, '') || ? WHERE status = 'running' AND worker_id = ?",
                (_now_iso(), "\n" + note, worker_id),
            )
            return int(cur.rowcount or 0)

    def has_active(self, command: list[str]) -> bool:
        """`True`, wenn derselbe Befehl bereits wartet oder läuft."""
        with self._lock, self._conn() as con:
            row = con.execute(
                "SELECT 1 FROM jobs WHERE status IN ('queued', 'running') AND command_json = ? LIMIT 1",
                (json.dumps(command),),
            ).fetchone()
        return row is not None

    def update_log(self, job_id: str, log_tail: str) -> None:
        with self._lock, self._conn() as con:
            con.execute(
                "UPDATE jobs SET log_tail = ? WHERE job_id = ?",
                (log_tail[-16000:], job_id),
            )
            con.commit()

    def is_cancel_requested(self, job_id: str) -> bool:
        with self._lock, self._conn() as con:
            row = con.execute("SELECT status FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        return row is not None and str(row["status"]) == "cancelled"

    def cancel_job(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock, self._conn() as con:
            row = con.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return None
            if str(row["status"]) in ("queued", "running"):
                con.execute(
                    "UPDATE jobs SET status = 'cancelled', finished_at = ? WHERE job_id = ?",
                    (_now_iso(), job_id),
                )
                con.commit()
        return self.get_job(job_id)

    def delete_job(self, job_id: str) -> str:
        """Löscht einen beendeten Queue-Job. Gibt 'deleted' | 'active' | 'missing' zurück."""
        with self._lock, self._conn() as con:
            row = con.execute("SELECT status FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return "missing"
            if str(row["status"]) in ("queued", "running"):
                return "active"
            con.execute("DELETE FROM jobs WHERE job_id = ?", (job_id,))
            con.commit()
        return "deleted"

    def cleanup(self, statuses: tuple[str, ...] = ("completed", "failed", "cancelled")) -> int:
        """Entfernt beendete Queue-Jobs der angegebenen Status (niemals queued/running)."""
        allowed = tuple(s for s in statuses if s in ("completed", "failed", "cancelled"))
        if not allowed:
            return 0
        placeholders = ",".join("?" for _ in allowed)
        with self._lock, self._conn() as con:
            cur = con.execute(f"DELETE FROM jobs WHERE status IN ({placeholders})", allowed)
            con.commit()
            return int(cur.rowcount or 0)

    def complete(self, job_id: str, *, returncode: int, log_tail: str = "") -> None:
        with self._lock, self._conn() as con:
            row = con.execute("SELECT status FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            cur_status = str(row["status"]) if row else ""
            final_status = "cancelled" if cur_status == "cancelled" else ("completed" if returncode == 0 else "failed")
            con.execute(
                "UPDATE jobs SET status = ?, finished_at = ?, returncode = ?, log_tail = ? WHERE job_id = ?",
                (final_status, _now_iso(), int(returncode), log_tail[-16000:], job_id),
            )
            con.commit()

    def get_job(self, job_id: str, *, log_tail: int = 500) -> Optional[dict[str, Any]]:
        with self._lock, self._conn() as con:
            row = con.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if row is None:
            return None
        lines = (str(row["log_tail"] or "")).splitlines()
        if log_tail > 0 and len(lines) > log_tail:
            lines = lines[-log_tail:]
        return {
            "job_id": row["job_id"],
            "module_id": row["module_id"],
            "action_id": row["action_id"],
            "label": row["label"],
            "command_display": " ".join(json.loads(row["command_json"])),
            "status": row["status"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "returncode": row["returncode"],
            "worker_id": row["worker_id"],
            "queued_for_worker": True,
            "logs": lines,
        }

    def stats(self) -> dict[str, int]:
        with self._lock, self._conn() as con:
            rows = con.execute("SELECT status, COUNT(*) AS cnt FROM jobs GROUP BY status").fetchall()
        out = {"queued": 0, "running": 0, "completed": 0, "failed": 0, "cancelled": 0}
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
