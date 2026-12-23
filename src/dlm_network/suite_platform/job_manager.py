"""Sicherer, beobachtbarer Job-Runner für `dlm-network` WebUI-/API-Aktionen.

- Führt ausschließlich list-basierte Subprozesse (`shell=False`) aus
- Streamt Live-Logs & Status-Events an WebSocket-Abonnenten
- Unterstützt sauberen Abbruch per Prozessgruppe (`SIGTERM` -> `SIGKILL`)
"""

from __future__ import annotations

import asyncio
import os
import secrets
import signal
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional


from dlm_network.utils import local_now_iso, local_stamp


def _now_iso() -> str:
    return local_now_iso()


@dataclass
class SuiteJob:
    job_id: str
    module_id: str
    action_id: str
    label: str
    command: list[str]
    status: str = "queued"  # queued | running | completed | failed | cancelled
    created_at: str = field(default_factory=_now_iso)
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    returncode: Optional[int] = None
    duration_sec: float = 0.0
    error: Optional[str] = None
    logs: deque[str] = field(default_factory=lambda: deque(maxlen=1500))
    _proc: Optional[subprocess.Popen[str]] = field(default=None, repr=False)

    def to_dict(self, *, include_logs: bool = False, log_tail: int = 200) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "job_id": self.job_id,
            "module_id": self.module_id,
            "action_id": self.action_id,
            "label": self.label,
            "command_display": " ".join(self.command),
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "returncode": self.returncode,
            "duration_sec": round(self.duration_sec, 2),
            "error": self.error,
            "log_lines": len(self.logs),
        }
        if include_logs:
            items = list(self.logs)
            payload["logs"] = items[-log_tail:] if log_tail > 0 else items
        return payload


class JobManager:
    """Thread-sicherer Verwalter für Hintergrund-Jobs mit Echtzeit-Event-Callback."""

    def __init__(
        self,
        *,
        workdir: Path,
        max_concurrent_jobs: int = 2,
        on_event: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        self.workdir = Path(workdir)
        self.max_concurrent_jobs = max(1, int(max_concurrent_jobs))
        self._on_event = on_event
        self._lock = threading.Lock()
        self._jobs: dict[str, SuiteJob] = {}
        self._order: list[str] = []

    def _emit(self, event_type: str, payload: dict[str, Any]) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event({"type": event_type, "ts": _now_iso(), **payload})
        except Exception:  # noqa: BLE001
            pass

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for j in self._jobs.values() if j.status in ("queued", "running"))

    def list_jobs(self, *, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            ids = list(reversed(self._order[-limit:]))
            return [self._jobs[jid].to_dict(include_logs=False) for jid in ids]

    def get_job(self, job_id: str, *, include_logs: bool = True, log_tail: int = 300) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            return job.to_dict(include_logs=include_logs, log_tail=log_tail) if job else None

    def delete_job(self, job_id: str) -> str:
        """Löscht einen beendeten lokalen Job. Gibt 'deleted' | 'active' | 'missing' zurück."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return "missing"
            if job.status in ("queued", "running"):
                return "active"
            self._jobs.pop(job_id, None)
            if job_id in self._order:
                self._order.remove(job_id)
        self._emit("job_deleted", {"job_id": job_id})
        return "deleted"

    def cleanup(self, statuses: tuple[str, ...] = ("completed", "failed", "cancelled")) -> int:
        """Entfernt beendete lokale Jobs der angegebenen Status (niemals queued/running)."""
        allowed = {s for s in statuses if s in ("completed", "failed", "cancelled")}
        if not allowed:
            return 0
        removed = 0
        with self._lock:
            to_remove = [jid for jid, j in self._jobs.items() if j.status in allowed]
            for jid in to_remove:
                self._jobs.pop(jid, None)
                if jid in self._order:
                    self._order.remove(jid)
                removed += 1
        if removed:
            self._emit("jobs_cleaned", {"deleted": removed})
        return removed

    def start_job(
        self,
        *,
        module_id: str,
        action_id: str,
        label: str,
        command: list[str],
    ) -> SuiteJob:
        with self._lock:
            running = sum(1 for j in self._jobs.values() if j.status in ("queued", "running"))
            if running >= self.max_concurrent_jobs:
                raise RuntimeError(f"Maximale Anzahl paralleler Jobs erreicht ({self.max_concurrent_jobs})")
            jid = f"job_{local_stamp()}_{secrets.token_hex(3)}"
            job = SuiteJob(
                job_id=jid,
                module_id=module_id,
                action_id=action_id,
                label=label,
                command=list(command),
            )
            self._jobs[jid] = job
            self._order.append(jid)
            if len(self._order) > 100:
                old = self._order.pop(0)
                if self._jobs.get(old) and self._jobs[old].status not in ("queued", "running"):
                    self._jobs.pop(old, None)

        self._emit("job_created", {"job": job.to_dict()})
        t = threading.Thread(target=self._run_worker, args=(job,), daemon=True, name=f"dlm-{jid}")
        t.start()
        return job

    def _run_worker(self, job: SuiteJob) -> None:
        t0 = time.monotonic()
        with self._lock:
            job.status = "running"
            job.started_at = _now_iso()
        self._emit("job_status", {"job_id": job.job_id, "status": "running", "job": job.to_dict()})

        env = os.environ.copy()
        env.setdefault("PYTHONUNBUFFERED", "1")
        env.setdefault("NO_COLOR", "1")
        try:
            proc = subprocess.Popen(
                job.command,
                cwd=str(self.workdir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                start_new_session=True,
                env=env,
            )
            with self._lock:
                job._proc = proc

            if proc.stdout is not None:
                for line in proc.stdout:
                    clean = line.rstrip("\r\n")
                    with self._lock:
                        job.logs.append(clean)
                    self._emit("job_log", {"job_id": job.job_id, "line": clean})

            rc = proc.wait()
            with self._lock:
                job.returncode = rc
                job.duration_sec = time.monotonic() - t0
                job.finished_at = _now_iso()
                if job.status != "cancelled":
                    job.status = "completed" if rc == 0 else "failed"
                job._proc = None
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                job.duration_sec = time.monotonic() - t0
                job.finished_at = _now_iso()
                if job.status != "cancelled":
                    job.status = "failed"
                job.error = str(exc)
                job.logs.append(f"[ERROR] {exc}")
                job._proc = None

        self._emit("job_status", {"job_id": job.job_id, "status": job.status, "job": job.to_dict()})

    def has_active(self, command: list[str]) -> bool:
        """`True`, wenn derselbe Befehl bereits wartet oder läuft."""
        with self._lock:
            return any(j.status in ("queued", "running") and j.command == list(command) for j in self._jobs.values())

    def cancel_job(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            if job.status not in ("queued", "running"):
                return job.to_dict()
            job.status = "cancelled"
            job.finished_at = _now_iso()
            proc = job._proc

        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except OSError:
                try:
                    proc.terminate()
                except OSError:
                    pass
        self._emit("job_status", {"job_id": job_id, "status": "cancelled", "job": job.to_dict()})
        return job.to_dict()


class EventHub:
    """Async WebSocket-Broadcast-Hub für Echtzeit-Updates in der WebUI."""

    def __init__(self) -> None:
        self._clients: set[Any] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, ws: Any) -> None:
        await ws.accept()
        self._clients.add(ws)

    def disconnect(self, ws: Any) -> None:
        self._clients.discard(ws)

    def publish_threadsafe(self, event: dict[str, Any]) -> None:
        if self._loop is None or not self._clients:
            return
        try:
            asyncio.run_coroutine_threadsafe(self.broadcast(event), self._loop)
        except RuntimeError:
            pass

    async def broadcast(self, event: dict[str, Any]) -> None:
        dead: list[Any] = []
        for ws in list(self._clients):
            try:
                await ws.send_json(event)
            except Exception:  # noqa: BLE001
                dead.append(ws)
        for ws in dead:
            self._clients.discard(ws)
