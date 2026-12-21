"""Revisionssicheres, append-only JSONL-Audit-Log für die `dlm-network` Interactive Suite."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


from dlm_network.utils import local_now_iso


class AuditLogger:
    """Protokolliert alle sicherheitsrelevanten API-/WebUI-Aktionen (ohne Tokens/Secrets!)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def record(
        self,
        *,
        action: str,
        role: str,
        client_ip: str = "",
        target: str = "",
        status: str = "ok",
        detail: str = "",
    ) -> dict[str, Any]:
        entry = {
            "ts": local_now_iso(),
            "action": str(action)[:64],
            "role": str(role)[:24],
            "client_ip": str(client_ip)[:64],
            "target": str(target)[:160],
            "status": str(status)[:24],
            "detail": str(detail)[:240],
        }
        try:
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return entry

    def tail(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        if not self.path.is_file():
            return []
        lines: list[str] = []
        with self.path.open("r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        out: list[dict[str, Any]] = []
        for raw in reversed(lines[-limit:]):
            try:
                out.append(json.loads(raw))
            except ValueError:
                continue
        return out
