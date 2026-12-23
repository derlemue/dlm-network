"""Zeitgesteuerte Baseline- & WIDS-Scans (Cron-Intervall-Scheduler + optionales Webhook-Alerting)."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import secrets
import tempfile
import threading
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional


from dlm_network.utils import local_now_iso, local_stamp

logger = logging.getLogger(__name__)


def _now_ts() -> float:
    return datetime.now(timezone.utc).timestamp()


def _now_iso() -> str:
    return local_now_iso()


def validate_webhook_url(raw_url: str) -> str:
    """Erlaubt ausschließlich HTTP(S)-Webhooks (blockt file://, gopher:// und leere Hosts)."""
    u = str(raw_url or "").strip()
    if not u:
        return ""
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError("Webhook-URL muss http:// oder https:// verwenden")
    try:
        ip = ipaddress.ip_address(parsed.hostname)
        if ip.is_link_local or ip.is_multicast:
            raise ValueError("Link-Local-/Multicast-Webhook-Ziele sind nicht erlaubt")
    except ValueError as exc:
        if "Link-Local" in str(exc):
            raise
    return u[:500]


class ScheduleStore:
    """Persistente Verwaltung wiederkehrender Jobs in `data/schedules.json`."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._items: list[dict[str, Any]] = []
        self._writable = True
        try:
            self._load()
        except OSError as exc:
            # Unlesbare Datei niemals überschreiben
            self._writable = False
            logger.error("Zeitpläne in %s nicht lesbar: %s", self.path, exc)

    def _load(self) -> None:
        if not self.path.is_file():
            self._items = []
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(data, list) or not all(isinstance(x, dict) and x.get("schedule_id") for x in data):
                raise ValueError("unerwartete Struktur")
            self._items = data
        except ValueError as exc:
            # Beschädigte Datei sichern statt sie beim nächsten Speichern still zu überschreiben
            self._items = []
            backup = self.path.with_name(f"{self.path.name}.corrupt-{local_stamp()}-{secrets.token_hex(2)}")
            os.replace(self.path, backup)
            logger.error("Zeitpläne in %s sind beschädigt (%s) – gesichert als %s", self.path, exc, backup.name)

    def _save(self) -> None:
        if not self._writable:
            raise OSError(f"{self.path} war beim Start nicht lesbar und wird nicht überschrieben")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".schedules.", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(self._items, indent=2, ensure_ascii=False) + "\n")
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, self.path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(x) for x in self._items]

    def create(
        self,
        *,
        name: str,
        module_id: str,
        action_id: str,
        params: dict[str, Any],
        interval_minutes: int,
        webhook_url: str = "",
        enabled: bool = True,
    ) -> dict[str, Any]:
        iv = max(5, min(10080, int(interval_minutes)))
        wh = validate_webhook_url(webhook_url)
        item = {
            "schedule_id": f"sch_{secrets.token_hex(4)}",
            "name": str(name or "Geplanter Lauf").strip()[:80],
            "module_id": str(module_id).strip()[:64],
            "action_id": str(action_id).strip()[:64],
            "params": dict(params or {}),
            "interval_minutes": iv,
            "webhook_url": wh,
            "enabled": bool(enabled),
            "created_at": _now_iso(),
            "last_run_at": None,
            "last_run_ts": 0.0,
            "last_status": "never",
            "run_count": 0,
        }
        with self._lock:
            self._items.append(item)
            self._save()
        return dict(item)

    def set_enabled(self, schedule_id: str, enabled: bool) -> Optional[dict[str, Any]]:
        with self._lock:
            for item in self._items:
                if item["schedule_id"] == schedule_id:
                    item["enabled"] = bool(enabled)
                    self._save()
                    return dict(item)
        return None

    def delete(self, schedule_id: str) -> bool:
        with self._lock:
            before = len(self._items)
            self._items = [x for x in self._items if x["schedule_id"] != schedule_id]
            if len(self._items) != before:
                self._save()
                return True
        return False

    def due_items(self) -> list[dict[str, Any]]:
        now = _now_ts()
        due: list[dict[str, Any]] = []
        with self._lock:
            for item in self._items:
                if not item.get("enabled"):
                    continue
                last = float(item.get("last_run_ts") or 0.0)
                if now - last >= int(item.get("interval_minutes") or 60) * 60:
                    due.append(dict(item))
        return due

    def mark_run(self, schedule_id: str, status: str) -> None:
        with self._lock:
            for item in self._items:
                if item["schedule_id"] == schedule_id:
                    item["last_run_ts"] = _now_ts()
                    item["last_run_at"] = _now_iso()
                    item["last_status"] = str(status)[:32]
                    if not str(status).startswith("skipped"):
                        item["run_count"] = int(item.get("run_count") or 0) + 1
                    self._save()
                    break

    def send_webhook(self, url: str, payload: dict[str, Any]) -> bool:
        if not url:
            return False
        try:
            validated = validate_webhook_url(url)
            req = urllib.request.Request(
                validated,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "dlm-network-scheduler"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return 200 <= resp.status < 300
        except Exception:  # noqa: BLE001
            return False


def tick_scheduler(store: ScheduleStore, trigger: Callable[[dict[str, Any]], str]) -> list[str]:
    """Führt alle fälligen Schedules über `trigger(schedule)` aus."""
    started: list[str] = []
    for item in store.due_items():
        try:
            status = trigger(item)
            store.mark_run(item["schedule_id"], status)
            if status.startswith("skipped"):
                continue
            if item.get("webhook_url"):
                store.send_webhook(
                    str(item["webhook_url"]),
                    {"event": "schedule_triggered", "schedule_id": item["schedule_id"], "name": item["name"], "status": status},
                )
            started.append(item["schedule_id"])
        except Exception as exc:  # noqa: BLE001
            store.mark_run(item["schedule_id"], f"error:{str(exc)[:20]}")
    return started
