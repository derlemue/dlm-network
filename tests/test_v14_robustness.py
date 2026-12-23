"""Regressionstests: Abbruch/Rollback, Worker-Timeouts, verwaiste Jobs und Zeitplan-Persistenz."""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from dlm_network.suite_platform import worker as worker_mod
from dlm_network.suite_platform.scheduler import ScheduleStore, tick_scheduler
from dlm_network.suite_platform.worker_queue import WorkerQueue

ROOT = Path(__file__).resolve().parents[1]
STUBBORN = "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);print('pid',__import__('os').getpid(),flush=True);time.sleep(60)"


def _env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONUNBUFFERED": "1"}


def _enqueue(q: WorkerQueue, command: list[str]) -> str:
    return q.enqueue(module_id="m", action_id="a", label="l", command=command)["job_id"]


def _wait_for(cond, timeout: float = 20.0) -> None:
    end = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < end, "Zeitüberschreitung im Test"
        time.sleep(0.05)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_auto_sigterm_runs_rollback(tmp_path: Path) -> None:
    cfg = tmp_path / "target.yaml"
    text = (ROOT / "config" / "target.yaml.example").read_text(encoding="utf-8")
    cfg.write_text(re.sub(r"/home/[^/\s]+/dlm-network", str(tmp_path), text), encoding="utf-8")
    script = tmp_path / "run_auto.py"
    script.write_text(
        "import sys,time\n"
        "import dlm_network.main as m\n"
        "def fake(self, target=None):\n"
        "    try:\n"
        "        print('READY', flush=True); time.sleep(30)\n"
        "    finally:\n"
        "        print('ROLLBACK-START', flush=True); time.sleep(1); print('ROLLBACK-ENDE', flush=True)\n"
        "m.AdaptiveOrchestrator.execute = fake\n"
        "sys.exit(m.main(['auto','--dry-run','--no-pdf','--no-color','-c',sys.argv[1]]))\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(script), str(cfg)], cwd=tmp_path, env=_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        assert proc.stdout is not None
        seen = ""
        for line in proc.stdout:
            seen += line
            if "READY" in line:
                proc.send_signal(signal.SIGTERM)
            if "ROLLBACK-START" in line:
                proc.send_signal(signal.SIGTERM)  # zweites Signal darf den Rollback nicht abbrechen
        assert proc.wait(timeout=20) == 143, seen
        assert "ROLLBACK-ENDE" in seen
    finally:
        if proc.poll() is None:
            proc.kill()


def test_job_timeout_follows_capture_duration() -> None:
    base = worker_mod.BASE_TIMEOUT_SEC
    assert worker_mod.job_timeout_sec(["x", "auto", "wlan0", "-d", "14400"]) == base + 14400
    assert worker_mod.job_timeout_sec(["x", "--duration=60", "--scale", "2"]) == base + 120
    assert worker_mod.job_timeout_sec(["x", "check-deps"]) == base
    assert worker_mod.job_timeout_sec(["x", "-d", "kaputt"]) == base


def test_timeout_kills_process_that_ignores_sigterm(tmp_path: Path) -> None:
    q = WorkerQueue(tmp_path / "q.db")
    jid = _enqueue(q, ["x"])
    rc, out = worker_mod._run_streaming(q, jid, [sys.executable, "-c", STUBBORN], tmp_path, timeout_sec=2, grace_sec=0.5)
    assert rc != 0
    assert "[WORKER TIMEOUT]" in out
    pid = int(next(ln for ln in out.splitlines() if ln.startswith("pid ")).split()[1])
    assert not _alive(pid)


def test_shutdown_event_stops_running_job(tmp_path: Path) -> None:
    q = WorkerQueue(tmp_path / "q.db")
    evt = threading.Event()
    threading.Timer(0.5, evt.set).start()
    t0 = time.monotonic()
    rc, out = worker_mod._run_streaming(q, _enqueue(q, ["x"]), ["sleep", "30"], tmp_path, shutdown_evt=evt)
    assert rc != 0 and "[WORKER SHUTDOWN]" in out
    assert time.monotonic() - t0 < 10


def test_worker_process_sigterm_marks_job_failed_and_lets_it_clean_up(tmp_path: Path) -> None:
    db = tmp_path / "q.db"
    q = WorkerQueue(db)
    marker = tmp_path / "rollback.txt"
    ready = tmp_path / "ready"
    child = (
        "import signal,sys,time,pathlib\n"
        f"def h(*a): time.sleep(.5); pathlib.Path({str(marker)!r}).write_text('ok'); sys.exit(1)\n"
        f"signal.signal(signal.SIGTERM,h); pathlib.Path({str(ready)!r}).write_text('1'); time.sleep(60)"
    )
    jid = _enqueue(q, [sys.executable, "-c", child])
    code = f"from pathlib import Path; from dlm_network.suite_platform.worker import run_queue_worker as r; raise SystemExit(r(queue_db=Path({str(db)!r}), workdir=Path({str(tmp_path)!r}), poll_sec=.5))"
    proc = subprocess.Popen([sys.executable, "-c", code], env=_env())
    try:
        _wait_for(ready.exists)
        proc.terminate()
        assert proc.wait(timeout=20) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
    assert marker.read_text() == "ok"
    assert q.get_job(jid)["status"] == "failed"


def test_orphaned_jobs_recovered_for_own_worker_only(tmp_path: Path) -> None:
    q = WorkerQueue(tmp_path / "q.db")
    mine, other = _enqueue(q, ["a"]), _enqueue(q, ["b"])
    q.claim_next("suite-engine")
    q.claim_next("anderer-worker")
    waiting = _enqueue(q, ["c"])
    assert q.recover_orphans("suite-engine") == 1
    job = q.get_job(mine)
    assert job["status"] == "failed" and "[WORKER RESTART]" in "\n".join(job["logs"])
    assert q.get_job(other)["status"] == "running"
    assert q.get_job(waiting)["status"] == "queued"
    assert q.delete_job(mine) == "deleted"


def test_queue_closes_database_connections(tmp_path: Path) -> None:
    q = WorkerQueue(tmp_path / "q.db")
    with q._conn() as con:
        con.execute("SELECT 1")
    with pytest.raises(Exception, match="closed"):
        con.execute("SELECT 1")


def test_schedule_skips_while_previous_run_is_active(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from dlm_network.web.app import create_app

    monkeypatch.setenv("DLM_WORKER_MODE", "queue")
    monkeypatch.setenv("DLM_STATE_DIR", str(tmp_path / "state"))
    (tmp_path / "data" / "runs").mkdir(parents=True)
    (tmp_path / "reports").mkdir()
    app = create_app(project_root=tmp_path, api_token="op-token-1234567890", auth_enabled=True, enable_scheduler_loop=False)
    c = TestClient(app, headers={"Authorization": "Bearer op-token-1234567890"})
    sid = c.post("/api/schedules", json={"name": "S", "module_id": "core-diagnostics", "action_id": "check-deps", "interval_minutes": 60}).json()["schedule"]["schedule_id"]
    q = WorkerQueue(tmp_path / "state" / "suite_queue.db")

    assert c.post(f"/api/schedules/{sid}/run").json()["status"] == "triggered"
    assert c.post(f"/api/schedules/{sid}/run").json()["status"] == "skipped:active"
    assert len(q.list_jobs()) == 1
    assert c.get("/api/schedules").json()["schedules"][0]["run_count"] == 1

    q.complete(q.list_jobs()[0]["job_id"], returncode=0)
    assert c.post(f"/api/schedules/{sid}/run").json()["status"] == "triggered"


def test_skipped_schedule_sends_no_webhook(tmp_path: Path, monkeypatch) -> None:
    store = ScheduleStore(tmp_path / "s.json")
    store.create(name="n", module_id="m", action_id="a", params={}, interval_minutes=5, webhook_url="https://example.com/hook")
    sent: list[str] = []
    monkeypatch.setattr(store, "send_webhook", lambda url, payload: sent.append(url) or True)
    assert tick_scheduler(store, lambda _i: "skipped:active") == []
    assert sent == []
    assert store.list_all()[0]["last_status"] == "skipped:active"


@pytest.mark.parametrize("broken", ['[{"schedule_id": "x"', '{"a": 1}', '["text"]'])
def test_corrupt_schedule_file_is_preserved(tmp_path: Path, broken: str) -> None:
    path = tmp_path / "schedules.json"
    path.write_text(broken, encoding="utf-8")
    store = ScheduleStore(path)
    store.create(name="neu", module_id="m", action_id="a", params={}, interval_minutes=5)
    backups = list(tmp_path.glob("schedules.json.corrupt-*"))
    assert len(backups) == 1 and backups[0].read_text(encoding="utf-8") == broken
    assert len(json.loads(path.read_text(encoding="utf-8"))) == 1
    assert not list(tmp_path.glob(".schedules.*.tmp"))


def test_unreadable_schedule_file_is_not_overwritten(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "schedules.json"
    path.write_text("[]", encoding="utf-8")

    def deny(self) -> None:
        raise PermissionError("kein Zugriff")

    monkeypatch.setattr(ScheduleStore, "_load", deny)
    store = ScheduleStore(path)
    with pytest.raises(OSError):
        store.create(name="neu", module_id="m", action_id="a", params={}, interval_minutes=5)
    assert path.read_text(encoding="utf-8") == "[]"
