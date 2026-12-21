"""Tests für Streaming-Queue-Worker (`suite-engine`) und `GET/POST /api/jobs/{qjob_id}`."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

from dlm_network.suite_platform.worker import run_queue_worker
from dlm_network.suite_platform.worker_queue import WorkerQueue
from dlm_network.web.app import create_app


def test_worker_queue_streaming_and_api_lookup(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DLM_WORKER_MODE", "queue")
    monkeypatch.setenv("DLM_STATE_DIR", str(tmp_path / "state"))
    (tmp_path / "data" / "runs").mkdir(parents=True)
    (tmp_path / "reports").mkdir(parents=True)
    app = create_app(
        project_root=tmp_path,
        api_token="op-token-1234567890",
        auth_enabled=True,
        enable_scheduler_loop=False,
    )
    qdb = tmp_path / "state" / "suite_queue.db"
    queue = WorkerQueue(qdb)
    job = queue.enqueue(
        module_id="core-diagnostics",
        action_id="echo-test",
        label="Queue Echo Test",
        command=[sys.executable, "-c", "print('hello-from-engine')"],
    )
    jid = job["job_id"]
    rc = run_queue_worker(queue_db=qdb, workdir=tmp_path, worker_id="test-engine", poll_sec=0.5, max_jobs=1)
    assert rc == 0

    client = TestClient(app)
    r = client.get(f"/api/jobs/{jid}", headers={"Authorization": "Bearer op-token-1234567890"})
    assert r.status_code == 200
    body = r.json()["job"]
    assert body["status"] == "completed"
    assert "hello-from-engine" in "\n".join(body["logs"])


def test_worker_queue_cancel_via_api(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DLM_WORKER_MODE", "queue")
    monkeypatch.setenv("DLM_STATE_DIR", str(tmp_path / "state"))
    (tmp_path / "data" / "runs").mkdir(parents=True)
    (tmp_path / "reports").mkdir(parents=True)
    app = create_app(
        project_root=tmp_path,
        api_token="op-token-1234567890",
        auth_enabled=True,
        enable_scheduler_loop=False,
    )
    qdb = tmp_path / "state" / "suite_queue.db"
    job = WorkerQueue(qdb).enqueue(
        module_id="live-recon",
        action_id="auto-scan",
        label="Queued Cancel Test",
        command=[sys.executable, "-c", "print('never')"],
    )
    client = TestClient(app)
    r = client.post(f"/api/jobs/{job['job_id']}/cancel", headers={"Authorization": "Bearer op-token-1234567890"})
    assert r.status_code == 200
    assert r.json()["job"]["status"] == "cancelled"


def test_engine_capabilities_unlock_wifi_scan_in_queue_mode(tmp_path: Path, monkeypatch) -> None:
    import json, time

    from dlm_network.suite_platform.contracts import HardwareState
    from dlm_network.suite_platform.hardware import apply_engine_capabilities

    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)
    (state_dir / "engine_capabilities.json").write_text(
        json.dumps(
            {
                "worker_id": "suite-engine",
                "updated_ts": time.time(),
                "interfaces": [{"name": "wlan0", "ipv4": "192.0.2.10/24", "wireless": True, "state": "UP"}],
                "suite_tools": [{"tool": "suricata", "installed": True, "path": "/usr/bin/suricata"}],
            }
        ),
        encoding="utf-8",
    )
    hw = HardwareState(
        profile="software-only",
        interfaces=[],
        suite_tools=[{"tool": "suricata", "installed": False, "path": ""}],
    )
    merged = apply_engine_capabilities(hw, state_dir)
    assert merged.has_wifi_interface() is True
    assert merged.suite_tools[0]["installed"] is True
