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


def test_job_cleanup_and_single_delete(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DLM_WORKER_MODE", "queue")
    monkeypatch.setenv("DLM_STATE_DIR", str(tmp_path / "state"))
    (tmp_path / "data" / "runs").mkdir(parents=True)
    (tmp_path / "reports").mkdir(parents=True)
    app = create_app(
        project_root=tmp_path,
        api_token="op-token-1234567890",
        viewer_token="vw-token-1234567890",
        auth_enabled=True,
        enable_scheduler_loop=False,
    )
    q = WorkerQueue(tmp_path / "state" / "suite_queue.db")
    j_active = q.enqueue(module_id="live-recon", action_id="auto-scan", label="Active", command=["echo"])
    j_done = q.enqueue(module_id="core-diagnostics", action_id="check-deps", label="Done", command=["echo"])
    j_fail = q.enqueue(module_id="core-diagnostics", action_id="check-deps", label="Fail", command=["echo"])
    j_cancel = q.enqueue(module_id="core-diagnostics", action_id="check-deps", label="Cancel", command=["echo"])
    q.complete(j_done["job_id"], returncode=0)
    q.complete(j_fail["job_id"], returncode=1)
    q.cancel_job(j_cancel["job_id"])

    client = TestClient(app)
    op = {"Authorization": "Bearer op-token-1234567890"}
    vw = {"Authorization": "Bearer vw-token-1234567890"}

    # Viewer forbidden
    assert client.post("/api/jobs/cleanup", headers=vw, json={"scope": "finished"}).status_code == 403
    assert client.delete(f"/api/jobs/{j_done['job_id']}", headers=vw).status_code == 403

    # Active job protected
    assert client.delete(f"/api/jobs/{j_active['job_id']}", headers=op).status_code == 409

    # Single delete on completed job
    assert client.delete(f"/api/jobs/{j_done['job_id']}", headers=op).status_code == 200
    assert client.get(f"/api/jobs/{j_done['job_id']}", headers=op).status_code == 404

    # Bulk cleanup removes failed & cancelled, preserves active queued job
    r = client.post("/api/jobs/cleanup", headers=op, json={"scope": "failed_cancelled"})
    assert r.status_code == 200
    assert r.json()["deleted_total"] == 2
    remaining = [j["job_id"] for j in q.list_jobs()]
    assert remaining == [j_active["job_id"]]


def test_local_timezone_europe_berlin_timestamps(tmp_path: Path, monkeypatch) -> None:
    from dlm_network.suite_platform.audit import AuditLogger
    from dlm_network.utils import local_now_iso, local_stamp

    monkeypatch.setenv("TZ", "Europe/Berlin")
    monkeypatch.setenv("DLM_TIMEZONE", "Europe/Berlin")
    iso = local_now_iso()
    assert iso.endswith("+01:00") or iso.endswith("+02:00"), iso
    assert len(local_stamp()) == 15

    q = WorkerQueue(tmp_path / "tz.db")
    j = q.enqueue(module_id="core-diagnostics", action_id="check-deps", label="TZ", command=["echo"])
    assert j["created_at"].endswith("+01:00") or j["created_at"].endswith("+02:00")
    assert j["job_id"].startswith(f"qjob_{local_stamp()[:11]}")

    aud = AuditLogger(tmp_path / "audit.jsonl")
    entry = aud.record(action="tz.check", role="operator")
    assert entry["ts"].endswith("+01:00") or entry["ts"].endswith("+02:00")
