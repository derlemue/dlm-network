"""Tests für den sicheren WebUI-Konfigurationseditor (`config/target.yaml`)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from dlm_network.suite_platform.config_manager import SECRET_MASK
from dlm_network.web.app import create_app


def _seed_project(tmp_path: Path) -> Path:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir(parents=True)
    (tmp_path / "data" / "runs").mkdir(parents=True)
    (tmp_path / "reports").mkdir(parents=True)
    (cfg_dir / "target.yaml").write_text(
        "target:\n"
        "  mode: wifi-psk\n"
        "  profile: recon\n"
        "  interface: wlan0\n"
        "  target_ssid: LabNet\n"
        "  target_bssid: AA:BB:CC:11:22:33\n"
        "  wifi_psk: SuperSecretLabKey123\n"
        "capture:\n"
        "  duration_sec: 120\n"
        "  backend: tshark\n"
        "  max_packets: 0\n"
        "probe:\n"
        "  port_scan:\n"
        "    enabled: true\n"
        "    ports: [22, 80, 443]\n",
        encoding="utf-8",
    )
    return tmp_path


def test_config_masks_secret_and_preserves_on_save(tmp_path: Path) -> None:
    root = _seed_project(tmp_path)
    app = create_app(
        project_root=root,
        api_token="op-token-1234567890",
        viewer_token="vw-token-1234567890",
        auth_enabled=True,
        enable_scheduler_loop=False,
    )
    client = TestClient(app)
    op = {"Authorization": "Bearer op-token-1234567890"}
    vw = {"Authorization": "Bearer vw-token-1234567890"}

    # GET masks wifi_psk for both viewer & operator
    r = client.get("/api/config", headers=vw)
    assert r.status_code == 200
    body = r.json()
    assert body["has_wifi_psk"] is True
    assert body["data"]["target"]["wifi_psk"] == SECRET_MASK
    assert "SuperSecretLabKey123" not in body["yaml_text"]

    # Viewer cannot mutate config
    assert client.put("/api/config", headers=vw, json={"data": {"capture": {"duration_sec": 300}}}).status_code == 403

    # Operator updates duration via form without touching PSK -> secret preserved & .bak created
    r_save = client.put("/api/config", headers=op, json={"data": {"capture": {"duration_sec": 300}}})
    assert r_save.status_code == 200
    assert r_save.json()["backup_exists"] is True
    assert r_save.json()["has_wifi_psk"] is True
    raw_disk = (root / "config" / "target.yaml").read_text(encoding="utf-8")
    assert "duration_sec: 300" in raw_disk
    assert "SuperSecretLabKey123" in raw_disk

    # Restore backup reverts duration back to 120
    r_rest = client.post("/api/config/restore-backup", headers=op)
    assert r_rest.status_code == 200
    assert r_rest.json()["data"]["capture"]["duration_sec"] == 120

    # Explicit clear removes PSK
    r_clr = client.put("/api/config", headers=op, json={"yaml_text": body["yaml_text"], "clear_wifi_psk": True})
    assert r_clr.status_code == 200
    assert r_clr.json()["has_wifi_psk"] is False
    assert "SuperSecretLabKey123" not in (root / "config" / "target.yaml").read_text(encoding="utf-8")

    # Audit log never leaks secrets
    audit_txt = (root / "data" / "audit.jsonl").read_text(encoding="utf-8")
    assert "SuperSecretLabKey123" not in audit_txt
    assert "config.update" in audit_txt
    assert "config.restore_backup" in audit_txt


def test_config_validation_rejects_invalid_values(tmp_path: Path) -> None:
    root = _seed_project(tmp_path)
    app = create_app(
        project_root=root,
        api_token="op-token-1234567890",
        auth_enabled=True,
        enable_scheduler_loop=False,
    )
    client = TestClient(app)
    op = {"Authorization": "Bearer op-token-1234567890"}

    r_bad = client.post(
        "/api/config/validate",
        headers=op,
        json={"data": {"target": {"mode": "invalid-mode", "target_bssid": "not-a-mac"}, "capture": {"duration_sec": 99999}}},
    )
    assert r_bad.status_code == 200
    res = r_bad.json()
    assert res["valid"] is False
    assert len(res["errors"]) >= 3

    r_put_bad = client.put("/api/config", headers=op, json={"data": {"probe": {"port_scan": {"ports": [70000]}}}})
    assert r_put_bad.status_code == 400


def test_load_and_validate_config_overrides_host_paths_from_env(tmp_path: Path, monkeypatch) -> None:
    from dlm_network.main import load_and_validate_config

    cfg_file = tmp_path / "target.yaml"
    cfg_file.write_text(
        "target:\n"
        "  mode: iface\n"
        "  profile: passive\n"
        "  interface: eth0\n"
        "paths:\n"
        "  base_dir: /nonexistent/host/path\n"
        "  data_runs_dir: /nonexistent/host/path/data/runs\n"
        "  reports_dir: /nonexistent/host/path/reports\n"
        "  log_file: /nonexistent/host/path/logs/execution.log\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("DLM_PROJECT_ROOT", "/app")
    monkeypatch.setenv("DLM_DATA_DIR", "/app/data")
    monkeypatch.setenv("DLM_REPORTS_DIR", "/app/reports")
    monkeypatch.setenv("DLM_STATE_DIR", "/app/state")

    cfg = load_and_validate_config(cfg_file, dry_run=True)
    assert str(cfg["paths"]["base_dir"]) == "/app"
    assert str(cfg["paths"]["data_runs_dir"]) == "/app/data/runs"
    assert str(cfg["paths"]["reports_dir"]) == "/app/reports"
    assert str(cfg["paths"]["log_file"]) == "/app/state/logs/execution.log"
