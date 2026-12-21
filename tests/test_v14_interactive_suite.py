"""Tests für die `dlm-network` Interactive Suite (`suite_platform`, WebUI API, Security & Docker)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dlm_network.importers.esp32_marauder import ALLOWED_PASSIVE_COMMANDS
from dlm_network.suite_platform import (
    HardwareRequirement,
    HardwareState,
    build_default_registry,
)
from dlm_network.suite_platform.security import (
    safe_resolve_under,
    validate_duration,
    validate_interface_name,
    validate_port_profile,
    validate_safe_id,
    validate_serial_device,
    verify_token,
)
from dlm_network.web.app import create_app


def _make_hw(flipper: bool, marauder: bool) -> HardwareState:
    if flipper and marauder:
        prof = "flipper-marauder"
    elif flipper:
        prof = "flipper-only"
    elif marauder:
        prof = "marauder-only"
    else:
        prof = "software-only"
    return HardwareState(
        profile=prof,
        flipper_connected=flipper,
        marauder_connected=marauder,
        interfaces=[{"name": "wlan0", "ipv4": "10.0.0.2/24", "wireless": True, "state": "UP"}],
        suite_tools=[{"tool": "tshark", "installed": True}],
    )


def test_registry_discovers_all_core_and_optional_modules() -> None:
    reg = build_default_registry()
    ids = {m.module_id for m in reg.all_modules()}
    assert {
        "core-diagnostics",
        "live-recon",
        "pcap-forensics",
        "external-suite",
        "flipper-zero",
        "esp32-marauder",
    }.issubset(ids)


@pytest.mark.parametrize(
    ("flipper", "marauder", "flip_ok", "mar_ok"),
    [
        (False, False, False, False),
        (True, False, True, True),
        (False, True, False, True),
        (True, True, True, True),
    ],
)
def test_hardware_profile_matrix(flipper: bool, marauder: bool, flip_ok: bool, mar_ok: bool) -> None:
    reg = build_default_registry()
    hw = _make_hw(flipper, marauder)
    by_id = {m["module_id"]: m for m in reg.describe_all(hw)}
    assert by_id["core-diagnostics"]["available"] is True
    assert by_id["live-recon"]["available"] is True
    assert by_id["pcap-forensics"]["available"] is True
    assert by_id["external-suite"]["available"] is True
    assert by_id["flipper-zero"]["available"] is flip_ok
    assert by_id["esp32-marauder"]["available"] is mar_ok


def test_marauder_module_enforces_passive_allowlist() -> None:
    reg = build_default_registry()
    mod = reg.get("esp32-marauder")
    assert mod is not None
    argv = mod.build_command(
        "passive-capture",
        {"serial_port": "/dev/ttyACM0", "mode": "scanap", "duration": 15},
        [sys.executable, "-m", "dlm_network.main"],
    )
    assert "--live" in argv and "scanap" in argv
    assert "attack" not in ALLOWED_PASSIVE_COMMANDS
    with pytest.raises(ValueError):
        mod.build_command("passive-capture", {"serial_port": "/dev/ttyACM0", "mode": "evilportal"}, ["dlm"])
    with pytest.raises(ValueError):
        mod.build_command("passive-capture", {"serial_port": "/etc/passwd", "mode": "scanap"}, ["dlm"])


def test_security_validators_block_injection_and_traversal(tmp_path: Path) -> None:
    assert verify_token("secret-token-1234567890", "secret-token-1234567890") is True
    assert verify_token("wrong", "secret-token-1234567890") is False

    base = tmp_path / "reports"
    base.mkdir()
    ok_file = base / "report_ok.md"
    ok_file.write_text("# OK\n", encoding="utf-8")
    assert safe_resolve_under(base, "report_ok.md") == ok_file.resolve()

    with pytest.raises(ValueError):
        safe_resolve_under(base, "../etc/passwd")
    with pytest.raises(ValueError):
        safe_resolve_under(base, "/etc/passwd")
    with pytest.raises(ValueError):
        validate_interface_name("wlan0; rm -rf /")
    with pytest.raises(ValueError):
        validate_safe_id("../runs")
    with pytest.raises(ValueError):
        validate_duration(2)
    with pytest.raises(ValueError):
        validate_port_profile("nuclear")
    with pytest.raises(ValueError):
        validate_serial_device("/dev/sda1")


def test_fastapi_auth_endpoints_headers_and_traversal(tmp_path: Path) -> None:
    runs_dir = tmp_path / "data" / "runs" / "auto_test_01"
    runs_dir.mkdir(parents=True)
    (runs_dir / "summary.json").write_text(
        json.dumps(
            {
                "metadata": {"mode": "iface", "profile": "ctf-active"},
                "passive_capture": {"stats": {"packet_count": 42}, "passive_hosts": [{"ip": "10.0.0.5"}]},
                "recon_advisor": {"risk_level": "LOW", "risk_score": 5, "findings": []},
                "finding_validation": {"adjusted_risk_level": "LOW", "adjusted_risk_score": 5, "counts_by_verdict": {}, "results": []},
                "run_self_validation": {"ok": True, "manifest_verified": 3, "manifest_failed": 0},
            }
        ),
        encoding="utf-8",
    )
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    (reports_dir / "report_auto_test_01.md").write_text("# Report\n", encoding="utf-8")

    token = "unit-test-token-0123456789abcdef"
    app = create_app(project_root=tmp_path, api_token=token, auth_enabled=True)
    client = TestClient(app)

    # Public shell, static assets & healthcheck + security headers
    idx = client.get("/")
    assert idx.status_code == 200 and "dlm-network" in idx.text
    assert client.get("/static/app.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    hz = client.get("/healthz")
    assert hz.status_code == 200 and hz.json()["ok"] is True
    assert hz.headers.get("X-Content-Type-Options") == "nosniff"
    assert hz.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert "Content-Security-Policy" in hz.headers

    # Unauthenticated blocked
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/modules").status_code == 401

    # Login sets HttpOnly cookie
    bad = client.post("/api/auth/login", json={"token": "invalid-token-123"})
    assert bad.status_code == 401
    ok = client.post("/api/auth/login", json={"token": token})
    assert ok.status_code == 200 and ok.json()["authenticated"] is True

    # Authenticated overview, modules, runs & reports
    ov = client.get("/api/overview?profile=software-only")
    assert ov.status_code == 200
    assert ov.json()["hardware"]["profile"] == "software-only"
    assert ov.json()["runs_total"] == 1
    assert ov.json()["latest_run"]["packets"] == 42

    mods = client.get("/api/modules?profile=flipper-marauder")
    assert mods.status_code == 200
    assert len(mods.json()["modules"]) >= 6

    rd = client.get("/api/runs/auto_test_01")
    assert rd.status_code == 200 and rd.json()["card"]["hosts"] == 1

    rep = client.get("/api/reports/report_auto_test_01.md")
    assert rep.status_code == 200 and "# Report" in rep.text

    # Traversal rejected
    assert client.get("/api/reports/..%2F..%2Fetc%2Fpasswd").status_code in (400, 404)
    assert client.get("/api/runs/..%2Fsecret").status_code in (400, 404)

    # Disallow Marauder live action when hardware not connected (using forced software-only test)
    bad_action = client.post(
        "/api/modules/esp32-marauder/actions/passive-capture",
        json={"params": {"serial_port": "/dev/ttyACM0", "mode": "evilportal", "duration": 10}},
    )
    assert bad_action.status_code in (400, 409)

    # WebSocket rejects unauthenticated token and accepts valid token
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/events?token=wrong"):
            pass
    with client.websocket_connect(f"/ws/events?token={token}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello"


def test_docker_compose_and_hygiene_files_present() -> None:
    root = Path(__file__).resolve().parents[1]
    assert (root / "docker-compose.yml").is_file()
    assert (root / "docker-compose.override.example.yml").is_file()
    assert (root / ".env.example").is_file()
    assert (root / ".dockerignore").is_file()
    assert (root / "deploy" / "docker" / "Dockerfile.api").is_file()
    assert (root / "deploy" / "docker" / "Dockerfile.engine").is_file()
    assert (root / "deploy" / "config" / "suite.yaml.example").is_file()
    assert (root / "docs" / "suite_architecture.md").is_file()

    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "127.0.0.1" in compose
    assert "no-new-privileges:true" in compose
    assert "read_only: true" in compose
