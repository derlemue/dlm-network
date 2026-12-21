"""Tests für alle Top-10 Features der `dlm-network v14.0.0-alpha2` Interactive Suite."""

from __future__ import annotations

import json
import zipfile
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dlm_network.suite_platform import build_default_registry
from dlm_network.suite_platform.analytics import validate_upload_bytes
from dlm_network.suite_platform.worker_queue import WorkerQueue
from dlm_network.web.app import create_app


def _seed_run(root: Path, run_id: str, *, packets: int, bssid: str, risk: int) -> None:
    rd = root / "data" / "runs" / run_id
    (rd / "suite_suricata").mkdir(parents=True, exist_ok=True)
    (rd / "suite_zeek").mkdir(parents=True, exist_ok=True)
    (rd / "exports").mkdir(parents=True, exist_ok=True)
    (rd / "summary.json").write_text(
        json.dumps(
            {
                "metadata": {"mode": "iface", "profile": "ctf-active"},
                "dhcp": {"assigned_ip": "10.0.0.2", "gateways": ["10.0.0.1"], "dns_servers": ["10.0.0.53"]},
                "passive_capture": {
                    "stats": {"packet_count": packets},
                    "passive_hosts": [{"ip": "10.0.0.10"}],
                    "hardware_sensors": {
                        "esp32_marauder": {
                            "ap_count": 1,
                            "hidden_ap_count": 0,
                            "ble_count": 1,
                            "cycles_completed": 5,
                            "access_points": [{"bssid": bssid, "channel": 6, "rssi": -62}],
                            "ble_devices": [{"mac": "aa:bb:cc:dd:ee:01", "name": "Sensor"}],
                        }
                    },
                },
                "rf_lan_correlation": {
                    "physical_ap_clusters": [{"base_mac": bssid[:14], "bssid_count": 1, "exact_lan_match": True}]
                },
                "correlated_assets": [{"ip": "10.0.0.10", "mac": "02:11:22:33:44:55", "vendor": "Lab", "os_guess": "Linux"}],
                "recon_advisor": {"risk_level": "LOW", "risk_score": risk, "findings": []},
                "finding_validation": {"adjusted_risk_level": "LOW", "adjusted_risk_score": risk, "counts_by_verdict": {}, "results": []},
                "run_self_validation": {"ok": True, "manifest_verified": 2, "manifest_failed": 0},
            }
        ),
        encoding="utf-8",
    )
    (rd / "suite_suricata" / "eve.json").write_text(
        json.dumps({"event_type": "alert", "timestamp": "2026-12-21T10:00:00", "src_ip": "10.0.0.10", "dest_ip": "10.0.0.1", "alert": {"signature_id": 2200074, "signature": "SURICATA TCPv4 invalid checksum", "severity": 3}}) + "\n"
        + json.dumps({"event_type": "alert", "timestamp": "2026-12-21T10:00:01", "src_ip": "10.0.0.10", "dest_ip": "10.0.0.1", "alert": {"signature_id": 2200121, "signature": "SURICATA Ethertype unknown", "severity": 3}}) + "\n",
        encoding="utf-8",
    )
    (rd / "suite_zeek" / "conn.log").write_text(
        "#fields\tts\tuid\tid.orig_h\tid.resp_h\n1700000000\tC1\t10.0.0.10\t10.0.0.1\n",
        encoding="utf-8",
    )
    (rd / "exports" / "iocs.json").write_text("[]\n", encoding="utf-8")
    reps = root / "reports"
    reps.mkdir(exist_ok=True)
    (reps / f"report_{run_id}.md").write_text(f"# Report {run_id}\n", encoding="utf-8")


def test_top10_all_apis_rbac_audit_upload_diff_topology_bundle_and_scheduler(tmp_path: Path) -> None:
    _seed_run(tmp_path, "auto_20261221_010000", packets=100, bssid="02:aa:bb:cc:dd:01", risk=10)
    _seed_run(tmp_path, "auto_20261221_020000", packets=180, bssid="02:aa:bb:cc:dd:02", risk=15)

    op_tok = "operator-token-0123456789abcdef"
    vw_tok = "viewer-token-0123456789abcdefgh"
    app = create_app(
        project_root=tmp_path,
        api_token=op_tok,
        viewer_token=vw_tok,
        auth_enabled=True,
        enable_scheduler_loop=False,
    )
    c = TestClient(app)

    # All 8 drop-in modules discovered (incl. new run-diff & hardware-health)
    reg = build_default_registry()
    assert {"run-diff", "hardware-health"}.issubset({m.module_id for m in reg.all_modules()})

    # #10 RBAC: Viewer can read, cannot mutate
    assert c.post("/api/auth/login", json={"token": vw_tok}).json()["role"] == "viewer"
    assert c.get("/api/runs").status_code == 200
    assert c.post("/api/schedules", json={"name": "No", "module_id": "core-diagnostics", "action_id": "check-deps"}).status_code == 403
    assert c.post("/api/uploads", files={"file": ("bad.sh", b"echo hi", "text/plain")}).status_code == 403

    # Switch to Operator
    assert c.post("/api/auth/login", json={"token": op_tok}).json()["role"] == "operator"

    # #1 Upload magic-byte validation & PCAP save
    bad_up = c.post("/api/uploads", files={"file": ("fake.pcap", b"not-a-pcap", "application/octet-stream")}, data={"auto_analyze": "false"})
    assert bad_up.status_code == 400
    ok_up = c.post("/api/uploads", files={"file": ("sample.pcap", b"\xd4\xc3\xb2\xa1" + b"\x00" * 20, "application/octet-stream")}, data={"auto_analyze": "false"})
    assert ok_up.status_code == 200 and ok_up.json()["kind"] == "pcap"

    # #2 Topology graph
    topo = c.get("/api/runs/auto_20261221_020000/topology").json()
    assert topo["counts"]["total_nodes"] >= 3 and topo["counts"]["aps"] == 1

    # #3 RF Telemetry + Baseline Delta
    tel = c.get("/api/hardware/telemetry").json()
    assert tel["ap_count"] == 1 and tel["new_aps_vs_baseline"] == 1

    # #4 Run Diff
    df = c.get("/api/runs/diff?a=auto_20261221_010000&b=auto_20261221_020000").json()
    assert df["risk_delta"] == 5 and df["rf_delta"]["aps_added"] == 1

    # #5 Schedules CRUD
    sc = c.post("/api/schedules", json={"name": "Daily Check", "module_id": "core-diagnostics", "action_id": "check-deps", "interval_minutes": 60})
    assert sc.status_code == 200
    sid = sc.json()["schedule"]["schedule_id"]
    assert len(c.get("/api/schedules").json()["schedules"]) == 1
    assert c.patch(f"/api/schedules/{sid}", json={"enabled": False}).json()["schedule"]["enabled"] is False
    assert c.delete(f"/api/schedules/{sid}").status_code == 200

    # #6 Signed DFIR ZIP Bundle
    zp = c.get("/api/runs/auto_20261221_020000/bundle.zip")
    assert zp.status_code == 200
    with zipfile.ZipFile(BytesIO(zp.content)) as zf:
        names = set(zf.namelist())
        assert "summary.json" in names and "MANIFEST_SHA256.txt" in names and "exports/iocs.json" in names

    # #8 USB Health endpoint (non-destructive)
    uh = c.get("/api/hardware/health?probe=false")
    assert uh.status_code == 200 and "sensors" in uh.json()

    # #9 Suite Log Explorer (Suricata offload filter + Zeek log reader)
    sl_s = c.get("/api/runs/auto_20261221_020000/suite-logs?engine=suricata&hide_offload=true").json()
    assert sl_s["offload_hidden"] == 1 and len(sl_s["rows"]) == 1
    sl_z = c.get("/api/runs/auto_20261221_020000/suite-logs?engine=zeek&file=conn.log").json()
    assert sl_z["available"] is True and len(sl_z["rows"]) == 1

    # #10 Audit Log recorded events
    aud = c.get("/api/audit?limit=20").json()
    assert len(aud["events"]) >= 4


def test_worker_queue_roundtrip(tmp_path: Path) -> None:
    wq = WorkerQueue(tmp_path / "suite_queue.db")
    j = wq.enqueue(module_id="core-diagnostics", action_id="check-deps", label="Check", command=["echo", "ok"])
    claimed = wq.claim_next(worker_id="test-worker")
    assert claimed is not None and claimed["job_id"] == j["job_id"]
    wq.complete(j["job_id"], returncode=0, log_tail="ok")
    assert wq.stats()["completed"] == 1


def test_upload_rejects_scripts() -> None:
    with pytest.raises(ValueError):
        validate_upload_bytes("evil.sh", b"#!/bin/sh")


def test_interactive_report_csp_viewer_order_and_dynamic_version(tmp_path: Path) -> None:
    from dlm_network import __version__
    from dlm_network.interactive_html import render_interactive_html
    from dlm_network.web.app import create_app

    (tmp_path / "data" / "runs").mkdir(parents=True)
    rep_dir = tmp_path / "reports"
    rep_dir.mkdir(parents=True)
    sample = {
        "metadata": {"run_id": "20261221_test", "mode": "iface", "profile": "recon"},
        "recon_advisor": {"risk_level": "MEDIUM", "risk_score": 25, "findings": []},
        "passive_capture": {"stats": {"packet_count": 42}},
    }
    html_out = render_interactive_html(sample)
    assert f"dlm-network v{__version__}" in html_out
    assert "onclick=" not in html_out
    assert "data-zoom=" in html_out
    (rep_dir / "report_20261221_test_interactive.html").write_text(html_out, encoding="utf-8")

    app = create_app(project_root=tmp_path, api_token="op-token-1234567890", auth_enabled=True, enable_scheduler_loop=False)
    client = TestClient(app)

    shell = client.get("/")
    assert shell.status_code == 200
    assert "script-src 'self'" in shell.headers["content-security-policy"]
    assert shell.text.index('id="viewer-card"') < shell.text.index('id="reports-tbody"')

    rep = client.get("/api/reports/report_20261221_test_interactive.html", headers={"Authorization": "Bearer op-token-1234567890"})
    assert rep.status_code == 200
    csp = rep.headers["content-security-policy"]
    assert "script-src 'unsafe-inline'" in csp
    assert "connect-src 'none'" in csp


def test_tshark4_packet_count_and_risk_score_fallback(tmp_path: Path):
    """TShark 4.x `io,phs` without a `frame` row must still resolve `total_packets` and `overall_risk_score`."""
    from dlm_network.interactive_html import render_interactive_html
    from dlm_network.web.app import _extract_packet_count, _safe_run_summary_card

    phs = (
        "===================================================================\n"
        "Protocol Hierarchy Statistics\n"
        "Filter: \n\n"
        "eth                                      frames:15270 bytes:7826973\n"
        "  ip                                     frames:15142 bytes:7810148\n"
    )
    assert _extract_packet_count({"total_packets": 0, "protocol_hierarchy_raw": phs}) == 15270

    run_dir = tmp_path / "auto_20261221_phs"
    run_dir.mkdir(parents=True)
    summary = {
        "metadata": {"run_id": "20261221_phs", "mode": "iface", "profile": "auto:A4.2"},
        "recon_advisor": {"risk_level": "LOW", "overall_risk_score": 10, "findings": []},
        "passive_capture": {"stats": {"total_packets": 0, "protocol_hierarchy_raw": phs}},
    }
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    card = _safe_run_summary_card(run_dir)
    assert card["packets"] == 15270
    assert card["risk_score"] == 10
    assert card["adjusted_risk_score"] == 10

    html_out = render_interactive_html(summary)
    assert "frames:(\\d+)" in html_out
    assert "protocol_hierarchy_raw.match(" in html_out


def test_suite_install_plan_endpoint_and_ui(tmp_path: Path):
    """Install-Plan API classifies CLI vs GUI tools and WebUI exposes install modal."""
    from dlm_network.suite_integration import build_suite_install_plan
    from dlm_network.web.app import create_app

    sample_tools = [
        {"tool": "tshark", "installed": True, "path": "/usr/bin/tshark", "role": "CLI", "install_hint": "sudo apt install tshark"},
        {"tool": "zeek", "installed": False, "path": "", "role": "Flow", "install_hint": "https://zeek.org/get-zeek/"},
        {"tool": "wireshark", "installed": False, "path": "", "role": "GUI", "install_hint": "sudo apt install wireshark"},
    ]
    plan = build_suite_install_plan(sample_tools)
    assert plan["tools_ok"] == 1
    assert plan["tools_total"] == 3
    assert plan["all_installed"] is False
    assert plan["missing_cli"] == ["zeek"]
    assert plan["missing_gui"] == ["wireshark"]
    assert plan["apt_install_cmd"] == "sudo apt-get install -y wireshark"
    assert "install_postcapture_tools.sh --all" in plan["host_install_all_cmd"]

    (tmp_path / "data" / "runs").mkdir(parents=True)
    (tmp_path / "reports").mkdir(parents=True)
    app = create_app(project_root=tmp_path, api_token="op-token-1234567890", auth_enabled=True, enable_scheduler_loop=False)
    client = TestClient(app)

    resp = client.get("/api/suite/install-plan", headers={"Authorization": "Bearer op-token-1234567890"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["tools_total"] == 9
    assert "host_install_all_cmd" in body
    assert "container_note" in body

    shell = client.get("/")
    assert shell.status_code == 200
    assert 'id="suite-install-btn"' in shell.text
    assert 'id="suite-install-modal"' in shell.text


def test_dynamic_version_and_reporter_analytics_fallbacks(tmp_path: Path):
    """Reporter & run-diff use dynamic `__version__`, TShark 4.x `io,phs` fallback and `overall_risk_score`."""
    from dlm_network import __version__
    from dlm_network.cli_ui import TerminalUI
    from dlm_network.main import TOOL_VERSION
    from dlm_network.reporter import ReportGenerator, _extract_packet_count, _extract_risk_score
    from dlm_network.suite_platform.analytics import compute_run_diff

    assert TOOL_VERSION == __version__
    assert TerminalUI(no_color=True).version == __version__

    phs = "eth                                      frames:15821 bytes:4243915\n"
    assert _extract_packet_count({"stats": {"total_packets": 0, "protocol_hierarchy_raw": phs}}) == 15821
    assert _extract_risk_score({"overall_risk_score": 15}) == 15

    sample_a = {
        "metadata": {"run_id": "a", "mode": "iface", "profile": "auto:A4.2"},
        "recon_advisor": {"risk_level": "LOW", "overall_risk_score": 10},
        "passive_capture": {"stats": {"total_packets": 0, "protocol_hierarchy_raw": phs}},
    }
    sample_b = {
        "metadata": {"run_id": "b", "mode": "iface", "profile": "auto:A4.2"},
        "recon_advisor": {"risk_level": "MEDIUM", "overall_risk_score": 25},
        "passive_capture": {"stats": {"total_packets": 0, "protocol_hierarchy_raw": phs}},
    }
    diff = compute_run_diff(sample_a, sample_b, "a", "b")
    assert diff["risk_delta"] == 15

    md = ReportGenerator(tmp_path).render_markdown(sample_a)
    assert f"dlm-network v{__version__}" in md
    assert "15821 Pakete" in md
    assert "10/100" in md


def test_suite_install_api_allowlist_and_rbac(tmp_path: Path, monkeypatch):
    """POST /api/suite/install enforces operator RBAC, strict allowlist and queues install job."""
    from dlm_network.suite_integration import SUITE_INSTALL_TARGETS
    from dlm_network.web.app import create_app

    monkeypatch.setenv("DLM_WORKER_MODE", "queue")

    (tmp_path / "data" / "runs").mkdir(parents=True)
    (tmp_path / "reports").mkdir(parents=True)
    app = create_app(
        project_root=tmp_path,
        api_token="op-token-1234567890",
        viewer_token="vw-token-1234567890",
        auth_enabled=True,
        enable_scheduler_loop=False,
    )
    client = TestClient(app)

    assert "cyberchef" in SUITE_INSTALL_TARGETS
    assert "all" in SUITE_INSTALL_TARGETS

    bad = client.post("/api/suite/install", json={"target": "rm -rf /"}, headers={"Authorization": "Bearer op-token-1234567890"})
    assert bad.status_code == 400

    ro = client.post("/api/suite/install", json={"target": "cyberchef"}, headers={"Authorization": "Bearer vw-token-1234567890"})
    assert ro.status_code == 403

    ok = client.post("/api/suite/install", json={"target": "cyberchef"}, headers={"Authorization": "Bearer op-token-1234567890"})
    assert ok.status_code == 200
    body = ok.json()
    assert body["mode"] == "queue"
    assert body["job"]["module_id"] == "external-suite"
    assert body["job"]["action_id"] == "install-tool"


def test_cyberchef_web_serving_and_csp(tmp_path: Path):
    """Hosted CyberChef bundle serves cleanly with scoped CYBERCHEF_CSP and blocks path traversal."""
    from dlm_network.web.app import create_app

    (tmp_path / "data" / "runs").mkdir(parents=True)
    (tmp_path / "reports").mkdir(parents=True)
    cc_dir = tmp_path / "data" / "suite_tools" / "cyberchef"
    cc_dir.mkdir(parents=True)
    (cc_dir / "index.html").write_text("<html><body>CyberChef Offline OK</body></html>", encoding="utf-8")

    app = create_app(project_root=tmp_path, api_token="op-token-1234567890", auth_enabled=True, enable_scheduler_loop=False)
    client = TestClient(app)
    hdr = {"Authorization": "Bearer op-token-1234567890"}

    r_root = client.get("/api/suite/cyberchef", headers=hdr, follow_redirects=False)
    assert r_root.status_code == 302
    assert r_root.headers["location"] == "/api/suite/cyberchef/index.html"

    r_idx = client.get("/api/suite/cyberchef/index.html", headers=hdr)
    assert r_idx.status_code == 200
    assert "CyberChef Offline OK" in r_idx.text
    assert "worker-src 'self' blob:" in r_idx.headers["content-security-policy"]

    r_trav = client.get("/api/suite/cyberchef/%2e%2e/%2e%2e/secret", headers=hdr)
    assert r_trav.status_code in (400, 404)

    plan = client.get("/api/suite/install-plan", headers=hdr).json()
    assert plan["cyberchef_web_url"] == "/api/suite/cyberchef/index.html"
    assert "restricted_container" in plan


def test_suite_install_batch_partial_ok_in_restricted_container(monkeypatch, tmp_path: Path):
    """Batch `all` install succeeds (`ok=True`, `partial=True`) when only GUI tools need host install."""
    import dlm_network.suite_integration as si

    monkeypatch.setattr(si, "_in_restricted_container", lambda: True)
    monkeypatch.setattr(si, "_which_suite", lambda name: f"/usr/bin/{name}" if name in {"tshark", "tcpdump", "suricata", "jq", "zeek", "cyberchef"} else None)

    res = si.run_suite_install("all", state_dir=tmp_path, project_root=tmp_path)
    assert res["ok"] is True
    assert res["partial"] is True
    assert res["error_count"] == 0
    assert res["host_action_count"] == 3

    single = si.run_suite_install("wireshark", state_dir=tmp_path, project_root=tmp_path)
    assert single["ok"] is False
    assert single["host_action_count"] == 1
