"""End-to-End CLI-Tests für v3-Subcommands (`check-deps`, `run --dry-run`, `analyze`, `diff`, `report`)
sowie v2-Rückwärtskompatibilität."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from dlm_network.main import main


def _write_test_config(tmp_path: Path) -> Path:
    cfg = {
        "target": {
            "mode": "wifi-open",
            "profile": "recon",
            "interface": "wlan0",
            "target_ssid": "<TEST-SSID>",
            "target_bssid": "<TEST-BSSID>",
        },
        "capture": {"duration_sec": 5, "backend": "tshark", "max_packets": 0},
        "ctf_analysis": {"export_objects": True},
        "paths": {
            "base_dir": str(tmp_path),
            "data_runs_dir": str(tmp_path / "runs"),
            "reports_dir": str(tmp_path / "reports"),
            "log_file": str(tmp_path / "logs" / "dlm_network.log"),
        },
    }
    cfg_path = tmp_path / "target.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return cfg_path


def test_cli_check_deps_and_legacy_dry_run(tmp_path: Path) -> None:
    cfg_path = _write_test_config(tmp_path)
    assert main(["--check-deps", "-c", str(cfg_path), "--no-color"]) == 0
    assert main(["--dry-run", "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0

    from dlm_network import __version__

    reports = list((tmp_path / "reports").glob("report_*.md"))
    assert len(reports) == 1
    assert f"dlm-network v{__version__}" in reports[0].read_text(encoding="utf-8")


def test_cli_analyze_diff_and_report(ctf_mega_pcap: Path, dhcp_pcap: Path, tmp_path: Path) -> None:
    cfg_path = _write_test_config(tmp_path)

    rc1 = main(["analyze", str(ctf_mega_pcap), "-c", str(cfg_path), "--no-pdf", "--no-color"])
    assert rc1 == 0
    rc2 = main(["analyze", str(dhcp_pcap), "-c", str(cfg_path), "--no-pdf", "--no-color"])
    assert rc2 == 0

    run_dirs = sorted((tmp_path / "runs").glob("pcap_*"))
    assert len(run_dirs) >= 1

    # Summary-JSON prüfen
    mega_summary = None
    for rd in run_dirs:
        s = json.loads((rd / "summary.json").read_text(encoding="utf-8"))
        if ctf_mega_pcap.name in s["metadata"]["interface"]:
            mega_summary = rd
    assert mega_summary is not None

    # Diff zwischen zwei Summaries
    diff_json = tmp_path / "diff_out.json"
    assert main(["diff", str(run_dirs[0]), str(run_dirs[-1]), "--json-out", str(diff_json), "--no-color"]) == 0
    assert diff_json.is_file()

    # Report mit --redact neu rendern
    assert main(["report", str(mega_summary), "-c", str(cfg_path), "--redact", "--no-pdf", "--no-color"]) == 0
    redacted_mds = list((tmp_path / "reports").glob("report_*_redacted.md"))
    assert len(redacted_mds) == 1
