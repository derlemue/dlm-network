"""Tests für dlm-network v8.1: Flipper-Zero- & ESP32-Marauder-Importer (`A3.4`),
passive Sicherheits-Allowlist und Post-Capture-Analyse-Suite-Integration (`suite`)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from dlm_network.importers.esp32_marauder import (
    capture_marauder_serial,
    import_marauder_log,
    parse_marauder_output,
)
from dlm_network.main import main
from dlm_network.suite_integration import detect_suite_tools, export_suite_bundle


def _write_cfg(tmp_path: Path) -> Path:
    cfg = {
        "target": {
            "mode": "iface",
            "profile": "passive",
            "interface": "eth0",
            "target_ssid": "",
            "target_bssid": "",
        },
        "capture": {"duration_sec": 5, "backend": "tshark", "max_packets": 0},
        "ctf_analysis": {"export_objects": False},
        "paths": {
            "base_dir": str(tmp_path),
            "data_runs_dir": str(tmp_path / "runs"),
            "reports_dir": str(tmp_path / "reports"),
            "log_file": str(tmp_path / "logs" / "dlm.log"),
        },
    }
    p = tmp_path / "target.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return p


def test_parse_marauder_multi_format_and_flipper_sub() -> None:
    """Prüft Parsing von Marauder-APs (inkl. realer Firmware-Zeilen ohne RSSI:-Präfix), Probes, BLE, JSONL & Flipper-.sub."""
    sample = """
ESP32 Marauder v0.13.x
RSSI: -58 Ch: 6 BSSID: aa:bb:cc:11:22:33 ESSID: LabWiFi-24G
-60 Ch: 6 BSSID: 02:aa:bb:cc:38:96 ESSID: Example-Hotspot 
-53 Ch: 52 BSSID: 02:aa:bb:cc:fb:64 ESSID: \x00\x00\x00 02:aa:bb:cc:fb:64 
[1][CH:11] 44:55:66:77:88:99 -72 "CorpGuest"
Probe: 12:34:56:78:9a:bc -> "SecretHomeSSID" RSSI: -64
BLE: DE:AD:BE:EF:00:01 RSSI: -79 Name: SensorBeacon01
{"type":"ble","mac":"01:02:03:04:05:06","rssi":-66,"name":"AirTagLab"}
"""
    parsed = parse_marauder_output(sample, source_name="scan.log")
    assert parsed["ap_count"] == 4
    by_bssid = {a["bssid"]: a for a in parsed["access_points"]}
    assert by_bssid["02:aa:bb:cc:38:96"]["ssid"] == "Example-Hotspot"
    assert by_bssid["02:aa:bb:cc:38:96"]["band"] == "2,4 GHz"
    assert by_bssid["02:aa:bb:cc:fb:64"]["hidden"] is True
    assert by_bssid["02:aa:bb:cc:fb:64"]["band"] == "5 GHz"
    assert parsed["probe_count"] == 1
    assert parsed["ble_count"] == 2
    assert parsed["client_pnls"][0]["probed_ssids"] == ["SecretHomeSSID"]
    assert any(b["name"] == "AirTagLab" for b in parsed["ble_devices"])

    flip_sub = "Filetype: Flipper SubGhz Key File\nVersion: 1\nFrequency: 433920000\nPreset: FuriHalSubGhzPresetOok650Async\nProtocol: Princeton\n"
    pf = parse_marauder_output(flip_sub, source_name="gate.sub")
    assert pf["flipper_asset_count"] == 1
    assert pf["flipper_assets"][0]["frequency"] == "433920000"
    assert pf["flipper_assets"][0]["protocol"] == "Princeton"


def test_marauder_serial_blocks_active_commands() -> None:
    """Sicherheits-Check: Nicht-passive Kommandos (z. B. Deauth/Spam) müssen sofort blockiert werden."""
    with pytest.raises(ValueError, match="Sicherheits-Sperre"):
        capture_marauder_serial("/dev/ttyACM0", command="attack -t deauth")
    with pytest.raises(ValueError, match="Sicherheits-Sperre"):
        capture_marauder_serial("/dev/ttyACM0", command="beacon -s")


def test_auto_branch_a34_and_import_marauder_cli_merge(tmp_path: Path) -> None:
    """Prüft automatische Zweig-Erkennung A3.4 in `dlm-network auto` sowie `import-marauder --merge`."""
    cfg_path = _write_cfg(tmp_path)
    m_log = tmp_path / "marauder_capture.log"
    m_log.write_text(
        "ESP32 Marauder\n"
        "RSSI: -55 Ch: 1 BSSID: aa:bb:cc:dd:ee:01 ESSID: FieldAP\n"
        "BLE: 11:22:33:44:55:66 RSSI: -70 Name: TrackerX\n",
        encoding="utf-8",
    )

    # 1. `dlm-network auto` erkennt automatisch Zweig A3.4
    assert main(["auto", str(m_log), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0
    auto_dirs = sorted((tmp_path / "runs").glob("auto_*"))
    assert len(auto_dirs) == 1
    s = json.loads((auto_dirs[0] / "summary.json").read_text(encoding="utf-8"))
    assert s["orchestration"]["primary_branch"] == "A3.4"
    assert s["passive_capture"]["hardware_sensors"]["esp32_marauder"]["ap_count"] == 1
    assert s["passive_capture"]["hardware_sensors"]["esp32_marauder"]["ble_count"] == 1

    # 2. `import-marauder --merge` führt Flipper-Datei in bestehenden Lauf zusammen
    sub_file = tmp_path / "badge.nfc"
    sub_file.write_text("Filetype: Flipper NFC device\nVersion: 4\nDevice type: Mifare Classic\nUID: AA BB CC DD\n", encoding="utf-8")
    assert main(["import-marauder", str(sub_file), "--merge", str(auto_dirs[0]), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0
    merged_dirs = sorted((tmp_path / "runs").glob("marauder_*"))
    assert len(merged_dirs) == 1
    ms = json.loads((merged_dirs[0] / "summary.json").read_text(encoding="utf-8"))
    assert ms["passive_capture"]["hardware_sensors"]["esp32_marauder"]["flipper_asset_count"] == 1
    # Merge hat bestehende APs aus wifi_frames erhalten
    assert ms["passive_capture"]["ctf_plugins"]["wifi_frames"]["ap_count"] == 1


def test_suite_bundle_export_and_cli_status(tmp_path: Path) -> None:
    """Prüft automatisches `exports/suite/`-Handoff-Bundle und `dlm-network suite` CLI."""
    tools = detect_suite_tools()
    tool_names = {t["tool"] for t in tools}
    assert {"wireshark", "tshark", "suricata", "zeek", "jq"} <= tool_names

    run_dir = tmp_path / "run_demo"
    run_dir.mkdir()
    fake_pcap = run_dir / "passive_capture.pcapng"
    fake_pcap.write_bytes(b"")
    summary = {
        "metadata": {"run_id": "20261219_test"},
        "passive_capture": {
            "pcap_path": str(fake_pcap),
            "ctf_plugins": {
                "flag_scanner": {"matches": [{"frame": "42", "source": "http"}]},
                "anomalies": {"arp_conflicts": [{"ip": "10.0.0.1"}]},
                "hardware_binary": {"binary_protocols": [{"protocol": "TCP", "endpoint": "10.0.0.2:13370"}]},
            },
        },
        "raw_references": {"passive_capture_pcap": str(fake_pcap)},
    }
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

    bundle = export_suite_bundle(summary, run_dir)
    for k in ("suite_handoff_md", "suite_wireshark_filters", "suite_open_wireshark", "suite_run_suricata", "suite_run_zeek"):
        assert Path(bundle[k]).is_file()

    wf_text = Path(bundle["suite_wireshark_filters"]).read_text(encoding="utf-8")
    assert "frame.number == 42" in wf_text
    assert "arp.src.proto_ipv4 == 10.0.0.1" in wf_text
    assert "tcp.port == 13370" in wf_text

    assert main(["suite", str(run_dir), "--launch", "status", "--no-color"]) == 0


def test_import_marauder_list_ports_and_flipper_api(tmp_path: Path) -> None:
    """Prüft `import-marauder --list-ports` sowie direkten `import_marauder_log`-Aufruf."""
    log_file = tmp_path / "m.txt"
    log_file.write_text("RSSI: -61 Ch: 3 BSSID: 00:11:22:33:44:55 ESSID: TestNet\n", encoding="utf-8")
    s = import_marauder_log(log_file, run_id="test_mr")
    assert s["passive_capture"]["hardware_sensors"]["esp32_marauder"]["access_points"][0]["ssid"] == "TestNet"
    assert main(["import-marauder", "--list-ports", "--no-color"]) == 0
