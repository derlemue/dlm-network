"""Tests für dlm-network v10.0.0-rc1: Run-Continuation (`merge_engine.py`, `C7`),
Purple/Blue/DFIR-Suite (`purple_blue_suite.py`, `B6`), STIX 2.1, Detection-Rules,
SHA-256 Chain-of-Custody & GitHub-Hygiene-Scanner."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from dlm_network.merge_engine import merge_run_summaries
from dlm_network.purple_blue_suite import export_purple_blue_bundle

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_release_hygiene import scan_tree  # type: ignore[import-not-found]


def test_merge_run_summaries_tracks_lineage_and_delta() -> None:
    base = {
        "metadata": {"run_id": "20261219_base", "mode": "iface", "started_at": "2026-12-19T10:00:00+01:00", "finished_at": "2026-12-19T10:30:00+01:00", "overall_status": "OK"},
        "passive_capture": {
            "stats": {"total_packets": 1000, "file_size_bytes": 50000},
            "actual_duration_sec": 1800.0,
            "configured_duration_sec": 1800,
            "passive_hosts": [{"ip": "10.0.0.1", "mac": "aa:bb:cc:00:00:01", "vendor": "GW"}],
            "hardware_sensors": {
                "esp32_marauder": {
                    "cycles_completed": 10,
                    "access_points": [{"bssid": "aa:bb:cc:11:22:01", "ssid": "AP1", "rssi": -60, "band": "2,4 GHz", "hidden": False}],
                    "ble_devices": [{"mac": "11:22:33:44:55:01", "name": "BLE1", "rssi": -70}],
                    "probe_requests": [],
                    "probe_clients": [],
                    "flipper_assets": [],
                }
            },
            "ctf_plugins": {},
        },
        "metadata_probe": {
            "port_scan": {"enabled": True, "ports_checked": [80], "hosts": [{"ip": "10.0.0.1", "roles": ["Gateway"], "open_ports": [{"port": 80, "protocol": "tcp", "service": "http"}]}]},
            "ctf_active": {},
        },
        "tshark_postprocess": {"enabled": True, "ip_conversations": 10, "tcp_conversations": 4, "udp_conversations": 6, "expert_warning_lines": 5, "tls_snis_sample": ["a.example"], "top_protocols": []},
    }
    new = {
        "metadata": {"run_id": "20261219_cont", "mode": "iface", "started_at": "2026-12-19T11:00:00+01:00", "finished_at": "2026-12-19T11:15:00+01:00", "overall_status": "OK"},
        "passive_capture": {
            "stats": {"total_packets": 500, "file_size_bytes": 25000},
            "actual_duration_sec": 900.0,
            "configured_duration_sec": 900,
            "passive_hosts": [
                {"ip": "10.0.0.1", "mac": "aa:bb:cc:00:00:01", "vendor": "GW"},
                {"ip": "10.0.0.2", "mac": "aa:bb:cc:00:00:02", "vendor": "Client"},
            ],
            "hardware_sensors": {
                "esp32_marauder": {
                    "cycles_completed": 5,
                    "access_points": [
                        {"bssid": "aa:bb:cc:11:22:01", "ssid": "AP1", "rssi": -50, "band": "2,4 GHz", "hidden": False},
                        {"bssid": "aa:bb:cc:11:22:02", "ssid": "AP2", "rssi": -65, "band": "5 GHz", "hidden": False},
                    ],
                    "ble_devices": [{"mac": "11:22:33:44:55:02", "name": "BLE2", "rssi": -65}],
                    "probe_requests": [{"client_mac": "de:ad:be:ef:00:01", "probed_ssid": "CorpNet", "rssi": -68}],
                    "probe_clients": [],
                    "flipper_assets": [],
                }
            },
            "ctf_plugins": {},
        },
        "metadata_probe": {
            "port_scan": {"enabled": True, "ports_checked": [80, 443], "hosts": [{"ip": "10.0.0.2", "roles": ["Host"], "open_ports": [{"port": 443, "protocol": "tcp", "service": "https"}]}]},
            "ctf_active": {},
        },
        "tshark_postprocess": {"enabled": True, "ip_conversations": 8, "tcp_conversations": 3, "udp_conversations": 5, "expert_warning_lines": 2, "tls_snis_sample": ["b.example"], "top_protocols": []},
    }

    merged = merge_run_summaries(base, new)
    cont = merged["metadata"]["continuation"]
    assert cont["continued"] is True
    assert cont["session_count"] == 2
    assert cont["latest_delta"]["new_hosts_count"] == 1
    assert cont["latest_delta"]["new_aps_count"] == 1
    assert cont["latest_delta"]["new_ble_count"] == 1
    assert cont["latest_delta"]["new_probes_count"] == 1
    assert cont["latest_delta"]["new_open_ports_count"] == 1
    assert merged["passive_capture"]["stats"]["total_packets"] == 1500
    hw = merged["passive_capture"]["hardware_sensors"]["esp32_marauder"]
    assert hw["ap_count"] == 2
    assert hw["ble_count"] == 2
    assert hw["cycles_completed"] == 15
    assert merged["tshark_postprocess"]["tls_snis_sample"] == ["a.example", "b.example"]


def test_purple_blue_bundle_and_chain_of_custody(tmp_path: Path) -> None:
    (tmp_path / "dummy.pcap").write_bytes(b"pcap-bytes")
    summary = {
        "metadata": {"run_id": "v10_test"},
        "passive_capture": {"ctf_plugins": {"ipv6_recon": {"eui64_count": 2}, "credentials": {"count": 0}, "anomalies": {"arp_conflicts": []}}},
        "metadata_probe": {
            "port_scan": {"enabled": True, "hosts": [{"ip": "10.0.0.5", "open_ports": [{"port": 8080, "protocol": "tcp", "service": "http"}]}]},
            "ctf_active": {"client_isolation": {"tested": True, "status": "client-to-client-allowed", "reachable_count": 2}},
        },
        "tshark_postprocess": {"tls_snis_sample": ["portal.example.invalid"]},
        "recon_advisor": {
            "findings": [
                {"id": "ADV-NO-CLIENT-ISOLATION", "severity": "MEDIUM", "category": "Segmentierung", "target": "LAN", "evidence": "2 reachable", "recommendation": "Enable AP isolation"},
                {"id": "ADV-IPV6-EUI64", "severity": "LOW", "category": "IPv6", "target": "IPv6", "evidence": "2 EUI-64", "recommendation": "Enable RFC 8981"},
            ]
        },
    }
    res = export_purple_blue_bundle(summary, tmp_path)
    assert res["ioc_count"] >= 2
    assert res["stix_indicator_count"] >= 1
    assert res["manifest_file_count"] >= 1
    for key in ("iocs_json", "iocs_csv", "stix_bundle_json", "suricata_rules", "sigma_yml", "zeek_notes", "hardening_playbook_md", "forensic_manifest_json"):
        assert Path(res["files"][key]).is_file(), f"Fehlt: {key}"
    stix = json.loads(Path(res["files"]["stix_bundle_json"]).read_text(encoding="utf-8"))
    assert stix["type"] == "bundle"
    assert any(o["type"] == "indicator" for o in stix["objects"])


def test_release_hygiene_scanner_catches_leaks(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("print('clean')\n", encoding="utf-8")
    assert scan_tree(tmp_path) == []

    (tmp_path / "leak.pcapng").write_bytes(b"x")
    (tmp_path / "secret.txt").write_text("ghp_" + "A" * 36, encoding="utf-8")
    issues = scan_tree(tmp_path)
    assert any("[FORBIDDEN_EXT]" in i for i in issues)
    assert any("[SECRET:GitHub Token]" in i for i in issues)


def test_defensive_wids_deauth_skimmer_gps_and_flipper_ir() -> None:
    """Prüft rein defensive/passive WIDS-Parser (`sniffdeauth`, `sniffskim`, `gpsdata`, `.ir`)."""
    from dlm_network.importers.esp32_marauder import ALLOWED_PASSIVE_COMMANDS, capture_marauder_serial, parse_marauder_output

    assert {"sniffdeauth", "sniffskim", "sniffesp", "gpsdata", "channel", "list -c"} <= ALLOWED_PASSIVE_COMMANDS
    # Offensive Kommandos bleiben strikt gesperrt!
    for bad in ("attack -t deauth", "beacon -s", "evilportal", "btspam"):
        try:
            capture_marauder_serial("/dev/ttyACM0", command=bad)
            raise AssertionError(f"Müsste blockiert werden: {bad}")
        except ValueError:
            pass

    raw = (
        "Deauth frame detected src: 02:aa:bb:cc:dd:01 dst: 02:aa:bb:cc:dd:02 reason: 7\n"
        "Skimmer detected HC-05 02:11:22:33:44:55 rssi: -68\n"
        "GPS Lat: 48.1351 Lon: 11.5820\n"
    )
    parsed = parse_marauder_output(raw, source_name="wids.log")
    assert parsed["deauth_alert_count"] == 1
    assert parsed["deauth_alerts"][0]["src_mac"] == "02:aa:bb:cc:dd:01"
    assert len(parsed["skimmer_alerts"]) == 1
    assert len(parsed["gps_points"]) == 1

    ir_txt = "Filetype: IR signals file\nVersion: 1\nname: Power\ntype: parsed\nprotocol: NEC\naddress: 04 00 00 00\ncommand: 08 00 00 00\n"
    pf = parse_marauder_output(ir_txt, source_name="tv.ir")
    assert pf["flipper_asset_count"] == 1
    assert pf["flipper_assets"][0]["protocol"] == "NEC"
