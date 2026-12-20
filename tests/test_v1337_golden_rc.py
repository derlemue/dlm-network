"""Tests für `dlm-network v13.3.7-rc1` (ESP32-C5 Extended Passive WIDS, IoT TP-Link, Autonomous Validator & Safety Boundary)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from dlm_network.advisor import evaluate_recon_findings
from dlm_network.importers.esp32_marauder import (
    ALLOWED_PASSIVE_COMMANDS,
    parse_marauder_output,
)
from dlm_network.purple_blue_suite import map_mitre_attack


def test_allowed_passive_commands_never_include_offensive_modes() -> None:
    forbidden = {
        "attack",
        "evilportal",
        "karma",
        "blespam",
        "spoofat",
        "join",
        "cloneapmac",
        "clonestamac",
        "randapmac",
        "randstamac",
        "sniffpmkid",
        "sniffsae",
        "reboot",
        "update",
    }
    for cmd in ALLOWED_PASSIVE_COMMANDS:
        base = cmd.split()[0]
        assert base not in forbidden, f"Forbidden offensive command leaked into allowlist: {cmd}"


def test_esp32_c5_extended_wids_and_tracker_parsers() -> None:
    pwn = parse_marauder_output("Pwnagotchi detected de:ad:be:ef:de:ad RSSI: -65", source_name="/dev/ttyACM0:sniffpwn")
    assert len(pwn["pwnagotchi_alerts"]) == 1

    pine = parse_marauder_output("Pineapple beacon detected BSSID: 00:13:37:aa:bb:cc", source_name="/dev/ttyACM0:sniffpinescan")
    assert len(pine["pineapple_alerts"]) == 1

    ms = parse_marauder_output("MultiSSID anomaly beacon aa:bb:cc:11:22:33", source_name="/dev/ttyACM0:sniffmultissid")
    assert len(ms["multissid_alerts"]) == 1

    esp = parse_marauder_output("ESP32 frame 24:0a:c4:00:11:22 -61", source_name="/dev/ttyACM0:sniffesp")
    assert len(esp["esp_nodes"]) == 1

    at = parse_marauder_output("-70 Device: 11:22:33:44:55:66 AirTag", source_name="/dev/ttyACM0:sniffbt -t airtag")
    assert len(at["tracker_airtags"]) == 1

    flk = parse_marauder_output("-72 Device: aa:bb:cc:00:11:22 Flock", source_name="/dev/ttyACM0:sniffbt -t flock")
    assert len(flk["tracker_flock"]) == 1

    pcnt = parse_marauder_output("Mgmt: 142 Ctrl: 18 Data: 390", source_name="/dev/ttyACM0:packetcount")
    assert len(pcnt["packet_count_samples"]) == 1

    # Boot-/Status-Rauschen des ESP32-C5 darf KEINE False-Positives erzeugen
    noise = "\n".join(
        [
            "Starting Bluetooth CC Skimmer scan. Stop with stopscan",
            "Failed to set AP MAC: 0x3005",
            "Successfully set STA MAC: 10:BD:A3:D6:5B:AC",
            "10:BD:A3:D6:5B:AD",
            "[0] 4c:23:1a:cd:ee:94 -65:",
        ]
    )
    for src in (
        "/dev/ttyACM0:sniffpinescan",
        "/dev/ttyACM0:sniffmultissid",
        "/dev/ttyACM0:sniffbt -t flock",
        "/dev/ttyACM0:sniffskim",
    ):
        clean = parse_marauder_output(noise, source_name=src)
        assert clean["pineapple_alerts"] == []
        assert clean["multissid_alerts"] == []
        assert clean["tracker_flock"] == []
        assert clean["skimmer_alerts"] == []


def test_extended_wids_advisor_and_attack_mappings() -> None:
    summary = {
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "pineapple_alerts": [{"raw": "Pineapple BSSID: 00:13:37:aa:bb:cc"}],
                    "pwnagotchi_alerts": [{"raw": "Pwnagotchi detected"}],
                    "multissid_alerts": [{"raw": "MultiSSID beacon burst"}],
                    "tracker_airtags": [{"raw": "AirTag -70"}],
                    "tracker_flock": [{"raw": "Flock -72"}],
                }
            },
            "ctf_plugins": {},
        },
        "metadata_probe": {},
    }
    adv = evaluate_recon_findings(summary)
    summary["recon_advisor"] = adv
    fids = {f["id"] for f in adv["findings"]}
    assert {
        "ADV-WIDS-PINEAPPLE",
        "ADV-WIDS-PWNAGOTCHI",
        "ADV-WIDS-MULTISSID",
        "ADV-WIDS-TRACKER-AIRTAG",
        "ADV-WIDS-TRACKER-FLOCK",
    }.issubset(fids)

    tids = {r["technique_id"] for r in map_mitre_attack(summary)}
    assert {"T1557", "T1590.005", "T1498", "T1200"}.issubset(tids)


def test_autonomous_validator_compare_runs() -> None:
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "autonomous_validate.py"
    spec = importlib.util.spec_from_file_location("autonomous_validate", script_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    s1 = {
        "metadata": {"run_id": "r1"},
        "passive_capture": {
            "stats": {"total_packets": 1000},
            "hardware_sensors": {
                "esp32_marauder": {
                    "access_points": [{"bssid": "aa:00:00:00:00:01"}, {"bssid": "aa:00:00:00:00:02"}],
                    "ble_devices": [{"mac": "bb:00:00:00:00:01"}],
                }
            },
        },
        "correlated_assets": [{"ip": "192.0.2.1"}, {"ip": "192.0.2.2"}],
        "metadata_probe": {"port_scan": {"hosts": [{"ip": "192.0.2.1", "open_ports": [{"port": 53}]}]}},
        "recon_advisor": {"risk_level": "MEDIUM"},
    }
    s2 = {
        "metadata": {"run_id": "r2"},
        "passive_capture": {
            "stats": {"total_packets": 1100},
            "hardware_sensors": {
                "esp32_marauder": {
                    "access_points": [{"bssid": "aa:00:00:00:00:01"}, {"bssid": "aa:00:00:00:00:03"}],
                    "ble_devices": [{"mac": "bb:00:00:00:00:01"}],
                }
            },
        },
        "correlated_assets": [{"ip": "192.0.2.1"}, {"ip": "192.0.2.2"}],
        "metadata_probe": {"port_scan": {"hosts": [{"ip": "192.0.2.1", "open_ports": [{"port": 53}]}]}},
        "recon_advisor": {"risk_level": "MEDIUM"},
        "wids_mitm_detection": {"baseline_used": True, "observed_ap_count": 2, "baseline_ap_count": 2, "total_alerts": 0},
    }
    cmp_res = mod.compare_runs(s1, s2)
    assert cmp_res["jaccard"]["hosts"] == 1.0
    assert cmp_res["jaccard"]["ble"] == 1.0
    assert cmp_res["jaccard"]["ports"] == 1.0
    assert cmp_res["stability_score_pct"] > 70.0
    assert cmp_res["wids_baseline_check"]["baseline_used"] is True
