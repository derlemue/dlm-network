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


def test_single_run_self_validation(tmp_path: Path) -> None:
    import hashlib
    import json

    from dlm_network.finding_validator import validate_single_run_artifacts

    rep_md = tmp_path / "r.md"
    rep_html = tmp_path / "r.html"
    rep_int = tmp_path / "r_interactive.html"
    rep_md.write_text("# Report\n", encoding="utf-8")
    rep_html.write_text("<html></html>\n", encoding="utf-8")
    rep_int.write_text("<html></html>\n", encoding="utf-8")

    exp_dir = tmp_path / "exports"
    exp_dir.mkdir()
    artifact = exp_dir / "sample.txt"
    artifact.write_text("ok", encoding="utf-8")
    digest = hashlib.sha256(b"ok").hexdigest()
    (exp_dir / "forensic_manifest_sha256.json").write_text(
        json.dumps({"files": {"exports/sample.txt": {"sha256": digest, "size_bytes": 2}}}),
        encoding="utf-8",
    )

    summary = {"finding_validation": {"counts_by_verdict": {"CONFIRMED": 1}, "adjusted_risk_level": "LOW", "adjusted_risk_score": 5}}
    refs = {"markdown_report": str(rep_md), "html_report": str(rep_html), "interactive_html_report": str(rep_int)}
    ok_res = validate_single_run_artifacts(summary, tmp_path, refs)
    assert ok_res["ok"] is True
    assert ok_res["reports_checked"] == 3
    assert ok_res["manifest_verified"] == 1
    assert ok_res["manifest_failed"] == 0

    # Manipulierte Datei muss fehlschlagen
    artifact.write_text("tampered", encoding="utf-8")
    bad_res = validate_single_run_artifacts(summary, tmp_path, refs)
    assert bad_res["ok"] is False
    assert bad_res["manifest_failed"] == 1
