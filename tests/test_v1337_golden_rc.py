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


def test_live_run_20261220_171835_regressions() -> None:
    """Regressionstests aus Live-Lauf `auto_20261220_171835` (`:`-SSID, DNS-Label-Länge, `hw_sensor.modes`)."""
    from dlm_network.finding_validator import validate_all_findings
    from dlm_network.importers.esp32_marauder import _merge_parsed_marauder
    from dlm_network.wids_mitm_detect import run_defensive_wids_mitm_analysis

    # 1. Trailing-Doppelpunkt aus `sniffmultissid` darf versteckte APs niemals zu ssid=":" umschreiben
    scanap = parse_marauder_output(
        "-65 Ch: 6 BSSID: 4c:23:1a:cb:fb:54 ESSID:  4c:23:1a:cb:fb:54 \n"
        "-60 Ch: 11 BSSID: 64:a7:dd:34:e8:00 ESSID:  64:a7:dd:34:e8:00 \n"
        "-70 Ch: 1 BSSID: 9e:12:21:de:d2:f9 ESSID:  9e:12:21:de:d2:f9 \n",
        source_name="/dev/ttyACM0:scanap",
    )
    multissid = parse_marauder_output(
        "[49] 4c:23:1a:cb:fb:54 -56:\n[50] 64:a7:dd:34:e8:00 -58:\n[51] 9e:12:21:de:d2:f9 -66:\n",
        source_name="/dev/ttyACM0:sniffmultissid",
    )
    assert all(a["ssid"] == "" and a["hidden"] is True for a in multissid["access_points"])
    merged = {"access_points": []}
    _merge_parsed_marauder(merged, scanap)
    _merge_parsed_marauder(merged, multissid)
    assert merged["hidden_ap_count"] == 3
    assert all(a["ssid"] == "" and a["hidden"] is True for a in merged["access_points"])

    # 2. `wids_mitm_detect` darf `":"`/leere/Satzzeichen-SSIDs niemals als Evil-Twin gruppieren
    wids = run_defensive_wids_mitm_analysis(
        {
            "passive_capture": {
                "hardware_sensors": {
                    "esp32_marauder": {
                        "access_points": [
                            {"bssid": "4c:23:1a:cb:fb:54", "ssid": ":", "channel": 6},
                            {"bssid": "64:a7:dd:34:e8:00", "ssid": ":", "channel": 11},
                            {"bssid": "9e:12:21:de:d2:f9", "ssid": ":", "channel": 36},
                        ]
                    }
                }
            }
        }
    )
    assert wids["evil_twin_candidates"] == []
    assert wids["has_evil_twin_suspect"] is False

    # 3. `finding_validator` stuft `:`-Evil-Twin & niedrig-entropische Cloud-API-Subdomains als LIKELY_FP ein
    fv = validate_all_findings(
        {
            "passive_capture": {
                "ctf_plugins": {
                    "covert_channels": {
                        "dns_exfil_suspects": [
                            {
                                "base_domain": "example-api.com",
                                "unique_subdomains": 2,
                                "avg_entropy": 2.47,
                                "sample_subdomains": ["rest.api.eu-central-1.production"],
                                "decoded_stream": None,
                            }
                        ]
                    }
                }
            },
            "recon_advisor": {
                "findings": [
                    {
                        "id": "ADV-WIDS-EVIL-TWIN",
                        "severity": "MEDIUM",
                        "category": "Wireless IDS (Evil-Twin)",
                        "target": ":",
                        "title": "Fake",
                        "evidence": "3 OUIs",
                    },
                    {
                        "id": "ADV-DNS-EXFIL",
                        "severity": "MEDIUM",
                        "category": "Covert Channel",
                        "target": "example-api.com",
                        "title": "DNS",
                        "evidence": "2 Subdomains, Entropie 2.47",
                    },
                ]
            },
        }
    )
    verdicts = {r["finding_id"]: r["verdict"] for r in fv["results"]}
    assert verdicts["ADV-WIDS-EVIL-TWIN"] == "LIKELY_FALSE_POSITIVE"
    assert verdicts["ADV-DNS-EXFIL"] == "LIKELY_FALSE_POSITIVE"

    # 4. Guard gegen den `sensor.modes`-NameError in orchestrator.py
    orch_src = (Path(__file__).resolve().parents[1] / "src/dlm_network/orchestrator.py").read_text(encoding="utf-8")
    assert "len(sensor.modes)" not in orch_src
    assert "len(hw_sensor.modes)" in orch_src


def test_readme_badge_and_dynamic_version_labels() -> None:
    """README-Manpage-Badge ohne `(1)`, `--help` & Sigma/Watch mit dynamischer Version."""
    from dlm_network import __version__
    from dlm_network.main import build_subcommand_parser

    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "manpage-dlm--network-" in readme
    assert "%281%29" not in readme
    assert "dlm-network (1)" not in readme

    desc = build_subcommand_parser().description or ""
    assert f"v{__version__}" in desc
    assert "v8 " not in desc
