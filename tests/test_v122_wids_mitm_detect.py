"""Unit-Tests für defensive Evil-Twin-, Rogue-AP- & Passive MITM-Erkennung (`dlm-network v12.2.0`).

Ausschließlich synthetische Testdaten (keine realen SSIDs/BSSIDs/IPs, keine Angriffs-Payloads).
"""

from __future__ import annotations

import json
from pathlib import Path

from dlm_network.advisor import evaluate_recon_findings
from dlm_network.purple_blue_suite import (
    build_purple_matrix,
    export_purple_blue_bundle,
    map_mitre_attack,
)
from dlm_network.wids_mitm_detect import (
    detect_evil_twin_and_rogue_aps,
    detect_passive_mitm_indicators,
    run_defensive_wids_mitm_analysis,
)


def test_clean_roaming_aps_produce_no_evil_twin_alert() -> None:
    summary = {
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "aps": [
                        {"ssid": "LabNet-Corp", "bssid": "aa:bb:cc:11:22:01", "channel": 6, "encryption": "WPA3"},
                        {"ssid": "LabNet-Corp", "bssid": "aa:bb:cc:11:22:02", "channel": 36, "encryption": "WPA2/WPA3"},
                    ],
                    "deauth_alert_count": 0,
                }
            }
        }
    }
    res = detect_evil_twin_and_rogue_aps(summary)
    assert res["evil_twin_candidates"] == []
    assert res["encryption_downgrades"] == []
    assert res["baseline_ap_deviations"] == []


def test_evil_twin_multi_oui_downgrade_and_deauth_correlation() -> None:
    summary = {
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "aps": [
                        {"ssid": "LabNet-Corp", "bssid": "aa:bb:cc:00:00:01", "channel": 36, "encryption": "WPA3"},
                        {"ssid": "LabNet-Corp", "bssid": "de:ad:be:00:00:99", "channel": 6, "encryption": "OPEN", "beacon_anomaly": True},
                    ],
                    "deauth_alert_count": 14,
                }
            }
        }
    }
    res = detect_evil_twin_and_rogue_aps(summary)
    assert len(res["evil_twin_candidates"]) == 1
    cand = res["evil_twin_candidates"][0]
    assert cand["severity"] == "HIGH"
    assert cand["deauth_correlated"] is True
    assert len(res["encryption_downgrades"]) == 1
    assert len(res["beacon_deauth_correlations"]) == 1


def test_baseline_rogue_ap_deviation_detected() -> None:
    baseline = {
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "aps": [
                        {"ssid": "Office-Test", "bssid": "10:20:30:00:00:01", "channel": 1, "encryption": "WPA2"},
                    ]
                }
            }
        }
    }
    current = {
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "aps": [
                        {"ssid": "Office-Test", "bssid": "10:20:30:00:00:01", "channel": 1, "encryption": "WPA2"},
                        {"ssid": "Office-Test", "bssid": "99:88:77:00:00:aa", "channel": 11, "encryption": "OPEN"},
                    ]
                }
            }
        }
    }
    res = detect_evil_twin_and_rogue_aps(current, baseline=baseline)
    assert len(res["baseline_ap_deviations"]) == 1
    dev = res["baseline_ap_deviations"][0]
    assert dev["oui_changed"] is True
    assert dev["encryption_downgraded"] is True
    assert dev["severity"] == "HIGH"


def test_passive_mitm_indicators_gateway_arp_and_tls() -> None:
    baseline = {
        "network_state": {"gateway_ip": "192.0.2.1", "gateway_mac": "02:00:00:00:00:01"},
        "metadata_probe": {
            "tls_probe": {
                "inspected": True,
                "host": "198.51.100.10",
                "port": 443,
                "sha256_fingerprint": "aa" * 32,
            }
        },
    }
    current = {
        "network_state": {"gateway_ip": "192.0.2.1", "gateway_mac": "02:00:00:00:00:fe"},
        "dhcp": {"servers": ["192.0.2.1", "192.0.2.250"]},
        "passive_capture": {
            "ctf_plugins": {
                "anomalies": {
                    "arp_conflicts": [{"ip": "192.0.2.1", "macs": ["02:00:00:00:00:01", "02:00:00:00:00:fe"], "mac_count": 2}]
                },
                "ipv6_recon": {"rogue_ra_suspect": True, "ra_senders": ["fe80::1", "fe80::2"]},
            }
        },
        "metadata_probe": {
            "tls_probe": {
                "inspected": True,
                "host": "198.51.100.10",
                "port": 443,
                "sha256_fingerprint": "bb" * 32,
                "self_signed": True,
            },
            "ctf_active": {
                "tls_audits": [
                    {"host": "198.51.100.20", "port": 443, "sha256_fingerprint": "bb" * 32},
                ]
            },
        },
    }
    mitm = detect_passive_mitm_indicators(current, baseline=baseline)
    assert len(mitm["arp_spoofing_alerts"]) == 1
    assert mitm["arp_spoofing_alerts"][0]["involves_gateway"] is True
    kinds = {g["kind"] for g in mitm["gateway_anomalies"]}
    assert "gateway-mac-change" in kinds
    assert "multiple-dhcp-servers" in kinds
    assert len(mitm["tls_cert_changes"]) == 1
    assert len(mitm["tls_duplicate_certs"]) == 1
    assert mitm["ipv6_rogue_ra_alert"] is True


def test_advisor_attack_mapping_and_exports_integration(tmp_path: Path) -> None:
    baseline = {
        "network_state": {"gateway_ip": "192.0.2.1", "gateway_mac": "02:00:00:00:00:01"},
        "metadata_probe": {
            "tls_probe": {
                "inspected": True,
                "host": "198.51.100.10",
                "port": 443,
                "sha256_fingerprint": "11" * 32,
            }
        },
    }
    summary: dict = {
        "metadata": {"run_id": "test_v122"},
        "network_state": {"gateway_ip": "192.0.2.1", "gateway_mac": "02:00:00:00:00:99"},
        "dhcp": {"servers": ["192.0.2.1", "192.0.2.222"]},
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "aps": [
                        {"ssid": "Corp-Demo", "bssid": "aa:11:22:00:00:01", "channel": 36, "encryption": "WPA3"},
                        {"ssid": "Corp-Demo", "bssid": "bb:33:44:00:00:02", "channel": 6, "encryption": "OPEN"},
                    ],
                    "deauth_alert_count": 5,
                }
            },
            "ctf_plugins": {},
        },
        "metadata_probe": {
            "tls_probe": {
                "inspected": True,
                "host": "198.51.100.10",
                "port": 443,
                "sha256_fingerprint": "22" * 32,
            }
        },
    }
    summary["wids_mitm_detection"] = run_defensive_wids_mitm_analysis(summary, baseline=baseline)
    assert summary["wids_mitm_detection"]["has_evil_twin_suspect"] is True
    assert summary["wids_mitm_detection"]["has_mitm_suspect"] is True
    assert summary["wids_mitm_detection"]["highest_severity"] == "HIGH"

    adv = evaluate_recon_findings(summary)
    summary["recon_advisor"] = adv
    fids = {f["id"] for f in adv["findings"]}
    assert "ADV-WIDS-EVIL-TWIN" in fids
    assert "ADV-WIDS-ENC-DOWNGRADE" in fids
    assert "ADV-MITM-GATEWAY-CHANGE" in fids
    assert "ADV-MITM-TLS-CHANGE" in fids

    attack_rows = map_mitre_attack(summary)
    tids = {r["technique_id"] for r in attack_rows}
    assert "T1557" in tids
    assert "T1600.001" in tids
    assert "T1557.002" in tids

    matrix = build_purple_matrix(summary)
    controls = {r["control"]: r["status"] for r in matrix}
    assert controls["Wireless Evil-Twin / Rogue-AP WIDS"] == "FAIL"
    assert controls["Wireless Encryption-Downgrade Schutz"] == "FAIL"
    assert controls["Gateway- & TLS-Zertifikatsintegrität (MITM)"] == "FAIL"

    bundle = export_purple_blue_bundle(summary, tmp_path)
    stix = json.loads(Path(bundle["files"]["stix_bundle_json"]).read_text(encoding="utf-8"))
    assert any("x509-certificate" in o.get("pattern", "") for o in stix["objects"])
    suri = Path(bundle["files"]["suricata_rules"]).read_text(encoding="utf-8")
    assert "DLM WIDS Unexpected TLS Cert Change" in suri
    assert "DLM WIDS Multiple DHCP Servers Detected" in suri
    sigma = Path(bundle["files"]["sigma_yml"]).read_text(encoding="utf-8")
    assert "evil_twin_candidate" in sigma
    assert "tls_cert_fingerprint_change" in sigma


def test_real_live_schema_access_points_and_dhcp_gateways() -> None:
    baseline = {
        "dhcp": {"gateways": ["192.0.2.1"], "dhcp_server_id": "192.0.2.1"},
        "correlated_assets": [{"ip": "192.0.2.1", "macs": ["02:00:00:00:00:01"]}],
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "access_points": [
                        {"ssid": "DemoCorp", "bssid": "aa:bb:cc:00:00:01", "channel": 36, "band": "5 GHz", "hidden": False},
                    ]
                }
            }
        },
    }
    current = {
        "dhcp": {"gateways": ["192.0.2.1"], "dhcp_server_id": "192.0.2.2"},
        "correlated_assets": [{"ip": "192.0.2.1", "macs": ["02:00:00:00:00:ff"]}],
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "access_points": [
                        {"ssid": "DemoCorp", "bssid": "aa:bb:cc:00:00:01", "channel": 36, "band": "5 GHz", "hidden": False},
                        {"ssid": "DemoCorp", "bssid": "dd:ee:ff:00:00:09", "channel": 6, "band": "2.4 GHz", "hidden": False},
                    ]
                }
            }
        },
    }
    res = run_defensive_wids_mitm_analysis(current, baseline=baseline)
    assert res["observed_ap_count"] == 2
    assert res["baseline_ap_count"] == 1
    assert len(res["evil_twin_candidates"]) == 1
    assert len(res["baseline_ap_deviations"]) == 1
    assert any(g["kind"] == "gateway-mac-change" for g in res["gateway_anomalies"])

