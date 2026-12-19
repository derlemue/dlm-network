"""Tests für dlm-network v9.0: Peak-Level Recon (`peak_recon.py`), Cross-Layer RF ↔ LAN Korrelation,
`PORT_PROFILES['peak']`, HTTP Tech-Stack/CORS/Cookie-Audit, Host-Rollen-Inferenz & Advisor-Regeln."""

from __future__ import annotations

from dlm_network.advisor import evaluate_recon_findings
from dlm_network.metadata_probe import resolve_port_profile
from dlm_network.peak_recon import (
    correlate_rf_and_lan,
    detect_http_tech_stack,
    infer_host_roles,
)


def test_peak_port_profile_coverage() -> None:
    peak_p = resolve_port_profile("peak")
    assert len(peak_p) >= 280
    assert {22, 53, 80, 443, 445, 853, 1883, 3389, 5432, 6379, 8006, 8080, 8291, 9200, 16992, 37777} <= set(peak_p)


def test_correlate_rf_and_lan_groups_physical_aps_and_matches_macs() -> None:
    summary = {
        "passive_capture": {
            "passive_hosts": [
                {"ip": "10.0.0.50", "mac": "02:11:22:33:44:07", "vendor": "ExampleVendor"},
                {"ip": "10.0.0.1", "mac": "02:aa:bb:00:00:01", "vendor": "APVendor"},
            ],
            "ctf_plugins": {"ipv6_recon": {"hosts": []}},
            "hardware_sensors": {
                "esp32_marauder": {
                    "access_points": [
                        {"bssid": "02:aa:bb:cc:02:e4", "ssid": "", "hidden": True, "band": "5 GHz", "channel": 100, "rssi": -80, "vendor": "APVendor"},
                        {"bssid": "02:aa:bb:cc:02:e5", "ssid": "Example-Med", "hidden": False, "band": "5 GHz", "channel": 100, "rssi": -79, "vendor": "APVendor"},
                        {"bssid": "02:aa:bb:cc:02:e6", "ssid": "Example-Hotspot", "hidden": False, "band": "5 GHz", "channel": 100, "rssi": -78, "vendor": "APVendor"},
                        {"bssid": "02:55:66:34:e8:11", "ssid": "Example-Guest", "hidden": False, "band": "5 GHz", "channel": 116, "rssi": -84, "vendor": "APVendor2"},
                    ],
                    "probe_clients": [
                        {"client_mac": "02:11:22:33:44:07", "vendor": "ExampleVendor", "requested_ssids": ["Example-CorpNet"]},
                    ],
                    "ble_devices": [
                        {"mac": "02:11:22:33:44:07", "name": "TestBLE", "vendor": "ExampleVendor"},
                    ],
                }
            },
        }
    }
    corr = correlate_rf_and_lan(summary)
    assert corr["physical_ap_count"] == 2
    assert corr["total_bssids"] == 4
    assert corr["ap_clusters"][0]["bssid_count"] == 3
    assert corr["ap_clusters"][0]["hidden_bssids"] == 1
    assert len(corr["exact_mac_matches"]) == 2
    assert len(corr["oui_overlaps"]) >= 1


def test_detect_http_tech_stack_and_cors_cookie_audit() -> None:
    res = detect_http_tech_stack(
        headers={
            "server": "nginx/1.24.0",
            "x-powered-by": "PHP/8.2",
            "set-cookie": "PHPSESSID=abc123; path=/",
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        },
        body_text="<title>Grafana Admin</title>",
        title="Grafana Admin",
    )
    assert "Nginx" in res["technologies"]
    assert "PHP" in res["technologies"]
    assert "Grafana" in res["technologies"]
    assert "missing-HttpOnly" in res["cookie_issues"]
    assert "missing-Secure" in res["cookie_issues"]
    assert res["cors_risk"] == "high-wildcard-with-credentials"


def test_infer_host_roles_and_advisor_peak_rules() -> None:
    summary = {
        "dhcp": {"gateways": ["10.0.0.1"], "dns_servers": ["10.0.0.2"]},
        "passive_capture": {
            "passive_hosts": [
                {"ip": "10.0.0.10", "vendor": "Dell"},
            ],
            "ctf_plugins": {},
        },
        "metadata_probe": {
            "port_scan": {
                "hosts": [
                    {"ip": "10.0.0.10", "open_ports": [{"port": 22}, {"port": 443}, {"port": 5432}]},
                ]
            },
            "ctf_active": {
                "ssh_audits": [{"ip": "10.0.0.10", "port": 22, "weak_count": 2, "weak_algorithms": ["kex:diffie-hellman-group1-sha1", "cipher:aes128-cbc"]}],
                "tls_postures": [{"ip": "10.0.0.10", "port": 443, "self_signed": True, "days_remaining": 10, "subject": "CN=test", "not_after": "soon"}],
                "http_triage": [{"url": "https://10.0.0.10:443/", "host": "10.0.0.10", "status": 200, "tech_stack": {"technologies": ["Nginx"], "cors_risk": "high-wildcard-with-credentials"}, "discovered_paths": [{"path": "/metrics", "status": 200}]}],
                "reverse_dns": [{"ip": "10.0.0.10", "ptr": "db01.lab.local"}],
            },
        },
        "rf_lan_correlation": {"physical_ap_count": 3, "total_bssids": 9, "exact_mac_matches": [], "oui_overlaps": []},
    }
    roles = infer_host_roles(summary)
    db_row = [r for r in roles if r["ip"] == "10.0.0.10"][0]
    assert "Database" in db_row["roles"]
    assert "Web/Proxy" in db_row["roles"]
    assert db_row["ptr"] == "db01.lab.local"

    adv = evaluate_recon_findings(summary)
    ids = {f["id"] for f in adv["findings"]}
    assert "ADV-SSH-WEAK-ALG" in ids
    assert "ADV-TLS-SELFSIGNED" in ids
    assert "ADV-TLS-EXPIRING" in ids
    assert "ADV-CORS-WILDCARD-CREDS" in ids
    assert "ADV-HTTP-PATHS" in ids
    assert "ADV-RF-AP-CLUSTERS" in ids
