"""Tests für `dlm-network v13.3.8-rc1` (Automatische Finding-Investigation, XOR-/TTL-Bugfixes)."""

from __future__ import annotations

from dlm_network.analyzers.decoder_chain import single_byte_xor_crib_search
from dlm_network.finding_validator import validate_all_findings


def test_finding_validator_classifies_real_vs_false_positive_findings() -> None:
    summary = {
        "dhcp": {"assigned_ip": "100.87.243.89", "gateways": ["100.87.255.254"], "dns_servers": ["10.175.179.132"]},
        "passive_capture": {
            "pcap_path": "/tmp/sample.pcapng",
            "hardware_sensors": {
                "esp32_marauder": {
                    "firmware_info": "Hardware: ESP32-C5 DevKit | Station MAC: 10:BD:A3:D6:5B:AC",
                }
            },
            "ctf_plugins": {
                "covert_channels": {
                    "dns_exfil_suspects": [
                        {"base_domain": "gvt1.com", "unique_subdomains": 4, "avg_entropy": 3.07, "decoded_stream": None}
                    ]
                },
                "modern_fingerprints": {
                    "asymmetric_routing": [
                        {"host_a": "100.87.243.89", "host_b": "144.76.59.37", "est_hops_a_to_b": 0, "est_hops_b_to_a": 9}
                    ]
                },
                "ipv6_recon": {
                    "hosts": [
                        {"ipv6": "fe80::1", "eth_mac": "aa:bb:cc:11:22:33", "eui64_decoded_mac": "aa:bb:cc:11:22:33"}
                    ]
                },
                "flag_scanner": {"matches": []},
                "decoder_chain": {"decoded_findings": [{"decoded": "HTB{p7j\x18\x04!}", "chain": "xor(0x6d)"}]},
            },
        },
        "metadata_probe": {
            "ctf_active": {
                "client_isolation": {
                    "tested": True,
                    "status": "client-to-client-allowed",
                    "neighbors_tested": [
                        {"ip": "10.175.179.132", "icmp_reachable": True},
                        {"ip": "100.84.15.180", "icmp_reachable": True},
                    ],
                }
            }
        },
        "recon_advisor": {
            "findings": [
                {"id": "ADV-WIDS-PINEAPPLE", "severity": "HIGH", "target": "5", "evidence": "Erster Fund: Failed to set AP MAC: 0x3005"},
                {"id": "ADV-WIDS-MULTISSID", "severity": "MEDIUM", "target": "29", "evidence": "Erster Fund: 10:BD:A3:D6:5B:AD"},
                {"id": "ADV-DNS-EXFIL", "severity": "MEDIUM", "target": "gvt1.com", "evidence": "4 Subdomains, Entropie 3.07"},
                {"id": "ADV-NO-CLIENT-ISOLATION", "severity": "MEDIUM", "target": "Lokales Subnetz", "evidence": "2 erreichbar"},
                {"id": "ADV-IPV6-EUI64", "severity": "LOW", "target": "IPv6-Hosts", "evidence": "1 Host"},
                {"id": "ADV-ASYMMETRIC-ROUTING", "severity": "LOW", "target": "Netzpfad", "evidence": "1 Paar"},
                {"id": "ADV-CTF-FLAGS", "severity": "INFO", "target": "PCAP", "evidence": "1 Fund"},
            ]
        },
    }

    res = validate_all_findings(summary)
    by_id = {r["finding_id"]: r for r in res["results"]}
    assert by_id["ADV-WIDS-PINEAPPLE"]["verdict"] == "LIKELY_FALSE_POSITIVE"
    assert by_id["ADV-WIDS-MULTISSID"]["verdict"] == "LIKELY_FALSE_POSITIVE"
    assert by_id["ADV-DNS-EXFIL"]["verdict"] == "LIKELY_FALSE_POSITIVE"
    assert by_id["ADV-ASYMMETRIC-ROUTING"]["verdict"] == "LIKELY_FALSE_POSITIVE"
    assert by_id["ADV-CTF-FLAGS"]["verdict"] == "LIKELY_FALSE_POSITIVE"
    assert by_id["ADV-NO-CLIENT-ISOLATION"]["verdict"] == "CONFIRMED"
    assert by_id["ADV-IPV6-EUI64"]["verdict"] == "CONFIRMED"
    assert res["adjusted_risk_score"] == 17  # 12 (MED client-iso) + 5 (LOW eui64)
    assert res["adjusted_risk_level"] == "MEDIUM"


def test_xor_decoder_rejects_control_char_garbage_but_keeps_real_flags() -> None:
    import re

    rx = [re.compile(r"(?:CTF|HTB|THM)\{[^\}]{3,40}\}")]
    # Echte Flag XOR 0x42 -> wird erkannt
    real_blob = bytes(b ^ 0x42 for b in b"prefix CTF{valid_flag_123} suffix")
    real_hits = single_byte_xor_crib_search(real_blob, rx)
    assert any(h["decoded"] == "CTF{valid_flag_123}" for h in real_hits)

    # Binär-Müll mit Steuerzeichen XOR 0x6d -> wird verworfen
    junk_blob = bytes(b ^ 0x6D for b in b"HTB{p7j\x18\x048!\x05>L\x07}")
    assert single_byte_xor_crib_search(junk_blob, rx) == []
