"""Unit-Tests für DHCP-PCAP-Parser (Scapy + TLV), Option-82/121-Decoder und IPv4/CGNAT-Utils."""

from __future__ import annotations

from pathlib import Path

from dlm_network.interface_mgr import parse_dhcp_pcap
from dlm_network.utils import classify_ipv4, decode_dhcp_option_82, decode_dhcp_option_121, is_local_or_cgnat_ipv4


def test_classify_ipv4_and_cgnat() -> None:
    assert classify_ipv4("100.87.104.60") == "cgnat (RFC 6598)"
    assert is_local_or_cgnat_ipv4("100.87.104.60") is True
    assert classify_ipv4("10.175.179.132") == "private (RFC 1918)"
    assert is_local_or_cgnat_ipv4("10.175.179.132") is True
    assert classify_ipv4("192.0.2.1") == "documentation (RFC 5737)"
    assert classify_ipv4("8.8.8.8") == "public"
    assert is_local_or_cgnat_ipv4("8.8.8.8") is False


def test_decode_option_82_real_payload() -> None:
    # Echte Option-82-Nutzdaten aus einem Live-Lauf (Hex -> ASCII Circuit & Remote ID)
    raw = bytes.fromhex(
        "011a6d622d737461672d72742d68737075652d317c317c312f312f32"
        "021161613a61633a30303a30303a30313a3033"
    )
    decoded = decode_dhcp_option_82(raw)
    assert len(decoded["suboptions"]) == 2
    assert decoded["suboptions"][0]["ascii"] == "mb-stag-rt-hspue-1|1|1/1/2"
    assert decoded["suboptions"][1]["ascii"] == "aa:ac:00:00:01:03"


def test_decode_option_121_routes() -> None:
    # 10.99.0.0/16 via 100.87.255.254 und 0.0.0.0/0 via 10.0.0.1
    raw = bytes([16, 10, 99, 100, 87, 255, 254, 0, 10, 0, 0, 1])
    routes = decode_dhcp_option_121(raw)
    assert routes == ["10.99.0.0/16 via 100.87.255.254", "0.0.0.0/0 via 10.0.0.1"]


def test_parse_dhcp_pcap_all_options(dhcp_pcap: Path) -> None:
    res = parse_dhcp_pcap(dhcp_pcap)
    assert res["packet_count"] == 1
    assert res["parser_used"] == "scapy"
    assert "ACK" in res["message_types"]
    assert res["captive_portal_uri_opt114"] == "https://portal.ctf.internal/api"

    by_code = {opt["code"]: opt for opt in res["options"]}
    assert 1 in by_code and by_code[1]["value"] == "255.252.0.0"
    assert 3 in by_code and by_code[3]["value"] == "100.87.255.254"
    assert 82 in by_code and "sw-ctf-01|Gi1/0/2" in by_code[82]["value"]
    assert 121 in by_code and "10.99.0.0/16 via 100.87.255.254" in by_code[121]["value"]
    assert 224 in by_code and by_code[224]["value"] == "CTF{dhcp_private_opt224}"
    assert len(res["private_options_224_254"]) == 1
