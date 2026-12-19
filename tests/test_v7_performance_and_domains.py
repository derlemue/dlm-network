"""Tests für dlm-network v7: Protocol-Gating, Shared Scapy Cache, Recon-Advisor, pcap-diff,
VPN/IKE, Enterprise Ops (Syslog/NTP), Custom Binary Profiler sowie SNMPv3 & NetBIOS Probes."""

from __future__ import annotations

import json
import socket
import struct
import threading
from pathlib import Path

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap  # type: ignore[import-untyped]

from dlm_network.advisor import evaluate_recon_findings
from dlm_network.analyzers import AnalysisContext, run_all_analyzers
from dlm_network.analyzers.enterprise_ops import EnterpriseOpsAnalyzer
from dlm_network.analyzers.hardware_binary import HardwareBinaryAnalyzer
from dlm_network.analyzers.vpn_ike import VPNIKEAnalyzer
from dlm_network.deep_recon import (
    _ber_encode_tlv,
    parse_nbstat_response,
    parse_snmpv3_report,
    probe_netbios_node_status,
    probe_snmpv3_engine_id,
)
from dlm_network.diff_engine import diff_pcaps
from dlm_network.main import main


def test_protocol_gating_and_shared_scapy_cache(tmp_path: Path) -> None:
    """Prüft Protocol-Gating (irrel. Plugins in 0 ms geskippt) und Thread-Safe Scapy-Caching."""
    pcap = tmp_path / "http_only.pcap"
    pkts = [
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02")
        / IP(src="10.0.0.10", dst="10.0.0.20")
        / TCP(sport=54321, dport=80, flags="PA")
        / Raw(load=b"GET / HTTP/1.1\r\nHost: demo.local\r\n\r\n")
    ]
    wrpcap(str(pcap), pkts)

    ctx = AnalysisContext(pcap_path=pcap, export_objects=False)
    results = run_all_analyzers(
        ctx,
        enabled_names=["ipv6_recon", "wifi_frames", "usb_ble", "vpn_ike", "flag_scanner"],
    )

    # IPv6, Wi-Fi, USB/BLE und VPN/IKE dürfen mangels passender Protokolle im io,phs geskippt werden
    assert results["ipv6_recon"].get("skipped_by_protocol_gate") is True
    assert results["wifi_frames"].get("skipped_by_protocol_gate") is True
    assert results["usb_ble"].get("skipped_by_protocol_gate") is True
    assert results["vpn_ike"].get("skipped_by_protocol_gate") is True
    assert "skipped_by_protocol_gate" not in results["flag_scanner"]

    # Shared Scapy Cache liefert identische Objekt-Instanz ohne zweites Laden
    p1 = ctx.get_scapy_packets()
    p2 = ctx.get_scapy_packets()
    assert len(p1) == 1
    assert p1 is p2


def test_recon_advisor_risk_scoring() -> None:
    """Prüft deterministisches Scoring (HIGH/MEDIUM/LOW/INFO -> CRITICAL) im Recon-Advisor."""
    summary = {
        "passive_capture": {
            "ctf_plugins": {
                "credentials": {
                    "findings": [
                        {"protocol": "HTTP", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "kind": "Basic Auth"}
                    ]
                },
                "anomalies": {
                    "arp_conflicts": [{"ip": "10.0.0.1", "mac_count": 2, "macs": ["aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02"]}]
                },
                "ad_enterprise": {
                    "smb_servers": [{"server_ip": "10.0.0.50", "dialect": "0x0311", "signing_required": False}]
                },
                "vpn_ike": {
                    "ike_sessions": [
                        {
                            "src_ip": "10.0.0.9",
                            "dst_ip": "10.0.0.1",
                            "exchange_type": "IKEv1 Aggressive Mode (4)",
                            "vendor_ids": ["Cisco Unity"],
                        }
                    ]
                },
                "ipv6_recon": {"eui64_count": 2, "rogue_ra_suspect": False},
                "flag_scanner": {"count": 1},
            }
        },
        "metadata_probe": {
            "ctf_active": {
                "tls_audits": [{"ip": "10.0.0.1", "port": 443, "weak_versions": ["TLS 1.0"], "supported_versions": ["TLS 1.0", "TLS 1.2"]}],
                "client_isolation": {"status": "client-to-client-allowed", "reachable_count": 3},
            }
        },
    }

    adv = evaluate_recon_findings(summary)
    assert adv["risk_level"] == "CRITICAL"
    assert adv["overall_risk_score"] >= 80
    assert adv["counts_by_severity"]["HIGH"] >= 4
    assert adv["counts_by_severity"]["MEDIUM"] >= 2
    assert adv["counts_by_severity"]["LOW"] >= 1
    assert adv["counts_by_severity"]["INFO"] >= 1
    ids = {f["id"] for f in adv["findings"]}
    assert {"ADV-CLEARTEXT-CREDS", "ADV-ARP-CONFLICT", "ADV-SMB-SIGNING-OFF", "ADV-IKE-AGGRESSIVE", "ADV-WEAK-TLS"} <= ids


def test_pcap_diff_engine_and_cli(tmp_path: Path) -> None:
    """Vergleicht zwei PCAPs direkt per `diff_pcaps` und `dlm-network pcap-diff` CLI."""
    pcap_a = tmp_path / "base.pcap"
    pcap_b = tmp_path / "target.pcap"

    base_pkts = [
        Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:02")
        / IP(src="10.20.0.10", dst="10.20.0.53")
        / UDP(sport=50000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="baseline.corp.local")),
    ]
    target_pkts = [
        *base_pkts,
        Ether(src="00:11:22:33:44:09", dst="00:11:22:33:44:02")
        / IP(src="10.20.0.99", dst="10.20.0.53")
        / UDP(sport=50001, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="new-c2.evil.local")),
        Ether(src="00:11:22:33:44:09", dst="00:11:22:33:44:02")
        / IP(src="10.20.0.99", dst="10.20.0.80")
        / TCP(sport=44444, dport=8080, flags="PA")
        / Raw(load=b"GET /secret HTTP/1.1\r\nX-Note: flag{pcap_diff_v7_ok}\r\n\r\n"),
    ]
    wrpcap(str(pcap_a), base_pkts)
    wrpcap(str(pcap_b), target_pkts)

    diff = diff_pcaps(pcap_a, pcap_b)
    assert diff["pcap_metrics"]["packets_a"] == 1
    assert diff["pcap_metrics"]["packets_b"] == 3
    assert any("new-c2.evil.local" in q for q in diff["dns_queries"]["added"])
    assert any("flag{pcap_diff_v7_ok}" in fl for fl in diff["ctf_flags"]["added"])
    assert any("10.20.0.80:8080" in fl for fl in diff["flows"]["added"])

    out_json = tmp_path / "pdiff.json"
    rc = main(["pcap-diff", str(pcap_a), str(pcap_b), "--json-out", str(out_json), "--no-color"])
    assert rc == 0
    saved = json.loads(out_json.read_text(encoding="utf-8"))
    assert saved["pcap_metrics"]["packets_b"] == 3


def test_vpn_ike_and_enterprise_ops_analyzers(tmp_path: Path) -> None:
    """Testet VPNIKEAnalyzer (IKEv1 Aggressive Mode + Cisco Unity VID) & EnterpriseOpsAnalyzer (Syslog + NTP)."""
    pcap = tmp_path / "vpn_ops.pcap"

    # 1. IKEv1 Aggressive Mode (exchange_type=4) + Vendor ID Payload (next=13 -> Cisco Unity)
    cisco_vid = bytes.fromhex("12f5f28c457168a9702d9fe274cc0100")
    vid_payload = struct.pack("!BBH", 0, 0, 4 + len(cisco_vid)) + cisco_vid
    ike_hdr = (
        b"\x11" * 8  # Initiator SPI
        + b"\x00" * 8  # Responder SPI
        + struct.pack("!BBBBII", 13, 0x10, 4, 0x00, 0, 28 + len(vid_payload))
    )
    ike_pkt = (
        Ether(src="00:aa:bb:cc:dd:01", dst="00:aa:bb:cc:dd:02")
        / IP(src="10.30.0.5", dst="10.30.0.1")
        / UDP(sport=500, dport=500)
        / Raw(load=ike_hdr + vid_payload)
    )

    # 2. Syslog 514/udp (<34> = fac 4 auth, sev 2 CRIT)
    syslog_pkt = (
        Ether(src="00:aa:bb:cc:dd:05", dst="00:aa:bb:cc:dd:09")
        / IP(src="10.30.0.20", dst="10.30.0.250")
        / UDP(sport=44111, dport=514)
        / Raw(load=b"<34>Oct 11 22:14:15 gw01 sshd[123]: Failed password for root")
    )

    # 3. NTPv4 Server Response (123/udp): flags=0x24 (VN=4, Mode=4 Server), stratum=2
    ntp_pkt = (
        Ether(src="00:aa:bb:cc:dd:09", dst="00:aa:bb:cc:dd:05")
        / IP(src="10.30.0.123", dst="10.30.0.20")
        / UDP(sport=123, dport=45123)
        / Raw(load=bytes([0x24, 2, 6, 0xEC]) + b"\x00" * 44)
    )

    wrpcap(str(pcap), [ike_pkt, syslog_pkt, ntp_pkt])
    ctx = AnalysisContext(pcap_path=pcap, export_objects=False)

    vpn_res = VPNIKEAnalyzer().analyze(ctx)
    assert vpn_res["aggressive_mode_count"] == 1
    assert len(vpn_res["ike_sessions"]) == 1
    assert "Cisco Unity" in vpn_res["ike_sessions"][0]["vendor_ids"]

    ops_res = EnterpriseOpsAnalyzer().analyze(ctx)
    assert len(ops_res["syslog_messages"]) == 1
    assert ops_res["syslog_messages"][0]["severity"] == "CRIT"
    assert "Failed password" in ops_res["syslog_messages"][0]["message"]
    assert len(ops_res["ntp_peers"]) == 1
    assert ops_res["ntp_peers"][0]["stratum"] == "2"


def test_hardware_binary_protocol_profiler(tmp_path: Path) -> None:
    """Testet automatische Magic-Byte-, Längenpräfix- und Offset-Erkennung auf Custom-Binary-TCP-Stream."""
    pcap = tmp_path / "custom_bin.pcap"
    pkts = []
    bodies = [
        b"\x01\xde\xad\xbe\xef\x00\x01",
        b"\x02\xca\xfe\xba\xbe\x00\x02\x99",
        b"\x03\x11\x22\x33\x44\x00\x03\x88\x77",
        b"\x04\xaa\xbb\xcc\xdd\x00\x04",
    ]
    for idx, body in enumerate(bodies):
        # Magic 0xCA 0xFE + 2-Byte Big-Endian Payload-Length + Body
        frame = b"\xca\xfe" + struct.pack(">H", len(body)) + body
        pkts.append(
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="10.40.0.10", dst="10.40.0.20")
            / TCP(sport=51000 + idx, dport=13370, flags="PA")
            / Raw(load=frame)
        )
    wrpcap(str(pcap), pkts)

    ctx = AnalysisContext(pcap_path=pcap, export_objects=False)
    res = HardwareBinaryAnalyzer().analyze(ctx)
    assert len(res["binary_protocols"]) == 1
    prof = res["binary_protocols"][0]
    assert prof["endpoint"] == "10.40.0.20:13370"
    assert prof["magic_prefix_hex"] == "ca fe"
    assert prof["length_prefix"] is not None
    assert prof["length_prefix"]["format"] == "2B-BE@2"
    assert 0 in prof["constant_offsets"] and 1 in prof["constant_offsets"]
    assert 4 in prof["dynamic_offsets"]


def test_snmpv3_and_netbios_parsers_and_udp_probes() -> None:
    """Testet SNMPv3 EngineID Discovery & NetBIOS NBSTAT Parser inkl. Live-Localhost-UDP-Mocks."""
    # 1. Synthetische SNMPv3-Report-Antwort (PEN=9 Cisco, Format=3 MAC aa:bb:cc:dd:ee:ff, Boots=7, Time=4200)
    eng_id = bytes.fromhex("8000000903aabbccddeeff")
    usm_seq = _ber_encode_tlv(
        0x30,
        _ber_encode_tlv(0x04, eng_id)
        + _ber_encode_tlv(0x02, bytes([7]))
        + _ber_encode_tlv(0x02, (4200).to_bytes(2, "big"))
        + _ber_encode_tlv(0x04, b"")
        + _ber_encode_tlv(0x04, b"")
        + _ber_encode_tlv(0x04, b""),
    )
    snmp_reply = _ber_encode_tlv(
        0x30,
        _ber_encode_tlv(0x02, b"\x03")
        + _ber_encode_tlv(0x30, _ber_encode_tlv(0x02, b"\x01"))
        + _ber_encode_tlv(0x04, usm_seq)
        + _ber_encode_tlv(0x30, b""),
    )

    parsed_s3 = parse_snmpv3_report(snmp_reply)
    assert parsed_s3["detected"] is True
    assert parsed_s3["enterprise_pen"] == 9
    assert parsed_s3["vendor"] == "Cisco Systems"
    assert parsed_s3["embedded_mac"] == "aa:bb:cc:dd:ee:ff"
    assert parsed_s3["engine_boots"] == 7
    assert parsed_s3["engine_time_sec"] == 4200

    # 2. Synthetische NBSTAT-Antwort (Host DC01, Group CORP, MAC de:ad:be:ef:12:34)
    rdata = (
        bytes([2])
        + b"DC01           " + bytes([0x00]) + struct.pack("!H", 0x0400)
        + b"CORP           " + bytes([0x00]) + struct.pack("!H", 0x8400)
        + bytes.fromhex("deadbeef1234")
    )
    nb_reply = (
        struct.pack("!HHHHHH", 0x1337, 0x8400, 0, 1, 0, 0)
        + b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        + struct.pack("!HHIH", 0x0021, 0x0001, 0, len(rdata))
        + rdata
    )

    parsed_nb = parse_nbstat_response(nb_reply)
    assert parsed_nb["detected"] is True
    assert parsed_nb["hostname"] == "DC01"
    assert parsed_nb["workgroup"] == "CORP"
    assert parsed_nb["mac"] == "de:ad:be:ef:12:34"

    # 3. Live-UDP-Mock-Test gegen 127.0.0.1 für beide Probes
    def _run_udp_once(reply_bytes: bytes) -> tuple[int, threading.Thread]:
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        srv.settimeout(3.0)
        port = srv.getsockname()[1]

        def _worker() -> None:
            try:
                _data, addr = srv.recvfrom(2048)
                srv.sendto(reply_bytes, addr)
            finally:
                srv.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        return port, t

    p_s3, t_s3 = _run_udp_once(snmp_reply)
    res_s3 = probe_snmpv3_engine_id("127.0.0.1", port=p_s3, timeout=2.0)
    t_s3.join(timeout=2.0)
    assert res_s3["detected"] is True
    assert res_s3["vendor"] == "Cisco Systems"

    p_nb, t_nb = _run_udp_once(nb_reply)
    res_nb = probe_netbios_node_status("127.0.0.1", port=p_nb, timeout=2.0)
    t_nb.join(timeout=2.0)
    assert res_nb["detected"] is True
    assert res_nb["hostname"] == "DC01"
