"""Umfassende Tests für alle dlm-network v4 Recon- & Forensik-Module."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from scapy.all import (  # type: ignore[import-untyped]
    Dot11,
    Dot11Beacon,
    Dot11Elt,
    Dot11ProbeReq,
    Dot11ProbeResp,
    Ether,
    ICMPv6ND_RA,
    IP,
    IPv6,
    RadioTap,
    Raw,
    TCP,
    wrpcap,
)

from dlm_network.analyzers import AnalysisContext
from dlm_network.analyzers.ad_enterprise import ADEnterpriseAnalyzer, detect_virtual_gateway_mac
from dlm_network.analyzers.iot_ot import IoTOTAnalyzer
from dlm_network.analyzers.ipv6_recon import IPv6ReconAnalyzer, extract_mac_from_eui64
from dlm_network.analyzers.passive_fingerprinting import (
    PassiveFingerprintingAnalyzer,
    compute_ja3,
    compute_ja3s,
)
from dlm_network.analyzers.stream_carver import StreamCarverAnalyzer
from dlm_network.analyzers.usb_ble import decode_usb_hid_keyboard_reports
from dlm_network.analyzers.wifi_frames import WifiFramesAnalyzer
from dlm_network.correlator import (
    build_dynamic_topology_svg,
    build_forensic_timeline,
    correlate_assets,
    export_recon_artifacts,
)
from dlm_network.main import load_and_validate_config, main
from dlm_network.metadata_probe import MetadataProber, compute_shodan_favicon_hash
from dlm_network.presets import PRESETS, apply_preset


def test_passive_os_fingerprint_and_ja3(tmp_path: Path) -> None:
    pkts = [
        # Linux-typischer SYN (TTL=64, Window=29200, MSS+SACK+TS+NOP+WS)
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="10.0.1.10", dst="10.0.1.20", ttl=64, flags="DF")
        / TCP(sport=50000, dport=443, flags="S", window=29200, options=[("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]),
        # Windows-typischer SYN (TTL=128, Window=64240, MSS+NOP+WS+NOP+NOP+SACK)
        Ether(src="02:00:00:00:00:03", dst="02:00:00:00:00:02")
        / IP(src="10.0.1.30", dst="10.0.1.20", ttl=128, flags="DF")
        / TCP(sport=50001, dport=445, flags="S", window=64240, options=[("MSS", 1460), ("NOP", None), ("WScale", 8), ("NOP", None), ("NOP", None), ("SAckOK", b"")]),
    ]
    p = tmp_path / "os_fp.pcapng"
    wrpcap(str(p), pkts)

    res = PassiveFingerprintingAnalyzer().analyze(AnalysisContext(pcap_path=p))
    by_ip = {o["ip"]: o for o in res["os_fingerprints"]}
    assert "Linux" in by_ip["10.0.1.10"]["os_guess"]
    assert "Windows" in by_ip["10.0.1.30"]["os_guess"]

    # JA3 & JA3S inkl. GREASE-Filterung prüfen
    j_str, j_md5 = compute_ja3("0x0303", "0x0a0a,0x1301,0x1302", "0x0000,0x2a2a,0x000b", "0x001d", "0x00")
    assert "2570" not in j_str and "10794" not in j_str
    assert j_str == "771,4865-4866,0-11,29,0"
    assert len(j_md5) == 32

    js_str, js_md5 = compute_ja3s("0x0303", "0x1301", "0x002b,0x0033")
    assert js_str == "771,4865,43-51"
    assert len(js_md5) == 32


def test_stream_carver_extracts_png_and_pem(tmp_path: Path) -> None:
    png_blob = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x0dIHDR_TEST_DATA" + b"IEND\xaeB`\x82"
    pem_blob = b"-----BEGIN CERTIFICATE-----\nMIIBTESTDATA==\n-----END CERTIFICATE-----\n"

    pkts = [
        Ether() / IP(src="10.0.2.1", dst="10.0.2.2") / TCP(sport=40000, dport=9999, seq=1, flags="PA") / Raw(load=b"PREAMBLE" + png_blob),
        Ether() / IP(src="10.0.2.3", dst="10.0.2.4") / TCP(sport=40001, dport=9998, seq=1, flags="PA") / Raw(load=pem_blob),
    ]
    p = tmp_path / "carve.pcapng"
    wrpcap(str(p), pkts)

    run_dir = tmp_path / "run_carve"
    run_dir.mkdir()
    res = StreamCarverAnalyzer().analyze(AnalysisContext(pcap_path=p, run_dir=run_dir, export_objects=True))
    types = {c["magic_type"] for c in res["carved_files"]}
    assert "PNG" in types
    assert "PEM" in types
    assert all(Path(c["path"]).is_file() for c in res["carved_files"])


def test_ipv6_eui64_and_rogue_ra(tmp_path: Path) -> None:
    assert extract_mac_from_eui64("fe80::211:22ff:fe33:4455") == "00:11:22:33:44:55"
    assert extract_mac_from_eui64("2001:db8::1") is None

    pkts = [
        Ether(src="00:11:22:33:44:55", dst="33:33:00:00:00:01")
        / IPv6(src="fe80::211:22ff:fe33:4455", dst="ff02::1")
        / ICMPv6ND_RA(),
        Ether(src="de:ad:be:ef:00:99", dst="33:33:00:00:00:01")
        / IPv6(src="fe80::dcad:beff:feef:99", dst="ff02::1")
        / ICMPv6ND_RA(),
    ]
    p = tmp_path / "ipv6_ra.pcapng"
    wrpcap(str(p), pkts)

    res = IPv6ReconAnalyzer().analyze(AnalysisContext(pcap_path=p))
    assert res["host_count"] == 2
    assert res["eui64_count"] == 2
    assert res["rogue_ra_suspect"] is True


def test_ad_virtual_gateway_macs(tmp_path: Path) -> None:
    assert detect_virtual_gateway_mac("00:00:0c:07:ac:0a") == "Cisco HSRP v1 (Group 10)"
    assert detect_virtual_gateway_mac("00:00:5e:00:01:2a") == "VRRP IPv4 (VRID 42)"

    pkts = [
        Ether(src="00:00:0c:07:ac:0a", dst="ff:ff:ff:ff:ff:ff") / IP(src="10.0.0.1", dst="10.0.0.255"),
        Ether(src="00:00:5e:00:01:2a", dst="ff:ff:ff:ff:ff:ff") / IP(src="10.0.0.2", dst="10.0.0.255"),
    ]
    p = tmp_path / "vmacs.pcapng"
    wrpcap(str(p), pkts)

    res = ADEnterpriseAnalyzer().analyze(AnalysisContext(pcap_path=p))
    protos = {v["redundancy_protocol"] for v in res["virtual_gateway_macs"]}
    assert "Cisco HSRP v1 (Group 10)" in protos
    assert "VRRP IPv4 (VRID 42)" in protos


def test_iot_mqtt_and_modbus(tmp_path: Path) -> None:
    # MQTT v3.1.1 PUBLISH: Topic "factory/temp", Payload "42.5"
    topic = b"factory/temp"
    payload = b"42.5"
    var_hdr = len(topic).to_bytes(2, "big") + topic + payload
    mqtt_pub = bytes([0x30, len(var_hdr)]) + var_hdr

    # Modbus/TCP: TxID=1, Proto=0, Len=6, Unit=1, FC=3 (Read Holding Registers), Addr=100, Count=2
    modbus_req = bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x64, 0x00, 0x02])

    pkts = [
        Ether() / IP(src="10.20.0.5", dst="10.20.0.10") / TCP(sport=41000, dport=1883, flags="PA", seq=1) / Raw(load=mqtt_pub),
        Ether() / IP(src="10.20.0.5", dst="10.20.0.50") / TCP(sport=41001, dport=502, flags="PA", seq=1) / Raw(load=modbus_req),
    ]
    p = tmp_path / "iot_ot.pcapng"
    wrpcap(str(p), pkts)

    res = IoTOTAnalyzer().analyze(AnalysisContext(pcap_path=p))
    assert any(m["topic"] == "factory/temp" and m["payload"] == "42.5" for m in res["mqtt"])
    assert any(m["func_code"] == "3" and m["func_name"] == "Read Holding Registers" for m in res["modbus"])


def test_usb_hid_keyboard_decoder() -> None:
    # Tippsequenz: "CTF{ok}\n" -> Shift+c, Shift+t, Shift+f, Shift+[, o, k, Shift+], Enter
    seq = [
        (0x02, 0x06),  # C
        (0x02, 0x17),  # T
        (0x02, 0x09),  # F
        (0x02, 0x2F),  # {
        (0x00, 0x12),  # o
        (0x00, 0x0E),  # k
        (0x02, 0x30),  # }
        (0x00, 0x28),  # \n
    ]
    reports = []
    for mod, key in seq:
        reports.append(bytes([mod, 0, key, 0, 0, 0, 0, 0]))
        reports.append(bytes([0, 0, 0, 0, 0, 0, 0, 0]))  # Key release
    assert decode_usb_hid_keyboard_reports(reports) == "CTF{ok}\n"


def test_wifi_frames_hidden_ssid_and_client_pnl(tmp_path: Path) -> None:
    bssid = "aa:bb:cc:11:22:33"
    client = "02:de:ad:00:00:07"
    pkts = [
        # Beacon mit leerer (versteckter) SSID
        RadioTap()
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)
        / Dot11Beacon()
        / Dot11Elt(ID="SSID", info=b""),
        # Probe Response derselben BSSID verrät die Hidden SSID
        RadioTap()
        / Dot11(type=0, subtype=5, addr1=client, addr2=bssid, addr3=bssid)
        / Dot11ProbeResp()
        / Dot11Elt(ID="SSID", info=b"HiddenCorpNet"),
        # Client Probe Request (PNL)
        RadioTap()
        / Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2=client, addr3="ff:ff:ff:ff:ff:ff")
        / Dot11ProbeReq()
        / Dot11Elt(ID="SSID", info=b"HomeLab5G"),
    ]
    p = tmp_path / "wifi_mon.pcapng"
    wrpcap(str(p), pkts)

    res = WifiFramesAnalyzer().analyze(AnalysisContext(pcap_path=p))
    assert res["has_80211_frames"] is True
    assert any(h["bssid"] == bssid and h["revealed_ssid"] == "HiddenCorpNet" for h in res["revealed_hidden_ssids"])
    assert any(c["client_mac"] == client and "HomeLab5G" in c["probed_ssids"] for c in res["client_pnls"])


def test_http_service_triage_and_favicon_hash() -> None:
    favicon_bytes = b"\x00\x00\x01\x00TEST_FAVICON_BYTES"

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.end_headers()

        def do_HEAD(self) -> None:
            if self.path in ("/sitemap.xml", "/.well-known/security.txt"):
                self.send_response(200)
            else:
                self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/":
                body = b"<html><head><title>CTF Portal Home</title></head><body>Hi</body></html>"
                self.send_response(200)
                self.send_header("Server", "dlm-httpd/4.0")
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/robots.txt":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow: /admin-secret\n")
            elif self.path == "/favicon.ico":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(favicon_bytes)
            else:
                self.send_response(404)
                self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        prober = MetadataProber(interface="", profile="ctf-active")
        res = prober.probe_http_service_triage("127.0.0.1", port, use_tls=False)
        assert res["status"] == 200
        assert res["server"] == "dlm-httpd/4.0"
        assert res["title"] == "CTF Portal Home"
        assert "OPTIONS" in res["allowed_methods"]
        assert "/admin-secret" in (res["robots_txt"] or "")
        assert res["sitemap_xml"] is True
        assert "/.well-known/security.txt" in res["well_known"]
        assert res["favicon_mmh3"] == compute_shodan_favicon_hash(favicon_bytes)
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_correlator_timeline_svg_exports_and_presets(tmp_path: Path) -> None:
    sample_summary = {
        "metadata": {"run_id": "20261218_201500", "mode": "iface", "interface": "tun0"},
        "dhcp": {"assigned_ip": "10.10.0.5", "subnet_cidr": "10.10.0.0/24", "gateways": ["10.10.0.1"]},
        "passive_capture": {
            "identified_subnets": ["10.10.0.0/24"],
            "passive_hosts": [{"ip": "10.10.0.1", "mac": "aa:bb:cc:00:00:01", "vendor": "TestCorp", "protocol_source": "ARP"}],
            "broadcast_multicast": {"mdns": [], "nbns": []},
            "ctf_plugins": {
                "passive_fingerprinting": {"os_fingerprints": [{"ip": "10.10.0.1", "os_guess": "Linux", "confidence": "high"}], "tls": {"ja3_clients": [], "sni_by_ip": {"10.10.0.1": ["gw.ctf.local"]}}},
                "l2_routing": {"vlans": [{"vlan_stack": ["42"]}], "routing_protocols": []},
                "flag_scanner": {"matches": [{"match": "CTF{corr_ok}", "source": "http", "encoding": "plain"}]},
                "anomalies": {"arp_conflicts": [], "port_scans": [], "beacons": []},
            },
        },
        "metadata_probe": {
            "port_scan": {"hosts": [{"ip": "10.10.0.1", "roles": ["Gateway"], "open_ports": [{"port": 22, "service": "ssh"}]}]},
            "ctf_active": {},
        },
    }
    assets = correlate_assets(sample_summary)
    gw = next(a for a in assets if a["ip"] == "10.10.0.1")
    assert gw["os_guess"] == "Linux"
    assert "gw.ctf.local" in gw["hostnames"]
    assert "22/ssh" in gw["open_tcp_ports"]

    tl = build_forensic_timeline(sample_summary)
    assert any(e["category"] == "FLAG" for e in tl)

    svg = build_dynamic_topology_svg(sample_summary, assets)
    assert "<svg" in svg and "10.10.0.1" in svg

    exp = export_recon_artifacts(sample_summary, assets, tmp_path)
    for p_str in exp.values():
        assert Path(p_str).is_file()

    # Presets & CLI prüfen
    assert main(["presets", "--no-color"]) == 0
    assert "corporate-lan" in PRESETS and "wifi-monitor" in PRESETS
    base_cfg = load_and_validate_config(
        Path(__file__).resolve().parents[1] / "config" / "target.yaml.example",
        dry_run=True,
    )
    corp = apply_preset(base_cfg, "corporate-lan")
    assert corp["target"]["mode"] == "iface" and corp["target"]["profile"] == "ctf-active"
    mon = apply_preset(base_cfg, "wifi-monitor")
    assert mon["target"]["mode"] == "wifi-monitor" and mon["target"]["profile"] == "passive"
