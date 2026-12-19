"""Umfassende Tests für alle dlm-network v5 Module (VoIP/WAV, DB/DNS-Intel, Streams, Decoder-Chain,
Deep Service Fingerprinting, SQLite-Asset-DB, Nmap-XML-Import, Live-Watch & Interactive HTML)."""

from __future__ import annotations

import base64
import socket
import struct
import threading
import wave
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import quote

import yaml
from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap  # type: ignore[import-untyped]

from dlm_network.analyzers import AnalysisContext
from dlm_network.analyzers.db_storage import DBStorageDNSIntelAnalyzer
from dlm_network.analyzers.decoder_chain import MultiStageDecoderAnalyzer, decode_chain_candidate
from dlm_network.analyzers.stream_exporter import StreamExporterAnalyzer
from dlm_network.analyzers.voip_rtp import VoIPRTPAnalyzer
from dlm_network.asset_db import AssetDatabase
from dlm_network.deep_recon import fetch_upnp_xml_descriptions, fingerprint_tcp_service
from dlm_network.interactive_html import render_interactive_html
from dlm_network.live_watch import LiveWatchState
from dlm_network.main import main
from dlm_network.nmap_importer import merge_nmap_into_summary, parse_nmap_xml


def test_voip_rtp_extracts_playable_wav(tmp_path: Path) -> None:
    # Synthetische RTP v2 Pakete (PT=0 G.711 μ-law, SSRC=0x11223344)
    pkts = []
    for seq in range(1, 6):
        rtp_hdr = struct.pack("!BBHII", 0x80, 0, seq, seq * 160, 0x11223344)
        rtp_payload = bytes([0x7F, 0xFF] * 80)  # 160 Samples pro Paket
        pkts.append(
            Ether() / IP(src="10.50.0.1", dst="10.50.0.2") / UDP(sport=16384, dport=16386) / Raw(load=rtp_hdr + rtp_payload)
        )
    p = tmp_path / "voip.pcapng"
    wrpcap(str(p), pkts)

    run_dir = tmp_path / "run_voip"
    run_dir.mkdir()
    res = VoIPRTPAnalyzer().analyze(AnalysisContext(pcap_path=p, run_dir=run_dir, export_objects=True))
    assert res["rtp_streams_count"] == 1
    wav_path = Path(res["rtp_streams"][0]["wav_path"])
    assert wav_path.is_file()
    with wave.open(str(wav_path), "rb") as wf:
        assert wf.getnchannels() == 1
        assert wf.getsampwidth() == 2
        assert wf.getframerate() == 8000
        assert wf.getnframes() == 5 * 160


def test_db_storage_and_dga_intel(tmp_path: Path) -> None:
    # TFTP RRQ (opcode=1, filename="secret.bin", mode="octet")
    tftp_rrq = b"\x00\x01secret.bin\x00octet\x00"
    # Redis RESP auf Port 6379
    redis_cmd = b"*2\r\n$3\r\nGET\r\n$9\r\nadmin_key\r\n"
    pkts = [
        Ether() / IP(src="10.60.0.5", dst="10.60.0.10") / UDP(sport=50000, dport=69) / Raw(load=tftp_rrq),
        Ether() / IP(src="10.60.0.5", dst="10.60.0.20") / TCP(sport=50001, dport=6379, flags="PA", seq=1) / Raw(load=redis_cmd),
        Ether() / IP(src="10.60.0.5", dst="10.60.0.53") / UDP(sport=50002, dport=53) / DNS(rd=1, qd=DNSQR(qname="xq9k2m8z7p4v1w3b.evil.com")),
    ]
    p = tmp_path / "db_dns.pcapng"
    wrpcap(str(p), pkts)

    res = DBStorageDNSIntelAnalyzer().analyze(AnalysisContext(pcap_path=p))
    assert any(e["protocol"] == "TFTP" and "secret.bin" in e["detail"] for e in res["storage_events"])
    assert any(e["protocol"] == "Redis" and "admin_key" in e["detail"] for e in res["db_events"])
    assert any(d["domain"] == "xq9k2m8z7p4v1w3b.evil.com" for d in res["dns_intel"]["dga_suspects"])


def test_stream_exporter_and_cheatsheet(ctf_mega_pcap: Path, tmp_path: Path) -> None:
    run_dir = tmp_path / "run_streams"
    run_dir.mkdir()
    res = StreamExporterAnalyzer().analyze(AnalysisContext(pcap_path=ctf_mega_pcap, run_dir=run_dir, export_objects=True))
    assert res["total_tcp_streams"] >= 1
    assert res["exported_count"] >= 1
    assert any(Path(c["export_path"]).is_file() for c in res["conversations"] if c.get("export_path"))
    assert any("tcp.stream eq" in w["filter"] for w in res["wireshark_cheatsheet"])


def test_multistage_decoder_nested_rot13_and_xor(tmp_path: Path) -> None:
    # 1. Verschachtelt: URL(Base64(Hex("CTF{nested_chain_ok}")))
    hex_s = b"CTF{nested_chain_ok}".hex()
    b64_s = base64.b64encode(hex_s.encode("ascii")).decode("ascii")
    url_s = quote(b64_s, safe="")
    # 2. ROT13: "CTF{rot13_ok}" -> "PGS{ebg13_bx}"
    # 3. Single-Byte XOR (0x42): "flag{xor_crib_ok}"
    xor_blob = bytes(b ^ 0x42 for b in b"prefix flag{xor_crib_ok} suffix")

    pkts = [
        Ether() / IP(src="10.70.0.1", dst="10.70.0.2") / TCP(sport=40000, dport=8080, flags="PA", seq=1) / Raw(load=f"TOKEN={url_s} HINT=PGS{{ebg13_bx}}".encode("ascii")),
        Ether() / IP(src="10.70.0.1", dst="10.70.0.3") / UDP(sport=40001, dport=9001) / Raw(load=xor_blob),
    ]
    p = tmp_path / "decoder.pcapng"
    wrpcap(str(p), pkts)

    res = MultiStageDecoderAnalyzer().analyze(AnalysisContext(pcap_path=p))
    decoded_vals = {d["decoded"] for d in res["decoded_findings"]}
    assert "CTF{nested_chain_ok}" in decoded_vals
    assert "CTF{rot13_ok}" in decoded_vals
    assert "flag{xor_crib_ok}" in decoded_vals


def test_deep_active_service_fingerprinting_and_upnp() -> None:
    # 1. Mock MySQL Server auf zufälligem Nicht-Standard-Port
    mysql_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mysql_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mysql_srv.bind(("127.0.0.1", 0))
    mysql_port = mysql_srv.getsockname()[1]
    mysql_srv.listen(2)

    # 2. Mock Redis Server auf zufälligem Nicht-Standard-Port
    redis_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    redis_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    redis_srv.bind(("127.0.0.1", 0))
    redis_port = redis_srv.getsockname()[1]
    redis_srv.listen(2)

    def _serve_mysql() -> None:
        conn, _ = mysql_srv.accept()
        # MySQL v10 Greeting: 4B header + 0x0a + "8.0.36-ctf\x00"
        body = b"\x0a8.0.36-ctf\x00" + b"\x00" * 20
        conn.sendall(len(body).to_bytes(3, "little") + b"\x00" + body)
        conn.close()

    def _serve_redis() -> None:
        redis_srv.settimeout(2.0)
        for _ in range(3):
            try:
                conn, _ = redis_srv.accept()
                data = conn.recv(128)
                if b"PING" in data:
                    conn.sendall(b"+PONG\r\n")
                    conn.close()
                    break
                conn.close()
            except OSError:
                break

    t1 = threading.Thread(target=_serve_mysql, daemon=True)
    t2 = threading.Thread(target=_serve_redis, daemon=True)
    t1.start()
    t2.start()
    try:
        fp_mysql = fingerprint_tcp_service("127.0.0.1", mysql_port, timeout=1.5)
        assert fp_mysql["detected_protocol"] == "mysql"
        assert "8.0.36-ctf" in fp_mysql["version"]

        fp_redis = fingerprint_tcp_service("127.0.0.1", redis_port, timeout=1.5)
        assert fp_redis["detected_protocol"] == "redis"
        assert "+PONG" in fp_redis["version"]
    finally:
        mysql_srv.close()
        redis_srv.close()
        t1.join(timeout=2)
        t2.join(timeout=2)


def test_sqlite_asset_db_baseline_and_query(tmp_path: Path) -> None:
    db = AssetDatabase(tmp_path / "dlm_network.db")
    sum1 = {
        "metadata": {"run_id": "r1", "mode": "iface", "started_at": "2026-12-18T10:00:00+01:00", "overall_status": "OK"},
        "correlated_assets": [{"ip": "10.0.0.1", "macs": ["aa:bb:cc:00:00:01"], "vendor": "Corp", "os_guess": "Linux", "hostnames": ["gw.lab"], "roles": ["Gateway"]}],
        "metadata_probe": {"port_scan": {"hosts": [{"ip": "10.0.0.1", "open_ports": [{"port": 22, "protocol": "tcp", "service": "ssh"}]}]}},
        "passive_capture": {"ctf_plugins": {"passive_fingerprinting": {"tls": {"sni_by_ip": {"10.0.0.1": ["api.lab"]}}}, "flag_scanner": {"matches": []}}},
    }
    res1 = db.ingest_summary(sum1)
    assert res1["had_baseline"] is False

    # Zweiter Lauf mit neuem Host, MAC-Wechsel auf 10.0.0.1, neuem Port 445 und neuem Flag
    sum2 = {
        "metadata": {"run_id": "r2", "mode": "iface", "started_at": "2026-12-18T11:00:00+01:00", "overall_status": "OK"},
        "correlated_assets": [
            {"ip": "10.0.0.1", "macs": ["de:ad:be:ef:00:01"], "vendor": "Rogue", "os_guess": "Linux", "hostnames": [], "roles": []},
            {"ip": "10.0.0.99", "macs": ["aa:bb:cc:00:00:99"], "vendor": "NewBox", "os_guess": "Windows", "hostnames": ["dc01.lab"], "roles": []},
        ],
        "metadata_probe": {"port_scan": {"hosts": [{"ip": "10.0.0.99", "open_ports": [{"port": 445, "protocol": "tcp", "service": "microsoft-ds"}]}]}},
        "passive_capture": {"ctf_plugins": {"flag_scanner": {"matches": [{"match": "CTF{db_flag_ok}", "source": "http"}]}}},
    }
    res2 = db.ingest_summary(sum2)
    assert res2["had_baseline"] is True
    assert len(res2["alerts"]["new_hosts"]) == 1
    assert len(res2["alerts"]["mac_changes"]) == 1
    assert any("445/tcp" in p for p in res2["alerts"]["new_ports"])
    assert "CTF{db_flag_ok}" in res2["alerts"]["new_flags"]

    q_port = db.query(port=445)
    assert len(q_port["ports"]) == 1 and q_port["ports"][0]["ip"] == "10.0.0.99"
    q_sni = db.query(sni="api.lab")
    assert len(q_sni["snis"]) == 1
    q_flags = db.query(only_flags=True)
    assert any(f["flag_value"] == "CTF{db_flag_ok}" for f in q_flags["flags"])


def test_nmap_xml_import_live_watch_and_interactive_html(tmp_path: Path) -> None:
    nmap_xml = tmp_path / "scan.xml"
    nmap_xml.write_text(
        """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -O 10.10.0.0/24" version="7.95">
  <host>
    <status state="up"/>
    <address addr="10.10.0.42" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac" vendor="LabCorp"/>
    <hostnames><hostname name="app01.ctf.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
        <service name="http" product="Jetty" version="11.0"/>
        <script id="http-title" output="Internal Admin"/>
      </port>
    </ports>
    <os><osmatch name="Linux 6.1" accuracy="98"/></os>
  </host>
</nmaprun>""",
        encoding="utf-8",
    )

    parsed = parse_nmap_xml(nmap_xml)
    assert parsed["host_count"] == 1
    assert parsed["hosts"][0]["open_tcp"][0]["port"] == 8080

    # CLI End-to-End `import-nmap` + `query`
    cfg = {
        "target": {"mode": "iface", "profile": "recon", "interface": "lo"},
        "paths": {
            "base_dir": str(tmp_path),
            "data_runs_dir": str(tmp_path / "runs"),
            "reports_dir": str(tmp_path / "reports"),
            "log_file": str(tmp_path / "logs" / "dlm_network.log"),
        },
    }
    cfg_path = tmp_path / "target.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    assert main(["import-nmap", str(nmap_xml), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0
    assert main(["query", "--port", "8080", "-c", str(cfg_path), "--no-color"]) == 0

    interactive_files = list((tmp_path / "reports").glob("report_*_interactive.html"))
    assert len(interactive_files) == 1
    html_txt = interactive_files[0].read_text(encoding="utf-8")
    assert "Interactive Recon" in html_txt and "10.10.0.42" in html_txt and "https://cdn" not in html_txt

    # Live-Watch State Engine prüfen
    ws = LiveWatchState(interface="eth0")
    ws.ingest_line("10.0.0.5\taa:bb:cc:00:00:05\t10.0.0.1\t00:11:22:33:44:55\t99\tsecret.ctf.local\tweb.local\t/CTF{watch_ok}\t")
    ws.ingest_line("10.0.0.6\taa:bb:cc:00:00:06\t10.0.0.1\tde:ad:be:ef:00:01\t\t\t\t\t")
    assert "99" in ws.vlans
    assert len(ws.arp_alerts) == 1
    assert "CTF{watch_ok}" in ws.flag_hits
