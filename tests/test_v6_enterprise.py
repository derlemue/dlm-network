"""Umfassende Tests für alle dlm-network v6 Module (JA4/HASSH/Cloud/Asym-Routing, WPAD/PAC,
Mail/MIME-Attachments, RDP/VNC/WinRM, Traffic-Burst-Sparkline/Interactive-Shell,
YAML-Detection-Rules, Zeek/Suricata-Importer, PCAP-Slicer, Batch-Triage & Writeup)."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import yaml
from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap  # type: ignore[import-untyped]

from dlm_network.analyzers import AnalysisContext
from dlm_network.analyzers.mail_forensics import MailForensicsAnalyzer
from dlm_network.analyzers.modern_fingerprints import ModernFingerprintsAnalyzer, compute_hassh, compute_ja4
from dlm_network.analyzers.remote_access import RemoteAccessAnalyzer
from dlm_network.analyzers.rule_engine import YAMLRuleEngineAnalyzer
from dlm_network.analyzers.traffic_patterns import TrafficPatternsAnalyzer
from dlm_network.cloud_proxy_recon import (
    detect_transparent_proxy_headers,
    parse_pac_script,
    probe_wpad_and_proxy,
)
from dlm_network.main import main
from dlm_network.pcap_tools import slice_pcap


def test_modern_fingerprints_ja4_hassh_virt_and_asymmetric(tmp_path: Path) -> None:
    ja4 = compute_ja4("tcp", "0x0303", "0x0304,0x0303", "app.ctf.local", "0x1301,0x1302", "0x0000,0x002b,0x0010", "h2", "0x0403")
    assert ja4.startswith("t13d0203h2_") and len(ja4.split("_")) == 3

    h_raw, h_md5 = compute_hassh("curve25519-sha256", "aes256-ctr", "hmac-sha2-256", "none")
    assert "curve25519-sha256;" in h_raw and len(h_md5) == 32

    # Synthetisches PCAP: Proxmox-MAC + Docker-MAC + K8s DNS + asymmetrische TTL (64 vs 54)
    pkts = [
        Ether(src="bc:24:11:01:02:03", dst="02:42:ac:11:00:02") / IP(src="10.80.0.1", dst="10.80.0.2", ttl=64) / UDP(sport=50000, dport=53) / DNS(rd=1, qd=DNSQR(qname="api.default.svc.cluster.local")),
        Ether(src="02:42:ac:11:00:02", dst="bc:24:11:01:02:03") / IP(src="10.80.0.2", dst="10.80.0.1", ttl=54) / UDP(sport=53, dport=50000),
    ]
    p = tmp_path / "modern.pcapng"
    wrpcap(str(p), pkts)

    res = ModernFingerprintsAnalyzer().analyze(AnalysisContext(pcap_path=p))
    platforms = {v["platform"] for v in res["virtualization_and_cloud"]["virtual_hosts"]}
    assert "Proxmox VE" in platforms
    assert "Docker Bridge Container" in platforms
    assert "api.default.svc.cluster.local" in res["virtualization_and_cloud"]["k8s_dns_queries"]
    assert len(res["asymmetric_routing"]) == 1 and res["asymmetric_routing"][0]["delta_hops"] == 10


def test_wpad_pac_parser_and_proxy_headers() -> None:
    pac = """
    function FindProxyForURL(url, host) {
      if (isInNet(host, "10.99.0.0", "255.255.0.0") || dnsDomainIs(host, ".corp.internal")) {
        return "DIRECT";
      }
      return "PROXY proxy01.corp.internal:3128; DIRECT";
    }
    """
    parsed = parse_pac_script(pac)
    assert "proxy01.corp.internal:3128" in parsed["proxies"]
    assert "10.99.0.0/255.255.0.0" in parsed["internal_subnets"]
    assert ".corp.internal" in parsed["internal_domains"]

    hdrs = [{"name": "Via", "value": "1.1 squid.corp (squid/5.7)"}, {"name": "Server", "value": "nginx"}]
    assert len(detect_transparent_proxy_headers(hdrs)) == 1

    # Mock WPAD HTTP Server
    class _H(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(pac.encode("utf-8"))

    srv = HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        wres = probe_wpad_and_proxy([], dhcp_opt252_url=f"http://127.0.0.1:{port}/wpad.dat")
        assert wres["found"] is True
        assert "proxy01.corp.internal:3128" in wres["parsed"]["proxies"]
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_mail_forensics_extracts_mime_attachment(tmp_path: Path) -> None:
    att_b64 = base64.b64encode(b"TOP SECRET: CTF{mail_mime_ok}\n").decode("ascii")
    smtp_stream = (
        "EHLO client.ctf.local\r\n"
        "DATA\r\n"
        "Received: from relay.ctf.local (10.1.1.2) by mx.ctf.local; Fri, 18 Dec 2026 20:00:00 +0100\r\n"
        "From: alice@ctf.local\r\n"
        "To: bob@ctf.local\r\n"
        "Subject: Geheimakte\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="BOUND123"\r\n'
        "\r\n"
        "--BOUND123\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "Hallo Bob, siehe Anhang.\r\n"
        "--BOUND123\r\n"
        'Content-Type: text/plain; name="secret_plan.txt"\r\n'
        'Content-Disposition: attachment; filename="secret_plan.txt"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\n"
        f"{att_b64}\r\n"
        "--BOUND123--\r\n"
        ".\r\n"
    ).encode("utf-8")

    pkt = Ether() / IP(src="10.90.0.1", dst="10.90.0.2") / TCP(sport=42000, dport=25, flags="PA", seq=1) / Raw(load=smtp_stream)
    p = tmp_path / "mail.pcapng"
    wrpcap(str(p), [pkt])

    run_dir = tmp_path / "run_mail"
    run_dir.mkdir()
    res = MailForensicsAnalyzer().analyze(AnalysisContext(pcap_path=p, run_dir=run_dir, export_objects=True))
    assert res["message_count"] == 1
    assert res["messages"][0]["subject"] == "Geheimakte"
    assert res["attachment_count"] == 1
    att_path = Path(res["attachments"][0]["path"])
    assert att_path.is_file() and b"CTF{mail_mime_ok}" in att_path.read_bytes()


def test_remote_access_rdp_vnc_winrm(tmp_path: Path) -> None:
    rdp_cookie = b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=admin_ctf\r\n"
    pkts = [
        Ether() / IP(src="10.91.0.5", dst="10.91.0.10") / TCP(sport=50000, dport=3389, flags="PA", seq=1) / Raw(load=rdp_cookie),
        Ether() / IP(src="10.91.0.11", dst="10.91.0.5") / TCP(sport=5900, dport=50001, flags="PA", seq=1) / Raw(load=b"RFB 003.008\n"),
        Ether() / IP(src="10.91.0.5", dst="10.91.0.12") / TCP(sport=50002, dport=5985, flags="S", seq=1),
    ]
    p = tmp_path / "remote.pcapng"
    wrpcap(str(p), pkts)

    res = RemoteAccessAnalyzer().analyze(AnalysisContext(pcap_path=p))
    assert any(r["mstshash_user"] == "admin_ctf" for r in res["rdp_sessions"])
    assert any("RFB 003.008" in v["rfb_version"] for v in res["vnc_sessions"])
    assert len(res["winrm_sessions"]) == 1


def test_traffic_burst_sparkline_and_interactive_shell(tmp_path: Path) -> None:
    base_t = 1700000000.0
    pkts = []
    # 10 Sekunden geringer Baseline-Traffic
    for sec in range(10):
        p = Ether() / IP(src="10.92.0.1", dst="10.92.0.2") / UDP(sport=40000, dport=9000) / Raw(load=b"A" * 60)
        p.time = base_t + sec
        pkts.append(p)
    # Sekunde 10: Burst (15 x 1000 B = 15 KB Spike)
    for j in range(15):
        p = Ether() / IP(src="10.92.0.1", dst="10.92.0.2") / UDP(sport=40000, dport=9000) / Raw(load=b"X" * 1000)
        p.time = base_t + 10 + j * 0.01
        pkts.append(p)
    # Interaktive Reverse-Shell: 12 winzige 1-Byte-Tastenanschläge auf TCP 4444
    for k in range(12):
        p = Ether() / IP(src="10.92.0.5", dst="10.92.0.9") / TCP(sport=55555, dport=4444, flags="PA", seq=10 + k) / Raw(load=b"a")
        p.time = base_t + 11 + k * 0.05
        pkts.append(p)

    pc = tmp_path / "burst_shell.pcapng"
    wrpcap(str(pc), pkts)

    res = TrafficPatternsAnalyzer().analyze(AnalysisContext(pcap_path=pc))
    assert res["burst_count"] >= 1
    assert "<svg" in res["burst_svg"]
    assert len(res["interactive_shell_suspects"]) >= 1


def test_yaml_rule_engine_zeek_suricata_slice_batch_and_writeup(ctf_mega_pcap: Path, dhcp_pcap: Path, tmp_path: Path) -> None:
    # 1. YAML Rule Engine erkennt `/secret.txt` in ctf_mega_pcap
    rres = YAMLRuleEngineAnalyzer().analyze(
        AnalysisContext(
            pcap_path=ctf_mega_pcap,
            rules_file=Path(__file__).resolve().parents[1] / "config" / "rules.yaml",
        )
    )
    assert rres["rules_loaded"] >= 5
    assert any(a["rule_id"] == "CTF-HTTP-SENSITIVE-URI" for a in rres["alerts"])

    # 2. PCAP Slicer (`dlm-network slice`)
    sliced_out = tmp_path / "sliced.pcapng"
    sinfo = slice_pcap(ctf_mega_pcap, sliced_out, host="10.10.0.20")
    assert sliced_out.is_file()
    assert 0 < sinfo["output_packets"] < sinfo["input_packets"]

    # Gemeinsame Test-Konfiguration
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

    # 3. Zeek Log Import (`dlm-network import-zeek`)
    zeek_dir = tmp_path / "zeek"
    zeek_dir.mkdir()
    (zeek_dir / "dns.log").write_text(
        "#separator \\x09\n#fields\tid.orig_h\tid.resp_h\tquery\tqtype_name\n10.1.0.5\t10.1.0.1\tintranet.zeek.local\tA\n",
        encoding="utf-8",
    )
    assert main(["import-zeek", str(zeek_dir), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0

    # 4. Suricata EVE Import (`dlm-network import-eve`)
    eve_file = tmp_path / "eve.json"
    eve_file.write_text(
        json.dumps({"event_type": "alert", "src_ip": "10.2.0.5", "dest_ip": "10.2.0.1", "alert": {"signature_id": 2001, "signature": "ET SCAN Test", "severity": 1, "category": "Recon"}}) + "\n",
        encoding="utf-8",
    )
    assert main(["import-eve", str(eve_file), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0

    # 5. Batch-Triage (`dlm-network batch`) auf Ordner mit 2 PCAPs + `dlm-network writeup` + JSONL-Export
    batch_dir = tmp_path / "batch_pcaps"
    batch_dir.mkdir()
    (batch_dir / "01_mega.pcapng").write_bytes(ctf_mega_pcap.read_bytes())
    (batch_dir / "02_dhcp.pcapng").write_bytes(dhcp_pcap.read_bytes())
    assert main(["batch", str(batch_dir), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0

    batch_runs = sorted((tmp_path / "runs").glob("batch_*"))
    assert len(batch_runs) == 2
    assert (batch_runs[0] / "exports" / "events.jsonl").is_file()

    wu_out = tmp_path / "ctf_writeup.md"
    assert main(["writeup", str(batch_runs[0]), "-o", str(wu_out), "--no-color"]) == 0
    wu_txt = wu_out.read_text(encoding="utf-8")
    assert "CTF Networking Writeup" in wu_txt and "flag{http_export_body_ok}" in wu_txt and "tshark -r" in wu_txt
