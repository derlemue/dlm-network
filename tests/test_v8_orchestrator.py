"""Umfassende Tests für den adaptiven Entscheidungsbaum-Orchestrator (`dlm-network auto` / `src/orchestrator.py`).

Deckt JEDEN Zweig des Entscheidungsbaums ab:
- A1.1–A1.7 (Offline-PCAP-Domänen-Klassifikation & selektive Plugin-Auswahl)
- A2 (PCAP-Batch-Verzeichnis)
- A3.1–A3.3 (Nmap XML, Suricata EVE JSON, Zeek Logs)
- A4.1–A4.5 (Live-Interfaces: VPN, LAN, WLAN mit Scope-Lock, WLAN ohne Scope-Lock, Kein Link)
- B1–B4 (Auto-Writeup, Auto-Evidence-Slice, Auto-Baseline-Diff, TLS-Advisory)
- C1–C6 (Captive Portal, Corporate AD, IoT/OT, Cloud/Container, IPv6 Dual-Stack, Stealth)
"""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path

import yaml
from scapy.all import ARP, DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap  # type: ignore[import-untyped]

from dlm_network.main import main
from dlm_network.orchestrator import (
    DECISION_TREE_CATALOG,
    SIMULATABLE_ENVIRONMENTS,
    classify_live_environment,
    classify_pcap_domains,
    detect_input_and_environment,
)


def _write_cfg(tmp_path: Path, valid_wifi_scopelock: bool = False) -> Path:
    cfg = {
        "target": {
            "mode": "wifi-open",
            "profile": "recon",
            "interface": "wlan0",
            "target_ssid": "Authorized-CTF-Lab" if valid_wifi_scopelock else "<DEINE-TEST-SSID>",
            "target_bssid": "aa:bb:cc:dd:ee:ff" if valid_wifi_scopelock else "00:00:00:00:00:00",
        },
        "capture": {"duration_sec": 5, "backend": "tshark", "max_packets": 0},
        "ctf_analysis": {"export_objects": False},
        "paths": {
            "base_dir": str(tmp_path),
            "data_runs_dir": str(tmp_path / "runs"),
            "reports_dir": str(tmp_path / "reports"),
            "log_file": str(tmp_path / "logs" / "dlm_network.log"),
        },
    }
    p = tmp_path / "target.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return p


def test_classify_all_pcap_domain_branches() -> None:
    """Prüft alle PCAP-Domänenzweige A1.1 bis A1.7 inkl. Multi-Domänen-Kombinationen."""
    b1, p1, _ = classify_pcap_domains({"radiotap", "wlan"})
    assert "A1.1" in b1 and "wifi_frames" in p1

    b2, p2, _ = classify_pcap_domains({"usb", "usbhid"})
    assert "A1.2" in b2 and "usb_ble" in p2 and "hardware_binary" in p2

    b3, p3, _ = classify_pcap_domains({"eth", "ip", "tcp", "smb2", "kerberos"})
    assert "A1.3" in b3 and "ad_enterprise" in p3 and "remote_access" in p3

    b4, p4, _ = classify_pcap_domains({"eth", "ip", "tcp", "mqtt", "modbus"})
    assert "A1.4" in b4 and "iot_ot" in p4

    b5, p5, _ = classify_pcap_domains({"eth", "ip", "udp", "sip", "rtp", "dns"})
    assert "A1.5" in b5 and "voip_rtp" in p5 and "covert_channels" in p5

    b6, p6, _ = classify_pcap_domains({"eth", "ip", "udp", "isakmp", "esp"})
    assert "A1.6" in b6 and "vpn_ike" in p6

    # Multi-Domain (Enterprise + VPN)
    bm, pm, _ = classify_pcap_domains({"smb2", "isakmp", "ipv6"})
    assert {"A1.3", "A1.6"} <= set(bm)
    assert {"ad_enterprise", "vpn_ike", "ipv6_recon"} <= set(pm)

    # Fallback A1.7 (Custom TCP ohne Spezialprotokoll)
    b7, p7, _ = classify_pcap_domains({"eth", "ip", "tcp", "data"})
    assert b7 == ["A1.7"] and p7 == []


def test_detect_all_live_interface_branches(tmp_path: Path) -> None:
    """Prüft alle Live-Interface-Zweige A4.1 bis A4.5 inkl. striktem Scope-Lock-Schutz."""
    cfg_no_lock = yaml.safe_load(_write_cfg(tmp_path, valid_wifi_scopelock=False).read_text(encoding="utf-8"))
    cfg_lock = yaml.safe_load(_write_cfg(tmp_path, valid_wifi_scopelock=True).read_text(encoding="utf-8"))

    # A4.1: VPN Tunnel (tun0)
    plan_vpn = detect_input_and_environment(
        "auto",
        cfg_no_lock,
        system_interfaces=[{"name": "tun0", "state": "UNKNOWN", "is_up": True, "is_vpn": True, "is_wifi": False, "addrs": ["10.10.14.2/23"]}],
    )
    assert plan_vpn.primary_branch == "A4.1" and plan_vpn.live_mode == "iface"

    # A4.2: Wired LAN (eth0)
    plan_lan = detect_input_and_environment(
        "auto",
        cfg_no_lock,
        system_interfaces=[{"name": "eth0", "state": "UP", "is_up": True, "is_vpn": False, "is_wifi": False, "addrs": ["192.168.1.50/24"]}],
    )
    assert plan_lan.primary_branch == "A4.2" and plan_lan.live_mode == "iface"

    # A4.3: Wi-Fi mit gültigem Scope-Lock
    plan_wifi_ok = detect_input_and_environment(
        "wlan0",
        cfg_lock,
        system_interfaces=[{"name": "wlan0", "state": "UP", "is_up": True, "is_vpn": False, "is_wifi": True, "addrs": []}],
    )
    assert plan_wifi_ok.primary_branch == "A4.3" and plan_wifi_ok.live_mode == "wifi-open"

    # A4.4: Wi-Fi OHNE gültigen Scope-Lock -> niemals Auto-Connect!
    plan_wifi_safe = detect_input_and_environment(
        "wlan0",
        cfg_no_lock,
        system_interfaces=[{"name": "wlan0", "state": "UP", "is_up": True, "is_vpn": False, "is_wifi": True, "addrs": []}],
    )
    assert plan_wifi_safe.primary_branch == "A4.4" and plan_wifi_safe.live_mode == "wifi-scan-only"

    # A4.5: Kein aktives Interface
    plan_none = detect_input_and_environment("auto", cfg_no_lock, system_interfaces=[])
    assert plan_none.primary_branch == "A4.5"


def test_classify_all_live_environment_branches() -> None:
    """Prüft alle Stage-2 Live-Environment-Zweige C1 bis C6."""
    # C6: Stealth
    b6, p6, _ = classify_live_environment({}, {}, stealth=True)
    assert b6 == ["C6"] and p6["profile"] == "passive"

    # C1: Captive Portal / CGNAT
    b1, p1, _ = classify_live_environment(
        {"ctf_plugins": {}, "broadcast_multicast": {}},
        {"assigned_ip": "100.87.1.2", "pcap_analysis": {"captive_portal_uri_opt114": "https://portal.test/api"}},
    )
    assert "C1" in b1 and p1["client_isolation"] is True and p1["egress_enabled"] is True

    # C2 + C5: Corporate AD + IPv6 Dual-Stack kombiniert
    b25, p25, _ = classify_live_environment(
        {
            "ctf_plugins": {
                "ad_enterprise": {"smb_servers": [{"server_ip": "10.0.0.10"}]},
                "ipv6_recon": {"host_count": 3},
            },
            "broadcast_multicast": {"ipv6_ra": [{"src_ipv6": "fe80::1"}]},
        },
        {"assigned_ip": "10.0.0.50", "pcap_analysis": {}},
    )
    assert {"C2", "C5"} <= set(b25)
    assert p25["ldap_rootdse"] is True and p25["ipv6_active"] is True and 445 in p25["ports"]

    # C3: IoT / OT
    b3, p3, _ = classify_live_environment(
        {"ctf_plugins": {"iot_ot": {"total_findings": 2}}, "broadcast_multicast": {"ssdp": [{"src_ip": "10.0.0.9"}]}},
        {"assigned_ip": "10.0.0.50", "pcap_analysis": {}},
    )
    assert "C3" in b3 and 1883 in p3["ports"] and 502 in p3["ports"] and p3["udp_probes"] is True

    # C4: Cloud / Container
    b4, p4, _ = classify_live_environment(
        {"ctf_plugins": {"modern_fingerprints": {"virtualization_hosts": [{"ip": "10.0.0.8"}]}, "db_storage": {"total_db_events": 2}}, "broadcast_multicast": {}},
        {"assigned_ip": "10.0.0.50", "pcap_analysis": {}},
    )
    assert "C4" in b4 and 2375 in p4["ports"] and 6443 in p4["ports"]


def test_orchestrator_offline_pcap_post_branches_b1_b2_b3(tmp_path: Path) -> None:
    """End-to-End `dlm-network auto <target.pcap> --baseline <base.pcap>` prüft A1.6 + B1 (Writeup) + B2 (Slice) + B3 (Diff)."""
    cfg_path = _write_cfg(tmp_path)
    base_pcap = tmp_path / "base.pcap"
    target_pcap = tmp_path / "target.pcap"

    wrpcap(
        str(base_pcap),
        [
            Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:02")
            / IP(src="10.88.0.5", dst="10.88.0.53")
            / UDP(sport=50000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="clean.lab")),
        ],
    )

    cisco_vid = bytes.fromhex("12f5f28c457168a9702d9fe274cc0100")
    vid_payload = struct.pack("!BBH", 0, 0, 4 + len(cisco_vid)) + cisco_vid
    ike_hdr = b"\x11" * 8 + b"\x00" * 8 + struct.pack("!BBBBII", 13, 0x10, 4, 0x00, 0, 28 + len(vid_payload))
    auth = base64.b64encode(b"ops:Pass123!").decode()

    wrpcap(
        str(target_pcap),
        [
            Ether(src="00:11:22:33:44:01", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="10.88.0.1", hwsrc="00:11:22:33:44:01", pdst="10.88.0.10"),
            Ether(src="00:11:22:33:44:99", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="10.88.0.1", hwsrc="00:11:22:33:44:99", pdst="10.88.0.10"),
            Ether(src="00:11:22:33:44:10", dst="00:11:22:33:44:01") / IP(src="10.88.0.10", dst="10.88.0.1") / UDP(sport=500, dport=500) / Raw(load=ike_hdr + vid_payload),
            Ether(src="00:11:22:33:44:10", dst="00:11:22:33:44:02") / IP(src="10.88.0.10", dst="10.88.0.20") / TCP(sport=51234, dport=80, flags="PA")
            / Raw(load=f"GET / HTTP/1.1\r\nHost: web.lab\r\nAuthorization: Basic {auth}\r\nX-Flag: flag{{auto_tree_v8_ok}}\r\n\r\n".encode()),
        ],
    )

    rc = main(["auto", str(target_pcap), "--baseline", str(base_pcap), "-c", str(cfg_path), "--no-pdf", "--no-color"])
    assert rc == 0

    auto_dirs = sorted((tmp_path / "runs").glob("auto_*"))
    assert len(auto_dirs) == 1
    rd = auto_dirs[0]
    summary = json.loads((rd / "summary.json").read_text(encoding="utf-8"))

    # A1.6 erkannt + B1 (Writeup) + B2 (Evidence Slice) + B3 (Auto-Diff) ausgeführt!
    trace_map = {s["branch_id"]: s for s in summary["orchestration"]["decision_trace"]}
    assert "A1.6" in summary["orchestration"]["primary_branch"]
    assert trace_map["B1"]["status"] == "EXECUTED"
    assert trace_map["B2"]["status"] == "EXECUTED"
    assert trace_map["B3"]["status"] == "EXECUTED"
    assert (rd / "evidence_focus.pcapng").is_file()
    assert (rd / "auto_diff.json").is_file()
    assert list(rd.glob("writeup_*.md"))

    # Report enthält Entscheidungs-Trace
    md_reports = list((tmp_path / "reports").glob("report_*.md"))
    assert md_reports and "Adaptive Orchestrierung" in md_reports[0].read_text(encoding="utf-8")


def test_orchestrator_batch_dir_and_log_importers_a2_a3(tmp_path: Path) -> None:
    """Prüft Batch-Ordner (A2), Nmap XML (A3.1), Suricata EVE (A3.2) und Zeek Log (A3.3) via `dlm-network auto`."""
    cfg_path = _write_cfg(tmp_path)

    # A2: PCAP-Verzeichnis
    pdir = tmp_path / "pcaps"
    pdir.mkdir()
    wrpcap(str(pdir / "one.pcap"), [Ether() / IP(src="10.1.1.1", dst="10.1.1.2") / TCP(sport=40000, dport=80, flags="PA") / Raw(load=b"GET / HTTP/1.1\r\nHost: a.lab\r\n\r\n")])
    wrpcap(str(pdir / "two.pcap"), [Ether() / IP(src="10.1.1.3", dst="10.1.1.4") / TCP(sport=40001, dport=80, flags="PA") / Raw(load=b"flag{batch_auto_ok}")])
    assert main(["auto", str(pdir), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0
    assert list((tmp_path / "runs").glob("auto_*/batch_orchestration.json"))

    # A3.1: Nmap XML
    nmap_xml = tmp_path / "scan.xml"
    nmap_xml.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.9.9.10" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports></host></nmaprun>',
        encoding="utf-8",
    )
    assert main(["auto", str(nmap_xml), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0

    # A3.2: Suricata EVE JSON
    eve = tmp_path / "eve.json"
    eve.write_text(
        json.dumps({"event_type": "alert", "src_ip": "10.9.9.20", "dest_ip": "10.9.9.10", "alert": {"signature": "ET TEST", "severity": 1}}) + "\n",
        encoding="utf-8",
    )
    assert main(["auto", str(eve), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0

    # A3.3: Zeek conn.log (JSON)
    zeek_log = tmp_path / "conn.log"
    zeek_log.write_text(json.dumps({"id.orig_h": "10.9.9.30", "id.resp_h": "10.9.9.40", "id.resp_p": 22, "proto": "tcp"}) + "\n", encoding="utf-8")
    assert main(["auto", str(zeek_log), "-c", str(cfg_path), "--no-pdf", "--no-color"]) == 0


def test_orchestrator_all_simulated_live_environments_and_tree_cli(tmp_path: Path) -> None:
    """Prüft `--show-tree`, `--plan-only` und ALLE 10 simulierten Live-Entscheidungsbaum-Zweige."""
    cfg_path = _write_cfg(tmp_path)
    assert len(DECISION_TREE_CATALOG) >= 20
    assert main(["auto", "--show-tree", "--no-color"]) == 0
    assert main(["auto", "--simulate-env", "corporate_ad", "--plan-only", "-c", str(cfg_path), "--no-color"]) == 0

    expected_branch_marker = {
        "captive_portal": "C1",
        "corporate_ad": "C2",
        "iot_ot": "C3",
        "cloud_container": "C4",
        "ipv6_dualstack": "C5",
        "vpn_tunnel": "A4.1",
        "stealth": "C6",
        "wifi_scopelock": "A4.3",
        "wifi_unassociated": "A4.4",
        "no_link": "A4.5",
    }

    for sim_env in SIMULATABLE_ENVIRONMENTS:
        sub_tmp = tmp_path / f"sim_{sim_env}"
        sub_tmp.mkdir()
        sub_cfg = _write_cfg(sub_tmp)
        rc = main(["auto", "--simulate-env", sim_env, "-c", str(sub_cfg), "--no-pdf", "--no-color"])
        assert rc == 0, f"Simulationszweig '{sim_env}' fehlgeschlagen"
        auto_runs = sorted((sub_tmp / "runs").glob("auto_*"))
        assert len(auto_runs) == 1
        s = json.loads((auto_runs[0] / "summary.json").read_text(encoding="utf-8"))
        all_branches = ",".join(s["orchestration"]["matched_branches"])
        assert expected_branch_marker[sim_env] in all_branches, (
            f"Erwarteter Zweig {expected_branch_marker[sim_env]} fehlt für {sim_env}: {all_branches}"
        )


def test_subprocess_utf8_replace_and_tls_audit_resilience(monkeypatch) -> None:
    """Regressions-Test: Nicht-UTF-8-Bytes (z. B. 0x80 aus TLS-1.3-Tickets) dürfen niemals crashen."""
    import subprocess
    from dlm_network.deep_recon import audit_tls_and_starttls

    captured_kwargs: dict = {}

    def _fake_run(cmd, **kwargs):
        captured_kwargs.update(kwargs)
        # Simuliert dekodierte Ausgabe mit Replacement-Charakteren statt UnicodeDecodeError
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="Protocol  : TLSv1.3\n-----BEGIN CERTIFICATE-----\n\ufffd\n-----END CERTIFICATE-----\nALPN protocol: h2\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)
    res = audit_tls_and_starttls("10.175.179.131", 443)
    assert res["audited"] is True
    assert "TLSv1.3" in res["supported_versions"]
    assert captured_kwargs.get("errors") == "replace"

