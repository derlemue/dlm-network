"""Integrationstests für alle 6 CTF-PCAP-Analyzer-Plugins und die SSDP/HTTP-Trennung."""

from __future__ import annotations

from pathlib import Path

from dlm_network.passive_capture import PassiveCaptureManager


def test_ctf_mega_pcap_all_plugins(ctf_mega_pcap: Path, tmp_path: Path) -> None:
    run_dir = tmp_path / "run_mega"
    run_dir.mkdir()

    mgr = PassiveCaptureManager(export_objects=True)
    result = mgr.analyze_pcap(ctf_mega_pcap, run_dir=run_dir)

    # 1. SSDP darf NICHT in HTTP-Metadaten auftauchen
    http_hosts = result["http_metadata"]["hosts"]
    assert "web.ctf.local" in http_hosts
    assert all("239.255.255.250" not in h for h in http_hosts)
    assert len(result["broadcast_multicast"]["ssdp"]) >= 1

    plugins = result["ctf_plugins"]

    # 2. Flag-Scanner findet Plaintext- UND Base64-Flags
    flag_vals = {m["match"] for m in plugins["flag_scanner"]["matches"]}
    assert "flag{http_export_body_ok}" in flag_vals
    assert "CTF{base64_header_flag}" in flag_vals

    # 3. Passive Credentials erkennt HTTP Basic Auth (dekodiert) und FTP USER/PASS
    creds = plugins["credentials"]["findings"]
    assert any("ctfadmin:SuperSecret123" in c["detail"] for c in creds)
    assert any(c["protocol"] == "FTP" and "ftpuser" in c["detail"] for c in creds)
    assert any(c["protocol"] == "FTP" and "ftppass99" in c["detail"] for c in creds)

    # 4. Covert Channels erkennt & dekodiert DNS-Hex-Exfiltration sowie ICMP-Payload
    dns_ex = plugins["covert_channels"]["dns_exfil_suspects"]
    assert any(
        d["base_domain"] == "exfil.evil"
        and (d.get("decoded_stream") or {}).get("decoded") == "CTF{dns_exfil_ok}"
        for d in dns_ex
    )
    assert plugins["covert_channels"]["icmp_reconstructed_ascii"] == "CTF{icmp_covert_ok}"

    # 5. L2/Routing erkennt 802.1Q VLAN 42 und QinQ 100/200
    vlans = plugins["l2_routing"]["vlans"]
    vlan_stacks = {tuple(v["vlan_stack"]) for v in vlans}
    assert ("42",) in vlan_stacks
    assert ("100", "200") in vlan_stacks
    assert any(v["qinq"] is True for v in vlans)

    # 6. Anomalien erkennt ARP-Spoofing-Konflikt auf 10.10.0.1
    arp_conflicts = plugins["anomalies"]["arp_conflicts"]
    assert any(a["ip"] == "10.10.0.1" and a["mac_count"] == 2 for a in arp_conflicts)

    # 7. Object-Exporter extrahiert `secret.txt` per HTTP inkl. SHA-256
    objs = plugins["object_exporter"]["objects"]
    assert any(o["protocol"] == "http" and "secret.txt" in o["filename"] and len(o["sha256"]) == 64 for o in objs)
