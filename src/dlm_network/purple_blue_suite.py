"""Red-/Blue-/Purple-Team & DFIR-Compliance-Suite (`src/dlm_network/purple_blue_suite.py`) für `dlm-network v10`.

Ausschließlich autorisierte, defensive, diagnostische & forensische Funktionen (keine Exploits, kein Brute-Force):
1. **MITRE ATT&CK Enterprise Mapping** — ordnet erkannte Befunde automatisch ATT&CK-Techniken & Taktiken zu.
2. **IOC-Extraktion & STIX 2.1 Bundle** (`exports/purple_blue/iocs.{json,csv}`, `stix_bundle.json`).
3. **Blue-Team Detection-Rules-Export** (`generated_suricata.rules`, `generated_sigma.yml`, `generated_zeek_notes.zeek`).
4. **Purple-Team Kontrollmatrix** (`PASS`/`FAIL`/`PARTIAL`/`INFO` für Isolation, Egress, SMB, TLS, SSH, IPv6, HTTP, Auth, RF).
5. **Hardening-Playbook** (`hardening_playbook.md`, priorisiert P1/P2/P3 mit Verifizierungsbefehlen).
6. **Forensisches Chain-of-Custody-Manifest** (`exports/forensic_manifest_sha256.json` über alle Lauf-Artefakte).
"""

from __future__ import annotations

import csv
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Deterministische Zuordnung: Advisor-Finding-ID -> (ATT&CK-ID, Taktik, Technikname)
ATTACK_MAP: dict[str, tuple[str, str, str]] = {
    "ADV-CLEARTEXT-CREDS": ("T1040", "Credential Access", "Network Sniffing (Cleartext Credentials)"),
    "ADV-ARP-CONFLICT": ("T1557.002", "Credential Access", "Adversary-in-the-Middle: ARP Cache Poisoning"),
    "ADV-IPV6-ROGUE-RA": ("T1557.003", "Credential Access", "Adversary-in-the-Middle: DHCP/RA Spoofing"),
    "ADV-SMB-SIGNING-OFF": ("T1557.001", "Credential Access", "NTLM Relay Surface (SMB Signing Disabled)"),
    "ADV-INTERACTIVE-SHELL": ("T1059", "Execution", "Command and Scripting Interpreter (Interactive PTY)"),
    "ADV-OPEN-CLOUD-API": ("T1526", "Discovery", "Cloud Service Discovery (Exposed API)"),
    "ADV-DNS-AXFR": ("T1590.002", "Reconnaissance", "Gather Victim Network Information: DNS (AXFR)"),
    "ADV-IKE-AGGRESSIVE": ("T1110", "Credential Access", "IKEv1 Aggressive Mode Exposure"),
    "ADV-DNS-EXFIL": ("T1071.004", "Command and Control", "Application Layer Protocol: DNS"),
    "ADV-ICMP-COVERT": ("T1095", "Command and Control", "Non-Application Layer Protocol (ICMP)"),
    "ADV-WEAK-TLS": ("T1600", "Defense Evasion", "Weaken Encryption (Legacy TLS 1.0/1.1)"),
    "ADV-SSH-WEAK-ALG": ("T1600", "Defense Evasion", "Weaken Encryption (Legacy SSH Algorithms)"),
    "ADV-TLS-SELFSIGNED": ("T1587.003", "Resource Development", "Self-Signed TLS Certificate"),
    "ADV-TLS-EXPIRING": ("T1587.003", "Resource Development", "Expired / Expiring TLS Certificate"),
    "ADV-NO-CLIENT-ISOLATION": ("T1046", "Discovery", "Network Service Discovery (No Client Isolation)"),
    "ADV-WPAD-FOUND": ("T1557", "Credential Access", "WPAD / Proxy Configuration Exposure"),
    "ADV-IPV6-EUI64": ("T1590.005", "Reconnaissance", "IP Address / MAC Disclosure via EUI-64"),
    "ADV-ASYMMETRIC-ROUTING": ("T1090", "Command and Control", "Asymmetric Network Path Observed"),
    "ADV-HIDDEN-SSID": ("T1590.005", "Reconnaissance", "Hidden Wireless SSID Exposed Passively"),
    "ADV-CORS-WILDCARD-CREDS": ("T1190", "Initial Access", "Permissive CORS Policy (`*` + Credentials)"),
    "ADV-HTTP-HARDENING": ("T1592.002", "Reconnaissance", "HTTP Header / Hardening Exposure"),
    "ADV-HTTP-PATHS": ("T1595.003", "Reconnaissance", "Exposed Service / Metadata Endpoints"),
    "ADV-RF-AP-CLUSTERS": ("T1590.005", "Reconnaissance", "Wireless AP Infrastructure Mapping"),
    "ADV-WIDS-DEAUTH": ("T1498", "Impact", "Wireless Deauthentication / DoS Detected (WIDS)"),
    "ADV-WIDS-SKIMMER": ("T1200", "Initial Access", "Suspicious BLE Hardware Module Detected (WIDS)"),
    "ADV-RF-SUBGHZ-STATIC": ("T1557", "Credential Access", "Static Fixed-Code Sub-GHz RF Protocol Observed"),
    "ADV-WIDS-EVIL-TWIN": ("T1557", "Credential Access", "Evil Twin / Rogue Wireless AP Indicator (WIDS)"),
    "ADV-WIDS-ENC-DOWNGRADE": ("T1600.001", "Defense Evasion", "Wireless Security Downgrade (WPA3/WPA2 to Open/WEP)"),
    "ADV-WIDS-BASELINE-ROGUE": ("T1200", "Initial Access", "Unauthorized Rogue AP BSSID vs. Baseline"),
    "ADV-MITM-GATEWAY-CHANGE": ("T1557.002", "Credential Access", "Gateway IP/MAC Hijack or Rogue DHCP Indicator"),
    "ADV-MITM-TLS-CHANGE": ("T1557", "Credential Access", "Unexpected TLS Certificate Change (MITM Indicator)"),
    "ADV-MITM-TLS-DUP-CERT": ("T1587.003", "Resource Development", "Duplicate TLS Certificate Across Multiple Hosts"),
    "ADV-WIDS-PINEAPPLE": ("T1557", "Credential Access", "Wi-Fi Pineapple Rogue Hardware Signature (WIDS)"),
    "ADV-WIDS-PWNAGOTCHI": ("T1590.005", "Reconnaissance", "Pwnagotchi Passive Beacon Detected (WIDS)"),
    "ADV-WIDS-MULTISSID": ("T1498", "Impact", "Multi-SSID Beacon Anomaly Detected (WIDS)"),
    "ADV-WIDS-TRACKER-AIRTAG": ("T1200", "Initial Access", "BLE Tracking Beacon Detected (AirTag/FindMy)"),
    "ADV-WIDS-TRACKER-FLOCK": ("T1200", "Initial Access", "BLE Surveillance Beacon Detected (Flock/ALPR)"),
}


def map_mitre_attack(summary: dict[str, Any]) -> list[dict[str, str]]:
    """Ordnet Advisor-Befunde und Beobachtungen standardisierten MITRE ATT&CK-IDs zu."""
    findings = summary.get("recon_advisor", {}).get("findings", [])
    mapped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for f in findings:
        fid = str(f.get("id") or "")
        spec = ATTACK_MAP.get(fid)
        if spec is None:
            continue
        tid, tactic, tname = spec
        key = (tid, str(f.get("target") or ""))
        if key in seen:
            continue
        seen.add(key)
        mapped.append(
            {
                "technique_id": tid,
                "tactic": tactic,
                "technique": tname,
                "severity": str(f.get("severity") or "INFO"),
                "target": str(f.get("target") or ""),
                "finding_id": fid,
                "evidence": str(f.get("evidence") or "")[:160],
            }
        )
    # Immer aktive Recon-Abdeckung dokumentieren
    if summary.get("metadata_probe", {}).get("port_scan", {}).get("enabled"):
        key = ("T1046", "Assessment-Coverage")
        if key not in seen:
            mapped.append(
                {
                    "technique_id": "T1046",
                    "tactic": "Discovery",
                    "technique": "Network Service Discovery (Authorized Scan)",
                    "severity": "INFO",
                    "target": "Assessment-Coverage",
                    "finding_id": "PURP-PORT-SCAN",
                    "evidence": f"{len(summary['metadata_probe']['port_scan'].get('hosts', []))} Hosts geprüft",
                }
            )
    return mapped


def build_purple_matrix(summary: dict[str, Any]) -> list[dict[str, str]]:
    """Bewertet defensive Sicherheitskontrollen (`PASS`, `FAIL`, `PARTIAL`, `INFO`) als Purple-Team-Matrix."""
    passive = summary.get("passive_capture", {})
    plugins = passive.get("ctf_plugins", {})
    ctf_active = summary.get("metadata_probe", {}).get("ctf_active", {})
    rows: list[dict[str, str]] = []

    def _row(ctrl: str, status: str, evidence: str, attack_ref: str) -> None:
        rows.append({"control": ctrl, "status": status, "evidence": evidence, "attack_ref": attack_ref})

    iso = ctf_active.get("client_isolation", {})
    if iso.get("tested"):
        st = "FAIL" if iso.get("status") == "client-to-client-allowed" else "PASS"
        _row("AP-/Switch-Client-Isolation", st, f"Status={iso.get('status')} (reachable={iso.get('reachable_count', 0)})", "T1046")
    else:
        _row("AP-/Switch-Client-Isolation", "INFO", "Nicht aktiv getestet", "T1046")

    egress = ctf_active.get("egress_matrix", [])
    if egress:
        blocked = [f"{e['port']}/{e['protocol']}" for e in egress if not e.get("reachable")]
        open_e = [f"{e['port']}/{e['protocol']}" for e in egress if e.get("reachable")]
        st = "PARTIAL" if (blocked and open_e) else ("PASS" if blocked else "FAIL")
        _row("Egress-Filtering", st, f"Offen: {', '.join(open_e) or '–'} | Blockiert: {', '.join(blocked) or '–'}", "T1071")

    creds_cnt = plugins.get("credentials", {}).get("count", 0)
    _row("Klartext-Auth-Schutz", "FAIL" if creds_cnt else "PASS", f"{creds_cnt} Klartext-Auth-Fund(e)", "T1040")

    arp_c = len(plugins.get("anomalies", {}).get("arp_conflicts", []))
    _row("ARP-Integrität (DAI)", "FAIL" if arp_c else "PASS", f"{arp_c} MAC-/ARP-Konflikt(e)", "T1557.002")

    rogue_ra = bool(plugins.get("ipv6_recon", {}).get("rogue_ra_suspect"))
    _row("IPv6 RA-Guard", "FAIL" if rogue_ra else "PASS", f"Rogue-RA-Verdacht={rogue_ra}", "T1557.003")

    eui64 = int(plugins.get("ipv6_recon", {}).get("eui64_count", 0))
    _row("IPv6 Privacy Extensions (RFC 8981)", "PARTIAL" if eui64 else "PASS", f"{eui64} Host(s) mit EUI-64-MAC", "T1590.005")

    weak_tls = [t for t in ctf_active.get("tls_audits", []) if t.get("weak_versions")]
    if ctf_active.get("tls_audits"):
        _row("TLS-Krypto-Hygiene (≥ TLS 1.2)", "FAIL" if weak_tls else "PASS", f"{len(weak_tls)} Ziel(e) mit TLS 1.0/1.1", "T1600")
    else:
        _row("TLS-Krypto-Hygiene (≥ TLS 1.2)", "INFO", "Keine TLS-Ports auditiert", "T1600")

    weak_ssh = [s for s in ctf_active.get("ssh_audits", []) if s.get("weak_count", 0) > 0]
    if ctf_active.get("ssh_audits"):
        _row("SSH-Krypto-Hygiene", "FAIL" if weak_ssh else "PASS", f"{len(weak_ssh)} SSH-Dienst(e) mit Alt-Algorithmen", "T1600")
    else:
        _row("SSH-Krypto-Hygiene", "INFO", "Keine SSH-Ports auditiert", "T1600")

    smb_weak = [s for s in plugins.get("ad_enterprise", {}).get("smb_servers", []) if not s.get("signing_required")]
    if plugins.get("ad_enterprise", {}).get("smb_servers"):
        _row("SMB-Signing erzwungen", "FAIL" if smb_weak else "PASS", f"{len(smb_weak)} SMB-Server ohne Signing", "T1557.001")

    http_issues = [
        h for h in ctf_active.get("http_triage", [])
        if (h.get("tech_stack") or {}).get("cors_risk") != "none" or not h.get("security_headers")
    ]
    if ctf_active.get("http_triage"):
        _row("HTTP Security-Header & CORS", "PARTIAL" if http_issues else "PASS", f"{len(http_issues)} Web-Dienst(e) nachhärtbar", "T1190")

    wids = summary.get("wids_mitm_detection", {})
    if wids:
        et_cnt = len(wids.get("evil_twin_candidates", [])) + len(wids.get("baseline_ap_deviations", []))
        _row(
            "Wireless Evil-Twin / Rogue-AP WIDS",
            "FAIL" if et_cnt else "PASS",
            f"{et_cnt} Evil-Twin-/Rogue-AP-Hinweis(e) ({wids.get('observed_ap_count', 0)} APs geprüft)",
            "T1557",
        )
        dg_cnt = len(wids.get("encryption_downgrades", []))
        _row(
            "Wireless Encryption-Downgrade Schutz",
            "FAIL" if dg_cnt else "PASS",
            f"{dg_cnt} Downgrade-Konflikt(e)",
            "T1600.001",
        )
        mitm_cnt = len(wids.get("gateway_anomalies", [])) + len(wids.get("tls_cert_changes", []))
        _row(
            "Gateway- & TLS-Zertifikatsintegrität (MITM)",
            "FAIL" if mitm_cnt else "PASS",
            f"{len(wids.get('gateway_anomalies', []))} Gateway-/DHCP-, {len(wids.get('tls_cert_changes', []))} TLS-Wechsel",
            "T1557",
        )

    return rows


def extract_iocs(summary: dict[str, Any]) -> list[dict[str, str]]:
    """Extrahiert strukturierte Observables & IOCs für SIEM/TIP-Übergabe."""
    iocs: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(itype: str, value: str, context: str, severity: str = "INFO") -> None:
        v = str(value or "").strip()
        if not v:
            return
        k = (itype, v)
        if k in seen:
            return
        seen.add(k)
        iocs.append({"type": itype, "value": v, "context": context, "severity": severity})

    tp = summary.get("tshark_postprocess", {})
    for sni in tp.get("tls_snis_sample", []):
        _add("domain-sni", sni, "TLS ClientHello SNI (PCAP)")

    plugins = summary.get("passive_capture", {}).get("ctf_plugins", {})
    for d in plugins.get("covert_channels", {}).get("dns_exfil_suspects", []):
        _add("domain-suspect", d.get("base_domain", ""), "DNS-Tunneling-Verdacht", "MEDIUM")
    for arp in plugins.get("anomalies", {}).get("arp_conflicts", []):
        _add("ipv4", arp.get("ip", ""), f"ARP-Konflikt ({len(arp.get('macs', []))} MACs)", "HIGH")
        for m in arp.get("macs", []):
            _add("mac", m, f"ARP-Konflikt IP {arp.get('ip', '')}", "HIGH")
    for j in plugins.get("passive_fingerprinting", {}).get("tls", {}).get("ja3_clients", []):
        if j.get("ja3"):
            _add("ja3", j["ja3"], f"TLS Client {j.get('src_ip', '')}")

    ctf_active = summary.get("metadata_probe", {}).get("ctf_active", {})
    for ht in ctf_active.get("http_triage", []):
        if ht.get("favicon_mmh3") is not None:
            _add("favicon-mmh3", str(ht["favicon_mmh3"]), ht.get("url", ""))
        for dp in ht.get("discovered_paths", []):
            if dp.get("status") in (200, 401, 403):
                _add("url", f"{ht.get('url', '').rstrip('/')}{dp['path']}", f"HTTP {dp['status']}")
    for h in summary.get("metadata_probe", {}).get("port_scan", {}).get("hosts", []):
        for op in h.get("open_ports", []):
            _add("service-endpoint", f"{h['ip']}:{op['port']}/{op.get('protocol', 'tcp')}", f"Open {op.get('service', '')}")

    wids = summary.get("wids_mitm_detection", {})
    for cand in wids.get("evil_twin_candidates", []):
        for bssid in cand.get("bssids", []):
            _add("mac", bssid, f"Evil-Twin-Kandidat SSID '{cand.get('ssid', '')}'", cand.get("severity", "MEDIUM"))
    for dev in wids.get("baseline_ap_deviations", []):
        _add("mac", dev.get("bssid", ""), f"Rogue-AP vs. Baseline '{dev.get('ssid', '')}'", "HIGH")
    for gw in wids.get("gateway_anomalies", []):
        if gw.get("current_mac"):
            _add("mac", gw["current_mac"], f"Gateway-MAC-Wechsel ({gw.get('gateway_ip', '')})", "HIGH")
    for tc in wids.get("tls_cert_changes", []):
        _add("tls-sha256", tc.get("current_sha256", ""), f"Unerwarteter TLS-Wechsel {tc.get('host')}:{tc.get('port')}", "HIGH")
    return iocs


def export_purple_blue_bundle(summary: dict[str, Any], run_dir: Path) -> dict[str, Any]:
    """Erstellt STIX-2.1, IOC-CSV/JSON, Suricata-, Sigma-, Zeek-Artefakte & Hardening-Playbook."""
    out_dir = Path(run_dir) / "exports" / "purple_blue"
    out_dir.mkdir(parents=True, exist_ok=True)
    from dlm_network import __version__
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    attack_rows = map_mitre_attack(summary)
    purple_matrix = build_purple_matrix(summary)
    iocs = extract_iocs(summary)

    # 1. iocs.json & iocs.csv
    iocs_json = out_dir / "iocs.json"
    iocs_json.write_text(json.dumps(iocs, indent=2, ensure_ascii=False), encoding="utf-8")

    iocs_csv = out_dir / "iocs.csv"
    with iocs_csv.open("w", newline="", encoding="utf-8") as cf:
        w = csv.DictWriter(cf, fieldnames=["type", "value", "severity", "context"])
        w.writeheader()
        w.writerows(iocs)

    # 2. STIX 2.1 Bundle
    stix_objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'dlm-network.local')}",
            "created": now_iso,
            "modified": now_iso,
            "name": f"dlm-network v{__version__} Purple/Blue Workbench",
            "identity_class": "system",
        }
    ]
    for ioc in iocs:
        if ioc["type"] in ("domain-sni", "domain-suspect"):
            pat = f"[domain-name:value = '{ioc['value']}']"
        elif ioc["type"] == "ipv4":
            pat = f"[ipv4-addr:value = '{ioc['value']}']"
        elif ioc["type"] == "url":
            pat = f"[url:value = '{ioc['value']}']"
        elif ioc["type"] == "mac":
            pat = f"[mac-addr:value = '{ioc['value']}']"
        elif ioc["type"] == "tls-sha256":
            pat = f"[x509-certificate:hashes.'SHA-256' = '{ioc['value']}']"
        else:
            continue
        stix_objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"{ioc['type']}: {ioc['value']}"[:120],
                "description": ioc["context"],
                "pattern_type": "stix",
                "pattern": pat,
                "valid_from": now_iso,
            }
        )
    stix_path = out_dir / "stix_bundle.json"
    stix_path.write_text(
        json.dumps({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": stix_objects}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # 3. Generierte Suricata Detection Rules
    suri_lines = [f"# dlm-network v{__version__} — Automatisch erzeugte defensive Suricata-Regeln ({now_iso})"]
    sid = 9900001
    for h in summary.get("metadata_probe", {}).get("port_scan", {}).get("hosts", []):
        ip = h.get("ip")
        for op in h.get("open_ports", []):
            port = op.get("port")
            suri_lines.append(
                f'alert tcp any any -> {ip} {port} (msg:"DLM Observed Exposed Service {ip}:{port}"; '
                f'flow:to_server,established; sid:{sid}; rev:1;)'
            )
            sid += 1
    for d in summary.get("passive_capture", {}).get("ctf_plugins", {}).get("covert_channels", {}).get("dns_exfil_suspects", []):
        dom = d.get("base_domain", "")
        if dom:
            suri_lines.append(
                f'alert dns any any -> any any (msg:"DLM Suspect DNS Tunnel {dom}"; '
                f'dns.query; content:"{dom}"; nocase; sid:{sid}; rev:1;)'
            )
            sid += 1
    wids = summary.get("wids_mitm_detection", {})
    for tc in wids.get("tls_cert_changes", []):
        fp = tc.get("current_sha256", "")
        host = tc.get("host", "any")
        port = tc.get("port", 443)
        if fp:
            suri_lines.append(
                f'alert tls any any -> {host} {port} (msg:"DLM WIDS Unexpected TLS Cert Change {host}:{port} {fp[:12]}"; '
                f'tls.cert_fingerprint; content:"{fp}"; sid:{sid}; rev:1;)'
            )
            sid += 1
    for gw in wids.get("gateway_anomalies", []):
        if gw.get("kind") == "multiple-dhcp-servers":
            suri_lines.append(
                f'alert udp any 67 -> any 68 (msg:"DLM WIDS Multiple DHCP Servers Detected"; sid:{sid}; rev:1;)'
            )
            sid += 1
    for arp in wids.get("arp_spoofing_alerts", []):
        suri_lines.append(
            f'# WIDS ARP-Conflict Hinweis: IP={arp.get("ip")} MACs={",".join(arp.get("macs", []))} (DAI pruefen)'
        )
    suri_path = out_dir / "generated_suricata.rules"
    suri_path.write_text("\n".join(suri_lines) + "\n", encoding="utf-8")

    # 4. Generierte Sigma YAML Detection Pack
    sigma_lines = [
        f"# dlm-network v{__version__} — Defensive Sigma Detection Rules ({now_iso})",
        "title: dlm-network Observed Risk Findings",
        f"id: {uuid.uuid4()}",
        "status: experimental",
        f"description: Automatisch abgeleitete Netzwerk- & Konfigurations-Detections aus dlm-network v{__version__}.",
        "logsource:",
        "  category: network_connection",
        "detection:",
        "  selection_ports:",
        "    DestinationPort:",
    ]
    open_ports_all = sorted({
        int(op["port"])
        for h in summary.get("metadata_probe", {}).get("port_scan", {}).get("hosts", [])
        for op in h.get("open_ports", [])
    }) or [8080]
    for p in open_ports_all[:30]:
        sigma_lines.append(f"      - {p}")
    sigma_lines.extend(["  condition: selection_ports", "level: medium"])
    wids = summary.get("wids_mitm_detection", {})
    if wids.get("has_evil_twin_suspect") or wids.get("has_mitm_suspect"):
        sigma_lines.extend(
            [
                "---",
                "title: dlm-network Defensive WIDS Evil-Twin & Passive MITM Indicators",
                f"id: {uuid.uuid4()}",
                "status: experimental",
                "description: Defensive Detections fuer Evil-Twin-, Rogue-AP-, Gateway- und TLS-Zertifikatsanomalien.",
                "logsource:",
                "  category: network_wids",
                "detection:",
                "  selection_wids:",
                "    event_type:",
                "      - evil_twin_candidate",
                "      - wireless_encryption_downgrade",
                "      - baseline_rogue_ap",
                "      - arp_spoofing_conflict",
                "      - gateway_mac_change",
                "      - tls_cert_fingerprint_change",
                "  condition: selection_wids",
                "level: high",
                "tags:",
                "  - attack.credential_access",
                "  - attack.t1557",
                "  - attack.t1557.002",
                "  - attack.t1600.001",
            ]
        )
    sigma_lines.append("")
    sigma_path = out_dir / "generated_sigma.yml"
    sigma_path.write_text("\n".join(sigma_lines), encoding="utf-8")

    # 5. Zeek Notice Hinweisskript
    zeek_path = out_dir / "generated_zeek_notes.zeek"
    zeek_path.write_text(
        f"# dlm-network v{__version__} — Zeek Post-Monitoring Referenz\n"
        "# Start: zeek -C -r <pcap> local generated_zeek_notes.zeek\n"
        "@load base/protocols/dns\n@load base/protocols/http\n@load base/protocols/ssl\n",
        encoding="utf-8",
    )

    # 6. Hardening Playbook (P1/P2/P3)
    pb_lines = [
        f"# Blue-Team Hardening-Playbook — `{summary.get('metadata', {}).get('run_id', 'run')}`",
        "",
        "| Priorität | Schweregrad | Bereich | Ziel | Maßnahme |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    prio_map = {"HIGH": "P1", "MEDIUM": "P2", "LOW": "P3", "INFO": "INFO"}
    for f in summary.get("recon_advisor", {}).get("findings", []):
        sev = str(f.get("severity") or "INFO")
        pb_lines.append(
            f"| {prio_map.get(sev, 'P3')} | {sev} | {f.get('category')} | `{f.get('target')}` | {f.get('recommendation')} |"
        )
    pb_path = out_dir / "hardening_playbook.md"
    pb_path.write_text("\n".join(pb_lines) + "\n", encoding="utf-8")

    # 7. Forensisches Chain-of-Custody Manifest (SHA-256 über alle Lauf-Artefakte)
    manifest: dict[str, dict[str, Any]] = {}
    for fp in sorted(Path(run_dir).rglob("*")):
        if not fp.is_file() or fp.name == "forensic_manifest_sha256.json":
            continue
        if fp.stat().st_size > 250 * 1024 * 1024:
            continue
        try:
            h = hashlib.sha256()
            with fp.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            manifest[str(fp.relative_to(run_dir))] = {
                "size_bytes": fp.stat().st_size,
                "sha256": h.hexdigest(),
            }
        except OSError:
            pass
    manifest_path = Path(run_dir) / "exports" / "forensic_manifest_sha256.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps({"generated_at": now_iso, "file_count": len(manifest), "files": manifest}, indent=2),
        encoding="utf-8",
    )

    return {
        "attack_mapping": attack_rows,
        "purple_matrix": purple_matrix,
        "ioc_count": len(iocs),
        "stix_indicator_count": len(stix_objects) - 1,
        "manifest_file_count": len(manifest),
        "files": {
            "iocs_json": str(iocs_json),
            "iocs_csv": str(iocs_csv),
            "stix_bundle_json": str(stix_path),
            "suricata_rules": str(suri_path),
            "sigma_yml": str(sigma_path),
            "zeek_notes": str(zeek_path),
            "hardening_playbook_md": str(pb_path),
            "forensic_manifest_json": str(manifest_path),
        },
    }
