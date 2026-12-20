"""Recon-Advisor & Security-Findings-Scoring-Engine (`src/advisor.py`) für dlm-network v7.

Bewertet alle gesammelten passiven und aktiven Funde eines dlm-Laufs deterministisch nach
Schweregrad (`HIGH`, `MEDIUM`, `LOW`, `INFO`), berechnet einen aggregierten Risiko-Score (0–100)
und liefert priorisierte Prüf- und Härtungsempfehlungen für Terminal, HTML und A4-PDF.
"""

from __future__ import annotations

from typing import Any

SEVERITY_WEIGHTS = {"HIGH": 25, "MEDIUM": 12, "LOW": 5, "INFO": 0}
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def evaluate_recon_findings(summary: dict[str, Any]) -> dict[str, Any]:
    """Erstellt eine priorisierte Findings-, Triage- und Härtungsbewertung für `summary`."""
    passive = summary.get("passive_capture", {})
    plugins = passive.get("ctf_plugins", {})
    probes = summary.get("metadata_probe", {})
    ctf_active = probes.get("ctf_active", {})

    findings: list[dict[str, str]] = []
    seen_ids: set[tuple[str, str]] = set()

    def _add(fid: str, severity: str, category: str, target: str, title: str, evidence: str, recommendation: str) -> None:
        sig = (fid, target)
        if sig in seen_ids:
            return
        seen_ids.add(sig)
        findings.append(
            {
                "id": fid,
                "severity": severity,
                "category": category,
                "target": target,
                "title": title,
                "evidence": evidence[:200],
                "recommendation": recommendation,
            }
        )

    # 1. Klartext-Credentials (HIGH)
    creds = plugins.get("credentials", {}).get("findings", [])
    if creds:
        protos = sorted({c["protocol"] for c in creds})
        _add(
            "ADV-CLEARTEXT-CREDS",
            "HIGH",
            "Authentifizierung",
            f"{len(creds)} Fund(e)",
            f"Unverschlüsselte Zugangsdaten/Auth-Artefakte ({', '.join(protos)})",
            f"Beispiel: {creds[0]['protocol']} {creds[0]['src_ip']} -> {creds[0]['dst_ip']} ({creds[0]['kind']})",
            "Klartextprotokolle durch TLS/SSH/HTTPS ersetzen und exponierte Zugangsdaten rotieren.",
        )

    # 2. ARP-Spoofing & IPv6 Rogue-RA (HIGH)
    for arp in plugins.get("anomalies", {}).get("arp_conflicts", []):
        _add(
            "ADV-ARP-CONFLICT",
            "HIGH",
            "Layer-2-Integrität",
            arp["ip"],
            "ARP-Spoofing / MAC-Konflikt erkannt",
            f"IP {arp['ip']} meldet {arp['mac_count']} MAC-Adressen: {', '.join(arp['macs'])}",
            "Dynamic ARP Inspection (DAI) / Port-Security auf den Access-Switches prüfen.",
        )
    if plugins.get("ipv6_recon", {}).get("rogue_ra_suspect"):
        _add(
            "ADV-IPV6-ROGUE-RA",
            "HIGH",
            "IPv6-Sicherheit",
            "L2-Segment",
            "Mehrere IPv6 Router-Advertisement-Quellen (Rogue-RA-Verdacht)",
            f"{len(plugins['ipv6_recon'].get('ra_senders', []))} unterschiedliche RA-Absender beobachtet",
            "RA-Guard auf Switch-Ports aktivieren und autorisierte IPv6-Router verifizieren.",
        )

    # 3. SMB-Signing deaktiviert (HIGH)
    for smb in plugins.get("ad_enterprise", {}).get("smb_servers", []):
        if not smb.get("signing_required"):
            _add(
                "ADV-SMB-SIGNING-OFF",
                "HIGH",
                "Active Directory / SMB",
                smb["server_ip"],
                "SMB-Signing nicht erzwungen",
                f"Dialect: {smb.get('dialect')}, signing_required=False",
                "SMB-Signing per GPO/Server-Konfiguration verbindlich erzwingen (Schutz vor NTLM-Relay).",
            )

    # 4. Interactive Reverse/Bind Shell (HIGH)
    for sh in plugins.get("traffic_patterns", {}).get("interactive_shell_suspects", []):
        _add(
            "ADV-INTERACTIVE-SHELL",
            "HIGH",
            "Verhaltensanalyse",
            sh["endpoints"],
            "Interaktive Klartext-Shell / PTY-Muster erkannt",
            f"TCP Stream #{sh['tcp_stream']}: {sh['small_packets_1_4b']}/{sh['total_data_packets']} kleine 1–4B-Pakete",
            f"Stream in Wireshark prüfen (`{sh['wireshark_filter']}`) und Quelle/Prozess verifizieren.",
        )

    # 5. Offene Cloud-/Container-APIs (HIGH)
    for cs in ctf_active.get("cloud_services", []):
        if cs.get("http_status") == 200:
            _add(
                "ADV-OPEN-CLOUD-API",
                "HIGH",
                "Cloud / Container",
                f"{cs['ip']}:{cs['port']}",
                f"Unauthentifiziert erreichbare {cs['service']}-API",
                f"GET {cs['endpoint']} -> HTTP 200 ({cs['detail']})",
                "API-Binding auf localhost/Management-VLAN beschränken und mTLS/Auth aktivieren.",
            )

    # 6. Erlaubter DNS Zone Transfer AXFR (HIGH)
    for ax in probes.get("dns_probe", {}).get("ctf_extended", {}).get("axfr_attempts", []):
        if ax.get("allowed"):
            _add(
                "ADV-DNS-AXFR",
                "HIGH",
                "DNS-Sicherheit",
                ax["domain"],
                "DNS Zone Transfer (AXFR) erlaubt",
                f"Resolver {ax['resolver']} lieferte {ax['record_count']} Records für {ax['domain']}",
                "allow-transfer auf autorisierte Secondary-Nameserver einschränken.",
            )

    # 7. IKEv1 Aggressive Mode (HIGH)
    for ike in plugins.get("vpn_ike", {}).get("ike_sessions", []):
        if "Aggressive" in ike.get("exchange_type", ""):
            _add(
                "ADV-IKE-AGGRESSIVE",
                "HIGH",
                "VPN / IPsec",
                f"{ike['src_ip']} -> {ike['dst_ip']}",
                "IKEv1 Aggressive Mode beobachtet",
                f"Vendor-IDs: {', '.join(ike.get('vendor_ids') or ['–'])}",
                "Auf IKEv2 oder IKEv1 Main Mode mit Zertifikaten umstellen.",
            )

    # 8. Covert Channels (MEDIUM)
    cov = plugins.get("covert_channels", {})
    for d in cov.get("dns_exfil_suspects", []):
        _add(
            "ADV-DNS-EXFIL",
            "MEDIUM",
            "Covert Channel",
            d["base_domain"],
            "Verdacht auf DNS-Tunneling / Datenexfiltration",
            f"{d['unique_subdomains']} Subdomains, Entropie {d['avg_entropy']}"
            + (f", dekodiert: {d['decoded_stream']['decoded'][:60]}" if d.get("decoded_stream") else ""),
            "DNS-Egress überwachen und auffällige Client-IPs isoliert prüfen.",
        )
    if cov.get("icmp_reconstructed_ascii"):
        _add(
            "ADV-ICMP-COVERT",
            "MEDIUM",
            "Covert Channel",
            "ICMP",
            "Ungewöhnlicher ASCII-Payload in ICMP Echo-Paketen",
            f"Rekonstruiert: {cov['icmp_reconstructed_ascii'][:90]}",
            "ICMP-Payload-Inspektion aktivieren und betroffene Endpunkte prüfen.",
        )

    # 9. Schwache TLS-Versionen (MEDIUM)
    for ta in ctf_active.get("tls_audits", []):
        if ta.get("weak_versions"):
            _add(
                "ADV-WEAK-TLS",
                "MEDIUM",
                "Kryptografie",
                f"{ta['ip']}:{ta['port']}",
                f"Veraltete TLS-Versionen aktiv ({', '.join(ta['weak_versions'])})",
                f"Unterstützt: {', '.join(ta.get('supported_versions', []))}",
                "TLS 1.0 und TLS 1.1 deaktivieren; mindestens TLS 1.2/1.3 erzwingen.",
            )

    # 10. Client-Isolation deaktiviert (MEDIUM)
    iso = ctf_active.get("client_isolation", {})
    if iso.get("status") == "client-to-client-allowed":
        _add(
            "ADV-NO-CLIENT-ISOLATION",
            "MEDIUM",
            "Segmentierung",
            "Lokales Subnetz",
            "Client-to-Client-Kommunikation im Gast-/WLAN-Segment erlaubt",
            f"{iso.get('reachable_count', 0)} Nachbar-Hosts direkt per ICMP erreichbar",
            "AP-/Switch-Client-Isolation (Private VLAN / AP Isolation) aktivieren.",
        )

    # 11. YAML Detection Rule Alerts (MEDIUM)
    for al in plugins.get("rule_engine", {}).get("alerts", [])[:5]:
        sev = "HIGH" if al["severity"] == "ALERT" else "MEDIUM"
        _add(
            f"RULE-{al['rule_id']}",
            sev,
            "YAML-Detection-Rule",
            al.get("src_ip") or "PCAP",
            al["title"],
            f"Treffer: {al['matched_value']}",
            f"Im Mitschnitt verifizieren via `{al['wireshark_filter']}`.",
        )

    # 12. LOW-Findings: WPAD, EUI-64, Asymmetrisches Routing, Split-Horizon, Hidden SSID
    wpad = ctf_active.get("wpad_proxy", {})
    if wpad.get("found"):
        _add(
            "ADV-WPAD-FOUND",
            "LOW",
            "Proxy / Recon",
            wpad.get("url", "wpad"),
            "WPAD/PAC-Konfiguration öffentlich abrufbar",
            f"Proxies: {', '.join(wpad.get('parsed', {}).get('proxies', []))}",
            "Prüfen, ob interne Netzwerkbereiche unnötig in wpad.dat offengelegt werden.",
        )
    if plugins.get("ipv6_recon", {}).get("eui64_count", 0) > 0:
        _add(
            "ADV-IPV6-EUI64",
            "LOW",
            "IPv6-Privacy",
            "IPv6-Hosts",
            "EUI-64-IPv6-Adressen legen Hardware-MACs offen",
            f"{plugins['ipv6_recon']['eui64_count']} Host(s) mit dekodierbarer EUI-64-MAC",
            "IPv6 Privacy Extensions (RFC 8981) bzw. stabile opake IIDs (RFC 7217) nutzen.",
        )
    if plugins.get("modern_fingerprints", {}).get("asymmetric_routing"):
        _add(
            "ADV-ASYMMETRIC-ROUTING",
            "LOW",
            "Routing",
            "Netzpfad",
            "Asymmetrisches Routing beobachtet",
            f"{len(plugins['modern_fingerprints']['asymmetric_routing'])} Host-Paar(e) mit TTL-Hop-Delta >= 3",
            "Routing-Tabellen und Firewall-State-Handling auf asymmetrische Pfade prüfen.",
        )
    for hid in plugins.get("wifi_frames", {}).get("revealed_hidden_ssids", []):
        _add(
            "ADV-HIDDEN-SSID",
            "LOW",
            "802.11 Wireless",
            hid["bssid"],
            f"Versteckte SSID passiv aufgedeckt: {hid['revealed_ssid']}",
            f"Quelle: {hid['source_frame']}",
            "Hidden SSID bietet keinen Sicherheitsgewinn; starke WPA3-SAE/802.1X-Auth verwenden.",
        )

    # 13. Peak-Recon Posture-Findings (SSH, TLS-Certs, CORS, HTTP-Pfade, DoT, AP-Cluster)
    for sa in ctf_active.get("ssh_audits", []):
        if sa.get("weak_count", 0) > 0:
            _add(
                "ADV-SSH-WEAK-ALG",
                "MEDIUM",
                "Kryptografie / SSH",
                f"{sa['ip']}:{sa['port']}",
                f"Veraltete SSH-Algorithmen ({sa['weak_count']} Funde)",
                ", ".join(sa.get("weak_algorithms", [])[:5]),
                "Schwache KEX-/Cipher-/MAC-Algorithmen in sshd_config deaktivieren.",
            )
    for tp in ctf_active.get("tls_postures", []):
        if tp.get("self_signed"):
            _add(
                "ADV-TLS-SELFSIGNED",
                "LOW",
                "TLS-Zertifikat",
                f"{tp['ip']}:{tp['port']}",
                "Self-Signed TLS-Zertifikat erkannt",
                f"Subject: {tp.get('subject', '')[:90]}",
                "Durch internes CA-/ACME-Zertifikat ersetzen.",
            )
        days_left = tp.get("days_remaining")
        if days_left is not None and int(days_left) < 30:
            _add(
                "ADV-TLS-EXPIRING",
                "MEDIUM" if int(days_left) <= 0 else "LOW",
                "TLS-Zertifikat",
                f"{tp['ip']}:{tp['port']}",
                f"TLS-Zertifikat läuft bald ab / abgelaufen ({days_left} Tage)",
                f"notAfter: {tp.get('not_after', '')}",
                "Zertifikat zeitnah erneuern (ACME-Automatisierung prüfen).",
            )
    for ht in ctf_active.get("http_triage", []):
        ts = ht.get("tech_stack") or {}
        if ts.get("cors_risk") == "high-wildcard-with-credentials":
            _add(
                "ADV-CORS-WILDCARD-CREDS",
                "MEDIUM",
                "Web / HTTP",
                ht.get("url", "http"),
                "Unsichere CORS-Kombination (`*` mit Credentials)",
                "Access-Control-Allow-Origin: * + Allow-Credentials: true",
                "Origin explizit per Allowlist prüfen statt Wildcard.",
            )
        elif ts.get("cors_risk") == "wildcard" and not ht.get("security_headers"):
            _add(
                "ADV-HTTP-HARDENING",
                "LOW",
                "Web / HTTP",
                ht.get("url", "http"),
                "HTTP-Dienst ohne Security-Header & mit Wildcard-CORS",
                f"Status {ht.get('status')}, Server={ht.get('server') or '–'}",
                "HSTS/CSP/X-Frame-Options/X-Content-Type-Options setzen und CORS einschränken.",
            )
        sensitive_paths = [
            dp["path"] for dp in (ht.get("discovered_paths") or [])
            if dp.get("status") in (200, 401, 403) and dp.get("path") in ("/metrics", "/server-status", "/swagger.json", "/openapi.json", "/admin", "/login")
        ]
        if sensitive_paths:
            _add(
                "ADV-HTTP-PATHS",
                "INFO",
                "Web / Enumeration",
                ht.get("url", "http"),
                f"Interessante HTTP-Endpunkte erkannt ({', '.join(sensitive_paths[:4])})",
                f"{len(ht.get('discovered_paths', []))} erreichbare/antwortende Pfade",
                "Prüfen, ob Admin-/Metrik-/API-Doku-Pfade für das Segment exponiert sein sollen.",
            )
    rf_corr = summary.get("rf_lan_correlation", {})
    if rf_corr.get("physical_ap_count", 0) > 0:
        _add(
            "ADV-RF-AP-CLUSTERS",
            "INFO",
            "RF ↔ LAN Korrelation",
            f"{rf_corr['physical_ap_count']} physische APs",
            f"{rf_corr['total_bssids']} BSSIDs zu {rf_corr['physical_ap_count']} physischen AP-Einheiten gruppiert",
            f"Exakte MAC-Treffer={len(rf_corr.get('exact_mac_matches', []))}, OUI-Überschneidungen={len(rf_corr.get('oui_overlaps', []))}",
            "Siehe Sektion 5.28 für Radio-Cluster & versteckte SSIDs je AP.",
        )

    # 13b. Defensives WIDS: Eingehende Deauth-/Disassoc-Frames & BLE-Skimmer-Hinweise (ESP32 Marauder)
    hw_mr = passive.get("hardware_sensors", {}).get("esp32_marauder", {})
    if hw_mr.get("deauth_alert_count", 0) > 0:
        first_deauth = (hw_mr.get("deauth_alerts") or [{}])[0].get("raw", "")[:120]
        _add(
            "ADV-WIDS-DEAUTH",
            "HIGH",
            "Wireless IDS (Defensiv)",
            f"{hw_mr['deauth_alert_count']} Frame(s)",
            "Eingehende Deauthentication-/Disassociation-Frames erkannt",
            f"Erster Fund: {first_deauth}" if first_deauth else f"{hw_mr['deauth_alert_count']} eingehende Deauth-Frames",
            "Auf aktives WLAN-Deauth-/DoS-Störsignal prüfen und Protected Management Frames (802.11w / WPA3) erzwingen.",
        )
    if hw_mr.get("skimmer_alerts"):
        _add(
            "ADV-WIDS-SKIMMER",
            "MEDIUM",
            "Wireless IDS (BLE)",
            f"{len(hw_mr['skimmer_alerts'])} Hinweis(e)",
            "Verdächtige serielle BLE-Module erkannt (HC-03/05/06 / Skimmer-Muster)",
            f"Erster Fund: {hw_mr['skimmer_alerts'][0].get('raw', '')[:120]}",
            "Physische Umgebung / nahe Terminals auf unautorisierte BLE-Module prüfen.",
        )
    if hw_mr.get("pineapple_alerts"):
        _add(
            "ADV-WIDS-PINEAPPLE",
            "HIGH",
            "Wireless IDS (ESP32-C5)",
            f"{len(hw_mr['pineapple_alerts'])} Hinweis(e)",
            "Wi-Fi-Pineapple-Signatur erkannt (`sniffpinescan`)",
            f"Erster Fund: {hw_mr['pineapple_alerts'][0].get('raw', '')[:120]}",
            "Auf unautorisierte Rogue-AP-Hardware im Umfeld prüfen und 802.11w (PMF) / WPA3 erzwingen.",
        )
    if hw_mr.get("pwnagotchi_alerts"):
        _add(
            "ADV-WIDS-PWNAGOTCHI",
            "MEDIUM",
            "Wireless IDS (ESP32-C5)",
            f"{len(hw_mr['pwnagotchi_alerts'])} Hinweis(e)",
            "Pwnagotchi-Beacon erkannt (`sniffpwn`)",
            f"Erster Fund: {hw_mr['pwnagotchi_alerts'][0].get('raw', '')[:120]}",
            "Umfeld auf aktive WLAN-Handshake-Erfassung prüfen und WPA3-SAE / PMF aktivieren.",
        )
    if hw_mr.get("multissid_alerts"):
        _add(
            "ADV-WIDS-MULTISSID",
            "MEDIUM",
            "Wireless IDS (ESP32-C5)",
            f"{len(hw_mr['multissid_alerts'])} Hinweis(e)",
            "Multi-SSID-/Beacon-Anomalie erkannt (`sniffmultissid`)",
            f"Erster Fund: {hw_mr['multissid_alerts'][0].get('raw', '')[:120]}",
            "Beacon-Anomalien gegen autorisiertes WLAN-Inventar abgleichen.",
        )
    if hw_mr.get("tracker_airtags"):
        _add(
            "ADV-WIDS-TRACKER-AIRTAG",
            "INFO",
            "BLE-Tracker-Inventar",
            f"{len(hw_mr['tracker_airtags'])} Fund(e)",
            "Apple AirTag / FindMy-Beacon passiv erkannt",
            f"Erster Fund: {hw_mr['tracker_airtags'][0].get('raw', '')[:120]}",
            "Prüfen, ob Tracking-Beacons im Bereich bekannt/erwartet sind.",
        )
    if hw_mr.get("tracker_flock"):
        _add(
            "ADV-WIDS-TRACKER-FLOCK",
            "INFO",
            "BLE-Tracker-Inventar",
            f"{len(hw_mr['tracker_flock'])} Fund(e)",
            "Flock-Safety- / ALPR-BLE-Signatur passiv erkannt",
            f"Erster Fund: {hw_mr['tracker_flock'][0].get('raw', '')[:120]}",
            "Informativer Umfeldbefund (passiv empfangen).",
        )
    rf_spec = summary.get("rf_spectrum", {})
    if rf_spec.get("static_subghz_count", 0) > 0:
        _add(
            "ADV-RF-SUBGHZ-STATIC",
            "LOW",
            "Sub-GHz RF-Sicherheit",
            f"{rf_spec['static_subghz_count']} Eintrag/Einträge",
            "Statische Fixed-Code Sub-GHz-Protokolle inventarisiert (z. B. Princeton/Came/Nice FLO)",
            f"{rf_spec['static_subghz_count']} Asset(s)/Signal(e) ohne Rolling-Code",
            "Zutritts-/Steuersysteme auf moderne Rolling-Code- oder AES-verschlüsselte Funkstandards umstellen.",
        )

    # 13c. Defensive Evil-Twin-, Rogue-AP- & Passive MITM-Erkennung (`wids_mitm_detect.py`)
    wids = summary.get("wids_mitm_detection", {})
    for cand in wids.get("evil_twin_candidates", []):
        _add(
            "ADV-WIDS-EVIL-TWIN",
            cand.get("severity", "MEDIUM"),
            "Wireless IDS (Evil-Twin)",
            cand.get("ssid", "SSID"),
            f"Potenzieller Evil-Twin- / Rogue-AP-Indikator für '{cand.get('ssid')}'",
            "; ".join(cand.get("reasons", [])[:3]),
            "Autorisierte BSSIDs/OUIs gegen das zentrale WLAN-Inventar prüfen und WIDS/802.11w (PMF) aktivieren.",
        )
    for dg in wids.get("encryption_downgrades", []):
        _add(
            "ADV-WIDS-ENC-DOWNGRADE",
            "HIGH",
            "Wireless IDS (Downgrade)",
            dg.get("ssid", "SSID"),
            f"Verschlüsselungs-Downgrade-Verdacht auf SSID '{dg.get('ssid')}'",
            dg.get("detail", ""),
            "Schwache/offene SSID-Profile entfernen und WPA3-SAE bzw. WPA2-AES mit PMF erzwingen.",
        )
    for dev in wids.get("baseline_ap_deviations", []):
        _add(
            "ADV-WIDS-BASELINE-ROGUE",
            "HIGH",
            "Wireless IDS (Baseline)",
            dev.get("bssid", "BSSID"),
            f"Unautorisierte Rogue-AP-Abweichung gegen Baseline ({dev.get('ssid')})",
            dev.get("detail", ""),
            "Neue BSSID/OUI physisch und im Controller verifizieren; bei Unautorisierung eskalieren.",
        )
    for gw in wids.get("gateway_anomalies", []):
        _add(
            "ADV-MITM-GATEWAY-CHANGE",
            gw.get("severity", "HIGH"),
            "Layer-2-/Gateway-Integrität",
            gw.get("gateway_ip") or gw.get("kind", "gateway"),
            "Verdächtige Gateway- oder DHCP-Änderung erkannt (MITM-Indikator)",
            gw.get("detail", ""),
            "Dynamic ARP Inspection (DAI), DHCP-Snooping und autorisierte Gateway-MACs am Switch prüfen.",
        )
    for tc in wids.get("tls_cert_changes", []):
        _add(
            "ADV-MITM-TLS-CHANGE",
            "HIGH",
            "TLS-Integrität (MITM)",
            f"{tc.get('host')}:{tc.get('port')}",
            "Unerwarteter TLS-Zertifikatswechsel gegenüber Baseline",
            tc.get("detail", ""),
            "Aussteller, Zertifikatskette und Fingerprint out-of-band verifizieren (Proxy/TLS-Interception ausschließen).",
        )
    for dup in wids.get("tls_duplicate_certs", []):
        _add(
            "ADV-MITM-TLS-DUP-CERT",
            "MEDIUM",
            "TLS-Hygiene",
            f"{len(dup.get('endpoints', []))} Endpunkte",
            "Identisches TLS-Zertifikat auf mehreren Hosts beobachtet",
            dup.get("detail", ""),
            "Prüfen, ob ein Shared-Cert/Reverse-Proxy beabsichtigt ist oder ein unerwünschter Interception-Proxy vorliegt.",
        )

    # 14. INFO-Findings: CTF-Flags & extrahierte Artefakte
    flag_cnt = plugins.get("flag_scanner", {}).get("count", 0) + plugins.get("decoder_chain", {}).get("count", 0)
    if flag_cnt > 0:
        _add(
            "ADV-CTF-FLAGS",
            "INFO",
            "CTF-Ergebnis",
            "PCAP",
            f"{flag_cnt} CTF-Flag(s) / dekodierte Indikatoren identifiziert",
            "Siehe Sektion 5.1 / 5.16 sowie `dlm-network writeup`",
            "Funde im CTF-Portal verifizieren.",
        )

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))
    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in ("HIGH", "MEDIUM", "LOW", "INFO")}
    raw_score = sum(SEVERITY_WEIGHTS.get(f["severity"], 0) for f in findings)
    score = min(100, raw_score)
    if score >= 60 or counts["HIGH"] >= 2:
        level = "CRITICAL"
    elif score >= 25 or counts["HIGH"] >= 1:
        level = "HIGH"
    elif score >= 12 or counts["MEDIUM"] >= 1:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "INFO"

    return {
        "overall_risk_score": score,
        "risk_level": level,
        "total_findings": len(findings),
        "counts_by_severity": counts,
        "findings": findings,
    }
