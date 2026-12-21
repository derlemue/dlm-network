"""Automatische Post-Run Finding-Investigation & Evidenz-Validierung (`src/dlm_network/finding_validator.py`).

Prüft nach einem Lauf (oder nachträglich via `dlm-network investigate <run_dir|summary.json>`) jedes
`recon_advisor`-Finding deterministisch und rein lesend auf:
- Bekannte False-Positive-Muster (z. B. ESP32-C5 Boot-/Status-Zeilen, eigene Sensor-MACs, CDN-Domains
  wie `gvt1.com`, nicht-druckbare XOR-Treffer in TLS/QUIC, Endpoint-TTL-Delta `est_hops == 0`)
- Kreuzkorrelation gegen `correlated_assets`, `dhcp`, `ipv6_recon`, `client_isolation`, `hardware_sensors`
  und `wids_mitm_detection`
- Bewertungsurteil (`CONFIRMED`, `LIKELY_FALSE_POSITIVE`, `NEEDS_MANUAL_REVIEW`, `BENIGN_CONTEXT`) inkl.
  Konfidenz (`0–100 %`), Begründung, Einzelprüfungen und kopierbarem Read-Only-Verifizierungsbefehl.
"""

from __future__ import annotations

import re
from typing import Any

# Kuratierte hochfrequente/hohentropische, aber gutartige CDN-, Cloud- & Update-Domains
_BENIGN_CDN_SUFFIXES: tuple[str, ...] = (
    "gvt1.com",
    "gvt2.com",
    "1e100.net",
    "googleapis.com",
    "gstatic.com",
    "cloudfront.net",
    "amazonaws.com",
    "akamaiedge.net",
    "akamai.net",
    "akamaitechnologies.com",
    "fastly.net",
    "cloudflare.com",
    "cloudflare.net",
    "cdn-apple.com",
    "icloud.com",
    "apple.com",
    "windowsupdate.com",
    "microsoft.com",
    "msecnd.net",
    "fbcdn.net",
    "digicert.com",
    "letsencrypt.org",
)

_WIDS_NOISE_TOKENS: tuple[str, ...] = (
    "starting ",
    "stopping ",
    "stop with stopscan",
    "failed to set",
    "successfully set",
    "ram free:",
    "firmware:",
    "esp-idf:",
    "wsl bypass:",
    "station mac:",
    "ap mac:",
    "softap mac:",
)

_MAC_EXACT_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_MAC_ANY_RE = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}")
_VRRP_HSRP_PREFIXES: tuple[str, ...] = ("00:00:5e:00:01:", "00:00:0c:07:ac:", "00:05:73:a0:")
_KNOWN_FLIPPER_OUIS: tuple[str, ...] = ("80:e1:26",)
_KNOWN_PINEAPPLE_OUIS: tuple[str, ...] = ("00:13:37",)
_SEVERITY_WEIGHTS = {"HIGH": 25, "MEDIUM": 12, "LOW": 5, "INFO": 0}


def _extract_sensor_own_macs(hw_mr: dict[str, Any]) -> set[str]:
    own: set[str] = set()
    fw = str(hw_mr.get("firmware_info") or "")
    for m in _MAC_ANY_RE.findall(fw):
        own.add(m.lower())
    return own


def _is_printable_flag(val: str) -> bool:
    if not val or "{" not in val or "}" not in val:
        return False
    if any(ord(c) < 32 or ord(c) > 126 for c in val):
        return False
    inner = val.split("{", 1)[1].rsplit("}", 1)[0]
    if len(inner) < 3:
        return False
    alnum_ratio = sum(1 for c in inner if c.isalnum() or c in "_-") / max(1, len(inner))
    return alnum_ratio >= 0.7


def _domain_is_benign_cdn(dom: str) -> bool:
    low = dom.strip().lower().rstrip(".")
    return any(low == s or low.endswith("." + s) for s in _BENIGN_CDN_SUFFIXES)


def _validate_single(
    finding: dict[str, Any],
    summary: dict[str, Any],
) -> dict[str, Any]:
    fid = str(finding.get("id") or "")
    sev = str(finding.get("severity") or "INFO")
    target = str(finding.get("target") or "")
    ev = str(finding.get("evidence") or "")

    passive = summary.get("passive_capture") or {}
    plugins = passive.get("ctf_plugins") or {}
    hw_mr = (passive.get("hardware_sensors") or {}).get("esp32_marauder") or {}
    dhcp = summary.get("dhcp") or {}
    probes = summary.get("metadata_probe") or {}
    ctf_active = probes.get("ctf_active") or {}
    own_sensor_macs = _extract_sensor_own_macs(hw_mr)
    pcap_path = str(passive.get("pcap_path") or "capture.pcapng")

    verdict = "NEEDS_MANUAL_REVIEW"
    confidence = 60
    rationale = "Automatische Gegenprüfung empfiehlt manuelle Sichtprüfung der Evidenz."
    checks: list[str] = []
    cmd = f"tshark -r {pcap_path} -c 20"

    # 1. ESP32-C5 WIDS-/Tracker-Findings (Boot-/Status-Noise & eigene Sensor-MACs prüfen)
    if fid in (
        "ADV-WIDS-PINEAPPLE",
        "ADV-WIDS-MULTISSID",
        "ADV-WIDS-SKIMMER",
        "ADV-WIDS-TRACKER-FLOCK",
        "ADV-WIDS-TRACKER-AIRTAG",
        "ADV-WIDS-PWNAGOTCHI",
        "ADV-WIDS-DEAUTH",
    ):
        ev_low = ev.lower()
        sample_macs = {m.lower() for m in _MAC_ANY_RE.findall(ev)}
        raw_after = ev.split("Erster Fund:", 1)[-1].strip() if "Erster Fund:" in ev else ev.strip()
        is_noise_tok = any(tok in ev_low for tok in _WIDS_NOISE_TOKENS)
        is_bare_mac = bool(_MAC_EXACT_RE.match(raw_after))
        is_own_mac = bool(sample_macs and own_sensor_macs and sample_macs.issubset(own_sensor_macs))

        checks.append(f"Status-/Boot-Noise-Prüfung: {'TREFFER' if is_noise_tok else 'clean'}")
        checks.append(f"Isolierte MAC ohne Kontext: {'JA' if is_bare_mac else 'nein'}")
        checks.append(f"Eigene ESP32-C5-MAC erkannt: {'JA' if is_own_mac else 'nein'}")

        if is_noise_tok or is_bare_mac or is_own_mac:
            verdict = "LIKELY_FALSE_POSITIVE"
            confidence = 95
            rationale = (
                "Befund basiert auf Boot-/Status-Ausgabe oder der eigenen MAC-Adresse des ESP32-C5-Sensors "
                "und nicht auf einer realen Funksignatur."
            )
        elif fid == "ADV-WIDS-PINEAPPLE" and any(m.startswith(_KNOWN_PINEAPPLE_OUIS) for m in sample_macs):
            verdict = "CONFIRMED"
            confidence = 90
            rationale = "Bekannte Wi-Fi-Pineapple-OUI (00:13:37) im WIDS-Fund bestätigt."
        elif fid == "ADV-WIDS-TRACKER-AIRTAG":
            verdict = "BENIGN_CONTEXT"
            confidence = 75
            rationale = "Passive BLE-Beacon-Sichtung (AirTag/FindMy) — im belebten Umfeld meist erwartbar."
        else:
            verdict = "NEEDS_MANUAL_REVIEW"
            confidence = 65
            rationale = "Kein Boot-Rauschen erkannt — Rohlog unter hardware_sensors/ manuell gegenprüfen."
        cmd = "grep -iE 'pineapple|pwnagotchi|multissid|deauth|skimmer|airtag|flock' data/runs/<run_id>/hardware_sensors/*.log"

    # 2. DNS-Tunneling / Datenexfiltration (CDN-Allowlist + Entropie/Subdomain-Schwellen)
    elif fid == "ADV-DNS-EXFIL":
        suspects = (plugins.get("covert_channels") or {}).get("dns_exfil_suspects") or []
        match = next((d for d in suspects if str(d.get("base_domain") or "").lower() == target.lower()), {})
        avg_ent = float(match.get("avg_entropy") or 0.0)
        uniq_sub = int(match.get("unique_subdomains") or 0)
        decoded_stream = match.get("decoded_stream")
        is_cdn = _domain_is_benign_cdn(target)
        checks.append(f"Benign-CDN-Abgleich ({target}): {'TREFFER' if is_cdn else 'unbekannt'}")
        checks.append(f"Subdomains={uniq_sub}, avg_entropy={avg_ent:.2f}, decoded_stream={'JA' if decoded_stream else 'nein'}")

        sample_subs = [str(x) for x in (match.get("sample_subdomains") or [])]
        max_lbl_len = max((len(lbl) for s in sample_subs for lbl in s.split(".")), default=0)
        if is_cdn and not decoded_stream and avg_ent < 3.6:
            verdict = "LIKELY_FALSE_POSITIVE"
            confidence = 94
            rationale = (
                f"`{target}` ist eine bekannte CDN-/Cloud-/Update-Domain mit moderater Entropie ({avg_ent:.2f} < 3,6) "
                f"und nur {uniq_sub} Subdomain(s) — kein belastbarer Tunnel-Beleg."
            )
        elif decoded_stream or (uniq_sub >= 15 and avg_ent >= 3.8):
            verdict = "CONFIRMED"
            confidence = 88
            rationale = (
                f"Hohe Entropie ({avg_ent:.2f}) bzw. dekodierbarer Nutzstrom über {uniq_sub} Subdomains "
                f"spricht stark für DNS-Tunneling."
            )
        elif not decoded_stream and uniq_sub <= 3 and avg_ent < 3.0 and max_lbl_len < 32:
            verdict = "LIKELY_FALSE_POSITIVE"
            confidence = 90
            rationale = (
                f"Nur {uniq_sub} Subdomain(s) mit niedriger Entropie ({avg_ent:.2f} < 3,0) und normaler "
                f"Einzel-Label-Länge ({max_lbl_len} < 32) — typisches Cloud-/API-Muster statt DNS-Tunneling."
            )
        else:
            verdict = "NEEDS_MANUAL_REVIEW"
            confidence = 60
            rationale = f"Ungewöhnliche Domain `{target}`, aber Schwellenwerte nicht eindeutig überschritten."
        cmd = f"tshark -r {pcap_path} -Y 'dns.qry.name contains \"{target}\"' -T fields -e ip.src -e dns.qry.name | sort -u | head -n 30"

    # 3. Fehlende Client-Isolation (DNS-Server vs. echte Peer-Clients trennen!)
    elif fid == "ADV-NO-CLIENT-ISOLATION":
        iso = ctf_active.get("client_isolation") or {}
        dns_ips = {str(x) for x in (dhcp.get("dns_servers") or [])}
        gw_ips = {str(x) for x in (dhcp.get("gateways") or [])}
        reachable = [
            str(n.get("ip"))
            for n in (iso.get("neighbors_tested") or [])
            if isinstance(n, dict) and n.get("icmp_reachable")
        ]
        peer_only = [ip for ip in reachable if ip not in dns_ips and ip not in gw_ips]
        checks.append(f"Erreichbare Hosts gesamt={len(reachable)} ({', '.join(reachable) or '–'})")
        checks.append(f"Davon DNS/GW={len(reachable) - len(peer_only)}, echte Peer-Clients={len(peer_only)}")

        if len(peer_only) >= 1:
            verdict = "CONFIRMED"
            confidence = 92
            rationale = (
                f"{len(peer_only)} echte Nachbar-Client(s) ({', '.join(peer_only[:4])}) direkt per ICMP erreichbar "
                f"— fehlende AP-/Client-Isolation ist real belegt."
            )
        elif reachable:
            verdict = "LIKELY_FALSE_POSITIVE"
            confidence = 82
            rationale = "Nur DNS-/Gateway-IPs antworteten per ICMP — kein direkter Client-zu-Client-Nachweis."
        cmd = f"ping -c 2 -W 1 {peer_only[0]}" if peer_only else f"tshark -r {pcap_path} -Y 'icmp' -c 20"

    # 4. IPv6 EUI-64 (gegen tatsächliche Ethernet-MAC abgleichen)
    elif fid == "ADV-IPV6-EUI64":
        v6_hosts = (plugins.get("ipv6_recon") or {}).get("hosts") or []
        eui_hosts = [h for h in v6_hosts if isinstance(h, dict) and h.get("eui64_decoded_mac")]
        exact_matches = [
            h for h in eui_hosts
            if str(h.get("eth_mac") or "").lower() == str(h.get("eui64_decoded_mac") or "").lower()
        ]
        checks.append(f"EUI-64-Hosts={len(eui_hosts)}, exakte MAC-Matches={len(exact_matches)}")
        if exact_matches:
            verdict = "CONFIRMED"
            confidence = 95
            rationale = (
                f"{len(exact_matches)}/{len(eui_hosts)} IPv6-Adressen kodieren die exakt beobachtete L2-MAC "
                f"(RFC 8981 Privacy Extensions nicht aktiv)."
            )
        elif eui_hosts:
            verdict = "NEEDS_MANUAL_REVIEW"
            confidence = 70
            rationale = f"{len(eui_hosts)} EUI-64-Muster ohne direkten L2-MAC-Abgleich im PCAP."
        cmd = f"tshark -r {pcap_path} -Y 'ipv6.src contains \":ff:fe\"' -T fields -e eth.src -e ipv6.src | sort -u | head -n 20"

    # 5. Asymmetrisches Routing (est_hops == 0 ist lokaler Capture-Host!)
    elif fid == "ADV-ASYMMETRIC-ROUTING":
        pairs = (plugins.get("modern_fingerprints") or {}).get("asymmetric_routing") or []
        local_ip = str(dhcp.get("assigned_ip") or "")
        endpoint_artifact = [
            p for p in pairs
            if int(p.get("est_hops_a_to_b") or 0) == 0
            or int(p.get("est_hops_b_to_a") or 0) == 0
            or (local_ip and (p.get("host_a") == local_ip or p.get("host_b") == local_ip))
        ]
        real_asym = [p for p in pairs if p not in endpoint_artifact]
        checks.append(f"Gemeldete Paare={len(pairs)}, davon Endpoint-Capture-Artefakt(e)={len(endpoint_artifact)}")
        if pairs and len(endpoint_artifact) == len(pairs):
            verdict = "LIKELY_FALSE_POSITIVE"
            confidence = 95
            rationale = (
                "Alle gemeldeten TTL-Deltas stammen vom lokalen Capture-Host (`est_hops == 0` ausgehend vs. "
                "reale Hop-Distanz eingehend) — kein echtes asymmetrisches Routing."
            )
        elif real_asym:
            verdict = "NEEDS_MANUAL_REVIEW"
            confidence = 70
            rationale = f"{len(real_asym)} Paar(e) zeigen echte TTL-Unterschiede ohne Beteiligung des lokalen Hosts."
        cmd = f"tshark -r {pcap_path} -Y 'ip.ttl' -T fields -e ip.src -e ip.dst -e ip.ttl | sort | uniq -c | sort -rn | head -n 20"

    # 6. CTF-Flags / Multi-Stage-Decoder (nicht-druckbare XOR-Treffer in TLS/QUIC erkennen!)
    elif fid == "ADV-CTF-FLAGS":
        real_flags = (plugins.get("flag_scanner") or {}).get("matches") or []
        dec_hits = (plugins.get("decoder_chain") or {}).get("decoded_findings") or []
        printable_dec = [d for d in dec_hits if _is_printable_flag(str(d.get("decoded") or ""))]
        junk_dec = len(dec_hits) - len(printable_dec)
        checks.append(f"Flag-Scanner-Treffer={len(real_flags)}, Decoder druckbar={len(printable_dec)}, Binär-Rauschen={junk_dec}")
        if real_flags or printable_dec:
            verdict = "CONFIRMED"
            confidence = 95
            rationale = f"{len(real_flags) + len(printable_dec)} real druckbare Flag-/Indikator-Treffer bestätigt."
        elif dec_hits and junk_dec == len(dec_hits):
            verdict = "LIKELY_FALSE_POSITIVE"
            confidence = 96
            rationale = (
                f"Alle {junk_dec} Decoder-Treffer enthalten Steuerzeichen/Binär-Rauschen aus XOR-Bruteforce "
                f"auf verschlüsseltem Traffic — keine echte CTF-Flag."
            )
        cmd = f"tshark -r {pcap_path} -Y 'tcp.payload or udp.payload' -c 20"

    # 7. ICMP Covert / großer Payload
    elif fid in ("ADV-ICMP-COVERT", "RULE-NET-ICMP-LARGE-PAYLOAD"):
        dns_ips = {str(x) for x in (dhcp.get("dns_servers") or [])}
        local_ip = str(dhcp.get("assigned_ip") or "")
        if local_ip and local_ip in target and any(d in target for d in dns_ips):
            verdict = "NEEDS_MANUAL_REVIEW"
            confidence = 65
            rationale = "Großer ICMP-Payload zwischen eigenem Host und DNS-Server — häufig PMTU/Diagnose-Ping."
        else:
            verdict = "NEEDS_MANUAL_REVIEW"
            confidence = 75
            rationale = "Payload-Größe und Entropie der ICMP-Pakete in Wireshark prüfen."
        cmd = f"tshark -r {pcap_path} -Y 'icmp && data.len > 64' -T fields -e frame.number -e ip.src -e ip.dst -e data.len"

    # 8. ARP-Konflikt / Gateway-Wechsel (VRRP/HSRP/GLBP prüfen)
    elif fid in ("ADV-ARP-CONFLICT", "ADV-MITM-GATEWAY-CHANGE"):
        sample_macs = {m.lower() for m in _MAC_ANY_RE.findall(ev)}
        is_fhrp = any(m.startswith(_VRRP_HSRP_PREFIXES) for m in sample_macs)
        checks.append(f"FHRP/VRRP/HSRP-MAC erkannt: {'JA' if is_fhrp else 'nein'}")
        if is_fhrp:
            verdict = "BENIGN_CONTEXT"
            confidence = 85
            rationale = "MAC-Präfix entspricht einem Redundanz-Protokoll (VRRP/HSRP/GLBP)."
        else:
            verdict = "NEEDS_MANUAL_REVIEW"
            confidence = 82
            rationale = "Echter L2-/Gateway-MAC-Wechsel — gegen Switch-CAM-Tabelle und DAI-Logs abgleichen."
        cmd = f"tshark -r {pcap_path} -Y 'arp.opcode == 2' -T fields -e frame.time_relative -e arp.src.proto_ipv4 -e arp.src.hw_mac | sort -u"

    # 9. TLS / SSH / Krypto / Cloud / AXFR / Cleartext / SMB
    elif fid in ("ADV-WEAK-TLS", "ADV-MITM-TLS-CHANGE", "ADV-TLS-SELFSIGNED", "ADV-TLS-EXPIRING", "ADV-MITM-TLS-DUP-CERT"):
        verdict = "CONFIRMED" if fid == "ADV-WEAK-TLS" else "NEEDS_MANUAL_REVIEW"
        confidence = 92 if fid == "ADV-WEAK-TLS" else 80
        rationale = "Direkt durch TLS-Handshake/Zertifikatsprüfung belegt; Zertifikatskette out-of-band verifizieren."
        hp = target if ":" in target else f"{target}:443"
        cmd = f"openssl s_client -connect {hp} -servername {hp.split(':')[0]} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256"

    elif fid == "ADV-SSH-WEAK-ALG":
        verdict = "CONFIRMED"
        confidence = 92
        rationale = "Legacy-SSH-Algorithmen direkt im SSH-Banner/KEXINIT-Austausch bestätigt."
        cmd = f"ssh -o BatchMode=yes -o ConnectTimeout=3 -v {target.split(':')[0]} 2>&1 | grep -iE 'kex|cipher|mac'"

    elif fid in ("ADV-CLEARTEXT-CREDS", "ADV-SMB-SIGNING-OFF", "ADV-OPEN-CLOUD-API", "ADV-DNS-AXFR"):
        verdict = "CONFIRMED"
        confidence = 90
        rationale = "Direkt durch Passiv-PCAP bzw. Read-Only-Service-Antwort nachgewiesen — vorrangig beheben."
        if fid == "ADV-DNS-AXFR":
            cmd = f"dig @{target} axfr"
        elif fid == "ADV-OPEN-CLOUD-API":
            cmd = f"curl -skI https://{target}/"
        else:
            cmd = f"tshark -r {pcap_path} -Y 'smb2 || ftp || telnet || http.authorization || ldap' -c 20"

    # 10. Informational / RF-Cluster / Sub-GHz Static
    elif fid in ("ADV-RF-AP-CLUSTERS", "ADV-RF-SUBGHZ-STATIC"):
        verdict = "BENIGN_CONTEXT" if fid == "ADV-RF-AP-CLUSTERS" else "CONFIRMED"
        confidence = 90
        rationale = (
            "Informative Radio-Cluster-Aggregation aus BSSID-Basis-MACs."
            if fid == "ADV-RF-AP-CLUSTERS"
            else "Statische Fixed-Code Sub-GHz-Protokolle direkt aus den importierten `.sub`-Metadaten abgeleitet."
        )
        cmd = "dlm-network query --mac <bssid>" if fid == "ADV-RF-AP-CLUSTERS" else "grep -i 'Protocol:' <flipper_sd>/subghz/*.sub"

    # 11. Evil-Twin / Encryption-Downgrade / Baseline-Rogue
    elif fid in ("ADV-WIDS-EVIL-TWIN", "ADV-WIDS-ENC-DOWNGRADE", "ADV-WIDS-BASELINE-ROGUE"):
        if fid == "ADV-WIDS-EVIL-TWIN" and (not target.strip() or not any(ch.isalnum() for ch in target)):
            verdict = "LIKELY_FALSE_POSITIVE"
            confidence = 96
            rationale = (
                f"Ziel-SSID `{target}` enthält keine alphanumerischen Zeichen (typ. Parser-Artefakt bzw. "
                f"Aggregation mehrerer versteckter APs) — kein realer Evil-Twin-Nachweis."
            )
        else:
            verdict = "NEEDS_MANUAL_REVIEW"
            confidence = 85
            rationale = "Mehrfach-OUI-, Verschlüsselungs- oder Baseline-Abweichung erkannt — gegen Controller-Inventar prüfen."
        cmd = "dlm-network diff <baseline_run_dir> <current_run_dir>"

    return {
        "finding_id": fid,
        "severity": sev,
        "category": str(finding.get("category") or ""),
        "target": target,
        "title": str(finding.get("title") or ""),
        "verdict": verdict,
        "confidence_pct": confidence,
        "rationale": rationale,
        "evidence_checks": checks,
        "verification_cmd": cmd,
    }


def validate_all_findings(summary: dict[str, Any]) -> dict[str, Any]:
    """Validiert alle Findings aus `summary['recon_advisor']['findings']` und berechnet bereinigten Risk-Score."""
    findings = (summary.get("recon_advisor") or {}).get("findings") or []
    results = [_validate_single(f, summary) for f in findings]

    counts = {
        "CONFIRMED": sum(1 for r in results if r["verdict"] == "CONFIRMED"),
        "LIKELY_FALSE_POSITIVE": sum(1 for r in results if r["verdict"] == "LIKELY_FALSE_POSITIVE"),
        "NEEDS_MANUAL_REVIEW": sum(1 for r in results if r["verdict"] == "NEEDS_MANUAL_REVIEW"),
        "BENIGN_CONTEXT": sum(1 for r in results if r["verdict"] == "BENIGN_CONTEXT"),
    }

    adj_raw = sum(
        _SEVERITY_WEIGHTS.get(r["severity"], 0)
        for r in results
        if r["verdict"] not in ("LIKELY_FALSE_POSITIVE", "BENIGN_CONTEXT")
    )
    adj_score = min(100, adj_raw)
    adj_high = sum(
        1
        for r in results
        if r["severity"] == "HIGH" and r["verdict"] not in ("LIKELY_FALSE_POSITIVE", "BENIGN_CONTEXT")
    )
    adj_med = sum(
        1
        for r in results
        if r["severity"] == "MEDIUM" and r["verdict"] not in ("LIKELY_FALSE_POSITIVE", "BENIGN_CONTEXT")
    )
    if adj_score >= 60 or adj_high >= 2:
        adj_level = "CRITICAL"
    elif adj_score >= 25 or adj_high >= 1:
        adj_level = "HIGH"
    elif adj_score >= 12 or adj_med >= 1:
        adj_level = "MEDIUM"
    elif adj_score > 0:
        adj_level = "LOW"
    else:
        adj_level = "INFO"

    return {
        "total_findings": len(results),
        "counts_by_verdict": counts,
        "adjusted_risk_score": adj_score,
        "adjusted_risk_level": adj_level,
        "results": results,
    }


def validate_single_run_artifacts(
    summary: dict[str, Any],
    run_dir: Path,
    report_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Einmalige autonome Produktiv-Validierung eines abgeschlossenen Einzellaufs.

    Prüft nach Report-Erstellung:
    - Vorhandensein & Nicht-Leersein aller erzeugten Report-Dateien (`md`, `html`, `interactive`, ggf. `pdf`)
    - Vollständige SHA-256-Integrität des Chain-of-Custody-Manifests (`exports/forensic_manifest_sha256.json`)
    - Zusammenfassung der Finding-Investigation (`CONFIRMED`, `LIKELY_FALSE_POSITIVE`, `NEEDS_MANUAL_REVIEW`)
    """
    import hashlib
    import json
    from datetime import datetime, timezone
    from dlm_network.utils import local_now_iso as _local_now_iso
    from pathlib import Path as _Path

    rdir = _Path(run_dir)
    refs = dict(report_files or {})
    if not refs:
        raw_refs = summary.get("raw_references") or {}
        for k in ("markdown_report", "html_report", "interactive_html_report", "pdf_report"):
            if raw_refs.get(k):
                refs[k] = str(raw_refs[k])

    checked = 0
    missing: list[str] = []
    for key in ("markdown_report", "html_report", "interactive_html_report", "pdf_report"):
        if key not in refs:
            continue
        p = _Path(refs[key])
        checked += 1
        if not p.is_file() or p.stat().st_size == 0:
            missing.append(key)

    manifest_path = rdir / "exports" / "forensic_manifest_sha256.json"
    manifest_verified = 0
    manifest_failed = 0
    manifest_errors: list[str] = []
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8")).get("files", {})
            for rel, meta in manifest.items():
                fp = rdir / rel
                if not fp.is_file():
                    manifest_failed += 1
                    manifest_errors.append(f"missing:{rel}")
                    continue
                h = hashlib.sha256()
                with fp.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        h.update(chunk)
                if h.hexdigest() == meta.get("sha256"):
                    manifest_verified += 1
                else:
                    manifest_failed += 1
                    manifest_errors.append(f"sha256_mismatch:{rel}")
        except Exception as exc:  # noqa: BLE001
            manifest_failed += 1
            manifest_errors.append(f"manifest_error:{exc}")

    fval = summary.get("finding_validation") or {}
    ok = (len(missing) == 0) and (manifest_failed == 0)
    return {
        "ok": ok,
        "validated_at": _local_now_iso(),
        "reports_checked": checked,
        "reports_missing": missing,
        "manifest_present": manifest_path.is_file(),
        "manifest_verified": manifest_verified,
        "manifest_failed": manifest_failed,
        "manifest_errors": manifest_errors[:10],
        "finding_counts": fval.get("counts_by_verdict", {}),
        "adjusted_risk_level": fval.get("adjusted_risk_level"),
        "adjusted_risk_score": fval.get("adjusted_risk_score"),
    }
