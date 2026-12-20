"""Defensive Evil-Twin-, Rogue-AP- & Passive MITM-Erkennung (`src/dlm_network/wids_mitm_detect.py`).

Ausschließlich **passive, analytische & defensive** Auswertung bereits erfasster Inventare, PCAP-Plugins,
Hardware-Sensordaten (ESP32 Marauder / Flipper Zero) und optionaler Baselines:
- Kein Senden, kein AP-Cloning / Evil-Twin-Aufbau, kein aktives MITM, kein Deauth, kein Spoofing.

Erkennungsmodule:
1. **Evil-Twin- / Rogue-AP-Erkennung (`detect_evil_twin_and_rogue_aps`)**:
   - Multi-BSSID- & Multi-OUI-Konflikte je SSID (heterogene Hersteller-Präfixe auf derselben SSID)
   - Verschlüsselungs-Downgrades (z. B. WPA3/WPA2 vs. OPEN/WEP/WPA unter derselben SSID)
   - Kanal-/Band-Anomalien & Abweichungen gegen eine optionale Baseline (unbekannte BSSID, OUI-Wechsel, Downgrade)
   - Korrelation mit eingehenden Deauth-/Disassoc-Alerts (`sniffdeauth`) als klassisches Evil-Twin-Warnsignal
2. **Passive MITM-Indikatoren (`detect_passive_mitm_indicators`)**:
   - ARP-Spoofing- / MAC-Konflikt-Alerts (mit erhöhter Schwere bei Gateway-IP-Beteiligung)
   - Verdächtige Gateway-Änderungen (Baseline-Abweichung & mehrere DHCP-Server / Rogue-DHCP)
   - Unerwartete TLS-Zertifikatswechsel (SHA-256-Fingerprint-Abweichung gegen Baseline) & Duplikat-Zertifikate
   - IPv6 Rogue-RA-Korrelation mit Layer-2- / Gateway-Konflikten
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Optional

_ENC_RANK: dict[str, int] = {
    "OPEN": 0,
    "NONE": 0,
    "WEP": 1,
    "WPA": 2,
    "WPA1": 2,
    "WPA2": 3,
    "WPA2/WPA3": 4,
    "WPA3": 5,
    "SAE": 5,
}


def _norm_mac(val: Any) -> str:
    raw = str(val or "").strip().lower().replace("-", ":")
    return raw if len(raw) >= 11 and ":" in raw else ""


def _oui(mac: str) -> str:
    parts = mac.split(":")
    return ":".join(parts[:3]) if len(parts) >= 3 else ""


def _norm_enc(val: Any) -> str:
    txt = str(val or "").strip().upper()
    if not txt or txt in ("UNKNOWN", "?"):
        return ""
    if "WPA3" in txt or "SAE" in txt:
        return "WPA2/WPA3" if "WPA2" in txt else "WPA3"
    if "WPA2" in txt or "RSN" in txt:
        return "WPA2"
    if "WPA" in txt:
        return "WPA"
    if "WEP" in txt:
        return "WEP"
    if "OPEN" in txt or "NONE" in txt or "UNENCRYPTED" in txt:
        return "OPEN"
    return txt


def _enc_strength(enc: str) -> int:
    if not enc:
        return -1
    return _ENC_RANK.get(enc, 3)


def _extract_ap_records(summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Aggregiert alle passiv erfassten AP-Beobachtungen aus `summary` (dedupliziert nach BSSID)."""
    by_bssid: dict[str, dict[str, Any]] = {}

    def _merge(rec: dict[str, Any]) -> None:
        bssid = _norm_mac(rec.get("bssid") or rec.get("mac"))
        if not bssid:
            return
        ssid = str(rec.get("ssid") or rec.get("essid") or "").strip()
        if (
            ssid.lower() in ("<hidden>", "hidden", "(hidden)", "(versteckt)", "<unknown>", "unknown", "")
            or not any(ch.isalnum() for ch in ssid)
        ):
            ssid = ""
        enc = _norm_enc(rec.get("encryption") or rec.get("security") or rec.get("auth") or rec.get("crypto"))
        ch_raw = rec.get("channel")
        channel = str(ch_raw).strip() if ch_raw not in (None, "", "?") else ""
        rssi_raw = rec.get("rssi")
        try:
            rssi = int(rssi_raw) if rssi_raw is not None and str(rssi_raw).strip() != "" else None
        except (TypeError, ValueError):
            rssi = None
        source = str(rec.get("source") or "passive")
        beacon_anom = bool(rec.get("beacon_anomaly"))

        existing = by_bssid.get(bssid)
        if existing is None:
            by_bssid[bssid] = {
                "bssid": bssid,
                "oui": _oui(bssid),
                "ssid": ssid,
                "encryption": enc,
                "channel": channel,
                "rssi": rssi,
                "sources": {source},
                "beacon_anomaly": beacon_anom,
            }
        else:
            if not existing["ssid"] and ssid:
                existing["ssid"] = ssid
            if not existing["encryption"] and enc:
                existing["encryption"] = enc
            if not existing["channel"] and channel:
                existing["channel"] = channel
            if rssi is not None and (existing["rssi"] is None or rssi > existing["rssi"]):
                existing["rssi"] = rssi
            existing["sources"].add(source)
            existing["beacon_anomaly"] = existing["beacon_anomaly"] or beacon_anom

    passive = summary.get("passive_capture", {}) or {}
    hw_mr = (passive.get("hardware_sensors", {}) or {}).get("esp32_marauder", {}) or {}
    for ap in (hw_mr.get("access_points") or hw_mr.get("aps") or []):
        if isinstance(ap, dict):
            _merge({**ap, "source": "esp32_marauder"})

    wifi_inv = summary.get("wifi_scan_inventory", {}) or {}
    for ap in wifi_inv.get("access_points", []) or []:
        if isinstance(ap, dict):
            _merge({**ap, "source": "wifi_scan"})

    for ap in (passive.get("wifi_aps", []) or []):
        if isinstance(ap, dict):
            _merge({**ap, "source": "passive_capture"})

    plugins = passive.get("ctf_plugins", {}) or {}
    wl2 = plugins.get("wireless_l2", {}) or {}
    for ap in wl2.get("access_points", []) or []:
        if isinstance(ap, dict):
            _merge({**ap, "source": "wireless_l2"})

    records: list[dict[str, Any]] = []
    for item in sorted(by_bssid.values(), key=lambda x: (x["ssid"].lower(), x["bssid"])):
        records.append(
            {
                "bssid": item["bssid"],
                "oui": item["oui"],
                "ssid": item["ssid"],
                "encryption": item["encryption"],
                "channel": item["channel"],
                "rssi": item["rssi"],
                "sources": sorted(item["sources"]),
                "beacon_anomaly": item["beacon_anomaly"],
            }
        )
    return records


def _extract_gateway_info(summary: dict[str, Any]) -> dict[str, Any]:
    net = summary.get("network_state", {}) or {}
    dhcp = summary.get("dhcp", {}) or {}
    gw_ip = str(net.get("gateway_ip") or net.get("default_gateway") or dhcp.get("router") or "").strip()
    if not gw_ip:
        gws = dhcp.get("gateways") or []
        if isinstance(gws, list) and gws:
            gw_ip = str(gws[0] or "").strip()
    gw_mac = _norm_mac(net.get("gateway_mac") or dhcp.get("router_mac"))
    if gw_ip and not gw_mac:
        for asset in summary.get("correlated_assets") or []:
            if isinstance(asset, dict) and str(asset.get("ip") or "").strip() == gw_ip:
                macs = asset.get("macs") or []
                if isinstance(macs, list) and macs:
                    gw_mac = _norm_mac(macs[0])
                    if gw_mac:
                        break
    if gw_ip and not gw_mac:
        for ae in (summary.get("passive_capture") or {}).get("arp_entries") or []:
            if isinstance(ae, dict) and str(ae.get("ip") or "").strip() == gw_ip:
                gw_mac = _norm_mac(ae.get("mac"))
                if gw_mac:
                    break
    dhcp_servers: set[str] = set()
    for srv in dhcp.get("servers", []) or []:
        s = str(srv).strip()
        if s:
            dhcp_servers.add(s)
    for key in ("server_ip", "dhcp_server_id"):
        if dhcp.get(key):
            dhcp_servers.add(str(dhcp[key]).strip())
    return {
        "gateway_ip": gw_ip,
        "gateway_mac": gw_mac,
        "dhcp_servers": sorted(dhcp_servers),
    }


def _extract_tls_certs(summary: dict[str, Any]) -> list[dict[str, Any]]:
    certs: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def _add(host: Any, port: Any, fp: Any, cn: Any = "", issuer: Any = "", self_signed: bool = False) -> None:
        h = str(host or "").strip()
        try:
            p = int(port or 443)
        except (TypeError, ValueError):
            p = 443
        norm_fp = str(fp or "").strip().lower().replace(":", "")
        if not h or not norm_fp:
            return
        key = (h, p, norm_fp)
        if key in seen:
            return
        seen.add(key)
        certs.append(
            {
                "host": h,
                "port": p,
                "sha256_fingerprint": norm_fp,
                "common_name": str(cn or "").strip(),
                "issuer": str(issuer or "").strip(),
                "self_signed": bool(self_signed),
            }
        )

    probes = summary.get("metadata_probe", {}) or {}
    tls_p = probes.get("tls_probe", {}) or {}
    if tls_p.get("inspected"):
        _add(
            tls_p.get("host"),
            tls_p.get("port", 443),
            tls_p.get("sha256_fingerprint"),
            tls_p.get("common_name"),
            tls_p.get("issuer"),
            bool(tls_p.get("self_signed")),
        )

    for aud in (probes.get("extra_tls_certs") or []):
        if isinstance(aud, dict):
            _add(
                aud.get("host") or aud.get("ip"),
                aud.get("port", 443),
                aud.get("sha256_fingerprint") or aud.get("fingerprint"),
                aud.get("common_name") or aud.get("subject_cn"),
                aud.get("issuer"),
                bool(aud.get("self_signed")),
            )

    for aud in (probes.get("ctf_active", {}) or {}).get("tls_audits", []) or []:
        if isinstance(aud, dict):
            _add(
                aud.get("host") or aud.get("ip"),
                aud.get("port", 443),
                aud.get("sha256_fingerprint") or aud.get("fingerprint"),
                aud.get("common_name") or aud.get("subject_cn"),
                aud.get("issuer"),
                bool(aud.get("self_signed")),
            )
    return certs


def detect_evil_twin_and_rogue_aps(
    summary: dict[str, Any],
    baseline: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Erkennt potenzielle Evil-Twin-/Rogue-AP-Indikatoren rein passiv anhand von AP-Metadaten & Baseline."""
    current_aps = _extract_ap_records(summary)
    base_aps = _extract_ap_records(baseline) if baseline else []

    by_ssid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ap in current_aps:
        if ap["ssid"]:
            by_ssid[ap["ssid"]].append(ap)

    base_by_ssid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ap in base_aps:
        if ap["ssid"]:
            base_by_ssid[ap["ssid"]].append(ap)

    passive = summary.get("passive_capture", {}) or {}
    hw_mr = (passive.get("hardware_sensors", {}) or {}).get("esp32_marauder", {}) or {}
    deauth_count = int(hw_mr.get("deauth_alert_count", 0) or 0)
    wl2 = (passive.get("ctf_plugins", {}) or {}).get("wireless_l2", {}) or {}
    deauth_l2 = int(wl2.get("deauth_count", 0) or 0)
    total_deauth = deauth_count + deauth_l2

    evil_twin_candidates: list[dict[str, Any]] = []
    encryption_downgrades: list[dict[str, Any]] = []
    baseline_deviations: list[dict[str, Any]] = []
    beacon_correlations: list[dict[str, Any]] = []

    for ssid, aps in sorted(by_ssid.items()):
        if len(aps) >= 2:
            ouis = sorted({a["oui"] for a in aps if a["oui"]})
            channels = sorted({a["channel"] for a in aps if a["channel"]})
            encs = sorted({a["encryption"] for a in aps if a["encryption"]})
            strengths = [_enc_strength(e) for e in encs if _enc_strength(e) >= 0]
            has_downgrade = len(strengths) >= 2 and (max(strengths) - min(strengths) >= 2 or min(strengths) <= 1)
            has_beacon_anom = any(a["beacon_anomaly"] for a in aps)

            if len(ouis) >= 2 or has_downgrade or has_beacon_anom:
                reasons: list[str] = []
                if len(ouis) >= 2:
                    reasons.append(f"{len(ouis)} unterschiedliche OUIs ({', '.join(ouis[:4])})")
                if has_downgrade:
                    reasons.append(f"Verschlüsselungs-Diskrepanz ({', '.join(encs)})")
                if len(channels) >= 2:
                    reasons.append(f"Mehrere Kanäle ({', '.join(channels[:6])})")
                if has_beacon_anom:
                    reasons.append("Beacon-Anomalie erkannt")
                if total_deauth > 0:
                    reasons.append(f"Korreliert mit {total_deauth} Deauth-Frame(s)")

                sev = "HIGH" if (has_downgrade or total_deauth > 0 or (len(ouis) >= 2 and has_beacon_anom)) else "MEDIUM"
                evil_twin_candidates.append(
                    {
                        "ssid": ssid,
                        "severity": sev,
                        "bssid_count": len(aps),
                        "bssids": [a["bssid"] for a in aps],
                        "ouis": ouis,
                        "channels": channels,
                        "encryptions": encs,
                        "reasons": reasons,
                        "deauth_correlated": total_deauth > 0,
                    }
                )
                if has_downgrade:
                    encryption_downgrades.append(
                        {
                            "ssid": ssid,
                            "severity": "HIGH",
                            "encryptions": encs,
                            "bssids": [a["bssid"] for a in aps],
                            "detail": f"SSID '{ssid}' wird gleichzeitig mit {', '.join(encs)} ausgestrahlt",
                        }
                    )
                if total_deauth > 0:
                    beacon_correlations.append(
                        {
                            "ssid": ssid,
                            "deauth_frames": total_deauth,
                            "bssid_count": len(aps),
                            "detail": f"Deauth-Aktivität ({total_deauth}) gleichzeitig mit Multi-OUI/Anomalie-SSID '{ssid}'",
                        }
                    )

        # Baseline-Abgleich gegen bekannte APs
        if ssid in base_by_ssid:
            known_bssids = {a["bssid"] for a in base_by_ssid[ssid]}
            known_ouis = {a["oui"] for a in base_by_ssid[ssid] if a["oui"]}
            known_strengths = [_enc_strength(a["encryption"]) for a in base_by_ssid[ssid] if _enc_strength(a["encryption"]) >= 0]
            base_max_str = max(known_strengths) if known_strengths else -1
            for ap in aps:
                if ap["bssid"] not in known_bssids:
                    cur_str = _enc_strength(ap["encryption"])
                    oui_changed = bool(ap["oui"] and known_ouis and ap["oui"] not in known_ouis)
                    enc_drop = bool(base_max_str >= 2 and 0 <= cur_str < base_max_str)
                    if oui_changed or enc_drop:
                        baseline_deviations.append(
                            {
                                "ssid": ssid,
                                "bssid": ap["bssid"],
                                "oui": ap["oui"],
                                "channel": ap["channel"],
                                "encryption": ap["encryption"],
                                "oui_changed": oui_changed,
                                "encryption_downgraded": enc_drop,
                                "severity": "HIGH",
                                "detail": (
                                    f"Neue BSSID {ap['bssid']} für bekannte SSID '{ssid}'"
                                    + (" (fremde OUI)" if oui_changed else "")
                                    + (f" (Downgrade: {ap['encryption']})" if enc_drop else "")
                                ),
                            }
                        )

    return {
        "observed_ap_count": len(current_aps),
        "baseline_ap_count": len(base_aps),
        "evil_twin_candidates": evil_twin_candidates,
        "encryption_downgrades": encryption_downgrades,
        "baseline_ap_deviations": baseline_deviations,
        "beacon_deauth_correlations": beacon_correlations,
    }


def detect_passive_mitm_indicators(
    summary: dict[str, Any],
    baseline: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Erkennt passive MITM-Indikatoren (ARP-Konflikte, Gateway-Wechsel, TLS-Zertifikatswechsel, Rogue-RA)."""
    passive = summary.get("passive_capture", {}) or {}
    plugins = passive.get("ctf_plugins", {}) or {}

    cur_gw = _extract_gateway_info(summary)
    base_gw = _extract_gateway_info(baseline) if baseline else {"gateway_ip": "", "gateway_mac": "", "dhcp_servers": []}

    arp_alerts: list[dict[str, Any]] = []
    for arp in (plugins.get("anomalies", {}) or {}).get("arp_conflicts", []) or []:
        ip = str(arp.get("ip") or "")
        macs = [str(m) for m in (arp.get("macs") or [])]
        is_gw = bool(cur_gw["gateway_ip"] and ip == cur_gw["gateway_ip"])
        arp_alerts.append(
            {
                "ip": ip,
                "macs": macs,
                "mac_count": int(arp.get("mac_count") or len(macs)),
                "involves_gateway": is_gw,
                "severity": "HIGH",
                "detail": f"ARP-MAC-Konflikt für {ip}{' (DEFAULT GATEWAY!)' if is_gw else ''}: {', '.join(macs)}",
            }
        )

    gateway_anomalies: list[dict[str, Any]] = []
    if cur_gw["gateway_ip"] and base_gw["gateway_ip"] and cur_gw["gateway_ip"] == base_gw["gateway_ip"]:
        if cur_gw["gateway_mac"] and base_gw["gateway_mac"] and cur_gw["gateway_mac"] != base_gw["gateway_mac"]:
            gateway_anomalies.append(
                {
                    "kind": "gateway-mac-change",
                    "severity": "HIGH",
                    "gateway_ip": cur_gw["gateway_ip"],
                    "previous_mac": base_gw["gateway_mac"],
                    "current_mac": cur_gw["gateway_mac"],
                    "detail": (
                        f"Gateway-MAC für {cur_gw['gateway_ip']} geändert: "
                        f"{base_gw['gateway_mac']} -> {cur_gw['gateway_mac']}"
                    ),
                }
            )
    if cur_gw["gateway_ip"] and base_gw["gateway_ip"] and cur_gw["gateway_ip"] != base_gw["gateway_ip"]:
        gateway_anomalies.append(
            {
                "kind": "gateway-ip-change",
                "severity": "MEDIUM",
                "previous_ip": base_gw["gateway_ip"],
                "current_ip": cur_gw["gateway_ip"],
                "detail": f"Default-Gateway-IP geändert: {base_gw['gateway_ip']} -> {cur_gw['gateway_ip']}",
            }
        )
    if len(cur_gw["dhcp_servers"]) >= 2:
        gateway_anomalies.append(
            {
                "kind": "multiple-dhcp-servers",
                "severity": "HIGH",
                "servers": cur_gw["dhcp_servers"],
                "detail": f"Mehrere DHCP-Server im Segment erkannt: {', '.join(cur_gw['dhcp_servers'])}",
            }
        )

    # TLS-Zertifikatswechsel gegen Baseline & Duplikat-Zertifikate über verschiedene Hosts
    cur_certs = _extract_tls_certs(summary)
    base_certs = _extract_tls_certs(baseline) if baseline else []
    base_cert_map = {(c["host"], c["port"]): c for c in base_certs}

    tls_changes: list[dict[str, Any]] = []
    for c in cur_certs:
        key = (c["host"], c["port"])
        prev = base_cert_map.get(key)
        if prev and prev["sha256_fingerprint"] != c["sha256_fingerprint"]:
            tls_changes.append(
                {
                    "kind": "fingerprint-change",
                    "severity": "HIGH",
                    "host": c["host"],
                    "port": c["port"],
                    "previous_sha256": prev["sha256_fingerprint"],
                    "current_sha256": c["sha256_fingerprint"],
                    "self_signed": c["self_signed"],
                    "detail": (
                        f"Unerwarteter TLS-Zertifikatswechsel auf {c['host']}:{c['port']} "
                        f"({prev['sha256_fingerprint'][:12]}… -> {c['sha256_fingerprint'][:12]}…)"
                    ),
                }
            )

    fp_hosts: dict[str, set[str]] = defaultdict(set)
    for c in cur_certs:
        fp_hosts[c["sha256_fingerprint"]].add(f"{c['host']}:{c['port']}")
    tls_duplicates: list[dict[str, Any]] = []
    for fp, hosts in sorted(fp_hosts.items()):
        unique_ips = {h.rsplit(":", 1)[0] for h in hosts}
        if len(unique_ips) >= 2:
            tls_duplicates.append(
                {
                    "kind": "duplicate-cert-across-hosts",
                    "severity": "MEDIUM",
                    "sha256_fingerprint": fp,
                    "endpoints": sorted(hosts),
                    "detail": f"Identischer TLS-Fingerprint ({fp[:12]}…) auf {len(unique_ips)} unterschiedlichen Hosts",
                }
            )

    rogue_ra = bool((plugins.get("ipv6_recon", {}) or {}).get("rogue_ra_suspect"))
    ipv6_ra_senders = (plugins.get("ipv6_recon", {}) or {}).get("ra_senders", []) or []

    return {
        "arp_spoofing_alerts": arp_alerts,
        "gateway_anomalies": gateway_anomalies,
        "tls_cert_changes": tls_changes,
        "tls_duplicate_certs": tls_duplicates,
        "ipv6_rogue_ra_alert": rogue_ra,
        "ipv6_ra_senders": len(ipv6_ra_senders),
    }


def run_defensive_wids_mitm_analysis(
    summary: dict[str, Any],
    baseline: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Führt alle passiven Evil-Twin-, Rogue-AP- & MITM-Erkennungen zusammen und liefert einen kompakten Report-Block."""
    et = detect_evil_twin_and_rogue_aps(summary, baseline=baseline)
    mitm = detect_passive_mitm_indicators(summary, baseline=baseline)

    total_alerts = (
        len(et["evil_twin_candidates"])
        + len(et["baseline_ap_deviations"])
        + len(mitm["arp_spoofing_alerts"])
        + len(mitm["gateway_anomalies"])
        + len(mitm["tls_cert_changes"])
        + len(mitm["tls_duplicate_certs"])
        + (1 if mitm["ipv6_rogue_ra_alert"] else 0)
    )
    high_hit = any(
        [
            any(x["severity"] == "HIGH" for x in et["evil_twin_candidates"]),
            bool(et["encryption_downgrades"]),
            bool(et["baseline_ap_deviations"]),
            bool(mitm["arp_spoofing_alerts"]),
            any(x["severity"] == "HIGH" for x in mitm["gateway_anomalies"]),
            bool(mitm["tls_cert_changes"]),
            mitm["ipv6_rogue_ra_alert"],
        ]
    )
    if high_hit:
        highest = "HIGH"
    elif total_alerts > 0:
        highest = "MEDIUM"
    else:
        highest = "INFO"

    return {
        **et,
        **mitm,
        "total_alerts": total_alerts,
        "highest_severity": highest,
        "has_evil_twin_suspect": bool(et["evil_twin_candidates"] or et["baseline_ap_deviations"]),
        "has_mitm_suspect": bool(
            mitm["arp_spoofing_alerts"]
            or mitm["gateway_anomalies"]
            or mitm["tls_cert_changes"]
            or mitm["ipv6_rogue_ra_alert"]
        ),
        "baseline_used": baseline is not None,
    }
