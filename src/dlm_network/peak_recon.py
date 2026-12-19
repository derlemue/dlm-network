"""Peak-Level Investigative Recon & Cross-Layer Korrelations-Engine (`src/dlm_network/peak_recon.py`).

Ausschließlich für autorisierte, diagnostische / rein lesende Analysen:
- Cross-Layer RF ↔ LAN Korrelation (gruppiert physische Dual-Band-AP-Einheiten anhand der Radio-Basis-MAC,
  korreliert Flipper/Marauder APs, Probe-Clients, BLE-Geräte & passive LAN/IPv6-EUI-64-Hosts)
- HTTP Tech-Stack-Fingerprinting, Cookie-Flag-Audit & CORS-Posture-Prüfung
- SSH-KEX-/Cipher-/MAC-Posture-Audit (flaggt veraltete Algorithmen)
- TLS-Zertifikats-Expiry-, Self-Signed-, Wildcard- & Key-Size-Analyse (`openssl`)
- Tiefes DNS-Intel (`TXT`/SPF/DMARC, `CAA`, `SOA`, `NS`, `MX`, `SRV`, CHAOS `version.bind`/`hostname.bind`, DoT `853/tcp`)
- Read-only SNMP MIB-II System-Inventory (`sysDescr`, `sysName`, `sysLocation`, `sysContact`, `sysUpTime`)
- Automatisierte Host-Rollen- & Angriffsflächen-Inferenz über alle Datenquellen hinweg
"""

from __future__ import annotations

import datetime
import re
import shutil
import socket
import subprocess
from typing import Any, Optional

from dlm_network.deep_recon import probe_ssh_kexinit

_WEAK_SSH_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
_WEAK_SSH_CIPHERS = {"arcfour", "arcfour128", "arcfour256", "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc"}
_WEAK_SSH_MACS = {"hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com"}
_WEAK_SSH_HOSTKEYS = {"ssh-dss", "ssh-rsa"}

_TECH_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("Nginx", re.compile(r"\bnginx\b", re.I)),
    ("Apache", re.compile(r"\bapache(?:/[\d.]+)?\b", re.I)),
    ("IIS", re.compile(r"\bmicrosoft-iis\b", re.I)),
    ("Cloudflare", re.compile(r"\bcloudflare\b|\bcf-ray\b", re.I)),
    ("Envoy", re.compile(r"\benvoy\b", re.I)),
    ("HAProxy", re.compile(r"\bhaproxy\b", re.I)),
    ("Traefik", re.compile(r"\btraefik\b", re.I)),
    ("Caddy", re.compile(r"\bcaddy\b", re.I)),
    ("Lighttpd", re.compile(r"\blighttpd\b", re.I)),
    ("PHP", re.compile(r"\bphp/[\d.]+\b|phpsessid", re.I)),
    ("ASP.NET", re.compile(r"asp\.net|aspnet", re.I)),
    ("Express/Node", re.compile(r"\bexpress\b", re.I)),
    ("Grafana", re.compile(r"\bgrafana\b", re.I)),
    ("Kibana", re.compile(r"\bkibana\b", re.I)),
    ("Jenkins", re.compile(r"\bjenkins\b|x-jenkins", re.I)),
    ("Proxmox VE", re.compile(r"\bproxmox\b|pveauthcookie", re.I)),
    ("pfSense/OPNsense", re.compile(r"\bpfsense\b|\bopnsense\b", re.I)),
    ("UniFi", re.compile(r"\bunifi\b", re.I)),
    ("Aruba", re.compile(r"\baruba\b", re.I)),
    ("Cisco", re.compile(r"\bcisco\b", re.I)),
    ("MikroTik", re.compile(r"\bmikrotik\b|routeros", re.I)),
    ("Synology DSM", re.compile(r"\bsynology\b", re.I)),
    ("QNAP QTS", re.compile(r"\bqnap\b", re.I)),
    ("Axis Camera", re.compile(r"\baxis\b", re.I)),
    ("Embedded WebServer", re.compile(r"^webserver$", re.I)),
]

_EXTENDED_SRV_PREFIXES = (
    "_ldap._tcp",
    "_kerberos._tcp",
    "_sip._tcp",
    "_sip._udp",
    "_autodiscover._tcp",
    "_caldav._tcp",
    "_carddav._tcp",
    "_xmpp-server._tcp",
)


def _ap_radio_group_key(bssid: str) -> str:
    """Normalisiert eine BSSID auf ihre physische Radio-Basis (letztes Hex-Nibble maskiert)."""
    mac = (bssid or "").strip().lower()
    if re.match(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", mac):
        return mac[:-1] + "x"
    return mac


def correlate_rf_and_lan(summary: dict[str, Any]) -> dict[str, Any]:
    """Korreliert Flipper/Marauder-RF-Funde mit passiven LAN-/IPv6-Hosts und gruppiert physische APs."""
    passive = summary.get("passive_capture", {})
    hw = passive.get("hardware_sensors", {}).get("esp32_marauder", {})
    lan_hosts = passive.get("passive_hosts", [])
    v6_hosts = passive.get("ctf_plugins", {}).get("ipv6_recon", {}).get("hosts", [])

    # 1. Physische AP-Cluster nach Radio-Basis-MAC
    ap_clusters_map: dict[str, dict[str, Any]] = {}
    for ap in hw.get("access_points", []):
        bssid = str(ap.get("bssid") or "").lower()
        if not bssid:
            continue
        gkey = _ap_radio_group_key(bssid)
        cl = ap_clusters_map.setdefault(
            gkey,
            {
                "base_mac": gkey,
                "vendor": ap.get("vendor") or "Unbekannt",
                "bssids": [],
                "ssids": set(),
                "hidden_bssids": 0,
                "bands": set(),
                "channels": set(),
                "best_rssi": None,
            },
        )
        cl["bssids"].append(bssid)
        if ap.get("hidden") or not ap.get("ssid"):
            cl["hidden_bssids"] += 1
        else:
            cl["ssids"].add(str(ap["ssid"]))
        if ap.get("band"):
            cl["bands"].add(str(ap["band"]))
        if ap.get("channel") is not None:
            cl["channels"].add(int(ap["channel"]))
        rssi = ap.get("rssi")
        if rssi is not None and (cl["best_rssi"] is None or int(rssi) > int(cl["best_rssi"])):
            cl["best_rssi"] = int(rssi)

    ap_clusters = [
        {
            "base_mac": c["base_mac"],
            "vendor": c["vendor"],
            "bssid_count": len(c["bssids"]),
            "hidden_bssids": c["hidden_bssids"],
            "ssids": sorted(c["ssids"]),
            "bands": sorted(c["bands"]),
            "channels": sorted(c["channels"]),
            "best_rssi": c["best_rssi"],
        }
        for c in ap_clusters_map.values()
    ]
    ap_clusters.sort(key=lambda x: (x["best_rssi"] if x["best_rssi"] is not None else -999), reverse=True)

    # 2. Exakte MAC- & OUI-Korrelation zwischen RF (AP/Probe/BLE) und LAN/IPv6-EUI-64
    lan_macs: dict[str, dict[str, str]] = {}
    for h in lan_hosts:
        mac = str(h.get("mac") or "").lower()
        if mac and mac not in ("–", "ff:ff:ff:ff:ff:ff"):
            lan_macs[mac] = {"ip": str(h.get("ip") or ""), "vendor": str(h.get("vendor") or "")}
    for v6 in v6_hosts:
        mac = str(v6.get("eui64_decoded_mac") or "").lower()
        if mac and mac not in lan_macs:
            lan_macs[mac] = {"ip": str(v6.get("ipv6") or ""), "vendor": str(v6.get("vendor") or "")}

    lan_ouis: dict[str, list[str]] = {}
    for mac, info in lan_macs.items():
        if len(mac) >= 8:
            lan_ouis.setdefault(mac[:8], []).append(info["ip"] or mac)

    exact_matches: list[dict[str, str]] = []
    oui_overlaps: dict[str, dict[str, Any]] = {}

    for pc in hw.get("probe_clients", []):
        cmac = str(pc.get("client_mac") or "").lower()
        if cmac in lan_macs:
            exact_matches.append(
                {
                    "mac": cmac,
                    "rf_source": "WiFi-Probe-Client",
                    "lan_ip": lan_macs[cmac]["ip"],
                    "detail": ", ".join(pc.get("requested_ssids") or []) or "<broadcast>",
                }
            )
        oui = cmac[:8]
        if oui in lan_ouis:
            ov = oui_overlaps.setdefault(oui, {"oui": oui, "vendor": pc.get("vendor") or "Unbekannt", "rf_count": 0, "lan_hosts": set()})
            ov["rf_count"] += 1
            ov["lan_hosts"].update(lan_ouis[oui])

    for b in hw.get("ble_devices", []):
        bmac = str(b.get("mac") or "").lower()
        if not bmac or bmac == "–":
            continue
        if bmac in lan_macs:
            exact_matches.append(
                {
                    "mac": bmac,
                    "rf_source": "BLE-Device",
                    "lan_ip": lan_macs[bmac]["ip"],
                    "detail": str(b.get("name") or ""),
                }
            )
        oui = bmac[:8]
        if oui in lan_ouis:
            ov = oui_overlaps.setdefault(oui, {"oui": oui, "vendor": b.get("vendor") or "Unbekannt", "rf_count": 0, "lan_hosts": set()})
            ov["rf_count"] += 1
            ov["lan_hosts"].update(lan_ouis[oui])

    for ap in hw.get("access_points", []):
        bssid = str(ap.get("bssid") or "").lower()
        oui = bssid[:8]
        if oui in lan_ouis:
            ov = oui_overlaps.setdefault(oui, {"oui": oui, "vendor": ap.get("vendor") or "Unbekannt", "rf_count": 0, "lan_hosts": set()})
            ov["rf_count"] += 1
            ov["lan_hosts"].update(lan_ouis[oui])

    # Top-Hersteller-Verteilung über alle APs
    vendor_counts: dict[str, int] = {}
    for ap in hw.get("access_points", []):
        v = str(ap.get("vendor") or "Unbekannt")
        vendor_counts[v] = vendor_counts.get(v, 0) + 1
    top_vendors = [
        {"vendor": k, "ap_count": v}
        for k, v in sorted(vendor_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    ]

    return {
        "physical_ap_count": len(ap_clusters),
        "total_bssids": len(hw.get("access_points", [])),
        "ap_clusters": ap_clusters[:35],
        "exact_mac_matches": exact_matches[:25],
        "oui_overlaps": [
            {"oui": v["oui"], "vendor": v["vendor"], "rf_count": v["rf_count"], "lan_host_count": len(v["lan_hosts"])}
            for v in sorted(oui_overlaps.values(), key=lambda x: -x["rf_count"])[:15]
        ],
        "top_ap_vendors": top_vendors,
    }


def detect_http_tech_stack(
    headers: dict[str, str],
    body_text: str = "",
    title: str = "",
) -> dict[str, Any]:
    """Erkennt Web-/Infrastruktur-Technologien, Cookie-Flags und CORS-Risiken aus HTTP-Antworten."""
    blob_parts = [
        headers.get("server", ""),
        headers.get("x-powered-by", ""),
        headers.get("via", ""),
        headers.get("set-cookie", ""),
        headers.get("cf-ray", "") and "cf-ray" or "",
        headers.get("x-jenkins", "") and "x-jenkins" or "",
        title or "",
        body_text[:4096],
    ]
    blob = "\n".join(blob_parts)
    techs = [name for name, rx in _TECH_SIGNATURES if rx.search(blob)]

    cookie_raw = headers.get("set-cookie", "")
    cookie_issues: list[str] = []
    if cookie_raw:
        low_c = cookie_raw.lower()
        if "httponly" not in low_c:
            cookie_issues.append("missing-HttpOnly")
        if "secure" not in low_c:
            cookie_issues.append("missing-Secure")
        if "samesite" not in low_c:
            cookie_issues.append("missing-SameSite")

    acao = (headers.get("access-control-allow-origin") or "").strip()
    acac = (headers.get("access-control-allow-credentials") or "").strip().lower()
    cors_risk = "high-wildcard-with-credentials" if (acao == "*" and acac == "true") else ("wildcard" if acao == "*" else "none")

    return {
        "technologies": techs,
        "cookie_issues": cookie_issues,
        "cors_risk": cors_risk,
    }


def deep_ssh_audit(host: str, port: int = 22, timeout: float = 3.0) -> dict[str, Any]:
    """Analysiert SSH-Banner sowie KEX-/Cipher-/MAC-/HostKey-Algorithmen auf veraltete Verfahren."""
    raw = probe_ssh_kexinit(host, port, timeout=timeout)
    if not raw.get("detected"):
        return {"ip": host, "port": port, "audited": False}

    kex = [str(x).lower() for x in raw.get("kex_algorithms", [])]
    ciphers = [str(x).lower() for x in raw.get("encryption_c2s", [])]
    macs = [str(x).lower() for x in raw.get("mac_c2s", [])]
    hostkeys = [str(x).lower() for x in raw.get("server_host_key_algorithms", [])]

    weak_findings: list[str] = []
    weak_findings.extend(f"kex:{x}" for x in kex if x in _WEAK_SSH_KEX)
    weak_findings.extend(f"cipher:{x}" for x in ciphers if x in _WEAK_SSH_CIPHERS)
    weak_findings.extend(f"mac:{x}" for x in macs if x in _WEAK_SSH_MACS)
    weak_findings.extend(f"hostkey:{x}" for x in hostkeys if x in _WEAK_SSH_HOSTKEYS)

    return {
        "ip": host,
        "port": port,
        "audited": True,
        "banner": raw.get("banner") or "",
        "kex_count": len(kex),
        "weak_algorithms": sorted(set(weak_findings)),
        "weak_count": len(set(weak_findings)),
    }


def deep_tls_posture(host: str, port: int = 443, timeout: float = 6.0) -> dict[str, Any]:
    """Prüft Zertifikatslaufzeit, Self-Signed-Status, Wildcard-SANs & Key-Größe per `openssl`."""
    if not shutil.which("openssl"):
        return {"ip": host, "port": port, "audited": False, "reason": "openssl fehlt"}
    try:
        proc = subprocess.run(
            ["openssl", "s_client", "-servername", host, "-connect", f"{host}:{port}", "-showcerts"],
            input="",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        raw_out = proc.stdout or ""
        m_pem = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", raw_out, re.S)
        if not m_pem:
            return {"ip": host, "port": port, "audited": False, "reason": "kein Zertifikat erhalten"}
        x509 = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-text"],
            input=m_pem.group(0),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        txt = x509.stdout or ""
        subj = (re.search(r"^subject=(.+)$", txt, re.M) or [None, ""])[1].strip()
        issuer = (re.search(r"^issuer=(.+)$", txt, re.M) or [None, ""])[1].strip()
        not_after = (re.search(r"^notAfter=(.+)$", txt, re.M) or [None, ""])[1].strip()
        sig_alg = (re.search(r"Signature Algorithm:\s*(\S+)", txt) or [None, ""])[1].strip()
        m_key = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", txt)
        key_bits = int(m_key.group(1)) if m_key else None
        sans = re.findall(r"DNS:([^\s,]+)", txt)
        days_remaining: Optional[int] = None
        if not_after:
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
                try:
                    dt = datetime.datetime.strptime(not_after, fmt).replace(tzinfo=datetime.timezone.utc)
                    days_remaining = (dt - datetime.datetime.now(datetime.timezone.utc)).days
                    break
                except ValueError:
                    pass
        return {
            "ip": host,
            "port": port,
            "audited": True,
            "subject": subj[:140],
            "issuer": issuer[:140],
            "self_signed": bool(subj and issuer and subj == issuer),
            "not_after": not_after,
            "days_remaining": days_remaining,
            "signature_algorithm": sig_alg,
            "key_bits": key_bits,
            "wildcard_sans": [s for s in sans if s.startswith("*.")][:10],
            "san_count": len(sans),
        }
    except Exception as exc:  # noqa: BLE001
        return {"ip": host, "port": port, "audited": False, "reason": str(exc)[:120]}


def deep_dns_intel(
    domains: list[str],
    resolvers: list[str],
    timeout: int = 5,
) -> dict[str, Any]:
    """Erweiterte rein lesende DNS-Enumeration (`TXT`, `CAA`, `SOA`, `NS`, `MX`, `SRV`, CHAOS, DoT-Check)."""
    intel: dict[str, Any] = {
        "resolver_fingerprints": [],
        "dot_853_open": [],
        "records": {},
        "srv_records": [],
    }
    dig_bin = shutil.which("dig")
    clean_resolvers = [r for r in resolvers if r][:4]
    clean_domains = [d.strip().rstrip(".") for d in domains if d and "." in d][:4]

    for res in clean_resolvers:
        # DNS-over-TLS (853/tcp) Erreichbarkeits-Check
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(min(2.5, float(timeout)))
        try:
            if sock.connect_ex((res, 853)) == 0:
                intel["dot_853_open"].append(res)
        except OSError:
            pass
        finally:
            sock.close()

        if not dig_bin:
            continue
        fp: dict[str, str] = {"resolver": res}
        for qname in ("version.bind", "hostname.bind", "id.server"):
            try:
                p = subprocess.run(
                    [dig_bin, "+short", f"+time={max(1, min(4, timeout))}", "+tries=1", f"@{res}", "CH", "TXT", qname],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout + 2,
                    check=False,
                )
                val = (p.stdout or "").strip().splitlines()
                if p.returncode == 0 and val and val[0].strip('" '):
                    fp[qname] = val[0].strip()[:120]
            except Exception:  # noqa: BLE001
                pass
        if len(fp) > 1:
            intel["resolver_fingerprints"].append(fp)

    if dig_bin and clean_resolvers:
        primary = clean_resolvers[0]
        for dom in clean_domains:
            dom_recs: dict[str, list[str]] = {}
            for rtype in ("TXT", "CAA", "SOA", "NS", "MX"):
                try:
                    p = subprocess.run(
                        [dig_bin, "+short", f"+time={max(1, min(4, timeout))}", "+tries=1", f"@{primary}", dom, rtype],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout + 2,
                        check=False,
                    )
                    lines = [ln.strip()[:160] for ln in (p.stdout or "").splitlines() if ln.strip()]
                    if lines:
                        dom_recs[rtype] = lines[:10]
                except Exception:  # noqa: BLE001
                    pass
            if dom_recs:
                intel["records"][dom] = dom_recs
            for srv in _EXTENDED_SRV_PREFIXES:
                q = f"{srv}.{dom}"
                try:
                    p = subprocess.run(
                        [dig_bin, "+short", f"+time={max(1, min(3, timeout))}", "+tries=1", f"@{primary}", q, "SRV"],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout + 2,
                        check=False,
                    )
                    lines = [ln.strip()[:140] for ln in (p.stdout or "").splitlines() if ln.strip()]
                    if lines:
                        intel["srv_records"].append({"service": q, "answers": lines[:6]})
                except Exception:  # noqa: BLE001
                    pass
    return intel


def deep_snmp_enum(host: str, community: str = "public", timeout: int = 4) -> dict[str, Any]:
    """Read-only SNMP MIB-II Basis-Inventar (`sysDescr`, `sysName`, `sysLocation`, `sysContact`, `sysUpTime`)."""
    snmpget = shutil.which("snmpget")
    if not snmpget:
        return {"ip": host, "available": False, "reason": "snmpget nicht installiert"}
    oids = {
        "sysDescr": "1.3.6.1.2.1.1.1.0",
        "sysUpTime": "1.3.6.1.2.1.1.3.0",
        "sysContact": "1.3.6.1.2.1.1.4.0",
        "sysName": "1.3.6.1.2.1.1.5.0",
        "sysLocation": "1.3.6.1.2.1.1.6.0",
    }
    vals: dict[str, str] = {}
    for label, oid in oids.items():
        try:
            p = subprocess.run(
                [snmpget, "-v2c", "-c", community, "-t", str(max(1, timeout)), "-r", "1", "-Oqv", host, oid],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout + 3,
                check=False,
            )
            if p.returncode == 0 and (p.stdout or "").strip():
                vals[label] = p.stdout.strip()[:180]
        except Exception:  # noqa: BLE001
            pass
    return {"ip": host, "available": bool(vals), "community": community, "mib": vals}


def infer_host_roles(summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Leitet Infrastruktur-Rollen je Host kombiniert aus PCAP-, Active-Probe- & RF-Daten ab."""
    dhcp = summary.get("dhcp", {})
    gws = set(dhcp.get("gateways") or [])
    dnss = set(dhcp.get("dns_servers") or [])
    ps_hosts = summary.get("metadata_probe", {}).get("port_scan", {}).get("hosts", [])
    http_triage = {t.get("host"): t for t in summary.get("metadata_probe", {}).get("ctf_active", {}).get("http_triage", []) if t.get("host")}
    ptrs = {r.get("ip"): r.get("ptr") for r in summary.get("metadata_probe", {}).get("ctf_active", {}).get("reverse_dns", []) if r.get("ip")}
    passive_hosts = {h.get("ip"): h for h in summary.get("passive_capture", {}).get("passive_hosts", []) if h.get("ip")}

    role_port_map = [
        ("DNS-Server", {53, 853}),
        ("Web/Proxy", {80, 443, 3128, 8000, 8080, 8443, 9443}),
        ("AD/Domain-Controller", {88, 389, 636, 3268, 3269}),
        ("File/SMB/NAS", {139, 445, 548, 2049}),
        ("Database", {1433, 1521, 3306, 5432, 6379, 9200, 27017}),
        ("Hypervisor/Cloud", {2375, 2376, 6443, 8006, 10250}),
        ("IoT/OT/ICS", {102, 502, 554, 1883, 4840, 8883, 20000}),
        ("VoIP/SIP", {5060, 5061}),
        ("Printer", {515, 631, 9100}),
        ("Remote-Admin", {22, 23, 3389, 5900, 5985, 5986}),
    ]

    all_ips = sorted(set(passive_hosts.keys()) | {h["ip"] for h in ps_hosts if h.get("ip")} | gws | dnss)
    port_by_ip = {h["ip"]: [int(op["port"]) for op in h.get("open_ports", [])] for h in ps_hosts if h.get("ip")}

    inferred: list[dict[str, Any]] = []
    for ip in all_ips:
        roles: list[str] = []
        evidence: list[str] = []
        if ip in gws:
            roles.append("Gateway")
            evidence.append("DHCP Default-Gateway")
        if ip in dnss:
            roles.append("DNS-Server")
            evidence.append("DHCP DNS-Server")
        open_p = set(port_by_ip.get(ip, []))
        for rname, rports in role_port_map:
            hit = sorted(open_p & rports)
            if hit and rname not in roles:
                roles.append(rname)
                evidence.append(f"Ports {hit}")
        ht = http_triage.get(ip)
        if ht and ht.get("tech_stack", {}).get("technologies"):
            evidence.append("Tech: " + ", ".join(ht["tech_stack"]["technologies"][:4]))
        ph = passive_hosts.get(ip, {})
        vendor = str(ph.get("vendor") or "")
        if not roles:
            roles.append("Host/Client")
        if ip in ptrs:
            evidence.append(f"PTR: {ptrs[ip]}")
        if open_p or ip in gws or ip in dnss or ip in ptrs or ht:
            inferred.append(
                {
                    "ip": ip,
                    "vendor": vendor or "Unbekannt",
                    "roles": roles,
                    "open_ports": sorted(open_p),
                    "ptr": ptrs.get(ip, ""),
                    "evidence": "; ".join(evidence),
                }
            )
    inferred.sort(key=lambda x: (-len(x["open_ports"]), -len(x["roles"]), x["ip"]))
    return inferred
