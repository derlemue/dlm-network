"""Host-Korrelator, Forensik-Timeline, dynamischer SVG-Netzwerkgraph & Tool-Exporte (dlm-network v4).

Führt alle Datenquellen (DHCP, ARP, Passive Capture, alle 13 CTF-Analyzer-Plugins und
Phase-4-Probes) pro Host zu einem zentralen Asset-Inventar zusammen, erzeugt eine
chronologische Forensik-Timeline, ein dynamisches SVG-Topologiediagramm sowie Exporte
als Mermaid (`topology.mmd`), Graphviz (`topology.dot`), CSV (`assets.csv`) und `targets.txt`.
"""

from __future__ import annotations

import csv
import html
import ipaddress
from pathlib import Path
from typing import Any

from dlm_network.utils import classify_ipv4


def _safe_ip_sort_key(ip_str: str) -> tuple[int, str]:
    try:
        return (0, f"{int(ipaddress.IPv4Address(ip_str)):012d}")
    except ValueError:
        return (1, ip_str)


def correlate_assets(summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Führt alle passiven & aktiven Funde pro IPv4-Host zu einem einheitlichen Asset-Profil zusammen."""
    dhcp = summary.get("dhcp", {})
    passive = summary.get("passive_capture", {})
    probes = summary.get("metadata_probe", {})
    plugins = passive.get("ctf_plugins", {})
    bm = passive.get("broadcast_multicast", {})

    assets: dict[str, dict[str, Any]] = {}

    def _get(ip_str: str) -> dict[str, Any]:
        if ip_str not in assets:
            assets[ip_str] = {
                "ip": ip_str,
                "ip_class": classify_ipv4(ip_str),
                "macs": set(),
                "ipv6_addrs": set(),
                "eui64_macs": set(),
                "vendor": "",
                "roles": set(),
                "os_guess": "",
                "os_confidence": "",
                "hostnames": set(),
                "open_tcp_ports": [],
                "open_udp_ports": [],
                "banners": [],
                "ja3_hashes": set(),
                "anomalies": [],
            }
        return assets[ip_str]

    # 1. DHCP-Infrastrukturrollen
    if dhcp.get("assigned_ip"):
        _get(dhcp["assigned_ip"])["roles"].add("Diagnose-Client")
    for gw in dhcp.get("gateways") or []:
        _get(gw)["roles"].add("Gateway")
    for dns_ip in dhcp.get("dns_servers") or []:
        _get(dns_ip)["roles"].add("DNS-Server")
    if dhcp.get("dhcp_server_id"):
        _get(dhcp["dhcp_server_id"])["roles"].add("DHCP-Server")

    # 2. Passive Hosts (ARP + Ethernet/L3)
    mac_to_ip: dict[str, str] = {}
    for h in passive.get("passive_hosts", []):
        ip_s = h.get("ip")
        if not ip_s:
            continue
        a = _get(ip_s)
        mac = h.get("mac", "")
        if mac and mac != "n/a (L3)":
            a["macs"].add(mac)
            mac_to_ip[mac] = ip_s
        if h.get("vendor") and not a["vendor"]:
            a["vendor"] = h["vendor"]
        if not a["roles"]:
            a["roles"].add("Passiver Host")

    # 3. mDNS & NBNS Hostnamen
    for m in bm.get("mdns", []):
        ip_s = m.get("src_ip", "")
        if ip_s and "." in ip_s:
            a = _get(ip_s)
            for cand in (m.get("srv_target"), m.get("ptr")):
                if cand:
                    for tok in str(cand).split(","):
                        t = tok.strip()
                        if t and len(t) <= 80:
                            a["hostnames"].add(t)
    for n in bm.get("nbns", []):
        ip_s = n.get("src_ip", "")
        if ip_s and n.get("name"):
            _get(ip_s)["hostnames"].add(n["name"])

    # 4. Passives OS-Fingerprinting, TLS JA3 & SNI/SANs
    fp = plugins.get("passive_fingerprinting", {})
    for os_f in fp.get("os_fingerprints", []):
        ip_s = os_f.get("ip")
        if ip_s:
            a = _get(ip_s)
            a["os_guess"] = os_f.get("os_guess", "")
            a["os_confidence"] = os_f.get("confidence", "")

    tls_fp = fp.get("tls", {})
    for c in tls_fp.get("ja3_clients", []):
        if c.get("src_ip") and c.get("ja3"):
            _get(c["src_ip"])["ja3_hashes"].add(c["ja3"])
    for ip_s, names in (tls_fp.get("sni_by_ip") or {}).items():
        if ip_s:
            a = _get(ip_s)
            for n in names:
                a["hostnames"].add(n)

    # 5. IPv6 & EUI-64 über MAC-Match korrelieren
    ipv6_pl = plugins.get("ipv6_recon", {})
    for v6 in ipv6_pl.get("hosts", []):
        mac = v6.get("eth_mac", "")
        if mac and mac in mac_to_ip:
            a = _get(mac_to_ip[mac])
            a["ipv6_addrs"].add(v6["ipv6"])
            if v6.get("eui64_decoded_mac"):
                a["eui64_macs"].add(v6["eui64_decoded_mac"])

    # 6. AD / Enterprise (NTLM, SMB, Virtual Gateway MACs)
    ad = plugins.get("ad_enterprise", {})
    for nt in ad.get("ntlm_targets", []):
        ip_s = nt.get("server_ip")
        if ip_s:
            a = _get(ip_s)
            a["roles"].add("NTLM/Windows-Server")
            for hn in (nt.get("dns_computer"), nt.get("netbios_computer")):
                if hn:
                    a["hostnames"].add(hn)
            if nt.get("os_version") and not a["os_guess"]:
                a["os_guess"] = f"Windows (Build {nt['os_version']})"
    for smb in ad.get("smb_servers", []):
        if smb.get("server_ip"):
            a = _get(smb["server_ip"])
            a["roles"].add(f"SMB ({smb.get('dialect', 'SMB2')})")
            if not smb.get("signing_required"):
                a["anomalies"].append("SMB-Signing nicht erzwungen")
    for vm in ad.get("virtual_gateway_macs", []):
        if vm.get("ip"):
            _get(vm["ip"])["roles"].add(vm["redundancy_protocol"])

    # 7. IoT / OT Rollen
    iot = plugins.get("iot_ot", {})
    for mq in iot.get("mqtt", []):
        if mq.get("dst_ip"):
            _get(mq["dst_ip"])["roles"].add("MQTT-Broker")
    for mb in iot.get("modbus", []):
        if mb.get("dst_ip"):
            _get(mb["dst_ip"])["roles"].add("Modbus/ICS-Ziel")

    # 8. Anomalien je Host zuordnen
    anom = plugins.get("anomalies", {})
    for arp_c in anom.get("arp_conflicts", []):
        _get(arp_c["ip"])["anomalies"].append(f"ARP-Konflikt ({arp_c['mac_count']} MACs)")
    for ps in anom.get("port_scans", []):
        _get(ps["src_ip"])["anomalies"].append(f"Port-Scan -> {ps['dst_ip']} ({ps['unique_dst_ports']} Ports)")
    for bc in anom.get("beacons", []):
        _get(bc["src_ip"])["anomalies"].append(f"Beaconing -> {bc['dst_ip']}:{bc['dst_port']}")

    # 9. Phase-4-Probes (PTR-Hostnamen, offene Ports, Banner, UDP)
    for ptr in probes.get("dns_probe", {}).get("ptr_lookups", []):
        ip_s = ptr.get("ip")
        if ip_s:
            for rec in ptr.get("records", []):
                if rec.get("rdata"):
                    _get(ip_s)["hostnames"].add(rec["rdata"].rstrip("."))

    for h in probes.get("port_scan", {}).get("hosts", []):
        ip_s = h.get("ip")
        if not ip_s:
            continue
        a = _get(ip_s)
        for r in h.get("roles", []):
            a["roles"].add(r)
        a["open_tcp_ports"] = [f"{op['port']}/{op.get('service', 'tcp')}" for op in h.get("open_ports", [])]

    ctf_active = probes.get("ctf_active", {})
    for b in ctf_active.get("banners", []):
        if b.get("ip") and b.get("banner"):
            _get(b["ip"])["banners"].append(f"{b['port']}/tcp: {b['banner'][:100]}")
    for u in ctf_active.get("udp_probes", []):
        if u.get("ip"):
            _get(u["ip"])["open_udp_ports"].append(f"{u['port']}/{u.get('service', 'udp')}")

    # Serialisierbare, sortierte Liste erzeugen
    result: list[dict[str, Any]] = []
    for ip_s in sorted(assets.keys(), key=_safe_ip_sort_key):
        a = assets[ip_s]
        result.append(
            {
                "ip": a["ip"],
                "ip_class": a["ip_class"],
                "macs": sorted(a["macs"]),
                "ipv6_addrs": sorted(a["ipv6_addrs"])[:5],
                "eui64_macs": sorted(a["eui64_macs"]),
                "vendor": a["vendor"] or "Unbekannt",
                "roles": sorted(a["roles"]),
                "os_guess": a["os_guess"] or "–",
                "os_confidence": a["os_confidence"],
                "hostnames": sorted(a["hostnames"])[:10],
                "open_tcp_ports": a["open_tcp_ports"],
                "open_udp_ports": a["open_udp_ports"],
                "banners": a["banners"][:5],
                "ja3_hashes": sorted(a["ja3_hashes"])[:5],
                "anomalies": a["anomalies"],
            }
        )
    return result


def build_forensic_timeline(summary: dict[str, Any]) -> list[dict[str, str]]:
    """Erstellt eine kompakte, nach Untersuchungsphasen geordnete Forensik- & Recon-Timeline."""
    events: list[dict[str, str]] = []
    dhcp = summary.get("dhcp", {})
    passive = summary.get("passive_capture", {})
    plugins = passive.get("ctf_plugins", {})
    probes = summary.get("metadata_probe", {})

    if dhcp.get("assigned_ip"):
        events.append(
            {
                "stage": "01 · Adressierung",
                "category": "DHCP/Netz",
                "severity": "INFO",
                "summary": f"IP {dhcp['assigned_ip']} ({dhcp.get('subnet_cidr', '–')}), GW {', '.join(dhcp.get('gateways') or ['–'])}",
            }
        )

    l2r = plugins.get("l2_routing", {})
    if l2r.get("vlans"):
        vlist = ", ".join("/".join(v["vlan_stack"]) for v in l2r["vlans"][:6])
        events.append({"stage": "02 · Layer 2", "category": "VLAN/QinQ", "severity": "INFO", "summary": f"802.1Q VLANs erkannt: {vlist}"})
    if l2r.get("routing_protocols"):
        protos = sorted({r["protocol"] for r in l2r["routing_protocols"]})
        events.append({"stage": "02 · Layer 2/3", "category": "Routing", "severity": "INFO", "summary": f"Routing-/Redundanzprotokolle aktiv: {', '.join(protos)}"})

    wifi = plugins.get("wifi_frames", {})
    if wifi.get("revealed_hidden_ssids"):
        ssids = ", ".join(r["revealed_ssid"] for r in wifi["revealed_hidden_ssids"][:5])
        events.append({"stage": "02 · 802.11", "category": "Hidden SSID", "severity": "WARN", "summary": f"Versteckte SSIDs aufgedeckt: {ssids}"})

    anom = plugins.get("anomalies", {})
    for a in anom.get("arp_conflicts", [])[:5]:
        events.append({"stage": "03 · Anomalie", "category": "ARP-Spoofing", "severity": "ALERT", "summary": f"IP {a['ip']} mit {a['mac_count']} MACs: {', '.join(a['macs'])}"})
    if plugins.get("ipv6_recon", {}).get("rogue_ra_suspect"):
        events.append({"stage": "03 · Anomalie", "category": "IPv6 Rogue-RA", "severity": "ALERT", "summary": "Mehrere IPv6 Router-Advertisement-Quellen beobachtet"})

    creds = plugins.get("credentials", {}).get("findings", [])
    if creds:
        events.append({"stage": "04 · Forensik", "category": "Credentials", "severity": "ALERT", "summary": f"{len(creds)} unverschlüsselte Auth-/Credential-Funde (z. B. {creds[0]['protocol']}: {creds[0]['kind']})"})

    cov = plugins.get("covert_channels", {})
    for d in cov.get("dns_exfil_suspects", [])[:3]:
        dec = (d.get("decoded_stream") or {}).get("decoded", "")
        events.append({"stage": "04 · Forensik", "category": "DNS-Exfil", "severity": "ALERT", "summary": f"Domäne {d['base_domain']} ({d['unique_subdomains']} Subdomains)" + (f" -> {dec[:60]}" if dec else "")})
    if cov.get("icmp_reconstructed_ascii"):
        events.append({"stage": "04 · Forensik", "category": "ICMP-Covert", "severity": "ALERT", "summary": f"ICMP-Payload rekonstruiert: {cov['icmp_reconstructed_ascii'][:80]}"})

    usb = plugins.get("usb_ble", {})
    if usb.get("usb_decoded_text"):
        events.append({"stage": "04 · Forensik", "category": "USB-HID", "severity": "ALERT", "summary": f"USB-Tastatureingaben dekodiert: {usb['usb_decoded_text'][:80]}"})

    carved = plugins.get("stream_carver", {}).get("carved_files", [])
    if carved:
        types = ", ".join(sorted({c["magic_type"] for c in carved}))
        events.append({"stage": "04 · Forensik", "category": "Stream-Carving", "severity": "WARN", "summary": f"{len(carved)} eingebettete Datei(en) extrahiert ({types})"})

    objs = plugins.get("object_exporter", {}).get("objects", [])
    if objs:
        events.append({"stage": "04 · Forensik", "category": "Objekt-Export", "severity": "INFO", "summary": f"{len(objs)} Datei-Objekt(e) über tshark exportiert"})

    flags = plugins.get("flag_scanner", {}).get("matches", [])
    for fl in flags[:8]:
        events.append({"stage": "05 · CTF-Treffer", "category": "FLAG", "severity": "OK", "summary": f"{fl['match']} ({fl['source']}, {fl['encoding']})"})

    for dec in plugins.get("decoder_chain", {}).get("decoded_findings", [])[:5]:
        events.append({"stage": "05 · CTF-Treffer", "category": "AUTO-DECODED", "severity": "OK", "summary": f"{dec['decoded']} ({dec['chain']})"})

    for al in plugins.get("rule_engine", {}).get("alerts", [])[:8]:
        events.append({"stage": "05 · Rule-Alert", "category": al["rule_id"], "severity": al["severity"], "summary": f"{al['title']} ({al['matched_value'][:60]})"})

    for sh in plugins.get("traffic_patterns", {}).get("interactive_shell_suspects", [])[:3]:
        events.append({"stage": "05 · Verhalten", "category": "INTERACTIVE-SHELL", "severity": "ALERT", "summary": f"Stream #{sh['tcp_stream']} ({sh['endpoints']}, {sh['small_packets_1_4b']} kleine Pakete)"})

    egress = probes.get("ctf_active", {}).get("egress_matrix", [])
    if egress:
        allowed = [f"{e['port']}/{e['protocol']}" for e in egress if e.get("reachable")]
        events.append({"stage": "06 · Active Recon", "category": "Egress-Matrix", "severity": "INFO", "summary": f"Erreichbare Egress-Ports: {', '.join(allowed) if allowed else 'keine'}"})

    return events


def build_dynamic_topology_svg(summary: dict[str, Any], assets: list[dict[str, Any]]) -> str:
    """Erzeugt ein dynamisches SVG-Netzwerkdiagramm aus dem realen korrelierten Asset-Inventar."""
    if not assets:
        return ""

    # Bis zu 6 relevanteste Hosts auswählen (Gateways/Server/Hosts mit Ports oder Anomalien zuerst)
    def _priority(a: dict[str, Any]) -> tuple[int, int, int]:
        has_anom = 1 if a.get("anomalies") else 0
        has_ports = 1 if (a.get("open_tcp_ports") or a.get("open_udp_ports")) else 0
        is_infra = 1 if any(r in ("Gateway", "DNS-Server", "DHCP-Server", "Captive-Portal") for r in a.get("roles", [])) else 0
        return (is_infra, has_anom, has_ports)

    top_assets = sorted(assets, key=_priority, reverse=True)[:6]
    meta = summary.get("metadata", {})
    passive = summary.get("passive_capture", {})
    subnets = passive.get("identified_subnets") or [summary.get("dhcp", {}).get("subnet_cidr") or "L2-Segment"]
    vlans = passive.get("ctf_plugins", {}).get("l2_routing", {}).get("vlans", [])
    vlan_label = ", ".join(f"VLAN {'/'.join(v['vlan_stack'])}" for v in vlans[:3]) or "Untagged / L3"

    rows_cnt = (len(top_assets) + 1) // 2
    svg_h = max(180, 52 + rows_cnt * 74)

    cards_svg: list[str] = []
    lines_svg: list[str] = []
    hub_x, hub_y = 250, svg_h // 2

    for idx, a in enumerate(top_assets):
        col = idx % 2
        row = idx // 2
        x = 345 + col * 255
        y = 18 + row * 72
        w, h = 242, 62

        has_anom = bool(a.get("anomalies"))
        stroke = "#ef4444" if has_anom else ("#10b981" if a.get("open_tcp_ports") else "#64748b")
        fill = "#fef2f2" if has_anom else ("#ecfdf5" if a.get("open_tcp_ports") else "#f8fafc")

        ip_esc = html.escape(a["ip"])
        role_txt = html.escape(", ".join(a["roles"][:2])[:30])
        hn_txt = html.escape((a["hostnames"][0] if a["hostnames"] else a["os_guess"])[:30])
        ports_txt = html.escape(", ".join(a["open_tcp_ports"][:3]) if a["open_tcp_ports"] else (a["anomalies"][0][:32] if a["anomalies"] else a["vendor"][:28]))

        lines_svg.append(
            f'<line x1="{hub_x + 75}" y1="{hub_y}" x2="{x}" y2="{y + h // 2}" stroke="{stroke}" stroke-width="1.3" stroke-dasharray="3,2"/>'
        )
        cards_svg.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1.4"/>'
            f'<text x="{x + 9}" y="{y + 16}" fill="#0f172a" font-family="JetBrains Mono,monospace" font-size="8.2" font-weight="700">{ip_esc}</text>'
            f'<text x="{x + 112}" y="{y + 16}" fill="#475569" font-family="Inter,sans-serif" font-size="7.1">{role_txt[:18]}</text>'
            f'<text x="{x + 9}" y="{y + 33}" fill="#1e293b" font-family="Inter,sans-serif" font-size="7.3">Host/OS: {hn_txt}</text>'
            f'<text x="{x + 9}" y="{y + 50}" fill="#0f172a" font-family="JetBrains Mono,monospace" font-size="7.0">{ports_txt}</text>'
        )

    src_label = html.escape(str(meta.get("interface") or "PCAP")[:22])
    mode_label = html.escape(str(meta.get("mode") or "recon"))
    sub_label = html.escape(str(subnets[0])[:22])
    vlan_esc = html.escape(vlan_label[:24])

    return f"""<svg viewBox="0 0 860 {svg_h}" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Dynamische Asset-Topologie">
  <rect x="12" y="{hub_y - 42}" width="142" height="84" rx="8" fill="#eff6ff" stroke="#2563eb" stroke-width="1.6"/>
  <rect x="12" y="{hub_y - 42}" width="142" height="22" rx="8" fill="#1d4ed8"/>
  <text x="83" y="{hub_y - 27}" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="8.0" font-weight="700">DLM-NETWORK SUITE</text>
  <text x="22" y="{hub_y - 4}" fill="#0f172a" font-family="JetBrains Mono,monospace" font-size="7.8" font-weight="700">{src_label}</text>
  <text x="22" y="{hub_y + 14}" fill="#334155" font-family="Inter,sans-serif" font-size="7.4">Modus: {mode_label}</text>
  <text x="22" y="{hub_y + 30}" fill="#1e40af" font-family="Inter,sans-serif" font-size="7.4">Assets gesamt: {len(assets)}</text>

  <line x1="154" y1="{hub_y}" x2="{hub_x - 68}" y2="{hub_y}" stroke="#2563eb" stroke-width="2"/>

  <rect x="{hub_x - 68}" y="{hub_y - 38}" width="143" height="76" rx="8" fill="#f1f5f9" stroke="#334155" stroke-width="1.6"/>
  <rect x="{hub_x - 68}" y="{hub_y - 38}" width="143" height="20" rx="8" fill="#334155"/>
  <text x="{hub_x + 3}" y="{hub_y - 24}" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="8.0" font-weight="700">SEGMENT / VLAN</text>
  <text x="{hub_x + 3}" y="{hub_y + 2}" text-anchor="middle" fill="#0f172a" font-family="JetBrains Mono,monospace" font-size="7.8" font-weight="700">{sub_label}</text>
  <text x="{hub_x + 3}" y="{hub_y + 20}" text-anchor="middle" fill="#475569" font-family="Inter,sans-serif" font-size="7.3">{vlan_esc}</text>

  {"".join(lines_svg)}
  {"".join(cards_svg)}
</svg>"""


def export_recon_artifacts(summary: dict[str, Any], assets: list[dict[str, Any]], run_dir: Path) -> dict[str, str]:
    """Exportiert das Asset-Inventar als Mermaid, Graphviz DOT, CSV und Nmap-Ziel-Liste (`targets.txt`)."""
    export_dir = run_dir / "exports"
    export_dir.mkdir(parents=True, exist_ok=True)

    # 1. targets.txt
    targets_path = export_dir / "targets.txt"
    targets_path.write_text("\n".join(a["ip"] for a in assets) + ("\n" if assets else ""), encoding="utf-8")

    # 2. assets.csv
    csv_path = export_dir / "assets.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["ip", "ip_class", "macs", "vendor", "os_guess", "roles", "hostnames", "open_tcp_ports", "open_udp_ports", "anomalies"])
        for a in assets:
            writer.writerow(
                [
                    a["ip"],
                    a["ip_class"],
                    ";".join(a["macs"]),
                    a["vendor"],
                    a["os_guess"],
                    ";".join(a["roles"]),
                    ";".join(a["hostnames"]),
                    ";".join(a["open_tcp_ports"]),
                    ";".join(a["open_udp_ports"]),
                    ";".join(a["anomalies"]),
                ]
            )

    # 3. topology.mmd (Mermaid)
    mmd_lines = ["flowchart LR", '  DLM["dlm-network v8 Sensor"] --> SEG["Netzwerk-Segment"]']
    for idx, a in enumerate(assets[:30], start=1):
        label = f"{a['ip']}\\n{', '.join(a['roles'][:2])}"
        if a["open_tcp_ports"]:
            label += f"\\nPorts: {', '.join(a['open_tcp_ports'][:3])}"
        mmd_lines.append(f'  SEG --> H{idx}["{label}"]')
    mmd_path = export_dir / "topology.mmd"
    mmd_path.write_text("\n".join(mmd_lines) + "\n", encoding="utf-8")

    # 4. topology.dot (Graphviz)
    dot_lines = ["digraph dlm_network_topology {", '  rankdir=LR;', '  node [shape=box, style=rounded, fontname="Inter"];', '  "dlm_network_sensor" -> "segment";']
    for a in assets[:40]:
        lbl = f"{a['ip']}\\n{a['os_guess']}"
        if a["open_tcp_ports"]:
            lbl += f"\\n{', '.join(a['open_tcp_ports'][:3])}"
        safe_id = a["ip"].replace(".", "_")
        dot_lines.append(f'  "h_{safe_id}" [label="{lbl}"];')
        dot_lines.append(f'  "segment" -> "h_{safe_id}";')
    dot_lines.append("}")
    dot_path = export_dir / "topology.dot"
    dot_path.write_text("\n".join(dot_lines) + "\n", encoding="utf-8")

    # 5. events.jsonl (NDJSON für jq / SIEM)
    from dlm_network.pcap_tools import export_jsonl

    jsonl_path = export_jsonl(summary, export_dir / "events.jsonl")

    refs = {
        "export_targets_txt": str(targets_path),
        "export_assets_csv": str(csv_path),
        "export_topology_mermaid": str(mmd_path),
        "export_topology_dot": str(dot_path),
        "export_events_jsonl": str(jsonl_path),
    }

    # 6. Post-Capture Analyse-Suite Handoff-Bundle (Wireshark/Suricata/Zeek/jq)
    from dlm_network.suite_integration import export_suite_bundle

    refs.update(export_suite_bundle(summary, run_dir))
    return refs
