"""Nmap-XML-Importer & Merge-Engine (`dlm-network import-nmap <scan.xml>`) für dlm-network v5.

Liest `nmap -oX` XML-Dateien vollständig ein (Hosts, MACs, OUI, OS-Matches, offene TCP/UDP-Ports,
Service-/Versionsinfos, NSE-Skriptausgaben) und erzeugt entweder einen eigenständigen dlm-Lauf
oder verschmilzt die Nmap-Daten nahtlos mit einem bestehenden passiven dlm-PCAP-Lauf.
"""

from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from dlm_network.utils import classify_ipv4


def parse_nmap_xml(xml_path: Path) -> dict[str, Any]:
    """Parst eine `nmap -oX` Datei in strukturierte Host-, Port-, OS- und Banner-Daten."""
    if not xml_path.is_file():
        raise FileNotFoundError(f"Nmap-XML-Datei nicht gefunden: {xml_path}")

    tree = ET.parse(str(xml_path))
    root = tree.getroot()
    nmap_args = root.attrib.get("args", "")
    nmap_ver = root.attrib.get("version", "")

    hosts_out: list[dict[str, Any]] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.attrib.get("state") != "up":
            continue

        ipv4 = ""
        ipv6 = ""
        mac = ""
        vendor = ""
        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            val = addr_el.attrib.get("addr", "")
            if atype == "ipv4":
                ipv4 = val
            elif atype == "ipv6":
                ipv6 = val
            elif atype == "mac":
                mac = val.lower()
                vendor = addr_el.attrib.get("vendor", "")

        if not (ipv4 or ipv6):
            continue

        hostnames = sorted(
            {
                hn.attrib.get("name", "").strip()
                for hn in host_el.findall("./hostnames/hostname")
                if hn.attrib.get("name")
            }
        )

        os_guess = ""
        os_el = host_el.find("./os/osmatch")
        if os_el is not None:
            os_guess = f"{os_el.attrib.get('name', '')} ({os_el.attrib.get('accuracy', '?')}%)"

        open_tcp: list[dict[str, Any]] = []
        open_udp: list[dict[str, Any]] = []
        banners: list[dict[str, Any]] = []

        for port_el in host_el.findall("./ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") not in ("open", "open|filtered"):
                continue
            proto = port_el.attrib.get("protocol", "tcp")
            port_id = int(port_el.attrib.get("portid", "0"))
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
            version = svc_el.attrib.get("version", "") if svc_el is not None else ""
            extrainfo = svc_el.attrib.get("extrainfo", "") if svc_el is not None else ""
            ver_str = " ".join(x for x in (product, version, extrainfo) if x).strip()

            entry = {
                "port": port_id,
                "protocol": proto,
                "state": state_el.attrib.get("state", "open"),
                "service": svc_name,
                "version": ver_str,
                "latency_ms": 0.0,
            }
            if proto == "udp":
                open_udp.append(entry)
            else:
                open_tcp.append(entry)

            if ver_str:
                banners.append({"ip": ipv4 or ipv6, "port": port_id, "service": svc_name, "banner": ver_str})
            for scr_el in port_el.findall("script"):
                sid = scr_el.attrib.get("id", "")
                sout = scr_el.attrib.get("output", "").strip().replace("\n", " ")[:180]
                if sid and sout:
                    banners.append({"ip": ipv4 or ipv6, "port": port_id, "service": f"{svc_name}/{sid}", "banner": sout})

        hosts_out.append(
            {
                "ip": ipv4 or ipv6,
                "ip_class": classify_ipv4(ipv4) if ipv4 else "ipv6",
                "mac": mac,
                "vendor": vendor or "Unbekannt",
                "hostnames": hostnames,
                "os_guess": os_guess,
                "open_tcp": open_tcp,
                "open_udp": open_udp,
                "banners": banners,
            }
        )

    return {
        "source_xml": str(xml_path.resolve()),
        "nmap_version": nmap_ver,
        "nmap_args": nmap_args,
        "host_count": len(hosts_out),
        "hosts": hosts_out,
    }


def merge_nmap_into_summary(
    nmap_data: dict[str, Any],
    base_summary: Optional[dict[str, Any]] = None,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Erstellt einen neuen dlm-Summary aus Nmap-XML oder verschmilzt ihn mit einem bestehenden Lauf."""
    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    rid = run_id or datetime.now().strftime("%Y%m%d_%H%M%S")

    if base_summary is not None:
        summary = copy.deepcopy(base_summary)
    else:
        summary = {
            "metadata": {
                "run_id": rid,
                "mode": "nmap-import",
                "profile": "import",
                "dry_run": False,
                "started_at": now_iso,
                "finished_at": now_iso,
                "overall_status": "OK",
                "config_path": "nmap-import",
                "interface": Path(nmap_data["source_xml"]).name,
                "target_ssid": nmap_data.get("nmap_args") or nmap_data["source_xml"],
                "target_bssid": "–",
                "original_mac": "–",
                "laa_mac": "–",
            },
            "phases": {
                "phase_4": {
                    "status": "OK",
                    "duration_sec": 0.0,
                    "message": f"Nmap-XML importiert ({nmap_data['host_count']} Hosts)",
                }
            },
            "dhcp": {},
            "passive_capture": {
                "stats": {"total_packets": 0},
                "passive_hosts": [],
                "identified_subnets": [],
                "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
                "dns_observations": {"queries": [], "txt_records": [], "resolved_answers": []},
                "http_metadata": {"hosts": [], "user_agents": [], "requests": [], "responses": []},
                "ctf_plugins": {"passive_fingerprinting": {"os_fingerprints": [], "tls": {"sni_by_ip": {}}}},
            },
            "metadata_probe": {"port_scan": {"enabled": True, "method": "Nmap XML Import", "hosts": []}, "ctf_active": {"banners": [], "udp_probes": []}},
            "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
            "raw_references": {},
        }

    summary.setdefault("raw_references", {})["nmap_import_xml"] = nmap_data["source_xml"]

    # Passive Hosts & OS-Fingerprints ergänzen
    passive = summary.setdefault("passive_capture", {})
    p_hosts = passive.setdefault("passive_hosts", [])
    existing_ips = {h.get("ip") for h in p_hosts}

    plugins = passive.setdefault("ctf_plugins", {})
    fp = plugins.setdefault("passive_fingerprinting", {"os_fingerprints": [], "tls": {"sni_by_ip": {}}})
    os_fps = fp.setdefault("os_fingerprints", [])
    sni_by_ip = fp.setdefault("tls", {}).setdefault("sni_by_ip", {})

    # Port-Scan & Banner ergänzen
    probes = summary.setdefault("metadata_probe", {})
    ps = probes.setdefault("port_scan", {"enabled": True, "method": "Nmap XML Import", "hosts": []})
    ps["enabled"] = True
    ps_hosts_map = {h["ip"]: h for h in ps.setdefault("hosts", [])}
    ctf_active = probes.setdefault("ctf_active", {})
    banners_list = ctf_active.setdefault("banners", [])
    udp_list = ctf_active.setdefault("udp_probes", [])

    for nh in nmap_data["hosts"]:
        ip_s = nh["ip"]
        if ip_s not in existing_ips:
            p_hosts.append(
                {
                    "ip": ip_s,
                    "ip_class": nh["ip_class"],
                    "mac": nh["mac"] or "n/a (Nmap)",
                    "vendor": nh["vendor"],
                    "protocol_source": "Nmap-XML",
                }
            )
            existing_ips.add(ip_s)

        if nh["os_guess"] and not any(o.get("ip") == ip_s for o in os_fps):
            os_fps.append({"ip": ip_s, "os_guess": nh["os_guess"], "confidence": "nmap", "ttl": 0, "tcp_options": "nmap-os"})

        if nh["hostnames"]:
            sni_by_ip.setdefault(ip_s, [])
            for hn in nh["hostnames"]:
                if hn not in sni_by_ip[ip_s]:
                    sni_by_ip[ip_s].append(hn)

        if ip_s not in ps_hosts_map:
            ps_hosts_map[ip_s] = {
                "ip": ip_s,
                "roles": ["Nmap-Host"],
                "ports_scanned": len(nh["open_tcp"]),
                "open_ports": [],
                "closed_count": 0,
                "filtered_count": 0,
            }
            ps["hosts"].append(ps_hosts_map[ip_s])

        existing_pnums = {op["port"] for op in ps_hosts_map[ip_s]["open_ports"]}
        for op in nh["open_tcp"]:
            if op["port"] not in existing_pnums:
                ps_hosts_map[ip_s]["open_ports"].append(op)
                existing_pnums.add(op["port"])

        for uop in nh["open_udp"]:
            udp_list.append(
                {
                    "ip": ip_s,
                    "port": uop["port"],
                    "protocol": "udp",
                    "service": uop["service"],
                    "detail": uop.get("version") or "open (Nmap)",
                }
            )
        banners_list.extend(nh["banners"])

    return summary
