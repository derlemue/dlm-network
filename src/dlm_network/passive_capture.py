"""Zeitgesteuerter passiver Paketmitschnitt, parallele PCAP-Auswertung und CTF-Plugin-Orchestrierung.

Dieses Modul deckt Phase 3 sowie den Offline-PCAP-Analysemodus (`dlm-network analyze`) ab:
- Zeitlich begrenzter, rein passiver Paketmitschnitt als `.pcapng` (optional mit BPF-Filter)
- Parallele `tshark`-Auswertung (optional mit TLS-Keylog-Entschlüsselung)
- OUI-Herstellerauflösung und IPv4-Klassifizierung (inkl. RFC 6598 CGNAT)
- Saubere Trennung von HTTP und SSDP
- Ausführung aller aktivierten CTF-Analyzer-Plugins (`src/analyzers/`)
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import shutil
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Optional

from dlm_network.analyzers import AnalysisContext, extract_present_protocols, run_all_analyzers
from dlm_network.interface_mgr import CommandTimeoutError, parse_dhcp_pcap, terminate_process
from dlm_network.utils import classify_ipv4, is_local_or_cgnat_ipv4

logger = logging.getLogger("dlm_network.passive_capture")

DEFAULT_OUI_PATHS = [
    "/usr/share/ieee-data/oui.txt",
    "/usr/share/misc/oui.txt",
    "/usr/share/wireshark/manuf",
]

DNS_TYPE_NAMES: dict[str, str] = {
    "1": "A",
    "2": "NS",
    "5": "CNAME",
    "6": "SOA",
    "12": "PTR",
    "15": "MX",
    "16": "TXT",
    "28": "AAAA",
    "33": "SRV",
    "64": "SVCB",
    "65": "HTTPS",
    "255": "ANY",
}


class CaptureError(RuntimeError):
    """Fehler während des passiven Paketmitschnitts oder der PCAP-Auswertung."""


class OUILookup:
    """Lokale OUI-Herstellerauflösung auf Basis von IEEE `oui.txt` oder Wireshark `manuf`."""

    def __init__(self, db_paths: Optional[list[str]] = None) -> None:
        self._table: dict[str, str] = {}
        self.loaded_from: Optional[str] = None
        self._load(db_paths or DEFAULT_OUI_PATHS)

    def _load(self, candidates: list[str]) -> None:
        for path_str in candidates:
            path = Path(path_str)
            if not path.is_file():
                continue
            try:
                count = self._parse_manuf(path) if path.name == "manuf" else self._parse_ieee_oui(path)
                if count > 0:
                    self.loaded_from = str(path)
                    logger.info("OUI-Datenbank geladen: %s (%d Einträge)", path, count)
                    return
            except OSError as exc:
                logger.warning("Konnte OUI-Datei %s nicht lesen: %s", path, exc)
        logger.warning("Keine lokale OUI-Datenbank gefunden – Herstellerauflösung eingeschränkt.")

    def _parse_ieee_oui(self, path: Path) -> int:
        hex_re = re.compile(r"^([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$")
        count = 0
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = hex_re.match(line.strip())
                if m:
                    prefix = f"{m.group(1)}{m.group(2)}{m.group(3)}".upper()
                    self._table[prefix] = m.group(4).strip()
                    count += 1
        return count

    def _parse_manuf(self, path: Path) -> int:
        count = 0
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                parts = stripped.split("\t")
                if len(parts) < 2:
                    continue
                raw_prefix = parts[0].strip()
                if "/" in raw_prefix:
                    continue
                prefix = raw_prefix.replace(":", "").replace("-", "").upper()
                if len(prefix) == 6:
                    vendor = parts[2].strip() if len(parts) >= 3 and parts[2].strip() else parts[1].strip()
                    self._table[prefix] = vendor
                    count += 1
        return count

    def lookup(self, mac: str) -> str:
        """Löst eine MAC-Adresse auf den OUI-Hersteller oder LAA-Hinweis auf."""
        if not mac:
            return "Unbekannt"
        clean = re.sub(r"[^0-9a-fA-F]", "", mac).upper()
        if len(clean) < 6:
            return "Unbekannt"
        if clean == "FFFFFFFFFFFF":
            return "Broadcast"
        if clean == "000000000000":
            return "Unspezifiziert"

        prefix = clean[:6]
        if prefix in self._table:
            return self._table[prefix]

        try:
            first_octet = int(prefix[:2], 16)
            if first_octet & 0x01:
                return "Multicast"
            if first_octet & 0x02:
                return "Lokal verwaltet (LAA)"
        except ValueError:
            pass
        return "Unbekannt"


def _run_tshark_fields(
    pcap_path: Path,
    display_filter: str,
    fields: list[str],
    timeout: int = 60,
    ssl_keylog: Optional[Path] = None,
) -> list[list[str]]:
    """Führt `tshark -T fields` aus und liefert die Tabellenzeilen als String-Listen zurück."""
    cmd = ["tshark", "-r", str(pcap_path)]
    if ssl_keylog and ssl_keylog.is_file():
        cmd.extend(["-o", f"tls.keylog_file:{ssl_keylog}"])
    cmd.extend(
        [
            "-Y",
            display_filter,
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-E",
            "occurrence=a",
            "-E",
            "aggregator=,",
        ]
    )
    for fld in fields:
        cmd.extend(["-e", fld])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise CommandTimeoutError(f"tshark-Auswertung überschritt Timeout ({timeout}s): {display_filter}") from exc

    if proc.returncode != 0:
        logger.warning(
            "tshark lieferte rc=%s für Filter '%s': %s",
            proc.returncode,
            display_filter,
            proc.stderr.strip(),
        )
        return []

    rows: list[list[str]] = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        while len(cols) < len(fields):
            cols.append("")
        rows.append([c.strip() for c in cols[: len(fields)]])
    return rows


def _extract_protocol_stats(
    pcap_path: Path,
    timeout: int = 45,
    ssl_keylog: Optional[Path] = None,
) -> dict[str, Any]:
    stats: dict[str, Any] = {
        "total_packets": 0,
        "file_size_bytes": pcap_path.stat().st_size if pcap_path.exists() else 0,
        "protocol_hierarchy_raw": "",
    }
    base = ["tshark", "-r", str(pcap_path)]
    if ssl_keylog and ssl_keylog.is_file():
        base.extend(["-o", f"tls.keylog_file:{ssl_keylog}"])
    try:
        phs_proc = subprocess.run(
            base + ["-q", "-z", "io,phs"],
            capture_output=True,
            text=True, encoding="utf-8", errors="replace",
            timeout=timeout,
            check=False,
        )
        if phs_proc.returncode == 0:
            raw_phs = phs_proc.stdout.strip()
            stats["protocol_hierarchy_raw"] = raw_phs
            m_frames = re.search(r"^\s*frame\s+frames:(\d+)", raw_phs, flags=re.MULTILINE)
            if m_frames:
                stats["total_packets"] = int(m_frames.group(1))
            else:
                # TShark >= 4.x emits link-layer root rows (e.g. `eth`, `sll`, `radiotap`) without a `frame` header.
                root_frames = [
                    int(m.group(1))
                    for m in re.finditer(r"^\S+\s+frames:(\d+)", raw_phs, flags=re.MULTILINE)
                ]
                if root_frames:
                    stats["total_packets"] = sum(root_frames)
    except subprocess.TimeoutExpired:
        logger.warning("Timeout bei PCAP-Statistikauswertung.")
    return stats


def _parse_arp_and_hosts(
    pcap_path: Path,
    oui: OUILookup,
    known_subnet_cidr: Optional[str],
    timeout: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    arp_rows = _run_tshark_fields(
        pcap_path,
        "arp",
        ["arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4", "arp.dst.hw_mac", "arp.opcode"],
        timeout=timeout,
    )

    arp_map: dict[tuple[str, str], dict[str, Any]] = {}
    ignored_macs = {"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
    ignored_ips = {"", "0.0.0.0"}

    def _add_arp(ip: str, mac: str, opcode: str) -> None:
        mac_l = mac.lower()
        if ip in ignored_ips or mac_l in ignored_macs:
            return
        key = (ip, mac_l)
        if key not in arp_map:
            arp_map[key] = {
                "ip": ip,
                "ip_class": classify_ipv4(ip),
                "mac": mac_l,
                "vendor": oui.lookup(mac_l),
                "opcodes": set(),
                "count": 0,
                "protocol": "ARP",
            }
        arp_map[key]["count"] += 1
        if opcode:
            arp_map[key]["opcodes"].add("Request" if opcode == "1" else "Reply" if opcode == "2" else opcode)

    for src_ip, src_mac, dst_ip, dst_mac, opcode in arp_rows:
        _add_arp(src_ip, src_mac, opcode)
        _add_arp(dst_ip, dst_mac, opcode)

    arp_entries = [
        {
            "ip": v["ip"],
            "ip_class": v["ip_class"],
            "mac": v["mac"],
            "vendor": v["vendor"],
            "opcodes": sorted(v["opcodes"]),
            "packets": v["count"],
            "protocol": "ARP",
        }
        for _, v in sorted(arp_map.items(), key=lambda kv: ipaddress.IPv4Address(kv[0][0]))
    ]

    # IPv4-Absender aus Ethernet- oder Raw-IP-Frames (auch für tun0/wg0 ohne eth-Layer!)
    ip_rows = _run_tshark_fields(
        pcap_path,
        "ip",
        ["ip.src", "eth.src"],
        timeout=timeout,
    )
    hosts_index: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in arp_entries:
        hosts_index[(entry["ip"], entry["mac"])] = {
            "ip": entry["ip"],
            "ip_class": entry["ip_class"],
            "mac": entry["mac"],
            "vendor": entry["vendor"],
            "sources": {"ARP"},
        }

    for src_ip, eth_src in ip_rows:
        mac_l = eth_src.lower() if eth_src else "n/a (L3)"
        if src_ip in ignored_ips or mac_l in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
            continue
        first_ip = src_ip.split(",")[0].strip()
        try:
            ip_obj = ipaddress.IPv4Address(first_ip)
            if ip_obj.is_multicast or ip_obj.is_unspecified:
                continue
        except ValueError:
            continue
        key = (first_ip, mac_l)
        if key not in hosts_index:
            hosts_index[key] = {
                "ip": first_ip,
                "ip_class": classify_ipv4(first_ip),
                "mac": mac_l,
                "vendor": oui.lookup(mac_l) if mac_l != "n/a (L3)" else "L3-Tunnel",
                "sources": {"IPv4/Ethernet" if mac_l != "n/a (L3)" else "IPv4/L3"},
            }
        else:
            hosts_index[key]["sources"].add("IPv4/Ethernet" if mac_l != "n/a (L3)" else "IPv4/L3")

    passive_hosts = [
        {
            "ip": v["ip"],
            "ip_class": v["ip_class"],
            "mac": v["mac"],
            "vendor": v["vendor"],
            "protocol_source": ", ".join(sorted(v["sources"])),
        }
        for _, v in sorted(hosts_index.items(), key=lambda kv: ipaddress.IPv4Address(kv[0][0]))
    ]

    subnets: set[str] = set()
    known_net: Optional[ipaddress.IPv4Network] = None
    if known_subnet_cidr:
        try:
            known_net = ipaddress.IPv4Network(known_subnet_cidr, strict=False)
            subnets.add(str(known_net))
        except ValueError:
            pass

    for host in passive_hosts:
        if is_local_or_cgnat_ipv4(host["ip"]):
            addr = ipaddress.IPv4Address(host["ip"])
            if known_net and addr in known_net:
                subnets.add(str(known_net))
            else:
                subnets.add(str(ipaddress.IPv4Network(f"{addr}/24", strict=False)))

    return arp_entries, passive_hosts, sorted(subnets)


def _parse_broadcast_multicast(
    pcap_path: Path,
    oui: OUILookup,
    timeout: int,
    present_protocols: Optional[set[str]] = None,
) -> dict[str, list[dict[str, Any]]]:
    """Extrahiert mDNS, SSDP, NBNS, LLDP, CDP, STP und IPv6 RA parallel & protocol-gated."""
    queries = {
        "mdns": (
            "mdns",
            ["ip.src", "ipv6.src", "eth.src", "dns.qry.name", "dns.resp.name", "dns.ptr.domain_name", "dns.srv.target", "dns.srv.port", "dns.txt"],
        ),
        "ssdp": (
            "ssdp",
            ["ip.src", "eth.src", "http.request.method", "http.request.uri", "http.server", "http.location", "http.request.line"],
        ),
        "nbns": ("nbns", ["ip.src", "eth.src", "nbns.name", "nbns.flags.response"]),
        "lldp": (
            "lldp",
            ["eth.src", "lldp.chassis.id", "lldp.port.id", "lldp.tlv.system.name", "lldp.tlv.system.desc", "lldp.mgn.addr.ip4", "lldp.ieee.802_1.port_vlan.id"],
        ),
        "cdp": (
            "cdp",
            ["eth.src", "cdp.deviceid", "cdp.platform", "cdp.software_version", "cdp.portid", "cdp.native_vlan", "cdp.nrgyz.ip_address"],
        ),
        "stp": ("stp", ["eth.src", "stp.root.hw", "stp.bridge.hw", "stp.root.cost", "stp.version"]),
        "ipv6_ra": (
            "icmpv6.type == 134",
            ["ipv6.src", "eth.src", "icmpv6.opt.prefix", "icmpv6.opt.prefix.length", "icmpv6.opt.rdnss", "icmpv6.opt.dnssl", "icmpv6.nd.ra.router_lifetime", "icmpv6.nd.ra.flag.m", "icmpv6.nd.ra.flag.o"],
        ),
    }
    proto_gates = {
        "mdns": {"mdns"},
        "ssdp": {"ssdp"},
        "nbns": {"nbns"},
        "lldp": {"lldp"},
        "cdp": {"cdp"},
        "stp": {"stp"},
        "ipv6_ra": {"icmpv6"},
    }

    raw_results: dict[str, list[list[str]]] = {k: [] for k in queries}
    active_queries = {
        name: spec
        for name, spec in queries.items()
        if not present_protocols or bool(proto_gates[name] & present_protocols)
    }
    if active_queries:
        with ThreadPoolExecutor(max_workers=min(4, len(active_queries))) as pool:
            futs = {
                name: pool.submit(_run_tshark_fields, pcap_path, flt, flds, timeout)
                for name, (flt, flds) in active_queries.items()
            }
            for name, fut in futs.items():
                raw_results[name] = fut.result()

    findings: dict[str, list[dict[str, Any]]] = {k: [] for k in queries}

    mdns_seen: set[tuple[str, str, str, str]] = set()
    for row in raw_results["mdns"]:
        src_ip = row[0] or row[1]
        src_mac = row[2].lower()
        qry, resp, ptr, srv_t, srv_p, txt = row[3], row[4], row[5], row[6], row[7], row[8]
        sig = (src_ip, src_mac, qry or resp, ptr or txt)
        if sig in mdns_seen:
            continue
        mdns_seen.add(sig)
        findings["mdns"].append(
            {
                "src_ip": src_ip,
                "src_mac": src_mac,
                "vendor": oui.lookup(src_mac),
                "query_names": qry,
                "response_names": resp,
                "ptr": ptr,
                "srv_target": srv_t,
                "srv_port": srv_p,
                "txt": txt,
            }
        )

    ssdp_seen: set[tuple[str, str, str, str]] = set()
    for row in raw_results["ssdp"]:
        src_ip, src_mac, method, uri, server, location, lines_raw = row
        src_mac_l = src_mac.lower()
        st_m = re.search(r"(?:^|,)\s*(?:ST|NT)\s*:\s*([^,\r\n]+)", lines_raw, flags=re.IGNORECASE)
        usn_m = re.search(r"(?:^|,)\s*USN\s*:\s*([^,\r\n]+)", lines_raw, flags=re.IGNORECASE)
        st_val = st_m.group(1).strip() if st_m else ""
        usn_val = usn_m.group(1).strip() if usn_m else ""
        sig = (src_ip, method, location, st_val)
        if sig in ssdp_seen:
            continue
        ssdp_seen.add(sig)
        findings["ssdp"].append(
            {
                "src_ip": src_ip,
                "src_mac": src_mac_l,
                "vendor": oui.lookup(src_mac_l),
                "method": method,
                "uri": uri,
                "server": server,
                "location": location,
                "st_or_nt": st_val,
                "usn": usn_val,
            }
        )

    nbns_seen: set[tuple[str, str, str]] = set()
    for src_ip, src_mac, name, is_resp in raw_results["nbns"]:
        src_mac_l = src_mac.lower()
        sig = (src_ip, src_mac_l, name)
        if sig in nbns_seen or not name:
            continue
        nbns_seen.add(sig)
        findings["nbns"].append(
            {
                "src_ip": src_ip,
                "src_mac": src_mac_l,
                "vendor": oui.lookup(src_mac_l),
                "name": name,
                "type": "Response" if is_resp in ("1", "True", "true") else "Query/Registration",
            }
        )

    lldp_seen: set[tuple[str, str, str]] = set()
    for src_mac, chassis, port_id, sys_name, sys_desc, mgmt_ip, vlan in raw_results["lldp"]:
        src_mac_l = src_mac.lower()
        sig = (src_mac_l, sys_name, port_id)
        if sig in lldp_seen:
            continue
        lldp_seen.add(sig)
        findings["lldp"].append(
            {
                "src_mac": src_mac_l,
                "vendor": oui.lookup(src_mac_l),
                "chassis_id": chassis,
                "port_id": port_id,
                "system_name": sys_name,
                "system_desc": sys_desc,
                "mgmt_ip": mgmt_ip,
                "port_vlan_id": vlan,
            }
        )

    cdp_seen: set[tuple[str, str, str]] = set()
    for src_mac, dev_id, platform, sw_ver, port_id, native_vlan, mgmt_ip in raw_results["cdp"]:
        src_mac_l = src_mac.lower()
        sig = (src_mac_l, dev_id, port_id)
        if sig in cdp_seen:
            continue
        cdp_seen.add(sig)
        findings["cdp"].append(
            {
                "src_mac": src_mac_l,
                "vendor": oui.lookup(src_mac_l),
                "device_id": dev_id,
                "platform": platform,
                "software_version": sw_ver,
                "port_id": port_id,
                "native_vlan": native_vlan,
                "mgmt_ip": mgmt_ip,
            }
        )

    stp_seen: set[tuple[str, str, str]] = set()
    for src_mac, root_hw, bridge_hw, cost, version in raw_results["stp"]:
        src_mac_l = src_mac.lower()
        sig = (src_mac_l, root_hw.lower(), bridge_hw.lower())
        if sig in stp_seen:
            continue
        stp_seen.add(sig)
        findings["stp"].append(
            {
                "src_mac": src_mac_l,
                "vendor": oui.lookup(src_mac_l),
                "root_bridge_mac": root_hw.lower(),
                "bridge_mac": bridge_hw.lower(),
                "root_cost": cost,
                "version": version,
            }
        )

    ra_seen: set[tuple[str, str, str]] = set()
    for src_ip6, src_mac, prefix, prefix_len, rdnss, dnssl, lifetime, flag_m, flag_o in raw_results["ipv6_ra"]:
        src_mac_l = src_mac.lower()
        sig = (src_ip6, src_mac_l, prefix)
        if sig in ra_seen:
            continue
        ra_seen.add(sig)
        findings["ipv6_ra"].append(
            {
                "src_ipv6": src_ip6,
                "src_mac": src_mac_l,
                "vendor": oui.lookup(src_mac_l),
                "prefix": f"{prefix}/{prefix_len}" if prefix and prefix_len else prefix,
                "rdnss": rdnss,
                "dnssl": dnssl,
                "router_lifetime": lifetime,
                "managed_flag_m": flag_m,
                "other_config_flag_o": flag_o,
            }
        )

    return findings


def _parse_dns_observations(pcap_path: Path, timeout: int) -> dict[str, Any]:
    rows = _run_tshark_fields(
        pcap_path,
        "dns and not mdns",
        [
            "ip.src",
            "ip.dst",
            "dns.flags.response",
            "dns.qry.name",
            "dns.qry.type",
            "dns.resp.name",
            "dns.a",
            "dns.aaaa",
            "dns.cname",
            "dns.txt",
        ],
        timeout=timeout,
    )

    query_counter: Counter[tuple[str, str, str, str]] = Counter()
    txt_records: list[dict[str, str]] = []
    txt_seen: set[tuple[str, str]] = set()
    resolved_answers: list[dict[str, str]] = []
    ans_seen: set[tuple[str, str, str]] = set()

    for row in rows:
        src_ip, dst_ip, is_resp, qname, qtype_raw, rname, a_rec, aaaa_rec, cname_rec, txt_rec = row
        qtype = DNS_TYPE_NAMES.get(qtype_raw.split(",")[0].strip(), qtype_raw) if qtype_raw else ""

        if is_resp in ("0", "False", "false", "") and qname:
            query_counter[(qname, qtype, src_ip, dst_ip)] += 1
        elif is_resp in ("1", "True", "true"):
            owner = (rname or qname).split(",")[0].strip()
            if txt_rec:
                sig = (owner, txt_rec)
                if sig not in txt_seen:
                    txt_seen.add(sig)
                    txt_records.append({"name": owner, "txt": txt_rec, "server_ip": src_ip})
            answer_val = ", ".join(x for x in (a_rec, aaaa_rec, cname_rec) if x)
            if owner and answer_val:
                asig = (owner, qtype, answer_val)
                if asig not in ans_seen:
                    ans_seen.add(asig)
                    resolved_answers.append(
                        {"name": owner, "type": qtype, "answers": answer_val, "server_ip": src_ip}
                    )

    queries = [
        {"query_name": k[0], "query_type": k[1], "client_ip": k[2], "server_ip": k[3], "count": cnt}
        for k, cnt in query_counter.most_common(200)
    ]
    return {
        "queries": queries,
        "txt_records": txt_records,
        "resolved_answers": resolved_answers[:200],
    }


def _parse_http_metadata(
    pcap_path: Path,
    timeout: int,
    ssl_keylog: Optional[Path] = None,
) -> dict[str, Any]:
    """Extrahiert HTTP-Metadaten (strikt ohne SSDP-M-SEARCH-Rauschen)."""
    rows = _run_tshark_fields(
        pcap_path,
        "(http.request or http.response) and not ssdp",
        [
            "ip.src",
            "ip.dst",
            "http.request.method",
            "http.host",
            "http.request.uri",
            "http.user_agent",
            "http.response.code",
            "http.location",
            "http.server",
        ],
        timeout=timeout,
        ssl_keylog=ssl_keylog,
    )

    requests_list: list[dict[str, str]] = []
    responses_list: list[dict[str, str]] = []
    hosts: set[str] = set()
    user_agents: set[str] = set()
    req_seen: set[tuple[str, str, str, str]] = set()
    resp_seen: set[tuple[str, str, str, str]] = set()

    for row in rows:
        src_ip, dst_ip, method, host, uri, ua, status_code, location, server = row
        if method:
            if host:
                hosts.add(host)
            if ua:
                user_agents.add(ua)
            sig = (src_ip, method, host, uri)
            if sig not in req_seen:
                req_seen.add(sig)
                requests_list.append(
                    {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "method": method,
                        "host": host,
                        "uri": uri,
                        "user_agent": ua,
                    }
                )
        elif status_code:
            sig = (src_ip, status_code, location, server)
            if sig not in resp_seen:
                resp_seen.add(sig)
                responses_list.append(
                    {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "status_code": status_code,
                        "location": location,
                        "server": server,
                    }
                )

    return {
        "hosts": sorted(hosts),
        "user_agents": sorted(user_agents),
        "requests": requests_list[:200],
        "responses": responses_list[:200],
    }


class PassiveCaptureManager:
    """Führt den zeitgesteuerten passiven Mitschnitt sowie die parallele PCAP- & CTF-Plugin-Analyse durch."""

    def __init__(
        self,
        interface: str = "",
        duration_sec: int = 120,
        backend: str = "tshark",
        max_packets: int = 0,
        bpf_filter: str = "",
        oui_db_paths: Optional[list[str]] = None,
        analysis_timeout: int = 90,
        enabled_plugins: Optional[list[str]] = None,
        flag_patterns: Optional[list[str]] = None,
        export_objects: bool = True,
        ssl_keylog: Optional[Path] = None,
        rules_file: Optional[Path] = None,
    ) -> None:
        self.interface = interface
        self.duration_sec = max(1, int(duration_sec))
        self.backend = backend
        self.max_packets = max(0, int(max_packets))
        self.bpf_filter = bpf_filter.strip()
        self.oui = OUILookup(oui_db_paths)
        self.analysis_timeout = analysis_timeout
        self.enabled_plugins = enabled_plugins
        self.flag_patterns = flag_patterns
        self.export_objects = export_objects
        self.ssl_keylog = ssl_keylog
        self.rules_file = rules_file
        self.active_process: Optional[subprocess.Popen[Any]] = None

    def stop_active_capture(self) -> None:
        if self.active_process is not None:
            terminate_process(self.active_process, name="passive_capture")
            self.active_process = None

    def _select_backend_command(self, pcap_path: Path) -> tuple[str, list[str]]:
        use_tshark = self.backend == "tshark" and shutil.which("tshark") is not None
        if use_tshark:
            cmd = [
                "tshark",
                "-i",
                self.interface,
                "-F",
                "pcapng",
                "-a",
                f"duration:{self.duration_sec}",
                "-w",
                str(pcap_path),
            ]
            if self.bpf_filter:
                cmd.extend(["-f", self.bpf_filter])
            if self.max_packets > 0:
                cmd.extend(["-c", str(self.max_packets)])
            return "tshark", cmd

        if shutil.which("tcpdump"):
            cmd = [
                "tcpdump",
                "-i",
                self.interface,
                "-s",
                "0",
                "-w",
                str(pcap_path),
            ]
            if self.max_packets > 0:
                cmd.extend(["-c", str(self.max_packets)])
            if self.bpf_filter:
                cmd.append(self.bpf_filter)
            return "tcpdump", cmd

        raise CaptureError("Weder 'tshark' noch 'tcpdump' ist auf dem System verfügbar.")

    def capture_and_analyze(
        self,
        run_dir: Path,
        known_subnet_cidr: Optional[str] = None,
        progress_callback: Optional[Callable[[int, int, int], None]] = None,
        on_capture_finished: Optional[Callable[[Path, float], None]] = None,
    ) -> dict[str, Any]:
        logger.info(
            "=== Phase 3: Zeitgesteuerte passive Beobachtung (%s, Dauer=%ds) ===",
            self.interface,
            self.duration_sec,
        )
        pcap_path = run_dir / "passive_capture.pcapng"
        capture_log = run_dir / "capture_tool.log"
        backend_used, cmd = self._select_backend_command(pcap_path)

        logger.info("Starte passiven Mitschnitt via %s: %s", backend_used, " ".join(cmd))
        start_ts = time.monotonic()

        with capture_log.open("w", encoding="utf-8") as log_fh:
            self.active_process = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
            )
            try:
                hard_deadline = start_ts + self.duration_sec + (15 if backend_used == "tshark" else 0)
                if progress_callback is not None:
                    progress_callback(0, self.duration_sec, 0)
                while True:
                    try:
                        self.active_process.wait(timeout=1.0)
                        break
                    except subprocess.TimeoutExpired:
                        now = time.monotonic()
                        elapsed_int = int(now - start_ts)
                        size_b = pcap_path.stat().st_size if pcap_path.exists() else 0
                        if progress_callback is not None:
                            progress_callback(elapsed_int, self.duration_sec, size_b)
                        if now >= hard_deadline:
                            terminate_process(self.active_process, name=backend_used)
                            break
            finally:
                rc = self.active_process.poll()
                if rc is None:
                    terminate_process(self.active_process, name=backend_used)
                    rc = self.active_process.returncode
                self.active_process = None
                if progress_callback is not None:
                    size_b = pcap_path.stat().st_size if pcap_path.exists() else 0
                    progress_callback(self.duration_sec, self.duration_sec, size_b)

        elapsed = round(time.monotonic() - start_ts, 2)
        if not pcap_path.exists():
            raise CaptureError(
                f"Passive Capture hat keine PCAP-Datei erzeugt ({pcap_path}, rc={rc}). Details: {capture_log}."
            )

        if on_capture_finished is not None:
            on_capture_finished(pcap_path, elapsed)

        analysis = self.analyze_pcap(
            pcap_path=pcap_path,
            known_subnet_cidr=known_subnet_cidr,
            run_dir=run_dir,
        )
        analysis["capture_backend"] = backend_used
        analysis["configured_duration_sec"] = self.duration_sec
        analysis["actual_duration_sec"] = elapsed
        analysis["pcap_path"] = str(pcap_path)
        analysis["capture_log_path"] = str(capture_log)
        return analysis

    def analyze_pcap(
        self,
        pcap_path: Path,
        known_subnet_cidr: Optional[str] = None,
        run_dir: Optional[Path] = None,
        include_dhcp: bool = False,
    ) -> dict[str, Any]:
        """Wertet eine PCAP/PCAPNG-Datei parallel mittels tshark + aller CTF-Analyzer-Plugins aus."""
        if not shutil.which("tshark"):
            raise CaptureError("'tshark' ist für die PCAP-Auswertung erforderlich, aber nicht installiert.")
        if not pcap_path.is_file():
            raise CaptureError(f"PCAP-Datei nicht gefunden: {pcap_path}")

        # 1. Protokoll-Hierarchie zuerst lesen -> Protocol-Gating für Basis-Dissektoren UND Plugins
        stats = _extract_protocol_stats(pcap_path, self.analysis_timeout, self.ssl_keylog)
        present = extract_present_protocols(stats.get("protocol_hierarchy_raw", ""))

        with ThreadPoolExecutor(max_workers=4) as pool:
            f_arp = pool.submit(_parse_arp_and_hosts, pcap_path, self.oui, known_subnet_cidr, self.analysis_timeout)
            f_bm = pool.submit(_parse_broadcast_multicast, pcap_path, self.oui, self.analysis_timeout, present)
            f_dns = (
                pool.submit(_parse_dns_observations, pcap_path, self.analysis_timeout)
                if (not present or "dns" in present)
                else None
            )
            f_http = (
                pool.submit(_parse_http_metadata, pcap_path, self.analysis_timeout, self.ssl_keylog)
                if (not present or "http" in present or bool(self.ssl_keylog))
                else None
            )

            arp_entries, passive_hosts, subnets = f_arp.result()
            broadcast_multicast = f_bm.result()
            dns_obs = f_dns.result() if f_dns is not None else {"queries": [], "txt_records": [], "resolved_answers": []}
            http_meta = f_http.result() if f_http is not None else {"hosts": [], "user_agents": [], "requests": [], "responses": []}

        # Modulare CTF-Analyzer-Plugins ausführen
        ctx = AnalysisContext(
            pcap_path=pcap_path,
            run_dir=run_dir,
            ssl_keylog=self.ssl_keylog,
            export_objects=self.export_objects,
            timeout_sec=self.analysis_timeout,
            oui_lookup=self.oui,
            rules_file=self.rules_file,
            present_protocols=present,
        )
        if self.flag_patterns:
            ctx.flag_patterns = list(self.flag_patterns)

        ctf_plugins = run_all_analyzers(ctx, enabled_names=self.enabled_plugins)

        result: dict[str, Any] = {
            "pcap_path": str(pcap_path),
            "ssl_keylog_used": str(self.ssl_keylog) if (self.ssl_keylog and self.ssl_keylog.is_file()) else None,
            "oui_db_used": self.oui.loaded_from,
            "stats": stats,
            "arp_entries": arp_entries,
            "passive_hosts": passive_hosts,
            "identified_subnets": subnets,
            "broadcast_multicast": broadcast_multicast,
            "dns_observations": dns_obs,
            "http_metadata": http_meta,
            "ctf_plugins": ctf_plugins,
        }

        if include_dhcp:
            result["dhcp_in_pcap"] = parse_dhcp_pcap(pcap_path, timeout=self.analysis_timeout)

        if run_dir is not None:
            out_json = run_dir / "passive_analysis_raw.json"
            out_json.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            result["raw_analysis_json"] = str(out_json)

        logger.info(
            "PCAP-Auswertung abgeschlossen: %d Pakete, %d Hosts, %d Flags, %d Cred-Funde, %d Anomalien.",
            stats["total_packets"],
            len(passive_hosts),
            ctf_plugins.get("flag_scanner", {}).get("count", 0),
            ctf_plugins.get("credentials", {}).get("count", 0),
            ctf_plugins.get("anomalies", {}).get("total_anomalies", 0),
        )
        return result
