"""Minimal-invasive & profilgesteuerte Portal-, TLS-, DNS-, Port-, Banner-, UDP- & Path-Inspektion (Phase 4).

Unterstützt drei Aktivitätsprofile:
- `passive`    : Keine aktiven Probes in Phase 4
- `recon`      : Multi-Endpoint-HTTP + RFC-8908-API, TLS-Zertifikate, Read-only DNS (mit TCP-/Secondary-Fallback),
                 paralleler rate-limitierter TCP-Port-Check
- `ctf-active` : Zusätzlich Banner-Grabbing, HTTP-Fingerprinting, gezielte UDP-Probes,
                 erweiterte DNS-Checks (`version.bind`, `AXFR`, `SOA/NS/MX/AAAA`) und Traceroute
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import logging
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from dlm_network.analyzers.ipv6_recon import extract_mac_from_eui64
from dlm_network.cloud_proxy_recon import (
    detect_transparent_proxy_headers,
    enrich_public_ips_asn,
    probe_cloud_container_service,
    probe_wpad_and_proxy,
)
from dlm_network.deep_recon import (
    audit_tls_and_starttls,
    fetch_upnp_xml_descriptions,
    fingerprint_tcp_service,
    probe_active_mdns_browse,
    probe_active_multicast_and_arp,
    probe_dnssec_and_split_horizon,
    probe_netbios_node_status,
    probe_snmp_mib_triage,
    probe_snmpv3_engine_id,
)
from dlm_network.interface_mgr import CommandTimeoutError
from dlm_network.peak_recon import (
    deep_dns_intel,
    deep_snmp_enum,
    deep_ssh_audit,
    deep_tls_posture,
    detect_http_tech_stack,
)
from dlm_network.utils import PolicyRouteGuard, is_local_or_cgnat_ipv4

logger = logging.getLogger("dlm_network.metadata_probe")

DEFAULT_SRV_PREFIXES = [
    "_http._tcp",
    "_https._tcp",
    "_dns._udp",
    "_ntp._udp",
    "_ldap._tcp",
    "_kerberos._tcp",
    "_captive._tcp",
]

DEFAULT_PORT_SCAN_PORTS = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 123, 135, 139, 143, 161, 389, 443, 445,
    465, 502, 514, 554, 587, 636, 993, 995, 1433, 1521, 1883, 2049, 2375, 2376,
    2379, 3000, 3128, 3306, 3389, 4443, 4840, 5000, 5060, 5432, 5601, 5672, 5900,
    5985, 5986, 6379, 6443, 7001, 8000, 8006, 8080, 8081, 8086, 8088, 8090, 8443,
    8500, 8883, 8888, 9000, 9042, 9090, 9092, 9100, 9200, 9443, 10000, 10250,
    11211, 27017,
]

PORT_PROFILES: dict[str, list[int]] = {
    "fast": [
        21, 22, 23, 53, 80, 139, 443, 445, 554, 1883,
        3128, 3389, 5000, 5900, 8000, 8080, 8081, 8443, 8888, 9000,
    ],
    "standard": [
        21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445,
        502, 554, 587, 636, 993, 995, 1433, 1883, 2049, 2375, 3000, 3128,
        3306, 3389, 5000, 5060, 5432, 5900, 5985, 6379, 6443, 8000, 8006,
        8080, 8081, 8443, 8883, 8888, 9000, 9090, 9200, 10250, 27017,
    ],
    "deep": [
        # Core / File / Mail / Auth / AD / RPC
        20, 21, 22, 23, 25, 26, 42, 43, 53, 69, 79, 80, 81, 82, 83, 84, 85, 88, 89, 90,
        106, 110, 111, 113, 119, 123, 135, 137, 139, 143, 161, 162, 179, 199, 264, 311,
        389, 427, 443, 444, 445, 464, 465, 500, 512, 513, 514, 515, 543, 544, 548, 554,
        587, 593, 623, 631, 636, 646, 808, 873, 902, 912, 989, 990, 992, 993, 995, 1025,
        1026, 1080, 1099, 1194, 1241, 1311, 1701, 1812, 1813, 2000, 3268, 3269, 3690,
        # Databases / Queues / Caching / Storage
        1433, 1434, 1521, 1583, 1883, 2049, 2181, 2483, 2484, 3306, 3307, 4369, 5432,
        5433, 5672, 6379, 9042, 9092, 11211, 11214, 15672, 15674, 27017, 27018, 28017, 61616,
        # Cloud / Container / Monitoring / DevOps / Web-Admin / CI
        2082, 2083, 2086, 2087, 2375, 2376, 2379, 2380, 3000, 3128, 3129, 3478, 4000,
        4040, 4200, 4243, 4500, 4567, 4711, 4840, 4848, 5000, 5001, 5009, 5040, 5222,
        5357, 5555, 5600, 5601, 6080, 6443, 6667, 7001, 7002, 7077, 7080, 7443, 7474,
        7547, 7777, 8000, 8001, 8002, 8006, 8008, 8009, 8010, 8043, 8069, 8080, 8081,
        8082, 8083, 8084, 8085, 8086, 8088, 8089, 8090, 8091, 8096, 8161, 8181, 8200,
        8222, 8300, 8333, 8383, 8400, 8443, 8444, 8500, 8545, 8686, 8761, 8800, 8834,
        8880, 8883, 8888, 8983, 9000, 9001, 9002, 9043, 9080, 9090, 9091, 9100, 9180,
        9200, 9300, 9418, 9443, 9600, 9990, 9999, 10000, 10050, 10051, 10250, 10255,
        10256, 10443, 16992, 16993, 32400,
        # Remote / VoIP / OT / SCADA / Streaming / UPnP
        102, 502, 1720, 1723, 1755, 1935, 2222, 2223, 2404, 3389, 4443, 4786, 4899,
        5004, 5060, 5061, 5800, 5900, 5901, 5902, 5985, 5986, 6000, 6001, 20000, 44818,
        49152, 49153, 49154,
    ],
    "peak": [
        # Core / File / Mail / Auth / AD / RPC / Legacy / Network Gear
        7, 9, 13, 17, 19, 20, 21, 22, 23, 24, 25, 26, 37, 42, 43, 49, 53, 69, 70, 79,
        80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 99, 102, 106, 109, 110, 111, 113,
        119, 123, 135, 137, 139, 143, 144, 161, 162, 179, 199, 211, 212, 254, 255, 256,
        264, 280, 311, 389, 427, 443, 444, 445, 464, 465, 497, 500, 512, 513, 514, 515,
        524, 540, 543, 544, 548, 554, 555, 563, 587, 593, 623, 631, 636, 646, 648, 666,
        667, 683, 687, 691, 700, 705, 749, 771, 783, 800, 808, 843, 853, 873, 888, 900,
        901, 902, 903, 911, 912, 981, 987, 989, 990, 992, 993, 995, 999, 1000, 1024,
        1025, 1026, 1027, 1028, 1029, 1041, 1044, 1080, 1098, 1099, 1100, 1110, 1121,
        1123, 1194, 1200, 1214, 1234, 1241, 1311, 1352, 1414, 1433, 1434, 1494, 1521,
        1524, 1583, 1600, 1604, 1701, 1719, 1720, 1723, 1755, 1801, 1812, 1813, 1883,
        1900, 1935, 1947, 1984, 2000, 2001, 2002, 2020, 2030, 2049, 2067, 2077, 2078,
        2082, 2083, 2086, 2087, 2095, 2096, 2100, 2103, 2121, 2181, 2222, 2223, 2224,
        2301, 2375, 2376, 2377, 2379, 2380, 2381, 2404, 2483, 2484, 2525, 2601, 2604,
        2638, 2701, 2869, 2967, 3000, 3001, 3005, 3050, 3071, 3128, 3129, 3260, 3268,
        3269, 3306, 3307, 3333, 3389, 3478, 3479, 3690, 3780, 3790, 4000, 4001, 4040,
        4100, 4200, 4243, 4369, 4443, 4444, 4445, 4500, 4505, 4506, 4567, 4662, 4711,
        4786, 4840, 4848, 4899, 4949, 5000, 5001, 5004, 5009, 5020, 5040, 5050, 5060,
        5061, 5080, 5093, 5190, 5222, 5223, 5269, 5353, 5355, 5357, 5432, 5433, 5500,
        5555, 5560, 5600, 5601, 5631, 5666, 5672, 5800, 5801, 5900, 5901, 5902, 5903,
        5984, 5985, 5986, 6000, 6001, 6002, 6080, 6112, 6129, 6379, 6380, 6443, 6514,
        6566, 6666, 6667, 6697, 7000, 7001, 7002, 7070, 7077, 7080, 7170, 7272, 7443,
        7474, 7547, 7687, 7777, 7778, 7937, 7938, 8000, 8001, 8002, 8006, 8007, 8008,
        8009, 8010, 8011, 8014, 8020, 8043, 8060, 8069, 8080, 8081, 8082, 8083, 8084,
        8085, 8086, 8087, 8088, 8089, 8090, 8091, 8096, 8118, 8161, 8180, 8181, 8200,
        8222, 8291, 8300, 8333, 8383, 8400, 8443, 8444, 8500, 8530, 8531, 8545, 8686,
        8761, 8800, 8834, 8843, 8880, 8883, 8888, 8983, 9000, 9001, 9002, 9009, 9042,
        9043, 9060, 9080, 9090, 9091, 9092, 9100, 9160, 9180, 9200, 9300, 9418, 9443,
        9530, 9600, 9870, 9990, 9999, 10000, 10001, 10050, 10051, 10250, 10255, 10256,
        10443, 11211, 11214, 15672, 15674, 16992, 16993, 20000, 27017, 27018, 28017,
        32400, 37777, 44818, 47808, 49152, 49153, 49154, 50000, 50070, 50090, 61616,
    ],
    "full": list(range(1, 65536)),
}


def resolve_port_profile(profile_name: Optional[str]) -> list[int]:
    """Löst ein benanntes Port-Profil (`fast`, `standard`, `deep`, `full`) in eine sortierte Portliste auf."""
    key = (profile_name or "standard").strip().lower()
    if key not in PORT_PROFILES:
        raise ValueError(f"Unbekanntes Port-Profil '{profile_name}'. Erlaubt: {', '.join(PORT_PROFILES.keys())}")
    return sorted(set(PORT_PROFILES[key]))

COMMON_SERVICE_NAMES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "dns",
    69: "tftp",
    80: "http",
    123: "ntp",
    139: "netbios-ssn",
    161: "snmp",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    502: "modbus",
    514: "syslog",
    554: "rtsp",
    587: "submission",
    623: "ipmi",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "mssql",
    1521: "oracle",
    1883: "mqtt",
    1900: "ssdp",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    2379: "etcd",
    3000: "grafana/dev",
    3128: "http-proxy",
    3268: "ldap-gc",
    3306: "mysql",
    3389: "rdp",
    4840: "opc-ua",
    5000: "upnp/http-alt",
    5060: "sip",
    5353: "mdns",
    5432: "postgresql",
    5601: "kibana",
    5672: "amqp",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm-tls",
    6379: "redis",
    6443: "kubernetes-api",
    7001: "weblogic",
    8000: "http-alt",
    8006: "proxmox-ve",
    8080: "http-proxy/alt",
    8081: "http-alt",
    8086: "influxdb",
    8200: "vault",
    8443: "https-alt",
    8500: "consul",
    8883: "mqtts",
    8888: "http-alt",
    9000: "http-alt",
    9090: "prometheus",
    9092: "kafka",
    9100: "node-exporter",
    9200: "elasticsearch",
    9443: "https-alt",
    10000: "webmin",
    10250: "kubelet",
    11211: "memcached",
    15672: "rabbitmq-mgmt",
    27017: "mongodb",
    44818: "ethernet-ip",
}


def _resolve_service_name(port: int, proto: str = "tcp") -> str:
    if port in COMMON_SERVICE_NAMES:
        return COMMON_SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return "unbekannt"


def mmh3_32_signed(data: bytes, seed: int = 0) -> int:
    """Reine Python-Implementierung von MurmurHash3 (32-bit signed, Shodan-Favicon-Hash-kompatibel)."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4

    for i in range(nblocks):
        k1 = struct.unpack_from("<I", data, i * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_idx = nblocks * 4
    tail_len = length & 3
    k1 = 0
    if tail_len >= 3:
        k1 ^= data[tail_idx + 2] << 16
    if tail_len >= 2:
        k1 ^= data[tail_idx + 1] << 8
    if tail_len >= 1:
        k1 ^= data[tail_idx]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if (h1 & 0x80000000) else h1


def compute_shodan_favicon_hash(favicon_bytes: bytes) -> int:
    """Berechnet den Shodan-kompatiblen Favicon-MMH3-Hash (Base64 mit Zeilenumbrüchen -> mmh3_32)."""
    b64 = base64.encodebytes(favicon_bytes)
    return mmh3_32_signed(b64)


class ProbeError(RuntimeError):
    """Fehler während der Phase-4-Inspektion."""


def _parse_http_headers(raw_headers: str) -> dict[str, Any]:
    lines = [ln.rstrip("\r\n") for ln in raw_headers.splitlines() if ln.strip()]
    status_line = lines[0] if lines else ""
    headers: list[dict[str, str]] = []
    headers_map: dict[str, list[str]] = {}
    cookies: list[str] = []
    location: Optional[str] = None

    for line in lines[1:]:
        if ":" not in line:
            continue
        name, val = line.split(":", 1)
        name_clean = name.strip()
        val_clean = val.strip()
        headers.append({"name": name_clean, "value": val_clean})
        key_l = name_clean.lower()
        headers_map.setdefault(key_l, []).append(val_clean)
        if key_l == "set-cookie":
            cookies.append(val_clean)
        elif key_l == "location":
            location = val_clean

    return {
        "status_line": status_line,
        "headers": headers,
        "headers_map": headers_map,
        "location": location,
        "cookies": cookies,
    }


def _extract_html_redirect_urls(body_text: str, base_url: str) -> list[str]:
    targets: list[str] = []
    if not body_text:
        return targets

    for m in re.finditer(
        r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\'][^"\']*url\s*=\s*([^"\';>\s]+)',
        body_text,
        flags=re.IGNORECASE,
    ):
        targets.append(urljoin(base_url, m.group(1).strip()))

    for m in re.finditer(
        r'(?:window\.)?location(?:\.href)?\s*=\s*["\']([^"\']+)["\']|'
        r'(?:window\.)?location\.replace\(\s*["\']([^"\']+)["\']\s*\)',
        body_text,
        flags=re.IGNORECASE,
    ):
        raw = m.group(1) or m.group(2)
        if raw:
            targets.append(urljoin(base_url, raw.strip()))

    for m in re.finditer(
        r'<form[^>]+action=["\'](https?://[^"\']+)["\']',
        body_text,
        flags=re.IGNORECASE,
    ):
        targets.append(m.group(1).strip())

    deduped: list[str] = []
    for url in targets:
        if url not in deduped:
            deduped.append(url)
    return deduped


def _parse_openssl_x509_output(x509_text: str, s_client_text: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "subject": None,
        "common_name": None,
        "issuer": None,
        "sans": [],
        "not_before": None,
        "not_after": None,
        "is_currently_valid": None,
        "serial": None,
        "sha256_fingerprint": None,
        "tls_protocol": None,
        "tls_cipher": None,
        "verify_return_code": None,
    }

    for line in x509_text.splitlines():
        s = line.strip()
        if s.startswith("subject="):
            info["subject"] = s[len("subject=") :].strip()
            m_cn = re.search(r"(?:^|,\s*)CN=([^,]+)", info["subject"])
            if m_cn:
                info["common_name"] = m_cn.group(1).strip()
        elif s.startswith("issuer="):
            info["issuer"] = s[len("issuer=") :].strip()
        elif s.startswith("notBefore="):
            info["not_before"] = s[len("notBefore=") :].strip()
        elif s.startswith("notAfter="):
            info["not_after"] = s[len("notAfter=") :].strip()
        elif s.startswith("serial="):
            info["serial"] = s[len("serial=") :].strip()
        elif "Fingerprint=" in s:
            info["sha256_fingerprint"] = s.split("Fingerprint=", 1)[1].strip()
        elif "DNS:" in s or "IP Address:" in s or "URI:" in s:
            for token in s.split(","):
                tok = token.strip()
                if tok.startswith(("DNS:", "IP Address:", "URI:")):
                    info["sans"].append(tok)

    if info["not_before"] and info["not_after"]:
        try:
            fmt = "%b %d %H:%M:%S %Y %Z"
            nb = datetime.strptime(info["not_before"], fmt).replace(tzinfo=timezone.utc)
            na = datetime.strptime(info["not_after"], fmt).replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            info["is_currently_valid"] = nb <= now <= na
        except ValueError:
            pass

    m_proto = re.search(r"Protocol\s*:\s*([^\r\n]+)", s_client_text)
    if m_proto:
        info["tls_protocol"] = m_proto.group(1).strip()
    m_cipher = re.search(r"Cipher\s*:\s*([^\r\n]+)", s_client_text)
    if m_cipher:
        info["tls_cipher"] = m_cipher.group(1).strip()
    m_verify = re.search(r"Verify return code:\s*([^\r\n]+)", s_client_text)
    if m_verify:
        info["verify_return_code"] = m_verify.group(1).strip()

    return info


def _parse_dig_answer_lines(raw_output: str) -> tuple[str, list[dict[str, str]]]:
    status = "UNKNOWN"
    m_status = re.search(r"status:\s*([A-Z]+)", raw_output)
    if m_status:
        status = m_status.group(1)

    records: list[dict[str, str]] = []
    for line in raw_output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        parts = stripped.split(None, 4)
        if len(parts) >= 5:
            records.append(
                {
                    "owner": parts[0].rstrip("."),
                    "ttl": parts[1],
                    "class": parts[2],
                    "type": parts[3],
                    "rdata": parts[4].strip(),
                }
            )
    return status, records


class MetadataProber:
    """Führt Phase 4 profilabhängig aus (`passive`, `recon`, `ctf-active`)."""

    def __init__(
        self,
        interface: str,
        profile: str = "recon",
        connectivity_check_url: str = "http://connectivitycheck.gstatic.com/generate_204",
        fallback_connectivity_urls: Optional[list[str]] = None,
        user_agent: str = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
        max_body_bytes: int = 65536,
        http_timeout: int = 15,
        tls_timeout: int = 10,
        dns_timeout: int = 10,
        traceroute_timeout: int = 20,
        dns_srv_prefixes: Optional[list[str]] = None,
        port_scan_cfg: Optional[dict[str, Any]] = None,
        ctf_active_cfg: Optional[dict[str, Any]] = None,
        use_policy_routing: bool = True,
        timeout_scale: float = 1.0,
    ) -> None:
        self.timeout_scale = max(0.25, min(5.0, float(timeout_scale or 1.0)))
        ts = self.timeout_scale
        self.interface = interface
        self.profile = profile
        self.connectivity_check_url = connectivity_check_url
        self.fallback_connectivity_urls = fallback_connectivity_urls or []
        self.user_agent = user_agent
        self.max_body_bytes = max_body_bytes
        self.http_timeout = max(5, int(round(http_timeout * ts)))
        self.tls_timeout = max(5, int(round(tls_timeout * ts)))
        self.dns_timeout = max(5, int(round(dns_timeout * ts)))
        self.traceroute_timeout = max(10, int(round(traceroute_timeout * ts)))
        self.dns_srv_prefixes = dns_srv_prefixes or list(DEFAULT_SRV_PREFIXES)
        self.use_policy_routing = use_policy_routing

        ps = port_scan_cfg or {}
        self.port_scan_enabled = bool(ps.get("enabled", True))
        self.port_scan_ports = [int(p) for p in (ps.get("ports") or DEFAULT_PORT_SCAN_PORTS) if 1 <= int(p) <= 65535]
        self.port_scan_timeout = min(3.0, round(float(ps.get("connect_timeout_sec", 1.0)) * min(2.5, ts), 2))
        self.port_scan_rate_limit_ms = max(0, int(ps.get("rate_limit_ms", 10)))
        self.port_scan_concurrency = max(1, min(96, int(ps.get("concurrency", 48))))
        self.port_scan_include_passive = bool(ps.get("include_passive_hosts", False))
        self.port_scan_max_hosts = max(1, int(ps.get("max_hosts", 8)))
        # Optionaler Einsatzfreigabe-Filter: nur erlaubte Ziel-IPs werden aktiv geprüft
        self.engagement_allows_ip = ps.get("engagement_allows_ip")

        ca = ctf_active_cfg or {}
        self.banner_grab_enabled = bool(ca.get("banner_grab", True))
        self.banner_timeout_sec = min(6.0, round(float(ca.get("banner_timeout_sec", 2.0)) * ts, 2))
        self.http_fingerprint_enabled = bool(ca.get("http_fingerprint", True))
        udp_cfg = ca.get("udp_probes") or {}
        self.udp_probes_enabled = bool(udp_cfg.get("enabled", True))
        self.udp_probe_ports = [int(p) for p in (udp_cfg.get("ports") or [53, 69, 123, 137, 161, 500, 1900, 5353])]
        self.udp_snmp_community = str(udp_cfg.get("snmp_community", "public"))
        self.udp_timeout_sec = min(5.0, round(float(udp_cfg.get("timeout_sec", 1.5)) * ts, 2))
        self.dns_axfr_enabled = bool(ca.get("dns_axfr", True))
        self.dns_version_bind_enabled = bool(ca.get("dns_version_bind", True))
        self.traceroute_enabled = bool(ca.get("traceroute", True))
        self.traceroute_max_hops = min(30, max(10, int(round(int(ca.get("traceroute_max_hops", 10)) * ts))))
        self.path_mtu_enabled = bool(ca.get("path_mtu", True))
        self.client_isolation_enabled = bool(ca.get("client_isolation", True))
        self.ipv6_active_enabled = bool(ca.get("ipv6_active", True))
        self.ldap_rootdse_enabled = bool(ca.get("ldap_rootdse", True))
        egress_cfg = ca.get("egress_check") or {}
        self.egress_enabled = bool(egress_cfg.get("enabled", True))
        self.egress_target_ip = str(egress_cfg.get("target_ip", "1.1.1.1"))
        self.egress_ports = list(
            egress_cfg.get("ports")
            or [
                {"port": 53, "protocol": "udp"},
                {"port": 53, "protocol": "tcp"},
                {"port": 80, "protocol": "tcp"},
                {"port": 443, "protocol": "tcp"},
                {"port": 123, "protocol": "udp"},
            ]
        )

    # ------------------------------------------------------------------
    # Multi-Homing-fähige DNS-Auflösung (UDP + TCP Fallback + alle DHCP-DNS)
    # ------------------------------------------------------------------
    def _resolve_host_via_dhcp_dns(
        self,
        host: str,
        dhcp_dns_servers: list[str],
        source_ip: Optional[str] = None,
    ) -> Optional[str]:
        try:
            ipaddress.IPv4Address(host)
            return host
        except ValueError:
            pass
        if not dhcp_dns_servers or not shutil.which("dig"):
            return None

        for resolver in dhcp_dns_servers:
            for use_tcp in (False, True):
                cmd = ["dig", "+short", "+time=3", "+tries=1"]
                if use_tcp:
                    cmd.append("+tcp")
                if source_ip:
                    cmd.extend(["-b", source_ip])
                cmd.extend([f"@{resolver}", host, "A"])
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=6, check=False)
                    for line in proc.stdout.splitlines():
                        candidate = line.strip()
                        try:
                            ipaddress.IPv4Address(candidate)
                            return candidate
                        except ValueError:
                            continue
                except subprocess.TimeoutExpired:
                    continue
        return None

    def _run_dig(
        self,
        resolvers: list[str],
        args: list[str],
        source_ip: Optional[str] = None,
    ) -> tuple[str, list[dict[str, str]], str, str]:
        """Führt `dig` mit automatischem TCP- und Secondary-Resolver-Fallback aus."""
        transcript_parts: list[str] = []
        last_status = "UNKNOWN"
        used_resolver = resolvers[0] if resolvers else ""

        for resolver in resolvers:
            for use_tcp in (False, True):
                cmd = [
                    "dig",
                    "+noall",
                    "+answer",
                    "+comments",
                    f"+time={max(2, min(4, self.dns_timeout))}",
                    "+tries=1",
                ]
                if use_tcp:
                    cmd.append("+tcp")
                if source_ip:
                    cmd.extend(["-b", source_ip])
                cmd.extend([f"@{resolver}", *args])

                try:
                    proc = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True, encoding="utf-8", errors="replace",
                        timeout=self.dns_timeout + 3,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    transcript_parts.append(f"; TIMEOUT für {' '.join(cmd)}\n")
                    last_status = "TIMEOUT"
                    continue

                status, records = _parse_dig_answer_lines(proc.stdout)
                header = f"=== {' '.join(cmd)} (rc={proc.returncode}, status={status}) ===\n"
                transcript_parts.append(header + proc.stdout + (proc.stderr or "") + "\n")
                last_status = status
                used_resolver = resolver

                if proc.returncode == 0 and status != "UNKNOWN":
                    return status, records, "\n".join(transcript_parts), used_resolver

        return last_status, [], "\n".join(transcript_parts), used_resolver

    # ------------------------------------------------------------------
    # HTTP Connectivity Check (Multi-Endpoint + DHCP-DNS --resolve) & RFC 8908 API
    # ------------------------------------------------------------------
    def _single_http_check(
        self,
        url: str,
        run_dir: Path,
        dhcp_dns_servers: list[str],
        source_ip: Optional[str],
        dhcp_opt114_uri: Optional[str],
    ) -> dict[str, Any]:
        headers_file = run_dir / "http_probe_headers.txt"
        body_file = run_dir / "http_probe_body.txt"

        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        resolved_ip = self._resolve_host_via_dhcp_dns(host, dhcp_dns_servers, source_ip=source_ip) if host else None

        cmd = [
            "curl",
            "--interface",
            self.interface,
            "--silent",
            "--show-error",
            "--max-time",
            str(self.http_timeout),
            "--max-redirs",
            "0",
            "--user-agent",
            self.user_agent,
            "--dump-header",
            str(headers_file),
            "--output",
            str(body_file),
            "--write-out",
            "%{http_code}\t%{remote_ip}\t%{remote_port}\t%{time_total}\t%{size_download}\t%{redirect_url}",
        ]
        if resolved_ip and host:
            cmd.extend(["--resolve", f"{host}:{port}:{resolved_ip}"])
        cmd.append(url)

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=self.http_timeout + 5, check=False)
        except subprocess.TimeoutExpired as exc:
            raise CommandTimeoutError(f"HTTP-Connectivity-Check Timeout nach {self.http_timeout}s") from exc

        meta_parts = proc.stdout.split("\t") if proc.stdout else []
        http_code_str = meta_parts[0].strip() if len(meta_parts) >= 1 else "000"
        remote_ip = meta_parts[1].strip() if len(meta_parts) >= 2 else ""
        remote_port = meta_parts[2].strip() if len(meta_parts) >= 3 else ""
        time_total = meta_parts[3].strip() if len(meta_parts) >= 4 else ""
        size_download = meta_parts[4].strip() if len(meta_parts) >= 5 else "0"
        curl_redirect_url = meta_parts[5].strip() if len(meta_parts) >= 6 else ""

        try:
            http_status_code = int(http_code_str)
        except ValueError:
            http_status_code = 0

        raw_headers = headers_file.read_text(encoding="utf-8", errors="replace") if headers_file.exists() else ""
        parsed_headers = _parse_http_headers(raw_headers)

        body_preview = ""
        if body_file.exists():
            body_preview = body_file.read_bytes()[: self.max_body_bytes].decode("utf-8", errors="replace")

        html_redirects = _extract_html_redirect_urls(body_preview, url)
        redirect_chain: list[str] = [url]
        location_url: Optional[str] = None
        if parsed_headers["location"]:
            location_url = urljoin(url, parsed_headers["location"])
            redirect_chain.append(location_url)
        elif curl_redirect_url:
            location_url = curl_redirect_url
            redirect_chain.append(location_url)
        for target in html_redirects:
            if target not in redirect_chain:
                redirect_chain.append(target)

        captive_portal_detected = False
        detection_reasons: list[str] = []
        if 300 <= http_status_code < 400 and location_url:
            captive_portal_detected = True
            detection_reasons.append(f"HTTP-Redirect ({http_status_code}) auf {location_url}")
        if html_redirects:
            captive_portal_detected = True
            detection_reasons.append(f"HTML/JS-Weiterleitung auf {html_redirects[0]}")
        if dhcp_opt114_uri:
            captive_portal_detected = True
            detection_reasons.append(f"DHCP Option 114 Captive-Portal-URI: {dhcp_opt114_uri}")
        if url.endswith("generate_204") and http_status_code not in (0, 204):
            captive_portal_detected = True
            detection_reasons.append(f"Unerwarteter HTTP-Status {http_status_code} statt 204 No Content")

        return {
            "request_url": url,
            "resolved_via_dhcp_dns": resolved_ip,
            "curl_returncode": proc.returncode,
            "curl_error": proc.stderr.strip() if proc.returncode != 0 else "",
            "http_status_code": http_status_code,
            "status_line": parsed_headers["status_line"],
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "response_time_sec": time_total,
            "body_size_bytes": size_download,
            "location": location_url,
            "html_redirect_urls": html_redirects,
            "dhcp_opt114_uri": dhcp_opt114_uri,
            "redirect_chain": redirect_chain,
            "captive_portal_detected": captive_portal_detected,
            "detection_reasons": detection_reasons,
            "headers": parsed_headers["headers"],
            "cookies": parsed_headers["cookies"],
            "headers_file": str(headers_file),
            "body_file": str(body_file),
        }

    def _probe_rfc8908_api(
        self,
        opt114_uri: str,
        dhcp_dns_servers: list[str],
        source_ip: Optional[str],
    ) -> Optional[dict[str, Any]]:
        """Fragt eine per DHCP Option 114 gemeldete RFC-8908-Captive-Portal-JSON-API ab."""
        if not opt114_uri or not shutil.which("curl"):
            return None
        parsed = urlparse(opt114_uri)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        resolved = self._resolve_host_via_dhcp_dns(host, dhcp_dns_servers, source_ip=source_ip) if host else None

        cmd = [
            "curl",
            "--interface",
            self.interface,
            "--silent",
            "--max-time",
            str(min(10, self.http_timeout)),
            "-k",
            "-H",
            "Accept: application/captive+json",
        ]
        if resolved and host:
            cmd.extend(["--resolve", f"{host}:{port}:{resolved}"])
        cmd.append(opt114_uri)

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=12, check=False)
            if proc.returncode == 0 and proc.stdout.strip().startswith("{"):
                return json.loads(proc.stdout)
        except Exception:  # noqa: BLE001
            pass
        return None

    def probe_http_captive_portal(
        self,
        run_dir: Path,
        dhcp_opt114_uri: Optional[str] = None,
        dhcp_dns_servers: Optional[list[str]] = None,
        source_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        if not shutil.which("curl"):
            raise ProbeError("'curl' ist auf dem System nicht installiert.")

        dns_list = dhcp_dns_servers or []
        urls_to_try = [self.connectivity_check_url, *self.fallback_connectivity_urls]
        last_res: dict[str, Any] = {}

        for url in urls_to_try:
            logger.info("HTTP-Connectivity-Check: %s", url)
            res = self._single_http_check(url, run_dir, dns_list, source_ip, dhcp_opt114_uri)
            last_res = res
            if res["http_status_code"] > 0:
                break

        if dhcp_opt114_uri:
            api_json = self._probe_rfc8908_api(dhcp_opt114_uri, dns_list, source_ip)
            if api_json is not None:
                last_res["rfc8908_api"] = api_json
                if api_json.get("user-portal-url") and api_json["user-portal-url"] not in last_res.get("redirect_chain", []):
                    last_res["redirect_chain"].append(api_json["user-portal-url"])

        return last_res

    # ------------------------------------------------------------------
    # TLS Zertifikatsauslese
    # ------------------------------------------------------------------
    def probe_tls_certificate(
        self,
        https_url: str,
        run_dir: Path,
        dhcp_dns_servers: Optional[list[str]] = None,
        source_ip: Optional[str] = None,
        out_filename: str = "tls_cert_raw.txt",
    ) -> dict[str, Any]:
        if not shutil.which("openssl"):
            raise ProbeError("'openssl' ist auf dem System nicht installiert.")

        parsed = urlparse(https_url)
        host = parsed.hostname
        port = parsed.port or 443
        if not host:
            return {"inspected": False, "reason": f"Ungültige HTTPS-URL: {https_url}"}

        resolved_ip = self._resolve_host_via_dhcp_dns(host, dhcp_dns_servers or [], source_ip=source_ip)
        connect_target = resolved_ip or host
        tls_raw_file = run_dir / out_filename

        s_client_cmd = [
            "openssl",
            "s_client",
            "-connect",
            f"{connect_target}:{port}",
            "-servername",
            host,
            "-showcerts",
        ]
        try:
            s_proc = subprocess.run(
                s_client_cmd,
                input="",
                capture_output=True,
                text=True, encoding="utf-8", errors="replace",
                timeout=self.tls_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CommandTimeoutError(f"TLS-Prüfung Timeout nach {self.tls_timeout}s für {host}:{port}") from exc

        tls_raw_file.write_text(f"{s_proc.stdout}\n--- STDERR ---\n{s_proc.stderr}", encoding="utf-8")

        m_pem = re.search(r"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)", s_proc.stdout, flags=re.DOTALL)
        if not m_pem:
            return {
                "inspected": False,
                "target_url": https_url,
                "host": host,
                "port": port,
                "raw_file": str(tls_raw_file),
                "reason": f"Kein PEM-Zertifikat von {host}:{port} erhalten (rc={s_proc.returncode}).",
            }

        x_proc = subprocess.run(
            [
                "openssl", "x509", "-noout", "-subject", "-issuer", "-dates",
                "-serial", "-fingerprint", "-sha256", "-ext", "subjectAltName", "-nameopt", "RFC2253",
            ],
            input=m_pem.group(1),
            capture_output=True,
            text=True, encoding="utf-8", errors="replace",
            timeout=10,
            check=False,
        )
        if x_proc.returncode != 0:
            return {
                "inspected": False,
                "target_url": https_url,
                "host": host,
                "port": port,
                "raw_file": str(tls_raw_file),
                "reason": f"openssl x509 fehlgeschlagen: {x_proc.stderr.strip()}",
            }

        cert_details = _parse_openssl_x509_output(x_proc.stdout, s_proc.stdout)
        cert_details.update(
            {
                "inspected": True,
                "target_url": https_url,
                "host": host,
                "port": port,
                "raw_file": str(tls_raw_file),
            }
        )
        return cert_details

    # ------------------------------------------------------------------
    # Read-only DNS + erweiterte CTF-DNS-Checks (`version.bind`, `AXFR`, `SOA/NS/MX/AAAA`)
    # ------------------------------------------------------------------
    def probe_dns_readonly(self, dhcp_info: dict[str, Any], run_dir: Path) -> dict[str, Any]:
        if not shutil.which("dig"):
            raise ProbeError("'dig' ist auf dem System nicht installiert.")

        dns_servers: list[str] = [s for s in dhcp_info.get("dns_servers", []) if s]
        gateways: list[str] = [g for g in dhcp_info.get("gateways", []) if g]
        dhcp_server_id = dhcp_info.get("dhcp_server_id")

        search_domains: list[str] = []
        if dhcp_info.get("domain_name"):
            search_domains.append(str(dhcp_info["domain_name"]).strip("."))
        for dom in dhcp_info.get("domain_search", []) or []:
            d = str(dom).strip(".")
            if d and d not in search_domains:
                search_domains.append(d)

        raw_log_path = run_dir / "dns_probe.txt"
        result: dict[str, Any] = {
            "resolver_used": dns_servers[0] if dns_servers else None,
            "all_dhcp_dns_servers": dns_servers,
            "search_domains": search_domains,
            "ptr_lookups": [],
            "domain_txt_lookups": [],
            "domain_srv_lookups": [],
            "ctf_extended": {},
            "raw_file": str(raw_log_path),
        }

        if not dns_servers:
            raw_log_path.write_text("; Kein DNS-Server zugewiesen.\n", encoding="utf-8")
            return result

        source_ip = dhcp_info.get("assigned_ip")
        raw_transcript: list[str] = []

        ptr_targets: list[tuple[str, str]] = []
        seen_ips: set[str] = set()
        for ip_s, role in [
            *[(gw, "Gateway") for gw in gateways],
            *[(d, "DNS-Server") for d in dns_servers],
            *(([(dhcp_server_id, "DHCP-Server")] if dhcp_server_id else [])),
        ]:
            if ip_s and ip_s not in seen_ips:
                ptr_targets.append((ip_s, role))
                seen_ips.add(ip_s)

        for ip_addr, role in ptr_targets:
            status, records, chunk, used_res = self._run_dig(dns_servers, ["-x", ip_addr], source_ip=source_ip)
            raw_transcript.append(chunk)
            result["ptr_lookups"].append(
                {"ip": ip_addr, "role": role, "resolver": used_res, "status": status, "records": records}
            )

        for domain in search_domains:
            status, records, chunk, used_res = self._run_dig(dns_servers, [domain, "TXT"], source_ip=source_ip)
            raw_transcript.append(chunk)
            result["domain_txt_lookups"].append(
                {"domain": domain, "resolver": used_res, "status": status, "records": records}
            )

            for prefix in self.dns_srv_prefixes:
                srv_qname = f"{prefix}.{domain}"
                status_s, records_s, chunk_s, used_res_s = self._run_dig(dns_servers, [srv_qname, "SRV"], source_ip=source_ip)
                raw_transcript.append(chunk_s)
                result["domain_srv_lookups"].append(
                    {"query": srv_qname, "domain": domain, "resolver": used_res_s, "status": status_s, "records": records_s}
                )

        # Erweiterte DNS-Checks im Profil `ctf-active`
        if self.profile == "ctf-active":
            ext: dict[str, Any] = {"version_bind": [], "extra_records": [], "axfr_attempts": []}
            if self.dns_version_bind_enabled:
                st_v, rec_v, ch_v, used_v = self._run_dig(
                    dns_servers, ["version.bind", "TXT", "CHAOS"], source_ip=source_ip
                )
                raw_transcript.append(ch_v)
                if rec_v:
                    ext["version_bind"].append({"resolver": used_v, "status": st_v, "records": rec_v})

            for domain in search_domains:
                for rtype in ("SOA", "NS", "MX", "AAAA"):
                    st_e, rec_e, ch_e, used_e = self._run_dig(dns_servers, [domain, rtype], source_ip=source_ip)
                    raw_transcript.append(ch_e)
                    if rec_e:
                        ext["extra_records"].append(
                            {"domain": domain, "type": rtype, "resolver": used_e, "records": rec_e}
                        )
                if self.dns_axfr_enabled:
                    st_ax, rec_ax, ch_ax, used_ax = self._run_dig(dns_servers, [domain, "AXFR"], source_ip=source_ip)
                    raw_transcript.append(ch_ax)
                    ext["axfr_attempts"].append(
                        {
                            "domain": domain,
                            "resolver": used_ax,
                            "status": st_ax,
                            "allowed": len(rec_ax) > 0,
                            "record_count": len(rec_ax),
                            "sample_records": rec_ax[:25],
                        }
                    )
            result["ctf_extended"] = ext

        raw_log_path.write_text("\n".join(raw_transcript), encoding="utf-8")
        return result

    # ------------------------------------------------------------------
    # Paralleler, rate-limitierter TCP-Port-Scan
    # ------------------------------------------------------------------
    def _make_bound_socket(self, sock_type: int, assigned_ip: Optional[str], timeout: float) -> socket.socket:
        sock = socket.socket(socket.AF_INET, sock_type)
        sock.settimeout(timeout)
        if hasattr(socket, "SO_BINDTODEVICE") and self.interface:
            try:
                sock.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_BINDTODEVICE,
                    self.interface.encode("utf-8") + b"\x00",
                )
            except OSError:
                pass
        if assigned_ip:
            try:
                sock.bind((assigned_ip, 0))
            except OSError:
                pass
        return sock

    def probe_tcp_ports_noninvasive(
        self,
        dhcp_info: dict[str, Any],
        http_result: dict[str, Any],
        run_dir: Path,
        passive_hosts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        raw_file = run_dir / "port_scan.txt"
        if not self.port_scan_enabled:
            return {"enabled": False, "reason": "Deaktiviert in target.yaml.", "hosts": [], "raw_file": None}

        assigned_ip = dhcp_info.get("assigned_ip")
        dhcp_dns_list = [d for d in (dhcp_info.get("dns_servers") or []) if d]

        target_roles: dict[str, list[str]] = {}

        def _add_target(ip_str: Optional[str], role: str) -> None:
            if not ip_str or ip_str == assigned_ip:
                return
            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
                if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_loopback:
                    return
            except ValueError:
                return
            if self.engagement_allows_ip is not None and not self.engagement_allows_ip(ip_str):
                return  # Außerhalb der Einsatzfreigabe -> kein aktiver Kontakt
            target_roles.setdefault(ip_str, [])
            if role not in target_roles[ip_str]:
                target_roles[ip_str].append(role)

        for gw in dhcp_info.get("gateways") or []:
            _add_target(gw, "Gateway")
        for dns_ip in dhcp_dns_list:
            _add_target(dns_ip, "DNS-Server")
        _add_target(dhcp_info.get("dhcp_server_id"), "DHCP-Server")

        portal_remote_ip = http_result.get("remote_ip")
        if portal_remote_ip and is_local_or_cgnat_ipv4(portal_remote_ip):
            _add_target(portal_remote_ip, "Captive-Portal")

        for portal_url in [http_result.get("location"), http_result.get("dhcp_opt114_uri")]:
            if not portal_url:
                continue
            p_host = urlparse(str(portal_url)).hostname
            if p_host:
                resolved = self._resolve_host_via_dhcp_dns(p_host, dhcp_dns_list, source_ip=assigned_ip)
                if resolved and is_local_or_cgnat_ipv4(resolved):
                    _add_target(resolved, f"Captive-Portal ({p_host})")

        if self.port_scan_include_passive and passive_hosts:
            for h in passive_hosts:
                h_ip = h.get("ip")
                if h_ip and is_local_or_cgnat_ipv4(h_ip):
                    _add_target(h_ip, "Passiver Host")

        selected_ips = list(target_roles.keys())[: self.port_scan_max_hosts]
        ports = sorted(set(self.port_scan_ports))

        pace_lock = threading.Lock()
        next_slot = [0.0]
        delay_sec = self.port_scan_rate_limit_ms / 1000.0

        def _probe_one(ip_addr: str, port: int) -> tuple[str, int, str, float]:
            if delay_sec > 0:
                with pace_lock:
                    now = time.monotonic()
                    wait = max(0.0, next_slot[0] - now)
                    next_slot[0] = max(now, next_slot[0]) + delay_sec
                if wait > 0:
                    time.sleep(wait)

            sock = self._make_bound_socket(socket.SOCK_STREAM, assigned_ip, self.port_scan_timeout)
            try:
                t0 = time.monotonic()
                err = sock.connect_ex((ip_addr, port))
                lat = round((time.monotonic() - t0) * 1000.0, 2)
                if err == 0:
                    return ip_addr, port, "open", lat
                if err == 111:  # ECONNREFUSED
                    return ip_addr, port, "closed", lat
                return ip_addr, port, "filtered", lat
            except (socket.timeout, OSError):
                return ip_addr, port, "filtered", 0.0
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

        per_host_open: dict[str, list[dict[str, Any]]] = {ip: [] for ip in selected_ips}
        per_host_closed: dict[str, int] = {ip: 0 for ip in selected_ips}
        per_host_filtered: dict[str, int] = {ip: 0 for ip in selected_ips}

        tasks = [(ip, p) for ip in selected_ips for p in ports]
        with ThreadPoolExecutor(max_workers=self.port_scan_concurrency) as pool:
            futs = [pool.submit(_probe_one, ip, p) for ip, p in tasks]
            for fut in as_completed(futs):
                ip_addr, port, state, lat = fut.result()
                if state == "open":
                    per_host_open[ip_addr].append(
                        {
                            "port": port,
                            "protocol": "tcp",
                            "state": "open",
                            "service": _resolve_service_name(port),
                            "latency_ms": lat,
                        }
                    )
                elif state == "closed":
                    per_host_closed[ip_addr] += 1
                else:
                    per_host_filtered[ip_addr] += 1

        host_results: list[dict[str, Any]] = []
        raw_lines: list[str] = [
            f"# Paralleler TCP-Connect-Port-Scan (Interface: {self.interface}, Concurrency: {self.port_scan_concurrency})",
            f"# Ports ({len(ports)}): {', '.join(str(p) for p in ports)}",
            f"# Timeout: {self.port_scan_timeout}s | Rate-Limit: {self.port_scan_rate_limit_ms}ms",
            "",
        ]
        for ip_addr in selected_ips:
            open_sorted = sorted(per_host_open[ip_addr], key=lambda x: x["port"])
            raw_lines.append(f"=== Host {ip_addr} ({', '.join(target_roles[ip_addr])}) ===")
            if open_sorted:
                for op in open_sorted:
                    raw_lines.append(f"  {op['port']}/tcp  OPEN      {op['service']} ({op['latency_ms']} ms)")
            else:
                raw_lines.append("  (keine offenen Ports in der geprüften Portliste)")
            raw_lines.append(
                f"  Zusammenfassung: {len(open_sorted)} offen, {per_host_closed[ip_addr]} geschlossen, {per_host_filtered[ip_addr]} gefiltert\n"
            )
            host_results.append(
                {
                    "ip": ip_addr,
                    "roles": target_roles[ip_addr],
                    "ports_scanned": len(ports),
                    "open_ports": open_sorted,
                    "closed_count": per_host_closed[ip_addr],
                    "filtered_count": per_host_filtered[ip_addr],
                }
            )

        raw_file.write_text("\n".join(raw_lines), encoding="utf-8")
        return {
            "enabled": True,
            "method": f"TCP-Connect (parallel x{self.port_scan_concurrency}, rate-limited)",
            "ports_checked": ports,
            "connect_timeout_sec": self.port_scan_timeout,
            "rate_limit_ms": self.port_scan_rate_limit_ms,
            "hosts": host_results,
            "raw_file": str(raw_file),
        }

    # ------------------------------------------------------------------
    # Profil `ctf-active`: Banner-Grabbing, HTTP-Fingerprinting, UDP-Probes & Traceroute
    # ------------------------------------------------------------------
    def _grab_tcp_banner(self, ip_addr: str, port: int, assigned_ip: Optional[str]) -> dict[str, Any]:
        """Liest Service-Banner (Greeting oder HTTP-HEAD/Title) auf einem offenen TCP-Port."""
        info: dict[str, Any] = {"ip": ip_addr, "port": port, "service": _resolve_service_name(port), "banner": ""}
        sock = self._make_bound_socket(socket.SOCK_STREAM, assigned_ip, self.banner_timeout_sec)
        try:
            sock.connect((ip_addr, port))
            if port in (443, 8443):
                ctx = ssl._create_unverified_context()  # noqa: SLF001
                with ctx.wrap_socket(sock, server_hostname=ip_addr) as ssock:
                    ssock.sendall(f"HEAD / HTTP/1.1\r\nHost: {ip_addr}\r\nConnection: close\r\n\r\n".encode("ascii"))
                    data = ssock.recv(1024)
                    info["banner"] = data.decode("utf-8", errors="replace").strip()[:300]
            elif port in (80, 8000, 8080, 8081, 8888, 9000, 5000, 3128):
                sock.sendall(f"GET / HTTP/1.1\r\nHost: {ip_addr}\r\nUser-Agent: {self.user_agent}\r\nConnection: close\r\n\r\n".encode("ascii"))
                data = sock.recv(2048).decode("utf-8", errors="replace")
                m_srv = re.search(r"^Server:\s*(.+)$", data, flags=re.IGNORECASE | re.MULTILINE)
                m_title = re.search(r"<title[^>]*>(.*?)</title>", data, flags=re.IGNORECASE | re.DOTALL)
                status_l = data.splitlines()[0].strip() if data.splitlines() else ""
                parts = [p for p in [status_l, f"Server={m_srv.group(1).strip()}" if m_srv else "", f"Title={m_title.group(1).strip()[:80]}" if m_title else ""] if p]
                info["banner"] = " | ".join(parts)
            else:
                try:
                    data = sock.recv(512)
                except socket.timeout:
                    sock.sendall(b"\r\n")
                    data = sock.recv(512)
                info["banner"] = data.decode("utf-8", errors="replace").strip()[:250]
        except Exception as exc:  # noqa: BLE001
            info["error"] = str(exc)[:120]
        finally:
            try:
                sock.close()
            except OSError:
                pass
        return info

    def _probe_udp_services(self, target_ips: list[str], assigned_ip: Optional[str]) -> list[dict[str, Any]]:
        """Führt leichte, diagnostische UDP-Probes (NTP, SNMP sysDescr) gegen bis zu 8 priorisierte Hosts aus."""
        findings: list[dict[str, Any]] = []
        udp_host_limit = len(target_ips) if self.port_scan_max_hosts >= 128 else min(64, max(8, int(round(8 * self.timeout_scale))))
        for ip_addr in target_ips[:udp_host_limit]:
            # NTP Mode 3 (Client Request, 48 Bytes)
            if 123 in self.udp_probe_ports:
                sock = self._make_bound_socket(socket.SOCK_DGRAM, assigned_ip, self.udp_timeout_sec)
                try:
                    pkt = b"\x1b" + 47 * b"\x00"
                    sock.sendto(pkt, (ip_addr, 123))
                    data, _ = sock.recvfrom(256)
                    if len(data) >= 48:
                        stratum = data[1]
                        findings.append(
                            {"ip": ip_addr, "port": 123, "protocol": "udp", "service": "ntp", "detail": f"NTP-Antwort (Stratum {stratum})"}
                        )
                except OSError:
                    pass
                finally:
                    sock.close()

            # SNMPv2c sysDescr.0 (einzelne konfigurierte Read-only-Community, kein Brute-Force)
            if 161 in self.udp_probe_ports and shutil.which("snmpget"):
                try:
                    proc = subprocess.run(
                        [
                            "snmpget", "-v2c", "-c", self.udp_snmp_community,
                            "-t", str(max(1, int(self.udp_timeout_sec))), "-r", "0",
                            ip_addr, "1.3.6.1.2.1.1.1.0",
                        ],
                        capture_output=True,
                        text=True, encoding="utf-8", errors="replace",
                        timeout=4,
                        check=False,
                    )
                    if proc.returncode == 0 and proc.stdout.strip():
                        findings.append(
                            {
                                "ip": ip_addr,
                                "port": 161,
                                "protocol": "udp",
                                "service": "snmp",
                                "detail": proc.stdout.strip()[:220],
                            }
                        )
                except Exception:  # noqa: BLE001
                    pass
        return findings

    def _probe_traceroute(self, target_ip: str, run_dir: Path) -> dict[str, Any]:
        if not shutil.which("traceroute"):
            return {"executed": False, "reason": "'traceroute' nicht installiert."}

        # Zuerst Standard-Traceroute; falls fast nur Sterne (*), TCP-SYN-Traceroute (Port 443/80) versuchen
        def _run_tr(extra_args: list[str], method: str) -> tuple[list[dict[str, Any]], str]:
            cmd = ["traceroute", "-n", "-i", self.interface, "-m", str(self.traceroute_max_hops), "-w", "2", "-q", "1", *extra_args, target_ip]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=self.traceroute_timeout, check=False)
            except subprocess.TimeoutExpired:
                return [], f"; TIMEOUT ({method})\n"
            hops_out: list[dict[str, Any]] = []
            for line in proc.stdout.splitlines()[1:]:
                m = re.match(r"^\s*(\d+)\s+(\S+)(?:\s+([0-9.]+)\s*ms)?", line)
                if m:
                    hops_out.append({"hop": int(m.group(1)), "host": m.group(2), "rtt_ms": m.group(3) or "*"})
            return hops_out, f"=== {method} ===\n{proc.stdout}{proc.stderr}\n"

        hops, raw_out = _run_tr([], "UDP/ICMP")
        method_used = "UDP/ICMP"
        non_star = sum(1 for h in hops if h["host"] != "*")
        if non_star <= 1:
            tcp_hops, tcp_raw = _run_tr(["-T", "-p", "443"], "TCP-SYN:443")
            raw_out += tcp_raw
            if sum(1 for h in tcp_hops if h["host"] != "*") > non_star:
                hops = tcp_hops
                method_used = "TCP-SYN:443"

        (run_dir / "traceroute.txt").write_text(raw_out, encoding="utf-8")
        return {"executed": True, "method": method_used, "target": target_ip, "hops": hops}

    def _probe_path_mtu(self, target_ip: str) -> dict[str, Any]:
        """Ermittelt die effektive Path-MTU mittels DF-Bit-Ping (`ping -M do -s`)."""
        if not shutil.which("ping"):
            return {"executed": False}
        # Payload + 28 Bytes (20 IP + 8 ICMP) = Gesamt-MTU
        for payload in (1472, 1452, 1420, 1380, 1280, 1200):
            cmd = ["ping", "-c", "1", "-W", "1", "-I", self.interface, "-M", "do", "-s", str(payload), target_ip]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3, check=False)
                if proc.returncode == 0:
                    return {"executed": True, "target": target_ip, "path_mtu": payload + 28, "max_icmp_payload": payload}
            except subprocess.TimeoutExpired:
                continue
        return {"executed": True, "target": target_ip, "path_mtu": None, "note": "ICMP-Echo gefiltert oder MTU < 1228"}

    def probe_reverse_dns_sweep(self, ips: list[str], dhcp_dns_list: Optional[list[str]] = None) -> list[dict[str, str]]:
        """Führt rein lesende Reverse-DNS-(`PTR`)-Abfragen für alle entdeckten Ziel-IPs aus."""
        found: list[dict[str, str]] = []
        seen: set[str] = set()
        dns_srv = dhcp_dns_list[0] if dhcp_dns_list else None
        ptr_limit = len(ips) if self.port_scan_max_hosts >= 128 else min(128, max(16, int(round(16 * self.timeout_scale))))
        for ip_addr in ips[:ptr_limit]:
            if not ip_addr or ip_addr in seen:
                continue
            seen.add(ip_addr)
            ptr_name = ""
            if shutil.which("dig"):
                cmd = ["dig", "+short", f"+time={max(1, min(4, int(self.dns_timeout // 3 or 1)))}", "+tries=1"]
                if dns_srv:
                    cmd.append(f"@{dns_srv}")
                cmd.extend(["-x", ip_addr])
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=max(2, self.dns_timeout), check=False)
                    if proc.returncode == 0 and proc.stdout.strip():
                        ptr_name = proc.stdout.strip().splitlines()[0].rstrip(".")
                except Exception:  # noqa: BLE001
                    pass
            if not ptr_name:
                try:
                    old_to = socket.getdefaulttimeout()
                    socket.setdefaulttimeout(min(2.0, 0.8 * self.timeout_scale))
                    try:
                        host_res = socket.gethostbyaddr(ip_addr)
                        ptr_name = str(host_res[0]).rstrip(".")
                    finally:
                        socket.setdefaulttimeout(old_to)
                except OSError:
                    pass
            if ptr_name:
                found.append({"ip": ip_addr, "ptr": ptr_name})
        return found

    def probe_http_service_triage(
        self,
        host: str,
        port: int,
        use_tls: bool = False,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        """Tiefere, rein lesende HTTP-Service-Triage (Server, Title, Favicon-MMH3, Infra-Header, robots.txt, .well-known, Status-Pfade, OPTIONS, Security-Header)."""
        eff_timeout = float(timeout if timeout is not None else min(9.0, 3.0 * self.timeout_scale))
        scheme = "https" if use_tls else "http"
        result: dict[str, Any] = {
            "url": f"{scheme}://{host}:{port}/",
            "host": host,
            "port": port,
            "status": None,
            "server": "",
            "powered_by": "",
            "title": "",
            "allowed_methods": "",
            "security_headers": {},
            "infra_headers": {},
            "cors_origin": "",
            "robots_txt": None,
            "sitemap_xml": False,
            "well_known": [],
            "discovered_paths": [],
            "tech_stack": {"technologies": [], "cookie_issues": [], "cors_risk": "none"},
            "favicon_mmh3": None,
            "favicon_sha256": None,
        }

        def _req(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
            if use_tls:
                ctx = ssl._create_unverified_context()  # noqa: SLF001
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=eff_timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=eff_timeout)
            try:
                conn.request(method, path, headers={"User-Agent": self.user_agent, "Connection": "close"})
                resp = conn.getresponse()
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                body = resp.read(32768)
                return resp.status, hdrs, body
            finally:
                conn.close()

        try:
            st, hdrs, body = _req("GET", "/")
            result["status"] = st
            result["server"] = hdrs.get("server", "")
            result["powered_by"] = hdrs.get("x-powered-by", "")
            result["cors_origin"] = hdrs.get("access-control-allow-origin", "")
            for sh in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options"):
                if sh in hdrs:
                    result["security_headers"][sh] = hdrs[sh][:120]
            for ih in ("via", "x-forwarded-for", "x-cache", "x-amz-request-id", "cf-ray", "www-authenticate", "x-envoy-upstream-service-time"):
                if ih in hdrs:
                    result["infra_headers"][ih] = hdrs[ih][:120]
            body_txt = body.decode("utf-8", errors="replace")
            m_title = re.search(r"<title[^>]*>(.*?)</title>", body_txt, flags=re.IGNORECASE | re.DOTALL)
            if m_title:
                result["title"] = re.sub(r"\s+", " ", m_title.group(1)).strip()[:100]
            result["tech_stack"] = detect_http_tech_stack(hdrs, body_txt, result["title"])
        except Exception as exc:  # noqa: BLE001
            result["error"] = str(exc)[:120]
            return result

        # OPTIONS /
        try:
            _, ohdrs, _ = _req("OPTIONS", "/")
            result["allowed_methods"] = ohdrs.get("allow") or ohdrs.get("access-control-allow-methods") or ""
        except Exception:  # noqa: BLE001
            pass

        # robots.txt, sitemap.xml, .well-known
        try:
            st_r, _, body_r = _req("GET", "/robots.txt")
            if st_r == 200 and body_r:
                result["robots_txt"] = body_r.decode("utf-8", errors="replace").strip()[:300]
        except Exception:  # noqa: BLE001
            pass

        try:
            st_s, _, _ = _req("HEAD", "/sitemap.xml")
            result["sitemap_xml"] = st_s == 200
        except Exception:  # noqa: BLE001
            pass

        for wk in (
            "/.well-known/security.txt",
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/.well-known/assetlinks.json",
        ):
            try:
                st_w, _, _ = _req("HEAD", wk)
                if st_w == 200:
                    result["well_known"].append(wk)
            except Exception:  # noqa: BLE001
                pass

        # Rein lesende Status-/Doku-/API-Endpunkt-Prüfung (ohne Auth-Bypass/Brute-Force)
        for p_check in (
            "/health", "/healthz", "/status", "/metrics", "/api", "/api/v1",
            "/swagger.json", "/openapi.json", "/graphql", "/info", "/version",
            "/server-status", "/admin", "/login",
        ):
            try:
                st_p, phdrs, _ = _req("HEAD", p_check)
                if st_p == 405:
                    st_p, phdrs, _ = _req("GET", p_check)
                if st_p not in (404, 400, 410, 502, 503):
                    result["discovered_paths"].append(
                        {
                            "path": p_check,
                            "status": st_p,
                            "content_type": (phdrs.get("content-type") or "")[:60],
                            "location": (phdrs.get("location") or "")[:120],
                        }
                    )
            except Exception:  # noqa: BLE001
                pass

        # /favicon.ico -> MMH3 & SHA-256
        try:
            st_f, _, body_f = _req("GET", "/favicon.ico")
            if st_f == 200 and body_f:
                result["favicon_mmh3"] = compute_shodan_favicon_hash(body_f)
                result["favicon_sha256"] = hashlib.sha256(body_f).hexdigest()[:16]
        except Exception:  # noqa: BLE001
            pass

        return result

    def probe_ldap_rootdse(self, host: str, port: int = 389) -> dict[str, Any]:
        """Liest anonym das LDAP RootDSE (`namingContexts`, `defaultNamingContext`, `dnsHostName`) aus."""
        if shutil.which("ldapsearch"):
            try:
                proc = subprocess.run(
                    [
                        "ldapsearch", "-x", "-H", f"ldap://{host}:{port}",
                        "-s", "base", "-b", "",
                        "namingContexts", "defaultNamingContext", "dnsHostName", "supportedLDAPVersion",
                    ],
                    capture_output=True,
                    text=True, encoding="utf-8", errors="replace",
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    attrs: dict[str, list[str]] = {}
                    for line in proc.stdout.splitlines():
                        if ":" in line and not line.startswith("#"):
                            k, v = line.split(":", 1)
                            attrs.setdefault(k.strip(), []).append(v.strip())
                    return {"ip": host, "port": port, "accessible": True, "attributes": attrs}
            except Exception:  # noqa: BLE001
                pass
        return {"ip": host, "port": port, "accessible": False}

    def probe_client_isolation(
        self,
        assigned_ip: Optional[str],
        gateways: list[str],
        passive_hosts: Optional[list[dict[str, Any]]],
    ) -> dict[str, Any]:
        """Prüft schonend gegen bis zu 3 lokale Nachbar-Hosts, ob AP-/Switch-Client-Isolation aktiv ist."""
        if not shutil.which("ping") or not passive_hosts:
            return {"tested": False, "status": "inconclusive", "neighbors_tested": []}

        exclude = set(gateways or [])
        if assigned_ip:
            exclude.add(assigned_ip)

        iso_limit = min(32, max(3, int(round(6 * self.timeout_scale)))) if self.port_scan_max_hosts >= 128 else min(15, max(3, int(round(3 * self.timeout_scale))))
        candidates = [
            h["ip"] for h in passive_hosts
            if h.get("ip") and h["ip"] not in exclude and is_local_or_cgnat_ipv4(h["ip"])
        ][:iso_limit]
        if not candidates:
            return {"tested": False, "status": "inconclusive", "neighbors_tested": []}

        tested: list[dict[str, Any]] = []
        reachable_cnt = 0
        ping_wait = max(1, min(3, int(round(self.timeout_scale))))
        for nip in candidates:
            cmd = ["ping", "-c", "1", "-W", str(ping_wait), "-I", self.interface, nip]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=ping_wait + 3, check=False)
                ok = proc.returncode == 0
                if ok:
                    reachable_cnt += 1
                tested.append({"ip": nip, "icmp_reachable": ok})
            except subprocess.TimeoutExpired:
                tested.append({"ip": nip, "icmp_reachable": False})

        status = "client-to-client-allowed" if reachable_cnt > 0 else "likely-isolated"
        return {"tested": True, "status": status, "reachable_count": reachable_cnt, "neighbors_tested": tested}

    def probe_egress_matrix(self, assigned_ip: Optional[str]) -> list[dict[str, Any]]:
        """Prüft ausgehende Erreichbarkeit typischer Standard-Ports (Egress-Filtering-Matrix)."""
        results: list[dict[str, Any]] = []
        target = self.egress_target_ip

        for spec in self.egress_ports:
            port = int(spec["port"])
            proto = str(spec.get("protocol", "tcp")).lower()
            reachable = False
            detail = ""

            if proto == "tcp":
                sock = self._make_bound_socket(socket.SOCK_STREAM, assigned_ip, 1.5)
                try:
                    t0 = time.monotonic()
                    if sock.connect_ex((target, port)) == 0:
                        reachable = True
                        detail = f"TCP connect OK ({round((time.monotonic() - t0) * 1000, 1)} ms)"
                    else:
                        detail = "blocked / timeout"
                except OSError as exc:
                    detail = str(exc)[:60]
                finally:
                    sock.close()
            elif proto == "udp" and port == 53 and shutil.which("dig"):
                cmd = ["dig", "+short", "+time=2", "+tries=1"]
                if assigned_ip:
                    cmd.extend(["-b", assigned_ip])
                cmd.extend([f"@{target}", "cloudflare.com", "A"])
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=4, check=False)
                    if proc.returncode == 0 and proc.stdout.strip():
                        reachable = True
                        detail = f"DNS-Antwort: {proc.stdout.splitlines()[0].strip()}"
                    else:
                        detail = "blocked / timeout"
                except subprocess.TimeoutExpired:
                    detail = "timeout"
            elif proto == "udp" and port == 123:
                sock = self._make_bound_socket(socket.SOCK_DGRAM, assigned_ip, 1.5)
                try:
                    sock.sendto(b"\x1b" + 47 * b"\x00", (target, 123))
                    data, _ = sock.recvfrom(64)
                    if len(data) >= 48:
                        reachable = True
                        detail = f"NTP Stratum {data[1]}"
                except OSError:
                    detail = "blocked / timeout"
                finally:
                    sock.close()

            results.append({"target": target, "port": port, "protocol": proto, "reachable": reachable, "detail": detail})
        return results

    def probe_ipv6_active(self) -> dict[str, Any]:
        """Aktive IPv6-Link-Local-Discovery (`ff02::1`), Neighbor-Cache & EUI-64-MAC-Auswertung."""
        neighbors: list[dict[str, Any]] = []
        if shutil.which("ping") and self.interface:
            try:
                subprocess.run(
                    ["ping", "-6", "-c", "2", "-W", "1", f"ff02::1%{self.interface}"],
                    capture_output=True,
                    text=True, encoding="utf-8", errors="replace",
                    timeout=5,
                    check=False,
                )
            except Exception:  # noqa: BLE001
                pass

        if shutil.which("ip") and self.interface:
            try:
                proc = subprocess.run(
                    ["ip", "-6", "neigh", "show", "dev", self.interface],
                    capture_output=True,
                    text=True, encoding="utf-8", errors="replace",
                    timeout=5,
                    check=False,
                )
                for line in proc.stdout.splitlines():
                    parts = line.split()
                    if not parts:
                        continue
                    ip6 = parts[0]
                    mac = ""
                    if "lladdr" in parts:
                        idx = parts.index("lladdr")
                        if idx + 1 < len(parts):
                            mac = parts[idx + 1].lower()
                    state = parts[-1] if parts else ""
                    if state != "FAILED":
                        neighbors.append(
                            {
                                "ipv6": ip6,
                                "lladdr": mac,
                                "eui64_mac": extract_mac_from_eui64(ip6),
                                "state": state,
                            }
                        )
            except Exception:  # noqa: BLE001
                pass

        return {"neighbor_count": len(neighbors), "neighbors": neighbors[:50]}

    # ------------------------------------------------------------------
    # Orchestrierung Phase 4
    # ------------------------------------------------------------------
    def run_all_probes(
        self,
        dhcp_info: dict[str, Any],
        run_dir: Path,
        passive_hosts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        logger.info("=== Phase 4: Portal-, TLS-, DNS- & Port-Inspektion (Profil=%s) ===", self.profile)

        if self.profile == "passive":
            return {
                "profile": "passive",
                "skipped": True,
                "reason": "Profil 'passive' aktiv – keine aktiven Probes ausgeführt.",
                "http_probe": {},
                "tls_probe": {"inspected": False, "reason": "Profil 'passive'"},
                "dns_probe": {},
                "port_scan": {"enabled": False, "reason": "Profil 'passive'", "hosts": []},
            }

        opt114_uri = dhcp_info.get("pcap_analysis", {}).get("captive_portal_uri_opt114")
        dhcp_dns_list = [d for d in (dhcp_info.get("dns_servers") or []) if d]
        assigned_ip = dhcp_info.get("assigned_ip")
        gateway = (dhcp_info.get("gateways") or [None])[0]
        subnet_cidr = dhcp_info.get("subnet_cidr")

        guard = (
            PolicyRouteGuard(self.interface, assigned_ip, subnet_cidr, gateway)
            if self.use_policy_routing
            else PolicyRouteGuard(self.interface, None, None, None)
        )

        with guard:
            http_result = self.probe_http_captive_portal(
                run_dir=run_dir,
                dhcp_opt114_uri=opt114_uri,
                dhcp_dns_servers=dhcp_dns_list,
                source_ip=assigned_ip,
            )

            # Primäre HTTPS-Portal-URL prüfen
            https_candidates: list[str] = []
            for url in [
                http_result.get("location"),
                *(http_result.get("html_redirect_urls") or []),
                opt114_uri,
                (http_result.get("rfc8908_api") or {}).get("user-portal-url"),
            ]:
                if url and str(url).lower().startswith("https://") and str(url) not in https_candidates:
                    https_candidates.append(str(url))

            if https_candidates:
                try:
                    tls_result = self.probe_tls_certificate(
                        https_candidates[0],
                        run_dir=run_dir,
                        dhcp_dns_servers=dhcp_dns_list,
                        source_ip=assigned_ip,
                    )
                except CommandTimeoutError as exc:
                    tls_result = {"inspected": False, "target_url": https_candidates[0], "reason": str(exc)}
            else:
                tls_result = {
                    "inspected": False,
                    "reason": "Keine HTTPS-Portal-URL im Redirect oder in DHCP Option 114 erkannt.",
                }

            dns_result = self.probe_dns_readonly(dhcp_info=dhcp_info, run_dir=run_dir)
            port_scan_result = self.probe_tcp_ports_noninvasive(
                dhcp_info=dhcp_info,
                http_result=http_result,
                run_dir=run_dir,
                passive_hosts=passive_hosts,
            )

            # Zusätzliche TLS-Zertifikate auf allen gefundenen TLS-/HTTPS-Ports
            extra_tls: list[dict[str, Any]] = []
            tls_candidate_ports = {443, 465, 636, 993, 995, 4443, 7443, 8006, 8443, 8444, 9443, 10443, 16993}
            http_triage_ports = {
                80, 81, 82, 83, 84, 85, 443, 3000, 4443, 5000, 5601, 6080, 7001, 7080, 7443,
                8000, 8001, 8006, 8008, 8009, 8043, 8069, 8080, 8081, 8082, 8083, 8084, 8085,
                8088, 8089, 8090, 8091, 8096, 8181, 8222, 8443, 8444, 8888, 9000, 9001, 9043,
                9080, 9090, 9091, 9200, 9443, 9990, 10000, 10443, 16992, 16993, 32400,
            }
            for h in port_scan_result.get("hosts", []):
                for op in h.get("open_ports", []):
                    if op["port"] in tls_candidate_ports:
                        url = f"https://{h['ip']}:{op['port']}"
                        try:
                            cert = self.probe_tls_certificate(
                                url,
                                run_dir=run_dir,
                                dhcp_dns_servers=dhcp_dns_list,
                                source_ip=assigned_ip,
                                out_filename=f"tls_{h['ip']}_{op['port']}.txt",
                            )
                            if cert.get("inspected"):
                                extra_tls.append(cert)
                        except Exception:  # noqa: BLE001
                            pass

            ctf_active_results: dict[str, Any] = {}
            if self.profile == "ctf-active":
                banners: list[dict[str, Any]] = []
                service_fingerprints: list[dict[str, Any]] = []
                cloud_services: list[dict[str, Any]] = []
                tls_audits: list[dict[str, Any]] = []
                tls_postures: list[dict[str, Any]] = []
                ssh_audits: list[dict[str, Any]] = []
                http_triage: list[dict[str, Any]] = []
                ldap_results: list[dict[str, Any]] = []

                starttls_port_map = {21: "ftp", 25: "smtp", 110: "pop3", 143: "imap", 389: "ldap", 587: "smtp"}

                for h in port_scan_result.get("hosts", []):
                    for op in h.get("open_ports", []):
                        port_n = op["port"]
                        try:
                            if self.banner_grab_enabled:
                                banners.append(self._grab_tcp_banner(h["ip"], port_n, assigned_ip))
                                service_fingerprints.append(fingerprint_tcp_service(h["ip"], port_n, self.banner_timeout_sec))
                            if port_n in (22, 2222, 2223):
                                sa = deep_ssh_audit(h["ip"], port_n, timeout=min(5.0, self.banner_timeout_sec))
                                if sa.get("audited"):
                                    ssh_audits.append(sa)
                            c_svc = probe_cloud_container_service(h["ip"], port_n)
                            if c_svc is not None:
                                cloud_services.append(c_svc)
                            if port_n in tls_candidate_ports:
                                tls_audits.append(audit_tls_and_starttls(h["ip"], port_n, starttls_proto=None))
                                tp = deep_tls_posture(h["ip"], port_n, timeout=min(10.0, float(self.tls_timeout)))
                                if tp.get("audited"):
                                    tls_postures.append(tp)
                            elif port_n in starttls_port_map:
                                tls_audits.append(audit_tls_and_starttls(h["ip"], port_n, starttls_proto=starttls_port_map[port_n]))
                            if self.http_fingerprint_enabled and port_n in http_triage_ports:
                                http_triage.append(
                                    self.probe_http_service_triage(
                                        h["ip"], port_n, use_tls=(port_n in tls_candidate_ports)
                                    )
                                )
                            if self.ldap_rootdse_enabled and port_n == 389:
                                ldap_results.append(self.probe_ldap_rootdse(h["ip"], 389))
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("Active-Probe auf %s:%d fehlgeschlagen: %s", h["ip"], port_n, exc)

                udp_findings: list[dict[str, Any]] = []
                snmp_mibs: list[dict[str, Any]] = []
                snmp_sys_enum: list[dict[str, Any]] = []
                snmpv3_discovery: list[dict[str, Any]] = []
                netbios_status: list[dict[str, Any]] = []
                active_mdns: list[dict[str, Any]] = []
                reverse_dns_records: list[dict[str, str]] = []
                target_ips = [h["ip"] for h in port_scan_result.get("hosts", [])]
                reverse_dns_records = self.probe_reverse_dns_sweep(target_ips, dhcp_dns_list=dhcp_dns_list)
                peak_dns_intel = deep_dns_intel(
                    dns_result.get("search_domains", []),
                    dhcp_dns_list,
                    timeout=max(3, min(8, int(self.dns_timeout // 3 or 3))),
                )
                if self.udp_probes_enabled:
                    udp_findings = self._probe_udp_services(target_ips, assigned_ip)
                    for u in udp_findings:
                        if u.get("service") == "snmp":
                            snmp_mibs.append(probe_snmp_mib_triage(u["ip"], community=self.udp_snmp_community))
                            se = deep_snmp_enum(u["ip"], community=self.udp_snmp_community, timeout=max(2, int(min(6, self.udp_timeout_sec))))
                            if se.get("available"):
                                snmp_sys_enum.append(se)
                    udp_lim = len(target_ips) if self.port_scan_max_hosts >= 128 else min(64, max(8, int(round(8 * self.timeout_scale))))
                    for tip in target_ips[:udp_lim]:
                        s3 = probe_snmpv3_engine_id(tip, timeout=min(4.0, self.udp_timeout_sec))
                        if s3.get("detected"):
                            snmpv3_discovery.append(s3)
                        nb = probe_netbios_node_status(tip, timeout=min(3.5, self.udp_timeout_sec))
                        if nb.get("detected"):
                            netbios_status.append(nb)
                    active_mdns = probe_active_mdns_browse(timeout=min(4.5, 1.2 * self.timeout_scale))

                tr_result: dict[str, Any] = {}
                mtu_result: dict[str, Any] = {}
                tr_target = dhcp_dns_list[0] if dhcp_dns_list else gateway
                if tr_target:
                    if self.traceroute_enabled:
                        tr_result = self._probe_traceroute(tr_target, run_dir)
                    if self.path_mtu_enabled:
                        mtu_result = self._probe_path_mtu(tr_target)

                iso_result = (
                    self.probe_client_isolation(assigned_ip, dhcp_info.get("gateways") or [], passive_hosts)
                    if self.client_isolation_enabled
                    else {}
                )
                egress_result = self.probe_egress_matrix(assigned_ip) if self.egress_enabled else []
                ipv6_active_res = self.probe_ipv6_active() if self.ipv6_active_enabled else {}
                multicast_arp = probe_active_multicast_and_arp(self.interface, subnet_cidr)
                upnp_devices = fetch_upnp_xml_descriptions(multicast_arp.get("active_ssdp_responders", []))
                dns_sec_split = probe_dnssec_and_split_horizon(
                    dns_result.get("search_domains", []), dhcp_dns_list, source_ip=assigned_ip
                )
                wpad_res = probe_wpad_and_proxy(dns_result.get("search_domains", []))
                proxy_hdrs = detect_transparent_proxy_headers(http_result.get("headers", []))
                tr_public_ips = [hp["host"] for hp in tr_result.get("hops", []) if hp.get("host") and hp["host"] != "*"]
                asn_info = enrich_public_ips_asn(tr_public_ips)

                ctf_active_results = {
                    "banners": banners,
                    "service_fingerprints": service_fingerprints,
                    "cloud_services": cloud_services,
                    "tls_audits": [t for t in tls_audits if t.get("audited")],
                    "tls_postures": tls_postures,
                    "ssh_audits": ssh_audits,
                    "http_triage": http_triage,
                    "ldap_rootdse": ldap_results,
                    "udp_probes": udp_findings,
                    "snmp_mibs": snmp_mibs,
                    "snmp_sys_enum": snmp_sys_enum,
                    "snmpv3_discovery": snmpv3_discovery,
                    "netbios_status": netbios_status,
                    "active_mdns": active_mdns,
                    "upnp_devices": upnp_devices,
                    "multicast_and_arp": multicast_arp,
                    "dnssec_split_horizon": dns_sec_split,
                    "peak_dns_intel": peak_dns_intel,
                    "wpad_proxy": wpad_res,
                    "transparent_proxy_headers": proxy_hdrs,
                    "asn_enrichment": asn_info,
                    "traceroute": tr_result,
                    "path_mtu": mtu_result,
                    "client_isolation": iso_result,
                    "egress_matrix": egress_result,
                    "ipv6_active": ipv6_active_res,
                    "reverse_dns": reverse_dns_records,
                }

        return {
            "profile": self.profile,
            "http_probe": http_result,
            "tls_probe": tls_result,
            "extra_tls_certs": extra_tls,
            "dns_probe": dns_result,
            "port_scan": port_scan_result,
            "ctf_active": ctf_active_results,
        }
