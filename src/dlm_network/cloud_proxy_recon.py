"""WPAD/PAC- & Proxy-Discovery, Cloud-/Container-Read-only-Recon & BGP/ASN-Enrichment (dlm-network v6).

Rein diagnostische Read-only-Checks für Profil `ctf-active` und Offline-/Online-Enrichment:
1. WPAD / PAC-Discovery & Parser (`wpad.<domain>/wpad.dat`, DHCP Option 252 -> extrahiert interne
   Proxy-Hosts, `isInNet`-Subnetze und `dnsDomainIs`-Domänen).
2. Transparent-Proxy- & TLS-Interception-Indikatoren (`Via`, `X-Cache`, Corporate-Proxy-Header).
3. Cloud-/Container-/Infra-Read-only-Version-Discovery auf typischen offenen Ports:
   Docker (`2375/2376`), Kubernetes API (`6443`), Consul (`8500`), etcd (`2379`),
   Elasticsearch (`9200`), Prometheus (`9090`/`9100`).
4. BGP/ASN-Enrichment öffentlicher IPs über Team-Cymru-DNS-TXT (`origin.asn.cymru.com`).
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import shutil
import ssl
import subprocess
from typing import Any, Optional
from urllib.parse import urlparse


def parse_pac_script(pac_text: str) -> dict[str, Any]:
    """Parst ein `wpad.dat` / `proxy.pac` Skript nach Proxies, internen Subnetzen & Domänen."""
    proxies = sorted(set(re.findall(r"\b(?:PROXY|SOCKS5?|HTTPS)\s+([a-zA-Z0-9._:-]+)", pac_text, flags=re.IGNORECASE)))
    subnets = sorted(
        set(
            f"{m[0]}/{m[1]}"
            for m in re.findall(
                r'isInNet\s*\([^,]+,\s*["\']([0-9.]+)["\']\s*,\s*["\']([0-9.]+)["\']',
                pac_text,
                flags=re.IGNORECASE,
            )
        )
    )
    domains = sorted(
        set(
            re.findall(
                r'(?:dnsDomainIs|shExpMatch)\s*\([^,]+,\s*["\']([^"\']+)["\']',
                pac_text,
                flags=re.IGNORECASE,
            )
        )
    )
    return {
        "proxies": proxies,
        "internal_subnets": subnets,
        "internal_domains": domains,
    }


def probe_wpad_and_proxy(
    search_domains: list[str],
    dhcp_opt252_url: Optional[str] = None,
    timeout: float = 2.5,
) -> dict[str, Any]:
    """Prüft DHCP Option 252 und `http://wpad.<domain>/wpad.dat` und parst gefundene PAC-Regeln."""
    candidate_urls: list[str] = []
    if dhcp_opt252_url:
        candidate_urls.append(dhcp_opt252_url)
    for dom in search_domains[:3]:
        candidate_urls.append(f"http://wpad.{dom}/wpad.dat")

    for url in candidate_urls:
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            continue
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/wpad.dat"
        try:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.request("GET", path, headers={"User-Agent": "dlm-wpad-check/6.0"})
            resp = conn.getresponse()
            body = resp.read(65536).decode("utf-8", errors="replace")
            conn.close()
            if resp.status == 200 and "FindProxyForURL" in body:
                return {
                    "found": True,
                    "url": url,
                    "parsed": parse_pac_script(body),
                    "raw_preview": body[:400],
                }
        except Exception:  # noqa: BLE001
            continue
    return {"found": False, "checked_urls": candidate_urls}


def detect_transparent_proxy_headers(http_headers: list[dict[str, str]]) -> list[str]:
    """Prüft HTTP-Response-Header auf Indikatoren für Transparent Proxies oder SSL-Inspection."""
    indicators: list[str] = []
    for h in http_headers:
        name = h.get("name", "").lower()
        val = h.get("value", "")
        if name in ("via", "x-cache", "x-cache-lookup", "x-squid-error", "x-bluecoat-via", "x-zscaler-id"):
            indicators.append(f"{h['name']}: {val}")
    return indicators


def probe_cloud_container_service(host: str, port: int, timeout: float = 2.0) -> Optional[dict[str, Any]]:
    """Read-only Version-/Status-Check auf typischen Cloud-, Container- & Infra-API-Ports."""
    specs: dict[int, tuple[str, str, bool]] = {
        2375: ("Docker Engine API", "/version", False),
        2376: ("Docker Engine TLS", "/version", True),
        2379: ("etcd", "/version", False),
        6443: ("Kubernetes API", "/version", True),
        8500: ("HashiCorp Consul", "/v1/status/leader", False),
        9090: ("Prometheus", "/-/ready", False),
        9100: ("Prometheus Node Exporter", "/metrics", False),
        9200: ("Elasticsearch", "/", False),
        10255: ("Kubelet Read-Only", "/healthz", False),
    }
    if port not in specs:
        return None
    svc_name, path, use_tls = specs[port]
    try:
        if use_tls:
            ctx = ssl._create_unverified_context()  # noqa: SLF001
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", path, headers={"User-Agent": "dlm-cloud-recon/6.0", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(4096).decode("utf-8", errors="replace").strip()
        conn.close()
        if resp.status in (200, 401, 403):
            summary = body[:180].replace("\n", " ")
            if body.startswith("{"):
                try:
                    j = json.loads(body)
                    if "Version" in j:
                        summary = f"Version={j.get('Version')} Api={j.get('ApiVersion', '')}"
                    elif "gitVersion" in j:
                        summary = f"gitVersion={j.get('gitVersion')}"
                    elif "etcdserver" in j:
                        summary = f"etcdserver={j.get('etcdserver')}"
                    elif "version" in j and isinstance(j["version"], dict):
                        summary = f"cluster={j.get('cluster_name', '')} ver={j['version'].get('number', '')}"
                except json.JSONDecodeError:
                    pass
            return {
                "ip": host,
                "port": port,
                "service": svc_name,
                "endpoint": path,
                "http_status": resp.status,
                "detail": summary,
            }
    except Exception:  # noqa: BLE001
        return None
    return None


def enrich_public_ips_asn(ips: list[str], timeout: int = 4) -> list[dict[str, str]]:
    """Löst öffentliche IPv4-Adressen per Team-Cymru-DNS-TXT auf ASN, BGP-Prefix und RIR auf."""
    if not shutil.which("dig"):
        return []
    results: list[dict[str, str]] = []
    seen: set[str] = set()

    for ip_s in ips:
        if ip_s in seen or len(results) >= 15:
            continue
        try:
            addr = ipaddress.IPv4Address(ip_s)
            if not addr.is_global:
                continue
        except ValueError:
            continue
        seen.add(ip_s)
        rev = ".".join(reversed(ip_s.split(".")))
        qname = f"{rev}.origin.asn.cymru.com"
        try:
            proc = subprocess.run(
                ["dig", "+short", "+time=2", "+tries=1", qname, "TXT"],
                capture_output=True,
                text=True, encoding="utf-8", errors="replace",
                timeout=timeout,
                check=False,
            )
            line = proc.stdout.strip().splitlines()[0].strip('"') if proc.stdout.strip() else ""
            if "|" in line:
                parts = [p.strip() for p in line.split("|")]
                asn = parts[0] if len(parts) > 0 else ""
                prefix = parts[1] if len(parts) > 1 else ""
                cc = parts[2] if len(parts) > 2 else ""
                rir = parts[3] if len(parts) > 3 else ""
                org = ""
                if asn.isdigit():
                    p2 = subprocess.run(
                        ["dig", "+short", "+time=2", "+tries=1", f"AS{asn}.asn.cymru.com", "TXT"],
                        capture_output=True,
                        text=True, encoding="utf-8", errors="replace",
                        timeout=timeout,
                        check=False,
                    )
                    l2 = p2.stdout.strip().splitlines()[0].strip('"') if p2.stdout.strip() else ""
                    if "|" in l2:
                        org = l2.split("|")[-1].strip()
                results.append(
                    {"ip": ip_s, "asn": f"AS{asn}", "bgp_prefix": prefix, "country": cc, "rir": rir, "org": org}
                )
        except subprocess.TimeoutExpired:
            continue
    return results
