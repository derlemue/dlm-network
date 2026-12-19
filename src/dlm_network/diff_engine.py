"""Diff-Engine für `dlm-network diff <run_a> <run_b>`.

Vergleicht zwei dlm-Durchläufe (Verzeichnisse oder `summary.json`-Dateien) strukturiert
hinsichtlich Hosts, offenen Ports, DHCP-Parametern, DNS/HTTP-Beobachtungen und CTF-Funden.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_run_summary(path_like: Path) -> dict[str, Any]:
    """Lädt eine `summary.json` direkt oder aus einem Run-Verzeichnis."""
    p = Path(path_like)
    target = p / "summary.json" if p.is_dir() else p
    if not target.is_file():
        raise FileNotFoundError(f"summary.json nicht gefunden: {target}")
    return json.loads(target.read_text(encoding="utf-8"))


def _extract_host_set(summary: dict[str, Any]) -> set[tuple[str, str]]:
    hosts = summary.get("passive_capture", {}).get("passive_hosts", [])
    return {(str(h.get("ip", "")), str(h.get("mac", ""))) for h in hosts if h.get("ip")}


def _extract_port_set(summary: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for h in summary.get("metadata_probe", {}).get("port_scan", {}).get("hosts", []):
        ip_s = h.get("ip", "")
        for op in h.get("open_ports", []):
            out.add(f"{ip_s}:{op.get('port')}/{op.get('protocol', 'tcp')}")
    return out


def _extract_flag_set(summary: dict[str, Any]) -> set[str]:
    plugins = summary.get("passive_capture", {}).get("ctf_plugins", {})
    return {str(m.get("match", "")) for m in plugins.get("flag_scanner", {}).get("matches", []) if m.get("match")}


def _extract_cred_set(summary: dict[str, Any]) -> set[str]:
    plugins = summary.get("passive_capture", {}).get("ctf_plugins", {})
    return {
        f"{c.get('protocol')}:{c.get('kind')}:{c.get('detail')}"
        for c in plugins.get("credentials", {}).get("findings", [])
    }


def _extract_dns_queries(summary: dict[str, Any]) -> set[str]:
    return {
        str(q.get("query_name", ""))
        for q in summary.get("passive_capture", {}).get("dns_observations", {}).get("queries", [])
        if q.get("query_name")
    }


def _extract_vlans(summary: dict[str, Any]) -> set[str]:
    plugins = summary.get("passive_capture", {}).get("ctf_plugins", {})
    return {
        "/".join(v.get("vlan_stack", []))
        for v in plugins.get("l2_routing", {}).get("vlans", [])
    }


def diff_runs(summary_a: dict[str, Any], summary_b: dict[str, Any]) -> dict[str, Any]:
    """Erstellt einen strukturierten Vergleich zwischen Durchlauf A (Basis) und B (Ziel)."""
    meta_a = summary_a.get("metadata", {})
    meta_b = summary_b.get("metadata", {})

    hosts_a, hosts_b = _extract_host_set(summary_a), _extract_host_set(summary_b)
    ports_a, ports_b = _extract_port_set(summary_a), _extract_port_set(summary_b)
    flags_a, flags_b = _extract_flag_set(summary_a), _extract_flag_set(summary_b)
    creds_a, creds_b = _extract_cred_set(summary_a), _extract_cred_set(summary_b)
    dns_a, dns_b = _extract_dns_queries(summary_a), _extract_dns_queries(summary_b)
    vlans_a, vlans_b = _extract_vlans(summary_a), _extract_vlans(summary_b)

    dhcp_a = summary_a.get("dhcp", {})
    dhcp_b = summary_b.get("dhcp", {})
    dhcp_changes: list[dict[str, Any]] = []
    for field in ("assigned_ip", "subnet_cidr", "gateways", "dns_servers", "domain_name", "dhcp_server_id"):
        va, vb = dhcp_a.get(field), dhcp_b.get(field)
        if va != vb:
            dhcp_changes.append({"field": field, "before": va, "after": vb})

    return {
        "run_a": {
            "run_id": meta_a.get("run_id", "?"),
            "mode": meta_a.get("mode", "wifi-open"),
            "started_at": meta_a.get("started_at"),
        },
        "run_b": {
            "run_id": meta_b.get("run_id", "?"),
            "mode": meta_b.get("mode", "wifi-open"),
            "started_at": meta_b.get("started_at"),
        },
        "hosts": {
            "added": sorted([{"ip": ip, "mac": mac} for ip, mac in (hosts_b - hosts_a)], key=lambda x: x["ip"]),
            "removed": sorted([{"ip": ip, "mac": mac} for ip, mac in (hosts_a - hosts_b)], key=lambda x: x["ip"]),
            "unchanged_count": len(hosts_a & hosts_b),
        },
        "open_ports": {
            "added": sorted(ports_b - ports_a),
            "removed": sorted(ports_a - ports_b),
            "unchanged_count": len(ports_a & ports_b),
        },
        "dhcp_changes": dhcp_changes,
        "dns_queries": {
            "added": sorted(dns_b - dns_a)[:100],
            "removed": sorted(dns_a - dns_b)[:100],
        },
        "vlans": {
            "added": sorted(vlans_b - vlans_a),
            "removed": sorted(vlans_a - vlans_b),
        },
        "ctf_flags": {
            "added": sorted(flags_b - flags_a),
            "removed": sorted(flags_a - flags_b),
        },
        "credentials": {
            "added": sorted(creds_b - creds_a)[:50],
            "removed": sorted(creds_a - creds_b)[:50],
        },
    }


def diff_pcaps(pcap_a: Path, pcap_b: Path) -> dict[str, Any]:
    """Vergleicht zwei PCAP/PCAPNG-Dateien direkt (neue Hosts, Flows, DNS-Queries, SNIs, VLANs, Flags)."""
    from dlm_network.passive_capture import PassiveCaptureManager

    mgr = PassiveCaptureManager(export_objects=False)
    ana_a = mgr.analyze_pcap(pcap_a)
    ana_b = mgr.analyze_pcap(pcap_b)

    def _flow_set(ana: dict[str, Any]) -> set[str]:
        flows = ana.get("ctf_plugins", {}).get("passive_fingerprinting", {}).get("flows", {}).get("top_flows", [])
        return {f"{f['src_ip']} -> {f['dst_ip']}:{f['dst_port']} ({f['protocol']})" for f in flows}

    def _sni_set(ana: dict[str, Any]) -> set[str]:
        return set(ana.get("ctf_plugins", {}).get("passive_fingerprinting", {}).get("tls", {}).get("sni_hosts", []))

    sum_a = {"metadata": {"run_id": pcap_a.name, "mode": "pcap"}, "passive_capture": ana_a, "dhcp": {}, "metadata_probe": {}}
    sum_b = {"metadata": {"run_id": pcap_b.name, "mode": "pcap"}, "passive_capture": ana_b, "dhcp": {}, "metadata_probe": {}}
    base_diff = diff_runs(sum_a, sum_b)

    flows_a, flows_b = _flow_set(ana_a), _flow_set(ana_b)
    snis_a, snis_b = _sni_set(ana_a), _sni_set(ana_b)

    base_diff["pcap_metrics"] = {
        "pcap_a": str(pcap_a.resolve()),
        "pcap_b": str(pcap_b.resolve()),
        "packets_a": ana_a.get("stats", {}).get("total_packets", 0),
        "packets_b": ana_b.get("stats", {}).get("total_packets", 0),
    }
    base_diff["flows"] = {
        "added": sorted(flows_b - flows_a)[:40],
        "removed": sorted(flows_a - flows_b)[:40],
    }
    base_diff["tls_snis"] = {
        "added": sorted(snis_b - snis_a)[:40],
        "removed": sorted(snis_a - snis_b)[:40],
    }
    return base_diff
