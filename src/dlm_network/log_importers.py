"""Zeek- (`conn.log`, `dns.log`, `ssl.log`, `http.log`) & Suricata-(`eve.json`) Log-Importer (dlm-network v6).

Konvertiert bestehende Zeek- (TSV oder JSON) und Suricata-EVE-NDJSON-Logs in das einheitliche
dlm-Summary-Schema, sodass sie direkt mit dem Host-Korrelator, der SQLite-Datenbank, dem
interaktiven HTML-Explorer und dem A4-PDF-Reporter weiterverarbeitet werden können.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dlm_network.utils import classify_ipv4


def _parse_zeek_file(path: Path) -> list[dict[str, str]]:
    """Liest eine Zeek-Logdatei im TSV-Format (mit `#fields`) oder im JSON-Lines-Format."""
    rows: list[dict[str, str]] = []
    fields: list[str] = []
    sep = "\t"

    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.rstrip("\r\n")
            if not s:
                continue
            if s.startswith("{"):
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        rows.append({k: str(v) for k, v in obj.items()})
                except json.JSONDecodeError:
                    continue
                continue
            if s.startswith("#separator "):
                raw_sep = s.split(" ", 1)[1].strip()
                if raw_sep == "\\x09":
                    sep = "\t"
                continue
            if s.startswith("#fields"):
                fields = s.split(sep)[1:]
                continue
            if s.startswith("#"):
                continue
            if fields:
                vals = s.split(sep)
                rec = {k: ("" if vals[i] in ("-", "(empty)") else vals[i]) for i, k in enumerate(fields) if i < len(vals)}
                rows.append(rec)
    return rows


def import_zeek_logs(path_like: Path, run_id: str | None = None) -> dict[str, Any]:
    """Importiert ein Zeek-Logverzeichnis oder eine einzelne Zeek-Datei in ein dlm-Summary."""
    p = Path(path_like)
    if not p.exists():
        raise FileNotFoundError(f"Zeek-Pfad nicht gefunden: {p}")

    files = sorted(p.glob("*.log")) if p.is_dir() else [p]
    hosts_seen: set[str] = set()
    dns_queries: Counter[tuple[str, str, str, str]] = Counter()
    sni_by_ip: dict[str, set[str]] = defaultdict(set)
    http_hosts: set[str] = set()
    top_flows: list[dict[str, Any]] = []
    total_events = 0

    for fpath in files:
        lname = fpath.name.lower()
        recs = _parse_zeek_file(fpath)
        total_events += len(recs)
        for r in recs:
            orig = r.get("id.orig_h", "")
            resp = r.get("id.resp_h", "")
            rport = r.get("id.resp_p", "")
            if orig:
                hosts_seen.add(orig)
            if resp:
                hosts_seen.add(resp)

            if "conn" in lname and orig and resp:
                b_cnt = int(r.get("orig_bytes") or 0) + int(r.get("resp_bytes") or 0) if (r.get("orig_bytes", "0").isdigit() and r.get("resp_bytes", "0").isdigit()) else 0
                top_flows.append({"src_ip": orig, "dst_ip": resp, "protocol": r.get("service") or r.get("proto") or "conn", "dst_port": rport, "packets": 1, "bytes": b_cnt})
            elif "dns" in lname and r.get("query"):
                dns_queries[(r["query"], r.get("qtype_name", "A"), orig, resp)] += 1
            elif "ssl" in lname and r.get("server_name") and resp:
                sni_by_ip[resp].add(r["server_name"])
            elif "http" in lname and r.get("host"):
                http_hosts.add(r["host"])

    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    rid = run_id or datetime.now().strftime("%Y%m%d_%H%M%S")

    passive_hosts = [
        {"ip": ip_s, "ip_class": classify_ipv4(ip_s), "mac": "n/a (Zeek)", "vendor": "Zeek-Import", "protocol_source": "Zeek"}
        for ip_s in sorted(hosts_seen)
    ]

    return {
        "metadata": {
            "run_id": rid,
            "mode": "zeek-import",
            "profile": "import",
            "dry_run": False,
            "started_at": now_iso,
            "finished_at": now_iso,
            "overall_status": "OK",
            "config_path": "zeek-import",
            "interface": p.name,
            "target_ssid": str(p.resolve()),
            "target_bssid": "–",
            "original_mac": "–",
            "laa_mac": "–",
        },
        "phases": {"phase_3": {"status": "OK", "duration_sec": 0.0, "message": f"Zeek-Logs importiert ({total_events} Einträge, {len(passive_hosts)} Hosts)"}},
        "dhcp": {},
        "passive_capture": {
            "stats": {"total_packets": total_events},
            "passive_hosts": passive_hosts,
            "identified_subnets": [],
            "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
            "dns_observations": {
                "queries": [{"query_name": k[0], "query_type": k[1], "client_ip": k[2], "server_ip": k[3], "count": c} for k, c in dns_queries.most_common(100)],
                "txt_records": [],
                "resolved_answers": [],
            },
            "http_metadata": {"hosts": sorted(http_hosts), "user_agents": [], "requests": [], "responses": []},
            "ctf_plugins": {
                "passive_fingerprinting": {
                    "os_fingerprints": [],
                    "tls": {"ja3_clients": [], "sni_hosts": sorted({s for ss in sni_by_ip.values() for s in ss}), "sni_by_ip": {k: sorted(v) for k, v in sni_by_ip.items()}},
                    "flows": {"unique_flows": len(top_flows), "top_flows": sorted(top_flows, key=lambda x: x["bytes"], reverse=True)[:40], "top_talkers": []},
                }
            },
        },
        "metadata_probe": {},
        "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
        "raw_references": {"zeek_source": str(p.resolve())},
    }


def import_suricata_eve(eve_path: Path, run_id: str | None = None) -> dict[str, Any]:
    """Importiert eine Suricata `eve.json` (NDJSON) inkl. Alerts, DNS, TLS-SNI und HTTP."""
    p = Path(eve_path)
    if not p.is_file():
        raise FileNotFoundError(f"Suricata EVE-Datei nicht gefunden: {p}")

    hosts_seen: set[str] = set()
    alerts: list[dict[str, Any]] = []
    dns_queries: Counter[tuple[str, str, str, str]] = Counter()
    sni_by_ip: dict[str, set[str]] = defaultdict(set)
    http_hosts: set[str] = set()
    total_events = 0

    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            total_events += 1
            etype = ev.get("event_type", "")
            src = ev.get("src_ip", "")
            dst = ev.get("dest_ip", "")
            if src:
                hosts_seen.add(src)
            if dst:
                hosts_seen.add(dst)

            if etype == "alert" and isinstance(ev.get("alert"), dict):
                al = ev["alert"]
                sev_num = int(al.get("severity", 3))
                sev_lbl = "ALERT" if sev_num <= 2 else "WARN"
                alerts.append(
                    {
                        "rule_id": f"SID-{al.get('signature_id', '?')}",
                        "title": str(al.get("signature", "Suricata Alert")),
                        "severity": sev_lbl,
                        "frame": "",
                        "src_ip": src,
                        "dst_ip": dst,
                        "matched_value": str(al.get("category", "")),
                        "wireshark_filter": f"ip.src == {src} and ip.dst == {dst}" if (src and dst) else "",
                    }
                )
            elif etype == "dns" and isinstance(ev.get("dns"), dict):
                qn = ev["dns"].get("rrname", "")
                if qn:
                    dns_queries[(qn, ev["dns"].get("rrtype", "A"), src, dst)] += 1
            elif etype == "tls" and isinstance(ev.get("tls"), dict):
                sni = ev["tls"].get("sni", "")
                if sni and dst:
                    sni_by_ip[dst].add(sni)
            elif etype == "http" and isinstance(ev.get("http"), dict):
                hn = ev["http"].get("hostname", "")
                if hn:
                    http_hosts.add(hn)

    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    rid = run_id or datetime.now().strftime("%Y%m%d_%H%M%S")
    passive_hosts = [
        {"ip": ip_s, "ip_class": classify_ipv4(ip_s), "mac": "n/a (Suricata)", "vendor": "Suricata-EVE", "protocol_source": "Suricata"}
        for ip_s in sorted(hosts_seen)
    ]

    return {
        "metadata": {
            "run_id": rid,
            "mode": "suricata-import",
            "profile": "import",
            "dry_run": False,
            "started_at": now_iso,
            "finished_at": now_iso,
            "overall_status": "OK",
            "config_path": "suricata-eve",
            "interface": p.name,
            "target_ssid": str(p.resolve()),
            "target_bssid": "–",
            "original_mac": "–",
            "laa_mac": "–",
        },
        "phases": {"phase_3": {"status": "OK", "duration_sec": 0.0, "message": f"Suricata EVE importiert ({total_events} Events, {len(alerts)} Alerts)"}},
        "dhcp": {},
        "passive_capture": {
            "stats": {"total_packets": total_events},
            "passive_hosts": passive_hosts,
            "identified_subnets": [],
            "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
            "dns_observations": {
                "queries": [{"query_name": k[0], "query_type": k[1], "client_ip": k[2], "server_ip": k[3], "count": c} for k, c in dns_queries.most_common(100)],
                "txt_records": [],
                "resolved_answers": [],
            },
            "http_metadata": {"hosts": sorted(http_hosts), "user_agents": [], "requests": [], "responses": []},
            "ctf_plugins": {
                "rule_engine": {"rules_loaded": 0, "alert_count": len(alerts), "alerts": alerts[:150]},
                "passive_fingerprinting": {
                    "os_fingerprints": [],
                    "tls": {"ja3_clients": [], "sni_hosts": sorted({s for ss in sni_by_ip.values() for s in ss}), "sni_by_ip": {k: sorted(v) for k, v in sni_by_ip.items()}},
                    "flows": {"unique_flows": 0, "top_flows": [], "top_talkers": []},
                },
            },
        },
        "metadata_probe": {},
        "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
        "raw_references": {"suricata_eve": str(p.resolve())},
    }
