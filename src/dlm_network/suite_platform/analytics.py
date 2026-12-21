"""Analyse- & Export-Hilfsfunktionen für die WebUI (Topologie, RF-Telemetrie, Diff, Suite-Logs, DFIR-ZIP)."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from dlm_network.diff_engine import diff_runs

_OFFLOAD_SIDS = {2200074, 2200075}
_UPLOAD_ALLOWED_EXTS = {".pcap", ".pcapng", ".cap", ".json", ".log", ".txt"}


def validate_upload_bytes(filename: str, head: bytes) -> tuple[str, str]:
    """Prüft Dateiendung & Magic-Bytes (verhindert Binär-/Skript-Uploads)."""
    clean_name = Path(filename).name.replace(" ", "_")
    safe_name = "".join(ch for ch in clean_name if ch.isalnum() or ch in "._-")
    if not safe_name or safe_name.startswith("."):
        raise ValueError("Ungültiger Dateiname")
    ext = Path(safe_name).suffix.lower()
    if ext not in _UPLOAD_ALLOWED_EXTS:
        raise ValueError(f"Nicht unterstütztes Format: {ext} (erlaubt: {', '.join(sorted(_UPLOAD_ALLOWED_EXTS))})")
    if ext in (".pcap", ".pcapng", ".cap"):
        valid_magic = (
            head.startswith(b"\xd4\xc3\xb2\xa1")
            or head.startswith(b"\xa1\xb2\xc3\xd4")
            or head.startswith(b"\x4d\x3c\xb2\xa1")
            or head.startswith(b"\xa1\xb2\x3c\x4d")
            or head.startswith(b"\x0a\x0d\x0d\x0a")
        )
        if not valid_magic:
            raise ValueError("Datei hat keine gültigen PCAP-/PCAPNG-Magic-Bytes")
        kind = "pcap"
    elif ext == ".json":
        if not head.lstrip().startswith((b"{", b"[")):
            raise ValueError("JSON-Datei beginnt nicht mit '{' oder '['")
        kind = "suricata_or_json"
    else:
        kind = "log"
    return safe_name, kind


def build_topology_graph(summary: dict[str, Any]) -> dict[str, Any]:
    """Erstellt ein kompaktes Knoten-/Kanten-Modell für die interaktive WebUI-Topologie."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    def _add_node(nid: str, label: str, ntype: str, meta: Optional[dict[str, Any]] = None) -> None:
        if nid in seen_nodes:
            return
        seen_nodes.add(nid)
        nodes.append({"id": nid, "label": label[:32], "type": ntype, "meta": meta or {}})

    dhcp = summary.get("dhcp") or {}
    gw_ips = [str(g) for g in (dhcp.get("gateways") or []) if g]
    dns_ips = [str(d) for d in (dhcp.get("dns_servers") or []) if d]
    local_ip = str(dhcp.get("assigned_ip") or "")

    hub_id = f"gw:{gw_ips[0]}" if gw_ips else "gw:local"
    _add_node(hub_id, gw_ips[0] if gw_ips else "Gateway / LAN", "gateway", {"role": "Gateway"})
    if local_ip:
        _add_node(f"host:{local_ip}", f"{local_ip} (Sensor)", "sensor", {"role": "Capture-Host"})
        edges.append({"source": hub_id, "target": f"host:{local_ip}", "kind": "lan"})

    for dip in dns_ips[:4]:
        did = f"dns:{dip}"
        _add_node(did, f"{dip} (DNS)", "dns", {"role": "DNS-Server"})
        edges.append({"source": hub_id, "target": did, "kind": "dns"})

    # Physische AP-Cluster aus RF↔LAN Korrelation
    rf_corr = summary.get("rf_lan_correlation") or {}
    for idx, cl in enumerate((rf_corr.get("physical_ap_clusters") or [])[:18]):
        base = str(cl.get("base_mac") or cl.get("cluster_id") or f"ap{idx}")
        ap_id = f"ap:{base}"
        label = f"AP {base[-8:]}"
        _add_node(
            ap_id,
            label,
            "ap",
            {
                "vendor": str(cl.get("vendor") or ""),
                "bssid_count": int(cl.get("bssid_count") or len(cl.get("bssids") or [])),
                "hidden_count": int(cl.get("hidden_count") or 0),
                "exact_lan_match": bool(cl.get("exact_lan_match")),
            },
        )
        edges.append({"source": hub_id, "target": ap_id, "kind": "exact_mac" if cl.get("exact_lan_match") else "rf_cluster"})

    # Top korrelierte Assets (ohne unendliches Überladen)
    port_map: dict[str, list[int]] = {}
    for h in ((summary.get("metadata_probe") or {}).get("port_scan") or {}).get("hosts") or []:
        ip = str(h.get("ip") or "")
        if ip:
            port_map[ip] = [int(op["port"]) for op in (h.get("open_ports") or []) if "port" in op]

    for a in (summary.get("correlated_assets") or [])[:45]:
        ip = str(a.get("ip") or "")
        if not ip or ip in gw_ips or ip in dns_ips or ip == local_ip:
            continue
        hid = f"host:{ip}"
        is_iot = bool(a.get("iot_protocols")) or "iot" in str(a.get("role") or "").lower()
        ports = port_map.get(ip, [])
        _add_node(
            hid,
            str(a.get("hostname") or ip)[:24],
            "iot" if is_iot else ("service" if ports else "host"),
            {
                "ip": ip,
                "mac": str(a.get("mac") or ""),
                "vendor": str(a.get("vendor") or ""),
                "os": str(a.get("os_guess") or ""),
                "ports": ports,
            },
        )
        edges.append({"source": hub_id, "target": hid, "kind": "lan"})

    return {
        "nodes": nodes,
        "edges": edges,
        "counts": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "aps": sum(1 for n in nodes if n["type"] == "ap"),
            "hosts": sum(1 for n in nodes if n["type"] in ("host", "service", "iot")),
        },
    }


def build_rf_telemetry(summary: dict[str, Any], baseline_summary: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Bereitet RF-/BLE-Kanalbelegung, RSSI-Histogramm & Baseline-Deltas für Live-Charts auf."""
    mr = ((summary.get("passive_capture") or {}).get("hardware_sensors") or {}).get("esp32_marauder") or {}
    aps = mr.get("access_points") or []
    ble = mr.get("ble_devices") or []

    ch_counts = Counter(str(a.get("channel")) for a in aps if a.get("channel") is not None)
    rssi_buckets = Counter()
    for a in aps:
        r = a.get("rssi")
        if r is None:
            continue
        try:
            rv = int(r)
        except (TypeError, ValueError):
            continue
        if rv >= -50:
            rssi_buckets["≥ -50"] += 1
        elif rv >= -65:
            rssi_buckets["-51..-65"] += 1
        elif rv >= -80:
            rssi_buckets["-66..-80"] += 1
        else:
            rssi_buckets["< -80"] += 1

    new_aps = 0
    new_ble = 0
    if baseline_summary:
        bmr = ((baseline_summary.get("passive_capture") or {}).get("hardware_sensors") or {}).get("esp32_marauder") or {}
        old_bssids = {str(a.get("bssid") or "").lower() for a in (bmr.get("access_points") or [])}
        old_ble = {str(b.get("mac") or "").lower() for b in (bmr.get("ble_devices") or [])}
        new_aps = sum(1 for a in aps if str(a.get("bssid") or "").lower() not in old_bssids)
        new_ble = sum(1 for b in ble if str(b.get("mac") or "").lower() not in old_ble)

    return {
        "ap_count": int(mr.get("ap_count") or len(aps)),
        "hidden_ap_count": int(mr.get("hidden_ap_count") or sum(1 for a in aps if a.get("hidden"))),
        "ble_count": int(mr.get("ble_count") or len(ble)),
        "named_ble_count": int(mr.get("named_ble_count") or sum(1 for b in ble if b.get("name"))),
        "probe_count": int(mr.get("probe_count") or 0),
        "cycles_completed": int(mr.get("cycles_completed") or 0),
        "band_counts": mr.get("band_counts") or {"2,4 GHz": 0, "5 GHz": 0, "unknown": 0},
        "channel_distribution": sorted(
            [{"channel": k, "count": v} for k, v in ch_counts.items()],
            key=lambda x: int(x["channel"]) if x["channel"].isdigit() else 999,
        )[:24],
        "rssi_histogram": [
            {"bucket": b, "count": int(rssi_buckets.get(b, 0))}
            for b in ("≥ -50", "-51..-65", "-66..-80", "< -80")
        ],
        "new_aps_vs_baseline": new_aps,
        "new_ble_vs_baseline": new_ble,
        "has_baseline": baseline_summary is not None,
    }


def compute_run_diff(summary_a: dict[str, Any], summary_b: dict[str, Any], id_a: str, id_b: str) -> dict[str, Any]:
    """Kombiniert `diff_engine.diff_runs` mit RF-/BLE- & Risiko-Delta für die WebUI."""
    base = diff_runs(summary_a, summary_b)
    adv_a = summary_a.get("recon_advisor") or {}
    adv_b = summary_b.get("recon_advisor") or {}
    fv_a = summary_a.get("finding_validation") or {}
    fv_b = summary_b.get("finding_validation") or {}

    def _sets(s: dict[str, Any]) -> tuple[set[str], set[str], set[str]]:
        mr = ((s.get("passive_capture") or {}).get("hardware_sensors") or {}).get("esp32_marauder") or {}
        aps = {str(a.get("bssid") or "").lower() for a in (mr.get("access_points") or []) if a.get("bssid")}
        ble = {str(b.get("mac") or "").lower() for b in (mr.get("ble_devices") or []) if b.get("mac")}
        hosts = {str(h.get("ip") or "") for h in ((s.get("passive_capture") or {}).get("passive_hosts") or []) if h.get("ip")}
        return aps, ble, hosts

    aps_a, ble_a, h_a = _sets(summary_a)
    aps_b, ble_b, h_b = _sets(summary_b)

    def _jacc(x: set[str], y: set[str]) -> Optional[float]:
        u = x | y
        return round(len(x & y) / len(u), 3) if u else None

    _rs_a = adv_a.get("risk_score") if adv_a.get("risk_score") is not None else (adv_a.get("overall_risk_score") or 0)
    _rs_b = adv_b.get("risk_score") if adv_b.get("risk_score") is not None else (adv_b.get("overall_risk_score") or 0)
    score_a = int(fv_a.get("adjusted_risk_score") if fv_a.get("adjusted_risk_score") is not None else _rs_a)
    score_b = int(fv_b.get("adjusted_risk_score") if fv_b.get("adjusted_risk_score") is not None else _rs_b)

    return {
        "run_a": id_a,
        "run_b": id_b,
        "risk_a": f"{fv_a.get('adjusted_risk_level') or adv_a.get('risk_level') or 'INFO'} ({score_a})",
        "risk_b": f"{fv_b.get('adjusted_risk_level') or adv_b.get('risk_level') or 'INFO'} ({score_b})",
        "risk_delta": score_b - score_a,
        "jaccard": {
            "aps": _jacc(aps_a, aps_b),
            "ble": _jacc(ble_a, ble_b),
            "hosts": _jacc(h_a, h_b),
        },
        "rf_delta": {
            "aps_added": len(aps_b - aps_a),
            "aps_removed": len(aps_a - aps_b),
            "ble_added": len(ble_b - ble_a),
            "ble_removed": len(ble_a - ble_b),
        },
        "core_diff": base,
    }


def read_suite_logs(
    run_dir: Path,
    *,
    engine: str = "suricata",
    log_file: str = "conn.log",
    hide_offload: bool = True,
    limit: int = 80,
) -> dict[str, Any]:
    """Liest Suricata-`eve.json` (inkl. Offload-Filter) oder Zeek-TSV-Logs sicher aus."""
    limit = max(1, min(300, int(limit)))
    if engine == "suricata":
        eve = run_dir / "suite_suricata" / "eve.json"
        if not eve.is_file():
            return {"engine": "suricata", "available": False, "rows": [], "offload_hidden": 0}
        rows: list[dict[str, Any]] = []
        offload_hidden = 0
        with eve.open("r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                if '"event_type":"alert"' not in ln and '"event_type": "alert"' not in ln:
                    continue
                try:
                    obj = json.loads(ln)
                except ValueError:
                    continue
                al = obj.get("alert") or {}
                sid = int(al.get("signature_id") or 0)
                if hide_offload and sid in _OFFLOAD_SIDS:
                    offload_hidden += 1
                    continue
                rows.append(
                    {
                        "ts": str(obj.get("timestamp") or "")[:19],
                        "sid": sid,
                        "severity": al.get("severity"),
                        "signature": str(al.get("signature") or "")[:120],
                        "src": f"{obj.get('src_ip', '')}:{obj.get('src_port', '')}".strip(":"),
                        "dst": f"{obj.get('dest_ip', '')}:{obj.get('dest_port', '')}".strip(":"),
                        "proto": obj.get("proto") or "",
                    }
                )
                if len(rows) >= limit:
                    break
        return {
            "engine": "suricata",
            "available": True,
            "hide_offload": hide_offload,
            "offload_hidden": offload_hidden,
            "rows": rows,
        }

    # Zeek log reader
    allowed_logs = {"conn.log", "dns.log", "ssl.log", "http.log", "dhcp.log", "ntp.log", "quic.log", "ssh.log", "x509.log", "weird.log"}
    fname = Path(log_file).name
    if fname not in allowed_logs:
        raise ValueError(f"Unbekanntes Zeek-Log: {fname}")
    zdir = run_dir / "suite_zeek"
    fp = zdir / fname
    available_logs = sorted(f.name for f in zdir.glob("*.log")) if zdir.is_dir() else []
    if not fp.is_file():
        return {"engine": "zeek", "available": False, "file": fname, "available_logs": available_logs, "fields": [], "rows": []}

    fields: list[str] = []
    rows_z: list[list[str]] = []
    with fp.open("r", encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            if ln.startswith("#fields\t"):
                fields = ln.rstrip("\r\n").split("\t")[1:10]
                continue
            if ln.startswith("#") or not ln.strip():
                continue
            rows_z.append(ln.rstrip("\r\n").split("\t")[: len(fields) or 9])
            if len(rows_z) >= limit:
                break
    return {
        "engine": "zeek",
        "available": True,
        "file": fname,
        "available_logs": available_logs,
        "fields": fields,
        "rows": rows_z,
    }


def build_dfir_zip_bytes(run_dir: Path, reports_dir: Path) -> tuple[bytes, str]:
    """Erstellt ein signiertes In-Memory-DFIR-ZIP-Bundle inkl. SHA-256-Prüfliste."""
    run_id = run_dir.name
    ts_suffix = run_id.removeprefix("auto_")
    buf = io.BytesIO()
    hashes: list[str] = []

    def _add_file(zf: zipfile.ZipFile, src: Path, arcname: str) -> None:
        if not src.is_file() or src.stat().st_size > 25 * 1024 * 1024:
            return
        raw = src.read_bytes()
        zf.writestr(arcname, raw)
        hashes.append(f"{hashlib.sha256(raw).hexdigest()}  {arcname}")

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _add_file(zf, run_dir / "summary.json", "summary.json")
        exp_dir = run_dir / "exports"
        if exp_dir.is_dir():
            for fp in sorted(exp_dir.rglob("*")):
                if fp.is_file() and fp.suffix.lower() in (".json", ".csv", ".md", ".txt", ".rules", ".yml", ".yaml", ".stix"):
                    _add_file(zf, fp, f"exports/{fp.relative_to(exp_dir)}")
        if reports_dir.is_dir():
            for ext in (".pdf", ".html", ".md"):
                for pat in (f"report_{run_id}*{ext}", f"report_{ts_suffix}*{ext}"):
                    for rp in sorted(reports_dir.glob(pat)):
                        _add_file(zf, rp, f"reports/{rp.name}")
        zf.writestr("MANIFEST_SHA256.txt", "\n".join(hashes) + "\n")

    return buf.getvalue(), f"dlm_dfir_bundle_{run_id}.zip"
