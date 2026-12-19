"""Inkrementelle Lauf-Fortsetzungs- & Report-Merge-Engine (`src/dlm_network/merge_engine.py`) für `dlm-network v10`.

Ermöglicht es, ein bestehendes Reporting / Run-Verzeichnis (`summary.json`) mit einem neuen Lauf
verlustfrei fortzusetzen und zu erweitern (`--continue-run <run_dir|summary.json>`):
- Kombiniert passive PCAP-Funde (Hosts, Subnetze, Broadcast/Multicast, DNS, HTTP, alle 25 CTF-Plugins)
- Kombiniert Flipper-Zero-/ESP32-Marauder-Sensordaten (APs, Hidden-SSIDs, BLE, Probes, Probe-Clients, Flipper-Assets)
- Kombiniert aktive Phase-4-Probes (Ports, Banner, Fingerprints, HTTP-Triage, TLS, SSH, DNS-Intel, PTR, SNMP, UDP)
- Berechnet das exakte Session-Delta (was der neue Lauf zusätzlich entdeckt hat)
- Führt eine vollständige Session-Lineage (`metadata.continuation`) für lückenlose Forensik-Historie
"""

from __future__ import annotations

import copy
from typing import Any

from dlm_network.importers.esp32_marauder import _merge_parsed_marauder


def _merge_unique_dicts(
    base_list: list[Any],
    new_list: list[Any],
    key_fn: Any,
) -> list[Any]:
    """Führt zwei Dict-Listen dedupliziert per `key_fn` zusammen und bewahrt reichere Felder."""
    merged: dict[Any, dict[str, Any]] = {}
    order: list[Any] = []
    for item in (base_list or []):
        if not isinstance(item, dict):
            continue
        k = key_fn(item)
        if k not in merged:
            merged[k] = copy.deepcopy(item)
            order.append(k)
    for item in (new_list or []):
        if not isinstance(item, dict):
            continue
        k = key_fn(item)
        if k not in merged:
            merged[k] = copy.deepcopy(item)
            order.append(k)
        else:
            prev = merged[k]
            for fk, fv in item.items():
                if fk not in prev or prev[fk] in (None, "", "–", "Unbekannt", [], {}):
                    prev[fk] = copy.deepcopy(fv)
                elif isinstance(prev[fk], list) and isinstance(fv, list):
                    for lv in fv:
                        if lv not in prev[fk]:
                            prev[fk].append(copy.deepcopy(lv))
    return [merged[k] for k in order]


def _merge_unique_scalars(base_list: list[Any], new_list: list[Any]) -> list[Any]:
    seen: list[Any] = []
    for val in list(base_list or []) + list(new_list or []):
        if val not in seen:
            seen.append(val)
    return seen


def _extract_open_port_set(summary: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for h in summary.get("metadata_probe", {}).get("port_scan", {}).get("hosts", []):
        ip = str(h.get("ip") or "")
        for op in h.get("open_ports", []):
            out.add(f"{ip}:{op.get('port')}/{op.get('protocol', 'tcp')}")
    return out


def _extract_flag_set(summary: dict[str, Any]) -> set[str]:
    pl = summary.get("passive_capture", {}).get("ctf_plugins", {})
    out = {str(m.get("match") or m) for m in pl.get("flag_scanner", {}).get("matches", [])}
    return out


def _extract_sni_set(summary: dict[str, Any]) -> set[str]:
    tp = summary.get("tshark_postprocess", {})
    return set(tp.get("tls_snis_sample") or [])


def compute_session_delta(base_summary: dict[str, Any], new_summary: dict[str, Any]) -> dict[str, Any]:
    """Berechnet präzise, welche neuen Beobachtungen der aktuelle Lauf gegenüber `base_summary` ergänzt."""
    bp = base_summary.get("passive_capture", {})
    np = new_summary.get("passive_capture", {})

    base_hosts = {str(h.get("ip") or h.get("mac")) for h in bp.get("passive_hosts", []) if isinstance(h, dict)}
    new_hosts = {str(h.get("ip") or h.get("mac")) for h in np.get("passive_hosts", []) if isinstance(h, dict)}

    bhw = bp.get("hardware_sensors", {}).get("esp32_marauder", {})
    nhw = np.get("hardware_sensors", {}).get("esp32_marauder", {})
    base_aps = {str(a.get("bssid") or "").lower() for a in bhw.get("access_points", []) if isinstance(a, dict)}
    new_aps = {str(a.get("bssid") or "").lower() for a in nhw.get("access_points", []) if isinstance(a, dict)}

    def _ble_key(b: dict[str, Any]) -> str:
        m = str(b.get("mac") or "")
        return m.lower() if (m and m != "–") else f"name:{str(b.get('name') or '').lower()}"

    base_ble = {_ble_key(b) for b in bhw.get("ble_devices", []) if isinstance(b, dict)}
    new_ble = {_ble_key(b) for b in nhw.get("ble_devices", []) if isinstance(b, dict)}

    base_probes = {(str(p.get("client_mac")), str(p.get("probed_ssid"))) for p in bhw.get("probe_requests", []) if isinstance(p, dict)}
    new_probes = {(str(p.get("client_mac")), str(p.get("probed_ssid"))) for p in nhw.get("probe_requests", []) if isinstance(p, dict)}

    base_ports = _extract_open_port_set(base_summary)
    new_ports = _extract_open_port_set(new_summary)

    base_flags = _extract_flag_set(base_summary)
    new_flags = _extract_flag_set(new_summary)

    base_snis = _extract_sni_set(base_summary)
    new_snis = _extract_sni_set(new_summary)

    return {
        "new_hosts": sorted(new_hosts - base_hosts),
        "new_hosts_count": len(new_hosts - base_hosts),
        "new_aps": sorted(new_aps - base_aps),
        "new_aps_count": len(new_aps - base_aps),
        "new_ble_count": len(new_ble - base_ble),
        "new_probes": [f"{c} -> {s}" for c, s in sorted(new_probes - base_probes)],
        "new_probes_count": len(new_probes - base_probes),
        "new_open_ports": sorted(new_ports - base_ports),
        "new_open_ports_count": len(new_ports - base_ports),
        "new_flags": sorted(new_flags - base_flags),
        "new_tls_snis": sorted(new_snis - base_snis),
        "packet_delta": int(np.get("stats", {}).get("total_packets", 0)),
        "duration_delta_sec": round(float(np.get("actual_duration_sec", 0.0) or np.get("configured_duration_sec", 0.0)), 2),
    }


def _session_snapshot(summary: dict[str, Any], delta: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = summary.get("metadata", {})
    pc = summary.get("passive_capture", {})
    hw = pc.get("hardware_sensors", {}).get("esp32_marauder", {})
    snap = {
        "run_id": str(meta.get("run_id") or "unknown"),
        "started_at": str(meta.get("started_at") or ""),
        "finished_at": str(meta.get("finished_at") or ""),
        "mode": str(meta.get("mode") or ""),
        "port_profile": str(summary.get("orchestration", {}).get("port_profile") or ""),
        "scale": summary.get("orchestration", {}).get("scale", 1.0),
        "packets": int(pc.get("stats", {}).get("total_packets", 0)),
        "hosts": len(pc.get("passive_hosts", [])),
        "aps": int(hw.get("ap_count", 0)),
        "ble": int(hw.get("ble_count", 0)),
        "probes": int(hw.get("probe_count", 0)),
        "open_ports": len(_extract_open_port_set(summary)),
    }
    if delta is not None:
        snap["delta"] = delta
    return snap


def merge_run_summaries(base_summary: dict[str, Any], new_summary: dict[str, Any]) -> dict[str, Any]:
    """Verschmilzt `new_summary` verlustfrei in `base_summary` und führt vollständige Session-Lineage."""
    merged = copy.deepcopy(base_summary)
    delta = compute_session_delta(base_summary, new_summary)

    # 1. Metadata & Continuation-Lineage
    b_meta = merged.setdefault("metadata", {})
    n_meta = new_summary.get("metadata", {})
    prev_cont = copy.deepcopy(b_meta.get("continuation") or {})
    sessions = list(prev_cont.get("sessions") or [])
    if not sessions:
        sessions.append(_session_snapshot(base_summary))
    sessions.append(_session_snapshot(new_summary, delta=delta))

    parent_ids = list(prev_cont.get("parent_run_ids") or [])
    base_rid = str(b_meta.get("run_id") or "")
    new_rid = str(n_meta.get("run_id") or "")
    if base_rid and base_rid not in parent_ids:
        parent_ids.append(base_rid)
    if new_rid and new_rid not in parent_ids:
        parent_ids.append(new_rid)

    b_meta["finished_at"] = n_meta.get("finished_at") or b_meta.get("finished_at")
    b_meta["overall_status"] = n_meta.get("overall_status") or b_meta.get("overall_status")
    b_meta["continuation"] = {
        "continued": True,
        "session_count": len(sessions),
        "base_run_id": prev_cont.get("base_run_id") or base_rid,
        "latest_run_id": new_rid,
        "parent_run_ids": parent_ids,
        "sessions": sessions,
        "latest_delta": delta,
    }

    # 2. Passive Capture zusammenführen
    bp = merged.setdefault("passive_capture", {})
    np = new_summary.get("passive_capture", {})
    bs = bp.setdefault("stats", {"total_packets": 0, "file_size_bytes": 0, "protocol_hierarchy_raw": ""})
    ns = np.get("stats", {})
    bs["total_packets"] = int(bs.get("total_packets", 0)) + int(ns.get("total_packets", 0))
    bs["file_size_bytes"] = int(bs.get("file_size_bytes", 0)) + int(ns.get("file_size_bytes", 0))
    bp["actual_duration_sec"] = round(
        float(bp.get("actual_duration_sec", 0.0) or 0.0) + float(np.get("actual_duration_sec", 0.0) or 0.0), 2
    )
    bp["configured_duration_sec"] = int(bp.get("configured_duration_sec", 0) or 0) + int(np.get("configured_duration_sec", 0) or 0)
    bp["identified_subnets"] = _merge_unique_scalars(bp.get("identified_subnets", []), np.get("identified_subnets", []))
    bp["passive_hosts"] = _merge_unique_dicts(
        bp.get("passive_hosts", []),
        np.get("passive_hosts", []),
        key_fn=lambda h: (str(h.get("ip") or ""), str(h.get("mac") or "").lower()),
    )
    bp["arp_entries"] = _merge_unique_dicts(
        bp.get("arp_entries", []),
        np.get("arp_entries", []),
        key_fn=lambda a: (str(a.get("ip") or ""), str(a.get("mac") or "").lower()),
    )

    bbm = bp.setdefault("broadcast_multicast", {})
    nbm = np.get("broadcast_multicast", {})
    for bm_key in ("mdns", "ssdp", "nbns", "lldp", "cdp", "stp", "ipv6_ra"):
        bbm[bm_key] = _merge_unique_dicts(
            bbm.get(bm_key, []),
            nbm.get(bm_key, []),
            key_fn=lambda x: str(sorted(x.items())),
        )

    bdns = bp.setdefault("dns_observations", {})
    ndns = np.get("dns_observations", {})
    for dk in ("queries", "txt_records", "resolved_answers"):
        bdns[dk] = _merge_unique_dicts(bdns.get(dk, []), ndns.get(dk, []), key_fn=lambda x: str(sorted(x.items())))

    bhttp = bp.setdefault("http_metadata", {})
    nhttp = np.get("http_metadata", {})
    bhttp["hosts"] = _merge_unique_scalars(bhttp.get("hosts", []), nhttp.get("hosts", []))
    bhttp["user_agents"] = _merge_unique_scalars(bhttp.get("user_agents", []), nhttp.get("user_agents", []))
    for hk in ("requests", "responses"):
        bhttp[hk] = _merge_unique_dicts(bhttp.get(hk, []), nhttp.get(hk, []), key_fn=lambda x: str(sorted(x.items())))

    # 3. Hardware-Sensoren (Flipper Zero / ESP32 Marauder) verlustfrei aggregieren
    nhw = np.get("hardware_sensors", {}).get("esp32_marauder")
    if nhw:
        bhw = bp.setdefault("hardware_sensors", {}).setdefault(
            "esp32_marauder",
            {
                "source": nhw.get("source", "multi-session"),
                "cycles_completed": 0,
                "access_points": [],
                "probe_requests": [],
                "probe_clients": [],
                "client_pnls": [],
                "ble_devices": [],
                "flipper_assets": [],
                "raw_logs": [],
                "errors": [],
            },
        )
        _merge_parsed_marauder(bhw, nhw)
        bhw["cycles_completed"] = int(bhw.get("cycles_completed", 0)) + int(nhw.get("cycles_completed", 0))
        bhw["raw_logs"] = _merge_unique_scalars(bhw.get("raw_logs", []), nhw.get("raw_logs", []))
        bhw["errors"] = _merge_unique_scalars(bhw.get("errors", []), nhw.get("errors", []))
        bhw["source"] = f"{bhw.get('port') or 'USB'} (fortgesetzt, {len(sessions)} Sessions)"

    # 4. CTF-Plugins zusammenführen
    bpl = bp.setdefault("ctf_plugins", {})
    npl = np.get("ctf_plugins", {})
    for pname, nval in npl.items():
        if not isinstance(nval, dict):
            continue
        bval = bpl.setdefault(pname, copy.deepcopy(nval))
        if bval is nval:
            continue
        for k, v in nval.items():
            if isinstance(v, list):
                if v and isinstance(v[0], dict):
                    bval[k] = _merge_unique_dicts(bval.get(k, []), v, key_fn=lambda x: str(sorted(x.items())))
                else:
                    bval[k] = _merge_unique_scalars(bval.get(k, []), v)
            elif k == "count" and isinstance(v, int):
                # Recompute wenn matches/findings vorhanden
                if isinstance(bval.get("matches"), list):
                    bval[k] = len(bval["matches"])
                elif isinstance(bval.get("findings"), list):
                    bval[k] = len(bval["findings"])
                else:
                    bval[k] = max(int(bval.get(k, 0)), v)
            elif k == "host_count" and isinstance(bval.get("hosts"), list):
                bval[k] = len(bval["hosts"])
            elif k == "ap_count" and isinstance(bval.get("aps"), list):
                bval[k] = len(bval["aps"])
            elif k == "total_findings" and isinstance(v, int):
                bval[k] = max(int(bval.get(k, 0)), v)
            elif isinstance(v, bool):
                bval[k] = bool(bval.get(k)) or v
            elif bval.get(k) in (None, "", "–"):
                bval[k] = copy.deepcopy(v)

    # 5. Aktive Phase-4-Probes (`metadata_probe`) zusammenführen
    bm_probe = merged.setdefault("metadata_probe", {})
    nm_probe = new_summary.get("metadata_probe", {})
    if nm_probe:
        bm_probe["profile"] = nm_probe.get("profile") or bm_probe.get("profile")
        if nm_probe.get("http_probe"):
            bm_probe["http_probe"] = copy.deepcopy(nm_probe["http_probe"])
        if nm_probe.get("tls_probe", {}).get("inspected"):
            bm_probe["tls_probe"] = copy.deepcopy(nm_probe["tls_probe"])
        bm_probe["extra_tls_certs"] = _merge_unique_dicts(
            bm_probe.get("extra_tls_certs", []),
            nm_probe.get("extra_tls_certs", []),
            key_fn=lambda c: (str(c.get("host") or ""), int(c.get("port") or 0)),
        )
        # Port-Scan Hosts & Ports verschmelzen
        bps = bm_probe.setdefault("port_scan", {"enabled": False, "hosts": []})
        nps = nm_probe.get("port_scan", {})
        if nps.get("enabled"):
            bps["enabled"] = True
            host_map: dict[str, dict[str, Any]] = {}
            for h in list(bps.get("hosts", [])) + list(nps.get("hosts", [])):
                ip = str(h.get("ip") or "")
                if not ip:
                    continue
                if ip not in host_map:
                    host_map[ip] = copy.deepcopy(h)
                else:
                    prev = host_map[ip]
                    prev["roles"] = _merge_unique_scalars(prev.get("roles", []), h.get("roles", []))
                    prev["open_ports"] = sorted(
                        _merge_unique_dicts(
                            prev.get("open_ports", []),
                            h.get("open_ports", []),
                            key_fn=lambda op: (int(op.get("port") or 0), str(op.get("protocol") or "tcp")),
                        ),
                        key=lambda op: int(op.get("port") or 0),
                    )
                    prev["closed_count"] = max(int(prev.get("closed_count", 0)), int(h.get("closed_count", 0)))
                    prev["filtered_count"] = max(int(prev.get("filtered_count", 0)), int(h.get("filtered_count", 0)))
            bps["hosts"] = [host_map[k] for k in sorted(host_map.keys())]
            bps["ports_checked"] = sorted(set(bps.get("ports_checked", [])) | set(nps.get("ports_checked", [])))

        bca = bm_probe.setdefault("ctf_active", {})
        nca = nm_probe.get("ctf_active", {})
        for list_key, key_fn in (
            ("banners", lambda x: (x.get("ip"), x.get("port"))),
            ("service_fingerprints", lambda x: (x.get("ip"), x.get("port"))),
            ("cloud_services", lambda x: (x.get("ip"), x.get("port"))),
            ("tls_audits", lambda x: (x.get("ip"), x.get("port"))),
            ("tls_postures", lambda x: (x.get("ip"), x.get("port"))),
            ("ssh_audits", lambda x: (x.get("ip"), x.get("port"))),
            ("http_triage", lambda x: x.get("url")),
            ("ldap_rootdse", lambda x: (x.get("ip"), x.get("port"))),
            ("udp_probes", lambda x: (x.get("ip"), x.get("port"))),
            ("snmp_mibs", lambda x: x.get("ip")),
            ("snmp_sys_enum", lambda x: x.get("ip")),
            ("snmpv3_discovery", lambda x: (x.get("ip"), x.get("port"))),
            ("netbios_status", lambda x: x.get("ip")),
            ("active_mdns", lambda x: (x.get("ip"), x.get("service"))),
            ("upnp_devices", lambda x: str(x.get("location") or x.get("ip"))),
            ("egress_matrix", lambda x: (x.get("target"), x.get("port"), x.get("protocol"))),
            ("reverse_dns", lambda x: x.get("ip")),
        ):
            if nca.get(list_key):
                bca[list_key] = _merge_unique_dicts(bca.get(list_key, []), nca.get(list_key, []), key_fn=key_fn)
        for dict_key in ("traceroute", "path_mtu", "client_isolation", "ipv6_active", "wpad_proxy", "dnssec_split_horizon", "peak_dns_intel", "multicast_and_arp"):
            if nca.get(dict_key):
                bca[dict_key] = copy.deepcopy(nca[dict_key])

    # 6. TShark Post-Processing kombinieren (SNIs, Protokolle, Conversations summieren/mergen)
    btp = merged.get("tshark_postprocess") or {}
    ntp = new_summary.get("tshark_postprocess") or {}
    if ntp.get("enabled"):
        if not btp.get("enabled"):
            merged["tshark_postprocess"] = copy.deepcopy(ntp)
        else:
            btp["ip_conversations"] = int(btp.get("ip_conversations", 0)) + int(ntp.get("ip_conversations", 0))
            btp["tcp_conversations"] = int(btp.get("tcp_conversations", 0)) + int(ntp.get("tcp_conversations", 0))
            btp["udp_conversations"] = int(btp.get("udp_conversations", 0)) + int(ntp.get("udp_conversations", 0))
            btp["expert_warning_lines"] = int(btp.get("expert_warning_lines", 0)) + int(ntp.get("expert_warning_lines", 0))
            snis = sorted(set(btp.get("tls_snis_sample") or []) | set(ntp.get("tls_snis_sample") or []))
            btp["tls_snis_sample"] = snis
            btp["unique_tls_snis"] = len(snis)
            btp["top_dns_queries"] = _merge_unique_scalars(btp.get("top_dns_queries", []), ntp.get("top_dns_queries", []))
            btp["observed_synack_services"] = _merge_unique_scalars(
                btp.get("observed_synack_services", []), ntp.get("observed_synack_services", [])
            )
            proto_map: dict[str, dict[str, int]] = {}
            for p in list(btp.get("top_protocols") or []) + list(ntp.get("top_protocols") or []):
                pr = str(p.get("protocol") or "")
                if pr:
                    rec = proto_map.setdefault(pr, {"frames": 0, "bytes": 0})
                    rec["frames"] += int(p.get("frames", 0))
                    rec["bytes"] += int(p.get("bytes", 0))
            btp["top_protocols"] = sorted(
                [{"protocol": k, "frames": v["frames"], "bytes": v["bytes"]} for k, v in proto_map.items()],
                key=lambda x: (-x["frames"], -x["bytes"], x["protocol"]),
            )
            btp["top_expert_warnings"] = _merge_unique_scalars(
                btp.get("top_expert_warnings", []), ntp.get("top_expert_warnings", [])
            )
            merged["tshark_postprocess"] = btp

    # 7. Raw-Referenzen behalten & neue Session-Referenzen ergänzen
    brefs = merged.setdefault("raw_references", {})
    for rk, rv in (new_summary.get("raw_references") or {}).items():
        if rk not in brefs:
            brefs[rk] = rv
        elif brefs[rk] != rv:
            brefs[f"{rk}_session_{len(sessions)}"] = rv

    return merged
