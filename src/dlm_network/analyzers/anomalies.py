"""CTF-Analyzer-Plugin: Netzwerk-Anomalien & Angriffsmuster (Passiv).

Erkennt im PCAP:
- ARP-Spoofing / MAC-Konflikte (mehrere MAC-Adressen für dieselbe IPv4-Adresse)
- DNS-Antwort-Konflikte (unterschiedliche Antworten für dieselbe Query-Domäne)
- Port-Scan-Muster (ein Absender kontaktiert >= 15 verschiedene Ziel-Ports auf demselben Ziel)
- Periodisches Beaconing (regelmäßige Verbindungsintervalle mit niedriger Standardabweichung)
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer


class AnomalyAnalyzer(BaseAnalyzer):
    name = "anomalies"
    title = "Netzwerk-Anomalien (ARP/DNS-Konflikte, Scans, Beaconing)"
    description = "Erkennt ARP-Spoofing, DNS-Konflikte, Port-Scan-Muster und periodisches Beaconing"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # 1. ARP-Spoofing / IP->MAC-Konflikte
        ip_to_macs: dict[str, set[str]] = defaultdict(set)
        for row in ctx.run_tshark_fields("arp", ["arp.src.proto_ipv4", "arp.src.hw_mac"]):
            ip_s, mac_s = row
            mac_l = mac_s.lower()
            if ip_s and ip_s != "0.0.0.0" and mac_l and mac_l not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                ip_to_macs[ip_s].add(mac_l)

        arp_conflicts = [
            {"ip": ip_s, "macs": sorted(macs), "mac_count": len(macs)}
            for ip_s, macs in sorted(ip_to_macs.items())
            if len(macs) > 1
        ]

        # 2. DNS-Antwort-Konflikte (z. B. DNS-Spoofing im lokalen Netz)
        dns_answers: dict[str, set[str]] = defaultdict(set)
        dns_servers: dict[str, set[str]] = defaultdict(set)
        for row in ctx.run_tshark_fields(
            "dns and not mdns and dns.flags.response == 1 and dns.a",
            ["ip.src", "dns.qry.name", "dns.a"],
        ):
            srv, qname, a_recs = row
            if not qname or not a_recs:
                continue
            key = qname.lower().rstrip(".")
            dns_answers[key].add(a_recs)
            dns_servers[key].add(srv)

        dns_conflicts = [
            {
                "query_name": q,
                "answer_sets": sorted(ans),
                "responding_servers": sorted(dns_servers[q]),
            }
            for q, ans in sorted(dns_answers.items())
            if len(ans) > 1 and len(dns_servers[q]) > 1
        ]

        # 3. Port-Scan-Muster (TCP SYN an viele verschiedene Ports)
        syn_targets: dict[tuple[str, str], set[int]] = defaultdict(set)
        for row in ctx.run_tshark_fields(
            "tcp.flags.syn == 1 and tcp.flags.ack == 0",
            ["ip.src", "ip.dst", "tcp.dstport"],
        ):
            src, dst, dport = row
            if src and dst and dport.isdigit():
                syn_targets[(src, dst)].add(int(dport))

        port_scans = [
            {
                "src_ip": src,
                "dst_ip": dst,
                "unique_dst_ports": len(ports),
                "sample_ports": sorted(ports)[:15],
            }
            for (src, dst), ports in sorted(syn_targets.items(), key=lambda kv: len(kv[1]), reverse=True)
            if len(ports) >= 15
        ]

        # 4. Beaconing-Erkennung (regelmäßige Verbindungs-Startzeiten je src->dst:port)
        conn_times: dict[tuple[str, str, str], list[float]] = defaultdict(list)
        for row in ctx.run_tshark_fields(
            "tcp.flags.syn == 1 and tcp.flags.ack == 0",
            ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport"],
        ):
            ts_s, src, dst, dport = row
            try:
                ts = float(ts_s)
            except ValueError:
                continue
            if src and dst and dport:
                conn_times[(src, dst, dport)].append(ts)

        beacons: list[dict[str, Any]] = []
        for (src, dst, dport), times in conn_times.items():
            if len(times) < 5:
                continue
            times.sort()
            deltas = [round(times[i + 1] - times[i], 3) for i in range(len(times) - 1)]
            mean_d = statistics.mean(deltas)
            if mean_d < 0.5:
                continue
            stdev_d = statistics.pstdev(deltas)
            jitter_ratio = stdev_d / mean_d if mean_d > 0 else 1.0
            if jitter_ratio <= 0.15:
                beacons.append(
                    {
                        "src_ip": src,
                        "dst_ip": dst,
                        "dst_port": int(dport) if dport.isdigit() else dport,
                        "count": len(times),
                        "mean_interval_sec": round(mean_d, 2),
                        "jitter_ratio": round(jitter_ratio, 3),
                    }
                )

        total = len(arp_conflicts) + len(dns_conflicts) + len(port_scans) + len(beacons)
        return {
            "total_anomalies": total,
            "arp_conflicts": arp_conflicts,
            "dns_conflicts": dns_conflicts,
            "port_scans": port_scans[:50],
            "beacons": beacons[:50],
        }
