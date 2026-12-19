"""Passiver Enterprise-Operations-Analyzer (Syslog, RADIUS, NTP-Peer-Graph).

Extrahiert Infrastruktur- und Betriebsmetadaten aus PCAPs:
- Syslog (`514/udp`): Facility, Severity und unverschlüsselte Meldungs-Previews
- RADIUS (`1812/1813/udp`): Paket-Typ (Access-Request/Accept/Reject, Accounting), User-Name, NAS-IP
- NTP (`123/udp`): Peer-Graph (Client <-> Server), NTP-Version, Modus und Stratum
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer

SYSLOG_SEVERITIES: dict[str, str] = {
    "0": "EMERG",
    "1": "ALERT",
    "2": "CRIT",
    "3": "ERR",
    "4": "WARN",
    "5": "NOTICE",
    "6": "INFO",
    "7": "DEBUG",
}

SYSLOG_FACILITIES: dict[str, str] = {
    "0": "kern",
    "1": "user",
    "2": "mail",
    "3": "daemon",
    "4": "auth",
    "5": "syslog",
    "10": "authpriv",
    "16": "local0",
    "17": "local1",
    "18": "local2",
    "19": "local3",
    "20": "local4",
    "21": "local5",
    "22": "local6",
    "23": "local7",
}

RADIUS_CODES: dict[str, str] = {
    "1": "Access-Request",
    "2": "Access-Accept",
    "3": "Access-Reject",
    "4": "Accounting-Request",
    "5": "Accounting-Response",
    "11": "Access-Challenge",
}

NTP_MODES: dict[str, str] = {
    "1": "SymActive",
    "2": "SymPassive",
    "3": "Client",
    "4": "Server",
    "5": "Broadcast",
    "6": "Control",
    "7": "Private/Monlist",
}


class EnterpriseOpsAnalyzer(BaseAnalyzer):
    name = "enterprise_ops"
    title = "Enterprise Operations (Syslog, RADIUS, NTP)"
    description = "Passives Syslog-, RADIUS-Auth- und NTP-Peer-Graph-Profiling."
    required_protocols = {"syslog", "radius", "ntp"}

    def empty_result(self) -> dict[str, Any]:
        return {
            "skipped_by_protocol_gate": True,
            "syslog_messages": [],
            "radius_events": [],
            "ntp_peers": [],
        }

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        present = ctx.ensure_present_protocols()
        syslog_messages: list[dict[str, Any]] = []
        radius_events: list[dict[str, Any]] = []
        ntp_peers: list[dict[str, Any]] = []

        # 1. Syslog (514/udp)
        if not present or "syslog" in present or "udp" in present:
            rows = ctx.run_tshark_fields(
                "syslog",
                [
                    "frame.number",
                    "ip.src",
                    "ip.dst",
                    "syslog.facility",
                    "syslog.level",
                    "syslog.msg",
                ],
            )
            for fnum, src, dst, fac, lvl, msg in rows[:40]:
                syslog_messages.append(
                    {
                        "frame": fnum,
                        "src_ip": src,
                        "dst_ip": dst,
                        "facility": SYSLOG_FACILITIES.get(fac, f"fac{fac}" if fac else "unknown"),
                        "severity": SYSLOG_SEVERITIES.get(lvl, lvl or "INFO"),
                        "message": msg[:180],
                    }
                )

        # 2. RADIUS (1812/1813/udp)
        if not present or "radius" in present or "udp" in present:
            rows = ctx.run_tshark_fields(
                "radius",
                [
                    "frame.number",
                    "ip.src",
                    "ip.dst",
                    "radius.code",
                    "radius.User_Name",
                    "radius.NAS_IP_Address",
                ],
            )
            for fnum, src, dst, code, user, nas in rows[:40]:
                radius_events.append(
                    {
                        "frame": fnum,
                        "src_ip": src,
                        "dst_ip": dst,
                        "code": RADIUS_CODES.get(code, f"Code({code})" if code else "unknown"),
                        "username": user,
                        "nas_ip": nas,
                    }
                )

        # 3. NTP Peer Graph (123/udp)
        if not present or "ntp" in present or "udp" in present:
            rows = ctx.run_tshark_fields(
                "ntp",
                [
                    "ip.src",
                    "ip.dst",
                    "ntp.flags.vn",
                    "ntp.flags.mode",
                    "ntp.stratum",
                ],
            )
            ntp_agg: dict[tuple[str, str, str, str], dict[str, Any]] = {}
            for src, dst, vn, mode, stratum in rows:
                mode_lbl = NTP_MODES.get(mode, f"Mode({mode})" if mode else "unknown")
                key = (src, dst, f"NTPv{vn}" if vn else "NTP", mode_lbl)
                entry = ntp_agg.setdefault(
                    key,
                    {
                        "src_ip": src,
                        "dst_ip": dst,
                        "version": key[2],
                        "mode": mode_lbl,
                        "stratums": set(),
                        "packets": 0,
                    },
                )
                entry["packets"] += 1
                if stratum:
                    entry["stratums"].add(stratum)
            for entry in sorted(ntp_agg.values(), key=lambda x: -x["packets"])[:30]:
                ntp_peers.append(
                    {
                        "src_ip": entry["src_ip"],
                        "dst_ip": entry["dst_ip"],
                        "version": entry["version"],
                        "mode": entry["mode"],
                        "stratum": ",".join(sorted(entry["stratums"])) or "–",
                        "packets": entry["packets"],
                    }
                )

        return {
            "syslog_messages": syslog_messages,
            "radius_events": radius_events,
            "ntp_peers": ntp_peers,
        }
