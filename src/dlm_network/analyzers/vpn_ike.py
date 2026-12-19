"""Passiver VPN- & Tunnel-Analyzer (IKEv1/IKEv2, WireGuard, OpenVPN, ESP).

Extrahiert rein passiv aus PCAPs:
- IKEv1/IKEv2-Sitzungen (500/4500/udp): Version, Exchange-Typ (Main Mode vs. Aggressive Mode,
  IKE_SA_INIT), bekannte Vendor-IDs (Cisco, Fortinet, StrongSwan/pfSense, SonicWall, DPD, NAT-T)
  sowie Proposals (Verschlüsselung, Hash, Auth-Methode, DH-Gruppe)
- WireGuard-Handshake-Indikatoren (`wg.type`)
- OpenVPN-Control-Handshakes (`openvpn.type`)
- IPsec-ESP-Tunnel-Endpunkte (`esp`)
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer

EXCHANGE_TYPES: dict[str, str] = {
    "1": "IKEv1 Base (1)",
    "2": "IKEv1 Main Mode (2)",
    "4": "IKEv1 Aggressive Mode (4)",
    "5": "IKEv1 Informational (5)",
    "32": "IKEv1 Quick Mode (32)",
    "34": "IKEv2 IKE_SA_INIT (34)",
    "35": "IKEv2 IKE_AUTH (35)",
    "36": "IKEv2 CREATE_CHILD_SA (36)",
    "37": "IKEv2 INFORMATIONAL (37)",
}

KNOWN_VID_PREFIXES: list[tuple[str, str]] = [
    ("12f5f28c457168a9702d9fe274cc0100", "Cisco Unity"),
    ("afcad71368a1f1c96b8696fc77570100", "RFC 3706 DPD"),
    ("4a131c81070358455c5728f20e95452f", "RFC 3947 NAT-T"),
    ("90cb80913ebb696e086381b5ec427b1f", "draft-ietf-ipsec-nat-t-ike-02"),
    ("4485152d18b6bbcd0be8a8469579ddcc", "draft-ietf-ipsec-nat-t-ike-00"),
    ("8299031757a36082c6a621de", "Fortinet FortiGate"),
    ("166f932d55eb64d8e4df4fd37e2313f0", "StrongSwan / pfSense"),
    ("09002689dfd6b712", "Cisco XAUTH"),
    ("4048b7d56ebce88525e7de7f00d6c2d3", "IKE Fragmentation / SonicWall"),
    ("1e2b516905991c7d7c96fcbfb587e461", "Microsoft Windows IPsec"),
    ("f4ed19e0c114eb516faaac0ee37daf28", "Check Point"),
]

IKE_ENCR: dict[str, str] = {"1": "DES", "5": "3DES", "7": "AES-CBC", "8": "Camellia"}
IKE_HASH: dict[str, str] = {"1": "MD5", "2": "SHA1", "4": "SHA2-256", "5": "SHA2-384", "6": "SHA2-512"}
IKE_AUTH: dict[str, str] = {"1": "PSK", "3": "RSA-Sig", "65001": "XAUTH-PSK", "65003": "XAUTH-RSA"}


def _identify_vid(vid_hex: str, vid_str: str = "") -> str:
    clean = vid_hex.lower().replace(":", "").strip()
    if clean:
        for prefix, label in KNOWN_VID_PREFIXES:
            if clean.startswith(prefix):
                return label
    if vid_str and vid_str.strip():
        return vid_str.strip()[:60]
    if clean:
        return f"VID:{clean[:16]}"
    return ""


def _decode_ike_version(ver_raw: str) -> str:
    if not ver_raw:
        return "unknown"
    try:
        val = int(ver_raw, 16) if ver_raw.lower().startswith("0x") else int(ver_raw)
        major = (val >> 4) & 0x0F
        minor = val & 0x0F
        return f"IKEv{major}.{minor}"
    except ValueError:
        return ver_raw


class VPNIKEAnalyzer(BaseAnalyzer):
    name = "vpn_ike"
    title = "VPN & IPsec/IKEv1/IKEv2 Analyzer"
    description = "Passives IKEv1/IKEv2-Vendor-ID-, Aggressive-Mode-, WireGuard- & OpenVPN-Profiling."
    required_protocols = {"isakmp", "esp", "wg", "openvpn"}

    def empty_result(self) -> dict[str, Any]:
        return {
            "skipped_by_protocol_gate": True,
            "ike_sessions": [],
            "aggressive_mode_count": 0,
            "wg_handshakes": 0,
            "openvpn_handshakes": 0,
            "esp_tunnels": [],
        }

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        present = ctx.ensure_present_protocols()
        ike_sessions: list[dict[str, Any]] = []
        wg_handshakes = 0
        openvpn_handshakes = 0
        esp_tunnels: list[dict[str, Any]] = []

        # 1. IKEv1 / IKEv2 (ISAKMP)
        if not present or "isakmp" in present or "udp" in present:
            rows = ctx.run_tshark_fields(
                "isakmp",
                [
                    "frame.number",
                    "ip.src",
                    "ip.dst",
                    "isakmp.version",
                    "isakmp.exchangetype",
                    "isakmp.vid_bytes",
                    "isakmp.vid_string",
                    "isakmp.ike.attr.encryption_algorithm",
                    "isakmp.ike.attr.hash_algorithm",
                    "isakmp.ike.attr.authentication_method",
                    "isakmp.ike.attr.group_description",
                ],
            )
            grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
            for r in rows:
                fnum, src, dst, ver_raw, exch_raw, vid_b, vid_s, encr, hsh, auth, dh = r
                exch = EXCHANGE_TYPES.get(exch_raw, f"Exchange({exch_raw})" if exch_raw else "unknown")
                ver = _decode_ike_version(ver_raw)
                key = (src, dst, exch)
                entry = grouped.setdefault(
                    key,
                    {
                        "src_ip": src,
                        "dst_ip": dst,
                        "version": ver,
                        "exchange_type": exch,
                        "vendor_ids": set(),
                        "proposals": set(),
                        "frames": 0,
                        "first_frame": fnum,
                    },
                )
                entry["frames"] += 1
                v_bytes_list = [x for x in vid_b.split(",") if x]
                v_str_list = [x for x in vid_s.split(",") if x]
                for idx, vb in enumerate(v_bytes_list):
                    vs = v_str_list[idx] if idx < len(v_str_list) else ""
                    label = _identify_vid(vb, vs)
                    if label:
                        entry["vendor_ids"].add(label)
                if not v_bytes_list and v_str_list:
                    for vs in v_str_list:
                        label = _identify_vid("", vs)
                        if label:
                            entry["vendor_ids"].add(label)

                parts: list[str] = []
                if encr:
                    parts.append(IKE_ENCR.get(encr.split(",")[0], f"ENC({encr.split(',')[0]})"))
                if hsh:
                    parts.append(IKE_HASH.get(hsh.split(",")[0], f"HASH({hsh.split(',')[0]})"))
                if auth:
                    parts.append(IKE_AUTH.get(auth.split(",")[0], f"AUTH({auth.split(',')[0]})"))
                if dh:
                    parts.append(f"DH-{dh.split(',')[0]}")
                if parts:
                    entry["proposals"].add("/".join(parts))

            for entry in grouped.values():
                ike_sessions.append(
                    {
                        "src_ip": entry["src_ip"],
                        "dst_ip": entry["dst_ip"],
                        "version": entry["version"],
                        "exchange_type": entry["exchange_type"],
                        "vendor_ids": sorted(entry["vendor_ids"]),
                        "proposals": sorted(entry["proposals"]),
                        "frames": entry["frames"],
                        "first_frame": entry["first_frame"],
                        "wireshark_filter": f"isakmp && ip.addr == {entry['src_ip']}",
                    }
                )

        # 2. WireGuard Handshakes
        if not present or "wg" in present:
            wg_rows = ctx.run_tshark_fields("wg.type == 1 || wg.type == 2", ["frame.number", "wg.type"])
            wg_handshakes = len(wg_rows)

        # 3. OpenVPN Control Handshakes
        if not present or "openvpn" in present:
            ovpn_rows = ctx.run_tshark_fields("openvpn.type", ["frame.number", "openvpn.type"])
            openvpn_handshakes = len(ovpn_rows)

        # 4. IPsec ESP Tunnels
        if not present or "esp" in present:
            esp_rows = ctx.run_tshark_fields("esp", ["ip.src", "ip.dst", "esp.spi"])
            esp_counts: dict[tuple[str, str], set[str]] = defaultdict(set)
            esp_pkts: dict[tuple[str, str], int] = defaultdict(int)
            for src, dst, spi in esp_rows:
                esp_pkts[(src, dst)] += 1
                if spi:
                    esp_counts[(src, dst)].add(spi)
            for (src, dst), cnt in sorted(esp_pkts.items(), key=lambda x: -x[1])[:20]:
                esp_tunnels.append(
                    {
                        "src_ip": src,
                        "dst_ip": dst,
                        "packets": cnt,
                        "spis": sorted(esp_counts[(src, dst)])[:8],
                    }
                )

        aggressive_cnt = sum(1 for s in ike_sessions if "Aggressive" in s["exchange_type"])
        return {
            "ike_sessions": ike_sessions[:30],
            "aggressive_mode_count": aggressive_cnt,
            "wg_handshakes": wg_handshakes,
            "openvpn_handshakes": openvpn_handshakes,
            "esp_tunnels": esp_tunnels,
        }
