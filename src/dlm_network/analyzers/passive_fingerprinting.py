"""CTF- & Recon-Analyzer-Plugin: Passives OS-Fingerprinting, TLS JA3/JA3S & SNI/SAN, Flow-Matrix.

Rein passiv aus dem PCAP:
1. OS-/TCP-IP-Stack-Heuristik (`p0f`-Stil) aus IP TTL, DF-Bit, TCP Window Size, MSS & TCP Options Order.
2. TLS-Fingerprinting (JA3 / JA3S MD5-Hashes inkl. bekannter Client-Signaturen) sowie komplettes
   SNI- und X.509-Zertifikats-SAN-Inventar (auch ohne Keylog sichtbar).
3. Flow-Matrix & Top-Talkers (Bytes/Pakete pro Host-Paar, Protokollverteilung, ungewöhnliche Ports).
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer

# GREASE-Werte nach RFC 8701 müssen für korrekte JA3/JA3S-Hashes herausgefiltert werden
GREASE_VALUES = {
    "0x0a0a", "0x1a1a", "0x2a2a", "0x3a3a", "0x4a4a", "0x5a5a", "0x6a6a", "0x7a7a",
    "0x8a8a", "0x9a9a", "0xaaaa", "0xbaba", "0xcaca", "0xdada", "0xeaea", "0xfafa",
    "2570", "6682", "10794", "14906", "19018", "23130", "27242", "31354",
    "35466", "39578", "43690", "47802", "51914", "56026", "60138", "64250",
}

KNOWN_JA3_SIGNATURES: dict[str, str] = {
    "e7d705a3286e19ea42f587b344ee6865": "Tor / Standard Python-urllib",
    "3b5074b1b5d032e5620f69f9f700ff0e": "Python requests / OpenSSL",
    "773906b0efdefa24a7f2b8eb6985bf37": "Go net/http Client",
    "b32309a26951912be7dba376398abc3b": "Chrome / Chromium",
    "e7eca2baf4458d095b7f45da28c16c34": "Firefox",
    "456523fc94726331a4d5a2e1d40b2cd7": "curl / OpenSSL",
}


def _to_dec_list(raw: str) -> list[str]:
    """Wandelt kommagetrennte Hex- oder Dezimal-Werte aus tshark unter Entfernung von GREASE in Dezimal-Strings um."""
    if not raw:
        return []
    out: list[str] = []
    for tok in raw.split(","):
        t = tok.strip().lower()
        if not t or t in GREASE_VALUES:
            continue
        try:
            val = int(t, 16) if t.startswith("0x") else int(t)
            if str(val) not in GREASE_VALUES:
                out.append(str(val))
        except ValueError:
            continue
    return out


def compute_ja3(version: str, ciphers: str, extensions: str, curves: str, ec_formats: str) -> tuple[str, str]:
    """Berechnet JA3-String und JA3-MD5-Hash nach Salesforce-Spezifikation."""
    ver_list = _to_dec_list(version)
    ver_dec = ver_list[0] if ver_list else ""
    ja3_str = ",".join(
        [
            ver_dec,
            "-".join(_to_dec_list(ciphers)),
            "-".join(_to_dec_list(extensions)),
            "-".join(_to_dec_list(curves)),
            "-".join(_to_dec_list(ec_formats)),
        ]
    )
    return ja3_str, hashlib.md5(ja3_str.encode("ascii")).hexdigest()  # noqa: S324


def compute_ja3s(version: str, cipher: str, extensions: str) -> tuple[str, str]:
    """Berechnet JA3S-String und JA3S-MD5-Hash aus einem TLS ServerHello."""
    ver_list = _to_dec_list(version)
    ver_dec = ver_list[0] if ver_list else ""
    ja3s_str = ",".join(
        [
            ver_dec,
            "-".join(_to_dec_list(cipher)),
            "-".join(_to_dec_list(extensions)),
        ]
    )
    return ja3s_str, hashlib.md5(ja3s_str.encode("ascii")).hexdigest()  # noqa: S324


def guess_os_from_tcp_ip(ttl: int, window: int, df: bool, mss: int, opts_order: str) -> tuple[str, str]:
    """Schätzt Betriebssystem & Konfidenz aus passiven IP-/TCP-SYN-Merkmalen (`p0f`-Heuristik)."""
    # Initial-TTL auf typische Startwerte (32, 64, 128, 255) normieren
    if ttl <= 64:
        init_ttl = 64
    elif ttl <= 128:
        init_ttl = 128
    else:
        init_ttl = 255

    opts = opts_order.upper()
    if init_ttl == 128:
        if window in (8192, 64240, 65535) or "MSS,NOP,WS,NOP,NOP,SACK" in opts:
            return "Windows (10/11/Server)", "high"
        return "Windows", "medium"

    if init_ttl == 255:
        if window in (4128, 16384):
            return "Cisco IOS / Netzwerkgerät", "high"
        return "Netzwerkgerät / Solaris / BSD", "medium"

    # init_ttl == 64
    if window == 65535 and ("TS" in opts or "WS" in opts):
        if "MSS,NOP,WS,NOP,NOP,TS" in opts:
            return "macOS / iOS (Darwin)", "high"
        return "FreeBSD / macOS / iOS", "medium"
    if window in (29200, 64240, 5840, 14600) or "MSS,SACK,TS,NOP,WS" in opts:
        return "Linux / Android", "high"
    if df:
        return "Linux / Unix-like", "medium"
    return "Unix / Embedded", "low"


class PassiveFingerprintingAnalyzer(BaseAnalyzer):
    name = "passive_fingerprinting"
    title = "Passives OS-/TLS-Fingerprinting (JA3/JA3S/SNI) & Flow-Matrix"
    description = "OS-Stack-Heuristik (p0f-Stil), TLS JA3/JA3S, SNI/SAN-Inventar und Top-Talker-Flows"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # ------------------------------------------------------------------
        # 1. Passives OS-Fingerprinting (TCP SYN / SYN-ACK via Scapy für exakte Options-Reihenfolge)
        # ------------------------------------------------------------------
        os_fingerprints: dict[str, dict[str, Any]] = {}
        try:
            from scapy.all import IP, TCP  # type: ignore[import-untyped]

            packets = ctx.get_scapy_packets()
            for pkt in packets:
                if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                    continue
                tcp = pkt[TCP]
                # Nur SYN (0x02) oder SYN-ACK (0x12) auswerten
                flags = int(tcp.flags)
                if not (flags & 0x02):
                    continue
                src_ip = str(pkt[IP].src)
                if src_ip in os_fingerprints:
                    continue
                ttl = int(pkt[IP].ttl)
                df = bool(pkt[IP].flags.DF)
                win = int(tcp.window)
                opt_names = []
                mss_val = 0
                for opt_k, opt_v in tcp.options or []:
                    name_u = str(opt_k).upper()
                    if name_u == "WSCALE":
                        name_u = "WS"
                    elif name_u == "SACKOK":
                        name_u = "SACK"
                    elif name_u == "TIMESTAMP":
                        name_u = "TS"
                    elif name_u == "MSS" and isinstance(opt_v, int):
                        mss_val = opt_v
                    if name_u != "EOL":
                        opt_names.append(name_u)
                opts_order = ",".join(opt_names)
                os_guess, conf = guess_os_from_tcp_ip(ttl, win, df, mss_val, opts_order)
                os_fingerprints[src_ip] = {
                    "ip": src_ip,
                    "os_guess": os_guess,
                    "confidence": conf,
                    "ttl": ttl,
                    "df": df,
                    "window": win,
                    "mss": mss_val or None,
                    "tcp_options": opts_order,
                }
        except Exception:  # noqa: BLE001
            pass

        # Fallback: IP-TTL-Heuristik für Hosts ohne TCP SYN (z. B. UDP/ICMP-only)
        for row in ctx.run_tshark_fields("ip", ["ip.src", "ip.ttl", "ip.flags.df"]):
            src_ip, ttl_s, df_s = row
            if not src_ip or src_ip in os_fingerprints or not ttl_s.isdigit():
                continue
            ttl = int(ttl_s)
            guess, _ = guess_os_from_tcp_ip(ttl, 0, df_s in ("1", "True", "true"), 0, "")
            os_fingerprints[src_ip] = {
                "ip": src_ip,
                "os_guess": guess,
                "confidence": "low (TTL-only)",
                "ttl": ttl,
                "df": df_s in ("1", "True", "true"),
                "window": None,
                "mss": None,
                "tcp_options": "",
            }

        # ------------------------------------------------------------------
        # 2. TLS JA3 / JA3S, SNI-Inventar & Zertifikats-SANs
        # ------------------------------------------------------------------
        ja3_clients: list[dict[str, Any]] = []
        ja3_seen: set[tuple[str, str, str]] = set()
        sni_set: set[str] = set()
        sni_per_ip: dict[str, set[str]] = defaultdict(set)

        for row in ctx.run_tshark_fields(
            "tls.handshake.type == 1",
            [
                "ip.src",
                "ip.dst",
                "tcp.dstport",
                "tls.handshake.version",
                "tls.handshake.ciphersuite",
                "tls.handshake.extension.type",
                "tls.handshake.extensions_supported_group",
                "tls.handshake.extensions_ec_point_format",
                "tls.handshake.extensions_server_name",
            ],
        ):
            src, dst, dport, ver, ciphers, exts, groups, formats, sni = row
            if sni:
                sni_set.add(sni)
                if dst:
                    sni_per_ip[dst].add(sni)
            ja3_str, ja3_hash = compute_ja3(ver, ciphers, exts, groups, formats)
            sig = (src, ja3_hash, sni)
            if sig in ja3_seen or not ver:
                continue
            ja3_seen.add(sig)
            ja3_clients.append(
                {
                    "src_ip": src,
                    "dst_ip": dst,
                    "dst_port": int(dport) if dport.isdigit() else dport,
                    "sni": sni,
                    "ja3": ja3_hash,
                    "known_client": KNOWN_JA3_SIGNATURES.get(ja3_hash, ""),
                    "ja3_raw": ja3_str[:120],
                }
            )

        ja3s_servers: list[dict[str, Any]] = []
        ja3s_seen: set[tuple[str, str]] = set()
        for row in ctx.run_tshark_fields(
            "tls.handshake.type == 2",
            ["ip.src", "tcp.srcport", "tls.handshake.version", "tls.handshake.ciphersuite", "tls.handshake.extension.type"],
        ):
            src, sport, ver, cipher, exts = row
            if not ver:
                continue
            ja3s_str, ja3s_hash = compute_ja3s(ver, cipher, exts)
            if (src, ja3s_hash) in ja3s_seen:
                continue
            ja3s_seen.add((src, ja3s_hash))
            ja3s_servers.append(
                {
                    "server_ip": src,
                    "server_port": int(sport) if sport.isdigit() else sport,
                    "ja3s": ja3s_hash,
                    "ja3s_raw": ja3s_str[:120],
                }
            )

        cert_sans: list[dict[str, Any]] = []
        cert_seen: set[tuple[str, str]] = set()
        for row in ctx.run_tshark_fields(
            "tls.handshake.certificate",
            ["ip.src", "tcp.srcport", "x509ce.dNSName", "x509sat.uTF8String", "x509sat.printableString"],
        ):
            src, sport, dns_sans, utf8_s, print_s = row
            names = [x.strip() for x in dns_sans.split(",") if x.strip()]
            subjects = [x.strip() for x in (utf8_s + "," + print_s).split(",") if x.strip()]
            if not (names or subjects):
                continue
            sig = (src, ",".join(names[:5]))
            if sig in cert_seen:
                continue
            cert_seen.add(sig)
            for n in names:
                sni_per_ip[src].add(n)
            cert_sans.append(
                {
                    "server_ip": src,
                    "server_port": int(sport) if sport.isdigit() else sport,
                    "san_dns_names": sorted(set(names))[:25],
                    "subject_tokens": sorted(set(subjects))[:10],
                }
            )

        # ------------------------------------------------------------------
        # 3. Flow-Matrix & Top-Talkers
        # ------------------------------------------------------------------
        flow_packets: Counter[tuple[str, str, str, str]] = Counter()
        flow_bytes: Counter[tuple[str, str, str, str]] = Counter()
        host_bytes: Counter[str] = Counter()

        for row in ctx.run_tshark_fields(
            "ip or ipv6",
            ["ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "frame.len", "_ws.col.protocol", "tcp.dstport", "udp.dstport"],
        ):
            ip4_s, ip6_s, ip4_d, ip6_d, flen_s, proto, tcp_dp, udp_dp = row
            src = ip4_s or ip6_s
            dst = ip4_d or ip6_d
            if not (src and dst):
                continue
            flen = int(flen_s) if flen_s.isdigit() else 0
            dport = tcp_dp or udp_dp or "-"
            key = (src, dst, proto or "IP", dport)
            flow_packets[key] += 1
            flow_bytes[key] += flen
            host_bytes[src] += flen

        top_flows = [
            {
                "src_ip": k[0],
                "dst_ip": k[1],
                "protocol": k[2],
                "dst_port": k[3],
                "packets": flow_packets[k],
                "bytes": b_cnt,
            }
            for k, b_cnt in flow_bytes.most_common(40)
        ]
        top_talkers = [{"ip": ip_s, "bytes_sent": b_cnt} for ip_s, b_cnt in host_bytes.most_common(20)]

        return {
            "os_fingerprints": sorted(os_fingerprints.values(), key=lambda x: x["ip"]),
            "tls": {
                "ja3_clients": ja3_clients[:100],
                "ja3s_servers": ja3s_servers[:100],
                "sni_hosts": sorted(sni_set),
                "sni_by_ip": {k: sorted(v) for k, v in sni_per_ip.items()},
                "certificate_sans": cert_sans[:100],
            },
            "flows": {
                "unique_flows": len(flow_packets),
                "top_flows": top_flows,
                "top_talkers": top_talkers,
            },
        }
