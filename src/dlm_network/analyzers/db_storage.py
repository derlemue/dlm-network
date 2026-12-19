"""CTF- & Recon-Analyzer-Plugin: Datenbank-, API-/WebSocket-, Storage-Traffic & DNS-Intelligenz (dlm-network v5).

Extrahiert rein passiv aus dem PCAP:
- Datenbank-Queries & Handshakes: MySQL, PostgreSQL, Redis, MongoDB
- Moderne Web-/API-Protokolle: WebSockets, HTTP/2 / gRPC, GraphQL-Queries
- Storage-/File-Transfer: NFS & TFTP-Dateinamen
- Erweiterte passive DNS-Intelligenz: DoT (853/tcp), DoH-Indikatoren, DGA-Domänen-Scoring
  und Fast-Flux-Erkennung (niedrige TTL + viele wechselnde A-Records)
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe, try_decode_ascii

KNOWN_DOH_HOSTS = {
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard.com",
}


def _dga_score(domain: str) -> float:
    """Einfacher Heuristik-Score (0.0–1.0) für algorithmisch generierte Domänen/Labels (DGA)."""
    parts = domain.strip().rstrip(".").lower().split(".")
    if len(parts) < 2:
        return 0.0
    # Längstes Label vor der TLD bewerten (erfasst sowohl DGA-SLDs als auch DGA-Subdomains)
    sld = max(parts[:-1], key=len)
    if len(sld) < 12 or sld.isdigit():
        return 0.0
    counts = Counter(sld)
    ent = -sum((c / len(sld)) * math.log2(c / len(sld)) for c in counts.values())
    vowels = sum(1 for c in sld if c in "aeiou")
    digits = sum(1 for c in sld if c.isdigit())
    vowel_ratio = vowels / len(sld)
    digit_ratio = digits / len(sld)
    score = 0.0
    if ent >= 3.4:
        score += 0.45
    if vowel_ratio < 0.18:
        score += 0.30
    if digit_ratio >= 0.25:
        score += 0.25
    return round(min(1.0, score), 2)


class DBStorageDNSIntelAnalyzer(BaseAnalyzer):
    name = "db_storage"
    title = "Datenbanken, APIs/WebSockets, NFS/TFTP & DNS-Intelligenz (DoT/DoH/DGA)"
    description = "MySQL, PostgreSQL, Redis, MongoDB, WebSocket/gRPC/GraphQL, NFS/TFTP, DoT/DoH, DGA & Fast-Flux"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        db_events: list[dict[str, str]] = []
        db_seen: set[tuple[str, str, str]] = set()

        def _add_db(proto: str, src: str, dst: str, detail: str) -> None:
            d_clean = detail.strip()[:220]
            if not d_clean:
                return
            sig = (proto, src, d_clean[:100])
            if sig in db_seen:
                return
            db_seen.add(sig)
            db_events.append({"protocol": proto, "src_ip": src, "dst_ip": dst, "detail": d_clean})

        # 1. MySQL
        for row in ctx.run_tshark_fields("mysql", ["ip.src", "ip.dst", "mysql.version", "mysql.user", "mysql.query"]):
            src, dst, ver, user, qry = row
            detail = " | ".join(x for x in [f"ver={ver}" if ver else "", f"user={user}" if user else "", f"SQL: {qry}" if qry else ""] if x)
            _add_db("MySQL", src, dst, detail)

        # 2. PostgreSQL
        for row in ctx.run_tshark_fields("pgsql", ["ip.src", "ip.dst", "pgsql.query", "pgsql.parameter_value"]):
            src, dst, qry, pval = row
            _add_db("PostgreSQL", src, dst, qry or pval)

        # 3. Redis (RESP Protokoll auf Port 6379 — TShark 4.x liefert resp.bulk_string.value als Hex-Bytes)
        for row in ctx.run_tshark_fields("resp", ["ip.src", "ip.dst", "resp.bulk_string.value", "resp.string"]):
            src, dst, bstr, sstr = row
            parts: list[str] = []
            for raw_tok in (bstr or "").split(","):
                t = raw_tok.strip()
                if not t:
                    continue
                rb = hex_to_bytes_safe(t)
                txt = (try_decode_ascii(rb, 0.7) if rb else None) or t
                parts.append(txt)
            if sstr:
                parts.append(sstr)
            _add_db("Redis", src, dst, " ".join(parts))
        # Fallback für Raw-Redis auf 6379/tcp, falls tshark-RESP nicht greift
        if not any(e["protocol"] == "Redis" for e in db_events):
            for row in ctx.run_tshark_fields("tcp.port == 6379 and tcp.payload", ["ip.src", "ip.dst", "tcp.payload"]):
                raw = hex_to_bytes_safe(row[2])
                txt = try_decode_ascii(raw, 0.7) if raw else None
                if txt:
                    clean = " ".join(ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.startswith(("*", "$")))
                    _add_db("Redis", row[0], row[1], clean)

        # 4. MongoDB
        for row in ctx.run_tshark_fields("mongo", ["ip.src", "ip.dst", "mongo.full_collection_name"]):
            _add_db("MongoDB", row[0], row[1], row[2])

        # 5. WebSockets & HTTP/2 / gRPC & GraphQL
        api_events: list[dict[str, str]] = []
        for row in ctx.run_tshark_fields("websocket", ["ip.src", "ip.dst", "websocket.payload.text"]):
            if row[2]:
                api_events.append({"protocol": "WebSocket", "src_ip": row[0], "dst_ip": row[1], "detail": row[2][:200]})
        for row in ctx.run_tshark_fields("grpc or http2.headers.path", ["ip.src", "ip.dst", "http2.headers.path", "http2.headers.authority"]):
            if row[2]:
                api_events.append({"protocol": "HTTP2/gRPC", "src_ip": row[0], "dst_ip": row[1], "detail": f"{row[3]}{row[2]}"})
        for row in ctx.run_tshark_fields(
            '(http.request.uri contains "graphql" or http.file_data contains "query") and http and not ssdp',
            ["ip.src", "ip.dst", "http.host", "http.request.uri", "http.file_data"],
        ):
            if "graphql" in row[3].lower() or '"query"' in row[4].lower():
                api_events.append({"protocol": "GraphQL", "src_ip": row[0], "dst_ip": row[1], "detail": f"{row[2]}{row[3]} {row[4][:120]}"})

        # 6. NFS & TFTP Datei-Transfer-Metadaten
        storage_events: list[dict[str, str]] = []
        for row in ctx.run_tshark_fields("tftp", ["ip.src", "ip.dst", "tftp.opcode", "tftp.source_file", "tftp.destination_file"]):
            fname = row[3] or row[4]
            if fname:
                op = "RRQ (Read)" if row[2] == "1" else ("WRQ (Write)" if row[2] == "2" else row[2])
                storage_events.append({"protocol": "TFTP", "src_ip": row[0], "dst_ip": row[1], "detail": f"{op}: {fname}"})
        for row in ctx.run_tshark_fields("nfs", ["ip.src", "ip.dst", "nfs.name"]):
            if row[2]:
                storage_events.append({"protocol": "NFS", "src_ip": row[0], "dst_ip": row[1], "detail": row[2]})

        # 7. Erweiterte passive DNS-Intelligenz: DoT (853/tcp), DoH, DGA & Fast-Flux
        dot_flows = sorted({f"{r[0]} -> {r[1]}" for r in ctx.run_tshark_fields("tcp.dstport == 853", ["ip.src", "ip.dst"]) if r[0]})
        doh_hosts = sorted(
            {
                r[0]
                for r in ctx.run_tshark_fields("tls.handshake.extensions_server_name", ["tls.handshake.extensions_server_name"])
                if r[0].lower() in KNOWN_DOH_HOSTS
            }
        )

        # DGA & Fast-Flux aus DNS-Beobachtungen
        dga_suspects: list[dict[str, Any]] = []
        dga_seen: set[str] = set()
        flux_ips: dict[str, set[str]] = defaultdict(set)
        flux_min_ttl: dict[str, int] = {}

        for row in ctx.run_tshark_fields(
            "dns and not mdns",
            ["dns.qry.name", "dns.flags.response", "dns.a", "dns.resp.ttl"],
        ):
            qname, is_resp, a_recs, ttls = row
            if not qname:
                continue
            q_clean = qname.strip().rstrip(".").lower()
            if q_clean not in dga_seen:
                sc = _dga_score(q_clean)
                if sc >= 0.7:
                    dga_seen.add(q_clean)
                    dga_suspects.append({"domain": q_clean, "dga_score": sc})
            if is_resp in ("1", "True", "true") and a_recs:
                for ip_a in a_recs.split(","):
                    if ip_a.strip():
                        flux_ips[q_clean].add(ip_a.strip())
                for t in ttls.split(","):
                    if t.strip().isdigit():
                        tv = int(t.strip())
                        flux_min_ttl[q_clean] = min(flux_min_ttl.get(q_clean, tv), tv)

        fast_flux = [
            {"domain": dom, "unique_a_records": len(ips), "min_ttl": flux_min_ttl.get(dom), "ips": sorted(ips)[:10]}
            for dom, ips in flux_ips.items()
            if len(ips) >= 5 and flux_min_ttl.get(dom, 9999) <= 300
        ]

        return {
            "db_events": db_events[:100],
            "api_events": api_events[:100],
            "storage_events": storage_events[:100],
            "dns_intel": {
                "dot_connections": dot_flows[:20],
                "doh_servers": doh_hosts,
                "dga_suspects": dga_suspects[:30],
                "fast_flux_suspects": fast_flux[:20],
            },
        }
