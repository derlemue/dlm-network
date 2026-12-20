"""CTF-Analyzer-Plugin: Covert-Channel- & Exfiltrations-Erkennung (DNS-Tunneling & ICMP-Payloads).

Analysiert:
1. DNS-Queries auf hohe Subdomain-Entropie, lange Labels sowie Hex-/Base32-/Base64-Exfiltration
   inkl. automatischer Rekonstruktion der übertragenen Nutzdaten.
2. ICMP Echo-Requests/-Replies auf nicht-standardmäßige Payloads (CTF ICMP-Exfiltration).
"""

from __future__ import annotations

import base64
import math
import re
from collections import Counter, defaultdict
from typing import Any, Optional

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe, try_decode_ascii

# Bekannte Standard-Padding-Muster von Linux/Windows `ping`
LINUX_PING_PATTERN = bytes(range(0x10, 0x38))
WINDOWS_PING_PATTERN = b"abcdefghijklmnopqrstuvwabcdefghi"


def shannon_entropy(text: str) -> float:
    """Berechnet die Shannon-Entropie (Bits pro Zeichen) eines Strings."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _try_decode_exfil_stream(labels: list[str]) -> Optional[dict[str, str]]:
    """Versucht eine Folge von DNS-Subdomain-Labels als Hex, Base32 oder Base64 zu dekodieren."""
    if not labels:
        return None
    joined = "".join(labels)
    if len(joined) < 8:
        return None

    # 1. Hex
    if len(joined) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", joined):
        try:
            raw = bytes.fromhex(joined)
            ascii_txt = try_decode_ascii(raw, min_printable_ratio=0.75)
            if ascii_txt:
                return {"encoding": "hex", "decoded": ascii_txt}
        except ValueError:
            pass

    # 2. Base32 (RFC 4648, häufig in DNS-Tunneling weil case-insensitive)
    upper = joined.upper()
    if re.fullmatch(r"[A-Z2-7=]+", upper):
        padded = upper + "=" * ((8 - len(upper) % 8) % 8)
        try:
            raw = base64.b32decode(padded, casefold=True)
            ascii_txt = try_decode_ascii(raw, min_printable_ratio=0.75)
            if ascii_txt:
                return {"encoding": "base32", "decoded": ascii_txt}
        except Exception:  # noqa: BLE001
            pass

    # 3. URL-safe Base64
    if re.fullmatch(r"[A-Za-z0-9_-]+=*", joined):
        padded = joined + "=" * ((4 - len(joined) % 4) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded)
            ascii_txt = try_decode_ascii(raw, min_printable_ratio=0.75)
            if ascii_txt:
                return {"encoding": "base64url", "decoded": ascii_txt}
        except Exception:  # noqa: BLE001
            pass

    return None


def _is_standard_ping_payload(payload: bytes) -> bool:
    if not payload:
        return True
    if WINDOWS_PING_PATTERN in payload:
        return True
    if LINUX_PING_PATTERN in payload:
        return True
    if len(set(payload)) <= 2 and all(b in (0x00, 0xFF, 0xAA, 0x55) for b in payload):
        return True
    return False


class CovertChannelAnalyzer(BaseAnalyzer):
    name = "covert_channels"
    title = "Covert Channels & Datenexfiltration (DNS / ICMP)"
    description = "Entropie-/Label-Analyse für DNS-Tunneling inkl. Dekodierung sowie ICMP-Payload-Extraktion"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # ------------------------------------------------------------------
        # 1. DNS-Tunneling / Exfiltration
        # ------------------------------------------------------------------
        rows = ctx.run_tshark_fields(
            "dns and not mdns and dns.flags.response == 0",
            ["frame.number", "ip.src", "dns.qry.name", "dns.qry.type"],
        )

        # Nach Basis-Domäne (letzte 2 Labels) gruppieren
        domain_labels: dict[str, list[str]] = defaultdict(list)
        domain_seen_labels: dict[str, set[str]] = defaultdict(set)
        domain_clients: dict[str, set[str]] = defaultdict(set)

        for _frame, src_ip, qname, _qtype in rows:
            clean = qname.strip().rstrip(".")
            if not clean or clean.endswith(".arpa"):
                continue
            parts = clean.split(".")
            if len(parts) < 3:
                continue
            base_domain = ".".join(parts[-2:]).lower()
            sub_part = ".".join(parts[:-2])
            if not sub_part:
                continue
            domain_clients[base_domain].add(src_ip)
            # Duplikate (z. B. Retransmits) unter Beibehaltung der Reihenfolge entfernen
            if sub_part not in domain_seen_labels[base_domain]:
                domain_seen_labels[base_domain].add(sub_part)
                domain_labels[base_domain].append(sub_part)

        dns_suspects: list[dict[str, Any]] = []
        for base_dom, sub_list in domain_labels.items():
            # Einzelne Labels extrahieren (oft `<chunk>.<seq>.domain` oder `<chunk>.domain`)
            flat_first_labels = [s.split(".")[0] for s in sub_list]
            max_len = max(len(s) for s in sub_list)
            avg_entropy = round(
                sum(shannon_entropy(s) for s in flat_first_labels) / max(1, len(flat_first_labels)),
                2,
            )

            # Verdachtskriterien: hohe Entropie, überlanges Einzel-Label (>= 32) oder dekodierbare Sequenz
            # (Punkt-getrennte Cloud-Hostnamen wie `rest.api.eu-central-1.production` werden nicht mehr als Exfil gewertet.)
            max_label_len = max((len(lbl) for s in sub_list for lbl in s.split(".")), default=0)
            decoded_info = _try_decode_exfil_stream(flat_first_labels)
            if decoded_info is None:
                # Auch Labels ohne führende Sequenznummer (z. B. `01.<hex>`) probieren
                stripped_seq = [
                    s.split(".", 1)[1] if ("." in s and s.split(".", 1)[0].isdigit()) else s
                    for s in sub_list
                ]
                decoded_info = _try_decode_exfil_stream(stripped_seq)

            is_suspicious = (
                decoded_info is not None
                or (len(sub_list) >= 3 and avg_entropy >= 3.2)
                or max_label_len >= 32
            )
            if is_suspicious:
                dns_suspects.append(
                    {
                        "base_domain": base_dom,
                        "unique_subdomains": len(sub_list),
                        "max_subdomain_len": max_len,
                        "avg_entropy": avg_entropy,
                        "clients": sorted(domain_clients[base_dom]),
                        "sample_subdomains": sub_list[:6],
                        "decoded_stream": decoded_info,
                    }
                )

        # ------------------------------------------------------------------
        # 2. ICMP Covert Channel / Data-in-Ping
        # ------------------------------------------------------------------
        icmp_rows = ctx.run_tshark_fields(
            "icmp.type == 8 or icmp.type == 0",
            ["frame.number", "ip.src", "ip.dst", "icmp.type", "icmp.seq", "data.data"],
        )
        icmp_anomalies: list[dict[str, Any]] = []
        req_chunks: list[bytes] = []

        for frame, src, dst, itype, seq, hex_data in icmp_rows:
            if not hex_data:
                continue
            payload = hex_to_bytes_safe(hex_data)
            if not payload or _is_standard_ping_payload(payload):
                continue
            ascii_txt = try_decode_ascii(payload, min_printable_ratio=0.7)
            if itype == "8":
                req_chunks.append(payload)
            icmp_anomalies.append(
                {
                    "frame": frame,
                    "src_ip": src,
                    "dst_ip": dst,
                    "icmp_type": "Echo Request" if itype == "8" else "Echo Reply",
                    "seq": seq,
                    "payload_len": len(payload),
                    "ascii": ascii_txt,
                    "hex_preview": payload.hex()[:80],
                }
            )

        reconstructed_icmp: Optional[str] = None
        if req_chunks:
            combined = b"".join(req_chunks)
            reconstructed_icmp = try_decode_ascii(combined, min_printable_ratio=0.7)

        return {
            "dns_exfil_suspects": dns_suspects,
            "icmp_anomalies": icmp_anomalies[:100],
            "icmp_reconstructed_ascii": reconstructed_icmp,
        }
