"""CTF-Analyzer-Plugin: Konfigurierbarer Flag- & Indikator-Regex-Scanner über das gesamte PCAP.

Durchsucht sowohl dekodierte Protokollfelder (HTTP, DNS, DHCP, TLS-Zertifikate, ICMP) als auch
rohe Paket-Payloads (TCP/UDP/ICMP via Scapy) sowie optional entschlüsselte TLS-Streams via tshark.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe, try_decode_ascii


class FlagScannerAnalyzer(BaseAnalyzer):
    name = "flag_scanner"
    title = "CTF-Flag- & Pattern-Scanner"
    description = "Regex-Suche über Paket-Payloads, HTTP/DNS/ICMP/DHCP/TLS-Felder inkl. Base64-Prüfung"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        compiled = []
        for pat in ctx.flag_patterns:
            try:
                compiled.append((pat, re.compile(pat, flags=re.IGNORECASE)))
            except re.error:
                continue

        if not compiled:
            return {"count": 0, "patterns": [], "matches": []}

        matches: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def _scan_text(text: str, source: str, frame: str = "", encoding: str = "plain") -> None:
            if not text:
                return
            for pat_str, rx in compiled:
                for m in rx.finditer(text):
                    val = m.group(0)
                    sig = (val, source)
                    if sig in seen:
                        continue
                    seen.add(sig)
                    matches.append(
                        {
                            "match": val,
                            "pattern": pat_str,
                            "source": source,
                            "frame": frame,
                            "encoding": encoding,
                        }
                    )

            # Zusätzliche Base64-Kandidaten im Text prüfen (typisch für CTF-HTTP-Header/DNS/Bodies)
            if encoding == "plain":
                for b64_m in re.finditer(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])", text):
                    cand = b64_m.group(0)
                    if len(cand) % 4 != 0:
                        continue
                    try:
                        decoded = base64.b64decode(cand, validate=True)
                        dec_txt = try_decode_ascii(decoded, min_printable_ratio=0.85)
                        if dec_txt:
                            _scan_text(dec_txt, source=f"{source} [base64]", frame=frame, encoding="base64")
                    except Exception:  # noqa: BLE001
                        continue

        # 1. Schneller Raw-Payload-Scan über geteilten Scapy-Cache (TCP/UDP/ICMP/Raw-Layer)
        try:
            from scapy.all import Raw  # type: ignore[import-untyped]

            packets = ctx.get_scapy_packets()
            for idx, pkt in enumerate(packets, start=1):
                raw_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else bytes(pkt)
                ascii_runs = re.findall(rb"[\x20-\x7e]{6,}", raw_bytes)
                for run in ascii_runs:
                    _scan_text(run.decode("ascii", errors="ignore"), source="raw-packet", frame=str(idx))
        except Exception:  # noqa: BLE001
            pass

        # 2. Dekodierte Protokollfelder via tshark (inkl. TLS-Decryption wenn --ssl-keylog gesetzt!)
        tshark_sources = [
            ("http", "http", ["frame.number", "http.request.uri", "http.user_agent", "http.cookie", "http.server", "http.file_data"]),
            ("dns", "dns", ["frame.number", "dns.qry.name", "dns.txt"]),
            ("tls-cert", "tls.handshake.certificate", ["frame.number", "x509sat.uTF8String", "x509sat.printableString", "x509ce.dNSName"]),
            ("icmp-data", "icmp and data.data", ["frame.number", "data.data"]),
        ]
        for label, flt, flds in tshark_sources:
            for row in ctx.run_tshark_fields(flt, flds):
                frame = row[0]
                for col in row[1:]:
                    if not col:
                        continue
                    if label == "icmp-data":
                        raw_b = hex_to_bytes_safe(col)
                        if raw_b:
                            dec = try_decode_ascii(raw_b, min_printable_ratio=0.7)
                            if dec:
                                _scan_text(dec, source=label, frame=frame)
                    else:
                        _scan_text(col, source=label, frame=frame)

        return {
            "count": len(matches),
            "patterns": [p for p, _ in compiled],
            "matches": matches[:200],
        }
