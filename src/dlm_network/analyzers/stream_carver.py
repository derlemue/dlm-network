"""CTF-Analyzer-Plugin: Raw TCP/UDP Stream-Rekonstruktion & Magic-Byte File Carving.

Rekonstruiert TCP- und UDP-Streams (via Scapy) und erkennt eingebettete Dateien anhand von
Magic-Bytes (PNG, JPEG, GIF, PDF, ZIP, GZIP, ELF, SQLite, PEM) auch außerhalb von HTTP/SMB
(typisch für Custom-TCP-CTF-Challenges). Speichert gecarvte Artefakte unter `carved_streams/`.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer

MAGIC_SIGNATURES: list[tuple[str, str, bytes, bytes | None]] = [
    ("PNG", ".png", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82"),
    ("JPEG", ".jpg", b"\xff\xd8\xff", b"\xff\xd9"),
    ("GIF89a", ".gif", b"GIF89a", b"\x00\x3b"),
    ("PDF", ".pdf", b"%PDF-", b"%%EOF"),
    ("ZIP", ".zip", b"PK\x03\x04", None),
    ("GZIP", ".gz", b"\x1f\x8b\x08", None),
    ("ELF", ".elf", b"\x7fELF", None),
    ("SQLite3", ".sqlite", b"SQLite format 3\x00", None),
    ("PEM", ".pem", b"-----BEGIN ", b"-----END "),
]


def _byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 2)


class StreamCarverAnalyzer(BaseAnalyzer):
    name = "stream_carver"
    title = "TCP/UDP-Stream-Triage & Magic-Byte-Carving"
    description = "Rekonstruiert Raw-Streams, misst Entropie und extrahiert eingebettete Dateien (PNG/ZIP/PDF/ELF/PEM)"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        try:
            from scapy.all import IP, TCP, UDP, Raw  # type: ignore[import-untyped]
        except Exception:  # noqa: BLE001
            return {"carved_count": 0, "carved_files": [], "high_entropy_streams": []}

        packets = ctx.get_scapy_packets()
        if not packets:
            return {"carved_count": 0, "carved_files": [], "high_entropy_streams": []}

        # TCP-Segmente je gerichtetem Stream nach Sequence-Number sortiert zusammensetzen
        tcp_chunks: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = defaultdict(list)
        udp_chunks: dict[tuple[str, int, str, int], list[bytes]] = defaultdict(list)

        for pkt in packets:
            if not (pkt.haslayer(IP) and pkt.haslayer(Raw)):
                continue
            payload = bytes(pkt[Raw].load)
            if not payload:
                continue
            src, dst = str(pkt[IP].src), str(pkt[IP].dst)
            if pkt.haslayer(TCP):
                key = (src, int(pkt[TCP].sport), dst, int(pkt[TCP].dport))
                tcp_chunks[key].append((int(pkt[TCP].seq), payload))
            elif pkt.haslayer(UDP):
                key = (src, int(pkt[UDP].sport), dst, int(pkt[UDP].dport))
                udp_chunks[key].append(payload)

        streams: list[tuple[str, tuple[str, int, str, int], bytes]] = []
        for key, segs in tcp_chunks.items():
            # Deduplizierte Sequence-Sortierung
            seen_seq: set[int] = set()
            ordered = []
            for seq, data in sorted(segs, key=lambda x: x[0]):
                if seq not in seen_seq:
                    seen_seq.add(seq)
                    ordered.append(data)
            streams.append(("TCP", key, b"".join(ordered)))

        for key, segs in udp_chunks.items():
            streams.append(("UDP", key, b"".join(segs)))

        carve_dir: Path | None = None
        if ctx.run_dir is not None and ctx.export_objects:
            carve_dir = ctx.run_dir / "carved_streams"

        carved_files: list[dict[str, Any]] = []
        high_entropy_streams: list[dict[str, Any]] = []
        seen_hashes: set[str] = set()

        for proto, (src, sport, dst, dport), blob in streams:
            if len(blob) < 8:
                continue
            ent = _byte_entropy(blob[:16384])
            if ent >= 7.2 and len(blob) >= 128 and dport not in (443, 8443, 51820):
                high_entropy_streams.append(
                    {
                        "protocol": proto,
                        "stream": f"{src}:{sport} -> {dst}:{dport}",
                        "size_bytes": len(blob),
                        "entropy": ent,
                    }
                )

            for sig_name, ext, header, trailer in MAGIC_SIGNATURES:
                start = blob.find(header)
                if start == -1:
                    continue
                if trailer is not None:
                    end_pos = blob.find(trailer, start + len(header))
                    if end_pos != -1:
                        # Bei PEM bis Zeilenende nach Trailer einschließen
                        if sig_name == "PEM":
                            nl = blob.find(b"\n", end_pos)
                            end_pos = nl + 1 if nl != -1 else end_pos + len(trailer)
                        else:
                            end_pos += len(trailer)
                        carved = blob[start:end_pos]
                    else:
                        carved = blob[start : start + 524288]
                else:
                    carved = blob[start : start + 524288]

                if len(carved) < len(header) + 4:
                    continue

                digest = hashlib.sha256(carved).hexdigest()
                if digest in seen_hashes:
                    continue
                seen_hashes.add(digest)

                saved_path: str | None = None
                if carve_dir is not None:
                    carve_dir.mkdir(parents=True, exist_ok=True)
                    fname = f"carved_{len(carved_files) + 1:02d}_{sig_name.lower()}_{digest[:8]}{ext}"
                    out_file = carve_dir / fname
                    out_file.write_bytes(carved)
                    saved_path = str(out_file)

                carved_files.append(
                    {
                        "magic_type": sig_name,
                        "protocol": proto,
                        "stream": f"{src}:{sport} -> {dst}:{dport}",
                        "offset": start,
                        "size_bytes": len(carved),
                        "sha256": digest,
                        "path": saved_path,
                    }
                )

        return {
            "streams_analyzed": len(streams),
            "carved_count": len(carved_files),
            "carved_dir": str(carve_dir) if (carve_dir and carved_files) else None,
            "carved_files": carved_files[:100],
            "high_entropy_streams": high_entropy_streams[:40],
        }
