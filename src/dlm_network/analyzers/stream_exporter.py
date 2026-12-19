"""CTF-Analyzer-Plugin: TCP-Conversation-Export (`Follow TCP Stream`) & Wireshark-Filter-Cheatsheet (dlm-network v5).

Rekonstruiert die relevantesten TCP-Streams in lesbare Dateien unter `<run_dir>/streams/tcp_XXXX.txt`
mit Index (Endpoints, Bytes, Entropie, Vorschau) und generiert fertige Wireshark-Display-Filter
für schnelles Nachprüfen in Wireshark/tshark.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import try_decode_ascii


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return round(-sum((v / n) * math.log2(v / n) for v in c.values()), 2)


class StreamExporterAnalyzer(BaseAnalyzer):
    name = "stream_exporter"
    title = "TCP-Stream-Konversationen (Follow Stream) & Wireshark-Filter"
    description = "Exportiert TCP-Streams als lesbare Dateien inkl. Übersicht und Wireshark-Display-Filtern"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # TCP-Stream-Nummern und Metadaten über tshark sammeln
        stream_meta: dict[str, dict[str, Any]] = {}
        stream_payloads: dict[str, list[tuple[str, bytes]]] = defaultdict(list)

        for row in ctx.run_tshark_fields(
            "tcp and tcp.len > 0",
            ["tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "_ws.col.protocol", "tcp.payload"],
        ):
            sid, src, sport, dst, dport, proto, pay_hex = row
            if not sid or not pay_hex:
                continue
            try:
                raw = bytes.fromhex(pay_hex.replace(":", ""))
            except ValueError:
                continue
            if sid not in stream_meta:
                stream_meta[sid] = {
                    "stream_id": int(sid) if sid.isdigit() else sid,
                    "client": f"{src}:{sport}",
                    "server": f"{dst}:{dport}",
                    "protocol": proto or "TCP",
                    "packets": 0,
                    "bytes": 0,
                    "wireshark_filter": f"tcp.stream eq {sid}",
                }
            stream_meta[sid]["packets"] += 1
            stream_meta[sid]["bytes"] += len(raw)
            if proto and proto not in ("TCP", "DATA"):
                stream_meta[sid]["protocol"] = proto
            stream_payloads[sid].append((f"{src}:{sport} -> {dst}:{dport}", raw))

        streams_dir: Path | None = (ctx.run_dir / "streams") if (ctx.run_dir is not None and ctx.export_objects) else None
        conversations: list[dict[str, Any]] = []

        # Nach Byte-Größe sortiert bis zu 30 Streams exportieren
        sorted_sids = sorted(stream_meta.keys(), key=lambda s: stream_meta[s]["bytes"], reverse=True)[:30]
        for sid in sorted_sids:
            meta = stream_meta[sid]
            chunks = stream_payloads[sid]
            full_bytes = b"".join(b for _, b in chunks)
            ent = _entropy(full_bytes[:8192])
            ascii_preview = try_decode_ascii(full_bytes[:180], min_printable_ratio=0.65)
            preview = (ascii_preview.replace("\r", " ").replace("\n", " ")[:120] if ascii_preview else f"<binary {len(full_bytes)} B, hex={full_bytes[:20].hex()}>")

            saved_file: str | None = None
            if streams_dir is not None:
                streams_dir.mkdir(parents=True, exist_ok=True)
                fpath = streams_dir / f"tcp_{int(sid):04d}.txt" if sid.isdigit() else streams_dir / f"tcp_{sid}.txt"
                lines = [
                    f"=== TCP Stream {sid} ({meta['client']} <-> {meta['server']} | {meta['protocol']} | {meta['bytes']} B) ===",
                    f"Wireshark-Filter: {meta['wireshark_filter']}",
                    "",
                ]
                for direction, blob in chunks[:100]:
                    txt = try_decode_ascii(blob, min_printable_ratio=0.65)
                    body = txt if txt is not None else blob.hex()
                    lines.append(f"[{direction}] ({len(blob)} B)\n{body}\n")
                fpath.write_text("\n".join(lines), encoding="utf-8", errors="replace")
                saved_file = str(fpath)

            conversations.append(
                {
                    **meta,
                    "entropy": ent,
                    "preview": preview,
                    "export_path": saved_file,
                }
            )

        # Wireshark-Filter-Cheatsheet zusammenstellen
        cheatsheet = [
            {"label": f"Stream {c['stream_id']} ({c['protocol']}: {c['client']} -> {c['server']})", "filter": c["wireshark_filter"]}
            for c in conversations[:15]
        ]

        return {
            "total_tcp_streams": len(stream_meta),
            "exported_count": len(conversations),
            "streams_dir": str(streams_dir) if (streams_dir and conversations) else None,
            "conversations": conversations,
            "wireshark_cheatsheet": cheatsheet,
        }
