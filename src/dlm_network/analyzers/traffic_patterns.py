"""CTF- & Recon-Analyzer-Plugin: Traffic-Burst-Zeitreihe (mit SVG-Sparkline) & Interactive-Shell-Heuristik (dlm-network v6).

Erkennt rein passiv im PCAP:
1. Zeitreihen-Buckets (Bytes/Pakete pro Sekunde) & statistische **Exfiltrations-/Scan-Bursts**
   inkl. fertiger Inline-SVG-Sparkline für PDF- und HTML-Reports.
2. **Interactive-Shell-Muster:** TCP-Streams mit hohem Anteil winziger 1–4-Byte-Client-Pakete
   gefolgt von Server-Echo-/Output-Paketen (klassisches Zeichen für unverschlüsselte/interaktive
   Reverse-/Bind-Shells oder Netcat-PTY-Sitzungen).
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer


def build_burst_sparkline_svg(buckets: list[dict[str, Any]], width: int = 780, height: int = 72) -> str:
    """Erzeugt eine kompakte Inline-SVG-Sparkline der Bytes-pro-Sekunde-Zeitreihe."""
    if len(buckets) < 2:
        return ""
    max_b = max(b["bytes"] for b in buckets) or 1
    n = len(buckets)
    pad_x, pad_y = 8, 8
    plot_w = width - 2 * pad_x
    plot_h = height - 2 * pad_y

    pts = []
    burst_circles = []
    for i, b in enumerate(buckets):
        x = pad_x + (i / (n - 1)) * plot_w
        y = pad_y + plot_h - (b["bytes"] / max_b) * plot_h
        pts.append(f"{x:.1f},{y:.1f}")
        if b.get("is_burst"):
            burst_circles.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="#ef4444" stroke="#ffffff" stroke-width="1"/>')

    area_pts = f"{pad_x:.1f},{height - pad_y:.1f} " + " ".join(pts) + f" {pad_x + plot_w:.1f},{height - pad_y:.1f}"
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Traffic-Burst-Zeitreihe">'
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="6" fill="#f8fafc" stroke="#cbd5e1"/>'
        f'<polygon points="{area_pts}" fill="#10b98122"/>'
        f'<polyline points="{" ".join(pts)}" fill="none" stroke="#059669" stroke-width="1.8"/>'
        f'{"".join(burst_circles)}'
        f'<text x="12" y="16" fill="#475569" font-family="JetBrains Mono,monospace" font-size="8.5">Peak: {max_b} B/s · Dauer: {n} s</text>'
        f"</svg>"
    )


class TrafficPatternsAnalyzer(BaseAnalyzer):
    name = "traffic_patterns"
    title = "Traffic-Bursts (Zeitreihe) & Interactive-Shell-Heuristik"
    description = "Erkennt Daten-Exfiltrations-Spikes (inkl. SVG-Sparkline) und interaktive Reverse-/Bind-Shell-Muster"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # 1. Zeitreihen-Buckets (1-Sekunden-Fenster)
        sec_bytes: dict[int, int] = defaultdict(int)
        sec_pkts: dict[int, int] = defaultdict(int)
        first_ts: float | None = None

        for row in ctx.run_tshark_fields("frame", ["frame.time_epoch", "frame.len"]):
            ts_s, flen_s = row
            try:
                ts = float(ts_s)
                flen = int(flen_s) if flen_s.isdigit() else 0
            except ValueError:
                continue
            if first_ts is None:
                first_ts = ts
            bucket_idx = max(0, int(ts - first_ts))
            sec_bytes[bucket_idx] += flen
            sec_pkts[bucket_idx] += 1

        buckets: list[dict[str, Any]] = []
        bursts: list[dict[str, Any]] = []
        if sec_bytes:
            max_sec = min(max(sec_bytes.keys()), 600)
            series = [sec_bytes.get(s, 0) for s in range(max_sec + 1)]
            mean_b = statistics.mean(series)
            stdev_b = statistics.pstdev(series) if len(series) > 1 else 0.0
            threshold = max(mean_b + 2.0 * stdev_b, mean_b * 3.0) if stdev_b > 0 else float("inf")

            for s in range(max_sec + 1):
                b_val = sec_bytes.get(s, 0)
                is_burst = b_val > threshold and b_val >= 2000
                entry = {"second": s, "packets": sec_pkts.get(s, 0), "bytes": b_val, "is_burst": is_burst}
                buckets.append(entry)
                if is_burst:
                    bursts.append(entry)

        # 2. Interactive-Shell-Heuristik (TCP-Streams mit vielen 1–4-Byte-Keystroke-Paketen)
        stream_small: dict[str, int] = defaultdict(int)
        stream_total: dict[str, int] = defaultdict(int)
        stream_endpoints: dict[str, str] = {}

        for row in ctx.run_tshark_fields(
            "tcp and tcp.len > 0",
            ["tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.len"],
        ):
            sid, src, sp, dst, dp, tlen_s = row
            if not sid or not tlen_s.isdigit():
                continue
            tlen = int(tlen_s)
            stream_total[sid] += 1
            if 1 <= tlen <= 4:
                stream_small[sid] += 1
            if sid not in stream_endpoints:
                stream_endpoints[sid] = f"{src}:{sp} <-> {dst}:{dp}"

        shell_suspects: list[dict[str, Any]] = []
        for sid, tot in stream_total.items():
            small = stream_small[sid]
            ratio = small / tot if tot > 0 else 0.0
            if small >= 8 and ratio >= 0.45:
                shell_suspects.append(
                    {
                        "tcp_stream": int(sid) if sid.isdigit() else sid,
                        "endpoints": stream_endpoints.get(sid, ""),
                        "small_packets_1_4b": small,
                        "total_data_packets": tot,
                        "small_ratio": round(ratio, 2),
                        "wireshark_filter": f"tcp.stream eq {sid}",
                    }
                )

        return {
            "duration_buckets": len(buckets),
            "burst_count": len(bursts),
            "bursts": bursts[:25],
            "burst_svg": build_burst_sparkline_svg(buckets[:120]),
            "interactive_shell_suspects": shell_suspects[:20],
        }
