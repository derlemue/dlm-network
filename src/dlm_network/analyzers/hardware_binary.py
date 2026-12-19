"""CAN-Bus / SocketCAN & Custom Binary Protocol Structure Profiler.

Zwei spezialisierte Reverse-Engineering-Domänen für CTF & Hardware-/Embedded-Netzwerke:
1. **CAN-Bus / SocketCAN (`can` / `canfd`):** Gruppierung nach CAN-ID (`0x...`), Frame-Frequenz,
   Erkennung dynamischer (sich ändernder) Byte-Positionen pro CAN-ID zur Signal-Identifikation.
2. **Custom Binary Protocol Profiler:** Inspiziert nicht-standardmäßige TCP-/UDP-Ports über den
   Shared Scapy Cache (`ctx.get_scapy_packets()`) und erkennt wiederkehrende 2–4-Byte-Magic-Header,
   Big-/Little-Endian-Längenpräfixe (2B/4B) sowie konstante vs. variable Header-Offsets.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import math
import struct
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe


def _bytes_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

STANDARD_PORTS: set[int] = {
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 123, 135, 137, 138, 139, 143,
    161, 162, 389, 443, 445, 465, 500, 514, 587, 636, 993, 995, 1433, 1812, 1813,
    1883, 1900, 3306, 3389, 4500, 5060, 5353, 5432, 5900, 6379, 8080, 8443, 27017,
}


def _detect_length_prefix(payloads: list[bytes]) -> dict[str, Any] | None:
    """Prüft typische 2-Byte- und 4-Byte-Längenpräfixe an Offsets 0, 2, 4 (BE & LE)."""
    candidates = [
        (0, 2, ">H", "2B-BE@0"),
        (0, 2, "<H", "2B-LE@0"),
        (0, 4, ">I", "4B-BE@0"),
        (0, 4, "<I", "4B-LE@0"),
        (2, 2, ">H", "2B-BE@2"),
        (2, 2, "<H", "2B-LE@2"),
        (4, 2, ">H", "2B-BE@4"),
        (4, 2, "<H", "2B-LE@4"),
        (4, 4, ">I", "4B-BE@4"),
        (4, 4, "<I", "4B-LE@4"),
    ]
    n = len(payloads)
    if n < 3:
        return None
    for offset, width, fmt, label in candidates:
        exact_total = 0
        exact_remaining = 0
        valid = 0
        for p in payloads:
            if len(p) < offset + width:
                continue
            valid += 1
            val = struct.unpack(fmt, p[offset : offset + width])[0]
            if val == len(p):
                exact_total += 1
            elif val == len(p) - offset - width:
                exact_remaining += 1
        if valid < 3:
            continue
        if exact_remaining / valid >= 0.8:
            return {"format": label, "meaning": "payload_length_after_header", "match_ratio": round(exact_remaining / valid, 2)}
        if exact_total / valid >= 0.8:
            return {"format": label, "meaning": "total_packet_length", "match_ratio": round(exact_total / valid, 2)}
    return None


def _profile_binary_stream(proto: str, endpoint: str, payloads: list[bytes]) -> dict[str, Any] | None:
    if len(payloads) < 3:
        return None
    # Mindestens 4 Bytes in den meisten Paketen
    usable = [p for p in payloads if len(p) >= 4]
    if len(usable) < 3:
        return None

    # Prüfen ob binär (Nicht-ASCII-Anteil >= 15% ODER wiederkehrender Magic-Prefix mit Kontrollbytes/Non-ASCII)
    sample_bytes = b"".join(usable[:20])
    non_ascii = sum(1 for b in sample_bytes if b < 32 and b not in (9, 10, 13) or b > 126)
    binary_ratio = non_ascii / max(1, len(sample_bytes))

    # Längenpräfix ZUERST erkennen, damit der Magic-Prefix keine führende 0x00-Längenbyte frisst
    length_prefix = _detect_length_prefix(usable)
    max_magic_len = 4
    if length_prefix:
        try:
            lp_off = int(length_prefix["format"].split("@")[1])
            if lp_off > 0:
                max_magic_len = min(4, lp_off)
        except (IndexError, ValueError):
            pass

    # Magic-Prefix-Erkennung (bis max_magic_len, absteigend bis 2B)
    magic_hex = ""
    magic_ratio = 0.0
    for mlen in range(max_magic_len, 1, -1):
        c = Counter(p[:mlen] for p in usable)
        top_bytes, top_cnt = c.most_common(1)[0]
        if top_cnt / len(usable) >= 0.8:
            magic_hex = top_bytes.hex(" ")
            magic_ratio = round(top_cnt / len(usable), 2)
            break

    if binary_ratio < 0.15 and not magic_hex and not length_prefix:
        return None

    inspect_len = min(16, min(len(p) for p in usable))
    const_offsets: list[int] = []
    dyn_offsets: list[int] = []
    for off in range(inspect_len):
        vals = {p[off] for p in usable}
        if len(vals) == 1:
            const_offsets.append(off)
        else:
            dyn_offsets.append(off)

    lengths = [len(p) for p in usable]
    entropy = round(_bytes_entropy(sample_bytes), 2)

    return {
        "protocol": proto,
        "endpoint": endpoint,
        "packet_count": len(usable),
        "min_len": min(lengths),
        "max_len": max(lengths),
        "magic_prefix_hex": magic_hex or "–",
        "magic_ratio": magic_ratio,
        "length_prefix": length_prefix,
        "constant_offsets": const_offsets,
        "dynamic_offsets": dyn_offsets,
        "binary_ratio": round(binary_ratio, 2),
        "entropy": entropy,
        "sample_hex": usable[0][:24].hex(" "),
    }


class HardwareBinaryAnalyzer(BaseAnalyzer):
    name = "hardware_binary"
    title = "CAN-Bus & Custom Binary Protocol Profiler"
    description = "SocketCAN-Frame-/Signal-Analyse & automatisches Binary-Protokoll-Framing (Magic, Längenpräfix, Offsets)."

    def empty_result(self) -> dict[str, Any]:
        return {
            "skipped_by_protocol_gate": True,
            "can_ids": [],
            "binary_protocols": [],
        }

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        present = ctx.ensure_present_protocols()
        can_ids: list[dict[str, Any]] = []
        binary_protocols: list[dict[str, Any]] = []

        # 1. CAN-Bus / SocketCAN (nur wenn CAN/SLL im PCAP vorkommt)
        if not present or ({"can", "canfd", "sll"} & present):
            rows = ctx.run_tshark_fields("can", ["can.id", "can.len", "data.data"])
            by_id: dict[str, list[bytes]] = defaultdict(list)
            for cid, _clen, data_hex in rows:
                if not cid:
                    continue
                try:
                    cid_fmt = f"0x{int(cid, 0):03x}"
                except ValueError:
                    cid_fmt = cid
                by_id[cid_fmt].append(hex_to_bytes_safe(data_hex) or b"")

            for cid_fmt, payloads in sorted(by_id.items(), key=lambda x: -len(x[1]))[:40]:
                non_empty = [p for p in payloads if p]
                max_b = max((len(p) for p in non_empty), default=0)
                changing_bytes: list[int] = []
                for pos in range(max_b):
                    vals = {p[pos] for p in non_empty if len(p) > pos}
                    if len(vals) > 1:
                        changing_bytes.append(pos)
                can_ids.append(
                    {
                        "can_id": cid_fmt,
                        "frame_count": len(payloads),
                        "dlc": max_b,
                        "changing_byte_positions": changing_bytes,
                        "sample_hex": non_empty[0].hex(" ") if non_empty else "",
                    }
                )

        # 2. Custom Binary Protocol Profiler via Shared Scapy Cache
        packets = ctx.get_scapy_packets()
        if packets:
            try:
                from scapy.layers.inet import IP, TCP, UDP  # type: ignore[import-untyped]
                from scapy.packet import Raw  # type: ignore[import-untyped]

                streams: dict[tuple[str, str], list[bytes]] = defaultdict(list)
                for pkt in packets:
                    if not (pkt.haslayer(IP) and pkt.haslayer(Raw)):
                        continue
                    payload = bytes(pkt[Raw].load)
                    if not payload:
                        continue
                    if pkt.haslayer(TCP):
                        sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
                        if sport in STANDARD_PORTS or dport in STANDARD_PORTS:
                            continue
                        # Server-Port heuristisch wählen (kleinerer Port < 32768 oder dport)
                        if dport < 32768 <= sport:
                            key = ("TCP", f"{pkt[IP].dst}:{dport}")
                        elif sport < 32768 <= dport:
                            key = ("TCP", f"{pkt[IP].src}:{sport}")
                        else:
                            key = ("TCP", f"{pkt[IP].dst}:{dport}")
                        streams[key].append(payload)
                    elif pkt.haslayer(UDP):
                        sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
                        if sport in STANDARD_PORTS or dport in STANDARD_PORTS:
                            continue
                        if dport < 32768 <= sport:
                            key = ("UDP", f"{pkt[IP].dst}:{dport}")
                        elif sport < 32768 <= dport:
                            key = ("UDP", f"{pkt[IP].src}:{sport}")
                        else:
                            key = ("UDP", f"{pkt[IP].dst}:{dport}")
                        streams[key].append(payload)

                for (proto, endpoint), plist in sorted(streams.items(), key=lambda x: -len(x[1]))[:20]:
                    prof = _profile_binary_stream(proto, endpoint, plist)
                    if prof:
                        binary_protocols.append(prof)
            except Exception:  # noqa: BLE001
                pass

        return {
            "can_ids": can_ids,
            "binary_protocols": binary_protocols,
        }
