"""CTF-Analyzer-Plugin: VoIP / SIP-Signalisierung & RTP-Audio-Extraktion zu abspielbarem WAV (dlm-network v5).

Extrahiert rein passiv aus dem PCAP:
- SIP-Metadaten (Methoden, From/To, Call-ID, User-Agent, SDP-Media-Ports)
- RTP-Streams (SSRC, Payload Type, Paketanzahl) und dekodiert G.711 μ-law (PT 0) sowie
  G.711 A-law (PT 8) mittels reinem Python-Decoder direkt in 8-kHz-16-bit-Mono-`.wav`-Dateien.
"""

from __future__ import annotations

import struct
import wave
from collections import defaultdict
from pathlib import Path
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe


def ulaw_byte_to_pcm16(u_val: int) -> int:
    """ITU-T G.711 μ-law (PCMU, PT=0) 8-bit -> 16-bit signed linear PCM."""
    u = (~u_val) & 0xFF
    sign = u & 0x80
    exponent = (u >> 4) & 0x07
    mantissa = u & 0x0F
    sample = ((mantissa << 3) + 0x84) << exponent
    sample -= 0x84
    return -sample if sign else sample


def alaw_byte_to_pcm16(a_val: int) -> int:
    """ITU-T G.711 A-law (PCMA, PT=8) 8-bit -> 16-bit signed linear PCM."""
    a = a_val ^ 0x55
    sign = a & 0x80
    exponent = (a & 0x70) >> 4
    mantissa = a & 0x0F
    if exponent == 0:
        sample = (mantissa << 4) + 8
    else:
        sample = ((mantissa << 4) + 0x108) << (exponent - 1)
    return sample if sign else -sample


_ULAW_TABLE = [ulaw_byte_to_pcm16(i) for i in range(256)]
_ALAW_TABLE = [alaw_byte_to_pcm16(i) for i in range(256)]


def decode_g711_to_wav(raw_g711: bytes, payload_type: int, out_wav: Path, sample_rate: int = 8000) -> Path:
    """Dekodiert G.711 μ-law (0) oder A-law (8) Bytes in eine 16-bit Mono-WAV-Datei."""
    table = _ALAW_TABLE if payload_type == 8 else _ULAW_TABLE
    pcm = struct.pack(f"<{len(raw_g711)}h", *(table[b] for b in raw_g711))
    out_wav.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(out_wav), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm)
    return out_wav


class VoIPRTPAnalyzer(BaseAnalyzer):
    name = "voip_rtp"
    title = "VoIP / SIP-Signalisierung & RTP-Audio-Extraktion (.wav)"
    description = "Analysiert SIP-Anrufe und extrahiert G.711-RTP-Streams als abspielbare WAV-Dateien"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # 1. SIP-Signalisierung
        sip_calls: list[dict[str, str]] = []
        sip_seen: set[tuple[str, str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "sip",
            [
                "frame.number",
                "ip.src",
                "ip.dst",
                "sip.Method",
                "sip.Status-Code",
                "sip.From",
                "sip.To",
                "sip.Call-ID",
                "sip.User-Agent",
                "sdp.media.port",
            ],
        ):
            frame, src, dst, method, status, s_from, s_to, call_id, ua, sdp_port = row
            sig = (method or status, s_from, s_to, call_id)
            if sig in sip_seen or not (method or status):
                continue
            sip_seen.add(sig)
            sip_calls.append(
                {
                    "frame": frame,
                    "src_ip": src,
                    "dst_ip": dst,
                    "event": method or f"HTTP/SIP {status}",
                    "from": s_from[:120],
                    "to": s_to[:120],
                    "call_id": call_id[:80],
                    "user_agent": ua[:80],
                    "sdp_media_port": sdp_port,
                }
            )

        # 2. RTP-Streams (via tshark `rtp`, plus Fallback für UDP mit typischem RTP-Header bei unbekanntem SDP)
        rtp_streams: dict[tuple[str, str, str, str], dict[str, Any]] = defaultdict(
            lambda: {"packets": [], "pt": -1}
        )
        for row in ctx.run_tshark_fields(
            "rtp",
            ["ip.src", "ip.dst", "rtp.ssrc", "rtp.p_type", "rtp.seq", "rtp.payload"],
        ):
            src, dst, ssrc, pt_s, seq_s, pay_hex = row
            if not (ssrc and pay_hex):
                continue
            raw = hex_to_bytes_safe(pay_hex)
            if not raw:
                continue
            pt = int(pt_s) if pt_s.isdigit() else -1
            seq = int(seq_s) if seq_s.isdigit() else 0
            key = (src, dst, ssrc, str(pt))
            rtp_streams[key]["pt"] = pt
            rtp_streams[key]["packets"].append((seq, raw))

        # Fallback über Scapy, falls RTP auf dynamischem UDP-Port ohne vorheriges SIP/SDP im PCAP liegt
        if not rtp_streams:
            try:
                from scapy.all import IP, UDP, Raw  # type: ignore[import-untyped]

                for pkt in ctx.get_scapy_packets():
                    if not (pkt.haslayer(IP) and pkt.haslayer(UDP) and pkt.haslayer(Raw)):
                        continue
                    sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
                    # Typischer RTP-Portbereich (gerade Ports >= 10000) und RTP v2 (0x80) mit PT 0 (PCMU) oder 8 (PCMA)
                    if dport < 10000 and sport < 10000:
                        continue
                    load = bytes(pkt[Raw].load)
                    if len(load) >= 28 and (load[0] & 0xC0) == 0x80:
                        pt = load[1] & 0x7F
                        if pt in (0, 8):
                            seq = struct.unpack("!H", load[2:4])[0]
                            ssrc = f"0x{struct.unpack('!I', load[8:12])[0]:08x}"
                            key = (str(pkt[IP].src), str(pkt[IP].dst), ssrc, str(pt))
                            rtp_streams[key]["pt"] = pt
                            rtp_streams[key]["packets"].append((seq, load[12:]))
            except Exception:  # noqa: BLE001
                pass

        extracted_streams: list[dict[str, Any]] = []
        audio_dir = (ctx.run_dir / "voip_audio") if (ctx.run_dir is not None and ctx.export_objects) else None

        for idx, ((src, dst, ssrc, _), info) in enumerate(rtp_streams.items(), start=1):
            ordered = [data for _, data in sorted(info["packets"], key=lambda x: x[0])]
            audio_bytes = b"".join(ordered)
            pt = info["pt"]
            codec = "G.711 PCMU (μ-law)" if pt == 0 else ("G.711 PCMA (A-law)" if pt == 8 else f"PT {pt}")
            wav_path: str | None = None
            if audio_dir is not None and pt in (0, 8) and len(audio_bytes) >= 16:
                out_wav = audio_dir / f"rtp_{idx:02d}_{ssrc.replace('0x', '')}.wav"
                decode_g711_to_wav(audio_bytes, pt, out_wav)
                wav_path = str(out_wav)

            extracted_streams.append(
                {
                    "src_ip": src,
                    "dst_ip": dst,
                    "ssrc": ssrc,
                    "payload_type": pt,
                    "codec": codec,
                    "packet_count": len(ordered),
                    "audio_bytes": len(audio_bytes),
                    "duration_sec_est": round(len(audio_bytes) / 8000.0, 2) if pt in (0, 8) else None,
                    "wav_path": wav_path,
                }
            )

        return {
            "sip_events_count": len(sip_calls),
            "sip_events": sip_calls[:50],
            "rtp_streams_count": len(extracted_streams),
            "rtp_streams": extracted_streams[:30],
        }
