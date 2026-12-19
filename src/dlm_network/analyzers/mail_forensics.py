"""CTF-Analyzer-Plugin: E-Mail- & MIME-Forensik inkl. automatischer Anhang-Extraktion (dlm-network v6).

Rekonstruiert SMTP-/POP3-/IMAP-Nachrichten aus TCP-Streams, parst Header-Ketten (`From`, `To`,
`Subject`, `Received:`-Hops) über Pythons `email`-Parser und speichert MIME-/Base64-Dateianhänge
inkl. SHA-256 nach `<run_dir>/mail_attachments/`.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer


def _extract_imf_blocks(stream_bytes: bytes) -> list[bytes]:
    """Findet RFC-5322-E-Mail-Blöcke (z. B. nach SMTP `DATA\\r\\n` bis `\\r\\n.\\r\\n` oder rohe MIME-Header)."""
    blocks: list[bytes] = []
    # 1. Nach SMTP DATA-Kommando
    for m in re.finditer(rb"(?i)(?:^|\r\n)DATA\r\n(?:354[^\r\n]*\r\n)?(.*?)(?:\r\n\.\r\n|\Z)", stream_bytes, flags=re.DOTALL):
        body = m.group(1).strip()
        if b":" in body[:200] and any(h in body[:500].lower() for h in (b"from:", b"subject:", b"mime-version:")):
            blocks.append(body)

    # 2. Direkt eingebettete RFC-5322-Nachricht ohne DATA-Wrapper (z. B. aus POP3/IMAP RETR)
    if not blocks:
        m2 = re.search(rb"(?i)((?:From|Return-Path|Received|MIME-Version|Subject):[^\r\n]+\r\n.*)", stream_bytes, flags=re.DOTALL)
        if m2:
            cand = m2.group(1)
            if b"\r\n.\r\n" in cand:
                cand = cand.split(b"\r\n.\r\n", 1)[0]
            blocks.append(cand)
    return blocks


class MailForensicsAnalyzer(BaseAnalyzer):
    name = "mail_forensics"
    title = "E-Mail- & MIME-Forensik (SMTP/POP3/IMAP + Anhänge)"
    description = "Extrahiert E-Mail-Header, Received-Hops, Body-Auszüge und MIME-/Base64-Anhänge"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        messages: list[dict[str, Any]] = []
        attachments: list[dict[str, Any]] = []

        try:
            from scapy.all import IP, TCP, Raw  # type: ignore[import-untyped]
        except Exception:  # noqa: BLE001
            return {"message_count": 0, "attachment_count": 0, "messages": [], "attachments": []}

        mail_ports = {25, 110, 143, 587, 2525}
        streams: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = defaultdict(list)

        for pkt in ctx.get_scapy_packets():
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
                continue
            sp, dp = int(pkt[TCP].sport), int(pkt[TCP].dport)
            if sp not in mail_ports and dp not in mail_ports:
                continue
            key = (str(pkt[IP].src), sp, str(pkt[IP].dst), dp)
            streams[key].append((int(pkt[TCP].seq), bytes(pkt[Raw].load)))

        att_dir: Path | None = (ctx.run_dir / "mail_attachments") if (ctx.run_dir is not None and ctx.export_objects) else None
        seen_msg_sigs: set[tuple[str, str, str]] = set()

        for (src, sp, dst, dp), segs in streams.items():
            blob = b"".join(data for _, data in sorted(segs, key=lambda x: x[0]))
            for raw_mail in _extract_imf_blocks(blob):
                try:
                    msg = email.message_from_bytes(raw_mail, policy=email.policy.default)
                except Exception:  # noqa: BLE001
                    continue

                m_from = str(msg.get("From", "")).strip()
                m_to = str(msg.get("To", "")).strip()
                m_subj = str(msg.get("Subject", "")).strip()
                if not (m_from or m_to or m_subj):
                    continue
                sig = (m_from, m_to, m_subj)
                if sig in seen_msg_sigs:
                    continue
                seen_msg_sigs.add(sig)

                received_hops = [str(r).strip()[:160] for r in (msg.get_all("Received") or [])]
                body_preview = ""
                msg_att_names: list[str] = []

                if msg.is_multipart():
                    for part in msg.walk():
                        cdisp = str(part.get_content_disposition() or "")
                        fname = part.get_filename()
                        ctype = part.get_content_type()
                        if fname or cdisp == "attachment":
                            payload_b = part.get_payload(decode=True) or b""
                            if not payload_b:
                                continue
                            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", fname or f"att_{len(attachments) + 1}.bin")
                            digest = hashlib.sha256(payload_b).hexdigest()
                            saved_p: str | None = None
                            if att_dir is not None:
                                att_dir.mkdir(parents=True, exist_ok=True)
                                out_f = att_dir / f"{len(attachments) + 1:02d}_{safe_name}"
                                out_f.write_bytes(payload_b)
                                saved_p = str(out_f)
                            msg_att_names.append(safe_name)
                            attachments.append(
                                {
                                    "filename": safe_name,
                                    "content_type": ctype,
                                    "size_bytes": len(payload_b),
                                    "sha256": digest,
                                    "path": saved_p,
                                    "mail_subject": m_subj[:80],
                                }
                            )
                        elif ctype == "text/plain" and not body_preview:
                            p_bytes = part.get_payload(decode=True) or b""
                            body_preview = p_bytes.decode("utf-8", errors="replace").strip()[:220]
                else:
                    p_bytes = msg.get_payload(decode=True) or b""
                    body_preview = p_bytes.decode("utf-8", errors="replace").strip()[:220]

                messages.append(
                    {
                        "flow": f"{src}:{sp} -> {dst}:{dp}",
                        "from": m_from[:120],
                        "to": m_to[:120],
                        "subject": m_subj[:140],
                        "received_hops": received_hops[:8],
                        "attachments": msg_att_names,
                        "body_preview": body_preview,
                    }
                )

        return {
            "message_count": len(messages),
            "attachment_count": len(attachments),
            "attachments_dir": str(att_dir) if (att_dir and attachments) else None,
            "messages": messages[:50],
            "attachments": attachments[:50],
        }
