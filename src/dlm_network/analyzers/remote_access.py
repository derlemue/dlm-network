"""CTF- & Recon-Analyzer-Plugin: Remote-Access- (RDP, VNC, WinRM) & SMB-Dateiaktivitäts-Forensik (dlm-network v6).

Extrahiert rein passiv aus dem PCAP:
- RDP (`3389/tcp`): Benutzername aus `Cookie: mstshash=<user>` im X.224 Connection Request
- VNC (`5900–5905/tcp`): RFB-Protokollversion & Sitzungen
- WinRM (`5985/5986/tcp`): HTTP-/HTTPS-Management-Endpunkte
- SMB2/3-Datei- & Share-Aktivitäts-Timeline (Tree Connect, Create/Open, Read, Write)
"""

from __future__ import annotations

import re
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe

SMB2_CMD_NAMES: dict[str, str] = {
    "3": "Tree Connect",
    "5": "Create / Open File",
    "6": "Close File",
    "8": "Read",
    "9": "Write",
    "14": "Find / List Dir",
}


class RemoteAccessAnalyzer(BaseAnalyzer):
    name = "remote_access"
    title = "Remote-Access (RDP/VNC/WinRM) & SMB-Dateiaktivität"
    description = "RDP mstshash-Cookies, VNC-RFB-Versionen, WinRM-Sitzungen und SMB2/3-Dateizugriffe"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        rdp_sessions: list[dict[str, str]] = []
        rdp_seen: set[tuple[str, str, str]] = set()
        vnc_sessions: list[dict[str, str]] = []
        vnc_seen: set[tuple[str, str, str]] = set()
        winrm_sessions: list[dict[str, str]] = []
        winrm_seen: set[tuple[str, str]] = set()

        # 1. RDP (Port 3389: mstshash Cookie aus TCP Payload) & VNC (5900-5905: RFB Banner)
        for row in ctx.run_tshark_fields(
            "tcp.port == 3389 and tcp.payload",
            ["frame.number", "ip.src", "ip.dst", "tcp.payload"],
        ):
            frame, src, dst, pay_hex = row
            raw = hex_to_bytes_safe(pay_hex)
            if not raw:
                continue
            m_hash = re.search(rb"Cookie:\s*mstshash=([^\r\n]+)", raw, flags=re.IGNORECASE)
            user = m_hash.group(1).decode("utf-8", errors="replace").strip() if m_hash else ""
            sig = (src, dst, user)
            if sig in rdp_seen or (not user and any(s[0] == src and s[1] == dst for s in rdp_seen)):
                continue
            rdp_seen.add(sig)
            rdp_sessions.append({"frame": frame, "src_ip": src, "dst_ip": dst, "mstshash_user": user or "(kein Cookie)"})

        for row in ctx.run_tshark_fields(
            "(tcp.port >= 5900 and tcp.port <= 5905) and tcp.payload",
            ["frame.number", "ip.src", "ip.dst", "tcp.payload"],
        ):
            frame, src, dst, pay_hex = row
            raw = hex_to_bytes_safe(pay_hex)
            if not raw:
                continue
            m_rfb = re.search(rb"(RFB\s+\d{3}\.\d{3})", raw)
            if m_rfb:
                ver = m_rfb.group(1).decode("ascii", errors="replace")
                sig = (src, dst, ver)
                if sig not in vnc_seen:
                    vnc_seen.add(sig)
                    vnc_sessions.append({"frame": frame, "src_ip": src, "dst_ip": dst, "rfb_version": ver})

        for row in ctx.run_tshark_fields(
            "tcp.dstport == 5985 or tcp.dstport == 5986",
            ["ip.src", "ip.dst", "tcp.dstport"],
        ):
            src, dst, dp = row
            if src and dst and (src, dst) not in winrm_seen:
                winrm_seen.add((src, dst))
                winrm_sessions.append({"src_ip": src, "dst_ip": dst, "port": dp, "tls": "Ja" if dp == "5986" else "Nein"})

        # 2. SMB2/3-Datei- & Share-Aktivitäts-Timeline
        smb_activity: list[dict[str, str]] = []
        smb_seen: set[tuple[str, str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "smb2 and (smb2.tree or smb2.filename)",
            ["frame.number", "ip.src", "ip.dst", "smb2.cmd", "smb2.tree", "smb2.filename"],
        ):
            frame, src, dst, cmd, tree, fname = row
            target = tree or fname
            action = SMB2_CMD_NAMES.get(cmd, f"CMD {cmd}")
            sig = (src, dst, action, target)
            if sig in smb_seen or not target:
                continue
            smb_seen.add(sig)
            smb_activity.append(
                {"frame": frame, "src_ip": src, "dst_ip": dst, "action": action, "target": target[:160]}
            )

        total = len(rdp_sessions) + len(vnc_sessions) + len(winrm_sessions) + len(smb_activity)
        return {
            "total_findings": total,
            "rdp_sessions": rdp_sessions[:40],
            "vnc_sessions": vnc_sessions[:40],
            "winrm_sessions": winrm_sessions[:40],
            "smb_file_activity": smb_activity[:80],
        }
