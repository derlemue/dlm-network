"""Automatisiertes Reporting v3: JSON (`summary.json`), Markdown (`report_<ts>.md`) und A4-PDF (`report_<ts>.pdf`).

Unterstützt Live-Diagnoseläufe (`wifi-open`, `wifi-psk`, `iface`), Dry-Runs sowie
Offline-CTF-PCAP-Forensik (`pcap-offline`) inklusive aller modularen CTF-Analyzer-Plugins
(Flags, Cleartext-Credentials, Covert Channels, VLAN/Routing, Anomalien, exportierte Objekte,
Active-Recon-Banner/UDP/Traceroute) und optionaler `--redact`-Anonymisierung.
"""

from __future__ import annotations

import html
import json
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

from dlm_network import __version__
from dlm_network.correlator import build_dynamic_topology_svg
from dlm_network.interactive_html import render_interactive_html

logger = logging.getLogger("dlm_network.reporter")


def _extract_packet_count(passive: dict[str, Any]) -> int:
    stats = passive.get("stats") or {}
    cnt = int(stats.get("packet_count") or stats.get("total_packets") or 0)
    if cnt > 0:
        return cnt
    phs = str(stats.get("protocol_hierarchy_raw") or "")
    if not phs:
        return 0
    m_frame = re.search(r"^\s*frame\s+frames:(\d+)", phs, flags=re.MULTILINE)
    if m_frame:
        return int(m_frame.group(1))
    return sum(int(m.group(1)) for m in re.finditer(r"^[^\s=]+\s+frames:(\d+)", phs, flags=re.MULTILINE))


def _extract_risk_score(advisor: dict[str, Any]) -> int:
    raw = advisor.get("risk_score")
    if raw is None:
        raw = advisor.get("overall_risk_score")
    return int(raw or 0)


def _esc(val: Any) -> str:
    if val is None or val == "":
        return "–"
    text = str(val).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()
    return text if text else "–"


def _hesc(val: Any) -> str:
    if val is None or val == "":
        return "–"
    text = str(val).strip()
    return html.escape(text) if text else "–"


def _fmt_list(items: Any, sep: str = ", ") -> str:
    if not items:
        return "–"
    if isinstance(items, (list, tuple, set)):
        cleaned = [str(x).strip() for x in items if str(x).strip()]
        return sep.join(cleaned) if cleaned else "–"
    return str(items)


def _render_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = [
        "| " + " | ".join(_esc(h) for h in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_esc(cell) for cell in row) + " |")
    return "\n".join(lines)


def _html_pill(status: str) -> str:
    st = (status or "SKIPPED").upper()
    if st in ("OK", "DRY_RUN_OK", "VERIFIZIERT", "JA", "NOERROR", "PCAP_OK", "EXECUTED"):
        cls = "pill-up"
    elif st in ("TIMEOUT", "ABORTED_WITH_ROLLBACK", "PARTIAL", "WARN", "MEDIUM", "ADVISORY"):
        cls = "pill-warn"
    elif st in ("ERROR", "ROLLBACK_ERROR", "NEIN", "ALERT", "HIGH", "CRITICAL"):
        cls = "pill-sev"
    elif st in ("INFO", "LOW", "DRY-RUN", "PCAP-OFFLINE", "CTF-ACTIVE", "RECON", "PASSIVE"):
        cls = "pill-info"
    else:
        cls = "pill-off"
    return f'<span class="{cls}">{_hesc(st)}</span>'


def _html_table(
    headers: list[str],
    rows: list[list[str]],
    raw_html_cols: Optional[set[int]] = None,
    nowrap_cols: Optional[set[int]] = None,
) -> str:
    raw_cols = raw_html_cols or set()
    nw_cols = nowrap_cols or set()
    ths = "".join(f"<th>{_hesc(h)}</th>" for h in headers)
    trs: list[str] = []
    for row in rows:
        tds: list[str] = []
        for idx, cell in enumerate(row):
            content = str(cell) if idx in raw_cols else _hesc(cell)
            cls = ' class="nowrap"' if idx in nw_cols else ""
            tds.append(f"<td{cls}>{content}</td>")
        trs.append("<tr>" + "".join(tds) + "</tr>")
    return f"<table><thead><tr>{ths}</tr></thead><tbody>{''.join(trs)}</tbody></table>"


def _build_topology_svg(data: dict[str, Any]) -> str:
    """Erzeugt ein hochauflösendes Inline-SVG-Diagramm (860x185) für Live- oder Offline-PCAP-Läufe."""
    meta = data.get("metadata", {})
    dhcp = data.get("dhcp", {})
    probes = data.get("metadata_probe", {})
    http_p = probes.get("http_probe", {})
    tls_p = probes.get("tls_probe", {})
    passive = data.get("passive_capture", {})
    plugins = passive.get("ctf_plugins", {})

    mode = str(meta.get("mode", "wifi-open"))
    pkt_cnt = _extract_packet_count(passive)
    host_cnt = len(passive.get("passive_hosts", []))
    flags_cnt = plugins.get("flag_scanner", {}).get("count", 0)
    creds_cnt = plugins.get("credentials", {}).get("count", 0)
    anom_cnt = plugins.get("anomalies", {}).get("total_anomalies", 0)
    obj_cnt = plugins.get("object_exporter", {}).get("count", 0)
    vlans_cnt = len(plugins.get("l2_routing", {}).get("vlans", []))

    if mode == "pcap-offline":
        pcap_name = _hesc(Path(str(passive.get("pcap_path", "capture.pcapng"))).name[:24])
        keylog_txt = "TLS-Keylog aktiv" if passive.get("ssl_keylog_used") else "ohne TLS-Keylog"
        return f"""<svg viewBox="0 0 860 185" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="CTF-PCAP-Analyse-Pipeline">
  <defs>
    <marker id="arrow-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb"/></marker>
    <marker id="arrow-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#059669"/></marker>
    <marker id="arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#d97706"/></marker>
  </defs>
  <rect x="12" y="18" width="185" height="148" rx="8" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.5"/>
  <rect x="12" y="18" width="185" height="24" rx="8" fill="#1d4ed8"/>
  <text x="104" y="34" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="9.5" font-weight="700">EINGABE-PCAP</text>
  <text x="24" y="64" fill="#0f172a" font-family="JetBrains Mono,monospace" font-size="8.0" font-weight="700">{pcap_name}</text>
  <text x="24" y="84" fill="#334155" font-family="Inter,sans-serif" font-size="8.0">Pakete: {pkt_cnt}</text>
  <text x="24" y="102" fill="#334155" font-family="Inter,sans-serif" font-size="8.0">Hosts erkannt: {host_cnt}</text>
  <text x="24" y="122" fill="#1e40af" font-family="Inter,sans-serif" font-size="7.8">• {keylog_txt}</text>
  <text x="24" y="140" fill="#1e40af" font-family="Inter,sans-serif" font-size="7.8">• Rein offline / forensisch</text>

  <line x1="197" y1="88" x2="236" y2="88" stroke="#2563eb" stroke-width="2" marker-end="url(#arrow-blue)"/>
  <text x="216" y="79" text-anchor="middle" fill="#1d4ed8" font-family="Inter,sans-serif" font-size="7.2" font-weight="700">PARSING</text>

  <rect x="238" y="18" width="185" height="148" rx="8" fill="#ecfdf5" stroke="#10b981" stroke-width="1.5"/>
  <rect x="238" y="18" width="185" height="24" rx="8" fill="#047857"/>
  <text x="330" y="34" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="9.5" font-weight="700">PROTOKOLL-DISSEKTION</text>
  <text x="250" y="64" fill="#0f172a" font-family="Inter,sans-serif" font-size="8.0" font-weight="700">TShark + Scapy (Parallel)</text>
  <text x="250" y="84" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8">• ARP, DHCP, DNS, HTTP</text>
  <text x="250" y="102" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8">• VLANs: {vlans_cnt} | L2/Routing</text>
  <text x="250" y="120" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8">• mDNS, SSDP, LLDP, CDP</text>
  <text x="250" y="138" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8">• Tunnel &amp; SMB/LLMNR</text>

  <line x1="423" y1="88" x2="462" y2="88" stroke="#059669" stroke-width="2" marker-end="url(#arrow-green)"/>
  <text x="442" y="79" text-anchor="middle" fill="#047857" font-family="Inter,sans-serif" font-size="7.2" font-weight="700">PLUGINS</text>

  <rect x="464" y="18" width="178" height="148" rx="8" fill="#f1f5f9" stroke="#64748b" stroke-width="1.5"/>
  <rect x="464" y="18" width="178" height="24" rx="8" fill="#334155"/>
  <text x="553" y="34" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="9.5" font-weight="700">CTF-FORENSIK-ENGINE</text>
  <text x="476" y="64" fill="#0f172a" font-family="Inter,sans-serif" font-size="8.0" font-weight="700">Flags gefunden: {flags_cnt}</text>
  <text x="476" y="84" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Cleartext-Creds: {creds_cnt}</text>
  <text x="476" y="102" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Covert Channels (DNS/ICMP)</text>
  <text x="476" y="120" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Anomalien: {anom_cnt}</text>
  <text x="476" y="138" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Exportierte Objekte: {obj_cnt}</text>

  <line x1="642" y1="88" x2="676" y2="88" stroke="#d97706" stroke-width="2" marker-end="url(#arrow-amber)"/>
  <text x="659" y="79" text-anchor="middle" fill="#b45309" font-family="Inter,sans-serif" font-size="7.2" font-weight="700">REPORT</text>

  <rect x="678" y="18" width="170" height="148" rx="8" fill="#fffbeb" stroke="#f59e0b" stroke-width="1.5"/>
  <rect x="678" y="18" width="170" height="24" rx="8" fill="#b45309"/>
  <text x="763" y="34" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="9.5" font-weight="700">ARTEFAKTE &amp; AUDIT</text>
  <text x="689" y="64" fill="#92400e" font-family="Inter,sans-serif" font-size="8.0" font-weight="700">dlm-network v{_hesc(__version__)}</text>
  <text x="689" y="84" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• summary.json</text>
  <text x="689" y="102" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Markdown-Writeup</text>
  <text x="689" y="120" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Corporate A4-PDF</text>
  <text x="689" y="138" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Diff-fähig (`dlm-network diff`)</text>
</svg>"""

    iface = _hesc(meta.get("interface") or "wlan0")
    laa_mac = _hesc(meta.get("laa_mac") or "LAA-MAC")
    client_ip = _hesc(dhcp.get("assigned_ip") or "–")
    ssid = _hesc((meta.get("target_ssid") or mode)[:26])
    bssid = _hesc(meta.get("target_bssid") or "–")
    gw_ip = _hesc((dhcp.get("gateways") or ["–"])[0])
    dns_ip = _hesc((dhcp.get("dns_servers") or ["–"])[0])
    subnet = _hesc(dhcp.get("subnet_cidr") or "–")
    portal_host = _hesc(
        (tls_p.get("host") if tls_p.get("inspected") else http_p.get("remote_ip")) or "kein Redirect"
    )
    cp_status = "Captive Portal erkannt" if http_p.get("captive_portal_detected") else f"Profil: {meta.get('profile', 'recon')}"

    return f"""<svg viewBox="0 0 860 185" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Netzwerk-Diagnose-Topologie">
  <defs>
    <marker id="arrow-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb"/></marker>
    <marker id="arrow-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#059669"/></marker>
    <marker id="arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#d97706"/></marker>
  </defs>
  <rect x="12" y="18" width="185" height="148" rx="8" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.5"/>
  <rect x="12" y="18" width="185" height="24" rx="8" fill="#1d4ed8"/>
  <text x="104" y="34" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="9.5" font-weight="700">DIAGNOSE-CLIENT (dlm-network)</text>
  <text x="24" y="62" fill="#0f172a" font-family="Inter,sans-serif" font-size="8.5" font-weight="700">Interface: {iface} ({_hesc(mode)})</text>
  <text x="24" y="80" fill="#334155" font-family="JetBrains Mono,monospace" font-size="7.8">MAC: {laa_mac}</text>
  <text x="24" y="98" fill="#334155" font-family="JetBrains Mono,monospace" font-size="7.8">IP:  {client_ip}</text>
  <text x="24" y="118" fill="#1e40af" font-family="Inter,sans-serif" font-size="7.8">• Policy-Routing &amp; Rollback</text>
  <text x="24" y="134" fill="#1e40af" font-family="Inter,sans-serif" font-size="7.8">• Pakete: {pkt_cnt} | Flags: {flags_cnt}</text>
  <text x="24" y="150" fill="#1e40af" font-family="Inter,sans-serif" font-size="7.8">• Creds: {creds_cnt} | Anom: {anom_cnt}</text>

  <line x1="197" y1="88" x2="236" y2="88" stroke="#2563eb" stroke-width="2" marker-end="url(#arrow-blue)"/>
  <text x="216" y="79" text-anchor="middle" fill="#1d4ed8" font-family="Inter,sans-serif" font-size="7.2" font-weight="700">L2/LINK</text>

  <rect x="238" y="18" width="185" height="148" rx="8" fill="#ecfdf5" stroke="#10b981" stroke-width="1.5"/>
  <rect x="238" y="18" width="185" height="24" rx="8" fill="#047857"/>
  <text x="330" y="34" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="9.5" font-weight="700">ZIEL-SEGMENT / AP</text>
  <text x="250" y="62" fill="#0f172a" font-family="Inter,sans-serif" font-size="8.5" font-weight="700">Ziel: {ssid}</text>
  <text x="250" y="80" fill="#334155" font-family="JetBrains Mono,monospace" font-size="7.8">BSSID: {bssid}</text>
  <text x="250" y="100" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8">Subnetz: {subnet}</text>
  <text x="250" y="118" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8">Hosts: {host_cnt} | VLANs: {vlans_cnt}</text>
  <text x="250" y="136" fill="#475569" font-family="Inter,sans-serif" font-size="7.5">Passive Dissection:</text>
  <text x="250" y="150" fill="#475569" font-family="Inter,sans-serif" font-size="7.5">ARP · mDNS · LLDP · VLAN · CTF</text>

  <line x1="423" y1="88" x2="462" y2="88" stroke="#059669" stroke-width="2" marker-end="url(#arrow-green)"/>
  <text x="442" y="79" text-anchor="middle" fill="#047857" font-family="Inter,sans-serif" font-size="7.2" font-weight="700">DHCP/L3</text>

  <rect x="464" y="18" width="178" height="148" rx="8" fill="#f1f5f9" stroke="#64748b" stroke-width="1.5"/>
  <rect x="464" y="18" width="178" height="24" rx="8" fill="#334155"/>
  <text x="553" y="34" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="9.5" font-weight="700">GATEWAY &amp; DNS</text>
  <text x="476" y="62" fill="#0f172a" font-family="JetBrains Mono,monospace" font-size="8.0" font-weight="700">GW:  {gw_ip}</text>
  <text x="476" y="80" fill="#334155" font-family="JetBrains Mono,monospace" font-size="8.0">DNS: {dns_ip}</text>
  <text x="476" y="102" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• PTR/TXT/SRV + TCP-Fallback</text>
  <text x="476" y="118" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Scapy DHCP-TLV-Decoder</text>
  <text x="476" y="134" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Paralleler TCP-Port-Check</text>
  <text x="476" y="150" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Optional: UDP/Banner/Trace</text>

  <line x1="642" y1="88" x2="676" y2="88" stroke="#d97706" stroke-width="2" marker-end="url(#arrow-amber)"/>
  <text x="659" y="79" text-anchor="middle" fill="#b45309" font-family="Inter,sans-serif" font-size="7.2" font-weight="700">PROBES</text>

  <rect x="678" y="18" width="170" height="148" rx="8" fill="#fffbeb" stroke="#f59e0b" stroke-width="1.5"/>
  <rect x="678" y="18" width="170" height="24" rx="8" fill="#b45309"/>
  <text x="763" y="34" text-anchor="middle" fill="#ffffff" font-family="Inter,sans-serif" font-size="9.5" font-weight="700">PORTAL &amp; DIENSTE</text>
  <text x="689" y="62" fill="#92400e" font-family="Inter,sans-serif" font-size="8.0" font-weight="700">{_hesc(cp_status)}</text>
  <text x="689" y="82" fill="#334155" font-family="JetBrains Mono,monospace" font-size="7.6">Ziel: {portal_host[:22]}</text>
  <text x="689" y="102" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Multi-Endpoint HTTP Check</text>
  <text x="689" y="118" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• RFC 8908 Captive JSON API</text>
  <text x="689" y="134" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• TLS-Zertifikatsprüfung</text>
  <text x="689" y="150" fill="#334155" font-family="Inter,sans-serif" font-size="7.8">• Exportierte Objekte: {obj_cnt}</text>
</svg>"""


class ReportGenerator:
    """Schreibt `summary.json`, Markdown-Report und A4-HTML/PDF-Report (v3)."""

    def __init__(self, reports_dir: Path, generate_pdf: bool = True) -> None:
        self.reports_dir = reports_dir
        self.generate_pdf = generate_pdf

    def generate(self, run_summary: dict[str, Any], run_dir: Path, suffix: str = "") -> dict[str, str]:
        run_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        run_id = run_summary.get("metadata", {}).get("run_id", run_dir.name)
        tag = f"{run_id}{suffix}"
        json_path = run_dir / (f"summary{suffix}.json" if suffix else "summary.json")
        md_path = self.reports_dir / f"report_{tag}.md"
        html_path = self.reports_dir / f"report_{tag}.html"
        interactive_path = self.reports_dir / f"report_{tag}_interactive.html"
        pdf_path = self.reports_dir / f"report_{tag}.pdf"

        refs = run_summary.setdefault("raw_references", {})
        refs["summary_json"] = str(json_path)
        refs["markdown_report"] = str(md_path)
        refs["html_report"] = str(html_path)
        refs["interactive_html_report"] = str(interactive_path)

        html_content = self.render_html(run_summary)
        html_path.write_text(html_content, encoding="utf-8")

        interactive_path.write_text(render_interactive_html(run_summary), encoding="utf-8")

        pdf_created = False
        if self.generate_pdf:
            pdf_created = self._compile_pdf(html_path, pdf_path)
            if pdf_created:
                refs["pdf_report"] = str(pdf_path)

        json_path.write_text(
            json.dumps(run_summary, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )

        md_content = self.render_markdown(run_summary)
        md_path.write_text(md_content, encoding="utf-8")

        out = {
            "summary_json": str(json_path),
            "markdown_report": str(md_path),
            "html_report": str(html_path),
            "interactive_html_report": str(interactive_path),
        }
        if pdf_created:
            out["pdf_report"] = str(pdf_path)
        return out

    def _compile_pdf(self, html_path: Path, pdf_path: Path) -> bool:
        chrome_bin = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
        if not chrome_bin:
            logger.warning("Weder google-chrome noch chromium gefunden – PDF-Export übersprungen.")
            return False

        cmd = [
            chrome_bin,
            "--headless",
            "--disable-gpu",
            "--no-sandbox",
            "--no-pdf-header-footer",
            f"--print-to-pdf={pdf_path}",
            f"file://{html_path}",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45, check=False)
            if proc.returncode == 0 and pdf_path.is_file() and pdf_path.stat().st_size > 0:
                logger.info("A4-PDF-Report erzeugt: %s (%d Bytes)", pdf_path, pdf_path.stat().st_size)
                return True
            logger.warning("PDF-Erzeugung fehlgeschlagen (rc=%s): %s", proc.returncode, proc.stderr.strip())
            return False
        except subprocess.TimeoutExpired:
            logger.warning("PDF-Erzeugung lief in Timeout (45s).")
            return False

    # ------------------------------------------------------------------
    # Hilfsfunktionen für CTF-Plugin-Tabellen (HTML & Markdown)
    # ------------------------------------------------------------------
    def _render_ctf_plugins_html(self, plugins: dict[str, Any]) -> str:
        if not plugins:
            return "<p><em>Keine CTF-Analyzer-Plugins ausgeführt.</em></p>"

        blocks: list[str] = []

        # 1. Flags
        flags = plugins.get("flag_scanner", {}).get("matches", [])
        if flags:
            rows = [[f"<code>{_hesc(f.get('match'))}</code>", _hesc(f.get("source")), _hesc(f.get("encoding")), _hesc(f.get("frame"))] for f in flags[:40]]
            blocks.append("<h3>5.1 Gefundene CTF-Flags &amp; Pattern-Treffer</h3>" + _html_table(["Treffer", "Quelle", "Kodierung", "Frame"], rows, raw_html_cols={0}))
        else:
            blocks.append("<h3>5.1 Gefundene CTF-Flags &amp; Pattern-Treffer</h3><p><em>Keine Flag-Muster im Mitschnitt gefunden.</em></p>")

        # 2. Cleartext Credentials
        creds = plugins.get("credentials", {}).get("findings", [])
        if creds:
            rows = [[_hesc(c.get("protocol")), _hesc(c.get("kind")), f"<code>{_hesc(c.get('src_ip'))} &rarr; {_hesc(c.get('dst_ip'))}</code>", f"<code>{_hesc(c.get('detail'))}</code>"] for c in creds[:40]]
            blocks.append("<h3>5.2 Passive Cleartext-Credentials &amp; Auth-Artefakte</h3>" + _html_table(["Protokoll", "Typ", "Fluss", "Detail"], rows, raw_html_cols={2, 3}))

        # 3. Covert Channels (DNS & ICMP)
        cov = plugins.get("covert_channels", {})
        dns_ex = cov.get("dns_exfil_suspects", [])
        icmp_ex = cov.get("icmp_anomalies", [])
        icmp_rec = cov.get("icmp_reconstructed_ascii")
        if dns_ex or icmp_ex:
            cov_parts = ["<h3>5.3 Covert Channels &amp; Exfiltration (DNS / ICMP)</h3>"]
            if dns_ex:
                drows = [
                    [
                        f"<code>{_hesc(d.get('base_domain'))}</code>",
                        str(d.get("unique_subdomains")),
                        str(d.get("avg_entropy")),
                        f"<code>{_hesc((d.get('decoded_stream') or {}).get('encoding', '–'))}</code>",
                        f"<code>{_hesc(((d.get('decoded_stream') or {}).get('decoded') or '')[:140])}</code>",
                    ]
                    for d in dns_ex
                ]
                cov_parts.append(_html_table(["Basis-Domäne", "Subdomains", "Entropie", "Kodierung", "Rekonstruierter Stream"], drows, raw_html_cols={0, 3, 4}))
            if icmp_ex:
                cov_parts.append(
                    f"<p><strong>ICMP-Payload-Anomalien:</strong> {len(icmp_ex)} Paket(e)."
                    + (f" Rekonstruiert (ASCII): <code>{_hesc(icmp_rec[:200])}</code>" if icmp_rec else "")
                    + "</p>"
                )
            blocks.append("\n".join(cov_parts))

        # 4. VLANs, Routing & Tunnel
        l2r = plugins.get("l2_routing", {})
        vlans = l2r.get("vlans", [])
        routing = l2r.get("routing_protocols", [])
        tunnels = l2r.get("tunnels", [])
        if vlans or routing or tunnels:
            l2_parts = ["<h3>5.4 VLANs, Routing-Protokolle &amp; Tunnel</h3>"]
            if vlans:
                vrows = [[f"<code>{'/'.join(v.get('vlan_stack', []))}</code>", "Ja" if v.get("qinq") else "Nein", str(v.get("packets")), _fmt_list(v.get("sample_src_macs"))] for v in vlans]
                l2_parts.append(_html_table(["VLAN-ID(s)", "QinQ", "Pakete", "Beispiel-MACs"], vrows, raw_html_cols={0}))
            if routing:
                rrows = [[_hesc(r.get("protocol")), f"<code>{_hesc(json.dumps(r.get('fields', {}), ensure_ascii=False))}</code>"] for r in routing[:25]]
                l2_parts.append(_html_table(["Routing-Protokoll", "Beobachtete Felder"], rrows, raw_html_cols={1}))
            if tunnels:
                trows = [[_hesc(t.get("protocol")), str(t.get("packets")), _fmt_list(t.get("sample_peers"))] for t in tunnels]
                l2_parts.append(_html_table(["Tunnel/VPN", "Pakete", "Peers (Auszug)"], trows))
            blocks.append("\n".join(l2_parts))

        # 5. Anomalien
        anom = plugins.get("anomalies", {})
        if anom.get("total_anomalies", 0) > 0:
            arows: list[list[str]] = []
            for a in anom.get("arp_conflicts", []):
                arows.append(["ARP-Konflikt (Spoofing)", _html_pill("ALERT"), f"IP <code>{_hesc(a['ip'])}</code> mit {a['mac_count']} MACs: <code>{_hesc(', '.join(a['macs']))}</code>"])
            for d in anom.get("dns_conflicts", []):
                arows.append(["DNS-Antwort-Konflikt", _html_pill("WARN"), f"Query <code>{_hesc(d['query_name'])}</code>: Antworten {_hesc(', '.join(d['answer_sets']))}"])
            for p in anom.get("port_scans", []):
                arows.append(["Port-Scan-Muster", _html_pill("WARN"), f"<code>{_hesc(p['src_ip'])} &rarr; {_hesc(p['dst_ip'])}</code> ({p['unique_dst_ports']} Ziel-Ports)"])
            for b in anom.get("beacons", []):
                arows.append(["Periodisches Beaconing", _html_pill("INFO"), f"<code>{_hesc(b['src_ip'])} &rarr; {_hesc(b['dst_ip'])}:{b['dst_port']}</code> (Ø {b['mean_interval_sec']} s, Jitter {b['jitter_ratio']})"])
            blocks.append("<h3>5.5 Netzwerk-Anomalien</h3>" + _html_table(["Kategorie", "Stufe", "Details"], arows, raw_html_cols={1, 2}))

        # 6. Exportierte Objekte
        objs = plugins.get("object_exporter", {}).get("objects", [])
        if objs:
            orows = [[_hesc(o.get("protocol")), f"<code>{_hesc(o.get('filename'))}</code>", f"{o.get('size_bytes', 0)} B", _hesc(o.get("file_type")), f"<code>{_hesc(str(o.get('sha256', ''))[:16])}…</code>"] for o in objs[:30]]
            blocks.append("<h3>5.6 Exportierte Datei-Objekte</h3>" + _html_table(["Protokoll", "Dateiname", "Größe", "Dateityp", "SHA-256"], orows, raw_html_cols={1, 4}))

        # 7. Passives OS-/TLS-JA3-Fingerprinting & Flows
        fp = plugins.get("passive_fingerprinting", {})
        os_fps = fp.get("os_fingerprints", [])
        ja3s = fp.get("tls", {}).get("ja3_clients", [])
        snis = fp.get("tls", {}).get("sni_hosts", [])
        top_flows = fp.get("flows", {}).get("top_flows", [])
        if os_fps or ja3s or snis or top_flows:
            fp_parts = ["<h3>5.7 Passives OS-/TLS-Fingerprinting (JA3/SNI) &amp; Top-Flows</h3>"]
            if os_fps:
                orw = [[f"<code>{_hesc(o['ip'])}</code>", _hesc(o["os_guess"]), _hesc(o["confidence"]), f"TTL={o['ttl']} Win={o.get('window') or '–'}", f"<code>{_hesc(o.get('tcp_options'))}</code>"] for o in os_fps[:20]]
                fp_parts.append(_html_table(["IP", "OS-Schätzung", "Konfidenz", "Stack", "TCP-Options"], orw, raw_html_cols={0, 4}))
            if ja3s:
                jrw = [[f"<code>{_hesc(j['src_ip'])}</code>", f"<code>{_hesc(j.get('sni') or j['dst_ip'])}</code>", f"<code>{_hesc(j['ja3'])}</code>", _hesc(j.get("known_client") or "–")] for j in ja3s[:15]]
                fp_parts.append(_html_table(["Client-IP", "SNI / Ziel", "JA3-Hash", "Signatur"], jrw, raw_html_cols={0, 1, 2}))
            if snis:
                fp_parts.append(f"<p><strong>Beobachtete TLS-SNIs ({len(snis)}):</strong> <code>{_hesc(', '.join(snis[:15]))}</code></p>")
            blocks.append("\n".join(fp_parts))

        # 8. Stream Carving (Magic-Bytes)
        carved = plugins.get("stream_carver", {}).get("carved_files", [])
        if carved:
            crw = [[_hesc(c["magic_type"]), f"<code>{_hesc(c['stream'])}</code>", f"{c['size_bytes']} B", f"<code>{_hesc(c['sha256'][:16])}…</code>"] for c in carved[:20]]
            blocks.append("<h3>5.8 Gecarvte Dateien aus Raw-Streams (Magic-Bytes)</h3>" + _html_table(["Typ", "Stream", "Größe", "SHA-256"], crw, raw_html_cols={1, 3}))

        # 9. IPv6 & EUI-64
        v6 = plugins.get("ipv6_recon", {})
        if v6.get("hosts"):
            v6rows = [[f"<code>{_hesc(h['ipv6'])}</code>", _hesc(h["scope"]), f"<code>{_hesc(h.get('eui64_decoded_mac') or '–')}</code>", _hesc(h.get("vendor"))] for h in v6["hosts"][:20]]
            rogue = " · <strong>WARNUNG: Mehrere RA-Quellen (Rogue-RA-Verdacht)</strong>" if v6.get("rogue_ra_suspect") else ""
            blocks.append(f"<h3>5.9 IPv6-Recon &amp; EUI-64-Hardware-MACs{rogue}</h3>" + _html_table(["IPv6-Adresse", "Scope", "EUI-64 MAC", "Hersteller"], v6rows, raw_html_cols={0, 2}))

        # 10. AD / Enterprise
        ad = plugins.get("ad_enterprise", {})
        if any(ad.get(k) for k in ("ntlm_targets", "smb_servers", "kerberos", "eapol_8021x", "virtual_gateway_macs")):
            ad_parts = ["<h3>5.10 Active Directory, SMB/NTLM, 802.1X/EAPOL &amp; Virtual-MACs</h3>"]
            if ad.get("ntlm_targets"):
                nrw = [[f"<code>{_hesc(n['server_ip'])}</code>", _hesc(n.get("dns_domain") or n.get("netbios_domain")), _hesc(n.get("dns_computer") or n.get("netbios_computer")), _hesc(n.get("os_version"))] for n in ad["ntlm_targets"]]
                ad_parts.append(_html_table(["Server-IP", "Domäne", "Computername", "OS-Build"], nrw, raw_html_cols={0}))
            if ad.get("smb_servers"):
                srw = [[f"<code>{_hesc(s['server_ip'])}</code>", _hesc(s["dialect"]), "Ja" if s["signing_enabled"] else "Nein", _html_pill("OK" if s["signing_required"] else "WARN")] for s in ad["smb_servers"]]
                ad_parts.append(_html_table(["SMB-Server", "Dialect", "Signing aktiv", "Signing Pflicht"], srw, raw_html_cols={0, 3}))
            if ad.get("virtual_gateway_macs"):
                vrw = [[f"<code>{_hesc(v['mac'])}</code>", f"<code>{_hesc(v.get('ip'))}</code>", _hesc(v["redundancy_protocol"])] for v in ad["virtual_gateway_macs"]]
                ad_parts.append(_html_table(["Virtual-MAC", "IP", "Redundanzprotokoll"], vrw, raw_html_cols={0, 1}))
            blocks.append("\n".join(ad_parts))

        # 11. IoT / OT / ICS
        iot = plugins.get("iot_ot", {})
        if iot.get("total_findings", 0) > 0:
            iot_parts = ["<h3>5.11 IoT-, OT- &amp; ICS-Protokolle (MQTT / Modbus / CoAP / UPnP)</h3>"]
            if iot.get("mqtt"):
                mrw = [[f"<code>{_hesc(m['src_ip'])} &rarr; {_hesc(m['dst_ip'])}</code>", _hesc(m.get("client_id")), f"<code>{_hesc(m.get('topic'))}</code>", f"<code>{_hesc(m.get('payload'))}</code>"] for m in iot["mqtt"][:20]]
                iot_parts.append(_html_table(["Fluss", "Client-ID", "MQTT-Topic", "Payload"], mrw, raw_html_cols={0, 2, 3}))
            if iot.get("modbus"):
                mbrw = [[f"<code>{_hesc(m['src_ip'])} &rarr; {_hesc(m['dst_ip'])}</code>", _hesc(m.get("unit_id")), f"{_hesc(m.get('func_code'))} ({_hesc(m.get('func_name'))})", _hesc(m.get("reference_addr"))] for m in iot["modbus"][:20]]
                iot_parts.append(_html_table(["Fluss", "Unit-ID", "Modbus Function", "Register"], mbrw, raw_html_cols={0}))
            blocks.append("\n".join(iot_parts))

        # 12. USB-HID & BLE
        usb = plugins.get("usb_ble", {})
        if usb.get("usb_decoded_text") or usb.get("ble_att_operations"):
            u_parts = ["<h3>5.12 USB-HID-Keystrokes &amp; BLE-ATT</h3>"]
            if usb.get("usb_decoded_text"):
                u_parts.append(f"<p><strong>USB-HID dekodiert ({usb.get('usb_hid_reports', 0)} Reports):</strong> <code>{_hesc(usb['usb_decoded_text'][:300])}</code></p>")
            if usb.get("ble_att_operations"):
                brw = [[_hesc(b["frame"]), f"<code>{_hesc(b['handle'])}</code>", f"<code>{_hesc(b['value_ascii'] or b['value_hex'])}</code>"] for b in usb["ble_att_operations"][:15]]
                u_parts.append(_html_table(["Frame", "BLE Handle", "Wert"], brw, raw_html_cols={1, 2}))
            blocks.append("\n".join(u_parts))

        # 13. 802.11 Wireless Frames
        wifi = plugins.get("wifi_frames", {})
        if wifi.get("has_80211_frames"):
            w_parts = ["<h3>5.13 Passives 802.11-Wireless-Recon (APs, Hidden SSIDs, Client-PNLs)</h3>"]
            if wifi.get("revealed_hidden_ssids"):
                hrw = [[f"<code>{_hesc(h['bssid'])}</code>", f"<code>{_hesc(h['revealed_ssid'])}</code>", _hesc(h["source_frame"])] for h in wifi["revealed_hidden_ssids"]]
                w_parts.append(_html_table(["BSSID", "Aufgedeckte Hidden SSID", "Quelle"], hrw, raw_html_cols={0, 1}))
            if wifi.get("client_pnls"):
                prw = [[f"<code>{_hesc(p['client_mac'])}</code>", _hesc(p["vendor"]), f"<code>{_hesc(', '.join(p['probed_ssids']))}</code>"] for p in wifi["client_pnls"][:15]]
                w_parts.append(_html_table(["Client-MAC", "Hersteller", "Gesuchte SSIDs (PNL)"], prw, raw_html_cols={0, 2}))
            blocks.append("\n".join(w_parts))

        # 14. VoIP / SIP / RTP
        voip = plugins.get("voip_rtp", {})
        if voip.get("sip_events") or voip.get("rtp_streams"):
            v_parts = ["<h3>5.14 VoIP / SIP &amp; RTP-Audio-Extraktion</h3>"]
            if voip.get("rtp_streams"):
                rrw = [[f"<code>{_hesc(r['src_ip'])} &rarr; {_hesc(r['dst_ip'])}</code>", _hesc(r["codec"]), str(r["packet_count"]), f"<code>{_hesc(r.get('wav_path') or r['ssrc'])}</code>"] for r in voip["rtp_streams"][:10]]
                v_parts.append(_html_table(["Fluss", "Codec", "Pakete", "WAV / SSRC"], rrw, raw_html_cols={0, 3}))
            blocks.append("\n".join(v_parts))

        # 15. DB / API / Storage & DNS-Intelligenz
        dbs = plugins.get("db_storage", {})
        if dbs.get("db_events") or dbs.get("api_events") or dbs.get("storage_events") or dbs.get("dns_intel", {}).get("dga_suspects"):
            d_parts = ["<h3>5.15 Datenbanken, APIs, Storage &amp; DNS-Intelligenz</h3>"]
            all_ev = (dbs.get("db_events") or [])[:10] + (dbs.get("api_events") or [])[:10] + (dbs.get("storage_events") or [])[:10]
            if all_ev:
                drw = [[_hesc(e["protocol"]), f"<code>{_hesc(e['src_ip'])} &rarr; {_hesc(e['dst_ip'])}</code>", f"<code>{_hesc(e['detail'][:120])}</code>"] for e in all_ev]
                d_parts.append(_html_table(["Protokoll", "Fluss", "Detail"], drw, raw_html_cols={1, 2}))
            dintel = dbs.get("dns_intel", {})
            if dintel.get("dga_suspects") or dintel.get("doh_servers") or dintel.get("dot_connections"):
                d_parts.append(
                    f"<p><strong>DNS-Intel:</strong> DoT={len(dintel.get('dot_connections', []))} · "
                    f"DoH={_hesc(', '.join(dintel.get('doh_servers', [])) or '–')} · "
                    f"DGA-Verdacht={len(dintel.get('dga_suspects', []))}</p>"
                )
            blocks.append("\n".join(d_parts))

        # 16. Multi-Stage Decoder
        dec = plugins.get("decoder_chain", {}).get("decoded_findings", [])
        if dec:
            dcr = [[f"<code>{_hesc(d['decoded'])}</code>", f"<code>{_hesc(d['chain'])}</code>", _hesc(d.get("frame"))] for d in dec[:20]]
            blocks.append("<h3>5.16 Mehrstufig dekodierte CTF-Funde (Auto-Deobfuscator)</h3>" + _html_table(["Dekodierter Treffer", "Kette", "Frame"], dcr, raw_html_cols={0, 1}))

        # 17. TCP-Streams & Wireshark-Filter
        sexp = plugins.get("stream_exporter", {})
        if sexp.get("conversations"):
            srw = [[f"<code>#{c['stream_id']}</code>", f"<code>{_hesc(c['client'])} &harr; {_hesc(c['server'])}</code>", _hesc(c["protocol"]), f"{c['bytes']} B", f"<code>{_hesc(c['wireshark_filter'])}</code>"] for c in sexp["conversations"][:12]]
            blocks.append("<h3>5.17 TCP-Konversationen &amp; Wireshark-Filter-Cheatsheet</h3>" + _html_table(["Stream", "Endpoints", "Protokoll", "Größe", "Wireshark-Filter"], srw, raw_html_cols={0, 1, 4}))

        # 18. JA4, HASSH, QUIC & Cloud-Overlays
        mfp = plugins.get("modern_fingerprints", {})
        if mfp.get("ja4_clients") or mfp.get("ssh_hassh") or mfp.get("quic_flows") or mfp.get("asymmetric_routing"):
            m_parts = ["<h3>5.18 JA4, HASSH (SSH), QUIC/HTTP3 &amp; Cloud-Signale</h3>"]
            if mfp.get("ja4_clients"):
                j4r = [[f"<code>{_hesc(j['src_ip'])}</code>", f"<code>{_hesc(j.get('sni') or j['dst_ip'])}</code>", f"<code>{_hesc(j['ja4'])}</code>", _hesc(j.get("alpn") or "–")] for j in mfp["ja4_clients"][:12]]
                m_parts.append(_html_table(["Client-IP", "SNI / Ziel", "JA4-Fingerprint", "ALPN"], j4r, raw_html_cols={0, 1, 2}))
            if mfp.get("ssh_hassh"):
                hr = [[f"<code>{_hesc(s['src_ip'])}</code>", _hesc(s["role"]), f"<code>{_hesc(s['hassh'])}</code>"] for s in mfp["ssh_hassh"][:12]]
                m_parts.append(_html_table(["Host", "Rolle", "HASSH (MD5)"], hr, raw_html_cols={0, 2}))
            blocks.append("\n".join(m_parts))

        # 19. E-Mail-Forensik & Remote Access
        mail = plugins.get("mail_forensics", {})
        if mail.get("messages"):
            mr = [[_hesc(m["from"]), _hesc(m["to"]), _hesc(m["subject"]), _hesc(", ".join(m.get("attachments", [])) or "–")] for m in mail["messages"][:15]]
            blocks.append("<h3>5.19 E-Mail- &amp; MIME-Forensik</h3>" + _html_table(["Von", "An", "Betreff", "Anhänge"], mr))

        rem = plugins.get("remote_access", {})
        if rem.get("total_findings", 0) > 0:
            rr = []
            for r in rem.get("rdp_sessions", [])[:10]:
                rr.append(["RDP", f"<code>{_hesc(r['src_ip'])} &rarr; {_hesc(r['dst_ip'])}</code>", f"mstshash=<code>{_hesc(r['mstshash_user'])}</code>"])
            for v in rem.get("vnc_sessions", [])[:10]:
                rr.append(["VNC", f"<code>{_hesc(v['src_ip'])} &rarr; {_hesc(v['dst_ip'])}</code>", _hesc(v["rfb_version"])])
            for s in rem.get("smb_file_activity", [])[:12]:
                rr.append(["SMB", f"<code>{_hesc(s['src_ip'])} &rarr; {_hesc(s['dst_ip'])}</code>", f"{_hesc(s['action'])}: <code>{_hesc(s['target'])}</code>"])
            blocks.append("<h3>5.20 Remote-Access (RDP/VNC/WinRM) &amp; SMB-Dateiaktivität</h3>" + _html_table(["Typ", "Fluss", "Detail"], rr, raw_html_cols={1, 2}))

        # 20. Traffic-Bursts (Sparkline) & Interactive-Shell-Heuristik
        tp = plugins.get("traffic_patterns", {})
        if tp.get("burst_svg") or tp.get("interactive_shell_suspects"):
            tp_parts = ["<h3>5.21 Traffic-Bursts (Zeitreihe) &amp; Interactive-Shell-Heuristik</h3>"]
            if tp.get("burst_svg"):
                tp_parts.append(f'<div class="diagram-box">{tp["burst_svg"]}</div>')
            if tp.get("interactive_shell_suspects"):
                sh_rows = [[f"<code>#{s['tcp_stream']}</code>", f"<code>{_hesc(s['endpoints'])}</code>", f"{s['small_packets_1_4b']}/{s['total_data_packets']} ({int(s['small_ratio']*100)}%)", f"<code>{_hesc(s['wireshark_filter'])}</code>"] for s in tp["interactive_shell_suspects"][:10]]
                tp_parts.append(_html_table(["Stream", "Endpoints", "1–4B-Pakete", "Wireshark-Filter"], sh_rows, raw_html_cols={0, 1, 3}))
            blocks.append("\n".join(tp_parts))

        # 21. YAML Detection Rules
        re_pl = plugins.get("rule_engine", {})
        if re_pl.get("alerts"):
            alr = [[f"<code>{_hesc(a['rule_id'])}</code>", _html_pill(a["severity"]), _hesc(a["title"]), f"<code>{_hesc(a['matched_value'])}</code>"] for a in re_pl["alerts"][:25]]
            blocks.append("<h3>5.22 YAML-Detection-Rule-Alerts</h3>" + _html_table(["Rule-ID", "Stufe", "Beschreibung", "Treffer"], alr, raw_html_cols={0, 1, 3}))

        # 22. VPN & IKEv1/IKEv2
        vpn = plugins.get("vpn_ike", {})
        if vpn.get("ike_sessions") or vpn.get("wg_handshakes") or vpn.get("openvpn_handshakes") or vpn.get("esp_tunnels"):
            v_parts = ["<h3>5.23 VPN &amp; IPsec/IKEv1/IKEv2, WireGuard &amp; OpenVPN</h3>"]
            if vpn.get("ike_sessions"):
                vr = [
                    [
                        f"<code>{_hesc(s['src_ip'])} &rarr; {_hesc(s['dst_ip'])}</code>",
                        _hesc(s.get("version")),
                        _html_pill("HIGH") + f" {_hesc(s['exchange_type'])}" if "Aggressive" in s.get("exchange_type", "") else _hesc(s.get("exchange_type")),
                        _hesc(", ".join(s.get("vendor_ids") or ["–"])),
                        _hesc(", ".join(s.get("proposals") or ["–"])),
                    ]
                    for s in vpn["ike_sessions"][:15]
                ]
                v_parts.append(_html_table(["Fluss", "Version", "Exchange-Typ", "Vendor-IDs", "Proposals"], vr, raw_html_cols={0, 2}))
            if vpn.get("wg_handshakes") or vpn.get("openvpn_handshakes") or vpn.get("esp_tunnels"):
                v_parts.append(
                    f"<p><strong>Tunnel-Metriken:</strong> WireGuard-Handshakes: {vpn.get('wg_handshakes', 0)} · "
                    f"OpenVPN-Control: {vpn.get('openvpn_handshakes', 0)} · ESP-Tunnel: {len(vpn.get('esp_tunnels', []))}</p>"
                )
            blocks.append("\n".join(v_parts))

        # 23. Enterprise Operations (Syslog, RADIUS, NTP)
        eops = plugins.get("enterprise_ops", {})
        if eops.get("syslog_messages") or eops.get("radius_events") or eops.get("ntp_peers"):
            e_parts = ["<h3>5.24 Enterprise Operations (Syslog, RADIUS &amp; NTP-Peer-Graph)</h3>"]
            if eops.get("syslog_messages"):
                sr = [[f"<code>{_hesc(m['src_ip'])} &rarr; {_hesc(m['dst_ip'])}</code>", f"{_hesc(m['facility'])}.{_hesc(m['severity'])}", f"<code>{_hesc(m['message'][:110])}</code>"] for m in eops["syslog_messages"][:12]]
                e_parts.append(_html_table(["Syslog-Fluss", "Facility.Sev", "Nachricht"], sr, raw_html_cols={0, 2}))
            if eops.get("radius_events"):
                rr = [[f"<code>{_hesc(r['src_ip'])} &rarr; {_hesc(r['dst_ip'])}</code>", _hesc(r["code"]), f"<code>{_hesc(r.get('username') or '–')}</code>", f"<code>{_hesc(r.get('nas_ip') or '–')}</code>"] for r in eops["radius_events"][:12]]
                e_parts.append(_html_table(["RADIUS-Fluss", "Code", "User-Name", "NAS-IP"], rr, raw_html_cols={0, 2, 3}))
            if eops.get("ntp_peers"):
                nr = [[f"<code>{_hesc(n['src_ip'])} &rarr; {_hesc(n['dst_ip'])}</code>", _hesc(n["version"]), _hesc(n["mode"]), _hesc(n["stratum"]), str(n["packets"])] for n in eops["ntp_peers"][:12]]
                e_parts.append(_html_table(["NTP-Peer", "Version", "Modus", "Stratum", "Pakete"], nr, raw_html_cols={0}))
            blocks.append("\n".join(e_parts))

        # 24. CAN-Bus & Custom Binary Protocol Profiler
        hb = plugins.get("hardware_binary", {})
        if hb.get("can_ids") or hb.get("binary_protocols"):
            h_parts = ["<h3>5.25 CAN-Bus (SocketCAN) &amp; Custom Binary Protocol Profiler</h3>"]
            if hb.get("can_ids"):
                cr = [[f"<code>{_hesc(c['can_id'])}</code>", str(c["frame_count"]), str(c["dlc"]), _hesc(", ".join(str(p) for p in c.get("changing_byte_positions", [])) or "statisch"), f"<code>{_hesc(c['sample_hex'])}</code>"] for c in hb["can_ids"][:15]]
                h_parts.append(_html_table(["CAN-ID", "Frames", "DLC", "Dynamische Bytes", "Beispiel (Hex)"], cr, raw_html_cols={0, 4}))
            if hb.get("binary_protocols"):
                br = [
                    [
                        f"<code>{_hesc(b['protocol'])} {_hesc(b['endpoint'])}</code>",
                        str(b["packet_count"]),
                        f"{b['min_len']}–{b['max_len']} B",
                        f"<code>{_hesc(b['magic_prefix_hex'])}</code>",
                        _hesc(b["length_prefix"]["format"] if b.get("length_prefix") else "–"),
                        _hesc(f"const={b['constant_offsets'][:6]} / dyn={b['dynamic_offsets'][:6]}"),
                    ]
                    for b in hb["binary_protocols"][:12]
                ]
                h_parts.append(_html_table(["Endpunkt", "Pakete", "Länge", "Magic-Prefix", "Längenpräfix", "Header-Offsets"], br, raw_html_cols={0, 3}))
            blocks.append("\n".join(h_parts))

        return "\n".join(blocks)

    # ------------------------------------------------------------------
    # Corporate A4 HTML-Renderer
    # ------------------------------------------------------------------
    def render_html(self, data: dict[str, Any]) -> str:
        meta = data.get("metadata", {})
        phases = data.get("phases", {})
        dhcp = data.get("dhcp", {})
        passive = data.get("passive_capture", {})
        probes = data.get("metadata_probe", {})
        rollback = data.get("rollback", {})
        refs = data.get("raw_references", {})
        plugins = passive.get("ctf_plugins", {})

        run_id = str(meta.get("run_id", "unbekannt"))
        date_part = run_id[:8] if len(run_id) >= 8 else "00000000"
        mode = str(meta.get("mode", "wifi-open"))
        prefix = "CTF" if mode == "pcap-offline" else "NET"
        report_code = f"{prefix}-{date_part[:4]}-{date_part[4:8]}-{run_id[9:] or '000000'}"
        is_dry = bool(meta.get("dry_run"))
        overall = str(meta.get("overall_status", "UNKNOWN"))
        profile = str(meta.get("profile", "recon"))

        badge_text = "DRY-RUN" if is_dry else ("PCAP-FORENSIK" if mode == "pcap-offline" else ("ABGESCHLOSSEN" if overall == "OK" else overall))
        badge_bg = "#38bdf8" if (is_dry or mode == "pcap-offline") else ("#10b981" if overall == "OK" else "#f59e0b")
        badge_fg = "#0c4a6e" if (is_dry or mode == "pcap-offline") else ("#064e3b" if overall == "OK" else "#78350f")

        http_p = probes.get("http_probe", {})
        tls_p = probes.get("tls_probe", {})
        dns_p = probes.get("dns_probe", {})
        port_p = probes.get("port_scan", {})
        ctf_active = probes.get("ctf_active", {})
        bm = passive.get("broadcast_multicast", {})

        redacted_tag = " · <strong>ANONYMISIERT (--redact)</strong>" if meta.get("redacted") else ""
        meta_rows = [
            ["Report-ID & Zeitstempel", f"<code>{_hesc(report_code)}</code> · {_hesc(meta.get('started_at'))} bis {_hesc(meta.get('finished_at'))}{redacted_tag}"],
            ["Modus, Profil & Version", f"{_html_pill(mode.upper())} {_html_pill(profile.upper())} &nbsp; dlm-network v{_hesc(__version__)}"],
            ["Ziel / Quelle", f"Interface/Quelle: <code>{_hesc(meta.get('interface'))}</code> &nbsp;|&nbsp; Ziel: <code>{_hesc(meta.get('target_ssid'))}</code> ({_hesc(meta.get('target_bssid'))})"],
            ["Netzwerkbasis", f"IP: <code>{_hesc(dhcp.get('assigned_ip'))}</code> ({_hesc(dhcp.get('subnet_cidr'))}) &nbsp;|&nbsp; GW: <code>{_hesc(_fmt_list(dhcp.get('gateways')))}</code> &nbsp;|&nbsp; DNS: <code>{_hesc(_fmt_list(dhcp.get('dns_servers')))}</code>"],
            ["CTF-Funde & Risk-Score", f"Risk: {_html_pill(data.get('recon_advisor', {}).get('risk_level', 'INFO'))} ({data.get('recon_advisor', {}).get('overall_risk_score', 0)}/100) · Flags: <strong>{plugins.get('flag_scanner', {}).get('count', 0)}</strong> · Creds: <strong>{plugins.get('credentials', {}).get('count', 0)}</strong> · Anomalien: <strong>{plugins.get('anomalies', {}).get('total_anomalies', 0)}</strong>"],
            ["Gesamt- & Rollback-Status", f"{_html_pill(overall)} &nbsp; Rollback: {_html_pill('OK' if rollback.get('success', True) else 'ERROR')}"],
        ]
        eng_meta = meta.get("engagement") or {}
        if eng_meta:
            meta_rows.insert(1, [
                "Einsatzfreigabe",
                f"<code>{_hesc(eng_meta.get('id'))}</code> · {_hesc(eng_meta.get('customer'))} · "
                f"Nachweis: {_hesc(eng_meta.get('authorization_reference'))} · "
                f"gültig bis {_hesc(eng_meta.get('valid_until'))} · "
                f"Netze: <code>{_hesc(', '.join(eng_meta.get('networks') or []) or '–')}</code> · "
                f"SHA-256 <code>{_hesc(str(eng_meta.get('file_sha256'))[:16])}</code>",
            ])
        meta_table_html = '<table class="meta-table"><tbody>' + "".join(f"<tr><td>{_hesc(k)}</td><td>{v}</td></tr>" for k, v in meta_rows) + "</tbody></table>"

        phase_labels = [
            ("phase_1", "Phase 1: Schnittstelle & Modus"),
            ("phase_2", "Phase 2: Anbindung & DHCP-Analyse"),
            ("phase_3", "Phase 3: Passiver Mitschnitt & CTF-Analyzer"),
            ("phase_4", "Phase 4: Portal-, TLS-, DNS-, Port- & Active-Probes"),
            ("phase_5", "Phase 5: Bereinigung & garantierter Rollback"),
        ]
        phase_rows_html = [
            [label, _html_pill(phases[key].get("status", "SKIPPED")), f"{phases[key].get('duration_sec', 0.0):.2f} s", _hesc(phases[key].get("message", "–"))]
            for key, label in phase_labels if key in phases
        ]
        phases_table_html = _html_table(["Phase", "Status", "Dauer", "Ergebnis / Hinweis"], phase_rows_html, raw_html_cols={1, 3}, nowrap_cols={1, 2}) if phase_rows_html else ""

        # DHCP-Optionen (entweder aus Phase 2 oder aus Offline-PCAP)
        pcap_opts = dhcp.get("pcap_analysis", {}).get("options", []) or passive.get("dhcp_in_pcap", {}).get("options", [])
        if pcap_opts:
            dhcp_opts_html = _html_table(
                ["Code", "Bezeichnung", "Fokus", "Wert (inkl. TLV/ASCII-Dekodierung)"],
                [
                    [str(opt.get("code", "")), str(opt.get("name", "")), _html_pill("INFO") if opt.get("is_highlighted") else _html_pill("SKIPPED"), f"<code>{_hesc(opt.get('value'))}</code>"]
                    for opt in pcap_opts
                ],
                raw_html_cols={2, 3},
            )
        else:
            dhcp_opts_html = "<p><em>Keine DHCP-Optionen im Mitschnitt vorhanden.</em></p>"

        # Korreliertes Asset-Inventar & Forensik-Timeline (v4)
        assets = data.get("correlated_assets", [])
        if assets:
            hosts_html = _html_table(
                ["IP / Klasse", "MAC / Hersteller", "OS-Schätzung", "Rollen & Hostnamen", "Ports / Anomalien"],
                [
                    [
                        f'<span class="nowrap"><code>{_hesc(a["ip"])}</code></span><br><small>{_hesc(a.get("ip_class"))}</small>',
                        f"<code>{_hesc(', '.join(a.get('macs') or ['–']))}</code><br><small>{_hesc(a.get('vendor'))}</small>",
                        _hesc(a.get("os_guess")),
                        f"{_hesc(', '.join(a.get('roles') or []))}"
                        + (f"<br><code>{_hesc(', '.join(a['hostnames'][:3]))}</code>" if a.get("hostnames") else ""),
                        f'<span class="nowrap"><code>{_hesc(", ".join(a.get("open_tcp_ports") or a.get("open_udp_ports") or ["–"]))}</code></span>'
                        + (f"<br>{_html_pill('ALERT')} {_hesc('; '.join(a['anomalies'][:2]))}" if a.get("anomalies") else ""),
                    ]
                    for a in assets[:60]
                ],
                raw_html_cols={0, 1, 3, 4},
            )
        elif passive.get("passive_hosts"):
            hosts_html = _html_table(
                ["IP-Adresse", "IP-Klasse", "MAC-Adresse", "OUI / Hersteller", "Quelle"],
                [
                    [f"<code>{_hesc(h.get('ip'))}</code>", _hesc(h.get("ip_class", "–")), f"<code>{_hesc(h.get('mac'))}</code>", _hesc(h.get("vendor")), _hesc(h.get("protocol_source"))]
                    for h in passive.get("passive_hosts", [])[:80]
                ],
                raw_html_cols={0, 2},
                nowrap_cols={0, 2},
            )
        else:
            hosts_html = "<p><em>Keine Hosts passiv identifiziert.</em></p>"

        timeline = data.get("forensic_timeline", [])
        timeline_html = (
            "<h3>Forensik- &amp; Recon-Timeline</h3>"
            + _html_table(
                ["Phase", "Kategorie", "Stufe", "Ereignis"],
                [[_hesc(e["stage"]), _hesc(e["category"]), _html_pill(e["severity"]), _hesc(e["summary"])] for e in timeline[:30]],
                raw_html_cols={2},
                nowrap_cols={0, 2},
            )
            if timeline
            else ""
        )
        passive_hosts = passive.get("passive_hosts", [])

        proto_summary_rows = [
            ["mDNS", str(len(bm.get("mdns", []))), _fmt_list([e.get("ptr") or e.get("query_names") for e in bm.get("mdns", [])[:5]])],
            ["SSDP", str(len(bm.get("ssdp", []))), _fmt_list([e.get("server") or e.get("location") for e in bm.get("ssdp", [])[:5]])],
            ["NBNS / LLMNR", f"{len(bm.get('nbns', []))} / {len(plugins.get('l2_routing', {}).get('llmnr', []))}", _fmt_list([e.get("name") for e in bm.get("nbns", [])[:4]])],
            ["LLDP / CDP / STP", f"{len(bm.get('lldp', []))} / {len(bm.get('cdp', []))} / {len(bm.get('stp', []))}", _fmt_list([e.get("system_name") for e in bm.get("lldp", [])[:4]])],
            ["IPv6 RA", str(len(bm.get("ipv6_ra", []))), _fmt_list([e.get("prefix") or e.get("src_ipv6") for e in bm.get("ipv6_ra", [])[:4]])],
            ["DNS-Queries (passiv)", str(len(passive.get("dns_observations", {}).get("queries", []))), _fmt_list([q.get("query_name") for q in passive.get("dns_observations", {}).get("queries", [])[:5]])],
            ["HTTP-Hosts (ohne SSDP)", str(len(passive.get("http_metadata", {}).get("hosts", []))), _fmt_list(passive.get("http_metadata", {}).get("hosts", [])[:5])],
        ]
        proto_table_html = _html_table(["Protokoll / Kategorie", "Funde", "Beobachtete Details (Auszug)"], proto_summary_rows)

        ctf_plugins_html = self._render_ctf_plugins_html(plugins)
        hw_mr = passive.get("hardware_sensors", {}).get("esp32_marauder", {})
        if hw_mr:
            bc = hw_mr.get("band_counts", {})
            hw_parts = ["<h3>5.26 Externe Hardware-Sensoren (Flipper Zero &amp; ESP32 Marauder)</h3>"]
            hw_summary_rows = [[
                _hesc(hw_mr.get("source", "–")),
                f"{hw_mr.get('ap_count', 0)} (2,4G: {bc.get('2,4 GHz', 0)} / 5G: {bc.get('5 GHz', 0)} / hidden: {hw_mr.get('hidden_ap_count', 0)})",
                f"{hw_mr.get('ble_count', 0)} (benannt: {hw_mr.get('named_ble_count', 0)})",
                str(hw_mr.get("probe_count", 0)),
                str(hw_mr.get("cycles_completed", 0)),
            ]]
            hw_parts.append(_html_table(["Sensor-Quelle", "WLAN-APs", "BLE-Geräte", "Probes", "Zyklen"], hw_summary_rows))
            if hw_mr.get("access_points"):
                arw = [
                    [
                        f"<code>{_hesc(a['bssid'])}</code>",
                        _hesc("<hidden>" if a.get("hidden") else (a.get("ssid") or "<hidden>")),
                        _hesc(f"{a.get('channel') or '–'} ({a['band']})" if a.get("band") else a.get("channel")),
                        _hesc(a.get("rssi")),
                        _hesc(a.get("vendor")),
                    ]
                    for a in hw_mr["access_points"]
                ]
                hw_parts.append(_html_table(["BSSID", "SSID", "Kanal (Band)", "RSSI", "Hersteller"], arw, raw_html_cols={0}))
            if hw_mr.get("ble_devices"):
                brw = [
                    [
                        f"<code>{_hesc(b.get('mac') or '–')}</code>",
                        _hesc(b.get("name") or "–"),
                        _hesc(b.get("rssi")),
                        _hesc(b.get("vendor")),
                    ]
                    for b in hw_mr["ble_devices"]
                ]
                hw_parts.append(_html_table(["BLE-MAC", "Gerätename", "RSSI", "Hersteller / Typ"], brw, raw_html_cols={0}))
            if hw_mr.get("probe_requests"):
                pr_rows = [
                    [
                        f"<code>{_hesc(pr.get('client_mac') or '–')}</code>",
                        _hesc(pr.get("probed_ssid") or "–"),
                        _hesc(pr.get("channel") or "–"),
                        _hesc(pr.get("rssi")),
                        str(pr.get("seen_count", 1)),
                        _hesc(pr.get("vendor") or "–"),
                    ]
                    for pr in hw_mr["probe_requests"]
                ]
                hw_parts.append(_html_table(["Client-MAC", "Angefragte SSID", "Kanal", "RSSI", "Seen", "Hersteller"], pr_rows, raw_html_cols={0}))
            if hw_mr.get("probe_clients"):
                pc_rows = [
                    [
                        f"<code>{_hesc(pc.get('client_mac') or '–')}</code>",
                        _hesc(f"{pc.get('channel') or '–'} ({pc.get('band') or '–'})"),
                        _hesc(pc.get("rssi")),
                        _hesc(", ".join(pc.get("requested_ssids") or []) or "<broadcast>"),
                        str(pc.get("seen_count", 1)),
                    ]
                    for pc in hw_mr["probe_clients"]
                ]
                hw_parts.append(_html_table(["Probe-Client-MAC", "Kanal (Band)", "RSSI", "SSIDs", "Seen"], pc_rows, raw_html_cols={0}))
            if hw_mr.get("flipper_assets"):
                frw = [[_hesc(fa.get("file")), _hesc(fa.get("filetype")), _hesc(fa.get("frequency") or fa.get("device type") or "–"), _hesc(fa.get("protocol") or fa.get("uid") or "–")] for fa in hw_mr["flipper_assets"][:15]]
                hw_parts.append(_html_table(["Flipper-Datei", "Typ", "Frequenz / Device", "Protokoll / UID"], frw))
            ctf_plugins_html += "\n" + "\n".join(hw_parts)

        tpost = data.get("tshark_postprocess", {})
        if tpost and tpost.get("enabled"):
            tp_parts = ["<h3>5.27 TShark Deep Post-Processing &amp; Expert Warnings (B5)</h3>"]
            tp_kpi = [[
                f"IP: {tpost.get('ip_conversations', 0)} · TCP: {tpost.get('tcp_conversations', 0)} · UDP: {tpost.get('udp_conversations', 0)}",
                str(tpost.get("unique_tls_snis", 0)),
                str(tpost.get("expert_warning_lines", 0)),
                f"<code>{_hesc(tpost.get('output_dir', '–'))}</code>",
            ]]
            tp_parts.append(_html_table(["Conversations", "TLS-SNIs", "Expert-Warnungen", "Export-Ordner"], tp_kpi, raw_html_cols={3}))
            if tpost.get("top_protocols"):
                pr_rows = [
                    [f"<code>{_hesc(p['protocol'])}</code>", str(p["frames"]), str(p["bytes"])]
                    for p in tpost["top_protocols"][:12]
                ]
                tp_parts.append(_html_table(["Protokoll", "Frames", "Bytes"], pr_rows, raw_html_cols={0}))
            if tpost.get("tls_snis_sample"):
                sni_txt = ", ".join(f"<code>{_hesc(s)}</code>" for s in tpost["tls_snis_sample"][:20])
                tp_parts.append(f"<p><strong>TLS-SNIs (Auszug):</strong> {sni_txt}</p>")
            if tpost.get("top_dns_queries"):
                dq_txt = ", ".join(f"<code>{_hesc(q)}</code>" for q in tpost["top_dns_queries"][:15])
                tp_parts.append(f"<p><strong>Top DNS-Abfragen:</strong> {dq_txt}</p>")
            if tpost.get("observed_synack_services"):
                sa_txt = ", ".join(f"<code>{_hesc(svc)}</code>" for svc in tpost["observed_synack_services"][:20])
                tp_parts.append(f"<p><strong>SYN-ACK-bestätigte Dienste im PCAP:</strong> {sa_txt}</p>")
            if tpost.get("top_expert_warnings"):
                ew_rows = [[f"<code>{_hesc(w)}</code>"] for w in tpost["top_expert_warnings"][:12]]
                tp_parts.append(_html_table(["Top Expert-Warnings (tshark -z expert,warn)"], ew_rows, raw_html_cols={0}))
            ctf_plugins_html += "\n" + "\n".join(tp_parts)

        rf_corr = data.get("rf_lan_correlation", {})
        if rf_corr and rf_corr.get("physical_ap_count", 0) > 0:
            rc_parts = ["<h3>5.28 Cross-Layer RF &harr; LAN Korrelation &amp; Physische AP-Cluster</h3>"]
            rc_kpi = [[
                str(rf_corr.get("physical_ap_count", 0)),
                str(rf_corr.get("total_bssids", 0)),
                str(len(rf_corr.get("exact_mac_matches", []))),
                str(len(rf_corr.get("oui_overlaps", []))),
            ]]
            rc_parts.append(_html_table(["Physische APs", "BSSIDs gesamt", "Exakte MAC-Treffer", "OUI-Überschneidungen"], rc_kpi))
            if rf_corr.get("ap_clusters"):
                ac_rows = [
                    [
                        f"<code>{_hesc(c['base_mac'])}</code>",
                        _hesc(c.get("vendor") or "–"),
                        f"{c['bssid_count']} ({c.get('hidden_bssids', 0)} hidden)",
                        _hesc(", ".join(c.get("bands") or []) or "–"),
                        _hesc(", ".join(c.get("ssids") or []) or "<nur hidden>"),
                        _hesc(c.get("best_rssi")),
                    ]
                    for c in rf_corr["ap_clusters"][:25]
                ]
                rc_parts.append(_html_table(["Radio-Basis-MAC", "Hersteller", "BSSIDs", "Bänder", "SSIDs", "Best RSSI"], ac_rows, raw_html_cols={0}))
            if rf_corr.get("exact_mac_matches"):
                em_rows = [
                    [f"<code>{_hesc(m['mac'])}</code>", _hesc(m["rf_source"]), f"<code>{_hesc(m['lan_ip'])}</code>", _hesc(m.get("detail") or "–")]
                    for m in rf_corr["exact_mac_matches"][:20]
                ]
                rc_parts.append(_html_table(["MAC", "RF-Quelle", "LAN-/IPv6-Adresse", "Detail"], em_rows, raw_html_cols={0, 2}))
            ctf_plugins_html += "\n" + "\n".join(rc_parts)

        cont = meta.get("continuation", {})
        if cont.get("continued"):
            dl = cont.get("latest_delta", {})
            ct_parts = ["<h3>5.29 Lauf-Fortsetzung &amp; Session-Delta (C7)</h3>"]
            sess_rows = [
                [
                    str(idx),
                    f"<code>{_hesc(s.get('run_id'))}</code>",
                    _hesc(s.get("mode") or "–"),
                    f"{s.get('packets', 0)} Pkts / {s.get('hosts', 0)} Hosts",
                    f"{s.get('aps', 0)} APs / {s.get('ble', 0)} BLE / {s.get('probes', 0)} Probes",
                    str(s.get("open_ports", 0)),
                ]
                for idx, s in enumerate(cont.get("sessions", []), start=1)
            ]
            ct_parts.append(_html_table(["#", "Run-ID", "Modus", "LAN / PCAP", "RF / BLE", "Offene Ports"], sess_rows, raw_html_cols={1}))
            ct_parts.append(
                f"<p><strong>Letztes Session-Delta:</strong> +{_hesc(dl.get('packet_delta', 0))} Pakete · "
                f"+{_hesc(dl.get('new_hosts_count', 0))} Hosts · +{_hesc(dl.get('new_aps_count', 0))} APs · "
                f"+{_hesc(dl.get('new_ble_count', 0))} BLE · +{_hesc(dl.get('new_probes_count', 0))} Probes · "
                f"+{_hesc(dl.get('new_open_ports_count', 0))} Ports</p>"
            )
            ctf_plugins_html += "\n" + "\n".join(ct_parts)

        rf_spec = data.get("rf_spectrum", {})
        if rf_spec and rf_spec.get("bands"):
            rs_rows = [
                [
                    _hesc(b["label"]),
                    f"<code>{_hesc(b['freq_range'])}</code>",
                    _hesc(b["hardware"]),
                    _html_pill("OK" if b["status"] in ("AKTIV_ERFASST", "IMPORTIERT") else "INFO"),
                    _hesc(b["detail"]),
                ]
                for b in rf_spec["bands"]
            ]
            ctf_plugins_html += (
                f"\n<h3>5.30 Multi-Band RF-Spektrum-Matrix ({rf_spec.get('active_bands', 0)}/{rf_spec.get('total_bands', 12)} Bänder mit Funden)</h3>\n"
                + _html_table(["Band / Technologie", "Frequenzbereich", "Hardware", "Status", "Ergebnis"], rs_rows, raw_html_cols={1, 3})
            )

        wids_mitm = data.get("wids_mitm_detection", {})
        if wids_mitm:
            wm_rows: list[list[str]] = []
            for cand in wids_mitm.get("evil_twin_candidates", []):
                wm_rows.append([
                    "Evil-Twin-Kandidat",
                    f"<code>{_hesc(cand.get('ssid'))}</code> ({cand.get('bssid_count', 0)} BSSIDs)",
                    _html_pill("FAIL" if cand.get("severity") == "HIGH" else "WARN"),
                    _hesc("; ".join(cand.get("reasons", []))),
                ])
            for dev in wids_mitm.get("baseline_ap_deviations", []):
                wm_rows.append([
                    "Rogue-AP (Baseline)",
                    f"<code>{_hesc(dev.get('bssid'))}</code>",
                    _html_pill("FAIL"),
                    _hesc(dev.get("detail")),
                ])
            for arp in wids_mitm.get("arp_spoofing_alerts", []):
                wm_rows.append([
                    "ARP-Spoofing-Konflikt",
                    f"<code>{_hesc(arp.get('ip'))}</code>",
                    _html_pill("FAIL"),
                    _hesc(arp.get("detail")),
                ])
            for gw in wids_mitm.get("gateway_anomalies", []):
                wm_rows.append([
                    "Gateway-/DHCP-Anomalie",
                    f"<code>{_hesc(gw.get('gateway_ip') or gw.get('kind'))}</code>",
                    _html_pill("FAIL" if gw.get("severity") == "HIGH" else "WARN"),
                    _hesc(gw.get("detail")),
                ])
            for tc in wids_mitm.get("tls_cert_changes", []):
                wm_rows.append([
                    "TLS-Zertifikatswechsel",
                    f"<code>{_hesc(tc.get('host'))}:{_hesc(tc.get('port'))}</code>",
                    _html_pill("FAIL"),
                    _hesc(tc.get("detail")),
                ])
            for dup in wids_mitm.get("tls_duplicate_certs", []):
                wm_rows.append([
                    "TLS-Duplikat-Zertifikat",
                    f"{len(dup.get('endpoints', []))} Endpunkte",
                    _html_pill("WARN"),
                    _hesc(dup.get("detail")),
                ])
            if wids_mitm.get("ipv6_rogue_ra_alert"):
                wm_rows.append([
                    "IPv6 Rogue-RA",
                    "L2-Segment",
                    _html_pill("FAIL"),
                    _hesc(f"{wids_mitm.get('ipv6_ra_senders', 0)} unterschiedliche RA-Absender beobachtet"),
                ])
            if not wm_rows:
                wm_rows.append([
                    "Status",
                    f"{wids_mitm.get('observed_ap_count', 0)} AP(s) geprüft",
                    _html_pill("OK"),
                    "Keine Evil-Twin-, Rogue-AP- oder passiven MITM-Indikatoren erkannt.",
                ])
            ctf_plugins_html += (
                f"\n<h3>5.31 Defensive WIDS: Evil-Twin-, Rogue-AP- &amp; MITM-Indikatoren ({wids_mitm.get('total_alerts', 0)} Hinweis(e))</h3>\n"
                + _html_table(["Kategorie", "Ziel / Objekt", "Status", "Evidenz / Detail"], wm_rows, raw_html_cols={1, 2})
            )

        if hw_mr and (
            hw_mr.get("firmware_info")
            or hw_mr.get("pwnagotchi_alerts")
            or hw_mr.get("pineapple_alerts")
            or hw_mr.get("multissid_alerts")
            or hw_mr.get("tracker_airtags")
            or hw_mr.get("tracker_flippers")
            or hw_mr.get("tracker_flock")
            or hw_mr.get("esp_nodes")
        ):
            ext_rows: list[list[str]] = []
            if hw_mr.get("firmware_info"):
                ext_rows.append(["Firmware / Hardware-Info", _html_pill("INFO"), _hesc(hw_mr["firmware_info"])])
            for lbl, key, ptype in [
                ("Wi-Fi Pineapple (`sniffpinescan`)", "pineapple_alerts", "FAIL"),
                ("Pwnagotchi (`sniffpwn`)", "pwnagotchi_alerts", "WARN"),
                ("Multi-SSID-Anomalien (`sniffmultissid`)", "multissid_alerts", "WARN"),
                ("Deauth/Disassoc (`sniffdeauth`)", "deauth_alerts", "FAIL"),
                ("BLE Skimmer (`sniffskim`)", "skimmer_alerts", "WARN"),
                ("ESP/IoT-Knoten (`sniffesp`)", "esp_nodes", "INFO"),
                ("Apple AirTag / FindMy", "tracker_airtags", "INFO"),
                ("Flipper Zero BLE-Beacons", "tracker_flippers", "INFO"),
                ("Flock Safety / ALPR BLE", "tracker_flock", "INFO"),
            ]:
                items = hw_mr.get(key) or []
                if items:
                    ext_rows.append([lbl, _html_pill(ptype), _hesc(f"{len(items)} Fund(e) — Beispiel: {items[0].get('raw', '')[:110]}")])
            ctf_plugins_html += (
                "\n<h3>5.32 ESP32-C5 Extended WIDS, Tracker- &amp; Firmware-Telemetrie</h3>\n"
                + _html_table(["Sensor / Kategorie", "Status", "Ergebnis"], ext_rows, raw_html_cols={1})
            )

        fval = data.get("finding_validation", {})
        if fval and fval.get("results"):
            cv = fval.get("counts_by_verdict", {})
            v_pill = {
                "CONFIRMED": "FAIL",
                "LIKELY_FALSE_POSITIVE": "OK",
                "NEEDS_MANUAL_REVIEW": "WARN",
                "BENIGN_CONTEXT": "INFO",
            }
            fv_rows = [
                [
                    _html_pill(v_pill.get(r["verdict"], "INFO")),
                    f"{r['confidence_pct']}%",
                    f"<code>{_hesc(r['finding_id'])}</code><br/><small>{_hesc(r['target'])}</small>",
                    _hesc(r["rationale"]),
                    f"<code>{_hesc(r['verification_cmd'][:110])}</code>",
                ]
                for r in fval["results"]
            ]
            ctf_plugins_html += (
                f"\n<h3>5.33 Automatische Finding-Investigation &amp; Evidenz-Validierung "
                f"(Bereinigtes Risiko: {_hesc(fval.get('adjusted_risk_level'))} {_hesc(fval.get('adjusted_risk_score'))}/100 · "
                f"CONF={cv.get('CONFIRMED', 0)} · FP={cv.get('LIKELY_FALSE_POSITIVE', 0)} · "
                f"REVIEW={cv.get('NEEDS_MANUAL_REVIEW', 0)})</h3>\n"
                + _html_table(["Urteil", "Konf.", "Finding / Ziel", "Begründung", "Verifizierung (Read-Only)"], fv_rows, raw_html_cols={0, 2, 4})
            )

        sruns = data.get("suite_runs", {})
        if sruns and sruns.get("enabled"):
            sr_suri = sruns.get("suricata") or {}
            sr_zeek = sruns.get("zeek") or {}
            sr_rows = [
                [
                    "<code>suricata</code>",
                    _html_pill("OK" if sr_suri.get("status") == "OK" else ("WARN" if sr_suri.get("status") == "ERROR" else "INFO")),
                    _hesc(
                        f"Events={sr_suri.get('events_total', 0)} · Alerts={sr_suri.get('alerts', 0)}"
                        + (
                            f" (Offload-Noise={sr_suri.get('alerts_offload_noise', 0)})"
                            if sr_suri.get("alerts_offload_noise")
                            else ""
                        )
                        + f" · DNS={sr_suri.get('dns', 0)} · TLS={sr_suri.get('tls', 0)} · HTTP={sr_suri.get('http', 0)}"
                    ),
                    f"<code>{_hesc(sr_suri.get('eve_path') or sr_suri.get('error') or '–')}</code>",
                ],
                [
                    "<code>zeek</code>",
                    _html_pill("OK" if sr_zeek.get("status") == "OK" else ("WARN" if sr_zeek.get("status") == "ERROR" else "INFO")),
                    _hesc(f"Logdateien={sr_zeek.get('log_files', 0)} · Hosts={sr_zeek.get('conn', 0)} · DNS={sr_zeek.get('dns', 0)} · SSL={sr_zeek.get('ssl', 0)} · HTTP={sr_zeek.get('http', 0)}"),
                    f"<code>{_hesc(sr_zeek.get('dir') or sr_zeek.get('error') or '–')}</code>",
                ],
                [
                    "Verfügbare Suite",
                    _html_pill("OK"),
                    _hesc(", ".join(sruns.get("tools_installed") or [])),
                    "<code>exports/suite/{open_wireshark,open_zui,open_networkminer,open_cyberchef}.sh</code>",
                ],
            ]
            ctf_plugins_html += (
                "\n<h3>5.34 Autonome Suite-Ausführung (Suricata IDS, Zeek Logs, Zui, NetworkMiner, CyberChef)</h3>\n"
                + _html_table(["Engine", "Status", "Ergebnis", "Pfad / Launcher"], sr_rows, raw_html_cols={0, 1, 3})
            )

        # Phase 4 Probes (nur falls ausgeführt)
        probes_blocks: list[str] = []
        if http_p:
            chain_html = " &rarr; ".join(f"<code>{_hesc(u)}</code>" for u in http_p.get("redirect_chain", [])) or "–"
            http_rows = [
                ["Geprüfter Endpunkt", f"<code>{_hesc(http_p.get('request_url'))}</code> (DHCP-DNS: <code>{_hesc(http_p.get('resolved_via_dhcp_dns'))}</code>)"],
                ["HTTP-Status / Ziel", f"<code>{_hesc(http_p.get('status_line') or http_p.get('http_status_code'))}</code> ({_hesc(http_p.get('remote_ip'))}:{_hesc(http_p.get('remote_port'))})"],
                ["Captive Portal", _html_pill("WARN" if http_p.get("captive_portal_detected") else "OK") + f" &nbsp; {_hesc(_fmt_list(http_p.get('detection_reasons'), sep='; '))}"],
                ["Redirect-Kette", chain_html],
            ]
            if http_p.get("rfc8908_api"):
                http_rows.append(["RFC 8908 API (JSON)", f"<code>{_hesc(json.dumps(http_p['rfc8908_api'], ensure_ascii=False))}</code>"])
            probes_blocks.append("<h3>6.1 HTTP-Connectivity-Check &amp; Captive Portal</h3>" + _html_table(["Merkmal", "Ergebnis"], http_rows, raw_html_cols={1}, nowrap_cols={0}))

        if tls_p.get("inspected"):
            tls_rows = [
                ["Ziel / Protokoll", f"<code>{_hesc(tls_p.get('host'))}:{_hesc(tls_p.get('port'))}</code> · <code>{_hesc(tls_p.get('tls_protocol'))}</code> / <code>{_hesc(tls_p.get('tls_cipher'))}</code>"],
                ["CN & Issuer", f"CN: <code>{_hesc(tls_p.get('common_name'))}</code> &nbsp;|&nbsp; Issuer: <code>{_hesc(tls_p.get('issuer'))}</code>"],
                ["SANs", _hesc(_fmt_list(tls_p.get("sans")))],
                ["SHA-256-Fingerprint", f"<code>{_hesc(tls_p.get('sha256_fingerprint'))}</code>"],
            ]
            probes_blocks.append("<h3>6.2 TLS-Zertifikatsdetails</h3>" + _html_table(["TLS-Feld", "Wert"], tls_rows, raw_html_cols={1}))

        ps_hosts = port_p.get("hosts", [])
        if port_p.get("enabled") and ps_hosts:
            ps_rows = []
            for h in ps_hosts:
                open_p = h.get("open_ports", [])
                open_html = ", ".join(f"<code>{p['port']}/tcp</code> ({_hesc(p.get('service'))}, {p.get('latency_ms', '?')} ms)" for p in open_p) if open_p else "<em>keine offenen Ports</em>"
                ps_rows.append([f"<code>{_hesc(h.get('ip'))}</code>", _hesc(_fmt_list(h.get("roles"))), open_html, f"{h.get('closed_count', 0)} geschl. / {h.get('filtered_count', 0)} gefilt."])
            probes_blocks.append("<h3>6.3 Paralleler TCP-Port-Check</h3>" + _html_table(["Ziel-IP", "Rolle", "Offene TCP-Ports", "Übrige"], ps_rows, raw_html_cols={0, 2}, nowrap_cols={0, 3}))

        if ctf_active:
            banners = ctf_active.get("banners", [])
            if banners:
                brows = [[f"<code>{_hesc(b.get('ip'))}:{b.get('port')}</code>", _hesc(b.get("service")), f"<code>{_hesc(b.get('banner') or b.get('error'))}</code>"] for b in banners]
                probes_blocks.append("<h3>6.4 Active Recon: Service-Banner</h3>" + _html_table(["Ziel", "Dienst", "Banner / Antwort"], brows, raw_html_cols={0, 2}))
            udps = ctf_active.get("udp_probes", [])
            if udps:
                urows = [[f"<code>{_hesc(u.get('ip'))}:{u.get('port')}/udp</code>", _hesc(u.get("service")), _hesc(u.get("detail"))] for u in udps]
                probes_blocks.append("<h3>6.5 Active Recon: UDP-Probes</h3>" + _html_table(["Ziel", "Dienst", "Antwort"], urows, raw_html_cols={0}))
            tr = ctf_active.get("traceroute", {})
            if tr.get("executed") and tr.get("hops"):
                trows = [[str(hp["hop"]), f"<code>{_hesc(hp['host'])}</code>", f"{hp['rtt_ms']} ms"] for hp in tr["hops"]]
                probes_blocks.append(f"<h3>6.6 Pfadanalyse (Traceroute [{_hesc(tr.get('method', 'UDP'))}] &rarr; {_hesc(tr.get('target'))})</h3>" + _html_table(["Hop", "Host", "RTT"], trows, raw_html_cols={1}))
            http_tri = ctf_active.get("http_triage", [])
            if http_tri:
                htr = [
                    [
                        f"<code>{_hesc(t['url'])}</code>",
                        str(t.get("status") or "–"),
                        _hesc(t.get("server") or t.get("powered_by") or "–"),
                        _hesc(t.get("title") or "–"),
                        (
                            f"MMH3={_hesc(t.get('favicon_mmh3'))} | OPTIONS={_hesc(t.get('allowed_methods') or '–')} "
                            f"| WK={len(t.get('well_known', []))} | Paths={len(t.get('discovered_paths', []))}"
                        ),
                    ]
                    for t in http_tri
                ]
                probes_blocks.append("<h3>6.7 HTTP-Service-Triage</h3>" + _html_table(["URL", "Status", "Server", "Titel", "Favicon / Methoden / .well-known / Pfade"], htr, raw_html_cols={0}))
                all_dp = [
                    [f"<code>{_hesc(t['url'].rstrip('/') + dp['path'])}</code>", str(dp["status"]), _hesc(dp.get("content_type") or "–"), _hesc(dp.get("location") or "–")]
                    for t in http_tri
                    for dp in (t.get("discovered_paths") or [])[:15]
                ]
                if all_dp:
                    probes_blocks.append("<h3>6.7b Entdeckte HTTP-Status-/API-Endpunkte</h3>" + _html_table(["Endpunkt", "Status", "Content-Type", "Redirect"], all_dp, raw_html_cols={0}))
            if ctf_active.get("reverse_dns"):
                rdr = [[f"<code>{_hesc(r['ip'])}</code>", f"<code>{_hesc(r['ptr'])}</code>"] for r in ctf_active["reverse_dns"][:40]]
                probes_blocks.append("<h3>6.7c Reverse-DNS-Auflösung (PTR-Sweep)</h3>" + _html_table(["IP-Adresse", "PTR-Hostname"], rdr, raw_html_cols={0, 1}))
            egress = ctf_active.get("egress_matrix", [])
            if egress:
                erw = [[f"<code>{_hesc(e['target'])}:{e['port']}/{e['protocol']}</code>", _html_pill("OK" if e["reachable"] else "NEIN"), _hesc(e.get("detail"))] for e in egress]
                probes_blocks.append("<h3>6.8 Egress-Filtering-Matrix</h3>" + _html_table(["Ziel-Port", "Erreichbar", "Detail"], erw, raw_html_cols={0, 1}))
            iso = ctf_active.get("client_isolation", {})
            mtu = ctf_active.get("path_mtu", {})
            if iso.get("tested") or mtu.get("executed"):
                probes_blocks.append(
                    f"<p><strong>Client-Isolation:</strong> <code>{_hesc(iso.get('status', '–'))}</code> &nbsp;|&nbsp; "
                    f"<strong>Path-MTU:</strong> <code>{_hesc(mtu.get('path_mtu') or mtu.get('note') or '–')}</code></p>"
                )

            if ctf_active.get("service_fingerprints"):
                sfr = [[f"<code>{_hesc(s['ip'])}:{s['port']}</code>", _hesc(s["detected_protocol"]), f"<code>{_hesc(s.get('version') or '–')}</code>"] for s in ctf_active["service_fingerprints"][:20]]
                probes_blocks.append("<h3>6.9 Port-unabhängige Service-Fingerprints (Mini--sV)</h3>" + _html_table(["Ziel", "Protokoll", "Version / Banner"], sfr, raw_html_cols={0, 2}))
            if ctf_active.get("tls_audits"):
                tar = [[f"<code>{_hesc(t['ip'])}:{t['port']}</code>", _hesc(t.get("starttls") or "TLS"), _hesc(", ".join(t.get("supported_versions", []))), _hesc(t.get("alpn"))] for t in ctf_active["tls_audits"][:15]]
                probes_blocks.append("<h3>6.10 TLS- &amp; STARTTLS-Krypto-Audit</h3>" + _html_table(["Ziel", "Typ", "TLS-Versionen", "ALPN"], tar, raw_html_cols={0}))
            if ctf_active.get("snmpv3_discovery"):
                s3r = [[f"<code>{_hesc(s['ip'])}:{s['port']}</code>", _hesc(s.get("vendor")), f"<code>{_hesc(s.get('engine_id_hex'))}</code>", f"Boots={s.get('engine_boots', 0)} · Uptime={s.get('engine_time_sec', 0)} s"] for s in ctf_active["snmpv3_discovery"][:12]]
                probes_blocks.append("<h3>6.11 SNMPv3 EngineID Discovery (RFC 3414)</h3>" + _html_table(["Ziel", "Hersteller (PEN)", "EngineID (Hex)", "Boots &amp; EngineTime"], s3r, raw_html_cols={0, 2}))
            if ctf_active.get("netbios_status"):
                nbr = [[f"<code>{_hesc(n['ip'])}</code>", f"<code>{_hesc(n.get('hostname') or '–')}</code>", _hesc(n.get("workgroup") or "–"), f"<code>{_hesc(n.get('mac') or '–')}</code>"] for n in ctf_active["netbios_status"][:12]]
                probes_blocks.append("<h3>6.12 NetBIOS Node Status (NBSTAT 137/udp)</h3>" + _html_table(["Ziel-IP", "Hostname", "Workgroup / Domain", "MAC"], nbr, raw_html_cols={0, 1, 3}))
            if ctf_active.get("active_mdns"):
                mdr = [[f"<code>{_hesc(m['ip'])}</code>", f"<code>{_hesc(m['service'])}</code>"] for m in ctf_active["active_mdns"][:15]]
                probes_blocks.append("<h3>6.13 Aktiver mDNS-Service-Browse (DNS-SD)</h3>" + _html_table(["Antwortende IP", "Angekündigter Dienst"], mdr, raw_html_cols={0, 1}))
            inferred_roles = data.get("inferred_host_roles", [])
            if inferred_roles:
                irr = [
                    [
                        f"<code>{_hesc(r['ip'])}</code>",
                        _hesc(", ".join(r.get("roles") or [])),
                        _hesc(r.get("ptr") or "–"),
                        _hesc(", ".join(str(p) for p in (r.get("open_ports") or [])[:10]) or "–"),
                        _hesc(r.get("evidence") or "–"),
                    ]
                    for r in inferred_roles[:30]
                ]
                probes_blocks.append("<h3>6.14 Peak-Recon: Inferierte Host-Rollen &amp; Infrastruktur-Profil</h3>" + _html_table(["IP-Adresse", "Rollen", "PTR", "Offene Ports", "Evidenz / Tech-Stack"], irr, raw_html_cols={0}))
            ssh_aud = ctf_active.get("ssh_audits", [])
            tls_pos = ctf_active.get("tls_postures", [])
            if ssh_aud or tls_pos:
                sec_rows = []
                for sa in ssh_aud[:15]:
                    sec_rows.append([
                        f"<code>{_hesc(sa['ip'])}:{sa['port']}</code>",
                        "SSH",
                        _hesc(sa.get("banner") or "–"),
                        _hesc(", ".join(sa.get("weak_algorithms") or []) or "keine schwachen Algorithmen"),
                    ])
                for tp in tls_pos[:15]:
                    sec_rows.append([
                        f"<code>{_hesc(tp['ip'])}:{tp['port']}</code>",
                        "TLS-Cert",
                        f"SelfSigned={tp.get('self_signed')} · {tp.get('key_bits') or '?'} bit · Restlaufzeit={tp.get('days_remaining')} d",
                        _hesc(tp.get("issuer") or "–"),
                    ])
                probes_blocks.append("<h3>6.15 SSH-Algorithmus- &amp; TLS-Zertifikats-Posture-Audit</h3>" + _html_table(["Ziel", "Typ", "Details", "Befund / Issuer"], sec_rows, raw_html_cols={0}))
            pdns = ctf_active.get("peak_dns_intel", {})
            if pdns and (pdns.get("resolver_fingerprints") or pdns.get("dot_853_open") or pdns.get("records") or pdns.get("srv_records")):
                pd_rows = []
                for fp in pdns.get("resolver_fingerprints", []):
                    pd_rows.append([f"<code>{_hesc(fp.get('resolver'))}</code>", "CH TXT", _hesc(str({k: v for k, v in fp.items() if k != 'resolver'}))])
                for dot_ip in pdns.get("dot_853_open", []):
                    pd_rows.append([f"<code>{_hesc(dot_ip)}:853</code>", "DoT", "DNS-over-TLS erreichbar"])
                for dom, dmap in (pdns.get("records") or {}).items():
                    for rtype, vals in dmap.items():
                        pd_rows.append([f"<code>{_hesc(dom)}</code>", rtype, _hesc("; ".join(vals[:4]))])
                for sr in (pdns.get("srv_records") or [])[:12]:
                    pd_rows.append([f"<code>{_hesc(sr['service'])}</code>", "SRV", _hesc("; ".join(sr.get("answers", [])[:3]))])
                probes_blocks.append("<h3>6.16 Peak-Recon: Erweitertes DNS-Intel (TXT/CAA/SOA/NS/MX/SRV/DoT)</h3>" + _html_table(["Ziel / Domain", "Typ", "Werte"], pd_rows, raw_html_cols={0}))
            pb_data = data.get("purple_blue_intel", {})
            if pb_data:
                pm_rows = [
                    [
                        _hesc(m["control"]),
                        _html_pill("OK" if m["status"] == "PASS" else ("WARN" if m["status"] in ("PARTIAL", "FAIL") else "INFO")),
                        _hesc(m["evidence"]),
                        f"<code>{_hesc(m['attack_ref'])}</code>",
                    ]
                    for m in pb_data.get("purple_matrix", [])
                ]
                if pm_rows:
                    probes_blocks.append(
                        f"<h3>6.17 Purple-Team Kontrollmatrix &amp; MITRE ATT&amp;CK (B6 · IOCs={pb_data.get('ioc_count', 0)}, STIX={pb_data.get('stix_indicator_count', 0)})</h3>"
                        + _html_table(["Sicherheitskontrolle", "Status", "Evidenz", "ATT&amp;CK"], pm_rows, raw_html_cols={1, 3})
                    )
                atk_rows = [
                    [f"<code>{_hesc(a['technique_id'])}</code>", _hesc(a["tactic"]), _hesc(a["technique"]), _hesc(a["severity"]), _hesc(a["target"])]
                    for a in pb_data.get("attack_mapping", [])
                ]
                if atk_rows:
                    probes_blocks.append(_html_table(["ID", "Taktik", "Technik", "Stufe", "Ziel"], atk_rows, raw_html_cols={0}))

        probes_html = "\n".join(probes_blocks) if probes_blocks else "<p><em>Keine aktiven Phase-4-Probes ausgeführt (Offline-PCAP oder Profil 'passive').</em></p>"

        ref_rows = [[k, f"<code>{_hesc(v)}</code>"] for k, v in sorted(refs.items()) if v]
        refs_html = _html_table(["Artefakt", "Dateipfad"], ref_rows, raw_html_cols={1}) if ref_rows else ""

        advisor = data.get("recon_advisor", {})
        adv_findings = advisor.get("findings", [])
        advisor_html = ""
        if adv_findings:
            adv_rows = [
                [
                    _html_pill(f["severity"]),
                    _hesc(f["category"]),
                    f"<code>{_hesc(f['target'])}</code>",
                    f"<strong>{_hesc(f['title'])}</strong><br><small>{_hesc(f['evidence'])}</small>",
                    _hesc(f["recommendation"]),
                ]
                for f in adv_findings[:20]
            ]
            advisor_html = (
                f"<h3>Recon-Advisor &amp; Priorisierte Funde "
                f"(Risk-Score: {advisor.get('overall_risk_score', 0)}/100 &middot; {_html_pill(advisor.get('risk_level', 'INFO'))})</h3>"
                + _html_table(["Stufe", "Kategorie", "Ziel", "Befund & Evidenz", "Empfehlung"], adv_rows, raw_html_cols={0, 2, 3}, nowrap_cols={0})
            )

        orch = data.get("orchestration", {})
        orch_steps = orch.get("decision_trace", [])
        orch_html = ""
        if orch_steps:
            orch_rows = [
                [
                    f"<code>{_hesc(s['branch_id'])}</code>",
                    s["stage"],
                    _html_pill(s.get("status", "EXECUTED")),
                    f"<strong>{_hesc(s['decision'])}</strong><br><small>{_hesc(s['reason'])}</small>",
                    s.get("detail") or "–",
                ]
                for s in orch_steps[:25]
            ]
            orch_html = (
                f"<h3>Adaptive Orchestrierung &amp; Entscheidungs-Trace "
                f"(Prim&auml;rzweig: <code>{_hesc(orch.get('primary_branch'))}</code> &middot; {orch.get('total_duration_sec', 0):.2f} s)</h3>"
                + _html_table(["Zweig", "Phase", "Status", "Entscheidung & Begründung", "Detail"], orch_rows, raw_html_cols={0, 2, 3}, nowrap_cols={0, 2})
            )

        svg_diagram = build_dynamic_topology_svg(data, assets) if assets else _build_topology_svg(data)
        report_title = "CTF-PCAP-FORENSIK- &amp; NETZWERKBERICHT" if mode == "pcap-offline" else "NETZWERK-, WLAN- &amp; CTF-DIAGNOSEBERICHT"
        # Executive KPI ribbon & Risk Gauge (Next-Level Layout innerhalb des Corporate-A4-Standards)
        _fv = data.get("finding_validation") or {}
        _adv = data.get("recon_advisor") or {}
        _adj_score = int(_fv.get("adjusted_risk_score") if _fv.get("adjusted_risk_score") is not None else _extract_risk_score(_adv))
        _adj_level = str(_fv.get("adjusted_risk_level") or _adv.get("risk_level") or "INFO")
        _pkt_total = _extract_packet_count(passive)
        _gauge_pos = max(2, min(98, _adj_score))
        _mr_kpi = (passive.get("hardware_sensors") or {}).get("esp32_marauder") or {}
        _open_ports_kpi = sum(len(h.get("open_ports") or []) for h in ((data.get("metadata_probe") or {}).get("port_scan") or {}).get("hosts") or [])
        _sv_kpi = data.get("run_self_validation") or {}
        _sha_label = f"{_sv_kpi.get('manifest_verified', 0)} OK" if _sv_kpi.get("manifest_present") else "n/a"
        _kpi_ribbon_html = f"""
  <div class="exec-kpi-row">
    <div class="exec-kpi kpi-em"><div class="ek-val">{_pkt_total}</div><div class="ek-lbl">Pakete</div></div>
    <div class="exec-kpi kpi-cy"><div class="ek-val">{len(passive_hosts)}</div><div class="ek-lbl">Hosts</div></div>
    <div class="exec-kpi kpi-am"><div class="ek-val">{int(_mr_kpi.get('ap_count') or 0)} / {int(_mr_kpi.get('ble_count') or 0)}</div><div class="ek-lbl">H1 AP / BLE</div></div>
    <div class="exec-kpi kpi-vi"><div class="ek-val">{_open_ports_kpi}</div><div class="ek-lbl">Offene Ports</div></div>
    <div class="exec-kpi kpi-em"><div class="ek-val">{_hesc(_adj_level)} ({_adj_score})</div><div class="ek-lbl">Risiko (ber.)</div></div>
    <div class="exec-kpi kpi-cy"><div class="ek-val">{_hesc(_sha_label)}</div><div class="ek-lbl">SHA-256</div></div>
  </div>
  <div class="risk-gauge-wrap">
    <div class="rg-head"><span>Risiko-Profil (bereinigt nach Evidenz-Validierung 5.33)</span><strong>{_hesc(_adj_level)} &middot; {_adj_score}/100</strong></div>
    <div class="rg-track"><div class="rg-marker" style="left: {_gauge_pos}%;"></div></div>
    <div class="rg-scale"><span>0 &middot; INFO/LOW</span><span>25 &middot; MEDIUM</span><span>60 &middot; HIGH</span><span>100 &middot; CRITICAL</span></div>
  </div>"""

        return f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<title>{report_title} - {_hesc(report_code)}</title>
<style>
  @page {{ size: A4 portrait; margin: 9mm 12mm 10mm 12mm; }}
  * {{ box-sizing: border-box; -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }}
  body {{ font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #0f172a; background: #ffffff; font-size: 8.1pt; line-height: 1.35; margin: 0; padding: 0; }}
  .report-header {{ background: linear-gradient(125deg, #070d1b 0%, #0f172a 55%, #16243d 100%); color: #f8fafc; padding: 15px 20px; border-radius: 10px; margin-bottom: 9px; border-left: 6px solid #10b981; border-bottom: 2px solid rgba(56, 189, 248, 0.35); display: flex; justify-content: space-between; align-items: center; gap: 16px; }}
  .report-header .title-block h1 {{ margin: 0 0 3px 0; font-size: 13.4pt; font-weight: 800; letter-spacing: -0.35px; color: #ffffff; }}
  .report-header .title-block .subtitle {{ margin: 0; font-size: 8.1pt; color: #94a3b8; font-weight: 500; }}
  .report-header .badge-block {{ text-align: right; flex-shrink: 0; }}
  .status-badge {{ display: inline-block; background: {badge_bg}; color: {badge_fg}; font-weight: 800; font-size: 7.7pt; padding: 4px 11px; border-radius: 999px; letter-spacing: 0.45px; text-transform: uppercase; white-space: nowrap; box-shadow: 0 0 0 1px rgba(255,255,255,0.18); }}
  .inc-id {{ display: block; margin-top: 4px; font-family: 'JetBrains Mono', 'Fira Code', monospace; font-size: 7.6pt; color: #7dd3fc; white-space: nowrap; }}
  .exec-kpi-row {{ display: flex; gap: 6px; margin: 0 0 7px 0; page-break-inside: avoid; }}
  .exec-kpi {{ flex: 1; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 7px; padding: 5px 8px; border-top: 3px solid #10b981; }}
  .exec-kpi.kpi-em {{ border-top-color: #10b981; }}
  .exec-kpi.kpi-cy {{ border-top-color: #0ea5e9; }}
  .exec-kpi.kpi-am {{ border-top-color: #f59e0b; }}
  .exec-kpi.kpi-vi {{ border-top-color: #8b5cf6; }}
  .exec-kpi .ek-val {{ font-family: 'JetBrains Mono', monospace; font-size: 9.8pt; font-weight: 800; color: #0f172a; line-height: 1.15; }}
  .exec-kpi .ek-lbl {{ font-size: 6.4pt; text-transform: uppercase; letter-spacing: 0.4px; color: #64748b; font-weight: 700; margin-top: 2px; }}
  .risk-gauge-wrap {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 7px; padding: 5px 9px; margin: 0 0 8px 0; page-break-inside: avoid; }}
  .rg-head {{ display: flex; justify-content: space-between; font-size: 7pt; color: #334155; margin-bottom: 3px; }}
  .rg-track {{ position: relative; height: 7px; border-radius: 999px; background: linear-gradient(90deg, #10b981 0%, #38bdf8 25%, #f59e0b 55%, #f43f5e 100%); }}
  .rg-marker {{ position: absolute; top: -3px; width: 4px; height: 13px; border-radius: 2px; background: #0f172a; border: 1px solid #ffffff; transform: translateX(-50%); }}
  .rg-scale {{ display: flex; justify-content: space-between; font-size: 6.2pt; color: #64748b; margin-top: 2px; font-family: 'JetBrains Mono', monospace; }}
  h2 {{ font-size: 9.7pt; font-weight: 800; color: #0f172a; margin: 8px 0 4px 0; padding-bottom: 3px; border-bottom: 2px solid #e2e8f0; display: flex; align-items: center; gap: 7px; break-after: avoid; page-break-after: avoid; }}
  h2 .sec-num {{ background: linear-gradient(135deg, #0f172a, #1e293b); color: #34d399; font-family: 'JetBrains Mono', monospace; font-size: 7.2pt; padding: 2px 6.5px; border-radius: 5px; font-weight: 800; border: 1px solid #334155; }}
  h3 {{ font-size: 8.3pt; font-weight: 700; color: #1e293b; margin: 6px 0 2.5px 0; break-after: avoid; page-break-after: avoid; }}
  p {{ margin: 0 0 4px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 5.5px; font-size: 7.4pt; }}
  thead {{ display: table-header-group; }}
  tfoot {{ display: table-footer-group; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 2.6px 5.5px; text-align: left; vertical-align: top; word-break: break-word; }}
  th {{ background: #0f172a; color: #f8fafc; font-weight: 700; white-space: nowrap; font-size: 7.1pt; letter-spacing: 0.2px; border-color: #1e293b; }}
  td.nowrap, span.nowrap {{ white-space: nowrap; word-break: normal; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  .meta-table td:first-child {{ width: 25%; font-weight: 700; background: #f1f5f9; color: #0f172a; }}
  .meta-table td:last-child {{ background: #ffffff; }}
  .callout {{ background: linear-gradient(90deg, #f0fdf4 0%, #f8fafc 100%); border: 1px solid #bbf7d0; border-left: 4px solid #10b981; border-radius: 7px; padding: 6.5px 11px; margin: 6px 0; font-size: 7.9pt; }}
  .callout-title {{ font-weight: 800; color: #065f46; margin-bottom: 2px; }}
  .diagram-box {{ border: 1px solid #cbd5e1; background: #f8fafc; border-radius: 8px; padding: 7px; margin: 5px 0 3px 0; }}
  .caption {{ font-size: 7.1pt; color: #64748b; text-align: center; margin-bottom: 5px; font-style: italic; }}
  code {{ font-family: 'JetBrains Mono', 'Fira Code', monospace; font-size: 7.1pt; background: #f1f5f9; color: #0f172a; padding: 1px 4px; border-radius: 3px; border: 1px solid #e2e8f0; }}
  .page-break {{ page-break-before: always; }}
  tr, .callout, .diagram-box {{ page-break-inside: avoid; }}
  .pill-up {{ background: #dcfce7; color: #166534; font-weight: 800; padding: 1.5px 6.5px; border-radius: 999px; font-size: 7pt; white-space: nowrap; border: 1px solid #86efac; }}
  .pill-sev {{ background: #fee2e2; color: #991b1b; font-weight: 800; padding: 1.5px 6.5px; border-radius: 999px; font-size: 7pt; white-space: nowrap; border: 1px solid #fca5a5; }}
  .pill-warn {{ background: #fef3c7; color: #92400e; font-weight: 800; padding: 1.5px 6.5px; border-radius: 999px; font-size: 7pt; white-space: nowrap; border: 1px solid #fcd34d; }}
  .pill-info {{ background: #dbeafe; color: #1e40af; font-weight: 800; padding: 1.5px 6.5px; border-radius: 999px; font-size: 7pt; white-space: nowrap; border: 1px solid #93c5fd; }}
  .pill-off {{ background: #f1f5f9; color: #475569; font-weight: 800; padding: 1.5px 6.5px; border-radius: 999px; font-size: 7pt; white-space: nowrap; border: 1px solid #cbd5e1; }}
  .footer-note {{ margin-top: 9px; padding-top: 6px; border-top: 2px solid #e2e8f0; display: flex; justify-content: space-between; font-size: 7.1pt; color: #64748b; }}
</style>
</head>
<body>
  <div class="report-header">
    <div class="title-block">
      <h1>{report_title}</h1>
      <p class="subtitle">dlm-network v{_hesc(__version__)} · All-In-One Peak Recon, Dual-Hardware Passive WIDS, Forensics &amp; Purple/Blue-Team Workbench</p>
    </div>
    <div class="badge-block">
      <span class="status-badge">{_hesc(badge_text)}</span>
      <span class="inc-id">{_hesc(report_code)}</span>
    </div>
  </div>

  {meta_table_html}
  {_kpi_ribbon_html}

  <h2><span class="sec-num">01</span> Executive Summary &amp; Phasenverlauf</h2>
  <div class="callout">
    <div class="callout-title">Zusammenfassung ({_hesc(run_id)})</div>
    Modus <code>{_hesc(mode)}</code> (Profil <code>{_hesc(profile)}</code>): {_pkt_total} Paket(e) analysiert,
    {len(passive_hosts)} Host(s) erkannt, {len(pcap_opts)} DHCP-Option(en) ausgewertet,
    <strong>{plugins.get('flag_scanner', {}).get('count', 0)} CTF-Flag(s)</strong>,
    <strong>{plugins.get('credentials', {}).get('count', 0)} Credential-Fund(e)</strong> und
    <strong>{plugins.get('anomalies', {}).get('total_anomalies', 0)} Anomalie(n)</strong> identifiziert.
  </div>
  {phases_table_html}
  {advisor_html}
  {orch_html}

  <h2><span class="sec-num">02</span> Architekturkontext &amp; Analyse-Topologie</h2>
  <div class="diagram-box">{svg_diagram}</div>
  <div class="caption">Abbildung 1: Dynamische Asset- &amp; Analyse-Topologie (dlm-network v{_hesc(__version__)})</div>

  <h2><span class="sec-num">03</span> Netzwerk- &amp; DHCP-Optionen (inkl. TLV-Dekodierung)</h2>
  {dhcp_opts_html}

  <div class="page-break"></div>

  <h2><span class="sec-num">04</span> Korreliertes Asset-Inventar, Timeline &amp; Basisprotokolle</h2>
  <p><strong>Identifizierte Subnetze:</strong> <code>{_hesc(_fmt_list(passive.get('identified_subnets')))}</code>
     &nbsp;|&nbsp; <strong>Erfasste Pakete:</strong> {_pkt_total}
     &nbsp;|&nbsp; <strong>OUI-DB:</strong> <code>{_hesc(passive.get('oui_db_used'))}</code></p>
  {hosts_html}
  {timeline_html}
  {proto_table_html}

  <h2><span class="sec-num">05</span> CTF-Forensik &amp; Protokoll-Analyzer-Plugins</h2>
  {ctf_plugins_html}

  <h2><span class="sec-num">06</span> Aktive Inspektion (Portal, TLS, DNS, Ports &amp; CTF-Recon)</h2>
  {probes_html}

  <h2><span class="sec-num">07</span> Rohdaten-Referenzen &amp; Prüfnachweis</h2>
  {refs_html}

  <div class="footer-note">
    <span>Erstellt für: Homelab &amp; Infrastructure Operations (dlm-network v{_hesc(__version__)})</span>
    <span>Dokument-Revision: {_hesc(__version__)} · Run {_hesc(run_id)}</span>
    <span>Klassifizierung: Interner Operations- &amp; CTF-Report</span>
  </div>
</body>
</html>
"""

    # ------------------------------------------------------------------
    # Strukturierter Markdown-Renderer v3
    # ------------------------------------------------------------------
    def render_markdown(self, data: dict[str, Any]) -> str:
        meta = data.get("metadata", {})
        phases = data.get("phases", {})
        dhcp = data.get("dhcp", {})
        passive = data.get("passive_capture", {})
        probes = data.get("metadata_probe", {})
        rollback = data.get("rollback", {})
        refs = data.get("raw_references", {})
        plugins = passive.get("ctf_plugins", {})

        run_id = meta.get("run_id", "unbekannt")
        mode = meta.get("mode", "wifi-open")
        profile = meta.get("profile", "recon")
        http_p = probes.get("http_probe", {})
        port_p = probes.get("port_scan", {})
        total_open_ports = sum(len(h.get("open_ports", [])) for h in port_p.get("hosts", []))

        sections: list[str] = [
            f"# dlm-network v{__version__} Netzwerk-, Recon- & CTF-Diagnosebericht (`{run_id}`)\n\n"
            f"> **Modus / Profil:** `{mode}` / `{profile}` {'(DRY-RUN)' if meta.get('dry_run') else ''}  \n"
            f"> **Gesamtstatus:** `{_esc(meta.get('overall_status'))}` · **Risk-Score:** `{data.get('recon_advisor', {}).get('risk_level', 'INFO')} ({_extract_risk_score(data.get('recon_advisor') or {})}/100)`  \n"
            f"> **Kurzfassung:** {_extract_packet_count(passive)} Pakete · "
            f"{len(data.get('correlated_assets', []) or passive.get('passive_hosts', []))} Assets · "
            f"Flags: {plugins.get('flag_scanner', {}).get('count', 0)} · "
            f"Creds: {plugins.get('credentials', {}).get('count', 0)} · "
            f"Carved: {plugins.get('stream_carver', {}).get('carved_count', 0)} · "
            f"Anomalien: {plugins.get('anomalies', {}).get('total_anomalies', 0)} · "
            f"Offene Ports: {total_open_ports}"
        ]

        # 1. Metadaten & Phasen
        meta_rows = [
            ["Run-ID / Zeitraum", f"`{run_id}` ({meta.get('started_at', '–')} bis {meta.get('finished_at', '–')})"],
            ["Modus & Profil", f"`{mode}` / `{profile}` (`dlm-network v{__version__}`)"],
            ["Interface / Quelle", f"`{_esc(meta.get('interface'))}`"],
            ["Ziel-SSID / BSSID", f"`{_esc(meta.get('target_ssid'))}` / `{_esc(meta.get('target_bssid'))}`"],
            ["MAC (Original / LAA / Rollback)", f"`{_esc(meta.get('original_mac'))}` / `{_esc(meta.get('laa_mac'))}` / `{_esc(rollback.get('restored_mac'))}`"],
        ]
        _eng = meta.get("engagement") or {}
        if _eng:
            meta_rows.append(["Einsatzfreigabe", f"`{_esc(_eng.get('id'))}` · {_esc(_eng.get('customer'))} · Nachweis: {_esc(_eng.get('authorization_reference'))} · gültig bis {_esc(_eng.get('valid_until'))}"])
        sec1 = "## 1. Metadaten & Phasenstatus\n\n" + _render_table(["Eigenschaft", "Wert"], meta_rows)
        if phases:
            prows = [[k, f"`{v.get('status')}`", f"{v.get('duration_sec', 0):.2f} s", v.get("message", "–")] for k, v in phases.items()]
            sec1 += "\n\n" + _render_table(["Phase", "Status", "Dauer", "Hinweis"], prows)
        adv_md = data.get("recon_advisor", {})
        if adv_md.get("findings"):
            sec1 += (
                f"\n\n### Recon-Advisor & Priorisierte Funde (`{adv_md.get('risk_level', 'INFO')}`, Score `{adv_md.get('overall_risk_score', 0)}/100`)\n\n"
                + _render_table(
                    ["Stufe", "Kategorie", "Ziel", "Befund", "Empfehlung"],
                    [[f["severity"], f["category"], f"`{f['target']}`", f["title"], f["recommendation"]] for f in adv_md["findings"][:20]],
                )
            )
        orch_md = data.get("orchestration", {})
        if orch_md.get("decision_trace"):
            sec1 += (
                f"\n\n### Adaptive Orchestrierung & Entscheidungs-Trace (`{orch_md.get('primary_branch', 'auto')}`)\n\n"
                + _render_table(
                    ["Zweig", "Phase", "Status", "Entscheidung", "Begründung", "Detail"],
                    [[f"`{s['branch_id']}`", s["stage"], s["status"], s["decision"], s["reason"], s.get("detail") or "–"] for s in orch_md["decision_trace"]],
                )
            )
        sections.append(sec1)

        # 2. DHCP & Netzwerk
        pcap_opts = dhcp.get("pcap_analysis", {}).get("options", []) or passive.get("dhcp_in_pcap", {}).get("options", [])
        sec2 = ["## 2. Netzwerk- & DHCP-Konfiguration\n"]
        if dhcp:
            sec2.append(
                _render_table(
                    ["Parameter", "Wert"],
                    [
                        ["IPv4 / Klasse", f"`{_esc(dhcp.get('assigned_ip'))}` ({_esc(dhcp.get('ip_class'))})"],
                        ["Subnetz", f"`{_esc(dhcp.get('subnet_cidr'))}` (`{_esc(dhcp.get('subnet_mask'))}`)"],
                        ["Gateway(s)", _fmt_list(dhcp.get("gateways"))],
                        ["DNS-Server", _fmt_list(dhcp.get("dns_servers"))],
                        ["Suchdomäne(n)", _fmt_list(dhcp.get("domain_search") or ([dhcp.get("domain_name")] if dhcp.get("domain_name") else []))],
                    ],
                )
            )
        if pcap_opts:
            sec2.append(
                "\n### DHCP-Optionen (inkl. TLV/ASCII-Dekodierung)\n\n"
                + _render_table(
                    ["Code", "Bezeichnung", "Fokus", "Wert"],
                    [[o.get("code"), o.get("name"), "Ja" if o.get("is_highlighted") else "Nein", o.get("value")] for o in pcap_opts],
                )
            )
        sections.append("\n".join(sec2))

        # 3. Hosts & Basisprotokolle
        hosts = passive.get("passive_hosts", [])
        sec3 = [f"## 3. Passiv identifizierte Hosts & Subnetze\n\n**Subnetze:** {_fmt_list(passive.get('identified_subnets'))}\n"]
        if hosts:
            sec3.append(
                _render_table(
                    ["IP-Adresse", "Klasse", "MAC-Adresse", "OUI / Hersteller", "Quelle"],
                    [[f"`{h.get('ip')}`", h.get("ip_class"), f"`{h.get('mac')}`", h.get("vendor"), h.get("protocol_source")] for h in hosts[:100]],
                )
            )
        else:
            sec3.append("_Keine Hosts beobachtet._")
        sections.append("\n".join(sec3))

        # 4. CTF-Forensik & Plugins
        sec4 = ["## 4. CTF-Forensik & Analyzer-Plugins\n"]
        flags = plugins.get("flag_scanner", {}).get("matches", [])
        sec4.append("### 4.1 Gefundene CTF-Flags & Pattern-Treffer")
        if flags:
            sec4.append(_render_table(["Treffer", "Quelle", "Kodierung", "Frame"], [[f"`{f['match']}`", f["source"], f["encoding"], f["frame"]] for f in flags]))
        else:
            sec4.append("_Keine Flag-Treffer._")

        creds = plugins.get("credentials", {}).get("findings", [])
        sec4.append("\n### 4.2 Cleartext-Credentials & Auth-Artefakte")
        if creds:
            sec4.append(_render_table(["Protokoll", "Typ", "Quelle -> Ziel", "Detail"], [[c["protocol"], c["kind"], f"{c['src_ip']} -> {c['dst_ip']}", f"`{c['detail']}`"] for c in creds]))
        else:
            sec4.append("_Keine unverschlüsselten Zugangsdaten erkannt._")

        cov = plugins.get("covert_channels", {})
        sec4.append("\n### 4.3 Covert Channels (DNS-Exfiltration & ICMP)")
        if cov.get("dns_exfil_suspects"):
            sec4.append(
                _render_table(
                    ["Basis-Domäne", "Subdomains", "Entropie", "Kodierung", "Rekonstruierter Stream"],
                    [
                        [
                            d["base_domain"],
                            d["unique_subdomains"],
                            d["avg_entropy"],
                            (d.get("decoded_stream") or {}).get("encoding", "–"),
                            f"`{(d.get('decoded_stream') or {}).get('decoded', '–')}`",
                        ]
                        for d in cov["dns_exfil_suspects"]
                    ],
                )
            )
        if cov.get("icmp_anomalies"):
            sec4.append(
                f"\n- **ICMP-Anomalien:** {len(cov['icmp_anomalies'])} Pakete"
                + (f" — Rekonstruiert (ASCII): `{cov['icmp_reconstructed_ascii']}`" if cov.get("icmp_reconstructed_ascii") else "")
            )
        if not cov.get("dns_exfil_suspects") and not cov.get("icmp_anomalies"):
            sec4.append("_Keine Covert-Channel-Muster erkannt._")

        l2r = plugins.get("l2_routing", {})
        sec4.append("\n### 4.4 VLANs, Routing-Protokolle & Tunnel")
        if l2r.get("vlans"):
            sec4.append(_render_table(["VLAN-Stack", "QinQ", "Pakete", "Beispiel-MACs"], [["/".join(v["vlan_stack"]), "Ja" if v["qinq"] else "Nein", v["packets"], _fmt_list(v["sample_src_macs"])] for v in l2r["vlans"]]))
        if l2r.get("routing_protocols"):
            sec4.append("\n" + _render_table(["Protokoll", "Felder"], [[r["protocol"], json.dumps(r["fields"], ensure_ascii=False)] for r in l2r["routing_protocols"][:30]]))
        if l2r.get("tunnels"):
            sec4.append("\n" + _render_table(["Tunnel/VPN", "Pakete", "Peers"], [[t["protocol"], t["packets"], _fmt_list(t["sample_peers"])] for t in l2r["tunnels"]]))
        if not (l2r.get("vlans") or l2r.get("routing_protocols") or l2r.get("tunnels")):
            sec4.append("_Keine VLAN-/Routing-/Tunnel-Funde._")

        anom = plugins.get("anomalies", {})
        sec4.append("\n### 4.5 Netzwerk-Anomalien")
        if anom.get("total_anomalies", 0) > 0:
            for a in anom.get("arp_conflicts", []):
                sec4.append(f"- **ARP-Konflikt:** IP `{a['ip']}` mit {a['mac_count']} MACs ({', '.join(a['macs'])})")
            for d in anom.get("dns_conflicts", []):
                sec4.append(f"- **DNS-Konflikt:** `{d['query_name']}` -> {', '.join(d['answer_sets'])}")
            for p in anom.get("port_scans", []):
                sec4.append(f"- **Port-Scan:** `{p['src_ip']}` -> `{p['dst_ip']}` ({p['unique_dst_ports']} Ziel-Ports)")
            for b in anom.get("beacons", []):
                sec4.append(f"- **Beaconing:** `{b['src_ip']}` -> `{b['dst_ip']}:{b['dst_port']}` (Ø {b['mean_interval_sec']} s)")
        else:
            sec4.append("_Keine Anomalien erkannt._")

        objs = plugins.get("object_exporter", {}).get("objects", [])
        sec4.append("\n### 4.6 Exportierte Datei-Objekte")
        if objs:
            sec4.append(_render_table(["Protokoll", "Datei", "Größe", "Typ", "SHA-256"], [[o["protocol"], f"`{o['filename']}`", o["size_bytes"], o["file_type"], f"`{o['sha256']}`"] for o in objs]))
        else:
            sec4.append("_Keine Datei-Objekte exportiert._")

        # v4 Zusatz-Plugins kompakt in Markdown
        carved = plugins.get("stream_carver", {}).get("carved_files", [])
        if carved:
            sec4.append("\n### 4.7 Gecarvte Dateien aus Raw-Streams (Magic-Bytes)\n" + _render_table(["Typ", "Stream", "Größe", "SHA-256"], [[c["magic_type"], c["stream"], c["size_bytes"], f"`{c['sha256'][:16]}…`"] for c in carved]))
        fp = plugins.get("passive_fingerprinting", {})
        if fp.get("os_fingerprints"):
            sec4.append("\n### 4.8 Passives OS- & TLS-Fingerprinting\n" + _render_table(["IP", "OS-Schätzung", "Konfidenz", "TTL/Win", "TCP-Options"], [[f"`{o['ip']}`", o["os_guess"], o["confidence"], f"{o['ttl']}/{o.get('window')}", o.get("tcp_options")] for o in fp["os_fingerprints"][:25]]))
        if plugins.get("ipv6_recon", {}).get("hosts"):
            sec4.append("\n### 4.9 IPv6 & EUI-64\n" + _render_table(["IPv6", "Scope", "EUI-64 MAC", "Hersteller"], [[f"`{h['ipv6']}`", h["scope"], f"`{h.get('eui64_decoded_mac') or '–'}`", h.get("vendor")] for h in plugins["ipv6_recon"]["hosts"][:25]]))
        if plugins.get("iot_ot", {}).get("total_findings", 0) > 0:
            iot = plugins["iot_ot"]
            sec4.append(f"\n### 4.10 IoT / OT / ICS\n- MQTT: {len(iot.get('mqtt', []))} · Modbus: {len(iot.get('modbus', []))} · CoAP: {len(iot.get('coap', []))} · UPnP: {len(iot.get('upnp_locations', []))}")
        usb = plugins.get("usb_ble", {})
        if usb.get("usb_decoded_text"):
            sec4.append(f"\n### 4.11 USB-HID dekodiert\n`{usb['usb_decoded_text']}`")
        wifi = plugins.get("wifi_frames", {})
        if wifi.get("has_80211_frames"):
            sec4.append(f"\n### 4.12 802.11 Wireless Frames\n- APs: {wifi.get('ap_count', 0)} · Aufgedeckte Hidden SSIDs: {len(wifi.get('revealed_hidden_ssids', []))} · Client-PNLs: {len(wifi.get('client_pnls', []))}")
        vpn = plugins.get("vpn_ike", {})
        if vpn.get("ike_sessions") or vpn.get("wg_handshakes") or vpn.get("openvpn_handshakes"):
            sec4.append(
                f"\n### 4.13 VPN / IPsec / WireGuard / OpenVPN\n"
                f"- IKE-Sitzungen: {len(vpn.get('ike_sessions', []))} (Aggressive Mode: {vpn.get('aggressive_mode_count', 0)}) · "
                f"WireGuard-Handshakes: {vpn.get('wg_handshakes', 0)} · OpenVPN: {vpn.get('openvpn_handshakes', 0)}"
            )
        eops = plugins.get("enterprise_ops", {})
        if eops.get("syslog_messages") or eops.get("radius_events") or eops.get("ntp_peers"):
            sec4.append(
                f"\n### 4.14 Enterprise Operations (Syslog / RADIUS / NTP)\n"
                f"- Syslog: {len(eops.get('syslog_messages', []))} · RADIUS: {len(eops.get('radius_events', []))} · NTP-Peers: {len(eops.get('ntp_peers', []))}"
            )
        hb = plugins.get("hardware_binary", {})
        if hb.get("can_ids") or hb.get("binary_protocols"):
            sec4.append(
                f"\n### 4.15 CAN-Bus & Custom Binary Protocols\n"
                f"- CAN-IDs: {len(hb.get('can_ids', []))} · Binärprotokoll-Profile: {len(hb.get('binary_protocols', []))}"
            )
        hw_mr = passive.get("hardware_sensors", {}).get("esp32_marauder", {})
        if hw_mr:
            bc = hw_mr.get("band_counts", {})
            sec4.append(
                f"\n### 4.16 Flipper Zero & ESP32 Marauder\n"
                f"- APs: {hw_mr.get('ap_count', 0)} (2,4 GHz: {bc.get('2,4 GHz', 0)}, 5 GHz: {bc.get('5 GHz', 0)}, hidden: {hw_mr.get('hidden_ap_count', 0)}) · "
                f"Probes: {hw_mr.get('probe_count', 0)} · BLE: {hw_mr.get('ble_count', 0)} (benannt: {hw_mr.get('named_ble_count', 0)}) · "
                f"Zyklen: {hw_mr.get('cycles_completed', 0)} · Flipper-Metadaten: {hw_mr.get('flipper_asset_count', 0)}"
            )
        tpost = data.get("tshark_postprocess", {})
        if tpost and tpost.get("enabled"):
            sec4.append(
                f"\n### 4.17 TShark Deep Post-Processing (B5)\n"
                f"- Conversations: IP={tpost.get('ip_conversations', 0)}, TCP={tpost.get('tcp_conversations', 0)}, UDP={tpost.get('udp_conversations', 0)}\n"
                f"- TLS-SNIs: {tpost.get('unique_tls_snis', 0)} · Expert-Warnings: {tpost.get('expert_warning_lines', 0)}\n"
                f"- Export-Verzeichnis: `{tpost.get('output_dir', '')}`"
            )

        sections.append("\n".join(sec4))

        # 5. Aktive Probes
        sec5 = ["## 5. Aktive Inspektion (Portal, TLS, DNS, Ports & CTF-Active)\n"]
        if http_p:
            sec5.append(
                f"- **HTTP-Check:** `{http_p.get('request_url')}` -> Status `{http_p.get('http_status_code')}` (Captive Portal: **{'Ja' if http_p.get('captive_portal_detected') else 'Nein'}**)"
            )
        if port_p.get("hosts"):
            sec5.append(
                "\n"
                + _render_table(
                    ["Ziel-IP", "Rolle", "Offene TCP-Ports"],
                    [
                        [
                            f"`{h['ip']}`",
                            _fmt_list(h.get("roles")),
                            ", ".join(f"`{op['port']}/tcp` ({op['service']})" for op in h.get("open_ports", [])) or "keine",
                        ]
                        for h in port_p["hosts"]
                    ],
                )
            )
        ctf_active = probes.get("ctf_active", {})
        if ctf_active.get("banners"):
            sec5.append(
                "\n### Service-Banner\n\n"
                + _render_table(
                    ["Ziel", "Dienst", "Banner"],
                    [[f"`{b['ip']}:{b['port']}`", b["service"], f"`{b.get('banner') or b.get('error', '')}`"] for b in ctf_active["banners"]],
                )
            )
        if ctf_active.get("udp_probes"):
            sec5.append(
                "\n### UDP-Probes\n\n"
                + _render_table(["Ziel", "Dienst", "Antwort"], [[f"`{u['ip']}:{u['port']}/udp`", u["service"], u["detail"]] for u in ctf_active["udp_probes"]])
            )
        sections.append("\n".join(sec5))

        # 6. Referenzen
        if refs:
            sections.append("## 6. Rohdaten-Referenzen\n\n" + _render_table(["Artefakt", "Pfad"], [[k, f"`{v}`"] for k, v in sorted(refs.items()) if v]))

        return "\n\n".join(sections) + "\n"
