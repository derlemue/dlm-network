#!/usr/bin/env python3
"""Dynamischer A4-PDF-Generator für das Living-Manual von `dlm-network`.

Liest Versionsstand, Entscheidungsbaum, Plugins, Presets, Suite-Status und
Hardware-Allowlist direkt aus dem `dlm_network`-Paket sowie die Versionshistorie
aus `MANUAL.md`, erzeugt ein Corporate-A4-HTML (`docs/dlm-network_manual.html`)
und rendert es per Headless Chrome/Chromium nach `docs/dlm-network_manual.pdf`.
"""

from __future__ import annotations

import html
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from dlm_network import __version__  # noqa: E402
from dlm_network.analyzers import PLUGIN_PROTOCOL_GATES, get_builtin_analyzers  # noqa: E402
from dlm_network.importers.esp32_marauder import ALLOWED_PASSIVE_COMMANDS  # noqa: E402
from dlm_network.orchestrator import DECISION_TREE_CATALOG, SIMULATABLE_ENVIRONMENTS  # noqa: E402
from dlm_network.presets import PRESETS  # noqa: E402
from dlm_network.suite_integration import detect_suite_tools  # noqa: E402


def _hesc(val: Any) -> str:
    if val is None or val == "":
        return "–"
    return html.escape(str(val).strip())


def _md_inline(text: str) -> str:
    """Konvertiert einfaches Markdown (`code`, **bold**, *italic*) sicher nach HTML."""
    s = html.escape(text.strip())
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", s)
    # Remove raw markdown links [label](url) -> label
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    return s


def _pill(text: str, cls: str = "pill-info") -> str:
    return f'<span class="{cls}">{_hesc(text)}</span>'


def _html_table(
    headers: list[str],
    rows: list[list[str]],
    raw_cols: set[int] | None = None,
    nowrap_cols: set[int] | None = None,
    col_widths: list[str] | None = None,
) -> str:
    rc = raw_cols or set()
    nc = nowrap_cols or set()
    colgroup = ""
    if col_widths:
        colgroup = "<colgroup>" + "".join(f'<col style="width:{w}">' for w in col_widths) + "</colgroup>"
    ths = "".join(f"<th>{_hesc(h)}</th>" for h in headers)
    trs: list[str] = []
    for row in rows:
        tds: list[str] = []
        for i, cell in enumerate(row):
            content = str(cell) if i in rc else _hesc(cell)
            cls = ' class="nowrap"' if i in nc else ""
            tds.append(f"<td{cls}>{content}</td>")
        trs.append("<tr>" + "".join(tds) + "</tr>")
    return f"<table>{colgroup}<thead><tr>{ths}</tr></thead><tbody>{''.join(trs)}</tbody></table>"


def _parse_changelog_from_manual(manual_md: Path) -> list[list[str]]:
    """Extrahiert die aktuelle Versions- & Patch-Tabelle direkt aus `MANUAL.md`."""
    if not manual_md.is_file():
        return [[f"v{__version__}", datetime.now().strftime("%Y-%m-%d"), "Aktueller Stand"]]
    text = manual_md.read_text(encoding="utf-8", errors="replace")
    m_sec = re.search(r"## 1\. Versions-.*?\n(.*?)(?:\n---|\n## 2\.)", text, flags=re.DOTALL)
    if not m_sec:
        return [[f"v{__version__}", datetime.now().strftime("%Y-%m-%d"), "Aktueller Stand"]]
    rows: list[list[str]] = []
    for line in m_sec.group(1).splitlines():
        s = line.strip()
        if not s.startswith("|") or ":---" in s or "Version | Stand" in s:
            continue
        parts = [p.strip() for p in s.strip("|").split("|")]
        if len(parts) >= 3:
            is_curr = "aktuell" in parts[0].lower()
            ver_clean = re.sub(r"\s*\*\(aktuell\)\*", "", parts[0], flags=re.IGNORECASE).strip()
            ver = _md_inline(ver_clean)
            if is_curr:
                ver += " " + _pill("AKTUELL", "pill-up")
            dt = _hesc(parts[1])
            desc = _md_inline(parts[2])
            rows.append([ver, dt, desc])
    return rows


def _parse_test_status(manual_md: Path) -> str:
    if not manual_md.is_file():
        return "pytest verifiziert"
    text = manual_md.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"(\d+/\d+\s+pytest\s+passed)", text)
    return m.group(1) if m else "pytest verifiziert"


def _build_architecture_svg() -> str:
    """Hochauflösendes Inline-SVG: Gesamtarchitektur & adaptiver Entscheidungsbaum von dlm-network."""
    return """<svg viewBox="0 0 860 250" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="dlm-network Gesamtarchitektur und Entscheidungsbaum">
  <defs>
    <marker id="arr-slate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/></marker>
    <marker id="arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb"/></marker>
    <marker id="arr-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#059669"/></marker>
    <marker id="arr-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#d97706"/></marker>
  </defs>

  <!-- Hintergrund-Zonen -->
  <rect x="6" y="8" width="174" height="234" rx="8" fill="#eff6ff" stroke="#93c5fd" stroke-width="1.2"/>
  <rect x="196" y="8" width="166" height="234" rx="8" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="1.2"/>
  <rect x="378" y="8" width="234" height="234" rx="8" fill="#ecfdf5" stroke="#6ee7b7" stroke-width="1.2"/>
  <rect x="628" y="8" width="226" height="234" rx="8" fill="#fffbeb" stroke="#fcd34d" stroke-width="1.2"/>

  <!-- Zonen-Header -->
  <text x="93" y="25" text-anchor="middle" fill="#1e40af" font-family="Inter,sans-serif" font-size="7.8" font-weight="800">EINGABEN &amp; SENSOREN</text>
  <text x="279" y="25" text-anchor="middle" fill="#334155" font-family="Inter,sans-serif" font-size="7.8" font-weight="800">STAGE 0 · KLASSIFIKATION</text>
  <text x="495" y="25" text-anchor="middle" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8" font-weight="800">ADAPTIVE ENGINE &amp; PROBES</text>
  <text x="741" y="25" text-anchor="middle" fill="#92400e" font-family="Inter,sans-serif" font-size="7.8" font-weight="800">ADVISOR, REPORT &amp; SUITE</text>

  <!-- Spalte 1: Eingaben -->
  <rect x="16" y="38" width="154" height="38" rx="6" fill="#ffffff" stroke="#3b82f6" stroke-width="1.2"/>
  <text x="25" y="54" fill="#0f172a" font-family="Inter,sans-serif" font-size="7.7" font-weight="700">Live-Interface (Hardware)</text>
  <text x="25" y="67" fill="#475569" font-family="JetBrains Mono,monospace" font-size="6.8">wlan0 · eth0 · tun0 · wg0</text>

  <rect x="16" y="84" width="154" height="38" rx="6" fill="#ffffff" stroke="#3b82f6" stroke-width="1.2"/>
  <text x="25" y="100" fill="#0f172a" font-family="Inter,sans-serif" font-size="7.7" font-weight="700">Offline PCAP / Ordner</text>
  <text x="25" y="113" fill="#475569" font-family="JetBrains Mono,monospace" font-size="6.8">.pcap · .pcapng · batch/</text>

  <rect x="16" y="130" width="154" height="38" rx="6" fill="#ffffff" stroke="#3b82f6" stroke-width="1.2"/>
  <text x="25" y="146" fill="#0f172a" font-family="Inter,sans-serif" font-size="7.7" font-weight="700">Externe Log-Exporte</text>
  <text x="25" y="159" fill="#475569" font-family="JetBrains Mono,monospace" font-size="6.8">Nmap XML · EVE · Zeek</text>

  <rect x="16" y="176" width="154" height="52" rx="6" fill="#ffffff" stroke="#0284c7" stroke-width="1.4"/>
  <text x="25" y="192" fill="#0c4a6e" font-family="Inter,sans-serif" font-size="7.7" font-weight="700">Flipper Zero &amp; ESP32</text>
  <text x="25" y="205" fill="#475569" font-family="Inter,sans-serif" font-size="6.8">Marauder 2,4 GHz / BLE</text>
  <text x="25" y="218" fill="#475569" font-family="JetBrains Mono,monospace" font-size="6.5">USB-Serial · .log · .sub</text>

  <!-- Pfeile Spalte 1 -> 2 -->
  <line x1="170" y1="57" x2="205" y2="95" stroke="#2563eb" stroke-width="1.4" marker-end="url(#arr-blue)"/>
  <line x1="170" y1="103" x2="205" y2="112" stroke="#2563eb" stroke-width="1.4" marker-end="url(#arr-blue)"/>
  <line x1="170" y1="149" x2="205" y2="132" stroke="#2563eb" stroke-width="1.4" marker-end="url(#arr-blue)"/>
  <line x1="170" y1="202" x2="205" y2="152" stroke="#2563eb" stroke-width="1.4" marker-end="url(#arr-blue)"/>

  <!-- Spalte 2: Stage 0 Orchestrator -->
  <rect x="206" y="54" width="146" height="148" rx="7" fill="#0f172a" stroke="#10b981" stroke-width="1.8"/>
  <text x="279" y="75" text-anchor="middle" fill="#10b981" font-family="JetBrains Mono,monospace" font-size="8.2" font-weight="700">dlm-network auto</text>
  <line x1="218" y1="84" x2="340" y2="84" stroke="#334155" stroke-width="1"/>
  <text x="218" y="102" fill="#f8fafc" font-family="Inter,sans-serif" font-size="7.1" font-weight="600">• A1.1–A1.7 PCAP-Domänen</text>
  <text x="218" y="119" fill="#f8fafc" font-family="Inter,sans-serif" font-size="7.1" font-weight="600">• A2 Batch-PCAP-Ordner</text>
  <text x="218" y="136" fill="#f8fafc" font-family="Inter,sans-serif" font-size="7.1" font-weight="600">• A3.1–A3.4 Importer</text>
  <text x="218" y="153" fill="#f8fafc" font-family="Inter,sans-serif" font-size="7.1" font-weight="600">• A4.1–A4.5 Live-Links</text>
  <text x="218" y="174" fill="#94a3b8" font-family="Inter,sans-serif" font-size="6.6">Scope-Lock &amp; LAA-MAC</text>
  <text x="218" y="187" fill="#94a3b8" font-family="Inter,sans-serif" font-size="6.6">31 Zweige · B6 &amp; C7</text>

  <!-- Pfeile Spalte 2 -> 3 -->
  <line x1="352" y1="95" x2="387" y2="75" stroke="#059669" stroke-width="1.5" marker-end="url(#arr-green)"/>
  <line x1="352" y1="128" x2="387" y2="128" stroke="#059669" stroke-width="1.5" marker-end="url(#arr-green)"/>
  <line x1="352" y1="162" x2="387" y2="188" stroke="#059669" stroke-width="1.5" marker-end="url(#arr-green)"/>

  <!-- Spalte 3: Adaptive Engine -->
  <rect x="389" y="38" width="212" height="58" rx="6" fill="#ffffff" stroke="#10b981" stroke-width="1.4"/>
  <text x="399" y="54" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8" font-weight="700">High-Speed PCAP-Engine (Phase 3)</text>
  <text x="399" y="68" fill="#334155" font-family="Inter,sans-serif" font-size="6.9">• Protocol-Gating (tshark -z io,phs)</text>
  <text x="399" y="81" fill="#334155" font-family="Inter,sans-serif" font-size="6.9">• Shared Scapy Cache + 25 Plugins (6x)</text>

  <rect x="389" y="104" width="212" height="62" rx="6" fill="#ffffff" stroke="#10b981" stroke-width="1.4"/>
  <text x="399" y="120" fill="#065f46" font-family="Inter,sans-serif" font-size="7.8" font-weight="700">Stage 2 · Adaptive Probes (C1–C6)</text>
  <text x="399" y="134" fill="#334155" font-family="Inter,sans-serif" font-size="6.9">• C1 Hotspot · C2 AD · C3 IoT/OT</text>
  <text x="399" y="147" fill="#334155" font-family="Inter,sans-serif" font-size="6.9">• C4 Cloud · C5 IPv6 · C6 Stealth</text>
  <text x="399" y="159" fill="#64748b" font-family="Inter,sans-serif" font-size="6.5">Policy-Routing table 242 · Read-only</text>

  <rect x="389" y="174" width="212" height="54" rx="6" fill="#ffffff" stroke="#0f766e" stroke-width="1.3"/>
  <text x="399" y="190" fill="#0f766e" font-family="Inter,sans-serif" font-size="7.8" font-weight="700">Phase 5 · Garantierter Rollback</text>
  <text x="399" y="204" fill="#334155" font-family="Inter,sans-serif" font-size="6.9">• MAC, NM &amp; Lease-Restore (finally)</text>
  <text x="399" y="217" fill="#334155" font-family="Inter,sans-serif" font-size="6.9">• UTF-8-Härtung &amp; auto-chown</text>

  <!-- Pfeile Spalte 3 -> 4 -->
  <line x1="601" y1="67" x2="637" y2="67" stroke="#d97706" stroke-width="1.5" marker-end="url(#arr-amber)"/>
  <line x1="601" y1="135" x2="637" y2="128" stroke="#d97706" stroke-width="1.5" marker-end="url(#arr-amber)"/>
  <line x1="601" y1="200" x2="637" y2="195" stroke="#d97706" stroke-width="1.5" marker-end="url(#arr-amber)"/>

  <!-- Spalte 4: Outputs & Suite -->
  <rect x="638" y="38" width="206" height="50" rx="6" fill="#ffffff" stroke="#f59e0b" stroke-width="1.3"/>
  <text x="648" y="54" fill="#92400e" font-family="Inter,sans-serif" font-size="7.7" font-weight="700">Korrelation &amp; Recon-Advisor</text>
  <text x="648" y="67" fill="#334155" font-family="Inter,sans-serif" font-size="6.8">Risk-Score 0–100 · HIGH/MED/LOW</text>
  <text x="648" y="79" fill="#334155" font-family="Inter,sans-serif" font-size="6.8">B1–B5 Writeup · Slice · Diff · tshark</text>

  <rect x="638" y="96" width="206" height="60" rx="6" fill="#ffffff" stroke="#f59e0b" stroke-width="1.3"/>
  <text x="648" y="112" fill="#92400e" font-family="Inter,sans-serif" font-size="7.7" font-weight="700">Reports &amp; Wissensbasis</text>
  <text x="648" y="125" fill="#334155" font-family="JetBrains Mono,monospace" font-size="6.6">A4 PDF · Interactive HTML · MD</text>
  <text x="648" y="138" fill="#334155" font-family="JetBrains Mono,monospace" font-size="6.6">summary.json · events.jsonl</text>
  <text x="648" y="150" fill="#334155" font-family="JetBrains Mono,monospace" font-size="6.6">SQLite: data/dlm_network.db</text>

  <rect x="638" y="164" width="206" height="64" rx="6" fill="#ffffff" stroke="#b45309" stroke-width="1.4"/>
  <text x="648" y="180" fill="#78350f" font-family="Inter,sans-serif" font-size="7.7" font-weight="700">Post-Capture Analyse-Suite</text>
  <text x="648" y="193" fill="#334155" font-family="Inter,sans-serif" font-size="6.8">exports/suite/ Handoff-Bundle:</text>
  <text x="648" y="206" fill="#334155" font-family="Inter,sans-serif" font-size="6.8">Wireshark · tshark · Suricata · Zeek</text>
  <text x="648" y="219" fill="#334155" font-family="Inter,sans-serif" font-size="6.8">Zui/Brim · NetworkMiner · CyberChef</text>
</svg>"""


def build_manual_html() -> str:
    """Erstellt das vollständige Corporate-A4-HTML des `dlm-network`-Manuals."""
    today = datetime.now()
    date_str = today.strftime("%Y-%m-%d")
    doc_id = f"DOC-{today.strftime('%Y-%m%d')}-DLMNET"
    manual_md = PROJECT_ROOT / "MANUAL.md"

    changelog_rows = _parse_changelog_from_manual(manual_md)
    test_status = _parse_test_status(manual_md)
    plugins = get_builtin_analyzers()
    suite_tools = detect_suite_tools()

    # 1. Entscheidungsbaum-Tabelle (live aus DECISION_TREE_CATALOG)
    tree_rows = []
    for item in DECISION_TREE_CATALOG:
        tree_rows.append(
            [
                f"<code>{_hesc(item['id'])}</code>",
                item["stage"],
                _md_inline(item["condition"]),
                _md_inline(item["actions"]),
            ]
        )
    tree_table = _html_table(
        ["Zweig", "Phase / Gruppe", "Auslöser / Scan-Ergebnis", "Automatische Durchführung"],
        tree_rows,
        raw_cols={0, 2, 3},
        nowrap_cols={0},
        col_widths=["8%", "20%", "34%", "38%"],
    )

    # 2. Plugins-Tabelle (live aus get_builtin_analyzers + PLUGIN_PROTOCOL_GATES)
    plugin_rows = []
    for idx, p in enumerate(plugins, start=1):
        gate = p.required_protocols or PLUGIN_PROTOCOL_GATES.get(p.name, set())
        gate_txt = (
            f"<code>{_hesc(', '.join(sorted(gate)[:6]))}</code>"
            if gate
            else _pill("IMMER", "pill-off")
        )
        plugin_rows.append(
            [
                str(idx),
                f"<code>{_hesc(p.name)}</code>",
                gate_txt,
                p.description or p.title,
            ]
        )
    plugins_table = _html_table(
        ["#", "Plugin-ID", "Protocol-Gate", "Hauptfunktion & extrahierte Artefakte"],
        plugin_rows,
        raw_cols={1, 2},
        nowrap_cols={0, 1},
        col_widths=["5%", "22%", "22%", "51%"],
    )

    # 3. Presets-Tabelle (live aus PRESETS)
    preset_rows = []
    for name, spec in sorted(PRESETS.items()):
        mp = f"{spec.get('mode', 'config')} / {spec.get('profile', 'config')}"
        pcnt = len(spec.get("enabled_plugins", []))
        preset_rows.append(
            [
                f"<code>{_hesc(name)}</code>",
                f"<code>{_hesc(mp)}</code>",
                f"{pcnt} Plugins",
                _hesc(spec.get("description", "")),
            ]
        )
    presets_table = _html_table(
        ["Preset", "Modus / Profil", "Umfang", "Einsatzbereich"],
        preset_rows,
        raw_cols={0, 1},
        nowrap_cols={0, 1, 2},
        col_widths=["16%", "22%", "11%", "51%"],
    )

    # 4. CLI-Subcommands (alle 19)
    cli_rows = [
        ["<code>auto [target]</code>", "Vollautomatischer adaptiver Orchestrator (Standard: <code>auto</code>)", "<code>--show-tree</code>, <code>--plan-only</code>, <code>--stealth</code>, <code>--monitor</code>, <code>--dry-run</code>, <code>--simulate-env</code>, <code>--baseline</code>, <code>--merge</code>, <code>-d</code>"],
        ["<code>run</code>", "Manueller Live- oder Dry-Run-Lauf nach <code>target.yaml</code>", "<code>--mode</code>, <code>--profile</code>, <code>--preset</code>, <code>-i</code>, <code>-d</code>, <code>--dry-run</code>"],
        ["<code>analyze &lt;pcap&gt;</code>", "Offline-Forensik auf einer einzelnen PCAP/PCAPNG-Datei", "<code>--preset ctf-pcap</code>, <code>--ssl-keylog</code>, <code>--rules</code>, <code>--flag-regex</code>, <code>--no-export-objects</code>"],
        ["<code>scan</code>", "Rein lesender WLAN-AP-Scan (BSSID, Signal, Freq., Sicherheit)", "<code>-i wlan0</code>"],
        ["<code>diff &lt;a&gt; &lt;b&gt;</code>", "Vergleicht zwei abgeschlossene Läufe (Hosts, Ports, DHCP, Flags)", "<code>--json-out diff.json</code>"],
        ["<code>pcap-diff &lt;a&gt; &lt;b&gt;</code>", "Direkter PCAP-zu-PCAP-Vergleich (Flows, DNS, SNIs, Flags)", "<code>--json-out pdiff.json</code>"],
        ["<code>report &lt;run&gt;</code>", "Rendert JSON/MD/HTML/Interactive-UI/A4-PDF neu", "<code>--redact</code>, <code>--no-pdf</code>"],
        ["<code>check-deps</code>", "Prüft System-Binaries &amp; validiert <code>config/target.yaml</code>", "<code>-c &lt;yaml&gt;</code>"],
        ["<code>presets</code>", "Listet alle 6 vordefinierten Presets auf", "<code>--no-color</code>"],
        ["<code>query</code>", "Durchsucht SQLite-Wissensbasis (<code>data/dlm_network.db</code>)", "<code>--ip</code>, <code>--mac</code>, <code>--port</code>, <code>--sni</code>, <code>--flags</code>, <code>--db</code>"],
        ["<code>watch -i &lt;if&gt;</code>", "Echtzeit-Terminal-Live-Dashboard", "<code>-d &lt;sek&gt;</code>, <code>--save-pcap &lt;prefix&gt;</code>"],
        ["<code>import-nmap &lt;xml&gt;</code>", "Importiert <code>nmap -oX</code>-XML-Ergebnisse", "<code>--merge &lt;run_dir&gt;</code>"],
        ["<code>import-zeek &lt;path&gt;</code>", "Importiert Zeek-Logs (TSV &amp; JSON)", "<code>--redact</code>, <code>--no-pdf</code>"],
        ["<code>import-eve &lt;json&gt;</code>", "Importiert Suricata <code>eve.json</code>", "<code>--redact</code>, <code>--no-pdf</code>"],
        ["<code>import-marauder</code>", "Passiver Flipper-Zero-/ESP32-Marauder-Import", "<code>--list-ports</code>, <code>--live</code>, <code>--mode</code>, <code>-d</code>, <code>--merge</code>"],
        ["<code>suite [run]</code>", "Prüft Suite-Tools, baut Handoff-Bundle &amp; startet optional", "<code>--launch status|wireshark|suricata|zeek</code>"],
        ["<code>batch &lt;dir&gt;</code>", "Multi-PCAP-Ordneranalyse mit Triage-Matrix", "<code>--rules &lt;yaml&gt;</code>, <code>--no-pdf</code>"],
        ["<code>slice &lt;pcap&gt;</code>", "Schneidet Teil-PCAPs nach Filter aus (<code>-o &lt;out&gt;</code>)", "<code>--host</code>, <code>--stream</code>, <code>--vlan</code>, <code>--filter</code>"],
        ["<code>writeup &lt;run&gt;</code>", "Generiert CTF-Markdown-Writeup-Gerüst", "<code>-o writeup.md</code>"],
    ]
    cli_table = _html_table(
        ["Subcommand", "Zweck", "Wichtige Optionen"],
        cli_rows,
        raw_cols={0, 1, 2},
        nowrap_cols={0},
        col_widths=["20%", "38%", "42%"],
    )

    # 5. Live-Ablaufphasen
    phase_rows = [
        ["<code>Stage 0</code>", "<code>orchestrator.py</code>", "Eingabe- &amp; Environment-Erkennung (PCAP, Ordner, Log-Import, Flipper/Marauder oder Live-Interface)."],
        ["<code>Phase 1</code>", "<code>interface_mgr.py</code>", "Sichert Originalzustand; trennt WLAN von NetworkManager &amp; setzt LAA-MAC. Bei <code>iface</code> keine L2-Änderung."],
        ["<code>Phase 2</code>", "<code>interface_mgr.py</code>", "WLAN: strikter Scope-Lock (exakte SSID + BSSID), Assoziation &amp; DHCP-TLV-Capture (Opt. 82/114/121/224–254)."],
        ["<code>Phase 3</code>", "<code>passive_capture.py</code>", "Zeitgesteuerter Mitschnitt mit Live-Fortschrittsbalken, danach Protocol-Gating, Shared Scapy Cache &amp; 25 Plugins."],
        ["<code>Stage 2</code>", "<code>orchestrator.py</code>", "Adaptive Live-Klassifikation in <code>C1–C6</code> und gezielte Auswahl der Ports &amp; Read-only-Probes für Phase 4."],
        ["<code>Phase 4</code>", "<code>metadata_probe.py</code>", "Fehlerisolierte Read-only-Probes im Policy-Routing (<code>table 242</code>): HTTP, TLS, DNS, Ports, Banner, UDP/SNMPv3/NBSTAT/mDNS."],
        ["<code>Phase 5</code>", "<code>interface_mgr.py</code>", "Garantierter Rollback im <code>finally</code>-Block: Prozesse stoppen, Lease freigeben, Original-MAC/NM wiederherstellen, <code>chown</code>."],
        ["<code>Stage 3</code>", "<code>correlator.py</code> / <code>advisor.py</code>", "Asset-Korrelation, Timeline, Risk-Score (0–100), Post-Aktionen (<code>B1–B5</code> inkl. <code>tshark</code>-Deep-Stats), Suite-Bundle, SQLite &amp; Reports."],
    ]
    phases_table = _html_table(
        ["Phase", "Modul", "Aufgabe & technischer Ablauf"],
        phase_rows,
        raw_cols={0, 1, 2},
        nowrap_cols={0, 1},
        col_widths=["12%", "22%", "66%"],
    )

    # 6. Suite-Status (live)
    suite_rows = []
    for t in suite_tools:
        badge = _pill("INSTALLIERT", "pill-up") if t["installed"] else _pill("OPTIONAL", "pill-off")
        suite_rows.append(
            [
                f"<code>{_hesc(t['tool'])}</code>",
                badge,
                t["role"],
                f"<code>{_hesc(t['path'] or t['install_hint'])}</code>",
            ]
        )
    suite_table = _html_table(
        ["Werkzeug", "Status", "Rolle im Workflow", "Pfad / Installation"],
        suite_rows,
        raw_cols={0, 1, 3},
        nowrap_cols={0, 1},
        col_widths=["15%", "13%", "34%", "38%"],
    )

    # 7. Marauder-Allowlist & Hardware-Tabelle
    hw_layers_table = _html_table(
        ["Ebene", "Beispiele", "Typ", "Aufgabe"],
        [
            ["Physischer Adapter", "Laptop-WLAN (<code>wlan0</code>), Ethernet (<code>eth0</code>), USB-Stick, ESP32", _pill("HARDWARE", "pill-info"), "Sendet/empfängt physische Funk- oder Kabelsignale (2,4 / 5 / 6 GHz, RJ45)."],
            ["Treiber &amp; Kernel", "<code>iwlwifi</code>, <code>rtw88</code>, <code>mac80211</code>, Linux-Netzwerkstack", _pill("SOFTWARE", "pill-off"), "Steuert den Hardware-Chip und stellt <code>wlan0</code>/<code>eth0</code> dem OS bereit."],
            ["Recon- &amp; Forensik-Tools", "<code>dlm-network</code>, <code>tshark</code>, <code>tcpdump</code>, <code>iw</code>, Wireshark", _pill("SOFTWARE", "pill-up"), "Erfasst Pakete, orchestriert Workflows, analysiert &amp; reportet Ergebnisse."],
        ],
        raw_cols={0, 1, 2, 3},
        nowrap_cols={0, 2},
        col_widths=["20%", "31%", "12%", "37%"],
    )

    allow_cmds_html = ", ".join(f"<code>{_hesc(c)}</code>" for c in sorted(ALLOWED_PASSIVE_COMMANDS))

    # 8. System-Tools
    sys_tools_table = _html_table(
        ["Tool / Paket", "Einsatz in dlm-network"],
        [
            ["<code>tshark</code> / <code>tcpdump</code>", "Primäre Capture-Engine (<code>.pcapng</code>), <code>io,phs</code>-Gating, Dissektion, Objekt-Export, Slicing; <code>tcpdump</code> als Fallback."],
            ["<code>scapy</code> (Python)", "Primärer DHCP-TLV-Parser, Shared-Packet-Cache für Carving, Flag-Scanner, Decoder-Chain, Binary-Profiler &amp; VoIP-RTP."],
            ["<code>ip</code>, <code>iw</code>, <code>wpa_supplicant</code>, <code>dhclient</code>", "Interface-Status, LAA-MAC, Policy-Routing (<code>table 242</code>), WLAN-Scan, Scope-Lock-Assoziation &amp; DHCP-Lease."],
            ["<code>nmcli</code>, <code>systemctl</code>", "Sauberes Trennen und Wiederherstellen von NetworkManager in Phase 1 &amp; Phase 5."],
            ["<code>dig</code>, <code>curl</code>, <code>openssl</code>", "DNS (PTR/TXT/SRV/AXFR/DNSSEC/Split-Horizon), HTTP/RFC-8908-Checks, Zertifikate &amp; TLS-/STARTTLS-Audit."],
            ["<code>traceroute</code>, <code>ping</code>, <code>snmpget/walk</code>, <code>ldapsearch</code>", "Pfadanalyse (UDP/ICMP/TCP-SYN-443), Path-MTU, Client-Isolation, SNMPv2c-MIB &amp; LDAP RootDSE."],
            ["<code>pyserial</code>, <code>file</code>, <code>chromium</code>, <code>rich</code>, <code>PyYAML</code>", "Flipper-/Marauder-USB-Serial, Dateityp-Erkennung, A4-PDF-Rendering, Terminal-UI/Progress-Bars &amp; YAML-Rules."],
        ],
        raw_cols={0, 1},
        col_widths=["30%", "70%"],
    )

    changelog_table = _html_table(
        ["Version", "Stand", "Schwerpunkte & Patches"],
        changelog_rows,
        raw_cols={0, 2},
        nowrap_cols={0, 1},
        col_widths=["18%", "12%", "70%"],
    )

    svg_diagram = _build_architecture_svg()
    sim_list = ", ".join(f"<code>{_hesc(s)}</code>" for s in SIMULATABLE_ENVIRONMENTS)

    return f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<title>dlm-network v{_hesc(__version__)} — Benutzer-, Betriebs- &amp; Architektur-Manual</title>
<style>
  @page {{ size: A4 portrait; margin: 9mm 12mm 10mm 12mm; }}
  * {{ box-sizing: border-box; -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }}
  body {{
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    color: #0f172a;
    background: #ffffff;
    font-size: 7.9pt;
    line-height: 1.32;
    margin: 0;
    padding: 0;
  }}
  .report-header {{
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
    color: #f8fafc;
    padding: 14px 18px;
    border-radius: 8px;
    margin-bottom: 9px;
    border-left: 6px solid #10b981;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
  }}
  .report-header .title-block h1 {{
    margin: 0 0 3px 0;
    font-size: 13.4pt;
    font-weight: 800;
    letter-spacing: -0.3px;
    color: #ffffff;
  }}
  .report-header .title-block .subtitle {{
    margin: 0;
    font-size: 8.3pt;
    color: #94a3b8;
    font-weight: 500;
  }}
  .report-header .badge-block {{ text-align: right; flex-shrink: 0; }}
  .status-badge {{
    display: inline-block;
    background: #10b981;
    color: #064e3b;
    font-weight: 800;
    font-size: 7.8pt;
    padding: 4px 10px;
    border-radius: 999px;
    letter-spacing: 0.4px;
    text-transform: uppercase;
    white-space: nowrap;
  }}
  .inc-id {{
    display: block;
    margin-top: 4px;
    font-family: 'JetBrains Mono', 'Fira Code', monospace;
    font-size: 7.7pt;
    color: #cbd5e1;
    white-space: nowrap;
  }}
  h2 {{
    font-size: 9.8pt;
    font-weight: 700;
    color: #0f172a;
    margin: 8px 0 4px 0;
    padding-bottom: 2px;
    border-bottom: 2px solid #e2e8f0;
    display: flex;
    align-items: center;
    gap: 7px;
    break-after: avoid;
    page-break-after: avoid;
  }}
  h2 .sec-num {{
    background: #0f172a;
    color: #ffffff;
    font-size: 7.4pt;
    padding: 2px 6px;
    border-radius: 4px;
    font-weight: 700;
  }}
  h3 {{
    font-size: 8.3pt;
    font-weight: 700;
    color: #1e293b;
    margin: 6px 0 2px 0;
    break-after: avoid;
    page-break-after: avoid;
  }}
  p {{ margin: 0 0 4px 0; }}
  ul, ol {{ margin: 2px 0 5px 16px; padding: 0; }}
  li {{ margin-bottom: 2px; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin-bottom: 5px;
    font-size: 7.15pt;
    table-layout: fixed;
  }}
  thead {{ display: table-header-group; }}
  th, td {{
    border: 1px solid #cbd5e1;
    padding: 2.4px 5px;
    text-align: left;
    vertical-align: top;
    word-wrap: break-word;
    overflow-wrap: anywhere;
  }}
  th {{ background: #f1f5f9; color: #0f172a; font-weight: 700; }}
  td.nowrap {{ white-space: nowrap; overflow-wrap: normal; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  .meta-table td:first-child {{ width: 24%; font-weight: 700; background: #f1f5f9; color: #1e293b; }}
  .meta-table td:last-child {{ background: #ffffff; }}
  .callout {{
    background: #f0fdf4;
    border: 1px solid #bbf7d0;
    border-left: 4px solid #16a34a;
    border-radius: 6px;
    padding: 5.5px 9px;
    margin: 5px 0;
    font-size: 7.5pt;
  }}
  .callout-warn {{
    background: #eff6ff;
    border: 1px solid #bfdbfe;
    border-left: 4px solid #2563eb;
    border-radius: 6px;
    padding: 5.5px 9px;
    margin: 5px 0;
    font-size: 7.5pt;
  }}
  .callout-title {{ font-weight: 700; color: #0f172a; margin-bottom: 2px; }}
  .diagram-box {{
    border: 1px solid #cbd5e1;
    background: #f8fafc;
    border-radius: 6px;
    padding: 6px;
    margin: 4px 0 3px 0;
  }}
  .caption {{
    font-size: 7pt;
    color: #64748b;
    text-align: center;
    margin-bottom: 5px;
    font-style: italic;
  }}
  pre {{
    background: #0f172a;
    color: #e2e8f0;
    font-family: 'JetBrains Mono', 'Fira Code', monospace;
    font-size: 6.55pt;
    line-height: 1.30;
    padding: 5.5px 9px;
    border-radius: 6px;
    border-left: 3px solid #10b981;
    margin: 3px 0 5px 0;
    white-space: pre-wrap;
    word-break: break-word;
    page-break-inside: avoid;
  }}
  code {{
    font-family: 'JetBrains Mono', 'Fira Code', monospace;
    font-size: 6.8pt;
    background: #f1f5f9;
    color: #0f172a;
    padding: 0.5px 3.5px;
    border-radius: 3px;
    border: 1px solid #e2e8f0;
  }}
  .toc-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 3px 16px;
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 6px 10px;
    margin: 4px 0 7px 0;
    font-size: 7.4pt;
  }}
  .toc-grid span {{ color: #1e293b; }}
  .toc-grid b {{ color: #0f172a; font-family: 'JetBrains Mono', monospace; font-size: 7pt; margin-right: 4px; }}
  .kpi-row {{
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 6px;
    margin: 5px 0 7px 0;
  }}
  .kpi-card {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-top: 3px solid #0f172a;
    border-radius: 5px;
    padding: 5px 7px;
    text-align: center;
  }}
  .kpi-card.green {{ border-top-color: #10b981; }}
  .kpi-card .num {{ font-family: 'JetBrains Mono', monospace; font-size: 12pt; font-weight: 800; color: #0f172a; line-height: 1.1; }}
  .kpi-card .lbl {{ font-size: 6.6pt; color: #475569; margin-top: 1px; text-transform: uppercase; letter-spacing: 0.3px; }}
  .page-break {{ page-break-before: always; }}
  tr, .callout, .callout-warn, .diagram-box, .toc-grid, .kpi-row {{ page-break-inside: avoid; }}
  .pill-up {{ background: #dcfce7; color: #166534; font-weight: 700; padding: 1px 5px; border-radius: 4px; font-size: 6.5pt; white-space: nowrap; }}
  .pill-info {{ background: #dbeafe; color: #1e40af; font-weight: 700; padding: 1px 5px; border-radius: 4px; font-size: 6.5pt; white-space: nowrap; }}
  .pill-warn {{ background: #fef3c7; color: #92400e; font-weight: 700; padding: 1px 5px; border-radius: 4px; font-size: 6.5pt; white-space: nowrap; }}
  .pill-sev {{ background: #fee2e2; color: #991b1b; font-weight: 700; padding: 1px 5px; border-radius: 4px; font-size: 6.5pt; white-space: nowrap; }}
  .pill-off {{ background: #f1f5f9; color: #475569; font-weight: 700; padding: 1px 5px; border-radius: 4px; font-size: 6.5pt; white-space: nowrap; }}
  .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
  .footer-note {{
    margin-top: 8px;
    padding-top: 5px;
    border-top: 1px solid #cbd5e1;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    font-size: 6.8pt;
    color: #64748b;
  }}
  .footer-note span {{ white-space: nowrap; }}
</style>
</head>
<body>

  <!-- SEITE 1: HEADER, METADATEN, ÜBERBLICK & SCHNELLSTART -->
  <div class="report-header">
    <div class="title-block">
      <h1>DLM-NETWORK — BENUTZER-, BETRIEBS- &amp; ARCHITEKTUR-MANUAL</h1>
      <p class="subtitle">Adaptive Enterprise-, WLAN-/Captive-Portal-, Hardware-Sensor- &amp; CTF-PCAP-Forensik-Workbench</p>
    </div>
    <div class="badge-block">
      <span class="status-badge">V{_hesc(__version__)} · AKTUELL</span>
      <span class="inc-id">{_hesc(doc_id)}</span>
    </div>
  </div>

  <table class="meta-table">
    <tbody>
      <tr><td>Dokument-ID &amp; Stand</td><td><code>{_hesc(doc_id)}</code> &middot; Ausgabedatum: {_hesc(date_str)} &middot; Paketversion: <strong>v{_hesc(__version__)}</strong></td></tr>
      <tr><td>Installationspfad &amp; CLI</td><td><code>/home/user/dlm-network</code> &middot; Wrapper: <code>/home/user/.local/bin/dlm-network</code> (Alias: <code>kbo</code>)</td></tr>
      <tr><td>Paket- &amp; Quellstruktur</td><td>Standard-Python-<code>src/</code>-Layout (<code>src/dlm_network/</code>), dynamische <code>PROJECT_ROOT</code>-Auflösung, <code>pyproject.toml</code> &amp; <code>Makefile</code></td></tr>
      <tr><td>Validierung &amp; Qualität</td><td>{_pill(test_status, 'pill-up')} &nbsp; Living-Manual-Pflicht via <code>GEMINI.md</code> &amp; <code>make manual</code></td></tr>
      <tr><td>Sicherheitsmodell</td><td>Strikt autorisierte Diagnose / Passiv- &amp; Read-only-Recon &middot; Kein Exploit &middot; Kein Brute-Force &middot; WLAN-Scope-Lock</td></tr>
    </tbody>
  </table>

  <div class="kpi-row">
    <div class="kpi-card green"><div class="num">31</div><div class="lbl">Entscheidungszweige</div></div>
    <div class="kpi-card green"><div class="num">{len(plugins)}</div><div class="lbl">PCAP-Plugins</div></div>
    <div class="kpi-card"><div class="num">19</div><div class="lbl">CLI-Subcommands</div></div>
    <div class="kpi-card"><div class="num">{len(PRESETS)}</div><div class="lbl">Scan-Presets</div></div>
    <div class="kpi-card"><div class="num">v{_hesc(__version__)}</div><div class="lbl">Final / Patch-Stand</div></div>
  </div>

  <div class="toc-grid">
    <span><b>01</b>Überblick, Hardware/Software &amp; Schnellstart</span>
    <span><b>05</b>Aktive Probes, Recon-Advisor &amp; Artefakte</span>
    <span><b>02</b>Architektur &amp; adaptiver Entscheidungsbaum</span>
    <span><b>06</b>Flipper Zero &amp; ESP32 Marauder (Python-Importer)</span>
    <span><b>03</b>CLI-Befehlsreferenz, Modi, Profile &amp; Presets</span>
    <span><b>07</b>Post-Capture-Analyse-Suite &amp; System-Tools</span>
    <span><b>04</b>Alle 25 PCAP-Analyzer-Plugins &amp; Engine</span>
    <span><b>08</b>Changelog, Konfiguration &amp; Troubleshooting</span>
  </div>

  <h2><span class="sec-num">01</span> Überblick, Hardware-vs.-Software &amp; Schnellstart</h2>
  <p><code>dlm-network</code> ist ein vollautomatisches, modulares Framework für autorisierte Netzwerk-, WLAN-/Captive-Portal-, Enterprise-AD-, IoT-/OT- und CTF-PCAP-Analysen. Es kombiniert zeitgesteuerte passive Mitschnitte, eine High-Speed-Plugin-Engine mit Protocol-Gating, selektive Read-only-Probes, externe Hardware-Sensoren (Flipper Zero &amp; ESP32 Marauder) sowie standardisierte Report-Artefakte (A4-PDF, Interactive HTML, Markdown, JSONL &amp; SQLite).</p>

  <h3>1.1 Ist der Laptop-Adapter Hardware oder Software?</h3>
  {hw_layers_table}

  <h3>1.2 Installation, <code>sudo</code>-Aufruf &amp; die 6 wichtigsten Befehle</h3>
  <div class="callout-warn">
    <div class="callout-title">Wichtiger Hinweis zu <code>sudo</code> (<code>secure_path</code>)</div>
    <code>sudo</code> setzt <code>$PATH</code> zurück und findet <code>~/.local/bin/dlm-network</code> sonst nicht. Entweder mit vollem Pfad starten oder einmalig systemweit verlinken:
    <code>sudo ln -sf /home/user/.local/bin/dlm-network /usr/local/bin/dlm-network</code>
  </div>
<pre># Installation / Aktualisierung der CLI-Wrapper (~/.local/bin/dlm-network + Alias kbo)
make install

# 1. Vollautomatischer Live-Lauf (erkennt Interface, Environment C1–C6 &amp; Rollback automatisch)
sudo /home/user/.local/bin/dlm-network auto -d 60

# 2. Vollautomatisch auf PCAP, PCAP-Ordner, Nmap-/Zeek-/Suricata-Logs oder Marauder-Log
dlm-network auto capture.pcapng --baseline baseline.pcap

# 3. Entscheidungsbaum anzeigen oder Ziel vorab ohne Ausführung klassifizieren
dlm-network auto --show-tree
dlm-network auto --plan-only

# 4. Zwei PCAPs direkt vergleichen (Hosts, Flows, DNS, TLS-SNIs, Flags, Paket-Delta)
dlm-network pcap-diff before.pcap after.pcap --json-out diff.json

# 5. Persistente SQLite-Wissensbasis (data/dlm_network.db) durchsuchen
dlm-network query --port 445
dlm-network query --flags

# 6. Bestehenden Lauf anonymisiert (--redact) neu rendern &amp; Manual-PDF aktualisieren
dlm-network report /home/user/dlm-network/data/runs/&lt;run_id&gt; --redact
make manual</pre>

  <div class="callout">
    <div class="callout-title">Projektstruktur &amp; Living-Manual-Konzept</div>
    Zentrale Ordner unter <code>/home/user/dlm-network</code>: <code>src/dlm_network/</code> (Kern + <code>analyzers/</code> + <code>importers/</code>), <code>config/</code> (<code>target.yaml</code>, <code>target.yaml.example</code>, <code>rules.yaml</code>), <code>docs/</code> (PDF-/HTML-Manual &amp; Hardware-Guide), <code>scripts/</code> (<code>install.sh</code>, <code>build_manual_pdf.py</code>), <code>tests/</code>, <code>data/</code> (<code>dlm_network.db</code>, <code>runs/</code>), <code>reports/</code> und <code>logs/</code>.
  </div>

  <!-- SEITE 2: ARCHITEKTUR & ENTSCHEIDUNGSBAUM -->
  <div class="page-break"></div>

  <h2><span class="sec-num">02</span> Gesamtarchitektur &amp; adaptiver Entscheidungsbaum</h2>
  <div class="diagram-box">{svg_diagram}</div>
  <div class="caption">Abbildung 1: End-to-End-Architektur und adaptiver 31-Zweig-Entscheidungsbaum von dlm-network v{_hesc(__version__)}</div>

  <h3>2.1 Ablaufphasen eines Live-Laufs (<code>dlm-network auto</code> / <code>run</code>)</h3>
  {phases_table}

  <h3>2.2 Vollständige Entscheidungsbaum-Matrix (alle {len(DECISION_TREE_CATALOG)} Zweige)</h3>
  {tree_table}
  <p><strong>Sichere Simulation aller 10 Live-Zweige (ohne Netzwerkänderung):</strong> <code>dlm-network auto --simulate-env &lt;env&gt;</code> mit {sim_list}.</p>

  <!-- SEITE 3: CLI, MODI, PROFILE & PRESETS -->
  <div class="page-break"></div>

  <h2><span class="sec-num">03</span> CLI-Befehlsreferenz, Modi, Profile &amp; Presets</h2>
  <p>Globale Flags vieler Subcommands: <code>-c/--config &lt;yaml&gt;</code>, <code>--no-pdf</code>, <code>--no-color</code>, <code>--redact</code> (anonymisiert MACs &amp; persönliche Gerätenamen), <code>-v/--verbose</code>.</p>
  {cli_table}

  <div class="two-col">
    <div>
      <h3>3.1 Eingangsmodi (<code>target.mode</code>)</h3>
      <ul>
        <li><code>wifi-open</code>: Offenes Test-WLAN (LAA-MAC, Scope-Lock SSID+BSSID, DHCP-TLV, garantierter Rollback).</li>
        <li><code>wifi-psk</code>: WPA2/WPA3-Personal Test-WLAN (PSK via <code>target.wifi_psk</code> oder Env <code>DLM_WIFI_PSK</code> / Fallback <code>KBO_WIFI_PSK</code>).</li>
        <li><code>iface</code>: Bestehendes Interface / VPN / Labor-VLAN (<code>eth0</code>, <code>tun0</code>, <code>wg0</code>, <code>br0</code>) ohne MAC-/WLAN-Änderung.</li>
        <li><code>wifi-monitor</code>: Rein passiver 802.11-Monitor-Mode (AP-IEs, Hidden SSIDs, PNLs, 0 % Injektion).</li>
        <li><code>pcap-offline</code>: Reine Offline-Auswertung von <code>.pcap</code>/<code>.pcapng</code>-Dateien.</li>
      </ul>
    </div>
    <div>
      <h3>3.2 Aktivitätsprofile (<code>target.profile</code>)</h3>
      <ul>
        <li><code>passive</code>: Strikt 100 % passiv (Phase 4 wird vollständig übersprungen, 0 aktive Pakete).</li>
        <li><code>recon</code>: Minimal-invasiv (HTTP/RFC-8908, TLS-Zertifikat, Read-only-DNS, paralleler rate-limitierter TCP-Port-Check).</li>
        <li><code>ctf-active</code>: Erweiterte Read-only-Labordiagnose (Banner, Mini-<code>-sV</code>, TLS/STARTTLS-Audit, HTTP-Triage, Cloud-APIs, LDAP RootDSE, UDP/SNMPv3/NBSTAT/mDNS, AXFR/DNSSEC, Client-Isolation, Egress-Matrix, Path-MTU, Traceroute).</li>
      </ul>
    </div>
  </div>

  <h3>3.3 Vordefinierte Scan- &amp; Forensik-Presets (<code>--preset</code>)</h3>
  {presets_table}

  <h2><span class="sec-num">04</span> Alle {len(plugins)} PCAP-Analyzer-Plugins &amp; High-Speed Engine</h2>
  <div class="callout">
    <div class="callout-title">Performance-Architektur (seit v7.0)</div>
    <strong>1. Single-Pass Protocol-Gating:</strong> Einmaliges <code>tshark -q -z io,phs</code> vor dem Plugin-Start überspringt irrelevante Basis-Dissektoren &amp; Plugins in <code>0 ms</code> (<code>skipped_by_protocol_gate=True</code>). &nbsp;
    <strong>2. Shared Scapy Cache:</strong> <code>ctx.get_scapy_packets()</code> liest das PCAP thread-sicher genau einmal (Limit: 50.000 Pakete). &nbsp;
    <strong>3. Parallel-Runner:</strong> Bis zu 6 Worker im <code>ThreadPoolExecutor</code> (Benchmark: <strong>1,31 s/Test</strong> statt 2,73 s/Test).
  </div>
  {plugins_table}

  <!-- SEITE 4: PHASE 4, ADVISOR, ARTEFAKTE & FLIPPER/MARAUDER -->
  <div class="page-break"></div>

  <h2><span class="sec-num">05</span> Aktive Probes, Recon-Advisor &amp; erzeugte Artefakte</h2>
  <div class="two-col">
    <div>
      <h3>5.1 Aktive Read-only Recon-Probes (Phase 4)</h3>
      <ul>
        <li><strong>Captive Portal &amp; HTTP:</strong> Multi-Endpoint-Check, DHCP-DNS (<code>--resolve</code>), RFC-8908-API, HTTP-Triage (Server, Title, Favicon-MMH3, <code>OPTIONS</code>, <code>robots.txt</code>, <code>.well-known</code>), WPAD/PAC &amp; Transparent-Proxy-Header.</li>
        <li><strong>TLS &amp; Kryptografie:</strong> Zertifikats-Auslese (CN, Issuer, SANs, SHA-256) &amp; TLS-1.0–1.3-/STARTTLS-Audit (Ports 21/25/110/143/389/587, ALPN, Kettenlänge).</li>
        <li><strong>DNS:</strong> PTR, TXT, SRV, <code>version.bind</code>, SOA/NS/MX/AAAA, AXFR-Test, DNSSEC (<code>DNSKEY</code>/<code>DS</code>) &amp; Split-Horizon.</li>
        <li><strong>Ports &amp; Services:</strong> Rate-limitierter TCP-Connect-Scan, Banner, SSH-KEXINIT, SMBv2-Negotiate, MySQL, Redis, Memcached, SMTP, FTP, Cloud-APIs (Docker/K8s/etcd/Consul) &amp; LDAP RootDSE.</li>
        <li><strong>UDP, Discovery &amp; Pfad:</strong> NTP-Stratum, SNMPv2c-MIB, <strong>SNMPv3 EngineID</strong> (RFC 3414: PEN, MAC, Boots, Uptime), <strong>NetBIOS NBSTAT</strong> (<code>137/udp</code>), <strong>aktiver mDNS-Browse</strong> (<code>224.0.0.251:5353</code>), UPnP-XML, Client-Isolation, Egress-Matrix, Path-MTU, IPv6-Neighbors, Traceroute (UDP/TCP-SYN-443) &amp; ASN-Enrichment.</li>
      </ul>
    </div>
    <div>
      <h3>5.2 Recon-Advisor &amp; Risk-Scoring (<code>advisor.py</code>)</h3>
      <p>Deterministische Gewichtung: {_pill('HIGH = 25', 'pill-sev')} {_pill('MEDIUM = 12', 'pill-warn')} {_pill('LOW = 5', 'pill-info')} {_pill('INFO = 0', 'pill-off')} (gedeckelt bei 100).</p>
      <ul>
        <li><code>CRITICAL</code> (&ge; 60 oder &ge; 2 HIGH) &middot; <code>HIGH</code> (&ge; 25 oder &ge; 1 HIGH) &middot; <code>MEDIUM</code> (&ge; 12 oder &ge; 1 MEDIUM) &middot; <code>LOW</code> (&gt; 0) &middot; <code>INFO</code> (0).</li>
        <li>Erkennt Klartext-Credentials, ARP-Konflikte, IPv6 Rogue-RA, deaktiviertes SMB-Signing, Interactive Shells, offene Cloud-APIs, DNS AXFR, IKEv1 Aggressive Mode, Covert Channels, schwaches TLS 1.0/1.1, deaktivierte Client-Isolation, YAML-Rule-Alerts, WPAD, EUI-64-Leaks, asymmetrisches Routing, Hidden SSIDs &amp; Flags.</li>
      </ul>
      <h3>5.3 Ausgabedateien pro Lauf</h3>
      <ul>
        <li><code>data/runs/&lt;id&gt;/summary.json</code> &amp; <code>passive_capture.pcapng</code></li>
        <li><code>exports/</code>: <code>assets.csv</code>, <code>events.jsonl</code>, <code>targets.txt</code>, <code>topology.{{dot,mmd}}</code>, <code>suite/*</code></li>
        <li>Auto-Artefakte: <code>writeup_&lt;id&gt;.md</code> (<code>B1</code>), <code>evidence_focus.pcapng</code> (<code>B2</code>), <code>auto_diff.json</code> (<code>B3</code>)</li>
        <li><code>reports/report_&lt;id&gt;.{{md,html,pdf,_interactive.html}}</code> &amp; <code>data/dlm_network.db</code></li>
      </ul>
    </div>
  </div>

  <h2><span class="sec-num">06</span> Hardware-Verbund: Flipper Zero &amp; ESP32 Marauder</h2>
  <p><strong>Empfohlener Ansatz (Hybrid):</strong> Bestehende Flipper-/Marauder-Firmware beibehalten und über den eingebauten Python-Importer <code>src/dlm_network/importers/esp32_marauder.py</code> passiv in <code>dlm-network</code> anbinden. Der ESP32 fungiert als unabhängiger <strong>2,4-GHz-/BLE-Zusatzsensor</strong>, während der Laptop-Adapter (5/6 GHz, voller Nutzdaten-Verkehr) ungestört arbeitet.</p>

  <div class="callout-warn">
    <div class="callout-title">Erlaubte rein passive Marauder-Kommandos (Code-Allowlist)</div>
    Ausschließlich {allow_cmds_html}. Jegliche Deauth-, Jamming-, Beacon-Spam- oder Angriffskommandos werden in <code>capture_marauder_serial()</code> sofort mit <code>ValueError</code> blockiert.
  </div>

  <h3>6.1 Einrichtung &amp; 3 konkrete Praxis-Workflows</h3>
<pre># Vorbereitung: pyserial prüfen &amp; optional Benutzer in Gruppe dialout aufnehmen (ohne sudo)
python3 -c "import serial; print(serial.__version__)"
sudo usermod -aG dialout "$USER"          # Danach neu anmelden
dlm-network import-marauder --list-ports  # Angeschlossene Flipper-/ESP32-Ports anzeigen

# Workflow A — Live über USB-Serial (parallel zum Laptop-Lauf auf Terminal 1!)
sudo /home/user/.local/bin/dlm-network auto -d 60
dlm-network import-marauder --live /dev/ttyACM0 --mode scanap -d 20
dlm-network import-marauder --live /dev/ttyACM0 --mode sniffbt -d 20 \
  --merge /home/user/dlm-network/data/runs/&lt;run_id&gt;

# Workflow B — Gespeicherte Marauder-Logs (.log/.txt/.json) &amp; Flipper-Dateien (.sub/.nfc/.rfid)
dlm-network auto marauder_scan.log        # Erkennt automatisch Zweig A3.4!
dlm-network auto gate_info.sub            # Flipper-Metadaten (Typ, Freq., Protokoll/UID)
dlm-network import-marauder marauder_scan.log --merge /home/user/dlm-network/data/runs/&lt;run_id&gt;

# Workflow C — Vom Marauder auf microSD gespeicherte .pcap direkt auswerten (Zweig A1.1)
dlm-network auto /pfad/zu/beacon_0.pcap</pre>
  <p><strong>Hinweise:</strong> Beim Flipper Zero als Brücke <code>Apps &rarr; GPIO &rarr; USB-UART Bridge</code> öffnen. Klassische ESP32-Boards sind auf <strong>2,4 GHz</strong> beschränkt; für 5/6 GHz und vollständige TCP-/SMB-/TLS-Mitschnitte bleibt der Laptop-Adapter mit <code>tshark</code> primär. Ausführliche Details: <code>docs/hardware_and_analysis_suite.md</code>.</p>

  <!-- SEITE 5: POST-CAPTURE SUITE, SYSTEM-TOOLS, CHANGELOG & TROUBLESHOOTING -->
  <div class="page-break"></div>

  <h2><span class="sec-num">07</span> Post-Capture-Analyse-Suite &amp; System-Tools</h2>
  <p>Statt Wireshark, Suricata oder Zeek neu zu schreiben, erzeugt <code>dlm-network</code> bei jedem Lauf automatisch ein fertiges Handoff-Bundle unter <code>exports/suite/</code> (<code>suite_handoff.md</code>, kontextbezogene <code>wireshark_filters.txt</code>, <code>open_wireshark.sh</code>, <code>run_suricata.sh</code>, <code>run_zeek.sh</code>).</p>
  {suite_table}
<pre># Suite-Status prüfen, Handoff-Bundle aktualisieren &amp; Tools direkt starten
dlm-network suite
dlm-network suite /home/user/dlm-network/data/runs/&lt;run_id&gt; --launch wireshark
dlm-network suite /home/user/dlm-network/data/runs/&lt;run_id&gt; --launch suricata
dlm-network suite /home/user/dlm-network/data/runs/&lt;run_id&gt; --launch zeek

# JSONL-Funde schnell mit jq filtern
jq 'select(.event_type=="flag" or .event_type=="credential")' \
  /home/user/dlm-network/data/runs/&lt;run_id&gt;/exports/events.jsonl</pre>

  <h3>7.1 Kurz-Übersicht der intern genutzten System-Tools</h3>
  {sys_tools_table}

  <h2><span class="sec-num">08</span> Versions-, Patch- &amp; Final-Stand, Konfiguration &amp; Troubleshooting</h2>
  {changelog_table}

  <div class="two-col">
    <div>
      <h3>8.1 Konfiguration &amp; Sicherheitsgrenzen</h3>
      <ul>
        <li><code>config/target.yaml</code>: Ziel-Interface, Modus, Profil, Scope-Lock (<code>target_ssid</code> + <code>target_bssid</code>), Dauer, Plugins, Ports &amp; Timeouts (nicht in Git).</li>
        <li><code>config/target.yaml.example</code>: Saubere Vorlage ohne reale Zielwerte.</li>
        <li><code>config/rules.yaml</code>: Deklarative YAML-Detection-Rules.</li>
        <li><strong>Scope-Lock:</strong> Ohne gültige SSID + BSSID verbindet sich <code>auto</code> niemals automatisch mit einem WLAN (wechselt sicher in Zweig <code>A4.4</code>).</li>
        <li><strong>UTF-8-Sicherheit:</strong> Alle <code>subprocess</code>-Textaufrufe nutzen <code>encoding="utf-8", errors="replace"</code>.</li>
      </ul>
    </div>
    <div>
      <h3>8.2 Häufige Fragen &amp; Troubleshooting</h3>
      <ul>
        <li><strong><code>sudo: dlm-network: command not found</code>:</strong> Mit vollem Pfad <code>sudo /home/user/.local/bin/dlm-network ...</code> ausführen oder nach <code>/usr/local/bin/dlm-network</code> verlinken.</li>
        <li><strong><code>Permission denied</code> bei <code>/dev/ttyACM0</code>:</strong> <code>sudo usermod -aG dialout "$USER"</code> und neu anmelden.</li>
        <li><strong>TLS-Klartext in PCAPs:</strong> Browser-<code>SSLKEYLOGFILE</code> via <code>--ssl-keylog &lt;file&gt;</code> übergeben.</li>
        <li><strong>Selbsttest &amp; PDF-Manual erneuern:</strong> <code>make test</code> bzw. <code>make manual</code>.</li>
      </ul>
    </div>
  </div>

  <div class="footer-note">
    <span>Erstellt für: Homelab &amp; Infrastructure Operations (dlm-network)</span>
    <span>Dokument-Revision: v{_hesc(__version__)} &middot; Stand {_hesc(date_str)}</span>
    <span>Klassifizierung: Internes Benutzer- &amp; Betriebs-Manual</span>
  </div>
</body>
</html>
"""


def build_manual_pdf(output_pdf: Path | None = None, output_html: Path | None = None) -> tuple[Path, Path | None]:
    """Schreibt das HTML-Manual und rendert das PDF via Headless Chrome/Chromium."""
    html_path = output_html or (PROJECT_ROOT / "docs" / "dlm-network_manual.html")
    pdf_path = output_pdf or (PROJECT_ROOT / "docs" / "dlm-network_manual.pdf")
    html_path.parent.mkdir(parents=True, exist_ok=True)
    pdf_path.parent.mkdir(parents=True, exist_ok=True)

    html_doc = build_manual_html()
    html_path.write_text(html_doc, encoding="utf-8")

    chrome_bin = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome_bin:
        print(f"[WARN] Weder google-chrome noch chromium gefunden — nur HTML geschrieben: {html_path}", file=sys.stderr)
        return html_path, None

    with tempfile.TemporaryDirectory(prefix="dlm_manual_chrome_") as tmp_profile:
        cmd = [
            chrome_bin,
            "--headless",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-crash-reporter",
            "--no-pdf-header-footer",
            f"--user-data-dir={tmp_profile}",
            f"--crash-dumps-dir={tmp_profile}",
            f"--print-to-pdf={pdf_path}",
            html_path.resolve().as_uri(),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, check=False)
    if proc.returncode != 0 or not pdf_path.is_file():
        print(f"[ERROR] PDF-Rendering fehlgeschlagen (rc={proc.returncode}): {proc.stderr.strip()}", file=sys.stderr)
        return html_path, None

    return html_path, pdf_path


def main() -> int:
    html_p, pdf_p = build_manual_pdf()
    print(f"HTML: {html_p}")
    if pdf_p:
        print(f"PDF : {pdf_p} ({pdf_p.stat().st_size / 1024:.1f} KB)")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
