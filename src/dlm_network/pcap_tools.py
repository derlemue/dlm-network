"""PCAP-Slicer (`dlm-network slice`), CTF-Writeup-Generator (`dlm-network writeup`) & JSONL/NDJSON-Export (dlm-network v6)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional


def _count_pcap_packets(pcap_path: Path) -> int:
    if not pcap_path.is_file() or not shutil.which("tshark"):
        return 0
    proc = subprocess.run(
        ["tshark", "-r", str(pcap_path), "-T", "fields", "-e", "frame.number"],
        capture_output=True,
        text=True, encoding="utf-8", errors="replace",
        timeout=60,
        check=False,
    )
    return len([ln for ln in proc.stdout.splitlines() if ln.strip()]) if proc.returncode == 0 else 0


def slice_pcap(
    input_pcap: Path,
    output_pcap: Path,
    host: Optional[str] = None,
    tcp_stream: Optional[int] = None,
    vlan_id: Optional[int] = None,
    display_filter: Optional[str] = None,
) -> dict[str, Any]:
    """Schneidet gezielt Teil-PCAPs nach Host, TCP-Stream, VLAN oder Display-Filter via tshark aus."""
    if not input_pcap.is_file():
        raise FileNotFoundError(f"Eingabe-PCAP nicht gefunden: {input_pcap}")
    if not shutil.which("tshark"):
        raise RuntimeError("'tshark' ist für `dlm-network slice` erforderlich.")

    clauses: list[str] = []
    if host:
        clauses.append(f"ipv6.addr == {host}" if ":" in host else f"ip.addr == {host}")
    if tcp_stream is not None:
        clauses.append(f"tcp.stream eq {tcp_stream}")
    if vlan_id is not None:
        clauses.append(f"vlan.id == {vlan_id}")
    if display_filter:
        clauses.append(f"({display_filter})")

    if not clauses:
        raise ValueError("Mindestens ein Filter (--host, --stream, --vlan oder --filter) erforderlich.")

    combined_filter = " and ".join(clauses)
    output_pcap.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["tshark", "-r", str(input_pcap), "-Y", combined_filter, "-F", "pcapng", "-w", str(output_pcap)],
        capture_output=True,
        text=True, encoding="utf-8", errors="replace",
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"tshark slice fehlgeschlagen: {proc.stderr.strip()}")

    return {
        "input_pcap": str(input_pcap.resolve()),
        "output_pcap": str(output_pcap.resolve()),
        "filter_used": combined_filter,
        "input_packets": _count_pcap_packets(input_pcap),
        "output_packets": _count_pcap_packets(output_pcap),
    }


def export_jsonl(summary: dict[str, Any], out_path: Path) -> Path:
    """Exportiert Assets, Flags, Credentials, Anomalien und Rule-Alerts als NDJSON/JSONL für `jq`/SIEM."""
    records: list[dict[str, Any]] = []
    run_id = summary.get("metadata", {}).get("run_id", "")

    for a in summary.get("correlated_assets", []):
        records.append({"event_type": "asset", "run_id": run_id, **a})
    plugins = summary.get("passive_capture", {}).get("ctf_plugins", {})
    for f in plugins.get("flag_scanner", {}).get("matches", []):
        records.append({"event_type": "flag", "run_id": run_id, **f})
    for d in plugins.get("decoder_chain", {}).get("decoded_findings", []):
        records.append({"event_type": "decoded_flag", "run_id": run_id, **d})
    for c in plugins.get("credentials", {}).get("findings", []):
        records.append({"event_type": "credential", "run_id": run_id, **c})
    for al in plugins.get("rule_engine", {}).get("alerts", []):
        records.append({"event_type": "rule_alert", "run_id": run_id, **al})

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False, default=str) for r in records) + ("\n" if records else ""),
        encoding="utf-8",
    )
    return out_path


def generate_ctf_writeup(summary: dict[str, Any], out_path: Path) -> Path:
    """Generiert aus einem abgeschlossenen dlm-Lauf ein strukturiertes CTF-Markdown-Writeup-Gerüst."""
    meta = summary.get("metadata", {})
    passive = summary.get("passive_capture", {})
    plugins = passive.get("ctf_plugins", {})
    assets = summary.get("correlated_assets", [])
    timeline = summary.get("forensic_timeline", [])
    pcap_ref = passive.get("pcap_path") or meta.get("target_ssid") or "<capture.pcapng>"

    lines: list[str] = [
        f"# CTF Networking Writeup – `{meta.get('run_id', 'unbekannt')}`",
        "",
        "## 1. Challenge-Übersicht",
        f"- **Quelle / Ziel:** `{meta.get('interface', '–')}` (`{meta.get('mode', '–')}`)",
        f"- **Pakete / Assets:** {passive.get('stats', {}).get('total_packets', 0)} Pakete · {len(assets)} korrelierte Hosts",
        f"- **Analysezeitpunkt:** {meta.get('started_at', '–')}",
        "",
        "## 2. Gefundene Flags & Dekodierungen",
    ]

    flags = plugins.get("flag_scanner", {}).get("matches", [])
    decoded = plugins.get("decoder_chain", {}).get("decoded_findings", [])
    if flags or decoded:
        for f in flags:
            lines.append(f"- `{f['match']}` *(Quelle: {f['source']}, Frame {f['frame']}, {f['encoding']})*")
        for d in decoded:
            lines.append(f"- `{d['decoded']}` *(Auto-Decoder: `{d['chain']}`, Frame {d['frame']})*")
    else:
        lines.append("_Keine automatischen Flag-Treffer – manuelle Nachprüfung der extrahierten Artefakte empfohlen._")

    lines.extend(["", "## 3. Zugangsdaten & Covert Channels"])
    creds = plugins.get("credentials", {}).get("findings", [])
    if creds:
        for c in creds[:20]:
            lines.append(f"- **{c['protocol']} ({c['kind']}):** `{c['src_ip']} -> {c['dst_ip']}` · `{c['detail']}`")
    cov = plugins.get("covert_channels", {})
    for d in cov.get("dns_exfil_suspects", []):
        dec_txt = (d.get("decoded_stream") or {}).get("decoded", "")
        lines.append(f"- **DNS-Exfiltration (`{d['base_domain']}`):** `{dec_txt or 'hohe Entropie'}`")
    if cov.get("icmp_reconstructed_ascii"):
        lines.append(f"- **ICMP-Covert-Channel:** `{cov['icmp_reconstructed_ascii']}`")
    if not (creds or cov.get("dns_exfil_suspects") or cov.get("icmp_reconstructed_ascii")):
        lines.append("_Keine Credentials oder Covert Channels erkannt._")

    lines.extend(["", "## 4. Beweiskette (Forensik-Timeline)"])
    if timeline:
        for ev in timeline:
            lines.append(f"1. **[{ev['severity']}] {ev['category']}** ({ev['stage']}): {ev['summary']}")
    else:
        lines.append("_Keine Timeline-Einträge._")

    lines.extend(["", "## 5. Extrahierte Dateien, Audio & E-Mail-Anhänge"])
    ext_items = []
    for o in plugins.get("object_exporter", {}).get("objects", []):
        ext_items.append(f"- HTTP/SMB/TFTP-Objekt: `{o['filename']}` ({o['size_bytes']} B, `{o['file_type']}`, SHA-256 `{o['sha256'][:16]}…`)")
    for c in plugins.get("stream_carver", {}).get("carved_files", []):
        ext_items.append(f"- Gecarvte Datei ({c['magic_type']}): `{c.get('path') or c['stream']}` ({c['size_bytes']} B)")
    for r in plugins.get("voip_rtp", {}).get("rtp_streams", []):
        if r.get("wav_path"):
            ext_items.append(f"- VoIP-Audio ({r['codec']}): `{r['wav_path']}`")
    for a in plugins.get("mail_forensics", {}).get("attachments", []):
        ext_items.append(f"- E-Mail-Anhang: `{a['filename']}` ({a['size_bytes']} B, Betreff: `{a['mail_subject']}`)")
    lines.extend(ext_items if ext_items else ["_Keine Dateien extrahiert._"])

    lines.extend(["", "## 6. Reproduzierbare `tshark`-/Wireshark-Kommandos", "```bash"])
    ws_list = plugins.get("stream_exporter", {}).get("wireshark_cheatsheet", [])
    if ws_list:
        for w in ws_list[:8]:
            lines.append(f"# {w['label']}")
            lines.append(f"tshark -r {pcap_ref} -Y '{w['filter']}'")
    else:
        lines.append(f"tshark -r {pcap_ref} -q -z io,phs")
    for al in plugins.get("rule_engine", {}).get("alerts", [])[:5]:
        lines.append(f"# Rule {al['rule_id']}: {al['title']}")
        lines.append(f"tshark -r {pcap_ref} -Y '{al['wireshark_filter']}'")
    lines.append("```")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path
