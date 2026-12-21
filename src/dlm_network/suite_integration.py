"""Post-Capture-Analyse-Suite-Integration (`src/dlm_network/suite_integration.py`).

Verbindet `dlm-network` nahtlos mit bewährter Bestandssoftware (ohne sie nachzubauen):
- **Wireshark / tshark** (tiefe Paket- & Stream-Forensik + automatisierte Deep-Post-Processing-Pipeline)
- **Suricata** (signaturbasierte IDS-Regelprüfung -> Rückimport via `dlm-network auto eve.json`)
- **Zeek** (strukturierte Flow-/Protokoll-Logs -> Rückimport via `dlm-network import-zeek`)
- **Zui, NetworkMiner, CyberChef & jq** (Exploration, Artefakte & Dekodierung)

Erzeugt für jeden Lauf unter `exports/suite/` fertige Filterlisten, Start-Skripte und ein
kompaktes Handoff-Sheet (`suite_handoff.md`) sowie unter `exports/tshark_post/` tiefgehende
`tshark`-Statistiken (`io,stat`, `io,phs`, Conversations, Endpoints, DNS/HTTP-Trees, TLS-SNIs,
Expert-Warnings).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

SUITE_TOOLS: list[tuple[str, str, str]] = [
    ("wireshark", "GUI-Paket- & Protokoll-Forensik", "sudo apt install wireshark"),
    ("tshark", "CLI-Capture & Dissektion (Pflicht)", "sudo apt install tshark"),
    ("tcpdump", "Fallback-Capture-Engine", "sudo apt install tcpdump"),
    ("suricata", "Signaturbasiertes IDS (eve.json)", "sudo apt install suricata"),
    ("zeek", "Protokoll-/Flow-Log-Engine", "https://zeek.org/get-zeek/"),
    ("zui", "Desktop-PCAP-/Zeek-Explorer (ehem. Brim)", "https://www.brimdata.io/download/"),
    ("networkminer", "Datei-/Host-Rekonstruktion aus PCAPs", "https://www.netresec.com/?page=NetworkMiner"),
    ("jq", "CLI-JSONL-Abfragen auf events.jsonl", "sudo apt install jq"),
    ("cyberchef", "Interaktiver Multi-Stage-Decoder (offline)", "https://gchq.github.io/CyberChef/"),
]

_SUITE_TOOL_META: dict[str, dict[str, Any]] = {
    "wireshark": {"kind": "gui", "container_supported": False, "apt_pkg": "wireshark", "install_cmd": "sudo ./scripts/install_postcapture_tools.sh --tool wireshark"},
    "tshark": {"kind": "cli", "container_supported": True, "apt_pkg": "tshark", "install_cmd": "sudo apt-get install -y tshark"},
    "tcpdump": {"kind": "cli", "container_supported": True, "apt_pkg": "tcpdump", "install_cmd": "sudo apt-get install -y tcpdump"},
    "suricata": {"kind": "cli", "container_supported": True, "apt_pkg": "suricata", "install_cmd": "sudo apt-get install -y suricata"},
    "zeek": {"kind": "cli", "container_supported": True, "apt_pkg": None, "install_cmd": "sudo ./scripts/install_postcapture_tools.sh --tool zeek"},
    "zui": {"kind": "gui", "container_supported": False, "apt_pkg": None, "install_cmd": "sudo ./scripts/install_postcapture_tools.sh --tool zui"},
    "networkminer": {"kind": "gui", "container_supported": False, "apt_pkg": None, "install_cmd": "sudo ./scripts/install_postcapture_tools.sh --tool networkminer"},
    "jq": {"kind": "cli", "container_supported": True, "apt_pkg": "jq", "install_cmd": "sudo apt-get install -y jq"},
    "cyberchef": {"kind": "gui", "container_supported": False, "apt_pkg": None, "install_cmd": "sudo ./scripts/install_postcapture_tools.sh --tool cyberchef"},
}


def _suite_state_bin_dir() -> Optional[Path]:
    st = os.environ.get("DLM_STATE_DIR", "").strip()
    if st:
        return Path(st) / "suite_tools" / "bin"
    return None


def _which_suite(name: str) -> Optional[str]:
    """Findet Suite-Binaries auch unter `sudo secure_path` und im persistenten `DLM_STATE_DIR`."""
    found = shutil.which(name)
    if found:
        return found
    candidates: list[Path] = []
    state_bin = _suite_state_bin_dir()
    if state_bin is not None:
        candidates.append(state_bin / name)
    candidates.extend(
        [
            Path(f"/usr/local/bin/{name}"),
            Path(f"/usr/bin/{name}"),
            Path(f"/opt/zeek/bin/{name}"),
        ]
    )
    for p in candidates:
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


SUITE_INSTALL_TARGETS: tuple[str, ...] = (
    "all",
    "cli",
    "tshark",
    "tcpdump",
    "suricata",
    "jq",
    "zeek",
    "wireshark",
    "zui",
    "networkminer",
    "cyberchef",
)


def resolve_cyberchef_dir(state_dir: Optional[Path] = None) -> Optional[Path]:
    """Liefert das Verzeichnis eines installierten Offline-CyberChef-Bundles (userspace oder `/opt/cyberchef`)."""
    candidates: list[Path] = []
    if state_dir is not None:
        candidates.append(state_dir / "suite_tools" / "cyberchef")
    st_env = os.environ.get("DLM_STATE_DIR", "").strip()
    if st_env:
        candidates.append(Path(st_env) / "suite_tools" / "cyberchef")
    candidates.append(Path("/opt/cyberchef"))
    for d in candidates:
        if (d / "index.html").is_file():
            return d
        if d.is_dir() and any(d.glob("CyberChef_v*.html")):
            return d
    return None


def _install_cyberchef_userspace(state_dir: Path) -> dict[str, Any]:
    """Installiert das reine Offline-HTML-Bundle von CyberChef ohne root-Rechte in `state_dir`."""
    import urllib.request
    import zipfile

    target_dir = state_dir / "suite_tools" / "cyberchef"
    bin_dir = state_dir / "suite_tools" / "bin"
    target_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    wrapper = bin_dir / "cyberchef"

    api_url = "https://api.github.com/repos/gchq/CyberChef/releases/latest"
    req = urllib.request.Request(api_url, headers={"User-Agent": "dlm-network-installer"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        rel = json.loads(resp.read().decode("utf-8", errors="replace"))
    dl_url = next(
        (
            a.get("browser_download_url", "")
            for a in (rel.get("assets") or [])
            if re.match(r"^CyberChef.*\.zip$", str(a.get("name") or ""), flags=re.IGNORECASE)
        ),
        "",
    )
    if not dl_url:
        dl_url = next(
            (
                a.get("browser_download_url", "")
                for a in (rel.get("assets") or [])
                if str(a.get("name") or "").lower().endswith(".zip")
            ),
            "",
        )
    if not dl_url or not dl_url.startswith("https://"):
        return {"tool": "cyberchef", "ok": False, "status": "ERROR", "message": "CyberChef Release-URL nicht gefunden."}

    zip_path = state_dir / "suite_tools" / "_cyberchef_dl.zip"
    try:
        dl_req = urllib.request.Request(dl_url, headers={"User-Agent": "dlm-network-installer"})
        with urllib.request.urlopen(dl_req, timeout=300) as resp, zip_path.open("wb") as fh:
            expected_len = int(resp.headers.get("Content-Length") or 0)
            shutil.copyfileobj(resp, fh)
        actual_len = zip_path.stat().st_size
        if expected_len > 0 and actual_len != expected_len:
            raise IOError(f"Unvollständiger Download ({actual_len} von {expected_len} Bytes).")
        with zipfile.ZipFile(zip_path, "r") as zf:
            base_resolved = target_dir.resolve()
            for member in zf.namelist():
                dest = (base_resolved / member).resolve()
                if not dest.is_relative_to(base_resolved):
                    raise ValueError(f"Unsicherer ZIP-Eintrag blockiert: {member}")
            zf.extractall(base_resolved)
    finally:
        zip_path.unlink(missing_ok=True)

    html_files = sorted(target_dir.glob("CyberChef_v*.html"))
    if html_files:
        idx = target_dir / "index.html"
        if idx.exists() or idx.is_symlink():
            idx.unlink()
        idx.symlink_to(html_files[-1].name)

    wrapper.write_text(
        f'#!/usr/bin/env bash\nexec xdg-open "file://{target_dir}/index.html${{1:+?}}$1" >/dev/null 2>&1 &\n',
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)
    return {
        "tool": "cyberchef",
        "ok": True,
        "status": "INSTALLED",
        "path": str(wrapper),
        "message": f"CyberChef offline installiert unter {target_dir} (Wrapper: {wrapper}).",
    }


def _in_restricted_container() -> bool:
    """Erkennt gehärtete Container (`cap_drop: ALL` / fehlendes `CAP_DAC_OVERRIDE`) rein lesend."""
    if not Path("/.dockerenv").exists():
        return False
    try:
        for ln in Path("/proc/self/status").read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("CapEff:"):
                cap_hex = ln.split(":", 1)[1].strip()
                cap_eff = int(cap_hex, 16)
                # Bit 1 = CAP_DAC_OVERRIDE, Bit 7 = CAP_SETUID
                return not bool(cap_eff & (1 << 1)) or not bool(cap_eff & (1 << 7))
    except OSError:
        return True
    return False


def run_suite_install(
    target: str = "all",
    *,
    state_dir: Optional[Path] = None,
    project_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Führt eine erlaubnislisten-basierte Installation einzelner oder aller Post-Capture-Tools aus.

    - `cyberchef`: reine Userspace-HTML-Installation in `DLM_STATE_DIR/suite_tools/` (funktioniert auch mit `cap_drop: ALL`).
    - System-/CLI-/GUI-Pakete: nutzt `scripts/install_postcapture_tools.sh --tool <name>` auf fähigen Hosts/Workern;
      in gehärteten Containern (`cap_drop: ALL`) wird transparent der exakte Grund + Host-Befehl zurückgegeben.
    """
    norm = str(target or "all").strip().lower()
    if norm not in SUITE_INSTALL_TARGETS:
        raise ValueError(f"Unbekanntes Installationsziel: {target!r} (erlaubt: {', '.join(SUITE_INSTALL_TARGETS)})")

    if norm == "all":
        requested = ["tshark", "tcpdump", "suricata", "jq", "zeek", "wireshark", "zui", "networkminer", "cyberchef"]
    elif norm == "cli":
        requested = ["tshark", "tcpdump", "suricata", "jq", "zeek"]
    else:
        requested = [norm]

    st_dir = state_dir or Path(os.environ.get("DLM_STATE_DIR") or (Path.cwd() / "state"))
    root_dir = project_root or Path(os.environ.get("DLM_PROJECT_ROOT") or Path(__file__).resolve().parents[2])
    installer_script = root_dir / "scripts" / "install_postcapture_tools.sh"
    restricted = _in_restricted_container()
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    results: list[dict[str, Any]] = []
    for name in requested:
        existing = _which_suite(name)
        if existing:
            results.append({"tool": name, "ok": True, "status": "ALREADY_INSTALLED", "path": existing, "message": f"Bereits installiert: {existing}"})
            continue

        if name == "cyberchef":
            try:
                results.append(_install_cyberchef_userspace(st_dir))
            except Exception as exc:  # noqa: BLE001
                results.append({"tool": name, "ok": False, "status": "ERROR", "message": f"CyberChef-Download fehlgeschlagen: {exc}"})
            continue

        meta = _SUITE_TOOL_META.get(name, {})
        host_cmd = str(meta.get("install_cmd") or f"sudo ./scripts/install_postcapture_tools.sh --tool {name}")
        if restricted:
            reason = (
                "Desktop-/GUI-Tool (läuft auf dem Host statt im Headless-Container)"
                if meta.get("kind") == "gui"
                else "Container läuft gehärtet (cap_drop: ALL ohne CAP_DAC_OVERRIDE/SETUID für apt-get)"
            )
            results.append({"tool": name, "ok": False, "status": "HOST_ACTION_REQUIRED", "command": host_cmd, "message": f"{reason}. Host-Befehl: {host_cmd}"})
            continue

        if not is_root:
            results.append({"tool": name, "ok": False, "status": "HOST_ACTION_REQUIRED", "command": host_cmd, "message": f"Root-/sudo-Rechte erforderlich. Ausführen: {host_cmd}"})
            continue

        if not installer_script.is_file():
            results.append({"tool": name, "ok": False, "status": "ERROR", "command": host_cmd, "message": f"Installationsskript nicht gefunden: {installer_script}"})
            continue

        proc = subprocess.run(
            ["bash", str(installer_script), "--tool", name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
            check=False,
        )
        new_path = _which_suite(name)
        ok = proc.returncode == 0 and bool(new_path)
        tail = "\n".join((proc.stdout + "\n" + proc.stderr).strip().splitlines()[-4:])
        results.append(
            {
                "tool": name,
                "ok": ok,
                "status": "INSTALLED" if ok else "ERROR",
                "path": new_path or "",
                "command": host_cmd,
                "message": tail or ("Installiert." if ok else f"Exit-Code {proc.returncode}"),
            }
        )

    tools_after = detect_suite_tools()
    err_count = sum(1 for r in results if r.get("status") == "ERROR")
    host_count = sum(1 for r in results if r.get("status") == "HOST_ACTION_REQUIRED")
    is_batch = norm in ("all", "cli")
    # In batch mode (`all`/`cli`) inside a hardened container, GUI tools needing host install
    # are reported clearly without failing the whole job when all container-capable tools succeeded.
    overall_ok = (err_count == 0) if is_batch else all(r["ok"] for r in results)
    return {
        "target": norm,
        "ok": overall_ok,
        "partial": host_count > 0 and err_count == 0,
        "error_count": err_count,
        "host_action_count": host_count,
        "restricted_container": restricted,
        "results": results,
        "tools": tools_after,
        "tools_ok": sum(1 for t in tools_after if t.get("installed")),
        "tools_total": len(tools_after),
    }


def detect_suite_tools() -> list[dict[str, Any]]:
    """Prüft rein lesend, welche Post-Capture-Suite-Werkzeuge lokal verfügbar sind."""
    status: list[dict[str, Any]] = []
    for name, role, install_hint in SUITE_TOOLS:
        path = _which_suite(name)
        meta = _SUITE_TOOL_META.get(name, {})
        status.append(
            {
                "tool": name,
                "installed": bool(path),
                "path": path or "",
                "role": role,
                "kind": meta.get("kind", "cli"),
                "container_supported": bool(meta.get("container_supported", True)),
                "install_hint": install_hint,
                "install_cmd": meta.get("install_cmd", install_hint),
                "apt_pkg": meta.get("apt_pkg"),
            }
        )
    return status


def build_suite_install_plan(tools: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    """Erzeugt einen strukturierten, rein lesenden Installationsplan für fehlende Suite-Werkzeuge."""
    raw = list(tools) if tools is not None else detect_suite_tools()
    enriched: list[dict[str, Any]] = []
    missing_cli: list[str] = []
    missing_gui: list[str] = []
    missing_apt: list[str] = []

    for item in raw:
        name = str(item.get("tool", ""))
        meta = _SUITE_TOOL_META.get(name, {})
        installed = bool(item.get("installed"))
        kind = str(item.get("kind") or meta.get("kind") or "cli")
        apt_pkg = item.get("apt_pkg") if "apt_pkg" in item else meta.get("apt_pkg")
        row = {
            **item,
            "kind": kind,
            "container_supported": bool(item.get("container_supported", meta.get("container_supported", True))),
            "install_cmd": str(item.get("install_cmd") or meta.get("install_cmd") or item.get("install_hint") or ""),
            "apt_pkg": apt_pkg,
        }
        enriched.append(row)
        if not installed:
            if kind == "cli":
                missing_cli.append(name)
            else:
                missing_gui.append(name)
            if apt_pkg:
                missing_apt.append(str(apt_pkg))

    ok_count = sum(1 for r in enriched if r["installed"])
    return {
        "tools": enriched,
        "tools_ok": ok_count,
        "tools_total": len(enriched),
        "all_installed": ok_count == len(enriched) and len(enriched) > 0,
        "missing_cli": missing_cli,
        "missing_gui": missing_gui,
        "apt_install_cmd": f"sudo apt-get install -y {' '.join(missing_apt)}" if missing_apt else "",
        "host_install_all_cmd": "sudo ./scripts/install_postcapture_tools.sh --all",
        "host_install_cli_cmd": "sudo ./scripts/install_postcapture_tools.sh --cli-only",
        "host_check_cmd": "./scripts/install_postcapture_tools.sh --check",
        "restricted_container": _in_restricted_container(),
        "container_note": (
            "Desktop-/GUI-Werkzeuge (wireshark, zui, networkminer, cyberchef) werden aus Sicherheits- "
            "und Bildgrößengründen auf dem Host statt im Headless-Container betrieben. "
            "Aus der isolierten WebUI heraus werden bewusst keine root-Paketinstallationen auf dem Host ausgeführt."
        ),
    }


def _pick_primary_pcap(summary: dict[str, Any], run_dir: Optional[Path] = None) -> Optional[Path]:
    refs = summary.get("raw_references", {})
    for key in ("auto_evidence_pcap", "input_pcap", "passive_capture_pcap"):
        val = refs.get(key)
        if val and Path(str(val)).is_file():
            return Path(str(val))
    pcap_p = summary.get("passive_capture", {}).get("pcap_path")
    if pcap_p and Path(str(pcap_p)).is_file():
        return Path(str(pcap_p))
    if run_dir:
        for cand in (run_dir / "evidence_focus.pcapng", run_dir / "passive_capture.pcapng"):
            if cand.is_file():
                return cand
    return None


def _collect_wireshark_filters(summary: dict[str, Any]) -> list[tuple[str, str]]:
    """Sammelt kontextbezogene Wireshark-Display-Filter direkt aus den Funden eines Laufs."""
    filters: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(label: str, expr: str) -> None:
        e = expr.strip()
        if e and e not in seen:
            seen.add(e)
            filters.append((label, e))

    plugins = summary.get("passive_capture", {}).get("ctf_plugins", {})

    # Aus Stream-Exporter-Cheatsheet
    for item in plugins.get("stream_exporter", {}).get("wireshark_cheatsheet", [])[:12]:
        _add(str(item.get("label", "Stream")), str(item.get("filter", "")))

    # Flags
    for fl in plugins.get("flag_scanner", {}).get("matches", [])[:8]:
        fnum = fl.get("frame")
        if fnum and str(fnum).isdigit():
            _add(f"Flag-Frame ({fl.get('source', 'scan')})", f"frame.number == {fnum}")

    # Cleartext Credentials
    for cr in plugins.get("credentials", {}).get("findings", [])[:6]:
        if cr.get("src_ip"):
            _add(f"Cred ({cr.get('protocol')})", f"ip.addr == {cr['src_ip']} && {cr.get('protocol', 'tcp').lower()}")

    # ARP-Konflikte
    for arp in plugins.get("anomalies", {}).get("arp_conflicts", [])[:4]:
        _add(f"ARP-Konflikt {arp.get('ip')}", f"arp.src.proto_ipv4 == {arp['ip']}")

    # Interactive Shells
    for sh in plugins.get("traffic_patterns", {}).get("interactive_shell_suspects", [])[:4]:
        if sh.get("wireshark_filter"):
            _add(f"Shell-Verdacht #{sh.get('tcp_stream')}", str(sh["wireshark_filter"]))

    # IKE/VPN
    for ike in plugins.get("vpn_ike", {}).get("ike_sessions", [])[:4]:
        if ike.get("wireshark_filter"):
            _add(f"VPN/IKE {ike.get('exchange_type', '')}", str(ike["wireshark_filter"]))

    # Custom Binary Protocols
    for bp in plugins.get("hardware_binary", {}).get("binary_protocols", [])[:4]:
        ep = str(bp.get("endpoint", ""))
        if ":" in ep:
            port = ep.rsplit(":", 1)[1]
            proto = str(bp.get("protocol", "tcp")).lower()
            _add(f"Binary {ep}", f"{proto}.port == {port}")

    # YAML Rule Alerts
    for al in plugins.get("rule_engine", {}).get("alerts", [])[:6]:
        if al.get("wireshark_filter"):
            _add(f"Rule {al.get('rule_id')}", str(al["wireshark_filter"]))

    # Sinnvolle Basis-Filter als Abschluss
    _add("Alle DNS-Abfragen", "dns.flags.response == 0")
    _add("HTTP-Requests (ohne SSDP)", "http.request && !ssdp")
    _add("TLS ClientHellos (SNI)", "tls.handshake.type == 1")
    return filters


def export_suite_bundle(summary: dict[str, Any], run_dir: Path) -> dict[str, str]:
    """Schreibt ein fertiges Post-Capture-Suite-Handoff-Bundle unter `<run_dir>/exports/suite/`."""
    suite_dir = run_dir / "exports" / "suite"
    suite_dir.mkdir(parents=True, exist_ok=True)

    pcap = _pick_primary_pcap(summary, run_dir)
    full_pcap = None
    for cand in (
        summary.get("raw_references", {}).get("input_pcap"),
        summary.get("passive_capture", {}).get("pcap_path"),
        str(run_dir / "passive_capture.pcapng"),
    ):
        if cand and Path(str(cand)).is_file():
            full_pcap = Path(str(cand))
            break

    target_pcap = pcap or full_pcap
    full_or_target = full_pcap or target_pcap
    pcap_str = str(target_pcap) if target_pcap else "<capture.pcapng>"
    full_str = str(full_or_target) if full_or_target else "<capture.pcapng>"
    filters = _collect_wireshark_filters(summary)
    tools = detect_suite_tools()

    # 1. wireshark_filters.txt
    wf_path = suite_dir / "wireshark_filters.txt"
    wf_lines = [f"# dlm-network Post-Capture Wireshark-Filter ({summary.get('metadata', {}).get('run_id', '')})", ""]
    for label, expr in filters:
        wf_lines.append(f"# {label}")
        wf_lines.append(expr)
        wf_lines.append("")
    wf_path.write_text("\n".join(wf_lines), encoding="utf-8")

    # 2. open_wireshark.sh
    ws_script = suite_dir / "open_wireshark.sh"
    first_filter = filters[0][1] if filters else ""
    ws_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"PCAP={shlex.quote(pcap_str)}",
        'if ! command -v wireshark >/dev/null 2>&1; then echo "Wireshark nicht installiert."; exit 1; fi',
        f"FILTER=${{1:-{shlex.quote(first_filter)}}}",
        'if [ -n "$FILTER" ]; then',
        '  exec wireshark -r "$PCAP" -Y "$FILTER"',
        "else",
        '  exec wireshark -r "$PCAP"',
        "fi",
    ]
    ws_script.write_text("\n".join(ws_lines) + "\n", encoding="utf-8")
    os.chmod(ws_script, 0o755)

    # 3. run_suricata.sh
    suri_script = suite_dir / "run_suricata.sh"
    suri_out = run_dir / "suite_suricata"
    suri_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'if ! command -v suricata >/dev/null 2>&1; then echo "Suricata nicht installiert (sudo apt install suricata)."; exit 1; fi',
        f"OUT_DIR={shlex.quote(str(suri_out))}",
        'mkdir -p "$OUT_DIR"',
        f"suricata -k none -r {shlex.quote(full_str)} -l \"$OUT_DIR\"",
        'if [ -f "$OUT_DIR/eve.json" ]; then',
        '  dlm-network auto "$OUT_DIR/eve.json"',
        "fi",
    ]
    suri_script.write_text("\n".join(suri_lines) + "\n", encoding="utf-8")
    os.chmod(suri_script, 0o755)

    # 4. run_zeek.sh
    zeek_script = suite_dir / "run_zeek.sh"
    zeek_out = run_dir / "suite_zeek"
    zeek_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'if ! command -v zeek >/dev/null 2>&1; then echo "Zeek nicht installiert (https://zeek.org/get-zeek/)."; exit 1; fi',
        f"OUT_DIR={shlex.quote(str(zeek_out))}",
        'mkdir -p "$OUT_DIR"',
        f"(cd \"$OUT_DIR\" && zeek -C -r {shlex.quote(full_str)})",
        'dlm-network import-zeek "$OUT_DIR"',
    ]
    zeek_script.write_text("\n".join(zeek_lines) + "\n", encoding="utf-8")
    os.chmod(zeek_script, 0o755)

    # 4b. Optionale Desktop-/Offline-Launcher: Zui, NetworkMiner & CyberChef
    zui_script = suite_dir / "open_zui.sh"
    zui_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'if ! command -v zui >/dev/null 2>&1; then echo "Zui nicht installiert."; exit 1; fi',
        f"exec zui {shlex.quote(full_str)}",
    ]
    zui_script.write_text("\n".join(zui_lines) + "\n", encoding="utf-8")
    os.chmod(zui_script, 0o755)

    nm_script = suite_dir / "open_networkminer.sh"
    nm_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'if ! command -v networkminer >/dev/null 2>&1; then echo "NetworkMiner nicht installiert."; exit 1; fi',
        f"exec networkminer {shlex.quote(full_str)}",
    ]
    nm_script.write_text("\n".join(nm_lines) + "\n", encoding="utf-8")
    os.chmod(nm_script, 0o755)

    cc_script = suite_dir / "open_cyberchef.sh"
    cc_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'if ! command -v cyberchef >/dev/null 2>&1; then echo "CyberChef nicht installiert."; exit 1; fi',
        'exec cyberchef "${1:-}"',
    ]
    cc_script.write_text("\n".join(cc_lines) + "\n", encoding="utf-8")
    os.chmod(cc_script, 0o755)

    # 5. suite_handoff.md
    md_path = suite_dir / "suite_handoff.md"
    tool_rows = [
        f"| `{t['tool']}` | {'OK' if t['installed'] else 'Optional fehlt'} | {t['role']} | `{t['path'] or t['install_hint']}` |"
        for t in tools
    ]
    events_jsonl = run_dir / "exports" / "events.jsonl"
    md_lines = [
        f"# Post-Capture-Analyse-Suite Handoff — `{summary.get('metadata', {}).get('run_id', 'run')}`",
        "",
        f"- **Fokus-PCAP:** `{pcap_str}`",
        f"- **Voll-PCAP:** `{full_str}`",
        f"- **Filterliste:** `{wf_path}`",
        "",
        "## 1. Lokaler Suite-Status",
        "| Tool | Status | Rolle | Pfad / Installation |",
        "| :--- | :--- | :--- | :--- |",
        *tool_rows,
        "",
        "## 2. Sofort ausführbare Handoff-Befehle",
        "```bash",
        f"# Wireshark mit bestem automatischem Filter öffnen",
        f"{ws_script}",
        "",
        f"# Suricata-IDS ausführen & eve.json automatisch in dlm-network re-importieren",
        f"{suri_script}",
        "",
        f"# Zeek-Protokolllogs erzeugen & automatisch in dlm-network re-importieren",
        f"{zeek_script}",
        "",
        f"# JSONL-Funde mit jq filtern",
        f"jq 'select(.event_type==\"flag\" or .event_type==\"credential\")' {shlex.quote(str(events_jsonl))}",
        "",
        f"# Zui, NetworkMiner & CyberChef (offline) öffnen",
        f"{zui_script}",
        f"{nm_script}",
        f"{cc_script}",
        "```",
        "",
        "## 3. Kontextbezogene Wireshark-Display-Filter",
        "| Beschreibung | Filter |",
        "| :--- | :--- |",
        *[f"| {lbl} | `{expr}` |" for lbl, expr in filters],
        "",
    ]
    md_path.write_text("\n".join(md_lines), encoding="utf-8")

    return {
        "suite_handoff_md": str(md_path),
        "suite_wireshark_filters": str(wf_path),
        "suite_open_wireshark": str(ws_script),
        "suite_run_suricata": str(suri_script),
        "suite_run_zeek": str(zeek_script),
        "suite_open_zui": str(zui_script),
        "suite_open_networkminer": str(nm_script),
        "suite_open_cyberchef": str(cc_script),
    }


def run_external_suite_pipeline(
    pcap_path: Path,
    run_dir: Path,
    *,
    timeout_sec: int = 180,
) -> dict[str, Any]:
    """Führt installierte Post-Capture-Engines (`suricata`, `zeek`) automatisch im Hintergrund auf `pcap_path` aus.

    Bereitet zudem einen Status-Snapshot aller lokal verfügbaren Suite-Werkzeuge (`zui`, `networkminer`,
    `cyberchef`, `jq`, `wireshark`) auf. Nicht installierte Tools werden sauber als `SKIPPED` protokolliert.
    """
    from dlm_network.log_importers import import_suricata_eve

    res: dict[str, Any] = {
        "enabled": True,
        "pcap_path": str(pcap_path),
        "tools_installed": [t["tool"] for t in detect_suite_tools() if t["installed"]],
        "suricata": {"status": "SKIPPED", "alerts": 0, "dns": 0, "tls": 0, "http": 0, "eve_path": ""},
        "zeek": {"status": "SKIPPED", "log_files": 0, "conn": 0, "dns": 0, "ssl": 0, "http": 0, "dir": ""},
    }
    p = Path(pcap_path)
    if not p.is_file() or p.stat().st_size == 0:
        res["reason"] = "Kein befülltes PCAP vorhanden"
        return res

    # 1. Suricata IDS (`eve.json`)
    suri_bin = _which_suite("suricata")
    if suri_bin:
        suri_dir = Path(run_dir) / "suite_suricata"
        suri_dir.mkdir(parents=True, exist_ok=True)
        try:
            eve_path = suri_dir / "eve.json"
            if eve_path.is_file():
                eve_path.unlink()
            proc = subprocess.run(
                [suri_bin, "-k", "none", "-r", str(p), "-l", str(suri_dir)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                check=False,
            )
            if eve_path.is_file() and eve_path.stat().st_size > 0:
                import json as _json

                ev_counts: dict[str, int] = {}
                alerts_total = 0
                alerts_offload_noise = 0
                real_top: list[str] = []
                offload_sids = {2200074, 2200075}
                with eve_path.open("r", encoding="utf-8", errors="replace") as fh:
                    for raw_ln in fh:
                        if not raw_ln.strip():
                            continue
                        try:
                            obj = _json.loads(raw_ln)
                        except ValueError:
                            continue
                        et = str(obj.get("event_type") or "other")
                        ev_counts[et] = ev_counts.get(et, 0) + 1
                        if et == "alert":
                            alerts_total += 1
                            al = obj.get("alert") or {}
                            sid = int(al.get("signature_id") or 0)
                            sig = str(al.get("signature") or "")[:120]
                            if sid in offload_sids:
                                alerts_offload_noise += 1
                            elif sig and len(real_top) < 10 and sig not in real_top:
                                real_top.append(sig)
                parsed_eve = import_suricata_eve(eve_path)
                plugins_e = (parsed_eve.get("passive_capture") or {}).get("ctf_plugins") or {}
                alerts = (plugins_e.get("rule_engine") or {}).get("alerts") or []
                alerts_non_offload = max(0, alerts_total - alerts_offload_noise)
                top_alerts = real_top or [str(a.get("title") or a.get("signature") or "")[:120] for a in alerts[:10]]
                res["suricata"] = {
                    "status": "OK",
                    "returncode": proc.returncode,
                    "eve_path": str(eve_path),
                    "alerts": alerts_non_offload,
                    "alerts_total": alerts_total,
                    "alerts_offload_noise": alerts_offload_noise,
                    "top_alerts": top_alerts,
                    "dns": int(ev_counts.get("dns", 0)),
                    "tls": int(ev_counts.get("tls", 0)),
                    "http": int(ev_counts.get("http", 0)),
                    "flows": int(ev_counts.get("flow", 0)),
                    "quic": int(ev_counts.get("quic", 0)),
                    "events_total": sum(ev_counts.values()),
                }
            else:
                res["suricata"] = {
                    "status": "ERROR",
                    "returncode": proc.returncode,
                    "error": (proc.stderr or proc.stdout)[:240],
                    "alerts": 0,
                    "dns": 0,
                    "tls": 0,
                    "http": 0,
                    "eve_path": "",
                }
        except Exception as exc:  # noqa: BLE001
            res["suricata"]["status"] = "ERROR"
            res["suricata"]["error"] = str(exc)[:200]

    # 2. Zeek Flow-/Protokoll-Logs (`conn.log`, `dns.log`, `ssl.log`, `http.log`)
    zeek_bin = _which_suite("zeek")
    if zeek_bin:
        zeek_dir = Path(run_dir) / "suite_zeek"
        zeek_dir.mkdir(parents=True, exist_ok=True)
        try:
            proc = subprocess.run(
                [zeek_bin, "-C", "-r", str(p)],
                cwd=str(zeek_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                check=False,
            )
            log_files = sorted(f.name for f in zeek_dir.glob("*.log") if f.is_file())
            if log_files:
                def _zeek_row_count(fname: str) -> int:
                    fp = zeek_dir / fname
                    if not fp.is_file():
                        return 0
                    with fp.open("r", encoding="utf-8", errors="replace") as fh:
                        return sum(1 for ln in fh if ln.strip() and not ln.startswith("#"))

                res["zeek"] = {
                    "status": "OK",
                    "returncode": proc.returncode,
                    "dir": str(zeek_dir),
                    "log_files": len(log_files),
                    "logs": log_files[:20],
                    "conn": _zeek_row_count("conn.log"),
                    "dns": _zeek_row_count("dns.log"),
                    "ssl": _zeek_row_count("ssl.log"),
                    "http": _zeek_row_count("http.log"),
                }
            else:
                res["zeek"] = {
                    "status": "ERROR",
                    "returncode": proc.returncode,
                    "error": (proc.stderr or proc.stdout)[:240],
                    "log_files": 0,
                    "conn": 0,
                    "dns": 0,
                    "ssl": 0,
                    "http": 0,
                    "dir": str(zeek_dir),
                }
        except Exception as exc:  # noqa: BLE001
            res["zeek"]["status"] = "ERROR"
            res["zeek"]["error"] = str(exc)[:200]

    return res


def launch_suite_tool(tool: str, summary: dict[str, Any], run_dir: Path) -> dict[str, Any]:
    """Exportiert das Handoff-Bundle und startet optional `wireshark`, `suricata` oder `zeek`."""
    bundle = export_suite_bundle(summary, run_dir)
    name = tool.strip().lower()
    if name == "status":
        return {"ok": True, "tools": detect_suite_tools(), "bundle": bundle}

    if name == "wireshark":
        ws_bin = _which_suite("wireshark")
        if not ws_bin:
            return {"ok": False, "error": "Wireshark ist nicht installiert (sudo apt install wireshark).", "bundle": bundle}
        pcap = _pick_primary_pcap(summary, run_dir)
        if not pcap:
            return {"ok": False, "error": "Kein PCAP für diesen Lauf gefunden.", "bundle": bundle}
        subprocess.Popen([ws_bin, "-r", str(pcap)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"ok": True, "launched": f"{ws_bin} -r {pcap}", "bundle": bundle}

    if name == "suricata":
        if not _which_suite("suricata"):
            return {"ok": False, "error": "Suricata ist nicht installiert (sudo apt install suricata).", "bundle": bundle}
        proc = subprocess.run(
            ["bash", bundle["suite_run_suricata"]],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            check=False,
        )
        return {"ok": proc.returncode == 0, "returncode": proc.returncode, "output": (proc.stdout + proc.stderr)[:1000], "bundle": bundle}

    if name == "zeek":
        if not _which_suite("zeek"):
            return {"ok": False, "error": "Zeek ist nicht installiert (https://zeek.org/get-zeek/).", "bundle": bundle}
        proc = subprocess.run(
            ["bash", bundle["suite_run_zeek"]],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            check=False,
        )
        return {"ok": proc.returncode == 0, "returncode": proc.returncode, "output": (proc.stdout + proc.stderr)[:1000], "bundle": bundle}

    if name in ("zui", "networkminer", "cyberchef"):
        tool_bin = _which_suite(name)
        if not tool_bin:
            return {"ok": False, "error": f"{name} ist nicht installiert.", "bundle": bundle}
        if name == "cyberchef":
            subprocess.Popen([tool_bin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"ok": True, "launched": tool_bin, "bundle": bundle}
        pcap = _pick_primary_pcap(summary, run_dir)
        if not pcap:
            return {"ok": False, "error": "Kein PCAP für diesen Lauf gefunden.", "bundle": bundle}
        subprocess.Popen([tool_bin, str(pcap)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"ok": True, "launched": f"{tool_bin} {pcap}", "bundle": bundle}

    raise ValueError(f"Unbekanntes Suite-Tool '{tool}'. Erlaubt: status, wireshark, suricata, zeek, zui, networkminer, cyberchef")


def _extract_top_protocols(phs_text: str, limit: int = 15) -> list[dict[str, Any]]:
    """Extrahiert & aggregiert Protokolle dedupliziert aus `tshark -q -z io,phs` (IPv4+IPv6 zusammengeführt)."""
    totals: dict[str, dict[str, int]] = {}
    for line in phs_text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s+frames:(\d+)\s+bytes:(\d+)", line)
        if m:
            proto = m.group(1)
            rec = totals.setdefault(proto, {"frames": 0, "bytes": 0})
            rec["frames"] += int(m.group(2))
            rec["bytes"] += int(m.group(3))
    entries = [
        {"protocol": proto, "frames": vals["frames"], "bytes": vals["bytes"]}
        for proto, vals in totals.items()
    ]
    entries.sort(key=lambda x: (-x["frames"], -x["bytes"], x["protocol"]))
    return entries[:limit]


def _extract_expert_warning_lines(expert_text: str, limit: int = 25) -> list[str]:
    """Extrahiert aussagekräftige Warn-/Error-Zeilen aus `tshark -q -z expert,warn` ohne Tabellen-Header."""
    warnings: list[str] = []
    for raw in expert_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if line.startswith(("=", "-")) or low.startswith(("warns", "errors", "notes", "chats", "protocol", "frequency")):
            continue
        warnings.append(line)
        if len(warnings) >= limit:
            break
    return warnings


def postprocess_pcap_with_tshark(
    pcap_path: Path,
    run_dir: Path,
    timeout: int = 120,
) -> dict[str, Any]:
    """Führt eine automatisierte, tiefe `tshark`-Nachverarbeitung auf einem PCAP/PCAPNG aus.

    Schreibt alle Rohberichte nach `<run_dir>/exports/tshark_post/` und gibt eine kompakte
    Zusammenfassung (`postprocess_summary.json`-Schema) zurück.
    """
    pcap = Path(pcap_path)
    out_dir = Path(run_dir) / "exports" / "tshark_post"
    out_dir.mkdir(parents=True, exist_ok=True)
    tshark_bin = shutil.which("tshark")

    if not tshark_bin or not pcap.is_file():
        return {
            "enabled": False,
            "reason": "tshark nicht installiert" if not tshark_bin else f"PCAP nicht gefunden: {pcap}",
            "output_dir": str(out_dir),
            "files": {},
            "expert_warning_lines": 0,
            "top_expert_warnings": [],
            "unique_tls_snis": 0,
            "tls_snis_sample": [],
            "top_protocols": [],
            "errors": [],
        }

    jobs: list[tuple[str, list[str]]] = [
        ("io_stat.txt", ["-q", "-z", "io,stat,60"]),
        ("protocol_hierarchy.txt", ["-q", "-z", "io,phs"]),
        ("conversations_ip.txt", ["-q", "-z", "conv,ip"]),
        ("conversations_tcp.txt", ["-q", "-z", "conv,tcp"]),
        ("conversations_udp.txt", ["-q", "-z", "conv,udp"]),
        ("endpoints_ip.txt", ["-q", "-z", "endpoints,ip"]),
        ("endpoints_eth.txt", ["-q", "-z", "endpoints,eth"]),
        ("dns_tree.txt", ["-q", "-z", "dns,tree"]),
        ("http_tree.txt", ["-q", "-z", "http,tree"]),
        ("expert_warnings.txt", ["-q", "-z", "expert,warn"]),
    ]

    files: dict[str, str] = {}
    outputs: dict[str, str] = {}
    errors: list[str] = []

    for fname, extra_args in jobs:
        dest = out_dir / fname
        cmd = [tshark_bin, "-r", str(pcap), *extra_args]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            content = proc.stdout or ""
            if proc.returncode != 0 and not content.strip():
                err_txt = (proc.stderr or f"rc={proc.returncode}").strip()
                errors.append(f"{fname}: {err_txt[:200]}")
                content = f"# tshark-Hinweis ({fname}): {err_txt}\n"
            dest.write_text(content, encoding="utf-8")
            files[fname] = str(dest)
            outputs[fname] = content
        except subprocess.TimeoutExpired:
            msg = f"{fname}: Timeout nach {timeout}s"
            errors.append(msg)
            dest.write_text(f"# {msg}\n", encoding="utf-8")
            files[fname] = str(dest)
            outputs[fname] = ""
        except Exception as exc:  # noqa: BLE001
            msg = f"{fname}: {exc}"
            errors.append(msg)
            dest.write_text(f"# {msg}\n", encoding="utf-8")
            files[fname] = str(dest)
            outputs[fname] = ""

    # TLS ClientHello SNIs & TLS-Versionen dedupliziert extrahieren
    sni_dest = out_dir / "tls_snis_versions.txt"
    unique_snis: list[str] = []
    try:
        proc_sni = subprocess.run(
            [
                tshark_bin,
                "-r",
                str(pcap),
                "-Y",
                "tls.handshake.type == 1",
                "-T",
                "fields",
                "-e",
                "tls.handshake.extensions_server_name",
                "-e",
                "tls.handshake.version",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        seen_sni: set[str] = set()
        sni_lines: list[str] = []
        for raw in (proc_sni.stdout or "").splitlines():
            parts = raw.split("\t")
            sni = parts[0].strip() if parts else ""
            ver = parts[1].strip() if len(parts) > 1 else ""
            if sni and sni not in seen_sni:
                seen_sni.add(sni)
                unique_snis.append(sni)
                sni_lines.append(f"{sni}\t{ver}" if ver else sni)
        sni_lines.sort()
        sni_dest.write_text(("\n".join(sni_lines) + "\n") if sni_lines else "# Keine TLS ClientHello SNIs erkannt.\n", encoding="utf-8")
        files["tls_snis_versions.txt"] = str(sni_dest)
    except Exception as exc:  # noqa: BLE001
        msg = f"tls_snis_versions.txt: {exc}"
        errors.append(msg)
        sni_dest.write_text(f"# {msg}\n", encoding="utf-8")
        files["tls_snis_versions.txt"] = str(sni_dest)

    top_protocols = _extract_top_protocols(outputs.get("protocol_hierarchy.txt", ""))
    expert_warnings = _extract_expert_warning_lines(outputs.get("expert_warnings.txt", ""), limit=25)
    # Gesamtzahl der nicht-leeren Expert-Warning-Zeilen (ohne Rahmen-/Header-Zeilen)
    all_warn_lines = _extract_expert_warning_lines(outputs.get("expert_warnings.txt", ""), limit=10000)

    # Zusätzliche investigative tshark-Extraktionen (DNS-Top, HTTP-URLs, TTL-Profil, Ziel-Ports, ARP, IPv6, mDNS, SSDP)
    extra_queries: list[tuple[str, list[str]]] = [
        ("dns_queries_top.txt", ["-Y", "dns.flags.response == 0", "-T", "fields", "-e", "dns.qry.name"]),
        ("http_hosts_urls.txt", ["-Y", "http.request && !ssdp", "-T", "fields", "-e", "ip.src", "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri"]),
        ("ip_ttl_stats.txt", ["-Y", "ip", "-T", "fields", "-e", "ip.src", "-e", "ip.ttl"]),
        ("tcp_ports_seen.txt", ["-Y", "tcp.flags.syn == 1 && tcp.flags.ack == 1", "-T", "fields", "-e", "ip.src", "-e", "tcp.srcport"]),
        ("arp_table_from_pcap.txt", ["-Y", "arp.opcode == 2", "-T", "fields", "-e", "arp.src.proto_ipv4", "-e", "arp.src.hw_mac"]),
        ("ipv6_neighbors_ra.txt", ["-Y", "icmpv6.type == 134 || icmpv6.type == 136", "-T", "fields", "-e", "ipv6.src", "-e", "icmpv6.type"]),
        ("mdns_services_detail.txt", ["-Y", "mdns", "-T", "fields", "-e", "ip.src", "-e", "dns.qry.name", "-e", "dns.resp.name"]),
        ("ssdp_devices.txt", ["-Y", "ssdp", "-T", "fields", "-e", "ip.src", "-e", "http.server", "-e", "http.location"]),
    ]

    # Chain-of-Custody & PCAP-Metadaten (SHA-256 + capinfos)
    meta_dest = out_dir / "pcap_forensic_meta.txt"
    try:
        import hashlib
        h_sha = hashlib.sha256()
        with pcap.open("rb") as pf:
            for chunk in iter(lambda: pf.read(1024 * 1024), b""):
                h_sha.update(chunk)
        meta_lines = [
            f"PCAP: {pcap}",
            f"SizeBytes: {pcap.stat().st_size}",
            f"SHA256: {h_sha.hexdigest()}",
        ]
        cap_bin = shutil.which("capinfos")
        if cap_bin:
            cp = subprocess.run(
                [cap_bin, str(pcap)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            if cp.returncode == 0 and (cp.stdout or "").strip():
                meta_lines.append("--- capinfos ---")
                meta_lines.append(cp.stdout.strip())
        meta_dest.write_text("\n".join(meta_lines) + "\n", encoding="utf-8")
        files["pcap_forensic_meta.txt"] = str(meta_dest)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"pcap_forensic_meta.txt: {exc}")
    top_dns_queries: list[str] = []
    observed_synack_services: list[str] = []
    for efname, eargs in extra_queries:
        edest = out_dir / efname
        try:
            ep = subprocess.run(
                [tshark_bin, "-r", str(pcap), *eargs],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            counts: dict[str, int] = {}
            for raw in (ep.stdout or "").splitlines():
                val = raw.strip()
                if val:
                    counts[val] = counts.get(val, 0) + 1
            ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
            lines = [f"{cnt}\t{val}" for val, cnt in ranked[:500]]
            edest.write_text(("\n".join(lines) + "\n") if lines else f"# Keine Einträge für {efname}.\n", encoding="utf-8")
            files[efname] = str(edest)
            if efname == "dns_queries_top.txt":
                top_dns_queries = [f"{val} ({cnt}x)" for val, cnt in ranked[:15]]
            elif efname == "tcp_ports_seen.txt":
                observed_synack_services = [f"{val.replace(chr(9), ':')} ({cnt}x)" for val, cnt in ranked[:25]]
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{efname}: {exc}")
            edest.write_text(f"# {efname}: {exc}\n", encoding="utf-8")
            files[efname] = str(edest)

    def _count_table_rows(txt: str) -> int:
        cnt = 0
        for ln in txt.splitlines():
            s = ln.strip()
            if "<->" in s:
                cnt += 1
        return cnt

    summary_data: dict[str, Any] = {
        "enabled": True,
        "pcap_path": str(pcap),
        "output_dir": str(out_dir),
        "files": files,
        "ip_conversations": _count_table_rows(outputs.get("conversations_ip.txt", "")),
        "tcp_conversations": _count_table_rows(outputs.get("conversations_tcp.txt", "")),
        "udp_conversations": _count_table_rows(outputs.get("conversations_udp.txt", "")),
        "expert_warning_lines": len(all_warn_lines),
        "top_expert_warnings": expert_warnings[:15],
        "unique_tls_snis": len(unique_snis),
        "tls_snis_sample": sorted(unique_snis)[:30],
        "top_dns_queries": top_dns_queries,
        "observed_synack_services": observed_synack_services,
        "top_protocols": top_protocols,
        "errors": errors,
    }
    summary_file = out_dir / "postprocess_summary.json"
    summary_file.write_text(json.dumps(summary_data, indent=2, ensure_ascii=False), encoding="utf-8")
    summary_data["summary_json"] = str(summary_file)
    files["postprocess_summary.json"] = str(summary_file)
    return summary_data
