#!/usr/bin/env python3
"""dlm-network v3 – Orchestrator, CLI-Subcommands (`run`, `analyze`, `scan`, `diff`, `report`, `check-deps`)
und deterministische State-Machine für CTF-Networking-, WLAN- & PCAP-Forensik-Aufgaben.

Vollständig abwärtskompatibel zu v2-Aufrufen (`--dry-run`, `--scan-only`, `--check-deps`, `--config`).
"""

from __future__ import annotations

import argparse
import enum
import json
import logging
import os
import shutil
import signal
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from dlm_network.advisor import evaluate_recon_findings  # noqa: E402
from dlm_network.asset_db import AssetDatabase  # noqa: E402
from dlm_network.cli_ui import TerminalUI  # noqa: E402
from dlm_network.correlator import (  # noqa: E402
    build_forensic_timeline,
    correlate_assets,
    export_recon_artifacts,
)
from dlm_network.diff_engine import diff_pcaps, diff_runs, load_run_summary  # noqa: E402
from dlm_network.engagement import (  # noqa: E402
    EngagementError,
    audit_engagement,
    find_expired_runs,
    purge_runs,
    resolve_engagement,
)
from dlm_network.finding_validator import validate_all_findings  # noqa: E402
from dlm_network.interface_mgr import (  # noqa: E402
    CommandTimeoutError,
    InterfaceError,
    InterfaceManager,
    ScopeLockError,
    generate_laa_mac,
    is_valid_mac,
    parse_iw_scan,
    run_command,
)
from dlm_network.live_watch import run_live_watch  # noqa: E402
from dlm_network.importers.esp32_marauder import (  # noqa: E402
    ALLOWED_PASSIVE_COMMANDS,
    capture_marauder_serial,
    detect_serial_ports,
    import_marauder_log,
    merge_marauder_into_summary,
    parse_marauder_output,
)
from dlm_network.importers.rf_spectrum import build_rf_spectrum_summary, parse_flipper_sd_directory  # noqa: E402
from dlm_network.log_importers import import_suricata_eve, import_zeek_logs  # noqa: E402
from dlm_network.metadata_probe import MetadataProber, ProbeError  # noqa: E402
from dlm_network.nmap_importer import merge_nmap_into_summary, parse_nmap_xml  # noqa: E402
from dlm_network.orchestrator import (  # noqa: E402
    DECISION_TREE_CATALOG,
    SIMULATABLE_ENVIRONMENTS,
    AdaptiveOrchestrator,
)
from dlm_network.passive_capture import CaptureError, OUILookup, PassiveCaptureManager  # noqa: E402
from dlm_network.pcap_tools import generate_ctf_writeup, slice_pcap  # noqa: E402
from dlm_network.presets import PRESETS, apply_preset  # noqa: E402
from dlm_network.redactor import redact_summary  # noqa: E402
from dlm_network.reporter import ReportGenerator  # noqa: E402
from dlm_network.suite_integration import (
    SUITE_INSTALL_TARGETS,
    detect_suite_tools,
    export_suite_bundle,
    launch_suite_tool,
    run_suite_install,
)  # noqa: E402
from dlm_network.utils import chown_paths_to_sudo_user  # noqa: E402

from dlm_network import __version__

PROJECT_ROOT = Path(os.environ.get("DLM_PROJECT_ROOT") or Path(__file__).resolve().parents[2]).resolve()
TOOL_VERSION = __version__
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "target.yaml"

REQUIRED_BINARIES = [
    "python3",
    "tshark",
    "tcpdump",
    "ip",
    "iw",
    "dig",
    "openssl",
    "curl",
    "dhclient",
]
OPTIONAL_BINARIES = [
    "nmcli",
    "wpa_supplicant",
    "systemctl",
    "traceroute",
    "file",
    "snmpget",
    "snmpwalk",
    "ldapsearch",
    "google-chrome",
]

PLACEHOLDER_BSSIDS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
SUBCOMMANDS = {
    "auto", "run", "analyze", "scan", "diff", "pcap-diff", "report", "check-deps", "presets",
    "query", "watch", "import-nmap", "import-zeek", "import-eve", "import-marauder", "import-flipper-sd", "suite",
    "batch", "slice", "writeup", "investigate", "ui", "worker", "engagements",
}


class PhaseStatus(str, enum.Enum):
    OK = "OK"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class AbortSignalError(BaseException):
    """Ausnahme bei Empfang von SIGTERM, damit `try...finally` garantiert läuft."""


@dataclass
class PhaseResult:
    status: PhaseStatus
    duration_sec: float
    message: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "duration_sec": round(self.duration_sec, 3),
            "message": self.message,
        }


def setup_logging(log_file: Path, verbose: bool = False, quiet_console: bool = False) -> logging.Logger:
    root_logger = logging.getLogger("dlm_network")
    root_logger.setLevel(logging.DEBUG)
    root_logger.handlers.clear()

    fmt = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(fmt)
        root_logger.addHandler(file_handler)
    except OSError:
        pass

    if verbose or not quiet_console:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.DEBUG if verbose else logging.WARNING)
        console_handler.setFormatter(fmt)
        root_logger.addHandler(console_handler)

    return root_logger


def check_dependencies() -> dict[str, Any]:
    required_status = {cmd: shutil.which(cmd) for cmd in REQUIRED_BINARIES}
    optional_status = {cmd: shutil.which(cmd) for cmd in OPTIONAL_BINARIES}
    missing_required = [cmd for cmd, path in required_status.items() if path is None]
    missing_optional = [cmd for cmd, path in optional_status.items() if path is None]
    return {
        "ok": len(missing_required) == 0,
        "required": required_status,
        "optional": optional_status,
        "missing_required": missing_required,
        "missing_optional": missing_optional,
    }


def load_and_validate_config(
    config_path: Path,
    dry_run: bool = False,
    mode_override: Optional[str] = None,
    profile_override: Optional[str] = None,
    interface_override: Optional[str] = None,
    duration_override: Optional[int] = None,
    preset: Optional[str] = None,
) -> dict[str, Any]:
    if not config_path.is_file():
        raise FileNotFoundError(f"Konfigurationsdatei nicht gefunden: {config_path}")

    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Konfigurationsdatei enthält kein gültiges YAML-Mapping.")

    target = raw.get("target") or {}
    capture = raw.get("capture") or {}
    ctf_analysis = raw.get("ctf_analysis") or {}
    timeouts = raw.get("timeouts") or {}
    probe = raw.get("probe") or {}
    paths = raw.get("paths") or {}

    # Preset zuerst anwenden, explizite CLI-Flags überschreiben danach gezielt
    preset_spec = PRESETS[preset.strip().lower()] if (preset and preset.strip().lower() in PRESETS) else None
    if preset and preset_spec is None:
        raise ValueError(f"Unbekanntes Preset '{preset}'. Verfügbar: {', '.join(sorted(PRESETS.keys()))}")

    mode = (mode_override or (preset_spec.get("mode") if preset_spec else None) or str(target.get("mode", "wifi-open"))).strip().lower()
    if mode not in ("wifi-open", "wifi-psk", "iface", "wifi-monitor", "pcap-offline"):
        raise ValueError(f"Ungültiger Modus '{mode}'. Erlaubt: wifi-open, wifi-psk, iface, wifi-monitor, pcap-offline.")

    profile = (profile_override or (preset_spec.get("profile") if preset_spec else None) or str(target.get("profile", "recon"))).strip().lower()
    if profile not in ("passive", "recon", "ctf-active"):
        raise ValueError(f"Ungültiges Profil '{profile}'. Erlaubt: passive, recon, ctf-active.")

    interface = (interface_override or str(target.get("interface", ""))).strip()
    target_ssid = str(target.get("target_ssid", "")).strip()
    target_bssid = str(target.get("target_bssid", "")).strip().lower()
    wifi_psk = str(target.get("wifi_psk", "")).strip()

    if mode != "pcap-offline" and not interface:
        raise ValueError("Konfigurationsfehler: 'target.interface' darf nicht leer sein.")

    if mode in ("wifi-open", "wifi-psk"):
        if not target_ssid:
            raise ValueError("Konfigurationsfehler: 'target.target_ssid' darf nicht leer sein.")
        is_placeholder_bssid = (
            target_bssid in PLACEHOLDER_BSSIDS
            or target_bssid.startswith("<")
            or "placeholder" in target_bssid
        )
        if not is_valid_mac(target_bssid):
            if dry_run and is_placeholder_bssid:
                target_bssid = "00:00:00:00:00:00"
            else:
                raise ValueError(
                    f"Konfigurationsfehler: 'target.target_bssid' ist keine gültige MAC-Adresse: '{target_bssid}'."
                )
        if not dry_run and (target_bssid in PLACEHOLDER_BSSIDS or target_ssid.startswith("<")):
            raise ValueError(
                "Scope-Lock: 'target.target_ssid' oder 'target.target_bssid' steht noch auf einem Platzhalterwert. "
                f"Bitte vor dem Echtlauf in {config_path} anpassen."
            )

    duration_sec = int(duration_override if duration_override is not None else capture.get("duration_sec", 120))
    if duration_sec < 1 or duration_sec > 14400:
        raise ValueError("Konfigurationsfehler: 'capture.duration_sec' muss zwischen 1 und 14400 liegen.")

    env_root = os.environ.get("DLM_PROJECT_ROOT", "").strip()
    env_data = os.environ.get("DLM_DATA_DIR", "").strip()
    env_reports = os.environ.get("DLM_REPORTS_DIR", "").strip()
    env_state = os.environ.get("DLM_STATE_DIR", "").strip()
    base_dir = Path(env_root) if env_root else Path(paths.get("base_dir", PROJECT_ROOT))
    data_runs_dir = (Path(env_data) / "runs") if env_data else Path(paths.get("data_runs_dir", base_dir / "data" / "runs"))
    reports_dir = Path(env_reports) if env_reports else Path(paths.get("reports_dir", base_dir / "reports"))
    if env_state:
        log_file = Path(env_state) / "logs" / "execution.log"
    elif env_root:
        log_file = Path(env_root) / "logs" / "execution.log"
    else:
        log_file = Path(paths.get("log_file", base_dir / "logs" / "execution.log"))
    ssl_keylog_raw = str(ctf_analysis.get("ssl_keylog", "")).strip()
    rules_file_raw = str(ctf_analysis.get("rules_file", "")).strip()

    cfg_dict = {
        "target": {
            "mode": mode,
            "profile": profile,
            "preset": preset.strip().lower() if preset else None,
            "interface": interface,
            "target_ssid": target_ssid,
            "target_bssid": target_bssid,
            "wifi_psk": wifi_psk,
        },
        "capture": {
            "duration_sec": duration_sec,
            "backend": str(capture.get("backend", "tshark")).strip().lower(),
            "max_packets": int(capture.get("max_packets", 0)),
            "bpf_filter": str(capture.get("bpf_filter", "")).strip(),
        },
        "ctf_analysis": {
            "enabled_plugins": list(ctf_analysis.get("enabled_plugins") or []) or None,
            "flag_patterns": list(ctf_analysis.get("flag_patterns") or []) or None,
            "export_objects": bool(ctf_analysis.get("export_objects", True)),
            "ssl_keylog": Path(ssl_keylog_raw) if ssl_keylog_raw else None,
            "rules_file": Path(rules_file_raw) if rules_file_raw else None,
        },
        "timeouts": {
            "scan_sec": int(timeouts.get("scan_sec", 20)),
            "associate_sec": int(timeouts.get("associate_sec", 25)),
            "dhcp_sec": int(timeouts.get("dhcp_sec", 30)),
            "http_sec": int(timeouts.get("http_sec", 15)),
            "tls_sec": int(timeouts.get("tls_sec", 10)),
            "dns_sec": int(timeouts.get("dns_sec", 10)),
            "traceroute_sec": int(timeouts.get("traceroute_sec", 20)),
            "command_sec": int(timeouts.get("command_sec", 30)),
        },
        "probe": {
            "connectivity_check_url": str(
                probe.get("connectivity_check_url", "http://connectivitycheck.gstatic.com/generate_204")
            ).strip(),
            "fallback_connectivity_urls": list(probe.get("fallback_connectivity_urls") or []),
            "user_agent": str(
                probe.get(
                    "user_agent",
                    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                )
            ).strip(),
            "max_body_bytes": int(probe.get("max_body_bytes", 65536)),
            "use_policy_routing": bool(probe.get("use_policy_routing", True)),
            "dns_srv_prefixes": list(probe.get("dns_srv_prefixes") or []),
            "port_scan": dict(probe.get("port_scan") or {}),
            "ctf_active": dict(probe.get("ctf_active") or {}),
        },
        "paths": {
            "base_dir": base_dir,
            "data_runs_dir": data_runs_dir,
            "reports_dir": reports_dir,
            "log_file": log_file,
            "oui_db_paths": list(
                paths.get("oui_db_paths")
                or ["/usr/share/ieee-data/oui.txt", "/usr/share/misc/oui.txt", "/usr/share/wireshark/manuf"]
            ),
        },
    }
    if preset:
        cfg_dict = apply_preset(cfg_dict, preset)
        if mode_override:
            cfg_dict["target"]["mode"] = mode_override.strip().lower()
        if profile_override:
            cfg_dict["target"]["profile"] = profile_override.strip().lower()
    return cfg_dict


def _enrich_with_correlation_and_exports(
    summary: dict[str, Any],
    run_dir: Path,
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Führt Host-Korrelation, Forensik-Timeline, Recon-Advisor, Exporte & SQLite-Ingest aus."""
    assets = correlate_assets(summary)
    timeline = build_forensic_timeline(summary)
    summary["correlated_assets"] = assets
    summary["forensic_timeline"] = timeline
    summary["recon_advisor"] = evaluate_recon_findings(summary)
    export_refs = export_recon_artifacts(summary, assets, run_dir)
    summary.setdefault("raw_references", {}).update(export_refs)

    if db_path is not None and not summary.get("metadata", {}).get("dry_run"):
        try:
            db = AssetDatabase(db_path)
            summary["baseline_db"] = db.ingest_summary(summary)
        except Exception as exc:  # noqa: BLE001
            logging.getLogger("dlm_network").warning("SQLite-Ingest fehlgeschlagen: %s", exc)
    return summary


def _install_signal_handlers(logger: logging.Logger) -> Any:
    """Wandelt SIGTERM in `AbortSignalError` um und gibt den vorherigen Handler zurück."""

    def _handle_sigterm(signum: int, _frame: Any) -> None:
        # Weitere SIGTERM dürfen den laufenden Rollback nicht unterbrechen
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        logger.warning("Signal %s empfangen – leite sofortigen Abbruch und Rollback ein.", signum)
        raise AbortSignalError(f"Signal {signum} empfangen")

    return signal.signal(signal.SIGTERM, _handle_sigterm)


# ----------------------------------------------------------------------
# Pipeline 1: Dry-Run
# ----------------------------------------------------------------------
def run_dry_run_pipeline(
    cfg: dict[str, Any],
    config_path: Path,
    run_id: str,
    run_dir: Path,
    logger: logging.Logger,
    ui: TerminalUI,
) -> dict[str, Any]:
    logger.info("Starte DRY-RUN der v3-Pipeline.")
    started_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    oui = OUILookup(cfg["paths"]["oui_db_paths"])
    sim_orig_mac = "28:6f:b9:10:20:30"
    sim_laa_mac = generate_laa_mac(exclude_mac=sim_orig_mac)
    gw_mac = "38:e2:ca:01:02:03"
    host_mac = "28:6f:b9:aa:bb:cc"

    dry_note = run_dir / "dry_run_info.txt"
    dry_note.write_text(
        f"Dry-Run-Zeitstempel: {run_id}\nModus: {cfg['target']['mode']}\nProfil: {cfg['target']['profile']}\n",
        encoding="utf-8",
    )

    phases = {
        "phase_1": PhaseResult(PhaseStatus.OK, 0.01, f"Dry-Run: Modus {cfg['target']['mode']}, LAA-MAC {sim_laa_mac}").to_dict(),
        "phase_2": PhaseResult(PhaseStatus.OK, 0.01, "Dry-Run: Scope-Lock & Scapy-DHCP-TLV-Schema simuliert").to_dict(),
        "phase_3": PhaseResult(PhaseStatus.OK, 0.01, f"Dry-Run: Protocol-Gated Paralleles PCAP-Parsing & 25 CTF-Plugins geprüft (OUI: {oui.loaded_from})").to_dict(),
        "phase_4": PhaseResult(PhaseStatus.OK, 0.01, f"Dry-Run: Profil '{cfg['target']['profile']}' simuliert").to_dict(),
        "phase_5": PhaseResult(PhaseStatus.OK, 0.01, f"Dry-Run: Rollback auf {sim_orig_mac} simuliert").to_dict(),
    }
    for idx, (key, title) in enumerate(
        [
            ("phase_1", "Schnittstelle & Modus"),
            ("phase_2", "Anbindung & DHCP-Analyse"),
            ("phase_3", "Passiver Mitschnitt & CTF-Analyzer"),
            ("phase_4", "Portal-, TLS-, DNS-, Port- & Active-Probes"),
            ("phase_5", "Bereinigung & Rollback"),
        ],
        start=1,
    ):
        ui.print_phase_start(idx, 5, title)
        ui.print_phase_result(idx, title, phases[key]["status"], phases[key]["duration_sec"], phases[key]["message"])

    dhcp_mock = {
        "assigned_ip": "192.0.2.42",
        "ip_class": "documentation (RFC 5737)",
        "subnet_mask": "255.255.255.0",
        "cidr_prefix": 24,
        "subnet_cidr": "192.0.2.0/24",
        "gateways": ["192.0.2.1"],
        "dns_servers": ["192.0.2.1"],
        "domain_name": "lab.example.invalid",
        "domain_search": ["lab.example.invalid"],
        "dhcp_server_id": "192.0.2.1",
        "lease_time_sec": 3600,
        "pcap_analysis": {
            "parser_used": "scapy",
            "packet_count": 4,
            "message_types": ["Discover", "Offer", "Request", "ACK"],
            "captive_portal_uri_opt114": "https://portal.lab.example.invalid/api",
            "options": [
                {"code": 1, "name": "Subnet Mask", "value": "255.255.255.0", "is_highlighted": True, "is_private_range": False},
                {"code": 3, "name": "Router (Default Gateway)", "value": "192.0.2.1", "is_highlighted": True, "is_private_range": False},
                {"code": 82, "name": "Relay Agent Information (RFC 3046)", "value": 'Agent Circuit ID(1)="sw-ctf-01|Gi0/1"', "is_highlighted": True, "is_private_range": False},
                {"code": 114, "name": "DHCP Captive-Portal (RFC 8910)", "value": "https://portal.lab.example.invalid/api", "is_highlighted": True, "is_private_range": False},
            ],
            "highlighted_options": [],
            "private_options_224_254": [],
        },
    }

    passive_mock = {
        "capture_backend": cfg["capture"]["backend"],
        "configured_duration_sec": cfg["capture"]["duration_sec"],
        "actual_duration_sec": 0.0,
        "oui_db_used": oui.loaded_from,
        "stats": {"total_packets": 0, "file_size_bytes": 0, "protocol_hierarchy_raw": ""},
        "identified_subnets": ["192.0.2.0/24"],
        "arp_entries": [],
        "passive_hosts": [
            {"ip": "192.0.2.1", "ip_class": "documentation (RFC 5737)", "mac": gw_mac, "vendor": oui.lookup(gw_mac), "protocol_source": "ARP"},
            {"ip": "192.0.2.10", "ip_class": "documentation (RFC 5737)", "mac": host_mac, "vendor": oui.lookup(host_mac), "protocol_source": "ARP"},
        ],
        "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
        "dns_observations": {"queries": [], "txt_records": [], "resolved_answers": []},
        "http_metadata": {"hosts": [], "user_agents": [], "requests": [], "responses": []},
        "ctf_plugins": {
            "l2_routing": {"vlans": [], "routing_protocols": [], "llmnr": [], "smb": [], "dhcpv6_packets": 0, "ipv6_ndp": [], "tunnels": []},
            "credentials": {"count": 0, "findings": []},
            "covert_channels": {"dns_exfil_suspects": [], "icmp_anomalies": [], "icmp_reconstructed_ascii": None},
            "flag_scanner": {"count": 0, "patterns": [], "matches": []},
            "anomalies": {"total_anomalies": 0, "arp_conflicts": [], "dns_conflicts": [], "port_scans": [], "beacons": []},
            "object_exporter": {"enabled": True, "count": 0, "export_dir": None, "objects": []},
        },
    }

    probe_mock = {
        "profile": cfg["target"]["profile"],
        "http_probe": {
            "request_url": cfg["probe"]["connectivity_check_url"],
            "resolved_via_dhcp_dns": "192.0.2.1",
            "http_status_code": 302,
            "status_line": "HTTP/1.1 302 Found",
            "remote_ip": "192.0.2.1",
            "remote_port": "80",
            "location": "https://portal.lab.example.invalid/login",
            "redirect_chain": [cfg["probe"]["connectivity_check_url"], "https://portal.lab.example.invalid/login"],
            "captive_portal_detected": True,
            "detection_reasons": ["HTTP-Redirect (302)"],
            "headers": [],
            "cookies": [],
        },
        "tls_probe": {
            "inspected": True,
            "host": "portal.lab.example.invalid",
            "port": 443,
            "common_name": "portal.lab.example.invalid",
            "issuer": "CN=Lab Root CA",
            "sans": ["DNS:portal.lab.example.invalid"],
            "tls_protocol": "TLSv1.3",
            "tls_cipher": "TLS_AES_256_GCM_SHA384",
            "sha256_fingerprint": "00:11:22:33",
        },
        "dns_probe": {"resolver_used": "192.0.2.1", "ptr_lookups": [], "domain_txt_lookups": [], "domain_srv_lookups": []},
        "port_scan": {
            "enabled": True,
            "method": "TCP-Connect (parallel x8, rate-limited)",
            "hosts": [
                {
                    "ip": "192.0.2.1",
                    "roles": ["Gateway", "DNS-Server"],
                    "ports_scanned": 20,
                    "open_ports": [{"port": 53, "protocol": "tcp", "state": "open", "service": "dns", "latency_ms": 1.2}],
                    "closed_count": 19,
                    "filtered_count": 0,
                }
            ],
        },
        "ctf_active": {},
    }

    finished_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    return {
        "metadata": {
            "run_id": run_id,
            "mode": cfg["target"]["mode"],
            "profile": cfg["target"]["profile"],
            "dry_run": True,
            "started_at": started_at,
            "finished_at": finished_at,
            "overall_status": "DRY_RUN_OK",
            "config_path": str(config_path),
            "interface": cfg["target"]["interface"],
            "target_ssid": cfg["target"]["target_ssid"],
            "target_bssid": cfg["target"]["target_bssid"],
            "original_mac": sim_orig_mac,
            "laa_mac": sim_laa_mac,
        },
        "phases": phases,
        "dhcp": dhcp_mock,
        "passive_capture": passive_mock,
        "metadata_probe": probe_mock,
        "rollback": {"success": True, "restored_mac": sim_orig_mac, "actions": [], "errors": []},
        "raw_references": {"run_directory": str(run_dir), "dry_run_info": str(dry_note)},
    }


# ----------------------------------------------------------------------
# Pipeline 2: Offline CTF-PCAP-Analyse (`dlm-network analyze <pcap>`)
# ----------------------------------------------------------------------
def run_offline_pcap_pipeline(
    pcap_path: Path,
    cfg: dict[str, Any],
    run_id: str,
    run_dir: Path,
    logger: logging.Logger,
    ui: TerminalUI,
    ssl_keylog: Optional[Path] = None,
    extra_flag_patterns: Optional[list[str]] = None,
    export_objects: bool = True,
    rules_file: Optional[Path] = None,
) -> dict[str, Any]:
    started_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    t0 = time.monotonic()
    ui.print_phase_start(1, 1, f"Offline-PCAP-Forensik ({pcap_path.name})")

    patterns = list(cfg["ctf_analysis"]["flag_patterns"] or [])
    if extra_flag_patterns:
        for pat in extra_flag_patterns:
            if pat not in patterns:
                patterns.append(pat)

    capture_mgr = PassiveCaptureManager(
        oui_db_paths=cfg["paths"]["oui_db_paths"],
        enabled_plugins=cfg["ctf_analysis"]["enabled_plugins"],
        flag_patterns=patterns or None,
        export_objects=export_objects,
        ssl_keylog=ssl_keylog or cfg["ctf_analysis"]["ssl_keylog"],
        rules_file=rules_file or cfg["ctf_analysis"].get("rules_file"),
    )

    analysis = capture_mgr.analyze_pcap(
        pcap_path=pcap_path,
        run_dir=run_dir,
        include_dhcp=True,
    )
    dur = time.monotonic() - t0
    pkt_cnt = analysis.get("stats", {}).get("total_packets", 0)
    flags_cnt = analysis.get("ctf_plugins", {}).get("flag_scanner", {}).get("count", 0)
    msg = f"{pkt_cnt} Pakete ausgewertet, {len(analysis.get('passive_hosts', []))} Hosts, {flags_cnt} Flag-Treffer"
    ui.print_phase_result(1, "Offline-PCAP-Forensik", PhaseStatus.OK.value, dur, msg)

    finished_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    raw_refs = {
        "run_directory": str(run_dir),
        "input_pcap": str(pcap_path.resolve()),
    }
    if analysis.get("raw_analysis_json"):
        raw_refs["passive_analysis_json"] = analysis["raw_analysis_json"]
    if analysis.get("ctf_plugins", {}).get("object_exporter", {}).get("export_dir"):
        raw_refs["exported_objects_dir"] = analysis["ctf_plugins"]["object_exporter"]["export_dir"]

    return {
        "metadata": {
            "run_id": run_id,
            "mode": "pcap-offline",
            "profile": "forensics",
            "dry_run": False,
            "started_at": started_at,
            "finished_at": finished_at,
            "overall_status": "OK",
            "config_path": "offline-pcap",
            "interface": pcap_path.name,
            "target_ssid": str(pcap_path.resolve()),
            "target_bssid": "–",
            "original_mac": "–",
            "laa_mac": "–",
        },
        "phases": {"phase_3": PhaseResult(PhaseStatus.OK, dur, msg).to_dict()},
        "dhcp": {"pcap_analysis": analysis.get("dhcp_in_pcap", {})},
        "passive_capture": analysis,
        "metadata_probe": {},
        "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
        "raw_references": raw_refs,
    }


# ----------------------------------------------------------------------
# Pipeline 3: Live-Diagnoselauf (`wifi-open`, `wifi-psk`, `iface`)
# ----------------------------------------------------------------------
def run_live_pipeline(
    cfg: dict[str, Any],
    config_path: Path,
    run_id: str,
    run_dir: Path,
    logger: logging.Logger,
    ui: TerminalUI,
) -> dict[str, Any]:
    started_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    target = cfg["target"]
    timeouts = cfg["timeouts"]
    capture_cfg = cfg["capture"]
    ctf_cfg = cfg["ctf_analysis"]
    probe_cfg = cfg["probe"]

    iface_mgr = InterfaceManager(
        interface=target["interface"],
        mode=target["mode"],
        command_timeout=timeouts["command_sec"],
    )
    capture_mgr = PassiveCaptureManager(
        interface=target["interface"],
        duration_sec=capture_cfg["duration_sec"],
        backend=capture_cfg["backend"],
        max_packets=capture_cfg["max_packets"],
        bpf_filter=capture_cfg["bpf_filter"],
        oui_db_paths=cfg["paths"]["oui_db_paths"],
        enabled_plugins=ctf_cfg["enabled_plugins"],
        flag_patterns=ctf_cfg["flag_patterns"],
        export_objects=ctf_cfg["export_objects"],
        ssl_keylog=ctf_cfg["ssl_keylog"],
    )
    prober = MetadataProber(
        interface=target["interface"],
        profile=target["profile"],
        connectivity_check_url=probe_cfg["connectivity_check_url"],
        fallback_connectivity_urls=probe_cfg["fallback_connectivity_urls"],
        user_agent=probe_cfg["user_agent"],
        max_body_bytes=probe_cfg["max_body_bytes"],
        http_timeout=timeouts["http_sec"],
        tls_timeout=timeouts["tls_sec"],
        dns_timeout=timeouts["dns_sec"],
        traceroute_timeout=timeouts["traceroute_sec"],
        dns_srv_prefixes=probe_cfg["dns_srv_prefixes"] or None,
        port_scan_cfg=probe_cfg.get("port_scan"),
        ctf_active_cfg=probe_cfg.get("ctf_active"),
        use_policy_routing=probe_cfg["use_policy_routing"],
    )

    phase_results: dict[str, PhaseResult] = {
        f"phase_{i}": PhaseResult(PhaseStatus.SKIPPED, 0.0, "Nicht ausgeführt") for i in range(1, 6)
    }

    phase1_data: dict[str, Any] = {}
    phase2_data: dict[str, Any] = {}
    phase3_data: dict[str, Any] = {}
    phase4_data: dict[str, Any] = {}
    rollback_data: dict[str, Any] = {}
    aborted_reason: Optional[str] = None

    try:
        # Phase 1
        ui.print_phase_start(1, 5, f"Schnittstelle & Modus ({target['mode']})")
        t0 = time.monotonic()
        try:
            phase1_data = iface_mgr.phase1_isolate_and_configure()
            phase_results["phase_1"] = PhaseResult(
                PhaseStatus.OK,
                time.monotonic() - t0,
                f"Modus {target['mode']} bereit, MAC {phase1_data['laa_mac']}",
                phase1_data,
            )
        except CommandTimeoutError as exc:
            phase_results["phase_1"] = PhaseResult(PhaseStatus.TIMEOUT, time.monotonic() - t0, str(exc))
            aborted_reason = f"Phase 1 TIMEOUT: {exc}"
        except Exception as exc:  # noqa: BLE001
            phase_results["phase_1"] = PhaseResult(PhaseStatus.ERROR, time.monotonic() - t0, str(exc))
            aborted_reason = f"Phase 1 ERROR: {exc}"
        ui.print_phase_result(1, "Schnittstelle & Modus", phase_results["phase_1"].status.value, phase_results["phase_1"].duration_sec, phase_results["phase_1"].message)

        if phase_results["phase_1"].status == PhaseStatus.OK:
            # Phase 2
            ui.print_phase_start(2, 5, "Netzwerk-Anbindung & DHCP-Analyse")
            t0 = time.monotonic()
            try:
                phase2_data = iface_mgr.phase2_associate_and_dhcp(
                    target_ssid=target["target_ssid"],
                    target_bssid=target["target_bssid"],
                    run_dir=run_dir,
                    scan_timeout=timeouts["scan_sec"],
                    associate_timeout=timeouts["associate_sec"],
                    dhcp_timeout=timeouts["dhcp_sec"],
                    wifi_psk=target.get("wifi_psk"),
                )
                dhcp_ip = phase2_data.get("dhcp", {}).get("assigned_ip", "?")
                phase_results["phase_2"] = PhaseResult(
                    PhaseStatus.OK,
                    time.monotonic() - t0,
                    f"Netzwerk aktiv ({target['mode']}), IP={dhcp_ip}",
                    phase2_data,
                )
            except CommandTimeoutError as exc:
                phase_results["phase_2"] = PhaseResult(PhaseStatus.TIMEOUT, time.monotonic() - t0, str(exc))
                aborted_reason = f"Phase 2 TIMEOUT: {exc}"
            except (ScopeLockError, InterfaceError, Exception) as exc:  # noqa: BLE001
                phase_results["phase_2"] = PhaseResult(PhaseStatus.ERROR, time.monotonic() - t0, str(exc))
                aborted_reason = f"Phase 2 ERROR: {exc}"
            ui.print_phase_result(2, "Netzwerk-Anbindung & DHCP-Analyse", phase_results["phase_2"].status.value, phase_results["phase_2"].duration_sec, phase_results["phase_2"].message)

            if phase_results["phase_2"].status == PhaseStatus.OK:
                dhcp_info = phase2_data.get("dhcp", {})

                # Phase 3
                ui.print_phase_start(3, 5, f"Passive Beobachtung & CTF-Analyzer ({capture_cfg['duration_sec']} s)")
                t0 = time.monotonic()
                try:
                    with ui.capture_progress(target["interface"], capture_cfg["duration_sec"]) as prog_cb:
                        phase3_data = capture_mgr.capture_and_analyze(
                            run_dir=run_dir,
                            known_subnet_cidr=dhcp_info.get("subnet_cidr"),
                            progress_callback=prog_cb,
                            on_capture_finished=lambda p, el: ui.print_info(
                                f"Capture beendet ({el:.1f} s, {p.stat().st_size / 1024.0:.1f} KB) — starte PCAP-Auswertung ..."
                            ),
                        )
                    pkt_cnt = phase3_data.get("stats", {}).get("total_packets", 0)
                    fl_cnt = phase3_data.get("ctf_plugins", {}).get("flag_scanner", {}).get("count", 0)
                    phase_results["phase_3"] = PhaseResult(
                        PhaseStatus.OK,
                        time.monotonic() - t0,
                        f"Mitschnitt & CTF-Analyse abgeschlossen ({pkt_cnt} Pakete, {fl_cnt} Flags)",
                        phase3_data,
                    )
                except CommandTimeoutError as exc:
                    phase_results["phase_3"] = PhaseResult(PhaseStatus.TIMEOUT, time.monotonic() - t0, str(exc))
                except (CaptureError, Exception) as exc:  # noqa: BLE001
                    phase_results["phase_3"] = PhaseResult(PhaseStatus.ERROR, time.monotonic() - t0, str(exc))
                ui.print_phase_result(3, "Passive Beobachtung & CTF-Analyzer", phase_results["phase_3"].status.value, phase_results["phase_3"].duration_sec, phase_results["phase_3"].message)

                # Phase 4
                ui.print_phase_start(4, 5, f"Probes & Inspektion (Profil: {target['profile']})")
                t0 = time.monotonic()
                try:
                    phase4_data = prober.run_all_probes(
                        dhcp_info=dhcp_info,
                        run_dir=run_dir,
                        passive_hosts=phase3_data.get("passive_hosts", []),
                    )
                    if phase4_data.get("skipped"):
                        phase_results["phase_4"] = PhaseResult(PhaseStatus.SKIPPED, time.monotonic() - t0, phase4_data.get("reason", "Übersprungen"), phase4_data)
                    else:
                        portal_flag = phase4_data.get("http_probe", {}).get("captive_portal_detected", False)
                        open_ports_total = sum(len(h.get("open_ports", [])) for h in phase4_data.get("port_scan", {}).get("hosts", []))
                        phase_results["phase_4"] = PhaseResult(
                            PhaseStatus.OK,
                            time.monotonic() - t0,
                            f"Abgeschlossen (Captive Portal: {'Ja' if portal_flag else 'Nein'}, offene Ports: {open_ports_total})",
                            phase4_data,
                        )
                except CommandTimeoutError as exc:
                    phase_results["phase_4"] = PhaseResult(PhaseStatus.TIMEOUT, time.monotonic() - t0, str(exc))
                except (ProbeError, Exception) as exc:  # noqa: BLE001
                    phase_results["phase_4"] = PhaseResult(PhaseStatus.ERROR, time.monotonic() - t0, str(exc))
                ui.print_phase_result(4, "Probes & Inspektion", phase_results["phase_4"].status.value, phase_results["phase_4"].duration_sec, phase_results["phase_4"].message)

    except (KeyboardInterrupt, AbortSignalError) as exc:
        ui.print_warning(f"Unterbrochen ({type(exc).__name__}) – führe garantierten Rollback aus.")
        aborted_reason = f"Abbruch durch Signal/Benutzer: {exc}"
    finally:
        ui.print_phase_start(5, 5, "Bereinigung & garantierter Rollback")
        t0 = time.monotonic()
        try:
            capture_mgr.stop_active_capture()
            extra_procs = [capture_mgr.active_process] if capture_mgr.active_process is not None else []
            rollback_data = iface_mgr.phase5_rollback(extra_processes=extra_procs)
            if rollback_data.get("success"):
                phase_results["phase_5"] = PhaseResult(
                    PhaseStatus.OK,
                    time.monotonic() - t0,
                    f"Rollback abgeschlossen (MAC: {rollback_data.get('restored_mac', '-')})",
                    rollback_data,
                )
            else:
                phase_results["phase_5"] = PhaseResult(
                    PhaseStatus.ERROR,
                    time.monotonic() - t0,
                    f"Rollback mit Fehlern: {'; '.join(rollback_data.get('errors', []))}",
                    rollback_data,
                )
        except Exception as exc:  # noqa: BLE001
            rollback_data = {"success": False, "errors": [str(exc)], "actions": []}
            phase_results["phase_5"] = PhaseResult(PhaseStatus.ERROR, time.monotonic() - t0, f"Kritischer Rollback-Fehler: {exc}")
        ui.print_phase_result(5, "Bereinigung & Rollback", phase_results["phase_5"].status.value, phase_results["phase_5"].duration_sec, phase_results["phase_5"].message)

    finished_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    statuses = [r.status for r in phase_results.values()]
    if all(s in (PhaseStatus.OK, PhaseStatus.SKIPPED) for s in statuses) and phase_results["phase_5"].status == PhaseStatus.OK and not aborted_reason:
        overall_status = "OK"
    elif phase_results["phase_5"].status != PhaseStatus.OK:
        overall_status = "ROLLBACK_ERROR"
    elif aborted_reason or any(s in (PhaseStatus.ERROR, PhaseStatus.TIMEOUT) for s in statuses):
        overall_status = "ABORTED_WITH_ROLLBACK"
    else:
        overall_status = "PARTIAL"

    raw_refs: dict[str, str] = {"run_directory": str(run_dir), "execution_log": str(cfg["paths"]["log_file"])}
    for fname, label in [
        ("iw_scan.txt", "iw_scan_raw"),
        ("iw_link.txt", "iw_link_raw"),
        ("dhclient.lease", "dhcp_lease"),
        ("dhclient.log", "dhclient_log"),
        ("dhcp_handshake.pcapng", "dhcp_handshake_pcap"),
        ("ip_addr_route.txt", "ip_addr_route"),
        ("passive_capture.pcapng", "passive_capture_pcap"),
        ("capture_tool.log", "capture_tool_log"),
        ("passive_analysis_raw.json", "passive_analysis_json"),
        ("http_probe_headers.txt", "http_probe_headers"),
        ("http_probe_body.txt", "http_probe_body"),
        ("tls_cert_raw.txt", "tls_cert_raw"),
        ("dns_probe.txt", "dns_probe_raw"),
        ("port_scan.txt", "port_scan_raw"),
        ("traceroute.txt", "traceroute_raw"),
    ]:
        cand = run_dir / fname
        if cand.exists():
            raw_refs[label] = str(cand)

    return {
        "metadata": {
            "run_id": run_id,
            "mode": target["mode"],
            "profile": target["profile"],
            "dry_run": False,
            "started_at": started_at,
            "finished_at": finished_at,
            "overall_status": overall_status,
            "aborted_reason": aborted_reason,
            "config_path": str(config_path),
            "interface": target["interface"],
            "target_ssid": target["target_ssid"],
            "target_bssid": target["target_bssid"],
            "original_mac": phase1_data.get("original_mac") or iface_mgr.snapshot.original_mac,
            "laa_mac": phase1_data.get("laa_mac") or iface_mgr.snapshot.laa_mac,
        },
        "phases": {k: v.to_dict() for k, v in phase_results.items()},
        "dhcp": phase2_data.get("dhcp", {}),
        "passive_capture": phase3_data,
        "metadata_probe": phase4_data,
        "rollback": rollback_data,
        "raw_references": raw_refs,
    }


# ----------------------------------------------------------------------
# CLI-Parser (Subcommands + volle v2-Rückwärtskompatibilität)
# ----------------------------------------------------------------------
def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("-c", "--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Pfad zur target.yaml")
    p.add_argument("--no-pdf", action="store_true", help="Deaktiviert A4-PDF-Export")
    p.add_argument("--no-color", action="store_true", help="Deaktiviert farbige Terminal-Ausgabe")
    p.add_argument("--redact", action="store_true", help="Anonymisiert MACs & persönliche Gerätenamen im Report")
    p.add_argument("-v", "--verbose", action="store_true", help="Ausführliche Debug-Ausgaben")


def build_subcommand_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dlm-network",
        description=f"dlm-network v{TOOL_VERSION} – High-Speed Enterprise- & CTF-Networking-Recon-, Adaptive-Orchestrator- & PCAP-Forensik-Workbench",
    )
    sub = parser.add_subparsers(dest="command")

    # 0. auto (Vollautomatischer, adaptiver Entscheidungsbaum-Orchestrator)
    p_auto = sub.add_parser(
        "auto",
        help="Vollautomatischer adaptiver Ablauf (erkennt PCAP/Batch/Logs/LAN/VPN/WLAN & führt selektive Zweige aus)",
    )
    p_auto.add_argument(
        "target",
        nargs="?",
        default="auto",
        help="Ziel: 'auto' (Standard), PCAP-Datei, PCAP-Ordner, Nmap/Zeek/EVE-Log oder Interface (eth0/tun0/wlan0)",
    )
    _add_common_flags(p_auto)
    p_auto.add_argument("--show-tree", action="store_true", help="Zeigt den vollständigen Entscheidungsbaum (alle Zweige) an")
    p_auto.add_argument("--plan-only", action="store_true", help="Klassifiziert das Ziel und zeigt den Ablaufplan ohne Ausführung")
    p_auto.add_argument("--stealth", action="store_true", help="Erzwingt rein passiven Zweig C6 (0 aktive Pakete)")
    p_auto.add_argument("--monitor", action="store_true", help="Bevorzugt passiven 802.11-Monitor-Modus auf WLAN-Interfaces")
    p_auto.add_argument("--dry-run", action="store_true", help="Simuliert Live-Zweige ohne Netzwerkänderungen")
    p_auto.add_argument("--simulate-env", choices=list(SIMULATABLE_ENVIRONMENTS), help="Simuliert gezielt einen Live-Entscheidungsbaum-Zweig")
    p_auto.add_argument("--baseline", type=Path, help="Optionales Baseline-PCAP oder Run-Verzeichnis für Auto-Diff (Zweig B3)")
    p_auto.add_argument("--merge", type=Path, help="Optionales Run-Verzeichnis zum Mergen bei Nmap-XML-Eingabe (A3.1)")
    p_auto.add_argument("--ssl-keylog", type=Path, help="Optionales SSLKEYLOGFILE für TLS-Entschlüsselung")
    p_auto.add_argument("--rules", type=Path, help="Optionale YAML-Detection-Rules-Datei")
    p_auto.add_argument("--engagement", help="Einsatzfreigabe-ID (config/engagements/<id>.yaml) oder Pfad zu einer Einsatzdatei (begrenzt Live-Läufe auf den erlaubten Umfang)")
    p_auto.add_argument("-d", "--duration", type=int, help="Capture-Dauer in Sekunden für Live-Zweige")
    p_auto.add_argument(
        "--port-profile",
        choices=["fast", "standard", "deep", "peak", "full"],
        default="peak",
        help="TCP-Port-Profil für adaptive Live-Probes (Standard: peak)",
    )
    p_auto.add_argument(
        "--no-hardware",
        action="store_true",
        help="Deaktiviert parallelen Flipper-Zero-/ESP32-Marauder-Hintergrund-Sensor (Zweig H1)",
    )
    p_auto.add_argument(
        "--keep-link",
        action="store_true",
        help="Erhält bestehende WLAN-Verbindung (kein NM-/MAC-Reset, direktes Capture im Modus `iface`)",
    )
    p_auto.add_argument(
        "--scale",
        type=float,
        default=1.0,
        help="Skalierungsfaktor für Timeouts, Host-Limits, Hardware-Zyklus & tshark-Post-Processing (0.25–5.0, z. B. 0.5 oder 3)",
    )
    p_auto.add_argument(
        "--continue-run",
        "--resume",
        "--extend-report",
        dest="continue_run",
        type=Path,
        help="Setzt ein bestehendes Run-Verzeichnis / `summary.json` fort und erweitert dessen Report (Zweig C7)",
    )

    # 1. run
    p_run = sub.add_parser("run", help="Startet einen Live- oder Dry-Run-Diagnoselauf")
    _add_common_flags(p_run)
    p_run.add_argument("--mode", choices=["wifi-open", "wifi-psk", "iface", "wifi-monitor"], help="Überschreibt target.mode")
    p_run.add_argument("--profile", choices=["passive", "recon", "ctf-active"], help="Überschreibt target.profile")
    p_run.add_argument("--preset", choices=sorted(PRESETS.keys()), help="Wendet ein vordefiniertes Recon-Preset an")
    p_run.add_argument("-i", "--interface", help="Überschreibt target.interface")
    p_run.add_argument("-d", "--duration", type=int, help="Capture-Dauer in Sekunden")
    p_run.add_argument("--dry-run", action="store_true", help="Simuliert die Pipeline ohne Netzwerkänderungen")
    p_run.add_argument("--engagement", help="Einsatzfreigabe-ID oder Pfad (begrenzt den Live-Lauf auf den erlaubten Umfang)")

    # 2. analyze
    p_ana = sub.add_parser("analyze", help="Offline-CTF-Forensik auf einer beliebigen PCAP/PCAPNG-Datei")
    p_ana.add_argument("pcap", type=Path, help="Pfad zur .pcap / .pcapng Datei")
    _add_common_flags(p_ana)
    p_ana.add_argument("--preset", choices=sorted(PRESETS.keys()), help="Optionales Analyse-Preset")
    p_ana.add_argument("--ssl-keylog", type=Path, help="Pfad zu SSLKEYLOGFILE für TLS-Entschlüsselung")
    p_ana.add_argument("--rules", type=Path, help="Pfad zu eigener YAML-Detection-Rules-Datei")
    p_ana.add_argument("--flag-regex", action="append", help="Zusätzliches Flag-/Pattern-Regex (mehrfach möglich)")
    p_ana.add_argument("--no-export-objects", action="store_true", help="Kein automatischer Datei-Objekt-Export")

    # 3. scan
    p_scan = sub.add_parser("scan", help="Listet sichtbare WLAN-APs auf dem Interface auf (rein lesend)")
    _add_common_flags(p_scan)
    p_scan.add_argument("-i", "--interface", help="WLAN-Interface für den Scan")

    # 4. diff
    p_diff = sub.add_parser("diff", help="Vergleicht zwei dlm-Durchläufe (Verzeichnisse oder summary.json)")
    p_diff.add_argument("run_a", type=Path, help="Basis-Durchlauf A")
    p_diff.add_argument("run_b", type=Path, help="Ziel-Durchlauf B")
    p_diff.add_argument("--json-out", type=Path, help="Optional: Diff als JSON-Datei speichern")
    p_diff.add_argument("--no-color", action="store_true")

    # 4b. pcap-diff (Direkter PCAP-zu-PCAP-Vergleich)
    p_pdiff = sub.add_parser("pcap-diff", help="Vergleicht zwei PCAP/PCAPNG-Dateien direkt (Hosts, Flows, DNS, SNIs, Flags)")
    p_pdiff.add_argument("pcap_a", type=Path, help="Baseline-PCAP A")
    p_pdiff.add_argument("pcap_b", type=Path, help="Ziel-PCAP B")
    p_pdiff.add_argument("--json-out", type=Path, help="Optional: PCAP-Diff als JSON-Datei speichern")
    p_pdiff.add_argument("--no-color", action="store_true")

    # 5. report
    p_rep = sub.add_parser("report", help="Rendert Markdown/HTML/PDF aus einer bestehenden summary.json neu")
    p_rep.add_argument("run_path", type=Path, help="Run-Verzeichnis oder Pfad zu summary.json")
    _add_common_flags(p_rep)

    # 6. check-deps
    p_chk = sub.add_parser("check-deps", help="Prüft Systemabhängigkeiten und Konfigurationssyntax")
    _add_common_flags(p_chk)

    # 7. presets
    p_pre = sub.add_parser("presets", help="Listet alle verfügbaren Recon- & Forensik-Presets auf")
    p_pre.add_argument("--no-color", action="store_true")

    # 8. query (SQLite-Asset-Datenbank)
    p_qry = sub.add_parser("query", help="Durchsucht die lokale SQLite-Asset-Wissensbasis (data/dlm_network.db)")
    p_qry.add_argument("-c", "--config", type=Path, default=DEFAULT_CONFIG_PATH)
    p_qry.add_argument("--db", type=Path, help="Pfad zur SQLite-Datenbank (Standard: data/dlm_network.db)")
    p_qry.add_argument("--ip", help="Nach IP-Adresse filtern")
    p_qry.add_argument("--mac", help="Nach MAC-Adresse filtern")
    p_qry.add_argument("--port", type=int, help="Nach offenem Port filtern (z. B. 445)")
    p_qry.add_argument("--sni", help="Nach TLS-SNI-Hostname filtern")
    p_qry.add_argument("--flags", action="store_true", help="Alle gespeicherten CTF-Flags anzeigen")
    p_qry.add_argument("--no-color", action="store_true")

    # 9. watch (Echtzeit-Live-Dashboard)
    p_wt = sub.add_parser("watch", help="Echtzeit-Terminal-Dashboard für laufendes Interface-Monitoring")
    p_wt.add_argument("-i", "--interface", required=True, help="Ziel-Interface (z. B. wlan0, eth0, tun0)")
    p_wt.add_argument("-d", "--duration", type=int, default=0, help="Optionale Dauer in Sekunden (0 = bis Ctrl+C)")
    p_wt.add_argument("--save-pcap", type=Path, help="Optional: Ring-Buffer-PCAP-Dateipräfix")
    p_wt.add_argument("--no-color", action="store_true")

    # 10. import-nmap (Nmap-XML-Import & optionaler Merge in PCAP-Lauf)
    p_nm = sub.add_parser("import-nmap", help="Importiert eine `nmap -oX` XML-Datei (optional Merge mit dlm-Lauf)")
    p_nm.add_argument("xml", type=Path, help="Pfad zur Nmap-XML-Datei")
    p_nm.add_argument("--merge", type=Path, help="Optional: Run-Verzeichnis oder summary.json zum Verschmelzen")
    _add_common_flags(p_nm)

    # 11. import-zeek
    p_zk = sub.add_parser("import-zeek", help="Importiert Zeek-Logs (conn/dns/ssl/http.log, TSV oder JSON)")
    p_zk.add_argument("path", type=Path, help="Zeek-Log-Verzeichnis oder einzelne .log-Datei")
    _add_common_flags(p_zk)

    # 12. import-eve
    p_ev = sub.add_parser("import-eve", help="Importiert Suricata `eve.json` (Alerts, DNS, TLS, HTTP)")
    p_ev.add_argument("eve_json", type=Path, help="Pfad zu Suricata eve.json")
    _add_common_flags(p_ev)

    # 12b. import-marauder (Flipper Zero & ESP32 Marauder, rein passiv)
    p_mr = sub.add_parser("import-marauder", help="Importiert ESP32-Marauder-/Flipper-Zero-Logs (Datei oder passiver USB-Serial-Live-Capture)")
    p_mr.add_argument("source", nargs="?", help="Pfad zur Log-/JSON-/Flipper-Datei oder Serial-Port (z. B. /dev/ttyACM0 mit --live)")
    p_mr.add_argument("--live", action="store_true", help="Liest passiv direkt vom USB-Serial-Port via pyserial")
    p_mr.add_argument("--list-ports", action="store_true", help="Listet erkannte Flipper-/ESP32-USB-Serial-Ports auf")
    p_mr.add_argument("--baud", type=int, default=115200, help="Baudrate für --live (Standard: 115200)")
    p_mr.add_argument("-d", "--duration", type=int, default=15, help="Passive Scan-Dauer in Sekunden für --live")
    p_mr.add_argument("--mode", choices=sorted(ALLOWED_PASSIVE_COMMANDS - {"stopscan"}), default="scanap", help="Passives Marauder-Kommando")
    p_mr.add_argument("--merge", type=Path, help="Optional: Run-Verzeichnis oder summary.json zum Zusammenführen")
    _add_common_flags(p_mr)

    # 12b-2. import-flipper-sd (Multi-Band Flipper-Zero-SD-Inventar: Sub-GHz, NFC, LF-RFID, IR, iButton, 802.15.4-Logs)
    p_fsd = sub.add_parser("import-flipper-sd", help="Inventarisiert rein lesend einen Flipper-Zero-Ordner (.sub/.nfc/.rfid/.ir/.ibtn + Sub-GHz/WPAN-Logs)")
    p_fsd.add_argument("directory", type=Path, help="Pfad zum Flipper-SD-Dump oder Asset-Ordner")
    p_fsd.add_argument("--merge", type=Path, help="Optional: Run-Verzeichnis oder summary.json zum Zusammenführen")
    _add_common_flags(p_fsd)

    # 12b-3. investigate (Automatische Post-Run Finding-Investigation & Evidenz-Validierung)
    p_inv = sub.add_parser("investigate", help="Untersucht & validiert alle Findings eines Laufs (CONFIRMED / LIKELY_FALSE_POSITIVE / NEEDS_MANUAL_REVIEW)")
    p_inv.add_argument("run_path", type=Path, help="Run-Verzeichnis oder summary.json")
    p_inv.add_argument("--update-report", action="store_true", help="Speichert finding_validation in summary.json & rendert Reports neu")
    p_inv.add_argument("--json-out", type=Path, help="Schreibt Validierungsbericht zusätzlich als JSON")
    _add_common_flags(p_inv)

    # 12c. suite (Post-Capture Analyse-Suite Integration)
    p_su = sub.add_parser("suite", help="Prüft Post-Capture-Analyse-Tools (Wireshark/Suricata/Zeek/jq), erstellt Handoff-Bundle & startet optional")
    p_su.add_argument("run_path", nargs="?", type=Path, help="Optional: Run-Verzeichnis oder summary.json für Handoff-Bundle/Launch")
    p_su.add_argument("--launch", choices=["status", "wireshark", "suricata", "zeek", "zui", "networkminer", "cyberchef"], default="status", help="Aktion: status (Standard) oder Tool starten")
    p_su.add_argument("--install", choices=list(SUITE_INSTALL_TARGETS), default=None, help="Installiert ein oder alle erlaubten Post-Capture-Werkzeuge (all, cli oder Toolname)")
    p_su.add_argument("--no-color", action="store_true")

    # 13. batch (Multi-PCAP-Ordner-Triage)
    p_bt = sub.add_parser("batch", help="Analysiert alle .pcap/.pcapng-Dateien eines Ordners und erstellt eine Triage-Matrix")
    p_bt.add_argument("directory", type=Path, help="Verzeichnis mit PCAP-/PCAPNG-Dateien")
    _add_common_flags(p_bt)
    p_bt.add_argument("--rules", type=Path, help="Pfad zu eigener YAML-Rules-Datei")

    # 14. slice (PCAP-Filter/Slicer)
    p_sl = sub.add_parser("slice", help="Schneidet gezielt Teil-PCAPs nach Host, Stream, VLAN oder Filter aus")
    p_sl.add_argument("input_pcap", type=Path, help="Quell-PCAP")
    p_sl.add_argument("-o", "--output", type=Path, required=True, help="Ziel-.pcapng-Datei")
    p_sl.add_argument("--host", help="IPv4/IPv6-Host filtern")
    p_sl.add_argument("--stream", type=int, help="TCP-Stream-Nummer filtern")
    p_sl.add_argument("--vlan", type=int, help="802.1Q VLAN-ID filtern")
    p_sl.add_argument("--filter", help="Freier Wireshark-Display-Filter")
    p_sl.add_argument("--no-color", action="store_true")

    # 15. writeup (Automatisches CTF-Markdown-Writeup-Gerüst)
    p_wu = sub.add_parser("writeup", help="Generiert ein CTF-Markdown-Writeup-Gerüst aus einem dlm-Lauf")
    p_wu.add_argument("run_path", type=Path, help="Run-Verzeichnis oder summary.json")
    p_wu.add_argument("-o", "--output", type=Path, help="Ausgabepfad für writeup.md")
    p_wu.add_argument("--no-color", action="store_true")

    # 16. ui (Interactive WebUI & Modular Suite Control Plane)
    p_ui = sub.add_parser("ui", help="Startet die interaktive WebUI- & API-Steuerung (Standard: 127.0.0.1:8787)")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind-Adresse (Standard: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8787, help="TCP-Port (Standard: 8787)")
    p_ui.add_argument(
        "--profile",
        choices=["auto", "software-only", "flipper-only", "marauder-only", "flipper-marauder"],
        default="auto",
        help="Optionaler Hardware-Profil-Override für Modul-Erkennung/Tests",
    )
    p_ui.add_argument("--no-auth", action="store_true", help="Deaktiviert Token-Auth (nur für isolierte lokale Tests)")
    p_ui.add_argument("--no-color", action="store_true")

    # 16b. engagements (Einsatzfreigaben prüfen & abgelaufene Läufe löschen)
    p_eng = sub.add_parser("engagements", help="Prüft Einsatzfreigaben (Baustein 1) & löscht abgelaufene Läufe nach Ablauf der Aufbewahrungsfrist")
    p_eng.add_argument("engagement_id", nargs="?", help="Optionale Einsatz-ID oder Pfad zum Prüfen/Anzeigen")
    p_eng.add_argument("--purge-expired", action="store_true", help="Löscht Läufe mit abgelaufener Aufbewahrungsfrist (inkl. Berichte)")
    p_eng.add_argument("--yes", action="store_true", help="Löschen ohne Rückfrage ausführen")
    _add_common_flags(p_eng)

    # 17. worker (Isolierter SQLite-Queue-Worker für Docker `--profile engine`)
    p_wk = sub.add_parser("worker", help="Startet den isolierten Background-Job-Worker (data/suite_queue.db)")
    p_wk.add_argument("--db", type=Path, help="Pfad zur SQLite-Queue (Standard: data/suite_queue.db)")
    p_wk.add_argument("--worker-id", default="suite-engine", help="Name des Workers")
    p_wk.add_argument("--poll", type=float, default=2.0, help="Polling-Intervall in Sekunden")
    p_wk.add_argument("--no-color", action="store_true")

    return parser


def _normalize_legacy_argv(argv: list[str]) -> list[str]:
    """Mappt v2-Aufrufe (`--dry-run`, `--scan-only`, `--check-deps`, `--config ...`) auf v3-Subcommands."""
    if not argv:
        return ["run"]
    if argv[0] in ("-h", "--help"):
        return argv
    if argv[0] in SUBCOMMANDS:
        return argv
    if "--scan-only" in argv:
        return ["scan", *[a for a in argv if a != "--scan-only"]]
    if "--check-deps" in argv:
        return ["check-deps", *[a for a in argv if a != "--check-deps"]]
    return ["run", *argv]


def run_scan_only(config_path: Path, ui: TerminalUI, interface_override: Optional[str] = None) -> int:
    try:
        cfg = load_and_validate_config(config_path, dry_run=True, interface_override=interface_override)
    except Exception as exc:  # noqa: BLE001
        ui.print_error(f"Konfigurationsfehler: {exc}")
        return 2

    iface = cfg["target"]["interface"]
    if os.geteuid() != 0:
        ui.print_warning(f"Für `iw dev {iface} scan` sind in der Regel Root-Rechte (sudo) erforderlich.")
    try:
        proc = run_command(["iw", "dev", iface, "scan"], timeout=cfg["timeouts"]["scan_sec"], check=True)
    except Exception as exc:  # noqa: BLE001
        ui.print_error(f"Scan auf '{iface}' fehlgeschlagen: {exc}")
        return 1

    aps = parse_iw_scan(proc.stdout)
    aps.sort(key=lambda a: a.get("signal_dbm") if a.get("signal_dbm") is not None else -999.0, reverse=True)
    ui.print_scan_results(iface, aps, str(config_path))
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    norm_argv = _normalize_legacy_argv(raw_argv)

    parser = build_subcommand_parser()
    args = parser.parse_args(norm_argv)
    ui = TerminalUI(version=TOOL_VERSION, no_color=getattr(args, "no_color", False))

    # --- auto (Vollautomatische adaptive Orchestrierung) ---
    if args.command == "auto":
        if args.show_tree:
            ui.print_decision_tree(DECISION_TREE_CATALOG)
            return 0
        try:
            try:
                engagement = resolve_engagement(getattr(args, "engagement", None), PROJECT_ROOT)
            except EngagementError as exc:
                ui.print_error(f"Einsatzfreigabe ungültig: {exc}")
                return 2
            if engagement is not None:
                ui.print_info(
                    f"Einsatzfreigabe {engagement.engagement_id} aktiv — Kunde: {engagement.customer}, "
                    f"gültig bis {engagement.valid_until:%d.%m.%Y %H:%M}, erlaubt: {', '.join(sorted(engagement.allow))}"
                )
            # Kompakter Default von 30 s für `dlm-network auto` (statt 120 s), falls `-d` nicht explizit gesetzt
            auto_duration = args.duration if args.duration is not None else 30
            cfg = load_and_validate_config(
                args.config,
                dry_run=True,
                duration_override=auto_duration,
            )
            orch = AdaptiveOrchestrator(
                cfg=cfg,
                ui=ui,
                dry_run=args.dry_run,
                stealth=args.stealth,
                monitor=args.monitor,
                no_pdf=args.no_pdf,
                redact=args.redact,
                ssl_keylog=args.ssl_keylog,
                rules_file=args.rules,
                baseline=args.baseline,
                merge_run=args.merge,
                simulate_env=args.simulate_env,
                port_profile=args.port_profile,
                enable_hardware=not args.no_hardware,
                keep_link=args.keep_link,
                scale=args.scale,
                continue_run=args.continue_run,
                engagement=engagement,
            )
            if args.plan_only:
                plan = orch.plan(args.target)
                ui.print_orchestration_plan(plan)
                return 0
            auto_logger = setup_logging(cfg["paths"]["log_file"], verbose=args.verbose, quiet_console=not args.verbose)
            previous_sigterm = _install_signal_handlers(auto_logger)
            try:
                summary, _report_files = orch.execute(args.target)
            finally:
                signal.signal(signal.SIGTERM, previous_sigterm)
            st = summary.get("metadata", {}).get("overall_status", "OK")
            return 0 if st in ("OK", "DRY_RUN_OK", "PARTIAL") else 1
        except KeyboardInterrupt:
            ui.print_warning("dlm-network auto durch Benutzer abgebrochen.")
            return 130
        except AbortSignalError as exc:
            ui.print_warning(f"dlm-network auto abgebrochen: {exc}")
            return 143
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Adaptive Orchestrierung fehlgeschlagen: {exc}")
            return 1

    # --- presets ---
    if args.command == "presets":
        ui.print_presets(PRESETS)
        return 0

    # --- query (SQLite Asset DB) ---
    if args.command == "query":
        try:
            cfg = load_and_validate_config(args.config, dry_run=True)
            db_path = args.db or (cfg["paths"]["base_dir"] / "data" / "dlm_network.db")
            db = AssetDatabase(db_path)
            qres = db.query(ip=args.ip, mac=args.mac, port=args.port, sni=args.sni, only_flags=args.flags)
            ui.print_db_query_results(qres)
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"DB-Abfrage fehlgeschlagen: {exc}")
            return 1

    # --- watch (Live-Dashboard) ---
    if args.command == "watch":
        return run_live_watch(
            interface=args.interface,
            duration_sec=args.duration,
            save_pcap_prefix=args.save_pcap,
            no_color=args.no_color,
        )

    # --- import-nmap ---
    if args.command == "import-nmap":
        try:
            cfg = load_and_validate_config(args.config, dry_run=True, mode_override="pcap-offline")
            nmap_data = parse_nmap_xml(args.xml)
            base_sum = load_run_summary(args.merge) if args.merge else None
            run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
            run_dir = cfg["paths"]["data_runs_dir"] / f"nmap_{run_id}"
            run_dir.mkdir(parents=True, exist_ok=True)
            summary = merge_nmap_into_summary(nmap_data, base_summary=base_sum, run_id=run_id)
            db_path = cfg["paths"]["base_dir"] / "data" / "dlm_network.db"
            summary = _enrich_with_correlation_and_exports(summary, run_dir, db_path=db_path)
            if args.redact:
                summary = redact_summary(summary)
            reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
            report_files = reporter.generate(summary, run_dir)
            ui.print_summary_dashboard(summary, report_files)
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Nmap-Import fehlgeschlagen: {exc}")
            return 1

    # --- import-zeek ---
    if args.command == "import-zeek":
        try:
            cfg = load_and_validate_config(args.config, dry_run=True, mode_override="pcap-offline")
            run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
            run_dir = cfg["paths"]["data_runs_dir"] / f"zeek_{run_id}"
            run_dir.mkdir(parents=True, exist_ok=True)
            summary = import_zeek_logs(args.path, run_id=run_id)
            db_path = cfg["paths"]["base_dir"] / "data" / "dlm_network.db"
            summary = _enrich_with_correlation_and_exports(summary, run_dir, db_path=db_path)
            if args.redact:
                summary = redact_summary(summary)
            reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
            report_files = reporter.generate(summary, run_dir)
            ui.print_summary_dashboard(summary, report_files)
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Zeek-Import fehlgeschlagen: {exc}")
            return 1

    # --- import-eve ---
    if args.command == "import-eve":
        try:
            cfg = load_and_validate_config(args.config, dry_run=True, mode_override="pcap-offline")
            run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
            run_dir = cfg["paths"]["data_runs_dir"] / f"eve_{run_id}"
            run_dir.mkdir(parents=True, exist_ok=True)
            summary = import_suricata_eve(args.eve_json, run_id=run_id)
            db_path = cfg["paths"]["base_dir"] / "data" / "dlm_network.db"
            summary = _enrich_with_correlation_and_exports(summary, run_dir, db_path=db_path)
            if args.redact:
                summary = redact_summary(summary)
            reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
            report_files = reporter.generate(summary, run_dir)
            ui.print_summary_dashboard(summary, report_files)
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Suricata-EVE-Import fehlgeschlagen: {exc}")
            return 1

    # --- import-marauder (Flipper Zero & ESP32 Marauder) ---
    if args.command == "import-marauder":
        try:
            if args.list_ports:
                ports = detect_serial_ports()
                if not ports:
                    ui.print_info("Keine USB-Serial-Ports (/dev/ttyACM* / /dev/ttyUSB*) erkannt.")
                else:
                    for p in ports:
                        hint = f" [{p['hint']}]" if p.get("hint") else ""
                        ui.print_info(f"{p['device']} — {p['description']}{hint}")
                return 0
            if not args.source:
                ui.print_error("Bitte Logdatei angeben oder `--live /dev/ttyACM0` / `--list-ports` nutzen.")
                return 2
            cfg = load_and_validate_config(args.config, dry_run=True, mode_override="pcap-offline")
            run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
            run_dir = cfg["paths"]["data_runs_dir"] / f"marauder_{run_id}"
            run_dir.mkdir(parents=True, exist_ok=True)
            oui = OUILookup(cfg["paths"]["oui_db_paths"])
            base_sum = load_run_summary(args.merge) if args.merge else None
            if args.live:
                raw_txt = capture_marauder_serial(
                    port=args.source,
                    baud=args.baud,
                    duration_sec=args.duration,
                    command=args.mode,
                )
                raw_file = run_dir / "marauder_serial_raw.log"
                raw_file.write_text(raw_txt, encoding="utf-8")
                parsed = parse_marauder_output(raw_txt, source_name=args.source, oui_lookup=oui)
                summary = merge_marauder_into_summary(parsed, base_summary=base_sum, run_id=run_id)
                summary.setdefault("raw_references", {})["marauder_serial_log"] = str(raw_file)
            else:
                summary = import_marauder_log(Path(args.source), base_summary=base_sum, run_id=run_id, oui_lookup=oui)
            db_path = cfg["paths"]["base_dir"] / "data" / "dlm_network.db"
            summary = _enrich_with_correlation_and_exports(summary, run_dir, db_path=db_path)
            if args.redact:
                summary = redact_summary(summary)
            reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
            report_files = reporter.generate(summary, run_dir)
            ui.print_summary_dashboard(summary, report_files)
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Marauder-/Flipper-Import fehlgeschlagen: {exc}")
            return 1

    # --- import-flipper-sd (Multi-Band Flipper-Zero-Inventar) ---
    if args.command == "import-flipper-sd":
        try:
            if not args.directory.is_dir():
                ui.print_error(f"Verzeichnis nicht gefunden: {args.directory}")
                return 2
            cfg = load_and_validate_config(args.config, dry_run=True, mode_override="pcap-offline")
            run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
            run_dir = cfg["paths"]["data_runs_dir"] / f"flipper_sd_{run_id}"
            run_dir.mkdir(parents=True, exist_ok=True)
            inv = parse_flipper_sd_directory(args.directory)
            base_sum = load_run_summary(args.merge) if args.merge else None
            summary = merge_marauder_into_summary(
                {
                    "source": f"flipper-sd:{args.directory.name}",
                    "ap_count": 0,
                    "probe_count": 0,
                    "ble_count": 0,
                    "flipper_asset_count": inv["asset_count"],
                    "static_subghz_count": inv["static_subghz_count"],
                    "access_points": [],
                    "probe_requests": [],
                    "client_pnls": [],
                    "ble_devices": [],
                    "wpan_events": inv["wpan_events"],
                    "flipper_assets": inv["assets"],
                },
                base_summary=base_sum,
                run_id=run_id,
            )
            summary.setdefault("passive_capture", {}).setdefault("hardware_sensors", {})["flipper_sd"] = inv
            summary["rf_spectrum"] = build_rf_spectrum_summary(
                marauder_data=summary.get("passive_capture", {}).get("hardware_sensors", {}).get("esp32_marauder"),
                flipper_inventory=inv,
                pcap_plugins=summary.get("passive_capture", {}).get("ctf_plugins"),
            )
            db_path = cfg["paths"]["base_dir"] / "data" / "dlm_network.db"
            summary = _enrich_with_correlation_and_exports(summary, run_dir, db_path=db_path)
            if args.redact:
                summary = redact_summary(summary)
            reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
            report_files = reporter.generate(summary, run_dir)
            ui.print_summary_dashboard(summary, report_files)
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Flipper-SD-Import fehlgeschlagen: {exc}")
            return 1

    # --- investigate (Post-Run Finding-Investigation & Validierung) ---
    if args.command == "investigate":
        try:
            summary = load_run_summary(args.run_path)
            rdir = args.run_path if args.run_path.is_dir() else args.run_path.parent
            sum_path = rdir / "summary.json"
            val = validate_all_findings(summary)
            summary["finding_validation"] = val
            cv = val.get("counts_by_verdict", {})
            ui.print_info(
                f"Finding-Investigation ({val.get('total_findings', 0)} Befunde): "
                f"CONFIRMED={cv.get('CONFIRMED', 0)} · LIKELY_FP={cv.get('LIKELY_FALSE_POSITIVE', 0)} · "
                f"REVIEW={cv.get('NEEDS_MANUAL_REVIEW', 0)} · CONTEXT={cv.get('BENIGN_CONTEXT', 0)} | "
                f"Bereinigtes Risiko: {val.get('adjusted_risk_level')} ({val.get('adjusted_risk_score')}/100)"
            )
            for item in val.get("results", []):
                tag = item["verdict"]
                ui.print_info(
                    f"  [{tag:21s} {item['confidence_pct']:3d}%] {item['severity']:6s} {item['finding_id']} ({item['target']}) — {item['rationale']}"
                )
            if args.json_out:
                args.json_out.write_text(json.dumps(val, indent=2, ensure_ascii=False), encoding="utf-8")
                ui.print_info(f"JSON gespeichert: {args.json_out}")
            if args.update_report:
                sum_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
                cfg = load_and_validate_config(args.config, dry_run=True, mode_override="pcap-offline")
                reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
                reporter.generate(summary, rdir)
                ui.print_info(f"Summary & Reports aktualisiert: {rdir}")
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Finding-Investigation fehlgeschlagen: {exc}")
            return 1

    # --- suite (Post-Capture Analyse-Suite) ---
    if args.command == "suite":
        try:
            if args.install:
                res_inst = run_suite_install(args.install, project_root=PROJECT_ROOT)
                for row in res_inst.get("results", []):
                    lvl = "OK" if row.get("ok") else row.get("status", "ERROR")
                    print(f"[{lvl}] {row.get('tool')}: {row.get('message')}")
                ui.print_suite_status(res_inst.get("tools", detect_suite_tools()), None)
                if res_inst.get("partial"):
                    print(
                        f"[HINWEIS] {res_inst.get('tools_ok')}/{res_inst.get('tools_total')} im Container aktiv · "
                        f"{res_inst.get('host_action_count')} Desktop-/GUI-Tool(s) optional auf dem Host installieren "
                        f"(sudo ./scripts/install_postcapture_tools.sh --all)."
                    )
                return 0 if res_inst.get("ok") else 1
            tools = detect_suite_tools()
            bundle: Optional[dict[str, str]] = None
            if args.run_path:
                summary = load_run_summary(args.run_path)
                rdir = args.run_path if args.run_path.is_dir() else args.run_path.parent
                res = launch_suite_tool(args.launch, summary, rdir)
                bundle = res.get("bundle")
                ui.print_suite_status(tools, bundle)
                if not res.get("ok"):
                    ui.print_warning(str(res.get("error") or res.get("output") or "Aktion fehlgeschlagen"))
                    return 1
                if res.get("launched"):
                    ui.print_info(f"Gestartet: {res['launched']}")
            else:
                ui.print_suite_status(tools, None)
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Suite-Befehl fehlgeschlagen: {exc}")
            return 1

    # --- slice ---
    if args.command == "slice":
        try:
            res = slice_pcap(
                args.input_pcap,
                args.output,
                host=args.host,
                tcp_stream=args.stream,
                vlan_id=args.vlan,
                display_filter=args.filter,
            )
            ui.print_info(
                f"PCAP gesliced: {res['output_pcap']} ({res['output_packets']} von {res['input_packets']} Paketen | Filter: {res['filter_used']})"
            )
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"PCAP-Slicing fehlgeschlagen: {exc}")
            return 1

    # --- ui (Interactive WebUI & Modular Suite Control Plane) ---
    if args.command == "ui":
        try:
            import uvicorn  # type: ignore[import-untyped]
        except ImportError:
            ui.print_error("WebUI-Abhängigkeiten fehlen. Installieren mit: pip install '.[web]'")
            return 2
        if args.profile and args.profile != "auto":
            os.environ["DLM_HARDWARE_PROFILE"] = args.profile
        from dlm_network.web.app import create_app

        app = create_app(project_root=PROJECT_ROOT, auth_enabled=not args.no_auth)
        ui.print_info(f"Starte dlm-network Interactive Suite WebUI unter http://{args.host}:{args.port} (Auth={'OFF' if args.no_auth else app.state.token_source})")
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            ui.print_warning("Bindung außerhalb von localhost — stelle sicher, dass ein starkes DLM_API_TOKEN & HTTPS-Proxy aktiv sind!")
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
        return 0

    # --- worker (Isolierter Queue-Worker für `--profile engine`) ---
    if args.command == "engagements":
        try:
            if args.engagement_id:
                eng = resolve_engagement(args.engagement_id, PROJECT_ROOT)
                if eng is None:
                    ui.print_error("Keine Einsatzfreigabe angegeben.")
                    return 2
                ui.print_info(
                    f"Einsatz {eng.engagement_id} · Kunde: {eng.customer} · Nachweis: {eng.reference}"
                )
                ui.print_info(
                    f"Gültig: {eng.valid_from:%d.%m.%Y %H:%M} bis {eng.valid_until:%d.%m.%Y %H:%M} · "
                    f"Aufbewahrung: {eng.retention_days} Tage · SHA-256: {eng.sha256[:16]}…"
                )
                ui.print_info(f"Netze: {', '.join(str(n) for n in eng.networks) or '–'} · Ausnahmen: {', '.join(str(n) for n in eng.exclude) or '–'}")
                ui.print_info(f"Funknetze: {', '.join(eng.ssids) or '–'} · Erlaubte Prüfungen: {', '.join(sorted(eng.allow))}")
            runs_dir = PROJECT_ROOT / "data" / "runs"
            reports_dir = PROJECT_ROOT / "reports"
            expired = find_expired_runs(runs_dir, reports_dir)
            if not expired:
                ui.print_info("Keine Läufe mit abgelaufener Aufbewahrungsfrist gefunden.")
                return 0
            ui.print_warning(f"{len(expired)} Lauf/Läufe mit abgelaufener Aufbewahrungsfrist:")
            for item in expired:
                ui.print_info(
                    f"  {item['run_id']} (Einsatz {item['engagement_id'] or '–'}, fällig seit {item['delete_after']:%d.%m.%Y}) "
                    f"— {len(item['reports'])} Bericht(e)"
                )
            if not args.purge_expired:
                ui.print_info("Zum Löschen erneut mit `--purge-expired` (und optional `--yes`) aufrufen.")
                return 0
            if not args.yes:
                ui.print_error("Löschen abgebrochen: bitte `--yes` zum Bestätigen angeben (nicht umkehrbar).")
                return 2
            errors = purge_runs(expired)
            for item in expired:
                audit_engagement(PROJECT_ROOT, None, "run.purge", run_id=item["run_id"],
                                 status="error" if errors else "ok", detail=item["engagement_id"])
            if errors:
                ui.print_error("Fehler beim Löschen: " + "; ".join(errors))
                return 1
            ui.print_info(f"{len(expired)} Lauf/Läufe samt Berichten gelöscht.")
            return 0
        except EngagementError as exc:
            ui.print_error(f"Einsatzfreigabe-Fehler: {exc}")
            return 2

    if args.command == "worker":
        from dlm_network.suite_platform.worker import run_queue_worker

        qdb = args.db or (PROJECT_ROOT / "data" / "suite_queue.db")
        return run_queue_worker(queue_db=qdb, workdir=PROJECT_ROOT, worker_id=args.worker_id, poll_sec=args.poll)

    # --- writeup ---
    if args.command == "writeup":
        try:
            summary = load_run_summary(args.run_path)
            run_dir = args.run_path if args.run_path.is_dir() else args.run_path.parent
            out_md = args.output or (run_dir / f"writeup_{summary.get('metadata', {}).get('run_id', 'ctf')}.md")
            generate_ctf_writeup(summary, out_md)
            ui.print_info(f"CTF-Writeup-Gerüst erstellt: {out_md}")
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Writeup-Generierung fehlgeschlagen: {exc}")
            return 1

    # --- batch ---
    if args.command == "batch":
        if not args.directory.is_dir():
            ui.print_error(f"Verzeichnis nicht gefunden: {args.directory}")
            return 2
        pcaps = sorted([*args.directory.glob("*.pcap"), *args.directory.glob("*.pcapng")])
        if not pcaps:
            ui.print_warning(f"Keine .pcap/.pcapng-Dateien in {args.directory} gefunden.")
            return 0
        cfg = load_and_validate_config(args.config, dry_run=True, mode_override="pcap-offline", preset="ctf-pcap")
        logger = setup_logging(cfg["paths"]["log_file"], verbose=args.verbose, quiet_console=not args.verbose)
        db_path = cfg["paths"]["base_dir"] / "data" / "dlm_network.db"
        reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
        matrix_rows: list[dict[str, Any]] = []

        for idx, pfile in enumerate(pcaps, start=1):
            rid = f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{idx:02d}"
            rdir = cfg["paths"]["data_runs_dir"] / f"batch_{rid}"
            rdir.mkdir(parents=True, exist_ok=True)
            summary = run_offline_pcap_pipeline(
                pcap_path=pfile,
                cfg=cfg,
                run_id=rid,
                run_dir=rdir,
                logger=logger,
                ui=ui,
                export_objects=True,
                rules_file=args.rules,
            )
            summary = _enrich_with_correlation_and_exports(summary, rdir, db_path=db_path)
            reporter.generate(summary, rdir)
            pl = summary.get("passive_capture", {}).get("ctf_plugins", {})
            matrix_rows.append(
                {
                    "file": pfile.name,
                    "packets": summary.get("passive_capture", {}).get("stats", {}).get("total_packets", 0),
                    "hosts": len(summary.get("correlated_assets", [])),
                    "flags": pl.get("flag_scanner", {}).get("count", 0) + pl.get("decoder_chain", {}).get("count", 0),
                    "creds": pl.get("credentials", {}).get("count", 0),
                    "carved": pl.get("stream_carver", {}).get("carved_count", 0),
                    "voip": pl.get("voip_rtp", {}).get("rtp_streams_count", 0),
                    "mail": pl.get("mail_forensics", {}).get("message_count", 0),
                    "alerts": pl.get("rule_engine", {}).get("alert_count", 0),
                }
            )
        ui.print_batch_triage(matrix_rows)
        return 0

    # --- check-deps ---
    if args.command == "check-deps":
        deps = check_dependencies()
        try:
            cfg = load_and_validate_config(args.config, dry_run=True)
            cfg_msg = (
                f"Konfiguration OK: {args.config} "
                f"(Modus={cfg['target']['mode']}, Profil={cfg['target']['profile']}, Interface={cfg['target']['interface']})"
            )
            ui.print_dependencies(deps, config_info=cfg_msg)
        except Exception as exc:  # noqa: BLE001
            ui.print_dependencies(deps)
            ui.print_error(f"Konfigurationsfehler: {exc}")
            return 2
        return 0 if deps["ok"] else 1

    # --- scan ---
    if args.command == "scan":
        return run_scan_only(args.config, ui, interface_override=args.interface)

    # --- diff ---
    if args.command == "diff":
        try:
            sum_a = load_run_summary(args.run_a)
            sum_b = load_run_summary(args.run_b)
            diff_data = diff_runs(sum_a, sum_b)
            ui.print_diff_report(diff_data)
            if args.json_out:
                args.json_out.write_text(json.dumps(diff_data, indent=2, ensure_ascii=False), encoding="utf-8")
                ui.print_info(f"Diff gespeichert: {args.json_out}")
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Diff fehlgeschlagen: {exc}")
            return 1

    # --- pcap-diff ---
    if args.command == "pcap-diff":
        if not args.pcap_a.is_file() or not args.pcap_b.is_file():
            ui.print_error("Beide PCAP-Dateien müssen existieren.")
            return 2
        try:
            diff_data = diff_pcaps(args.pcap_a, args.pcap_b)
            ui.print_diff_report(diff_data)
            if args.json_out:
                args.json_out.write_text(json.dumps(diff_data, indent=2, ensure_ascii=False), encoding="utf-8")
                ui.print_info(f"PCAP-Diff gespeichert: {args.json_out}")
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"PCAP-Diff fehlgeschlagen: {exc}")
            return 1

    # --- report ---
    if args.command == "report":
        try:
            cfg = load_and_validate_config(args.config, dry_run=True)
            summary = load_run_summary(args.run_path)
            if args.redact:
                summary = redact_summary(summary)
            run_dir = args.run_path if args.run_path.is_dir() else args.run_path.parent
            reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
            report_files = reporter.generate(summary, run_dir, suffix="_redacted" if args.redact else "")
            ui.print_summary_dashboard(summary, report_files)
            return 0
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Report-Neugenerierung fehlgeschlagen: {exc}")
            return 1

    # --- analyze (Offline-PCAP) ---
    if args.command == "analyze":
        if not args.pcap.is_file():
            ui.print_error(f"PCAP-Datei nicht gefunden: {args.pcap}")
            return 2
        try:
            cfg = load_and_validate_config(
                args.config, dry_run=True, mode_override="pcap-offline", preset=args.preset
            )
        except Exception as exc:  # noqa: BLE001
            ui.print_error(f"Konfigurationsfehler: {exc}")
            return 2

        logger = setup_logging(cfg["paths"]["log_file"], verbose=args.verbose, quiet_console=not args.verbose)
        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        run_dir = cfg["paths"]["data_runs_dir"] / f"pcap_{run_id}"
        run_dir.mkdir(parents=True, exist_ok=True)

        ui.print_banner(
            mode="PCAP-OFFLINE",
            interface=args.pcap.name,
            target_ssid=str(args.pcap.resolve()),
            target_bssid="–",
            config_path=str(args.config),
            run_id=run_id,
            profile=args.preset or "forensics",
        )
        summary = run_offline_pcap_pipeline(
            pcap_path=args.pcap,
            cfg=cfg,
            run_id=run_id,
            run_dir=run_dir,
            logger=logger,
            ui=ui,
            ssl_keylog=args.ssl_keylog,
            extra_flag_patterns=args.flag_regex,
            export_objects=not args.no_export_objects,
            rules_file=args.rules,
        )
        db_path = cfg["paths"]["base_dir"] / "data" / "dlm_network.db"
        summary = _enrich_with_correlation_and_exports(summary, run_dir, db_path=db_path)
        if args.redact:
            summary = redact_summary(summary)
        reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
        report_files = reporter.generate(summary, run_dir)
        ui.print_summary_dashboard(summary, report_files)
        return 0

    # --- run (Live oder Dry-Run) ---
    try:
        cfg = load_and_validate_config(
            args.config,
            dry_run=args.dry_run,
            mode_override=args.mode,
            profile_override=args.profile,
            interface_override=args.interface,
            duration_override=args.duration,
            preset=args.preset,
        )
    except Exception as exc:  # noqa: BLE001
        ui.print_error(f"Fehler beim Laden der Konfiguration ({args.config}): {exc}")
        return 2

    logger = setup_logging(cfg["paths"]["log_file"], verbose=args.verbose, quiet_console=not args.verbose)
    _install_signal_handlers(logger)

    deps = check_dependencies()
    if not deps["ok"]:
        msg = f"Fehlende Pflicht-Abhängigkeiten: {', '.join(deps['missing_required'])}"
        logger.error(msg)
        ui.print_error(msg)
        return 1

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = cfg["paths"]["data_runs_dir"] / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    ui.print_banner(
        mode="DRY-RUN" if args.dry_run else f"LIVE ({cfg['target']['mode']})",
        interface=cfg["target"]["interface"],
        target_ssid=cfg["target"]["target_ssid"],
        target_bssid=cfg["target"]["target_bssid"],
        config_path=str(args.config),
        run_id=run_id,
        profile=cfg["target"]["profile"],
    )

    if args.dry_run:
        summary = run_dry_run_pipeline(cfg, args.config, run_id, run_dir, logger, ui)
    else:
        summary = run_live_pipeline(cfg, args.config, run_id, run_dir, logger, ui)

    db_path = cfg["paths"]["base_dir"] / "data" / "dlm_network.db"
    summary = _enrich_with_correlation_and_exports(summary, run_dir, db_path=db_path)
    if args.redact:
        summary = redact_summary(summary)

    reporter = ReportGenerator(cfg["paths"]["reports_dir"], generate_pdf=not args.no_pdf)
    report_files = reporter.generate(summary, run_dir)

    # Nach sudo-Lauf Eigentümer auf den aufrufenden User zurücksetzen (inkl. lesbarer PCAPs)
    chown_paths_to_sudo_user([run_dir, *[Path(p) for p in report_files.values()], cfg["paths"]["log_file"]])

    ui.print_summary_dashboard(summary, report_files)
    overall = summary["metadata"]["overall_status"]
    return 0 if overall in ("OK", "DRY_RUN_OK") else 1


if __name__ == "__main__":
    sys.exit(main())
