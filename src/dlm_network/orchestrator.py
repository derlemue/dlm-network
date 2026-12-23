"""Vollautomatische, adaptive Orchestrierungs- & Entscheidungsbaum-Engine (`src/dlm_network/orchestrator.py`).

Erkennt Eingabetyp und Netzwerkumgebung automatisch (Offline-PCAP, PCAP-Ordner, Nmap/Zeek/Suricata-Logs,
Live-LAN, VPN-Tunnel, WLAN mit/ohne Scope-Lock, Captive-Portal, Corporate AD, IoT/OT, Cloud/Container,
IPv6-Dual-Stack oder Stealth) und führt selektiv exakt die passenden passiven, diagnostischen und
forensischen Module inklusive vollständigem Entscheidungs-Audit-Trail (`decision_trace`) aus.

Sicherheitsgrenze: Strikt autorisierte, rein diagnostische / lesende Recon- & Forensik-Aktionen
(kein Exploit, kein Brute-Force, keine Paket-Injektion, kein automatisches Verbinden zu fremden WLANs
ohne expliziten SSID+BSSID-Scope-Lock).
"""

from __future__ import annotations

import copy
import json
import logging
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from dlm_network import __version__
from dlm_network.advisor import evaluate_recon_findings
from dlm_network.finding_validator import validate_all_findings, validate_single_run_artifacts
from dlm_network.analyzers import extract_present_protocols
from dlm_network.asset_db import AssetDatabase
from dlm_network.engagement import Engagement, EngagementError, audit_engagement
from dlm_network.correlator import build_forensic_timeline, correlate_assets, export_recon_artifacts
from dlm_network.diff_engine import diff_pcaps, diff_runs, load_run_summary
from dlm_network.interface_mgr import (
    InterfaceManager,
    generate_laa_mac,
    is_valid_mac,
    parse_iw_scan,
    run_command,
)
from dlm_network.importers.esp32_marauder import (
    MarauderBackgroundSensor,
    detect_marauder_ports,
    import_marauder_log,
    is_marauder_or_flipper_text,
    merge_marauder_into_summary,
)
from dlm_network.importers.rf_spectrum import build_rf_spectrum_summary, parse_flipper_sd_directory
from dlm_network.log_importers import import_suricata_eve, import_zeek_logs
from dlm_network.merge_engine import merge_run_summaries
from dlm_network.metadata_probe import MetadataProber, resolve_port_profile
from dlm_network.nmap_importer import merge_nmap_into_summary, parse_nmap_xml
from dlm_network.passive_capture import OUILookup, PassiveCaptureManager
from dlm_network.pcap_tools import generate_ctf_writeup, slice_pcap
from dlm_network.peak_recon import correlate_rf_and_lan, infer_host_roles
from dlm_network.purple_blue_suite import export_purple_blue_bundle
from dlm_network.redactor import redact_summary
from dlm_network.reporter import ReportGenerator
from dlm_network.suite_integration import postprocess_pcap_with_tshark, run_external_suite_pipeline
from dlm_network.utils import chown_paths_to_sudo_user
from dlm_network.wids_mitm_detect import run_defensive_wids_mitm_analysis

logger = logging.getLogger("dlm_network.orchestrator")

PLACEHOLDER_BSSIDS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}

# ======================================================================
# Deklarativer Entscheidungsbaum-Katalog (alle Zweige A / B / C)
# ======================================================================
DECISION_TREE_CATALOG: list[dict[str, str]] = [
    # --- Zweiggruppe A1: Offline-PCAP-Domänen ---
    {
        "id": "A1.1",
        "stage": "Input / PCAP Pre-Triage",
        "name": "PCAP_WIRELESS_80211",
        "condition": "802.11 / Radiotap-Frames (`wlan`, `radiotap`) im `io,phs`",
        "actions": "Aktiviert `wifi_frames`, `flag_scanner`, `credentials`, `anomalies` (AP-IEs, Hidden-SSIDs, Client-PNLs)",
    },
    {
        "id": "A1.2",
        "stage": "Input / PCAP Pre-Triage",
        "name": "PCAP_USB_BLE_HARDWARE",
        "condition": "USB/HID-, BLE- oder CAN-Frames (`usb`, `usbhid`, `btatt`, `can`) im `io,phs`",
        "actions": "Aktiviert `usb_ble`, `hardware_binary`, `flag_scanner`, `decoder_chain`",
    },
    {
        "id": "A1.3",
        "stage": "Input / PCAP Pre-Triage",
        "name": "PCAP_ENTERPRISE_AD",
        "condition": "SMB/Kerberos/NTLM/LDAP/RDP/Syslog/RADIUS im `io,phs`",
        "actions": "Aktiviert `ad_enterprise`, `remote_access`, `enterprise_ops`, `credentials`, `modern_fingerprints`, `object_exporter`, `rule_engine`, `anomalies`",
    },
    {
        "id": "A1.4",
        "stage": "Input / PCAP Pre-Triage",
        "name": "PCAP_IOT_OT_ICS",
        "condition": "MQTT, Modbus/TCP, CoAP, BACnet oder SSDP im `io,phs`",
        "actions": "Aktiviert `iot_ot`, `hardware_binary`, `credentials`, `passive_fingerprinting`, `stream_carver`, `anomalies`",
    },
    {
        "id": "A1.5",
        "stage": "Input / PCAP Pre-Triage",
        "name": "PCAP_VOIP_MAIL_EXFIL",
        "condition": "SIP/RTP, SMTP/IMAP/POP3 oder DNS/ICMP-Anomalie-Potenzial",
        "actions": "Aktiviert `voip_rtp`, `mail_forensics`, `covert_channels`, `db_storage`, `stream_carver`, `decoder_chain`, `flag_scanner`",
    },
    {
        "id": "A1.6",
        "stage": "Input / PCAP Pre-Triage",
        "name": "PCAP_VPN_TUNNEL",
        "condition": "ISAKMP/IKE, ESP, WireGuard, OpenVPN, GRE oder VXLAN im `io,phs`",
        "actions": "Aktiviert `vpn_ike`, `l2_routing`, `modern_fingerprints`, `traffic_patterns`, `anomalies`",
    },
    {
        "id": "A1.7",
        "stage": "Input / PCAP Pre-Triage",
        "name": "PCAP_GENERAL_CTF",
        "condition": "Gemischter oder benutzerdefinierter TCP/UDP-Traffic (Fallback)",
        "actions": "Führt alle 25 protocol-gated Plugins inkl. Binary-Profiler, Stream-Carver & Auto-Decoder aus",
    },
    # --- Zweiggruppe A2 / A3: Batch & Log-Importer ---
    {
        "id": "A2",
        "stage": "Input / Batch",
        "name": "OFFLINE_PCAP_BATCH_DIR",
        "condition": "Ziel ist ein Verzeichnis mit `.pcap`/`.pcapng`-Dateien",
        "actions": "Adaptive Analyse je PCAP, Risiko-/Flag-Ranking, Auto-Writeups für Treffer, Master-Triage-Matrix",
    },
    {
        "id": "A3.1",
        "stage": "Input / Log-Import",
        "name": "OFFLINE_NMAP_XML",
        "condition": "Ziel ist eine Nmap-XML-Datei (`<nmaprun`)",
        "actions": "Nmap-XML-Import (+ optionaler `--merge`), Korrelation, Recon-Advisor & Report",
    },
    {
        "id": "A3.2",
        "stage": "Input / Log-Import",
        "name": "OFFLINE_SURICATA_EVE",
        "condition": "Ziel ist eine Suricata `eve.json`",
        "actions": "EVE-Import (Alerts/DNS/TLS/HTTP), Korrelation, Recon-Advisor & Report",
    },
    {
        "id": "A3.3",
        "stage": "Input / Log-Import",
        "name": "OFFLINE_ZEEK_LOGS",
        "condition": "Ziel ist ein Zeek-Log oder Zeek-Log-Ordner (`conn/dns/ssl/http.log`)",
        "actions": "Zeek-Import (TSV/JSON), Korrelation, Recon-Advisor & Report",
    },
    {
        "id": "A3.4",
        "stage": "Input / Hardware-Import",
        "name": "OFFLINE_MARAUDER_LOG",
        "condition": "Ziel ist ein ESP32-Marauder-Serial-Log oder eine Flipper-Zero-Datei (`.sub`/`.nfc`/`.rfid`)",
        "actions": "Passiver Hardware-Sensor-Import (APs, Probes, BLE, Metadaten), optional `--merge` & Report",
    },
    # --- Zweiggruppe A4: Live-Interface- & Link-Klassifikation ---
    {
        "id": "A4.1",
        "stage": "Live / Interface",
        "name": "LIVE_VPN_TUNNEL",
        "condition": "Interface ist ein L3-VPN-Tunnel (`tun*`, `wg*`, `tailscale*`, `utun*`)",
        "actions": "Modus `iface` (ohne MAC-/L2-Änderung), L3/L4-Passiv-Capture -> adaptive Zweige C1–C6",
    },
    {
        "id": "A4.2",
        "stage": "Live / Interface",
        "name": "LIVE_WIRED_OR_BRIDGE_LAN",
        "condition": "Aktives Ethernet-/Bridge-/VLAN-Interface (`eth*`, `en*`, `br*`, `vlan*`)",
        "actions": "Modus `iface`, Stage-1-Passiv-Capture -> adaptive Zweige C1–C6",
    },
    {
        "id": "A4.3",
        "stage": "Live / Interface",
        "name": "LIVE_WIFI_MANAGED_SCOPELOCK",
        "condition": "WLAN-Interface (`wlan*`/`wl*`) MIT gültigem SSID+BSSID-Scope-Lock",
        "actions": "LAA-MAC, Scope-Lock-Verbindung, DHCP-TLV-Analyse, Passiv-Capture -> C1–C6 + garantierter Rollback",
    },
    {
        "id": "A4.4",
        "stage": "Live / Interface",
        "name": "LIVE_WIFI_UNASSOCIATED_PASSIVE",
        "condition": "WLAN-Interface OHNE gültigen Scope-Lock (oder `--monitor`)",
        "actions": "Kein Auto-Connect! Rein lesender AP-Scan (`iw scan`) oder passiver Monitor-Mode + Scope-Lock-Vorlage",
    },
    {
        "id": "A4.5",
        "stage": "Live / Interface",
        "name": "LIVE_NO_ACTIVE_LINK",
        "condition": "Kein aktives Netzwerk-Interface / kein Carrier erkannt",
        "actions": "Sauberer Diagnose-Abbruch ohne Fehlerabsturz + Interface-Checkliste im Report",
    },
    # --- Zweiggruppe B: Post-Analyse-Auto-Aktionen ---
    {
        "id": "B1",
        "stage": "Post-Analyse",
        "name": "AUTO_CTF_WRITEUP",
        "condition": "Mindestens 1 Flag, Auto-Decoder-Treffer oder HIGH-Advisor-Finding",
        "actions": "Erzeugt automatisch `writeup_<run_id>.md` mit Reproduktions-Befehlen & Wireshark-Filtern",
    },
    {
        "id": "B2",
        "stage": "Post-Analyse",
        "name": "AUTO_FORENSIC_SLICE",
        "condition": "PCAP vorhanden UND HIGH-Finding / ARP-Konflikt / Interactive Shell / Rule-Alert",
        "actions": "Schneidet automatisch fokussiertes Beweis-PCAP (`evidence_focus.pcapng`) auf Ziel-Host/Stream",
    },
    {
        "id": "B3",
        "stage": "Post-Analyse",
        "name": "AUTO_BASELINE_DIFF",
        "condition": "`--baseline <pcap|run>` angegeben",
        "actions": "Führt automatisch `diff_pcaps` oder `diff_runs` aus und speichert `auto_diff.json`",
    },
    {
        "id": "B4",
        "stage": "Post-Analyse",
        "name": "TLS_KEYLOG_ADVISORY",
        "condition": "TLS-Traffic ohne `--ssl-keylog` erkannt",
        "actions": "Protokolliert JA3/JA4/SNI-Fokus und Hinweis zur TLS-Entschlüsselung via `SSLKEYLOGFILE`",
    },
    {
        "id": "B5",
        "stage": "Post-Analyse",
        "name": "AUTO_TSHARK_POSTPROCESS",
        "condition": "PCAP/PCAPNG mit Inhalt vorhanden und `tshark` verfügbar",
        "actions": "Erzeugt `exports/tshark_post/*` (`io,stat`, `io,phs`, Conversations, Endpoints, DNS/HTTP-Tree, TLS-SNIs, `expert,warn`, Chain-of-Custody)",
    },
    {
        "id": "B6",
        "stage": "Post-Analyse / Purple-Team",
        "name": "AUTO_PURPLE_BLUE_EXPORT",
        "condition": "Abschluss jedes Laufs (automatisch aktiv)",
        "actions": "Erzeugt MITRE ATT&CK Mapping, Purple-Team-Matrix, IOC-JSON/CSV, STIX-2.1, Suricata/Sigma/Zeek-Rules, Hardening-Playbook & SHA-256-Manifest",
    },
    # --- Zweiggruppe H: Parallele Hardware-Sensoren ---
    {
        "id": "H1",
        "stage": "Live / Hardware-Sensor",
        "name": "AUTO_HARDWARE_SENSOR_PARALLEL",
        "condition": "Flipper Zero oder ESP32/Marauder an USB-Serial erkannt (nicht `--no-hardware`)",
        "actions": "Startet parallelen passiven Multi-Mode-Mitschnitt (`scanap`, `sniffbt`, `sniffprobe`, `sniffbeacon`) und führt Daten in Summary/PDF zusammen",
    },
    # --- Zweiggruppe C: Adaptive Live-Environment-Folgeaktionen ---
    {
        "id": "C1",
        "stage": "Live / Adaptive Recon",
        "name": "ENV_CAPTIVE_PORTAL_HOTSPOT",
        "condition": "DHCP Option 114, CGNAT `100.64.0.0/10` oder HTTP-Redirect erkannt",
        "actions": "Fokussierte Captive-Portal-/RFC-8908-, TLS-, Client-Isolation-, Egress- & WPAD-Prüfung",
    },
    {
        "id": "C2",
        "stage": "Live / Adaptive Recon",
        "name": "ENV_CORPORATE_AD_LAN",
        "condition": "SMB/NTLM/Kerberos/LDAP/LLDP/CDP/VLANs im Mitschnitt beobachtet",
        "actions": "Selektive AD-/Enterprise-Probes: Ports 53/88/139/389/445/636/3389, LDAP RootDSE, DNS SRV/AXFR, NetBIOS NBSTAT, SNMPv3",
    },
    {
        "id": "C3",
        "stage": "Live / Adaptive Recon",
        "name": "ENV_IOT_OT_SEGMENT",
        "condition": "MQTT, Modbus, CoAP, BACnet, mDNS oder SSDP im Mitschnitt beobachtet",
        "actions": "Selektive IoT-/OT-Probes: Ports 22/23/80/443/502/554/1883/8080, aktiver mDNS-Browse, UPnP-XML-Fetch, SNMPv3",
    },
    {
        "id": "C4",
        "stage": "Live / Adaptive Recon",
        "name": "ENV_CLOUD_CONTAINER_DEV",
        "condition": "Docker/K8s/Redis/Postgres/Cloud-OUI oder Dev-Ports im Mitschnitt beobachtet",
        "actions": "Selektive Read-only Cloud-/Container-API-Checks (2375/6443/10250/6379/5432), HTTP-Triage & TLS-Audit",
    },
    {
        "id": "C5",
        "stage": "Live / Adaptive Recon",
        "name": "ENV_IPV6_DUALSTACK",
        "condition": "IPv6-RA, DHCPv6 oder NDP im Mitschnitt beobachtet",
        "actions": "Aktiviert aktive IPv6-Nachbar-/EUI-64-Prüfung (`probe_ipv6_active`) & AAAA-DNS-Abfragen",
    },
    {
        "id": "C6",
        "stage": "Live / Adaptive Recon",
        "name": "ENV_STEALTH_OR_PASSIVE_ONLY",
        "condition": "`--stealth` gesetzt oder Profil `passive`",
        "actions": "Strikt 0 aktive Pakete — beendet nach Passiv-Capture, 25-Plugin-Analyse, Advisor & Report",
    },
    {
        "id": "C7",
        "stage": "Continuation / Report-Merge",
        "name": "CONTINUE_EXTEND_RUN",
        "condition": "`--continue-run <run_dir|summary.json>` angegeben",
        "actions": "Lädt bestehenden Lauf, führt alle neuen PCAP-/RF-/Probe-Daten verlustfrei zusammen, berechnet Session-Delta & erweitert das bestehende Reporting",
    },
]

SIMULATABLE_ENVIRONMENTS = (
    "captive_portal",
    "corporate_ad",
    "iot_ot",
    "cloud_container",
    "ipv6_dualstack",
    "vpn_tunnel",
    "stealth",
    "wifi_scopelock",
    "wifi_unassociated",
    "no_link",
)


@dataclass
class DecisionStep:
    branch_id: str
    stage: str
    decision: str
    reason: str
    status: str = "EXECUTED"
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "branch_id": self.branch_id,
            "stage": self.stage,
            "decision": self.decision,
            "reason": self.reason,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass
class EnvironmentPlan:
    input_kind: str  # OFFLINE_PCAP_FILE, OFFLINE_PCAP_BATCH_DIR, OFFLINE_LOG_IMPORT, LIVE_NETWORK_ENVIRONMENT
    primary_branch: str
    matched_branches: list[str] = field(default_factory=list)
    target_display: str = ""
    interface: Optional[str] = None
    live_mode: Optional[str] = None
    selected_plugins: Optional[list[str]] = None
    present_protocols: set[str] = field(default_factory=set)
    reasons: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


# ======================================================================
# Hilfsfunktionen: Pre-Triage & Interface-Inspektion
# ======================================================================
def fast_pcap_protocols(pcap_path: Path, timeout: int = 30) -> set[str]:
    """Liest die Protokollmenge eines PCAPs in einem einzelnen schnellen `tshark -z io,phs`-Lauf."""
    if not pcap_path.is_file() or not shutil.which("tshark"):
        return set()
    try:
        proc = subprocess.run(
            ["tshark", "-r", str(pcap_path), "-q", "-z", "io,phs"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0:
            return extract_present_protocols(proc.stdout)
    except subprocess.TimeoutExpired:
        pass
    return set()


def classify_pcap_domains(present: set[str]) -> tuple[list[str], list[str], list[str]]:
    """Ordnet ein PCAP anhand der `io,phs`-Protokollmenge den Zweigen A1.1–A1.7 zu.

    Gibt `(matched_branch_ids, selected_plugins, reasons)` zurück.
    """
    branches: list[str] = []
    plugins: set[str] = {"flag_scanner", "anomalies", "passive_fingerprinting", "l2_routing", "rule_engine"}
    reasons: list[str] = []

    if present & {"wlan", "wlan_radio", "radiotap"}:
        branches.append("A1.1")
        plugins.update({"wifi_frames", "credentials", "flag_scanner"})
        reasons.append("802.11/Radiotap-Frames erkannt -> Wireless-Recon-Zweig (A1.1)")

    if present & {"usb", "usbhid", "usbll", "btatt", "btle", "bthci_acl", "can", "canfd", "wpan", "zbee_nwk", "ieee802154", "6lowpan", "lorawan"}:
        branches.append("A1.2")
        plugins.update({"usb_ble", "hardware_binary", "decoder_chain", "flag_scanner"})
        reasons.append("USB/BLE/CAN/802.15.4/Zigbee-Frames erkannt -> Hardware-Forensik-Zweig (A1.2)")

    if present & {"smb", "smb2", "nbss", "kerberos", "ntlmssp", "ldap", "rdp", "tpkt", "syslog", "radius", "ntp"}:
        branches.append("A1.3")
        plugins.update(
            {
                "ad_enterprise",
                "remote_access",
                "enterprise_ops",
                "credentials",
                "modern_fingerprints",
                "object_exporter",
                "stream_exporter",
            }
        )
        reasons.append("Enterprise/AD/Ops-Protokolle erkannt -> Enterprise-Zweig (A1.3)")

    if present & {"mqtt", "modbus", "mbtcp", "coap", "bacnet", "bacapp", "ssdp"}:
        branches.append("A1.4")
        plugins.update({"iot_ot", "hardware_binary", "credentials", "stream_carver"})
        reasons.append("IoT/OT/ICS-Protokolle erkannt -> IoT/OT-Zweig (A1.4)")

    if present & {"sip", "sdp", "rtp", "smtp", "imf", "pop", "imap", "dns", "icmp"}:
        branches.append("A1.5")
        plugins.update(
            {
                "voip_rtp",
                "mail_forensics",
                "covert_channels",
                "db_storage",
                "stream_carver",
                "decoder_chain",
                "credentials",
                "object_exporter",
            }
        )
        reasons.append("VoIP/Mail/DNS/ICMP-Traffic erkannt -> Exfil/Mail/VoIP-Zweig (A1.5)")

    if present & {"isakmp", "esp", "wg", "openvpn", "gre", "vxlan"}:
        branches.append("A1.6")
        plugins.update({"vpn_ike", "modern_fingerprints", "traffic_patterns", "l2_routing"})
        reasons.append("VPN-/Tunnel-Protokolle erkannt -> VPN/IKE-Zweig (A1.6)")

    # Immer sinnvolle Zusatzmodule, wenn TCP/TLS/HTTP/DB vorkommen
    if present & {"tcp", "http", "tls", "ssh", "mysql", "pgsql", "resp", "mongo"}:
        plugins.update(
            {
                "credentials",
                "object_exporter",
                "stream_carver",
                "stream_exporter",
                "decoder_chain",
                "modern_fingerprints",
                "db_storage",
                "traffic_patterns",
                "hardware_binary",
            }
        )
    if present & {"ipv6", "icmpv6", "dhcpv6"}:
        plugins.add("ipv6_recon")

    if not branches:
        branches.append("A1.7")
        reasons.append("Allgemeiner/Custom-Traffic -> vollständiger 25-Plugin-CTF-Zweig (A1.7)")
        return branches, [], reasons  # leere Liste -> alle 25 Plugins (mit Protocol-Gating)

    return branches, sorted(plugins), reasons


def _inspect_system_interfaces() -> list[dict[str, Any]]:
    """Liest lokal vorhandene Netzwerk-Interfaces rein lesend via `ip` und `iw` aus."""
    wireless_ifaces: set[str] = set()
    if shutil.which("iw"):
        try:
            p_iw = subprocess.run(
                ["iw", "dev"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5, check=False
            )
            for m in re.finditer(r"^\s*Interface\s+(\S+)", p_iw.stdout, flags=re.MULTILINE):
                wireless_ifaces.add(m.group(1))
        except Exception:  # noqa: BLE001
            pass

    ifaces: list[dict[str, Any]] = []
    if not shutil.which("ip"):
        return ifaces
    try:
        p_link = subprocess.run(
            ["ip", "-o", "link", "show"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5, check=False
        )
        p_addr = subprocess.run(
            ["ip", "-o", "addr", "show"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5, check=False
        )
    except Exception:  # noqa: BLE001
        return ifaces

    addrs_by_if: dict[str, list[str]] = {}
    for line in p_addr.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            ifname = parts[1].split("@")[0]
            if parts[2] in ("inet", "inet6"):
                addrs_by_if.setdefault(ifname, []).append(parts[3])

    for line in p_link.stdout.splitlines():
        m = re.match(r"^\d+:\s+([^:@]+)(?:@[^:]+)?:\s+<([^>]*)>.*state\s+(\S+)", line)
        if not m:
            continue
        name, flags, state = m.group(1).strip(), m.group(2), m.group(3).upper()
        if name == "lo":
            continue
        is_vpn = name.startswith(("tun", "tap", "wg", "tailscale", "utun", "ppp"))
        is_wifi = name in wireless_ifaces or name.startswith(("wlan", "wl"))
        is_up = state in ("UP", "UNKNOWN") and ("UP" in flags.split(","))
        ifaces.append(
            {
                "name": name,
                "state": state,
                "is_up": is_up,
                "is_vpn": is_vpn,
                "is_wifi": is_wifi,
                "addrs": addrs_by_if.get(name, []),
            }
        )
    return ifaces


def _has_valid_wifi_scopelock(cfg: dict[str, Any]) -> bool:
    t = cfg.get("target", {})
    ssid = str(t.get("target_ssid", "")).strip()
    bssid = str(t.get("target_bssid", "")).strip().lower()
    if not ssid or ssid.startswith("<") or "placeholder" in ssid.lower():
        return False
    if not is_valid_mac(bssid) or bssid in PLACEHOLDER_BSSIDS:
        return False
    return True


def detect_input_and_environment(
    target: Optional[str],
    cfg: dict[str, Any],
    monitor_requested: bool = False,
    simulate_env: Optional[str] = None,
    system_interfaces: Optional[list[dict[str, Any]]] = None,
    keep_link: bool = False,
) -> EnvironmentPlan:
    """Stage 0: Klassifiziert Eingabe (Datei, Ordner, Log, Interface oder `auto`) deterministisch."""
    # 0. Explizite Simulationsumgebung für sichere Dry-Runs & Tests
    if simulate_env:
        sim = simulate_env.strip().lower()
        if sim not in SIMULATABLE_ENVIRONMENTS:
            raise ValueError(f"Unbekannte Simulationsumgebung '{sim}'. Erlaubt: {', '.join(SIMULATABLE_ENVIRONMENTS)}")
        if sim == "no_link":
            return EnvironmentPlan(
                input_kind="LIVE_NETWORK_ENVIRONMENT",
                primary_branch="A4.5",
                matched_branches=["A4.5"],
                target_display="auto (simuliert: no_link)",
                reasons=["Kein aktives Interface mit Carrier/IP gefunden -> A4.5"],
                metadata={"simulated_env": sim},
            )
        if sim == "wifi_unassociated":
            return EnvironmentPlan(
                input_kind="LIVE_NETWORK_ENVIRONMENT",
                primary_branch="A4.4",
                matched_branches=["A4.4"],
                target_display="wlan0 (simuliert: ohne Scope-Lock)",
                interface="wlan0",
                live_mode="wifi-monitor" if monitor_requested else "wifi-scan-only",
                reasons=["WLAN-Interface ohne gültigen SSID+BSSID-Scope-Lock -> sicherer passiver Zweig A4.4"],
                metadata={"simulated_env": sim},
            )
        if sim in ("wifi_scopelock", "captive_portal"):
            return EnvironmentPlan(
                input_kind="LIVE_NETWORK_ENVIRONMENT",
                primary_branch="A4.3",
                matched_branches=["A4.3"],
                target_display="wlan0 (simuliert: Scope-Lock aktiv)",
                interface="wlan0",
                live_mode="wifi-open",
                reasons=["WLAN-Interface mit gültigem Scope-Lock -> Zweig A4.3"],
                metadata={"simulated_env": sim},
            )
        if sim == "vpn_tunnel":
            return EnvironmentPlan(
                input_kind="LIVE_NETWORK_ENVIRONMENT",
                primary_branch="A4.1",
                matched_branches=["A4.1"],
                target_display="tun0 (simuliert: VPN-Tunnel)",
                interface="tun0",
                live_mode="iface",
                reasons=["L3-VPN-Interface `tun0` erkannt -> Zweig A4.1"],
                metadata={"simulated_env": sim},
            )
        return EnvironmentPlan(
            input_kind="LIVE_NETWORK_ENVIRONMENT",
            primary_branch="A4.2",
            matched_branches=["A4.2"],
            target_display=f"eth0 (simuliert: {sim})",
            interface="eth0",
            live_mode="iface",
            reasons=[f"Aktives Ethernet-Interface `eth0` (Simulationsprofil `{sim}`) -> Zweig A4.2"],
            metadata={"simulated_env": sim},
        )

    # 1. Dateisystem-Eingabe prüfen (PCAP, PCAP-Ordner, Nmap XML, Suricata EVE, Zeek Logs)
    if target and target.lower() != "auto":
        p = Path(target)
        if p.is_file():
            suffix = p.suffix.lower()
            if suffix in (".pcap", ".pcapng", ".cap"):
                present = fast_pcap_protocols(p)
                branches, plugins, reasons = classify_pcap_domains(present)
                return EnvironmentPlan(
                    input_kind="OFFLINE_PCAP_FILE",
                    primary_branch=branches[0],
                    matched_branches=branches,
                    target_display=str(p),
                    selected_plugins=plugins or None,
                    present_protocols=present,
                    reasons=reasons,
                    metadata={"pcap_path": str(p.resolve())},
                )
            head = p.read_text(encoding="utf-8", errors="replace")[:1024]
            if suffix == ".xml" or "<nmaprun" in head:
                return EnvironmentPlan(
                    input_kind="OFFLINE_LOG_IMPORT",
                    primary_branch="A3.1",
                    matched_branches=["A3.1"],
                    target_display=str(p),
                    reasons=["Nmap-XML-Struktur (`<nmaprun`) erkannt -> Zweig A3.1"],
                    metadata={"import_type": "nmap", "source_path": str(p.resolve())},
                )
            if suffix in (".json", ".jsonl") and '"event_type"' in head:
                return EnvironmentPlan(
                    input_kind="OFFLINE_LOG_IMPORT",
                    primary_branch="A3.2",
                    matched_branches=["A3.2"],
                    target_display=str(p),
                    reasons=["Suricata EVE JSON (`event_type`) erkannt -> Zweig A3.2"],
                    metadata={"import_type": "eve", "source_path": str(p.resolve())},
                )
            if suffix == ".log" or "#separator" in head or '"id.orig_h"' in head:
                if is_marauder_or_flipper_text(head, suffix):
                    return EnvironmentPlan(
                        input_kind="OFFLINE_LOG_IMPORT",
                        primary_branch="A3.4",
                        matched_branches=["A3.4"],
                        target_display=str(p),
                        reasons=["ESP32-Marauder-/Flipper-Zero-Format erkannt -> Hardware-Zweig A3.4"],
                        metadata={"import_type": "marauder", "source_path": str(p.resolve())},
                    )
                return EnvironmentPlan(
                    input_kind="OFFLINE_LOG_IMPORT",
                    primary_branch="A3.3",
                    matched_branches=["A3.3"],
                    target_display=str(p),
                    reasons=["Zeek-Log-Format erkannt -> Zweig A3.3"],
                    metadata={"import_type": "zeek", "source_path": str(p.resolve())},
                )
            if is_marauder_or_flipper_text(head, suffix):
                return EnvironmentPlan(
                    input_kind="OFFLINE_LOG_IMPORT",
                    primary_branch="A3.4",
                    matched_branches=["A3.4"],
                    target_display=str(p),
                    reasons=["ESP32-Marauder-/Flipper-Zero-Format erkannt -> Hardware-Zweig A3.4"],
                    metadata={"import_type": "marauder", "source_path": str(p.resolve())},
                )

        if p.is_dir():
            pcaps = sorted([*p.glob("*.pcap"), *p.glob("*.pcapng")])
            if pcaps:
                return EnvironmentPlan(
                    input_kind="OFFLINE_PCAP_BATCH_DIR",
                    primary_branch="A2",
                    matched_branches=["A2"],
                    target_display=str(p),
                    reasons=[f"{len(pcaps)} PCAP/PCAPNG-Datei(en) im Verzeichnis gefunden -> Batch-Zweig A2"],
                    metadata={"directory": str(p.resolve()), "pcap_count": len(pcaps)},
                )
            zeek_logs = [f for f in ("conn.log", "dns.log", "ssl.log", "http.log") if (p / f).is_file()]
            if zeek_logs:
                return EnvironmentPlan(
                    input_kind="OFFLINE_LOG_IMPORT",
                    primary_branch="A3.3",
                    matched_branches=["A3.3"],
                    target_display=str(p),
                    reasons=[f"Zeek-Log-Verzeichnis erkannt ({', '.join(zeek_logs)}) -> Zweig A3.3"],
                    metadata={"import_type": "zeek", "source_path": str(p.resolve())},
                )
            flip_files = [fp for fp in p.rglob("*") if fp.is_file() and fp.suffix.lower() in (".sub", ".nfc", ".rfid", ".ir", ".ibtn")]
            if flip_files:
                return EnvironmentPlan(
                    input_kind="OFFLINE_LOG_IMPORT",
                    primary_branch="A3.4",
                    matched_branches=["A3.4"],
                    target_display=str(p),
                    reasons=[f"Flipper-Zero-Inventar-Ordner erkannt ({len(flip_files)} Asset-Datei(en)) -> Zweig A3.4"],
                    metadata={"import_type": "flipper_sd", "source_path": str(p.resolve())},
                )

    # 2. Live-Netzwerk-Interface-Klassifikation
    ifaces = system_interfaces if system_interfaces is not None else _inspect_system_interfaces()
    selected: Optional[dict[str, Any]] = None

    if target and target.lower() != "auto":
        for inf in ifaces:
            if inf["name"] == target:
                selected = inf
                break
        if selected is None:
            # Interface nicht vorhanden oder down
            return EnvironmentPlan(
                input_kind="LIVE_NETWORK_ENVIRONMENT",
                primary_branch="A4.5",
                matched_branches=["A4.5"],
                target_display=target,
                interface=target,
                reasons=[f"Ziel '{target}' ist weder eine gültige Datei noch ein aktives System-Interface -> A4.5"],
            )
    else:
        # Priorisierte Auto-Wahl: VPN-Tunnel (UP) > Ethernet/LAN (UP mit IP) > WLAN (UP) > beliebiges WLAN
        up_vpn = [i for i in ifaces if i["is_vpn"] and i["is_up"]]
        up_lan = [i for i in ifaces if not i["is_vpn"] and not i["is_wifi"] and i["is_up"] and i["addrs"]]
        up_wifi = [i for i in ifaces if i["is_wifi"] and i["is_up"]]
        any_wifi = [i for i in ifaces if i["is_wifi"]]
        for group in (up_vpn, up_lan, up_wifi, any_wifi):
            if group:
                selected = group[0]
                break

    if selected is None or (not selected["is_up"] and not selected["is_wifi"]):
        return EnvironmentPlan(
            input_kind="LIVE_NETWORK_ENVIRONMENT",
            primary_branch="A4.5",
            matched_branches=["A4.5"],
            target_display=selected["name"] if selected else "auto",
            interface=selected["name"] if selected else None,
            reasons=["Kein aktives Netzwerk-Interface mit Link/IP verfügbar -> A4.5"],
        )

    if selected["is_vpn"]:
        return EnvironmentPlan(
            input_kind="LIVE_NETWORK_ENVIRONMENT",
            primary_branch="A4.1",
            matched_branches=["A4.1"],
            target_display=selected["name"],
            interface=selected["name"],
            live_mode="iface",
            reasons=[f"L3-VPN-Interface `{selected['name']}` aktiv -> VPN-Zweig A4.1"],
            metadata={"interface_info": selected},
        )

    if selected["is_wifi"]:
        if keep_link and selected["is_up"] and selected["addrs"]:
            return EnvironmentPlan(
                input_kind="LIVE_NETWORK_ENVIRONMENT",
                primary_branch="A4.2",
                matched_branches=["A4.2"],
                target_display=f"{selected['name']} (bestehender Link)",
                interface=selected["name"],
                live_mode="iface",
                reasons=[
                    f"WLAN-Interface `{selected['name']}` aktiv (`--keep-link`) -> "
                    "kein NM-/MAC-Reset, direktes Live-Capture im Modus `iface` (A4.2)"
                ],
                metadata={"interface_info": selected},
            )
        if monitor_requested or not _has_valid_wifi_scopelock(cfg):
            return EnvironmentPlan(
                input_kind="LIVE_NETWORK_ENVIRONMENT",
                primary_branch="A4.4",
                matched_branches=["A4.4"],
                target_display=selected["name"],
                interface=selected["name"],
                live_mode="wifi-monitor" if monitor_requested else "wifi-scan-only",
                reasons=[
                    f"WLAN-Interface `{selected['name']}` ohne konfigurierten SSID+BSSID-Scope-Lock "
                    "(oder Monitor-Modus angefordert) -> sicherer passiver Zweig A4.4"
                ],
                metadata={"interface_info": selected},
            )
        wifi_mode = "wifi-psk" if cfg.get("target", {}).get("wifi_psk") else "wifi-open"
        return EnvironmentPlan(
            input_kind="LIVE_NETWORK_ENVIRONMENT",
            primary_branch="A4.3",
            matched_branches=["A4.3"],
            target_display=f"{selected['name']} ({cfg['target']['target_ssid']})",
            interface=selected["name"],
            live_mode=wifi_mode,
            reasons=[
                f"WLAN-Interface `{selected['name']}` mit verifiziertem Scope-Lock "
                f"(`{cfg['target']['target_ssid']}`) -> Zweig A4.3 ({wifi_mode})"
            ],
            metadata={"interface_info": selected},
        )

    return EnvironmentPlan(
        input_kind="LIVE_NETWORK_ENVIRONMENT",
        primary_branch="A4.2",
        matched_branches=["A4.2"],
        target_display=selected["name"],
        interface=selected["name"],
        live_mode="iface",
        reasons=[f"Aktives Ethernet-/LAN-Interface `{selected['name']}` -> LAN-Zweig A4.2"],
        metadata={"interface_info": selected},
    )


# ======================================================================
# Stage-2 Live-Environment-Classifier (C1–C6 aus Stage-1-Telemetrie)
# ======================================================================
def classify_live_environment(
    passive: dict[str, Any],
    dhcp: dict[str, Any],
    stealth: bool = False,
) -> tuple[list[str], dict[str, Any], list[str]]:
    """Klassifiziert das beobachtete Live-Netzwerk in Zweige C1–C6 und baut eine selektive Probe-Konfig."""
    if stealth:
        return (
            ["C6"],
            {"profile": "passive"},
            ["Stealth-/Passiv-Modus aktiv -> 0 aktive Pakete (Zweig C6)"],
        )

    plugins = passive.get("ctf_plugins", {})
    bm = passive.get("broadcast_multicast", {})
    pcap_opts = dhcp.get("pcap_analysis", {})
    assigned_ip = str(dhcp.get("assigned_ip") or "")

    branches: list[str] = []
    reasons: list[str] = []
    ports: set[int] = {22, 53, 80, 443}
    probe_flags: dict[str, Any] = {
        "profile": "ctf-active",
        "banner_grab": True,
        "http_fingerprint": False,
        "ldap_rootdse": False,
        "client_isolation": False,
        "ipv6_active": False,
        "path_mtu": False,
        "egress_enabled": False,
        "udp_probes": False,
        "dns_axfr": False,
        "dns_version_bind": True,
        "traceroute": True,
    }

    # C1: Captive Portal / Hotspot / CGNAT
    has_opt114 = bool(pcap_opts.get("captive_portal_uri_opt114"))
    is_cgnat = assigned_ip.startswith("100.")
    if has_opt114 or is_cgnat or dhcp.get("ip_class", "").startswith("cgnat"):
        branches.append("C1")
        ports.update({80, 443, 3128, 8080, 8443})
        probe_flags.update(
            {
                "http_fingerprint": True,
                "client_isolation": True,
                "egress_enabled": True,
                "path_mtu": True,
            }
        )
        reasons.append("DHCP Opt 114 / CGNAT erkannt -> Captive-Portal-/Hotspot-Zweig (C1)")

    # C2: Corporate AD / Enterprise LAN
    ad = plugins.get("ad_enterprise", {})
    l2r = plugins.get("l2_routing", {})
    rem = plugins.get("remote_access", {})
    has_ad_signals = bool(
        ad.get("smb_servers")
        or ad.get("ntlm_hosts")
        or ad.get("kerberos_realms")
        or l2r.get("vlans")
        or l2r.get("routing_protocols")
        or bm.get("lldp")
        or bm.get("cdp")
        or rem.get("rdp_sessions")
    )
    if has_ad_signals:
        branches.append("C2")
        ports.update({53, 88, 135, 139, 389, 445, 636, 3389, 5985})
        probe_flags.update(
            {
                "ldap_rootdse": True,
                "dns_axfr": True,
                "udp_probes": True,
                "http_fingerprint": True,
            }
        )
        reasons.append("AD/SMB/Kerberos/VLAN/LLDP beobachtet -> Corporate-AD-Zweig (C2)")

    # C3: IoT / OT / ICS Segment
    iot = plugins.get("iot_ot", {})
    has_iot_signals = bool(
        iot.get("total_findings", 0) > 0 or bm.get("mdns") or bm.get("ssdp")
    )
    if has_iot_signals:
        branches.append("C3")
        ports.update({22, 23, 80, 443, 502, 554, 1883, 8080, 8883})
        probe_flags.update({"udp_probes": True, "http_fingerprint": True})
        reasons.append("IoT/OT/mDNS/SSDP beobachtet -> IoT/OT-Zweig (C3)")

    # C4: Cloud / Container / Dev Segment
    mfp = plugins.get("modern_fingerprints", {})
    dbs = plugins.get("db_storage", {})
    has_cloud_signals = bool(
        mfp.get("virtualization_hosts")
        or dbs.get("total_db_events", 0) > 0
        or any(
            h.get("vendor", "").lower().find(k) >= 0
            for h in passive.get("passive_hosts", [])
            for k in ("docker", "vmware", "proxmox", "qemu", "xen")
        )
    )
    if has_cloud_signals:
        branches.append("C4")
        ports.update({80, 443, 2375, 3306, 5000, 5432, 6379, 6443, 8080, 8443, 9000, 10250, 27017})
        probe_flags.update({"http_fingerprint": True})
        reasons.append("Container-/Virt-/DB-Signale beobachtet -> Cloud/Container-Zweig (C4)")

    # C5: IPv6 Dual-Stack
    v6 = plugins.get("ipv6_recon", {})
    if v6.get("host_count", 0) > 0 or bm.get("ipv6_ra"):
        branches.append("C5")
        probe_flags.update({"ipv6_active": True})
        reasons.append("IPv6-RA / IPv6-Hosts beobachtet -> IPv6-Dual-Stack-Zweig (C5)")

    if not branches:
        # Standard-Minimal-Recon-Zweig für generische Subnetze
        branches.append("C1")
        probe_flags["profile"] = "recon"
        reasons.append("Keine spezialisierte Domäne im Mitschnitt -> Standard-Minimal-Recon")

    probe_flags["ports"] = sorted(ports)
    return branches, probe_flags, reasons


# ======================================================================
# Simulations-Telemetrie für deterministische Dry-Runs aller Live-Zweige
# ======================================================================
def _build_simulated_stage1(sim_env: str, iface: str, oui: OUILookup) -> tuple[dict[str, Any], dict[str, Any]]:
    """Erzeugt realitätsnahe Stage-1-Telemetrie für `--simulate-env` / `--dry-run` Tests."""
    dhcp: dict[str, Any] = {
        "assigned_ip": "10.50.0.42",
        "ip_class": "private (RFC 1918)",
        "subnet_mask": "255.255.255.0",
        "cidr_prefix": 24,
        "subnet_cidr": "10.50.0.0/24",
        "gateways": ["10.50.0.1"],
        "dns_servers": ["10.50.0.1"],
        "domain_name": "lab.internal",
        "domain_search": ["lab.internal"],
        "dhcp_server_id": "10.50.0.1",
        "pcap_analysis": {"options": [], "captive_portal_uri_opt114": None},
    }
    passive: dict[str, Any] = {
        "capture_backend": "simulated",
        "stats": {"total_packets": 42, "file_size_bytes": 4096, "protocol_hierarchy_raw": ""},
        "oui_db_used": oui.loaded_from,
        "identified_subnets": ["10.50.0.0/24"],
        "arp_entries": [],
        "passive_hosts": [
            {"ip": "10.50.0.1", "ip_class": "private (RFC 1918)", "mac": "00:11:22:33:44:01", "vendor": "Gateway", "protocol_source": "ARP"},
            {"ip": "10.50.0.10", "ip_class": "private (RFC 1918)", "mac": "00:11:22:33:44:10", "vendor": "Target", "protocol_source": "ARP"},
        ],
        "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
        "dns_observations": {"queries": [], "txt_records": [], "resolved_answers": []},
        "http_metadata": {"hosts": [], "user_agents": [], "requests": [], "responses": []},
        "ctf_plugins": {
            "l2_routing": {"vlans": [], "routing_protocols": [], "tunnels": []},
            "credentials": {"count": 0, "findings": []},
            "covert_channels": {"dns_exfil_suspects": [], "icmp_anomalies": []},
            "flag_scanner": {"count": 0, "matches": []},
            "anomalies": {"total_anomalies": 0, "arp_conflicts": [], "dns_conflicts": [], "port_scans": [], "beacons": []},
            "object_exporter": {"count": 0, "objects": []},
            "ad_enterprise": {"smb_servers": [], "ntlm_hosts": [], "kerberos_realms": []},
            "iot_ot": {"total_findings": 0, "mqtt": [], "modbus": []},
            "ipv6_recon": {"host_count": 0, "hosts": [], "eui64_count": 0, "rogue_ra_suspect": False},
            "modern_fingerprints": {"virtualization_hosts": [], "ja4_clients": []},
            "db_storage": {"total_db_events": 0},
        },
    }

    if sim_env in ("captive_portal", "wifi_scopelock"):
        dhcp["assigned_ip"] = "100.87.12.34"
        dhcp["ip_class"] = "cgnat (RFC 6598)"
        dhcp["subnet_cidr"] = "100.87.0.0/16"
        dhcp["pcap_analysis"]["captive_portal_uri_opt114"] = "https://portal.hotspot.invalid/api"
    elif sim_env == "corporate_ad":
        passive["ctf_plugins"]["ad_enterprise"]["smb_servers"] = [
            {"server_ip": "10.50.0.10", "dialect": "0x0311", "signing_enabled": True, "signing_required": False}
        ]
        passive["ctf_plugins"]["l2_routing"]["vlans"] = [{"vlan_stack": ["100"], "qinq": False, "packets": 12, "sample_src_macs": ["00:11:22:33:44:10"]}]
    elif sim_env == "iot_ot":
        passive["ctf_plugins"]["iot_ot"] = {
            "total_findings": 3,
            "mqtt": [{"src_ip": "10.50.0.10", "dst_ip": "10.50.0.1", "client_id": "plc-01", "topic": "factory/sensor/temp", "payload": "23.4"}],
            "modbus": [],
        }
        passive["broadcast_multicast"]["ssdp"] = [{"src_ip": "10.50.0.10", "location": "http://10.50.0.10:1900/desc.xml"}]
    elif sim_env == "cloud_container":
        passive["ctf_plugins"]["modern_fingerprints"]["virtualization_hosts"] = [{"ip": "10.50.0.10", "platform": "Docker / Container"}]
        passive["ctf_plugins"]["db_storage"]["total_db_events"] = 4
    elif sim_env == "ipv6_dualstack":
        passive["ctf_plugins"]["ipv6_recon"] = {
            "host_count": 2,
            "hosts": [{"ipv6": "fe80::211:22ff:fe33:4410", "scope": "link-local", "eui64_decoded_mac": "00:11:22:33:44:10", "vendor": "CIMSYS Inc"}],
            "eui64_count": 1,
            "rogue_ra_suspect": False,
        }
        passive["broadcast_multicast"]["ipv6_ra"] = [{"src_ipv6": "fe80::1", "prefix": "2001:db8:50::/64"}]
    elif sim_env == "vpn_tunnel":
        dhcp["assigned_ip"] = "10.10.14.5"
        dhcp["subnet_cidr"] = "10.10.14.0/23"
        passive["ctf_plugins"]["ad_enterprise"]["smb_servers"] = [
            {"server_ip": "10.10.11.20", "dialect": "0x0311", "signing_enabled": True, "signing_required": True}
        ]

    return dhcp, passive


# ======================================================================
# Haupt-Orchestrator (`AdaptiveOrchestrator`)
# ======================================================================
class AdaptiveOrchestrator:
    """Führt den vollständigen adaptiven Entscheidungsbaum für jedes Ziel vollautomatisch aus."""

    def __init__(
        self,
        cfg: dict[str, Any],
        ui: Any,
        *,
        dry_run: bool = False,
        stealth: bool = False,
        monitor: bool = False,
        no_pdf: bool = False,
        redact: bool = False,
        ssl_keylog: Optional[Path] = None,
        rules_file: Optional[Path] = None,
        baseline: Optional[Path] = None,
        merge_run: Optional[Path] = None,
        simulate_env: Optional[str] = None,
        system_interfaces: Optional[list[dict[str, Any]]] = None,
        port_profile: str = "peak",
        enable_hardware: bool = True,
        keep_link: bool = False,
        scale: float = 1.0,
        continue_run: Optional[Path] = None,
        engagement: Optional[Engagement] = None,
    ) -> None:
        self.cfg = copy.deepcopy(cfg)
        self.ui = ui
        self.dry_run = dry_run or bool(simulate_env)
        self.stealth = stealth or (cfg.get("target", {}).get("profile") == "passive")
        self.monitor = monitor
        self.no_pdf = no_pdf
        self.redact = redact
        self.ssl_keylog = ssl_keylog or cfg.get("ctf_analysis", {}).get("ssl_keylog")
        self.rules_file = rules_file or cfg.get("ctf_analysis", {}).get("rules_file")
        self.baseline = baseline
        self.merge_run = merge_run
        self.continue_run = continue_run
        self.engagement = engagement
        self.simulate_env = simulate_env
        self.system_interfaces = system_interfaces
        self.port_profile = (port_profile or "peak").strip().lower()
        self.enable_hardware = enable_hardware
        self.keep_link = keep_link
        self.scale = max(0.25, min(5.0, float(scale or 1.0)))

    def plan(self, target: Optional[str]) -> EnvironmentPlan:
        return detect_input_and_environment(
            target=target,
            cfg=self.cfg,
            monitor_requested=self.monitor,
            simulate_env=self.simulate_env,
            system_interfaces=self.system_interfaces,
            keep_link=self.keep_link,
        )

    def _apply_post_analysis_branches(
        self,
        summary: dict[str, Any],
        run_dir: Path,
        trace: list[DecisionStep],
        pcap_path: Optional[Path] = None,
    ) -> dict[str, Any]:
        """Führt Stage 2/3 Universal-Abschlusszweige (B1–B4, Korrelation, Advisor, DB) aus."""
        # 1. Korrelation, Timeline, RF<->LAN-Korrelation, RF-Spektrum, Host-Rollen & Recon-Advisor
        assets = correlate_assets(summary)
        timeline = build_forensic_timeline(summary)
        summary["correlated_assets"] = assets
        summary["forensic_timeline"] = timeline
        summary["rf_lan_correlation"] = correlate_rf_and_lan(summary)
        summary["rf_spectrum"] = build_rf_spectrum_summary(
            marauder_data=summary.get("passive_capture", {}).get("hardware_sensors", {}).get("esp32_marauder"),
            flipper_inventory=summary.get("passive_capture", {}).get("hardware_sensors", {}).get("flipper_sd"),
            pcap_plugins=summary.get("passive_capture", {}).get("ctf_plugins"),
        )
        summary["inferred_host_roles"] = infer_host_roles(summary)
        baseline_sum: Optional[dict[str, Any]] = None
        if self.baseline and self.baseline.exists() and self.baseline.suffix.lower() not in (".pcap", ".pcapng", ".cap"):
            try:
                baseline_sum = load_run_summary(self.baseline)
            except Exception:  # noqa: BLE001
                baseline_sum = None
        summary["wids_mitm_detection"] = run_defensive_wids_mitm_analysis(summary, baseline=baseline_sum)
        advisor = evaluate_recon_findings(summary)
        summary["recon_advisor"] = advisor
        summary["finding_validation"] = validate_all_findings(summary)

        plugins = summary.get("passive_capture", {}).get("ctf_plugins", {})
        flags_cnt = plugins.get("flag_scanner", {}).get("count", 0) + plugins.get("decoder_chain", {}).get("count", 0)
        high_cnt = advisor.get("counts_by_severity", {}).get("HIGH", 0)

        # B1: Automatisches CTF-Writeup bei Flags oder HIGH-Findings
        if flags_cnt > 0 or high_cnt > 0:
            wu_path = run_dir / f"writeup_{summary['metadata']['run_id']}.md"
            generate_ctf_writeup(summary, wu_path)
            summary.setdefault("raw_references", {})["auto_writeup_md"] = str(wu_path)
            trace.append(
                DecisionStep(
                    "B1",
                    "Post-Analyse",
                    "AUTO_CTF_WRITEUP",
                    f"{flags_cnt} Flag(s) & {high_cnt} HIGH-Finding(s) gefunden",
                    "EXECUTED",
                    str(wu_path),
                )
            )
        else:
            trace.append(
                DecisionStep("B1", "Post-Analyse", "AUTO_CTF_WRITEUP", "Keine Flags oder HIGH-Findings", "SKIPPED")
            )

        # B2: Automatisches Beweis-PCAP-Slicing bei Anomalien / Interactive Shell / HIGH-Findings
        if pcap_path and pcap_path.is_file() and (high_cnt > 0 or plugins.get("anomalies", {}).get("total_anomalies", 0) > 0):
            slice_host = None
            slice_stream = None
            shells = plugins.get("traffic_patterns", {}).get("interactive_shell_suspects", [])
            arp_conf = plugins.get("anomalies", {}).get("arp_conflicts", [])
            creds = plugins.get("credentials", {}).get("findings", [])
            ike_s = plugins.get("vpn_ike", {}).get("ike_sessions", [])
            if shells:
                slice_stream = int(shells[0]["tcp_stream"])
            elif arp_conf:
                slice_host = arp_conf[0]["ip"]
            elif creds:
                slice_host = creds[0].get("src_ip") or creds[0].get("dst_ip")
            elif ike_s:
                slice_host = ike_s[0].get("src_ip")

            if slice_host or slice_stream is not None:
                ev_pcap = run_dir / "evidence_focus.pcapng"
                try:
                    sl_res = slice_pcap(pcap_path, ev_pcap, host=slice_host, tcp_stream=slice_stream)
                    summary.setdefault("raw_references", {})["auto_evidence_pcap"] = sl_res["output_pcap"]
                    trace.append(
                        DecisionStep(
                            "B2",
                            "Post-Analyse",
                            "AUTO_FORENSIC_SLICE",
                            f"Fokus-Slicing auf {'stream #' + str(slice_stream) if slice_stream is not None else slice_host}",
                            "EXECUTED",
                            f"{sl_res['output_packets']} Pakete -> {ev_pcap.name}",
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    trace.append(DecisionStep("B2", "Post-Analyse", "AUTO_FORENSIC_SLICE", str(exc), "ERROR"))
            else:
                trace.append(DecisionStep("B2", "Post-Analyse", "AUTO_FORENSIC_SLICE", "Kein dedizierter Fokus-Host extrahierbar", "SKIPPED"))
        else:
            trace.append(DecisionStep("B2", "Post-Analyse", "AUTO_FORENSIC_SLICE", "Kein PCAP oder keine HIGH/Anomalie-Treffer", "SKIPPED"))

        # B3: Automatischer Baseline-Diff (`--baseline`)
        if self.baseline and self.baseline.exists():
            try:
                if pcap_path and pcap_path.is_file() and self.baseline.is_file() and self.baseline.suffix.lower() in (".pcap", ".pcapng", ".cap"):
                    diff_data = diff_pcaps(self.baseline, pcap_path)
                else:
                    base_sum = load_run_summary(self.baseline)
                    diff_data = diff_runs(base_sum, summary)
                diff_file = run_dir / "auto_diff.json"
                diff_file.write_text(json.dumps(diff_data, indent=2, ensure_ascii=False), encoding="utf-8")
                summary["auto_diff"] = diff_data
                summary.setdefault("raw_references", {})["auto_diff_json"] = str(diff_file)
                trace.append(
                    DecisionStep(
                        "B3",
                        "Post-Analyse",
                        "AUTO_BASELINE_DIFF",
                        f"Baseline verglichen gegen {self.baseline.name}",
                        "EXECUTED",
                        f"Hosts +{len(diff_data['hosts']['added'])} / Flags +{len(diff_data['ctf_flags']['added'])}",
                    )
                )
            except Exception as exc:  # noqa: BLE001
                trace.append(DecisionStep("B3", "Post-Analyse", "AUTO_BASELINE_DIFF", str(exc), "ERROR"))

        # B4: TLS-Keylog-Hinweis falls TLS ohne Keylog erkannt
        tls_clients = plugins.get("passive_fingerprinting", {}).get("tls", {}).get("ja3_clients", [])
        if tls_clients and not (self.ssl_keylog and self.ssl_keylog.is_file()):
            trace.append(
                DecisionStep(
                    "B4",
                    "Post-Analyse",
                    "TLS_KEYLOG_ADVISORY",
                    f"{len(tls_clients)} TLS-Client(s) ohne SSLKEYLOGFILE beobachtet",
                    "ADVISORY",
                    "Für Klartext-Inspektion erneut mit `--ssl-keylog <keylog>` ausführen.",
                )
            )

        # B5: Automatisierte tiefe `tshark`-Nachverarbeitung (`exports/tshark_post/`)
        if pcap_path and pcap_path.is_file() and pcap_path.stat().st_size > 0:
            try:
                tpost_timeout = max(120, int(round(120 * self.scale)))
                tpost = postprocess_pcap_with_tshark(pcap_path, run_dir, timeout=tpost_timeout)
                summary["tshark_postprocess"] = tpost
                summary.setdefault("raw_references", {})["tshark_postprocess_dir"] = tpost.get("output_dir", "")
                if tpost.get("enabled"):
                    trace.append(
                        DecisionStep(
                            "B5",
                            "Post-Analyse",
                            "AUTO_TSHARK_POSTPROCESS",
                            f"Tiefe tshark-Statistiken für {pcap_path.name} erzeugt",
                            "EXECUTED",
                            (
                                f"Conv(IP={tpost.get('ip_conversations', 0)}, TCP={tpost.get('tcp_conversations', 0)}, "
                                f"UDP={tpost.get('udp_conversations', 0)}) | SNIs={tpost.get('unique_tls_snis', 0)} | "
                                f"Expert-Warn={tpost.get('expert_warning_lines', 0)}"
                            ),
                        )
                    )
                else:
                    trace.append(
                        DecisionStep("B5", "Post-Analyse", "AUTO_TSHARK_POSTPROCESS", str(tpost.get("reason")), "SKIPPED")
                    )
            except Exception as exc:  # noqa: BLE001
                trace.append(DecisionStep("B5", "Post-Analyse", "AUTO_TSHARK_POSTPROCESS", str(exc), "ERROR"))
        else:
            trace.append(
                DecisionStep("B5", "Post-Analyse", "AUTO_TSHARK_POSTPROCESS", "Kein befülltes PCAP für Nachverarbeitung", "SKIPPED")
            )

        # B7: Automatische Ausführung installierter Post-Capture-Engines (Suricata IDS, Zeek Logs, Zui/NM/CyberChef-Status)
        if (
            not summary.get("metadata", {}).get("dry_run")
            and pcap_path
            and pcap_path.is_file()
            and pcap_path.stat().st_size > 0
        ):
            try:
                sruns = run_external_suite_pipeline(
                    pcap_path,
                    run_dir,
                    timeout_sec=max(120, int(180 * self.scale)),
                )
                summary["suite_runs"] = sruns
                s_st = sruns.get("suricata", {})
                z_st = sruns.get("zeek", {})
                trace.append(
                    DecisionStep(
                        "B7",
                        "Post-Analyse / Suite",
                        "AUTO_EXTERNAL_SUITE_EXEC",
                        "Installierte Suite-Engines automatisch ausgeführt (Suricata / Zeek)",
                        "EXECUTED" if (s_st.get("status") == "OK" or z_st.get("status") == "OK") else "SKIPPED",
                        f"Suricata={s_st.get('status')} (alerts={s_st.get('alerts', 0)}, events={s_st.get('events_total', 0)}) | "
                        f"Zeek={z_st.get('status')} (logs={z_st.get('log_files', 0)})",
                    )
                )
            except Exception as exc:  # noqa: BLE001
                trace.append(DecisionStep("B7", "Post-Analyse / Suite", "AUTO_EXTERNAL_SUITE_EXEC", str(exc), "ERROR"))
        else:
            trace.append(
                DecisionStep("B7", "Post-Analyse / Suite", "AUTO_EXTERNAL_SUITE_EXEC", "Dry-Run oder kein PCAP vorhanden", "SKIPPED")
            )

        # B6: Purple-/Blue-Team & DFIR Compliance-Bundle (ATT&CK, STIX, IOCs, Suricata, Sigma, Playbook, SHA-256-Manifest)
        try:
            pb_data = export_purple_blue_bundle(summary, run_dir)
            summary["purple_blue_intel"] = pb_data
            summary.setdefault("raw_references", {}).update(pb_data.get("files", {}))
            trace.append(
                DecisionStep(
                    "B6",
                    "Post-Analyse / Purple-Team",
                    "AUTO_PURPLE_BLUE_EXPORT",
                    "ATT&CK-Mapping, STIX-2.1, Suricata/Sigma/Zeek-Rules, Hardening-Playbook & Manifest erstellt",
                    "EXECUTED",
                    f"ATT&CK={len(pb_data.get('attack_mapping', []))} | IOCs={pb_data.get('ioc_count', 0)} | Manifest={pb_data.get('manifest_file_count', 0)} Dateien",
                )
            )
        except Exception as exc:  # noqa: BLE001
            trace.append(DecisionStep("B6", "Post-Analyse / Purple-Team", "AUTO_PURPLE_BLUE_EXPORT", str(exc), "ERROR"))

        export_refs = export_recon_artifacts(summary, assets, run_dir)
        summary.setdefault("raw_references", {}).update(export_refs)

        if not summary.get("metadata", {}).get("dry_run"):
            try:
                db = AssetDatabase(self.cfg["paths"]["base_dir"] / "data" / "dlm_network.db")
                summary["baseline_db"] = db.ingest_summary(summary)
            except Exception as exc:  # noqa: BLE001
                logger.warning("SQLite-Ingest fehlgeschlagen: %s", exc)

        return summary

    def execute(self, target: Optional[str] = None) -> tuple[dict[str, Any], dict[str, str]]:
        """Führt den gesamten adaptiven Ablauf End-to-End aus und liefert `(summary, report_files)`."""
        t_start = time.monotonic()
        started_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        if self.engagement is not None and self.engagement.redact:
            self.redact = True  # Datenschutz: Einsatz erzwingt Anonymisierung der Berichte
        plan = self.plan(target)
        trace: list[DecisionStep] = [
            DecisionStep(
                branch_id=", ".join(plan.matched_branches),
                stage="Stage 0 · Environment-Erkennung",
                decision=plan.input_kind,
                reason="; ".join(plan.reasons),
                status="EXECUTED",
                detail=plan.target_display,
            )
        ]

        run_dir = self.cfg["paths"]["data_runs_dir"] / f"auto_{run_id}"
        run_dir.mkdir(parents=True, exist_ok=True)
        oui = OUILookup(self.cfg["paths"]["oui_db_paths"])

        self.ui.print_banner(
            mode=f"AUTO ({plan.primary_branch})" + (" [DRY-RUN]" if self.dry_run else ""),
            interface=plan.target_display or "auto",
            target_ssid=", ".join(plan.matched_branches),
            target_bssid="–",
            config_path="adaptive-orchestrator",
            run_id=run_id,
            profile="stealth" if self.stealth else "adaptive",
        )
        self.ui.print_info(
            f"Stage 0 · Erkannt: {plan.input_kind} [{', '.join(plan.matched_branches)}] — {'; '.join(plan.reasons)}"
        )

        pcap_for_post: Optional[Path] = None
        summary: dict[str, Any]

        # --------------------------------------------------------------
        # TRUNK 1: OFFLINE_PCAP_FILE (A1.1 – A1.7)
        # --------------------------------------------------------------
        if plan.input_kind == "OFFLINE_PCAP_FILE":
            pcap_path = Path(plan.metadata["pcap_path"])
            pcap_for_post = pcap_path
            sel_cnt = len(plan.selected_plugins) if plan.selected_plugins else 25
            self.ui.print_phase_start(1, 2, f"Adaptive PCAP-Forensik ({pcap_path.name}, {sel_cnt} selektierte Plugins)")
            t0 = time.monotonic()
            mgr = PassiveCaptureManager(
                oui_db_paths=self.cfg["paths"]["oui_db_paths"],
                enabled_plugins=plan.selected_plugins,
                flag_patterns=self.cfg["ctf_analysis"]["flag_patterns"],
                export_objects=self.cfg["ctf_analysis"]["export_objects"],
                ssl_keylog=self.ssl_keylog,
                rules_file=self.rules_file,
            )
            with self.ui.status_spinner(f"Analysiere {pcap_path.name} mit {sel_cnt} Plugins (Protocol-Gating aktiv)..."):
                analysis = mgr.analyze_pcap(pcap_path=pcap_path, run_dir=run_dir, include_dhcp=True)
            dur = round(time.monotonic() - t0, 3)
            self.ui.print_phase_result(
                1,
                "Adaptive PCAP-Forensik",
                "OK",
                dur,
                f"{analysis.get('stats', {}).get('total_packets', 0)} Pakete, {len(analysis.get('passive_hosts', []))} Hosts",
            )
            trace.append(
                DecisionStep(
                    ",".join(plan.matched_branches),
                    "Stage 1 · PCAP-Analyse",
                    f"Selektive Plugin-Ausführung ({len(plan.selected_plugins) if plan.selected_plugins else 25} Plugins)",
                    f"Protokolle im PCAP: {', '.join(sorted(plan.present_protocols)[:12]) or 'allgemein'}",
                    "EXECUTED",
                    f"{analysis.get('stats', {}).get('total_packets', 0)} Pakete in {dur:.2f} s",
                )
            )
            summary = {
                "metadata": {
                    "run_id": run_id,
                    "mode": "pcap-offline",
                    "profile": f"auto:{plan.primary_branch}",
                    "dry_run": False,
                    "started_at": started_at,
                    "finished_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                    "overall_status": "OK",
                    "interface": pcap_path.name,
                    "target_ssid": str(pcap_path),
                    "target_bssid": "–",
                    "original_mac": "–",
                    "laa_mac": "–",
                },
                "phases": {"phase_3": {"status": "OK", "duration_sec": dur, "message": f"Adaptive PCAP-Analyse ({','.join(plan.matched_branches)})"}},
                "dhcp": {"pcap_analysis": analysis.get("dhcp_in_pcap", {})},
                "passive_capture": analysis,
                "metadata_probe": {},
                "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
                "raw_references": {"run_directory": str(run_dir), "input_pcap": str(pcap_path)},
            }

        # --------------------------------------------------------------
        # TRUNK 2: OFFLINE_PCAP_BATCH_DIR (A2)
        # --------------------------------------------------------------
        elif plan.input_kind == "OFFLINE_PCAP_BATCH_DIR":
            directory = Path(plan.metadata["directory"])
            pcaps = sorted([*directory.glob("*.pcap"), *directory.glob("*.pcapng")])
            t0 = time.monotonic()
            batch_items: list[dict[str, Any]] = []
            combined_hosts: list[dict[str, Any]] = []
            combined_flags: list[dict[str, Any]] = []
            total_pkts = 0

            for idx, pfile in enumerate(pcaps, start=1):
                self.ui.print_info(f"Batch [{idx}/{len(pcaps)}]: Analysiere {pfile.name} ...")
                sub_dir = run_dir / f"item_{idx:02d}_{pfile.stem}"
                sub_dir.mkdir(parents=True, exist_ok=True)
                p_protos = fast_pcap_protocols(pfile)
                sub_branches, sub_plugins, _ = classify_pcap_domains(p_protos)
                mgr = PassiveCaptureManager(
                    oui_db_paths=self.cfg["paths"]["oui_db_paths"],
                    enabled_plugins=sub_plugins or None,
                    flag_patterns=self.cfg["ctf_analysis"]["flag_patterns"],
                    export_objects=False,
                    ssl_keylog=self.ssl_keylog,
                    rules_file=self.rules_file,
                )
                ana = mgr.analyze_pcap(pcap_path=pfile, run_dir=sub_dir, include_dhcp=True)
                sub_sum = {
                    "metadata": {"run_id": f"{run_id}_{idx:02d}", "mode": "pcap-offline", "interface": pfile.name},
                    "passive_capture": ana,
                    "dhcp": {"pcap_analysis": ana.get("dhcp_in_pcap", {})},
                    "metadata_probe": {},
                }
                sub_adv = evaluate_recon_findings(sub_sum)
                pl = ana.get("ctf_plugins", {})
                fl_cnt = pl.get("flag_scanner", {}).get("count", 0) + pl.get("decoder_chain", {}).get("count", 0)
                if fl_cnt > 0 or sub_adv.get("counts_by_severity", {}).get("HIGH", 0) > 0:
                    generate_ctf_writeup(sub_sum, sub_dir / f"writeup_{pfile.stem}.md")
                total_pkts += ana.get("stats", {}).get("total_packets", 0)
                combined_hosts.extend(ana.get("passive_hosts", []))
                combined_flags.extend(pl.get("flag_scanner", {}).get("matches", []))
                batch_items.append(
                    {
                        "file": pfile.name,
                        "branches": sub_branches,
                        "packets": ana.get("stats", {}).get("total_packets", 0),
                        "hosts": len(ana.get("passive_hosts", [])),
                        "flags": fl_cnt,
                        "creds": pl.get("credentials", {}).get("count", 0),
                        "carved": pl.get("stream_carver", {}).get("carved_count", 0),
                        "voip": pl.get("voip_rtp", {}).get("rtp_streams_count", 0),
                        "mail": pl.get("mail_forensics", {}).get("message_count", 0),
                        "alerts": pl.get("rule_engine", {}).get("alert_count", 0),
                        "risk_score": sub_adv["overall_risk_score"],
                        "risk_level": sub_adv["risk_level"],
                    }
                )

            batch_items.sort(key=lambda x: (-x["risk_score"], -x["flags"], x["file"]))
            batch_json = run_dir / "batch_orchestration.json"
            batch_json.write_text(json.dumps(batch_items, indent=2, ensure_ascii=False), encoding="utf-8")
            self.ui.print_batch_triage(batch_items)
            dur = round(time.monotonic() - t0, 3)
            trace.append(
                DecisionStep(
                    "A2",
                    "Stage 1 · Batch-Orchestrierung",
                    f"{len(batch_items)} PCAPs adaptiv analysiert & nach Risiko priorisiert",
                    f"Verzeichnis {directory.name}",
                    "EXECUTED",
                    f"Top-Datei: {batch_items[0]['file']} ({batch_items[0]['risk_level']})" if batch_items else "",
                )
            )
            summary = {
                "metadata": {
                    "run_id": run_id,
                    "mode": "pcap-offline",
                    "profile": "auto:batch",
                    "dry_run": False,
                    "started_at": started_at,
                    "finished_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                    "overall_status": "OK",
                    "interface": directory.name,
                    "target_ssid": str(directory),
                    "target_bssid": "–",
                    "original_mac": "–",
                    "laa_mac": "–",
                },
                "phases": {"phase_3": {"status": "OK", "duration_sec": dur, "message": f"Batch-Triage über {len(batch_items)} PCAPs"}},
                "dhcp": {},
                "passive_capture": {
                    "stats": {"total_packets": total_pkts, "file_size_bytes": 0, "protocol_hierarchy_raw": ""},
                    "oui_db_used": oui.loaded_from,
                    "identified_subnets": [],
                    "passive_hosts": combined_hosts[:100],
                    "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
                    "dns_observations": {"queries": [], "txt_records": [], "resolved_answers": []},
                    "http_metadata": {"hosts": [], "user_agents": [], "requests": [], "responses": []},
                    "ctf_plugins": {"flag_scanner": {"count": len(combined_flags), "matches": combined_flags}},
                },
                "metadata_probe": {},
                "batch_triage": batch_items,
                "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
                "raw_references": {"run_directory": str(run_dir), "batch_orchestration_json": str(batch_json)},
            }

        # --------------------------------------------------------------
        # TRUNK 3: OFFLINE_LOG_IMPORT (A3.1 Nmap, A3.2 Suricata, A3.3 Zeek)
        # --------------------------------------------------------------
        elif plan.input_kind == "OFFLINE_LOG_IMPORT":
            src_path = Path(plan.metadata["source_path"])
            imp_type = plan.metadata["import_type"]
            t0 = time.monotonic()
            if imp_type == "nmap":
                nmap_data = parse_nmap_xml(src_path)
                base_sum = load_run_summary(self.merge_run) if self.merge_run else None
                summary = merge_nmap_into_summary(nmap_data, base_summary=base_sum, run_id=run_id)
            elif imp_type == "eve":
                summary = import_suricata_eve(src_path, run_id=run_id)
            elif imp_type == "marauder":
                base_sum = load_run_summary(self.merge_run) if self.merge_run else None
                oui_obj = OUILookup(self.cfg["paths"]["oui_db_paths"])
                summary = import_marauder_log(src_path, base_summary=base_sum, run_id=run_id, oui_lookup=oui_obj)
            elif imp_type == "flipper_sd":
                inv = parse_flipper_sd_directory(src_path)
                base_sum = load_run_summary(self.merge_run) if self.merge_run else None
                summary = merge_marauder_into_summary(
                    {
                        "source": f"flipper-sd:{src_path.name}",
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
            else:
                summary = import_zeek_logs(src_path, run_id=run_id)
            dur = round(time.monotonic() - t0, 3)
            trace.append(
                DecisionStep(
                    plan.primary_branch,
                    "Stage 1 · Log-Import",
                    f"Automatischer {imp_type.upper()}-Import",
                    f"Quelle: {src_path.name}",
                    "EXECUTED",
                    f"Import abgeschlossen in {dur:.2f} s",
                )
            )

        # --------------------------------------------------------------
        # TRUNK 4: LIVE_NETWORK_ENVIRONMENT (A4.1 – A4.5 + C1 – C6)
        # --------------------------------------------------------------
        else:
            summary, pcap_for_post = self._execute_live_trunk(plan, run_id, run_dir, started_at, oui, trace)

        # Stage 2/3 Continuation-Merge (Zweig C7: bestehendes Reporting fortsetzen/erweitern!)
        target_report_run_dir = run_dir
        if self.continue_run and Path(self.continue_run).exists():
            try:
                base_path = Path(self.continue_run)
                base_dir = base_path if base_path.is_dir() else base_path.parent
                base_summary = load_run_summary(base_path)
                # Sicherungskopie vor dem Überschreiben anlegen
                backup_file = base_dir / f"summary_before_{run_id}.json"
                if not backup_file.exists():
                    backup_file.write_text(json.dumps(base_summary, indent=2, ensure_ascii=False), encoding="utf-8")
                summary = merge_run_summaries(base_summary, summary)
                delta = summary.get("metadata", {}).get("continuation", {}).get("latest_delta", {})
                target_report_run_dir = base_dir
                trace.append(
                    DecisionStep(
                        "C7",
                        "Continuation / Report-Merge",
                        "CONTINUE_EXTEND_RUN",
                        f"Bestehendes Reporting ({base_dir.name}) verlustfrei fortgesetzt & erweitert",
                        "EXECUTED",
                        (
                            f"+{delta.get('packet_delta', 0)} Pkts | +{delta.get('new_hosts_count', 0)} Hosts | "
                            f"+{delta.get('new_aps_count', 0)} APs | +{delta.get('new_ble_count', 0)} BLE | "
                            f"+{delta.get('new_probes_count', 0)} Probes | +{delta.get('new_open_ports_count', 0)} Ports"
                        ),
                    )
                )
                self.ui.print_info(
                    f"C7 · Fortsetzung abgeschlossen: {base_dir.name} erweitert "
                    f"(+{delta.get('new_hosts_count', 0)} Hosts, +{delta.get('new_aps_count', 0)} APs, "
                    f"+{delta.get('new_ble_count', 0)} BLE, +{delta.get('new_probes_count', 0)} Probes, "
                    f"+{delta.get('new_open_ports_count', 0)} Ports)"
                )
            except Exception as exc:  # noqa: BLE001
                trace.append(DecisionStep("C7", "Continuation / Report-Merge", "CONTINUE_EXTEND_RUN", str(exc), "ERROR"))
                self.ui.print_warning(f"C7 · Fortsetzung fehlgeschlagen ({exc}) — speichere als neuen Lauf.")

        # Stage 2/3 Universal-Abschluss
        self.ui.print_info("Stage 3 · Korrelation, Recon-Advisor, Post-Aktionen (B1–B6) & Report-Erstellung ...")
        summary = self._apply_post_analysis_branches(summary, target_report_run_dir, trace, pcap_path=pcap_for_post)
        summary.setdefault("metadata", {})["engagement"] = (
            self.engagement.to_metadata() if self.engagement is not None else None
        )
        summary["orchestration"] = {
            "engine": f"dlm-network-adaptive-orchestrator-v{__version__}",
            "input_kind": plan.input_kind,
            "primary_branch": plan.primary_branch,
            "port_profile": self.port_profile,
            "scale": self.scale,
            "continued_from": str(self.continue_run) if self.continue_run else None,
            "matched_branches": sorted(set(plan.matched_branches + [s.branch_id for s in trace if s.status == "EXECUTED"])),
            "total_duration_sec": round(time.monotonic() - t_start, 3),
            "decision_trace": [s.to_dict() for s in trace],
        }

        if self.redact:
            summary = redact_summary(summary)

        with self.ui.status_spinner("Erzeuge Markdown-, HTML-, Interactive-UI- & A4-PDF-Reports ..."):
            reporter = ReportGenerator(self.cfg["paths"]["reports_dir"], generate_pdf=not self.no_pdf)
            report_files = reporter.generate(summary, target_report_run_dir)
        # Einmalige autonome Produktiv-Validierung (Artefakte & SHA-256-Manifest)
        try:
            self_val = validate_single_run_artifacts(summary, target_report_run_dir, report_files)
            summary["run_self_validation"] = self_val
            sum_file = target_report_run_dir / "summary.json"
            if sum_file.is_file():
                sum_file.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Einmalige Run-Self-Validation fehlgeschlagen: %s", exc)
        chown_paths = [run_dir, *[Path(p) for p in report_files.values()]]
        if target_report_run_dir != run_dir:
            chown_paths.append(target_report_run_dir)
        chown_paths_to_sudo_user(chown_paths)
        self.ui.print_orchestration_trace(summary["orchestration"])
        self.ui.print_summary_dashboard(summary, report_files)
        return summary, report_files

    def _execute_live_trunk(
        self,
        plan: EnvironmentPlan,
        run_id: str,
        run_dir: Path,
        started_at: str,
        oui: OUILookup,
        trace: list[DecisionStep],
    ) -> tuple[dict[str, Any], Optional[Path]]:
        """Führt alle Live-Zweige A4.1–A4.5 und die adaptiven Folge-Zweige C1–C6 aus."""
        # --- A4.5: Kein aktives Interface / kein Link ---
        if plan.primary_branch == "A4.5":
            trace.append(
                DecisionStep(
                    "A4.5",
                    "Stage 1 · Link-Diagnose",
                    "LIVE_NO_ACTIVE_LINK",
                    "Kein aktives Netzwerk-Interface mit Link/IP erkannt — sicherer Abbruch ohne Systemänderung",
                    "EXECUTED",
                    "Empfehlung: `ip link`, `iw dev` oder explizites Ziel (`dlm-network auto <pcap|iface>`) prüfen.",
                )
            )
            return (
                {
                    "metadata": {
                        "run_id": run_id,
                        "mode": "auto-no-link",
                        "profile": "diagnostic",
                        "dry_run": self.dry_run,
                        "started_at": started_at,
                        "finished_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                        "overall_status": "PARTIAL",
                        "interface": plan.interface or "none",
                        "target_ssid": "–",
                        "target_bssid": "–",
                        "original_mac": "–",
                        "laa_mac": "–",
                    },
                    "phases": {"phase_1": {"status": "SKIPPED", "duration_sec": 0.0, "message": "Kein aktives Interface verfügbar (A4.5)"}},
                    "dhcp": {},
                    "passive_capture": {
                        "stats": {"total_packets": 0, "file_size_bytes": 0, "protocol_hierarchy_raw": ""},
                        "oui_db_used": oui.loaded_from,
                        "identified_subnets": [],
                        "passive_hosts": [],
                        "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
                        "dns_observations": {"queries": [], "txt_records": [], "resolved_answers": []},
                        "http_metadata": {"hosts": [], "user_agents": [], "requests": [], "responses": []},
                        "ctf_plugins": {},
                    },
                    "metadata_probe": {},
                    "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
                    "raw_references": {"run_directory": str(run_dir)},
                },
                None,
            )

        # --- A4.4: WLAN ohne Scope-Lock -> sicherer passiver AP-Scan / Monitor ---
        if plan.primary_branch == "A4.4":
            iface = plan.interface or "wlan0"
            if not self.dry_run and self.engagement is not None and not self.engagement.allows("wifi_scan"):
                raise EngagementError(
                    f"Einsatz {self.engagement.engagement_id} erlaubt keinen WLAN-Scan (wifi_scan)."
                )
            aps: list[dict[str, Any]] = []
            if self.dry_run:
                aps = [
                    {"bssid": "aa:bb:cc:11:22:33", "ssid": "Lab-Guest-Open", "signal_dbm": -54.0, "freq_mhz": 2437, "has_rsn_or_wpa": False, "has_privacy": False},
                    {"bssid": "aa:bb:cc:44:55:66", "ssid": "Corp-8021X", "signal_dbm": -62.0, "freq_mhz": 5180, "has_rsn_or_wpa": True, "has_privacy": True},
                ]
            else:
                try:
                    proc = run_command(["iw", "dev", iface, "scan"], timeout=20, check=False)
                    if proc.returncode == 0:
                        aps = parse_iw_scan(proc.stdout)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Read-only WLAN-Scan fehlgeschlagen: %s", exc)

            ap_file = run_dir / "wifi_scan_inventory.json"
            ap_file.write_text(json.dumps(aps, indent=2, ensure_ascii=False), encoding="utf-8")
            trace.append(
                DecisionStep(
                    "A4.4",
                    "Stage 1 · Sicherer WLAN-Passiv-Zweig",
                    "LIVE_WIFI_UNASSOCIATED_PASSIVE",
                    "Kein Scope-Lock konfiguriert -> kein automatischer AP-Beitritt; rein lesender AP-Scan ausgeführt",
                    "EXECUTED",
                    f"{len(aps)} sichtbare APs inventarisiert ({ap_file.name})",
                )
            )
            return (
                {
                    "metadata": {
                        "run_id": run_id,
                        "mode": plan.live_mode or "wifi-scan-only",
                        "profile": "passive",
                        "dry_run": self.dry_run,
                        "started_at": started_at,
                        "finished_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                        "overall_status": "DRY_RUN_OK" if self.dry_run else "OK",
                        "interface": iface,
                        "target_ssid": f"{len(aps)} AP(s) gescannt (kein Auto-Connect)",
                        "target_bssid": "–",
                        "original_mac": "–",
                        "laa_mac": "–",
                    },
                    "phases": {"phase_1": {"status": "OK", "duration_sec": 0.1, "message": f"Read-only WLAN-Scan: {len(aps)} AP(s)"}},
                    "dhcp": {},
                    "passive_capture": {
                        "stats": {"total_packets": 0, "file_size_bytes": 0, "protocol_hierarchy_raw": ""},
                        "oui_db_used": oui.loaded_from,
                        "identified_subnets": [],
                        "passive_hosts": [],
                        "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
                        "dns_observations": {"queries": [], "txt_records": [], "resolved_answers": []},
                        "http_metadata": {"hosts": [], "user_agents": [], "requests": [], "responses": []},
                        "ctf_plugins": {},
                        "wifi_scan_aps": aps,
                    },
                    "metadata_probe": {"profile": "passive", "skipped": True},
                    "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
                    "raw_references": {"run_directory": str(run_dir), "wifi_scan_inventory": str(ap_file)},
                },
                None,
            )

        # --- A4.1 (VPN), A4.2 (LAN), A4.3 (Wi-Fi Scope-Lock) ---
        iface = plan.interface or self.cfg["target"]["interface"]
        live_mode = plan.live_mode or "iface"
        sim_env = plan.metadata.get("simulated_env") or ("stealth" if self.stealth else "corporate_ad")

        dhcp_info: dict[str, Any] = {}
        passive_data: dict[str, Any] = {}
        probe_data: dict[str, Any] = {}
        rollback_data: dict[str, Any] = {"success": True, "restored_mac": "–", "actions": [], "errors": []}
        phase_dict: dict[str, Any] = {}
        orig_mac = "–"
        laa_mac = "–"
        captured_pcap: Optional[Path] = None

        if self.dry_run:
            orig_mac = "28:6f:b9:10:20:30"
            laa_mac = generate_laa_mac(orig_mac) if live_mode.startswith("wifi") else orig_mac
            dhcp_info, passive_data = _build_simulated_stage1(sim_env, iface, oui)
            phase_dict["phase_1"] = {"status": "OK", "duration_sec": 0.01, "message": f"Dry-Run: Modus {live_mode} auf {iface}"}
            phase_dict["phase_2"] = {"status": "OK", "duration_sec": 0.01, "message": f"Dry-Run: IP {dhcp_info['assigned_ip']} ({dhcp_info['subnet_cidr']})"}
            phase_dict["phase_3"] = {"status": "OK", "duration_sec": 0.02, "message": f"Dry-Run: Stage-1 Passiv-Telemetrie ({sim_env})"}

            c_branches, probe_cfg, c_reasons = classify_live_environment(
                passive_data, dhcp_info, stealth=(self.stealth or sim_env == "stealth")
            )
            trace.append(
                DecisionStep(
                    ",".join(c_branches),
                    "Stage 2 · Adaptive Environment-Klassifikation",
                    f"Erkannte Live-Umgebung: {', '.join(c_branches)}",
                    "; ".join(c_reasons),
                    "EXECUTED",
                    f"Profil={probe_cfg['profile']}, Ports={probe_cfg.get('ports', [])[:8]}",
                )
            )
            if "C6" in c_branches:
                probe_data = {"profile": "passive", "skipped": True, "reason": "Zweig C6 (Stealth/Passiv)"}
                phase_dict["phase_4"] = {"status": "SKIPPED", "duration_sec": 0.0, "message": "Stealth-Zweig C6 (0 aktive Pakete)"}
            else:
                probe_data = {
                    "profile": probe_cfg["profile"],
                    "adaptive_branches": c_branches,
                    "selected_probe_config": probe_cfg,
                    "http_probe": {"captive_portal_detected": "C1" in c_branches, "http_status_code": 302 if "C1" in c_branches else 204},
                    "port_scan": {"enabled": True, "ports_checked": probe_cfg.get("ports", []), "hosts": []},
                    "ctf_active": {},
                }
                phase_dict["phase_4"] = {
                    "status": "OK",
                    "duration_sec": 0.01,
                    "message": f"Dry-Run: Selektive Probes für {','.join(c_branches)} ({len(probe_cfg.get('ports', []))} Ports)",
                }
            rollback_data = {"success": True, "restored_mac": orig_mac, "actions": ["Dry-Run Rollback"], "errors": []}
            phase_dict["phase_5"] = {"status": "OK", "duration_sec": 0.01, "message": "Dry-Run Rollback OK"}
        else:
            # Echter Live-Lauf mit garantiertem Rollback!
            if self.engagement is not None:
                cap_dur_cfg = int(self.cfg["capture"]["duration_sec"])
                self.engagement.require("passive_capture")
                self.engagement.require_active(duration_sec=cap_dur_cfg)
                if self.engagement.allows("hardware_sensors") is False:
                    self.enable_hardware = False
                if not self.stealth and not self.engagement.allows("port_scan"):
                    self.stealth = True  # Ohne erlaubte aktive Prüfung bleibt der Lauf passiv (Zweig C6)
                self.engagement.verify_link(iface)  # Bei --keep-link prüft dies das bereits verbundene Funknetz
                audit_engagement(
                    self.cfg["paths"]["base_dir"], self.engagement, "run.start",
                    run_id=run_id, detail=f"iface={iface}", strict=True,
                )
                self.engagement.write_marker(run_dir, run_id)
            eng_bpf = (
                self.engagement.bpf_filter(self.cfg["capture"]["bpf_filter"])
                if self.engagement is not None else self.cfg["capture"]["bpf_filter"]
            )
            iface_mgr = InterfaceManager(interface=iface, mode=live_mode, command_timeout=self.cfg["timeouts"]["command_sec"])
            capture_mgr = PassiveCaptureManager(
                interface=iface,
                duration_sec=self.cfg["capture"]["duration_sec"],
                backend=self.cfg["capture"]["backend"],
                max_packets=self.cfg["capture"]["max_packets"],
                bpf_filter=eng_bpf,
                oui_db_paths=self.cfg["paths"]["oui_db_paths"],
                enabled_plugins=self.cfg["ctf_analysis"]["enabled_plugins"],
                flag_patterns=self.cfg["ctf_analysis"]["flag_patterns"],
                export_objects=self.cfg["ctf_analysis"]["export_objects"],
                ssl_keylog=self.ssl_keylog,
                rules_file=self.rules_file,
            )
            try:
                self.ui.print_phase_start(1, 5, f"Schnittstelle & Modus ({live_mode} auf {iface})")
                t0 = time.monotonic()
                p1 = iface_mgr.phase1_isolate_and_configure()
                orig_mac = p1.get("original_mac") or "–"
                laa_mac = p1.get("laa_mac") or "–"
                d1 = round(time.monotonic() - t0, 2)
                phase_dict["phase_1"] = {"status": "OK", "duration_sec": d1, "message": f"Modus {live_mode} bereit"}
                self.ui.print_phase_result(1, "Schnittstelle & Modus", "OK", d1, f"Modus {live_mode} auf {iface} bereit")

                self.ui.print_phase_start(2, 5, "Netzwerk-Anbindung & IP-/DHCP-Inspektion")
                t0 = time.monotonic()
                p2 = iface_mgr.phase2_associate_and_dhcp(
                    target_ssid=self.cfg["target"]["target_ssid"],
                    target_bssid=self.cfg["target"]["target_bssid"],
                    run_dir=run_dir,
                    scan_timeout=self.cfg["timeouts"]["scan_sec"],
                    associate_timeout=self.cfg["timeouts"]["associate_sec"],
                    dhcp_timeout=self.cfg["timeouts"]["dhcp_sec"],
                    wifi_psk=self.cfg["target"].get("wifi_psk"),
                )
                dhcp_info = p2.get("dhcp", {})
                if self.engagement is not None and dhcp_info.get("assigned_ip"):
                    self.engagement.verify_address(dhcp_info.get("assigned_ip"))
                d2 = round(time.monotonic() - t0, 2)
                ip_lbl = dhcp_info.get("assigned_ip") or "?"
                cidr_lbl = dhcp_info.get("subnet_cidr") or "–"
                phase_dict["phase_2"] = {"status": "OK", "duration_sec": d2, "message": f"IP={ip_lbl} ({cidr_lbl})"}
                self.ui.print_phase_result(2, "Netzwerk-Anbindung & IP-/DHCP-Inspektion", "OK", d2, f"IP={ip_lbl} ({cidr_lbl})")

                cap_dur = self.cfg["capture"]["duration_sec"]
                hw_sensor: Optional[MarauderBackgroundSensor] = None
                hw_result: Optional[dict[str, Any]] = None
                if self.enable_hardware:
                    hw_ports = detect_marauder_ports()
                    if hw_ports:
                        hw_dev = hw_ports[0]["device"]
                        hw_hint = hw_ports[0].get("hint") or "Hardware-Sensor"
                        base_cycle = 25 if cap_dur >= 240 else max(5, cap_dur // 4)
                        cycle_s = min(120, max(5, int(round(base_cycle * self.scale))))
                        try:
                            hw_sensor = MarauderBackgroundSensor(
                                port=hw_dev,
                                run_dir=run_dir,
                                oui_lookup=oui,
                                cycle_sec=cycle_s,
                            )
                            hw_sensor.start()
                            self.ui.print_info(
                                f"H1 · Paralleler Hardware-Sensor gestartet: {hw_dev} [{hw_hint}] "
                                f"(Multi-Mode: {len(hw_sensor.modes)} passive/WIDS Modi, {cycle_s} s/Zyklus)"
                            )
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("Hardware-Sensor konnte nicht gestartet werden (%s): %s", hw_dev, exc)
                            hw_sensor = None

                self.ui.print_phase_start(3, 5, f"Passiver Mitschnitt auf {iface} ({cap_dur} s — anpassbar mit -d <sek>)")
                t0 = time.monotonic()
                try:
                    with self.ui.capture_progress(iface, cap_dur) as prog_cb:
                        passive_data = capture_mgr.capture_and_analyze(
                            run_dir=run_dir,
                            known_subnet_cidr=dhcp_info.get("subnet_cidr"),
                            progress_callback=prog_cb,
                            on_capture_finished=lambda p, el: self.ui.print_info(
                                f"Capture beendet ({el:.1f} s, {p.stat().st_size / 1024.0:.1f} KB) — starte Protocol-Gating & 25 CTF-Plugins ..."
                            ),
                        )
                finally:
                    if hw_sensor is not None:
                        hw_result = hw_sensor.stop(timeout=8.0)

                if hw_result is not None:
                    tmp_sum = {"passive_capture": passive_data}
                    tmp_sum = merge_marauder_into_summary(hw_result, base_summary=tmp_sum, run_id=run_id)
                    passive_data = tmp_sum["passive_capture"]
                    bc = hw_result.get("band_counts", {})
                    hw_detail = (
                        f"{hw_result.get('ap_count', 0)} APs (2,4G={bc.get('2,4 GHz', 0)}, 5G={bc.get('5 GHz', 0)}, "
                        f"hidden={hw_result.get('hidden_ap_count', 0)}) | BLE={hw_result.get('ble_count', 0)} "
                        f"(benannt={hw_result.get('named_ble_count', 0)}) | Probes={hw_result.get('probe_count', 0)} | "
                        f"Zyklen={hw_result.get('cycles_completed', 0)}"
                    )
                    trace.append(
                        DecisionStep(
                            "H1",
                            "Live / Hardware-Sensor",
                            "AUTO_HARDWARE_SENSOR_PARALLEL",
                            f"Paralleler passiver Serial-Mitschnitt auf {hw_result.get('port', 'USB')}",
                            "EXECUTED" if not hw_result.get("errors") else "ADVISORY",
                            hw_detail + (f" | Hinweise: {'; '.join(hw_result['errors'][:2])}" if hw_result.get("errors") else ""),
                        )
                    )
                    self.ui.print_info(f"H1 · Hardware-Sensor abgeschlossen: {hw_detail}")

                if passive_data.get("pcap_path"):
                    captured_pcap = Path(passive_data["pcap_path"])
                d3 = round(time.monotonic() - t0, 2)
                pkt_n = passive_data.get("stats", {}).get("total_packets", 0)
                host_n = len(passive_data.get("passive_hosts", []))
                phase_dict["phase_3"] = {"status": "OK", "duration_sec": d3, "message": f"{pkt_n} Pakete, {host_n} Hosts analysiert"}
                self.ui.print_phase_result(3, "Passiver Mitschnitt & 25 CTF-Plugins", "OK", d3, f"{pkt_n} Pakete, {host_n} Hosts analysiert")

                # Stage 2: Adaptive Live-Klassifikation -> selektiver MetadataProber!
                c_branches, probe_cfg, c_reasons = classify_live_environment(passive_data, dhcp_info, stealth=self.stealth)
                # Port-Profil (`fast`, `standard`, `deep`, `full`) mit adaptiven Ports vereinen
                profile_ports = resolve_port_profile(self.port_profile) if self.port_profile else []
                merged_ports = sorted(set(profile_ports) | set(probe_cfg.get("ports", [])))
                probe_cfg["ports"] = merged_ports
                self.ui.print_info(
                    f"Stage 2 · Adaptive Entscheidung [{', '.join(c_branches)}] -> Profil '{probe_cfg['profile']}', "
                    f"Port-Profil '{self.port_profile}' ({len(merged_ports)} Ziel-Ports) ({'; '.join(c_reasons)})"
                )
                trace.append(
                    DecisionStep(
                        ",".join(c_branches),
                        "Stage 2 · Adaptive Environment-Klassifikation",
                        f"Erkannte Live-Umgebung: {', '.join(c_branches)}",
                        "; ".join(c_reasons),
                        "EXECUTED",
                        f"Profil={probe_cfg['profile']}, Port-Profil={self.port_profile} ({len(merged_ports)} Ports)",
                    )
                )

                self.ui.print_phase_start(4, 5, f"Adaptive Probes ({','.join(c_branches)} · Profil: {probe_cfg['profile']} · Ports: {self.port_profile}/{len(merged_ports)})")
                t0 = time.monotonic()
                if "C6" in c_branches:
                    probe_data = {"profile": "passive", "skipped": True, "reason": "Zweig C6 (Stealth/Passiv)"}
                    phase_dict["phase_4"] = {"status": "SKIPPED", "duration_sec": 0.0, "message": "Stealth-Zweig C6 (0 aktive Pakete)"}
                    self.ui.print_phase_result(4, "Adaptive Probes", "SKIPPED", 0.0, "Stealth-Zweig C6 (0 aktive Pakete)")
                else:
                    try:
                        ps_cfg = dict(self.cfg["probe"].get("port_scan") or {})
                        ps_cfg["ports"] = merged_ports
                        ps_cfg["include_passive_hosts"] = True
                        if self.port_profile in ("deep", "peak", "full"):
                            base_max_hosts = 512 if self.port_profile == "peak" else max(int(ps_cfg.get("max_hosts", 8)), 16)
                            cap_hosts = 512 if self.port_profile == "peak" else (128 if self.scale >= 2.0 else 64)
                            ps_cfg["max_hosts"] = min(cap_hosts, max(base_max_hosts, int(round(base_max_hosts * self.scale))))
                        ca_cfg = dict(self.cfg["probe"].get("ctf_active") or {})
                        ca_cfg.update(
                            {
                                "banner_grab": probe_cfg.get("banner_grab", True),
                                "http_fingerprint": probe_cfg.get("http_fingerprint", True),
                                "ldap_rootdse": probe_cfg.get("ldap_rootdse", False),
                                "client_isolation": probe_cfg.get("client_isolation", False),
                                "ipv6_active": probe_cfg.get("ipv6_active", False),
                                "path_mtu": probe_cfg.get("path_mtu", False),
                                "dns_axfr": probe_cfg.get("dns_axfr", False),
                                "dns_version_bind": probe_cfg.get("dns_version_bind", True),
                                "traceroute": probe_cfg.get("traceroute", True),
                                "udp_probes": {**(ca_cfg.get("udp_probes") or {}), "enabled": probe_cfg.get("udp_probes", False)},
                                "egress_check": {**(ca_cfg.get("egress_check") or {}), "enabled": probe_cfg.get("egress_enabled", False)},
                            }
                        )
                        if self.engagement is not None:
                            eng = self.engagement
                            if not eng.allows("service_audit"):
                                ca_cfg.update({"banner_grab": False, "http_fingerprint": False, "ldap_rootdse": False})
                            if not eng.allows("dns"):
                                ca_cfg["dns_version_bind"] = False
                            if not eng.allows("zone_transfer"):
                                ca_cfg["dns_axfr"] = False
                            if not eng.allows("client_isolation"):
                                ca_cfg["client_isolation"] = False
                            if not eng.allows("discovery"):
                                ca_cfg.update({"traceroute": False, "path_mtu": False, "ipv6_active": False})
                            if not eng.allows("internet_checks"):
                                ca_cfg["egress_check"] = {**(ca_cfg.get("egress_check") or {}), "enabled": False}
                            # Zielauswahl der aktiven Sonden strikt auf erlaubte Netze begrenzen
                            ps_cfg["engagement_allows_ip"] = eng.permits_ip
                        prober = MetadataProber(
                            interface=iface,
                            profile=probe_cfg["profile"],
                            connectivity_check_url=self.cfg["probe"]["connectivity_check_url"],
                            fallback_connectivity_urls=self.cfg["probe"]["fallback_connectivity_urls"],
                            user_agent=self.cfg["probe"]["user_agent"],
                            port_scan_cfg=ps_cfg,
                            ctf_active_cfg=ca_cfg,
                            use_policy_routing=self.cfg["probe"]["use_policy_routing"],
                            timeout_scale=self.scale,
                        )
                        with self.ui.status_spinner(f"Führe selektive Probes ({','.join(c_branches)}) auf {iface} aus ..."):
                            probe_data = prober.run_all_probes(
                                dhcp_info=dhcp_info,
                                run_dir=run_dir,
                                passive_hosts=passive_data.get("passive_hosts", []),
                            )
                        probe_data["adaptive_branches"] = c_branches
                        d4 = round(time.monotonic() - t0, 2)
                        open_total = sum(len(h.get("open_ports", [])) for h in probe_data.get("port_scan", {}).get("hosts", []))
                        phase_dict["phase_4"] = {"status": "OK", "duration_sec": d4, "message": f"Adaptive Probes ({','.join(c_branches)}), {open_total} offene Ports"}
                        self.ui.print_phase_result(4, "Adaptive Probes", "OK", d4, f"{','.join(c_branches)} abgeschlossen ({open_total} offene Ports)")
                    except Exception as exc:  # noqa: BLE001
                        d4 = round(time.monotonic() - t0, 2)
                        logger.warning("Phase 4 Adaptive Probes mit Fehler (Capture-Daten bleiben erhalten): %s", exc)
                        probe_data = {"profile": probe_cfg["profile"], "adaptive_branches": c_branches, "error": str(exc)}
                        phase_dict["phase_4"] = {"status": "ERROR", "duration_sec": d4, "message": f"Teilfehler in Phase 4: {exc}"}
                        self.ui.print_phase_result(4, "Adaptive Probes", "ERROR", d4, f"{exc} (Phase-3-Daten bleiben erhalten)")
            except KeyboardInterrupt:
                self.ui.print_warning("Durch Benutzer (Ctrl+C) abgebrochen — führe garantierten Rollback aus ...")
                raise
            finally:
                self.ui.print_phase_start(5, 5, "Bereinigung & garantierter Rollback")
                t0 = time.monotonic()
                capture_mgr.stop_active_capture()
                extra_p = [capture_mgr.active_process] if capture_mgr.active_process is not None else []
                rollback_data = iface_mgr.phase5_rollback(extra_processes=extra_p)
                chown_paths_to_sudo_user([run_dir])
                d5 = round(time.monotonic() - t0, 2)
                st5 = "OK" if rollback_data.get("success") else "ERROR"
                phase_dict["phase_5"] = {
                    "status": st5,
                    "duration_sec": d5,
                    "message": "Garantierter Rollback abgeschlossen",
                }
                self.ui.print_phase_result(5, "Bereinigung & Rollback", st5, d5, "Garantierter Rollback abgeschlossen")

        return (
            {
                "metadata": {
                    "run_id": run_id,
                    "mode": live_mode,
                    "profile": f"auto:{plan.primary_branch}",
                    "dry_run": self.dry_run,
                    "started_at": started_at,
                    "finished_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                    "overall_status": "DRY_RUN_OK" if self.dry_run else ("OK" if rollback_data.get("success") else "ROLLBACK_ERROR"),
                    "interface": iface,
                    "target_ssid": self.cfg["target"]["target_ssid"] if live_mode.startswith("wifi") else iface,
                    "target_bssid": self.cfg["target"]["target_bssid"] if live_mode.startswith("wifi") else "–",
                    "original_mac": orig_mac,
                    "laa_mac": laa_mac,
                },
                "phases": phase_dict,
                "dhcp": dhcp_info,
                "passive_capture": passive_data,
                "metadata_probe": probe_data,
                "rollback": rollback_data,
                "raw_references": {"run_directory": str(run_dir)},
            },
            captured_pcap,
        )
