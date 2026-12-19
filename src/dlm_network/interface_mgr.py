"""Schnittstellen-Isolation, LAA-MAC-Wechsel, kontrollierte Assoziation (wifi-open / wifi-psk / iface),
robuste DHCP-Handshake- & TLV-Auswertung (Scapy + TShark-Fallback) sowie garantierter Rollback.

Dieses Modul deckt Phase 1, Phase 2 und Phase 5 ab.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from dlm_network.utils import (
    classify_ipv4,
    decode_dhcp_vendor_or_private,
    hex_to_bytes_safe,
    try_decode_ascii,
)

logger = logging.getLogger("dlm_network.interface_mgr")

# Relevante DHCP-Optionen (plus privater Bereich 224-254)
INTERESTING_DHCP_OPTIONS: dict[int, str] = {
    1: "Subnet Mask",
    3: "Router (Default Gateway)",
    6: "Domain Name Server",
    12: "Host Name",
    15: "Domain Name",
    28: "Broadcast Address",
    43: "Vendor-Specific Information",
    51: "IP Address Lease Time",
    53: "DHCP Message Type",
    54: "DHCP Server Identifier",
    58: "Renewal Time (T1)",
    59: "Rebinding Time (T2)",
    60: "Vendor Class Identifier",
    66: "TFTP Server Name",
    67: "Bootfile Name",
    82: "Relay Agent Information (RFC 3046)",
    114: "DHCP Captive-Portal (RFC 8910)",
    119: "Domain Search (RFC 3397)",
    121: "Classless Static Route (RFC 3442)",
}

# Mapping von Scapy-DHCP-Optionsnamen auf numerische Option-Codes
SCAPY_DHCP_OPT_CODES: dict[str, int] = {
    "subnet_mask": 1,
    "router": 3,
    "name_server": 6,
    "hostname": 12,
    "domain": 15,
    "broadcast_address": 28,
    "vendor_specific": 43,
    "requested_addr": 50,
    "lease_time": 51,
    "message-type": 53,
    "server_id": 54,
    "param_req_list": 55,
    "max_dhcp_size": 57,
    "renewal_time": 58,
    "rebinding_time": 59,
    "vendor_class_id": 60,
    "client_id": 61,
    "tftp_server_name": 66,
    "bootfile_name": 67,
    "boot-file-name": 67,
    "relay_agent_information": 82,
    "captive_portal": 114,
    "captive-portal": 114,
    "domain_search": 119,
    "classless_static_routes": 121,
}

DHCP_MSG_TYPE_NAMES: dict[int, str] = {
    1: "Discover",
    2: "Offer",
    3: "Request",
    4: "Decline",
    5: "ACK",
    6: "NAK",
    7: "Release",
    8: "Inform",
}

MAC_REGEX = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")


class InterfaceError(RuntimeError):
    """Allgemeiner Fehler bei Schnittstellen- oder WLAN-Operationen."""


class ScopeLockError(InterfaceError):
    """Abbruch wegen Scope-Lock-Verletzung (Ziel-SSID/-BSSID fehlt oder weicht ab)."""


class CommandTimeoutError(InterfaceError):
    """Timeout bei der Ausführung eines externen Systemkommandos."""


@dataclass
class InterfaceSnapshot:
    """Gespeicherter Ausgangszustand des Interfaces für den garantierten Rollback."""

    interface: str
    mode: str = "wifi-open"
    original_mac: str = ""
    laa_mac: str = ""
    was_up: bool = False
    nm_active: bool = False
    nm_managed_before: bool = False
    nm_state_before: str = ""
    isolated: bool = False
    mac_changed: bool = False
    monitor_mode_enabled: bool = False
    associated: bool = False
    dhcp_started: bool = False
    dhclient_pid_file: Optional[Path] = None
    dhclient_lease_file: Optional[Path] = None
    dhclient_conf_file: Optional[Path] = None
    wpa_conf_file: Optional[Path] = None
    tracked_processes: list[subprocess.Popen[Any]] = field(default_factory=list)


def is_valid_mac(mac: str) -> bool:
    """Prüft, ob eine Zeichenkette eine gültige MAC-Adresse (XX:XX:XX:XX:XX:XX) ist."""
    return bool(mac and MAC_REGEX.match(mac.strip()))


def generate_laa_mac(exclude_mac: Optional[str] = None) -> str:
    """Erzeugt eine zufällige, lokal verwaltete Unicast-MAC-Adresse (LAA)."""
    excluded = (exclude_mac or "").lower()
    for _ in range(32):
        first_octet = (secrets.randbits(8) | 0x02) & 0xFE
        rest = [secrets.randbits(8) for _ in range(5)]
        candidate = ":".join(f"{b:02x}" for b in [first_octet, *rest])
        if candidate not in (excluded, "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return candidate
    raise InterfaceError("Konnte keine gültige LAA-MAC-Adresse generieren.")


def run_command(
    cmd: list[str],
    timeout: int = 30,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Führt ein Systemkommando sicher ohne Shell aus und protokolliert das Ergebnis."""
    logger.debug("Ausführung: %s (timeout=%ss)", " ".join(cmd), timeout)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True, encoding="utf-8", errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        logger.error("Timeout nach %ss bei Kommando: %s", timeout, " ".join(cmd))
        raise CommandTimeoutError(
            f"Timeout nach {timeout}s bei Kommando: {' '.join(cmd)}"
        ) from exc
    except FileNotFoundError as exc:
        raise InterfaceError(f"Kommando nicht gefunden: {cmd[0]}") from exc

    if check and proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout).strip()
        logger.error(
            "Kommando fehlgeschlagen (rc=%s): %s | %s",
            proc.returncode,
            " ".join(cmd),
            err_msg,
        )
        raise InterfaceError(
            f"Kommando {' '.join(cmd)} fehlgeschlagen (rc={proc.returncode}): {err_msg}"
        )
    return proc


def terminate_process(proc: Optional[subprocess.Popen[Any]], name: str = "process") -> None:
    """Beendet einen Subprozess sauber (SIGINT -> SIGTERM -> SIGKILL)."""
    if proc is None:
        return
    if proc.poll() is not None:
        return

    for sig, wait_sec in ((signal.SIGINT, 3.0), (signal.SIGTERM, 3.0), (signal.SIGKILL, 2.0)):
        if proc.poll() is not None:
            return
        try:
            logger.debug("Sende %s an %s (PID %s)", sig.name, name, proc.pid)
            proc.send_signal(sig)
            proc.wait(timeout=wait_sec)
            return
        except subprocess.TimeoutExpired:
            continue
        except ProcessLookupError:
            return
        except Exception as exc:  # noqa: BLE001
            logger.warning("Fehler beim Beenden von %s (PID %s): %s", name, proc.pid, exc)


def parse_iw_scan(raw_output: str) -> list[dict[str, Any]]:
    """Parst die Ausgabe von `iw dev <iface> scan` in strukturierte BSS-Einträge."""
    networks: list[dict[str, Any]] = []
    current: Optional[dict[str, Any]] = None

    bss_re = re.compile(r"^BSS\s+([0-9a-fA-F:]{17})\(")
    for line in raw_output.splitlines():
        m_bss = bss_re.match(line)
        if m_bss:
            if current is not None:
                networks.append(current)
            current = {
                "bssid": m_bss.group(1).lower(),
                "ssid": "",
                "freq_mhz": None,
                "signal_dbm": None,
                "capabilities": "",
                "has_privacy": False,
                "has_rsn_or_wpa": False,
            }
            continue

        if current is None:
            continue

        stripped = line.strip()
        if stripped.startswith("SSID:"):
            current["ssid"] = stripped[5:].strip()
        elif stripped.startswith("freq:"):
            val = stripped[5:].strip()
            try:
                current["freq_mhz"] = int(float(val))
            except ValueError:
                pass
        elif stripped.startswith("signal:"):
            m_sig = re.search(r"(-?\d+(?:\.\d+)?)\s*dBm", stripped)
            if m_sig:
                current["signal_dbm"] = float(m_sig.group(1))
        elif stripped.startswith("capability:"):
            current["capabilities"] = stripped[11:].strip()
            if "Privacy" in stripped:
                current["has_privacy"] = True
        elif stripped.startswith(("RSN:", "WPA:")):
            current["has_rsn_or_wpa"] = True

    if current is not None:
        networks.append(current)
    return networks


def parse_dhclient_lease(lease_path: Path) -> dict[str, Any]:
    """Extrahiert relevante Felder (inkl. dekodierter Option 82) aus einer isc-dhclient-Lease-Datei."""
    result: dict[str, Any] = {
        "assigned_ip": None,
        "ip_class": None,
        "subnet_mask": None,
        "cidr_prefix": None,
        "subnet_cidr": None,
        "gateways": [],
        "dns_servers": [],
        "domain_name": None,
        "domain_search": [],
        "dhcp_server_id": None,
        "lease_time_sec": None,
        "raw_options": {},
        "decoded_lease_options": {},
    }
    if not lease_path.exists():
        return result

    text = lease_path.read_text(encoding="utf-8", errors="replace")
    lease_blocks = re.findall(r"lease\s*\{(.*?)\}", text, flags=re.DOTALL)
    if not lease_blocks:
        return result

    block = lease_blocks[-1]

    m_ip = re.search(r"fixed-address\s+([0-9.]+)\s*;", block)
    if m_ip:
        result["assigned_ip"] = m_ip.group(1)
        result["ip_class"] = classify_ipv4(result["assigned_ip"])

    for opt_match in re.finditer(r"option\s+([a-zA-Z0-9._-]+)\s+([^;]+);", block):
        opt_name = opt_match.group(1).strip()
        opt_val = opt_match.group(2).strip().strip('"')
        result["raw_options"][opt_name] = opt_val

        if opt_name == "subnet-mask":
            result["subnet_mask"] = opt_val
        elif opt_name == "routers":
            result["gateways"] = [x.strip() for x in opt_val.split(",") if x.strip()]
        elif opt_name == "domain-name-servers":
            result["dns_servers"] = [x.strip() for x in opt_val.split(",") if x.strip()]
        elif opt_name == "domain-name":
            result["domain_name"] = opt_val.strip(".")
        elif opt_name == "domain-search":
            domains = [
                d.strip().strip('"').strip(".")
                for d in re.split(r"[,\s]+", opt_val)
                if d.strip().strip('"').strip(".")
            ]
            result["domain_search"] = domains
        elif opt_name == "dhcp-server-identifier":
            result["dhcp_server_id"] = opt_val
        elif opt_name == "dhcp-lease-time":
            try:
                result["lease_time_sec"] = int(opt_val)
            except ValueError:
                result["lease_time_sec"] = opt_val
        elif opt_name == "relay-agent-information":
            raw_bytes = hex_to_bytes_safe(opt_val)
            if raw_bytes:
                result["decoded_lease_options"]["relay-agent-information"] = decode_dhcp_vendor_or_private(
                    82, raw_bytes
                )
        elif opt_name == "vendor-encapsulated-options":
            raw_bytes = hex_to_bytes_safe(opt_val)
            if raw_bytes:
                result["decoded_lease_options"]["vendor-encapsulated-options"] = decode_dhcp_vendor_or_private(
                    43, raw_bytes
                )

    if result["assigned_ip"] and result["subnet_mask"]:
        try:
            iface_net = ipaddress.IPv4Interface(f"{result['assigned_ip']}/{result['subnet_mask']}")
            result["cidr_prefix"] = iface_net.network.prefixlen
            result["subnet_cidr"] = str(iface_net.network)
        except ValueError:
            pass

    return result


def _format_scapy_dhcp_option(code: int, raw_val: Any) -> tuple[str, Optional[dict[str, Any]]]:
    """Formatiert einen Scapy-DHCP-Optionswert und liefert bei TLV/Hex-Optionen strukturierte Dekodierung."""
    decoded_extra: Optional[dict[str, Any]] = None

    if code == 53 and isinstance(raw_val, int):
        return DHCP_MSG_TYPE_NAMES.get(raw_val, str(raw_val)), None

    if isinstance(raw_val, bytes):
        if code in (43, 82, 121) or (224 <= code <= 254):
            decoded_extra = decode_dhcp_vendor_or_private(code, raw_val)
            return str(decoded_extra["decoded_summary"]), decoded_extra
        ascii_str = try_decode_ascii(raw_val)
        if ascii_str is not None:
            return ascii_str, None
        return raw_val.hex(":"), None

    if isinstance(raw_val, (list, tuple)):
        if code == 121:
            if all(isinstance(x, int) for x in raw_val):
                decoded_extra = decode_dhcp_vendor_or_private(121, bytes(raw_val))
                return str(decoded_extra["decoded_summary"]), decoded_extra
            # Scapy liefert ClasslessFieldListField bereits als ["10.99.0.0/16:100.87.255.254"]
            routes = [str(x).replace(":", " via ", 1) for x in raw_val]
            return ", ".join(routes), {"routes": routes, "decoded_summary": ", ".join(routes)}
        return ", ".join(str(x) for x in raw_val), None

    return str(raw_val), None


def _parse_dhcp_pcap_scapy(pcap_path: Path) -> Optional[dict[str, Any]]:
    """Primärer DHCP-PCAP-Parser auf Basis von Scapy (erfasst zuverlässig alle Optionen inkl. 82/114/224-254)."""
    try:
        from scapy.all import BOOTP, DHCP, DHCPOptions, rdpcap  # type: ignore[import-untyped]
    except Exception:  # noqa: BLE001
        return None

    # Dynamische Reverse-Map aus Scapy DHCPOptions + statische Aliase
    dynamic_codes = dict(SCAPY_DHCP_OPT_CODES)
    for opt_code, opt_spec in DHCPOptions.items():
        if not isinstance(opt_code, int):
            continue
        if isinstance(opt_spec, str):
            dynamic_codes.setdefault(opt_spec, opt_code)
        elif hasattr(opt_spec, "name"):
            dynamic_codes.setdefault(str(opt_spec.name), opt_code)

    try:
        packets = rdpcap(str(pcap_path))
    except Exception as exc:  # noqa: BLE001
        logger.debug("Scapy konnte %s nicht lesen, nutze tshark-Fallback: %s", pcap_path, exc)
        return None

    dhcp_packets = [p for p in packets if p.haslayer(DHCP) and p.haslayer(BOOTP)]
    if not dhcp_packets:
        return None

    collected: dict[int, list[dict[str, Any]]] = {}
    msg_types: list[str] = []

    for pkt in dhcp_packets:
        bootp_op = int(pkt[BOOTP].op)  # 1=Request (Client), 2=Reply (Server: OFFER/ACK/NAK)
        pkt_options: dict[int, dict[str, Any]] = {}

        for opt in pkt[DHCP].options:
            if opt in ("end", "pad") or not isinstance(opt, tuple) or len(opt) < 2:
                continue
            key, val = opt[0], opt[1] if len(opt) == 2 else list(opt[1:])
            if isinstance(key, int):
                code = key
                raw_title = INTERESTING_DHCP_OPTIONS.get(code, f"Option {code}")
            else:
                key_str = str(key)
                code = dynamic_codes.get(key_str, dynamic_codes.get(key_str.replace("-", "_"), -1))
                if code == -1:
                    m_num = re.search(r"(\d+)", key_str)
                    if m_num:
                        code = int(m_num.group(1))
                    else:
                        continue
                raw_title = key_str

            if code in (0, 255):
                continue

            rendered, decoded_extra = _format_scapy_dhcp_option(code, val)
            if code == 53:
                msg_types.append(rendered)

            entry: dict[str, Any] = {
                "code": code,
                "name": INTERESTING_DHCP_OPTIONS.get(code, raw_title or f"Option {code}"),
                "raw_title": raw_title,
                "value": rendered,
                "is_private_range": 224 <= code <= 254,
                "is_highlighted": (code in INTERESTING_DHCP_OPTIONS) or (224 <= code <= 254),
            }
            if decoded_extra:
                entry["decoded"] = decoded_extra
            pkt_options[code] = entry

        # Server-Antworten (OFFER/ACK, op==2) priorisieren
        if bootp_op == 2 or not collected:
            for code, entry in pkt_options.items():
                collected.setdefault(code, [])
                if entry not in collected[code]:
                    collected[code].append(entry)

    return _finalize_dhcp_pcap_summary(pcap_path, len(dhcp_packets), msg_types, collected, parser_used="scapy")


def _json_pairs_preserve_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON object_pairs_hook, das doppelte Keys in TShark 4.x JSON als Listen erhält."""
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            if not isinstance(out[k], list):
                out[k] = [out[k]]
            out[k].append(v)
        else:
            out[k] = v
    return out


def _flatten_simple_values(obj: Any) -> str:
    """Flacht verschachtelte TShark-Option-Subtrees kompakt zu einer lesbaren Zeichenkette ab."""
    if isinstance(obj, (str, int, float)):
        return str(obj)
    if isinstance(obj, list):
        vals = [_flatten_simple_values(x) for x in obj]
        return ", ".join(v for v in vals if v)
    if not isinstance(obj, dict):
        return ""
    parts: list[str] = []
    for k, v in obj.items():
        if k in ("dhcp.option.length", "dhcp.option.type"):
            continue
        if isinstance(v, (str, int, float)):
            parts.append(f"{k}={v}")
        elif isinstance(v, list):
            items = [str(x) for x in v if isinstance(x, (str, int, float))]
            if items:
                parts.append(f"{k}=[{', '.join(items)}]")
        elif isinstance(v, dict):
            sub = _flatten_simple_values(v)
            if sub:
                parts.append(sub)
    return "; ".join(parts)


def _extract_tshark4_dhcp_options(dhcp_layer: dict[str, Any], collected: dict[int, list[dict[str, Any]]]) -> None:
    """Extrahiert DHCP-Optionen aus TShark 4.x JSON (inkl. doppelter `dhcp.option.type`-Keys)."""
    types_raw = dhcp_layer.get("dhcp.option.type")
    trees_raw = dhcp_layer.get("dhcp.option.type_tree")
    types_list = types_raw if isinstance(types_raw, list) else ([types_raw] if types_raw is not None else [])
    trees_list = trees_raw if isinstance(trees_raw, list) else ([trees_raw] if trees_raw is not None else [])

    for idx, code_str in enumerate(types_list):
        try:
            code = int(str(code_str))
        except ValueError:
            continue
        if code in (0, 255):
            continue
        tree = trees_list[idx] if idx < len(trees_list) else {}
        val_str = _flatten_simple_values(tree)
        if code == 53 and isinstance(tree, dict) and "dhcp.option.dhcp" in tree:
            try:
                mcode = int(str(tree["dhcp.option.dhcp"]))
                val_str = DHCP_MSG_TYPE_NAMES.get(mcode, val_str)
            except ValueError:
                pass
        entry: dict[str, Any] = {
            "code": code,
            "name": INTERESTING_DHCP_OPTIONS.get(code, f"Option {code}"),
            "raw_title": f"Option {code}",
            "value": val_str or "(ohne dekodierten Wert)",
            "is_private_range": 224 <= code <= 254,
            "is_highlighted": (code in INTERESTING_DHCP_OPTIONS) or (224 <= code <= 254),
        }
        # Bei Hex-Payloads (z. B. Option 82, 43, 224-254) automatische TLV-/ASCII-Dekodierung versuchen
        if isinstance(tree, dict):
            for sub_v in tree.values():
                if isinstance(sub_v, str) and ":" in sub_v:
                    raw_b = hex_to_bytes_safe(sub_v)
                    if raw_b and (code in (43, 82, 121) or 224 <= code <= 254):
                        dec = decode_dhcp_vendor_or_private(code, raw_b)
                        entry["decoded"] = dec
                        entry["value"] = str(dec["decoded_summary"])
                        break
        collected.setdefault(code, []).append(entry)


def _finalize_dhcp_pcap_summary(
    pcap_path: Path,
    packet_count: int,
    msg_types: list[str],
    collected: dict[int, list[dict[str, Any]]],
    parser_used: str,
) -> dict[str, Any]:
    options_list: list[dict[str, Any]] = []
    captive_uri: Optional[str] = None

    for code in sorted(collected.keys()):
        entry = collected[code][-1]
        options_list.append(entry)
        if code == 114:
            m_uri = re.search(r"(https?://[^\s;\"']+)", str(entry.get("value", "")))
            if m_uri:
                captive_uri = m_uri.group(1)

    highlight_codes = {1, 3, 6, 15, 43, 66, 67, 82, 114, 119, 121}
    return {
        "pcap_path": str(pcap_path),
        "parser_used": parser_used,
        "packet_count": packet_count,
        "message_types": msg_types,
        "options": options_list,
        "highlighted_options": [
            opt for opt in options_list if opt["code"] in highlight_codes or opt["is_private_range"]
        ],
        "captive_portal_uri_opt114": captive_uri,
        "private_options_224_254": [opt for opt in options_list if opt["is_private_range"]],
    }


def parse_dhcp_pcap(pcap_path: Path, timeout: int = 20) -> dict[str, Any]:
    """Analysiert einen DHCP-Handshake-Mitschnitt (Scapy primär, TShark 4.x pairs-hook Fallback)."""
    empty: dict[str, Any] = {
        "pcap_path": str(pcap_path),
        "parser_used": "none",
        "packet_count": 0,
        "message_types": [],
        "options": [],
        "highlighted_options": [],
        "captive_portal_uri_opt114": None,
        "private_options_224_254": [],
    }
    if not pcap_path.exists() or pcap_path.stat().st_size == 0:
        return empty

    # 1. Primär: Scapy (exaktes Byte-Parsing für alle Standard- & Private-Optionen)
    scapy_res = _parse_dhcp_pcap_scapy(pcap_path)
    if scapy_res is not None and scapy_res.get("options"):
        return scapy_res

    # 2. Fallback: TShark -T json mit Duplicate-Key-Erhaltung (TShark 4.x fix)
    if not shutil.which("tshark"):
        return scapy_res or empty

    proc = run_command(
        ["tshark", "-r", str(pcap_path), "-Y", "dhcp", "-T", "json"],
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return scapy_res or empty

    try:
        packets = json.loads(proc.stdout, object_pairs_hook=_json_pairs_preserve_dups)
    except json.JSONDecodeError as exc:
        logger.warning("Ungültiges JSON von tshark bei DHCP-Analyse: %s", exc)
        return scapy_res or empty

    collected: dict[int, list[dict[str, Any]]] = {}
    msg_types: list[str] = []

    for pkt in packets:
        layers = pkt.get("_source", {}).get("layers", {})
        dhcp_layer = layers.get("dhcp")
        if not isinstance(dhcp_layer, dict):
            continue

        pkt_opts: dict[int, list[dict[str, Any]]] = {}
        _extract_tshark4_dhcp_options(dhcp_layer, pkt_opts)

        if 53 in pkt_opts:
            msg_types.append(str(pkt_opts[53][0].get("value", "")))

        bootp_type = str(dhcp_layer.get("dhcp.type", ""))
        if bootp_type == "2" or not collected:
            for code, entries in pkt_opts.items():
                collected.setdefault(code, [])
                for entry in entries:
                    if entry not in collected[code]:
                        collected[code].append(entry)

    return _finalize_dhcp_pcap_summary(pcap_path, len(packets), msg_types, collected, parser_used="tshark-json")


def _read_existing_interface_network_info(interface: str, run_dir: Path, timeout: int = 15) -> dict[str, Any]:
    """Liest bestehende IPv4-/Gateway-/DNS-Konfiguration eines aktiven Interfaces (Modus `iface`)."""
    ip_addr_proc = run_command(["ip", "-4", "addr", "show", "dev", interface], timeout=timeout, check=False)
    ip_route_proc = run_command(["ip", "-4", "route", "show", "dev", interface], timeout=timeout, check=False)
    all_route_proc = run_command(["ip", "-4", "route", "show"], timeout=timeout, check=False)

    (run_dir / "ip_addr_route.txt").write_text(
        f"=== ip -4 addr show dev {interface} ===\n{ip_addr_proc.stdout}\n"
        f"=== ip -4 route show dev {interface} ===\n{ip_route_proc.stdout}\n",
        encoding="utf-8",
    )

    assigned_ip: Optional[str] = None
    cidr_prefix: Optional[int] = None
    subnet_mask: Optional[str] = None
    subnet_cidr: Optional[str] = None

    m_ip = re.search(r"inet\s+([0-9.]+)/(\d+)", ip_addr_proc.stdout)
    if m_ip:
        assigned_ip = m_ip.group(1)
        cidr_prefix = int(m_ip.group(2))
        net = ipaddress.IPv4Interface(f"{assigned_ip}/{cidr_prefix}")
        subnet_mask = str(net.netmask)
        subnet_cidr = str(net.network)

    gateways: list[str] = []
    for line in (ip_route_proc.stdout + "\n" + all_route_proc.stdout).splitlines():
        if f"dev {interface}" not in line and "default via" not in line:
            continue
        m_gw = re.search(r"default\s+via\s+([0-9.]+)", line)
        if m_gw and (f"dev {interface}" in line or not gateways):
            gw = m_gw.group(1)
            if gw not in gateways:
                gateways.append(gw)

    dns_servers: list[str] = []
    search_domains: list[str] = []

    # 1. resolvectl (systemd-resolved) pro Interface abfragen, falls vorhanden
    if shutil.which("resolvectl"):
        r_proc = run_command(["resolvectl", "dns", interface], timeout=8, check=False)
        if r_proc.returncode == 0:
            for m_dns in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", r_proc.stdout):
                ip_s = m_dns.group(1)
                if ip_s not in dns_servers:
                    dns_servers.append(ip_s)
        d_proc = run_command(["resolvectl", "domain", interface], timeout=8, check=False)
        if d_proc.returncode == 0 and ":" in d_proc.stdout:
            dom_part = d_proc.stdout.split(":", 1)[1].strip()
            for tok in dom_part.split():
                clean_dom = tok.lstrip("~").strip(".")
                if clean_dom and clean_dom not in search_domains:
                    search_domains.append(clean_dom)

    # 2. Fallback: /etc/resolv.conf
    if not dns_servers:
        resolv_path = Path("/etc/resolv.conf")
        if resolv_path.is_file():
            for line in resolv_path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if s.startswith("nameserver"):
                    parts = s.split()
                    if len(parts) >= 2 and parts[1] not in dns_servers:
                        dns_servers.append(parts[1])
                elif s.startswith(("search", "domain")):
                    for d in s.split()[1:]:
                        cd = d.strip(".")
                        if cd and cd not in search_domains:
                            search_domains.append(cd)

    return {
        "assigned_ip": assigned_ip,
        "ip_class": classify_ipv4(assigned_ip) if assigned_ip else None,
        "subnet_mask": subnet_mask,
        "cidr_prefix": cidr_prefix,
        "subnet_cidr": subnet_cidr,
        "gateways": gateways,
        "dns_servers": dns_servers,
        "domain_name": search_domains[0] if search_domains else None,
        "domain_search": search_domains,
        "dhcp_server_id": None,
        "lease_time_sec": None,
        "raw_options": {},
        "pcap_analysis": {
            "packet_count": 0,
            "message_types": [],
            "options": [],
            "highlighted_options": [],
            "captive_portal_uri_opt114": None,
            "private_options_224_254": [],
        },
        "source": "existing-interface",
    }


class InterfaceManager:
    """Verwaltet Schnittstellen-Isolation, LAA-MAC-Wechsel, Assoziation (wifi-open/wifi-psk/iface), DHCP & Rollback."""

    def __init__(self, interface: str, mode: str = "wifi-open", command_timeout: int = 30) -> None:
        self.interface = interface
        self.mode = mode
        self.command_timeout = command_timeout
        self.snapshot = InterfaceSnapshot(interface=interface, mode=mode)
        self._wpa_proc: Optional[subprocess.Popen[Any]] = None
        self._dhcp_capture_proc: Optional[subprocess.Popen[Any]] = None

    def _read_sys_mac(self) -> str:
        mac_path = Path(f"/sys/class/net/{self.interface}/address")
        if not mac_path.exists():
            raise InterfaceError(f"Interface '{self.interface}' existiert nicht unter /sys/class/net/.")
        mac = mac_path.read_text(encoding="utf-8").strip().lower()
        if is_valid_mac(mac):
            return mac
        # Layer-3-Tunnel (tun0 / wg0) haben keine 6-Byte-Ethernet-MAC
        return "00:00:00:00:00:00"

    def _is_link_up(self) -> bool:
        proc = run_command(["ip", "-o", "link", "show", "dev", self.interface], timeout=self.command_timeout, check=True)
        m_flags = re.search(r"<([^>]+)>", proc.stdout)
        if not m_flags:
            return False
        flags = set(m_flags.group(1).split(","))
        return "UP" in flags

    def _detect_network_manager_state(self) -> tuple[bool, bool, str]:
        if not shutil.which("nmcli"):
            return False, False, "nmcli-not-installed"

        nm_active = False
        if shutil.which("systemctl"):
            res = run_command(["systemctl", "is-active", "NetworkManager"], timeout=10, check=False)
            nm_active = res.returncode == 0 and res.stdout.strip() == "active"
        else:
            res = run_command(["nmcli", "-t", "-f", "RUNNING", "general"], timeout=10, check=False)
            nm_active = res.returncode == 0 and "running" in res.stdout.lower()

        if not nm_active:
            return False, False, "inactive"

        res = run_command(
            ["nmcli", "-g", "GENERAL.NM-MANAGED,GENERAL.STATE", "device", "show", self.interface],
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            return True, False, "unknown"

        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        managed_str = lines[0].lower() if len(lines) >= 1 else ""
        state_str = lines[1] if len(lines) >= 2 else ""
        is_managed = managed_str in ("yes", "ja", "true", "1")
        return True, is_managed, state_str

    # ------------------------------------------------------------------
    # Phase 1: Schnittstellen-Prüfung / Isolation & MAC-Konfiguration
    # ------------------------------------------------------------------
    def phase1_isolate_and_configure(self) -> dict[str, Any]:
        """Führt Phase 1 je nach Modus aus (`iface` non-destruktiv, `wifi-*` mit Isolation & LAA-MAC)."""
        logger.info("=== Phase 1: Schnittstellen-Vorbereitung (%s, Modus=%s) ===", self.interface, self.mode)

        if os.geteuid() != 0:
            raise PermissionError(
                "Root-Rechte erforderlich (sudo), um Paketmitschnitte und Schnittstellenoperationen auszuführen."
            )

        sys_iface = Path(f"/sys/class/net/{self.interface}")
        if not sys_iface.exists():
            raise InterfaceError(f"Interface '{self.interface}' wurde auf diesem System nicht gefunden.")

        self.snapshot.original_mac = self._read_sys_mac()
        self.snapshot.was_up = self._is_link_up()

        # Modus `iface` (eth0, tun0, wg0, VLAN): Bestehende Verbindung unverändert nutzen!
        if self.mode == "iface":
            if not self.snapshot.was_up:
                raise InterfaceError(f"Interface '{self.interface}' ist DOWN – im Modus 'iface' muss der Link aktiv sein.")
            self.snapshot.laa_mac = self.snapshot.original_mac
            logger.info(
                "Modus 'iface': Interface '%s' wird unverändert verwendet (MAC=%s).",
                self.interface,
                self.snapshot.original_mac,
            )
            return {
                "interface": self.interface,
                "mode": self.mode,
                "original_mac": self.snapshot.original_mac,
                "laa_mac": self.snapshot.original_mac,
                "was_up": self.snapshot.was_up,
                "nm_active": False,
                "nm_managed_before": False,
                "nm_state_before": "unmodified-iface-mode",
            }

        # Modus `wifi-monitor`: Rein passiver 802.11-Monitor-Mode (keine Paketinjektion, garantierter Managed-Rollback)
        if self.mode == "wifi-monitor":
            if not (sys_iface / "wireless").exists():
                raise InterfaceError(f"Interface '{self.interface}' ist kein WLAN-Interface für Monitor-Mode.")
            nm_active, nm_managed, nm_state = self._detect_network_manager_state()
            self.snapshot.nm_active = nm_active
            self.snapshot.nm_managed_before = nm_managed
            self.snapshot.nm_state_before = nm_state
            if nm_active and nm_managed:
                run_command(["nmcli", "device", "disconnect", self.interface], timeout=15, check=False)
                run_command(["nmcli", "device", "set", self.interface, "managed", "no"], timeout=15, check=True)
                self.snapshot.isolated = True
                time.sleep(0.5)

            run_command(["iw", "dev", self.interface, "disconnect"], timeout=10, check=False)
            run_command(["ip", "link", "set", "dev", self.interface, "down"], timeout=10, check=True)
            run_command(["iw", "dev", self.interface, "set", "type", "monitor"], timeout=10, check=True)
            self.snapshot.monitor_mode_enabled = True
            run_command(["ip", "link", "set", "dev", self.interface, "up"], timeout=10, check=True)
            self.snapshot.laa_mac = self.snapshot.original_mac
            logger.info("Modus 'wifi-monitor': Interface '%s' im rein passiven 802.11-Monitor-Mode aktiv.", self.interface)
            return {
                "interface": self.interface,
                "mode": self.mode,
                "original_mac": self.snapshot.original_mac,
                "laa_mac": self.snapshot.original_mac,
                "was_up": self.snapshot.was_up,
                "nm_active": nm_active,
                "nm_managed_before": nm_managed,
                "nm_state_before": nm_state,
            }

        # WLAN-Modi (`wifi-open`, `wifi-psk`): nl80211-Prüfung, NM-Isolation, LAA-MAC
        if not (sys_iface / "wireless").exists():
            iw_check = run_command(["iw", "dev", self.interface, "info"], timeout=10, check=False)
            if iw_check.returncode != 0:
                raise InterfaceError(
                    f"Interface '{self.interface}' scheint kein unterstütztes WLAN-Interface (nl80211) zu sein."
                )

        if not is_valid_mac(self.snapshot.original_mac) or self.snapshot.original_mac == "00:00:00:00:00:00":
            raise InterfaceError(f"Ungültige MAC-Adresse für '{self.interface}': {self.snapshot.original_mac}")

        nm_active, nm_managed, nm_state = self._detect_network_manager_state()
        self.snapshot.nm_active = nm_active
        self.snapshot.nm_managed_before = nm_managed
        self.snapshot.nm_state_before = nm_state

        if nm_active and nm_managed:
            logger.info("Trenne Interface '%s' sauber von NetworkManager.", self.interface)
            run_command(["nmcli", "device", "disconnect", self.interface], timeout=15, check=False)
            run_command(["nmcli", "device", "set", self.interface, "managed", "no"], timeout=15, check=True)
            self.snapshot.isolated = True
            time.sleep(0.6)

        run_command(["iw", "dev", self.interface, "disconnect"], timeout=10, check=False)
        run_command(["ip", "addr", "flush", "dev", self.interface], timeout=10, check=False)

        laa_mac = generate_laa_mac(exclude_mac=self.snapshot.original_mac)
        logger.info("Setze Interface '%s' DOWN und weise LAA-MAC %s zu.", self.interface, laa_mac)
        run_command(["ip", "link", "set", "dev", self.interface, "down"], timeout=10, check=True)
        run_command(
            ["ip", "link", "set", "dev", self.interface, "address", laa_mac],
            timeout=10,
            check=True,
        )
        self.snapshot.mac_changed = True
        run_command(["ip", "link", "set", "dev", self.interface, "up"], timeout=10, check=True)

        time.sleep(0.5)
        actual_mac = self._read_sys_mac()
        if actual_mac.lower() != laa_mac.lower():
            raise InterfaceError(
                f"LAA-MAC-Verifikation fehlgeschlagen: erwartet {laa_mac}, gelesen {actual_mac}."
            )
        self.snapshot.laa_mac = actual_mac
        return {
            "interface": self.interface,
            "mode": self.mode,
            "original_mac": self.snapshot.original_mac,
            "laa_mac": self.snapshot.laa_mac,
            "was_up": self.snapshot.was_up,
            "nm_active": self.snapshot.nm_active,
            "nm_managed_before": self.snapshot.nm_managed_before,
            "nm_state_before": self.snapshot.nm_state_before,
        }

    # ------------------------------------------------------------------
    # Phase 2: Assoziation & DHCP-Analyse (oder bestehende Interface-Konfig)
    # ------------------------------------------------------------------
    def _scan_for_target(
        self,
        target_ssid: str,
        target_bssid: str,
        run_dir: Path,
        scan_timeout: int,
        allow_encrypted: bool = False,
    ) -> dict[str, Any]:
        logger.info(
            "Starte Scope-Lock-Scan auf '%s' für SSID='%s', BSSID='%s'.",
            self.interface,
            target_ssid,
            target_bssid,
        )
        deadline = time.monotonic() + scan_timeout
        scan_stdout = ""
        last_err = ""

        while time.monotonic() < deadline:
            remaining = max(3, int(deadline - time.monotonic()))
            proc = run_command(["iw", "dev", self.interface, "scan"], timeout=remaining, check=False)
            if proc.returncode == 0:
                scan_stdout = proc.stdout
                break
            last_err = (proc.stderr or proc.stdout).strip()
            if "busy" in last_err.lower() or proc.returncode in (240, 16):
                time.sleep(1.5)
                continue
            raise InterfaceError(f"WLAN-Scan fehlgeschlagen (rc={proc.returncode}): {last_err}")
        else:
            raise CommandTimeoutError(f"WLAN-Scan-Timeout nach {scan_timeout}s: {last_err}")

        (run_dir / "iw_scan.txt").write_text(scan_stdout, encoding="utf-8")
        networks = parse_iw_scan(scan_stdout)

        target_bssid_norm = target_bssid.strip().lower()
        exact_match = None
        bssid_mismatch_ssid = None
        ssid_other_bssids: list[str] = []

        for ap in networks:
            if ap["bssid"] == target_bssid_norm and ap["ssid"] == target_ssid:
                exact_match = ap
                break
            if ap["bssid"] == target_bssid_norm and ap["ssid"] != target_ssid:
                bssid_mismatch_ssid = ap["ssid"]
            if ap["ssid"] == target_ssid and ap["bssid"] != target_bssid_norm:
                ssid_other_bssids.append(ap["bssid"])

        if exact_match is None:
            if bssid_mismatch_ssid is not None:
                raise ScopeLockError(
                    f"Scope-Lock-Abbruch: Ziel-BSSID {target_bssid_norm} sendet abweichende SSID "
                    f"'{bssid_mismatch_ssid}' statt '{target_ssid}'."
                )
            if ssid_other_bssids:
                raise ScopeLockError(
                    f"Scope-Lock-Abbruch: SSID '{target_ssid}' nur unter abweichender BSSID "
                    f"{', '.join(ssid_other_bssids)} gefunden (erwartet: {target_bssid_norm})."
                )
            raise ScopeLockError(
                f"Scope-Lock-Abbruch: Ziel-AP (SSID='{target_ssid}', BSSID='{target_bssid_norm}') "
                f"ist nicht in Reichweite."
            )

        if not allow_encrypted and exact_match.get("has_rsn_or_wpa"):
            raise ScopeLockError(
                f"Scope-Lock-Abbruch: Ziel-AP {target_bssid_norm} ('{target_ssid}') erfordert "
                f"WPA/RSN-Verschlüsselung. Für geschützte CTF-APs bitte Modus 'wifi-psk' verwenden."
            )

        return exact_match

    def _verify_association(self, target_ssid: str, target_bssid: str) -> tuple[bool, str]:
        proc = run_command(["iw", "dev", self.interface, "link"], timeout=10, check=False)
        out = proc.stdout
        if "Not connected." in out:
            return False, out

        m_bssid = re.search(r"Connected to\s+([0-9a-fA-F:]{17})", out)
        m_ssid = re.search(r"^\s*SSID:\s*(.*)$", out, flags=re.MULTILINE)
        conn_bssid = m_bssid.group(1).lower() if m_bssid else ""
        conn_ssid = m_ssid.group(1).strip() if m_ssid else ""
        return (conn_bssid == target_bssid.lower() and conn_ssid == target_ssid), out

    def _associate_wifi(
        self,
        target_ssid: str,
        target_bssid: str,
        freq_mhz: Optional[int],
        run_dir: Path,
        associate_timeout: int,
        wifi_psk: Optional[str] = None,
    ) -> str:
        """Assoziiert das WLAN-Interface (offen via `iw`/`wpa_supplicant` oder WPA-PSK via `wpa_supplicant`)."""
        is_psk = self.mode == "wifi-psk"
        if not is_psk:
            iw_cmd = ["iw", "dev", self.interface, "connect", "-w", target_ssid]
            if freq_mhz:
                iw_cmd.append(str(freq_mhz))
            iw_cmd.append(target_bssid.lower())
            try:
                proc = run_command(iw_cmd, timeout=max(5, min(15, associate_timeout)), check=False)
                if proc.returncode == 0:
                    ok, link_out = self._verify_association(target_ssid, target_bssid)
                    if ok:
                        self.snapshot.associated = True
                        (run_dir / "iw_link.txt").write_text(link_out, encoding="utf-8")
                        return link_out
            except CommandTimeoutError:
                logger.warning("'iw connect' lief in Timeout – wechsle auf wpa_supplicant.")

        if not shutil.which("wpa_supplicant"):
            raise InterfaceError("'wpa_supplicant' ist nicht installiert (erforderlich für Assoziation).")

        wpa_conf = run_dir / "wpa_supplicant.conf"
        wpa_log = run_dir / "wpa_supplicant.log"
        escaped_ssid = target_ssid.replace("\\", "\\\\").replace('"', '\\"')

        if is_psk:
            psk_secret = (wifi_psk or os.environ.get("DLM_WIFI_PSK") or os.environ.get("KBO_WIFI_PSK") or "").strip()
            if not psk_secret:
                raise InterfaceError(
                    "Modus 'wifi-psk' erfordert einen PSK in config/target.yaml (target.wifi_psk) "
                    "oder in der Umgebungsvariable DLM_WIFI_PSK."
                )
            escaped_psk = psk_secret.replace("\\", "\\\\").replace('"', '\\"')
            net_auth = f'    key_mgmt=WPA-PSK SAE\n    psk="{escaped_psk}"\n'
        else:
            net_auth = "    key_mgmt=NONE\n"

        wpa_conf.write_text(
            "ctrl_interface=/run/wpa_supplicant_kbo\n"
            "ap_scan=1\n"
            "network={\n"
            f'    ssid="{escaped_ssid}"\n'
            f"    bssid={target_bssid.lower()}\n"
            f"{net_auth}"
            "    scan_ssid=1\n"
            "}\n",
            encoding="utf-8",
        )
        os.chmod(wpa_conf, 0o600)
        self.snapshot.wpa_conf_file = wpa_conf

        self._wpa_proc = subprocess.Popen(
            [
                "wpa_supplicant",
                "-i",
                self.interface,
                "-c",
                str(wpa_conf),
                "-D",
                "nl80211,wext",
                "-f",
                str(wpa_log),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.snapshot.tracked_processes.append(self._wpa_proc)

        deadline = time.monotonic() + associate_timeout
        while time.monotonic() < deadline:
            if self._wpa_proc.poll() is not None:
                raise InterfaceError(f"wpa_supplicant wurde unerwartet beendet (rc={self._wpa_proc.returncode}).")
            ok, link_out = self._verify_association(target_ssid, target_bssid)
            if ok:
                self.snapshot.associated = True
                (run_dir / "iw_link.txt").write_text(link_out, encoding="utf-8")
                return link_out
            time.sleep(0.5)

        raise CommandTimeoutError(
            f"Timeout ({associate_timeout}s) beim Herstellen der Assoziation zu {target_ssid} ({target_bssid})."
        )

    def _start_dhcp_capture(self, pcap_path: Path) -> None:
        if shutil.which("tshark"):
            cmd = [
                "tshark",
                "-i",
                self.interface,
                "-F",
                "pcapng",
                "-f",
                "udp port 67 or udp port 68",
                "-w",
                str(pcap_path),
            ]
        elif shutil.which("tcpdump"):
            cmd = [
                "tcpdump",
                "-i",
                self.interface,
                "-s",
                "0",
                "-w",
                str(pcap_path),
                "udp",
                "port",
                "67",
                "or",
                "udp",
                "port",
                "68",
            ]
        else:
            return

        self._dhcp_capture_proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.snapshot.tracked_processes.append(self._dhcp_capture_proc)
        time.sleep(0.8)

    def _acquire_dhcp_lease(self, run_dir: Path, dhcp_timeout: int) -> dict[str, Any]:
        if not shutil.which("dhclient"):
            raise InterfaceError("'dhclient' ist auf dem System nicht installiert.")

        dhcp_pcap = run_dir / "dhcp_handshake.pcapng"
        dhclient_conf = run_dir / "dhclient.conf"
        dhclient_lease = run_dir / "dhclient.lease"
        dhclient_pid = run_dir / "dhclient.pid"
        dhclient_log = run_dir / "dhclient.log"

        self.snapshot.dhclient_conf_file = dhclient_conf
        self.snapshot.dhclient_lease_file = dhclient_lease
        self.snapshot.dhclient_pid_file = dhclient_pid

        dhclient_conf.write_text(
            "option rfc3442-classless-static-routes code 121 = array of unsigned integer 8;\n"
            "option captive-portal code 114 = string;\n"
            'send host-name = "kbo-diag";\n'
            "request subnet-mask, broadcast-address, routers, domain-name-servers,\n"
            "        domain-name, vendor-encapsulated-options, tftp-server-name,\n"
            "        bootfile-name, captive-portal, domain-search,\n"
            "        rfc3442-classless-static-routes;\n"
            f"timeout {dhcp_timeout};\n",
            encoding="utf-8",
        )

        self._start_dhcp_capture(dhcp_pcap)
        self.snapshot.dhcp_started = True
        try:
            cmd = [
                "dhclient",
                "-4",
                "-1",
                "-v",
                "-cf",
                str(dhclient_conf),
                "-lf",
                str(dhclient_lease),
                "-pf",
                str(dhclient_pid),
                self.interface,
            ]
            proc = run_command(cmd, timeout=dhcp_timeout + 5, check=False)
            dhclient_log.write_text(
                f"--- STDOUT ---\n{proc.stdout}\n--- STDERR ---\n{proc.stderr}\n",
                encoding="utf-8",
            )
            if proc.returncode != 0:
                raise InterfaceError(
                    f"DHCP-Lease-Bezug fehlgeschlagen (rc={proc.returncode}): {proc.stderr.strip()}"
                )
        finally:
            time.sleep(0.6)
            terminate_process(self._dhcp_capture_proc, name="dhcp_capture")
            self._dhcp_capture_proc = None

        lease_data = parse_dhclient_lease(dhclient_lease)
        pcap_data = parse_dhcp_pcap(dhcp_pcap, timeout=self.command_timeout)

        # Fallback-Merge: Falls dhclient.lease Option 82 hat, die im PCAP nicht ankam, ergänzen
        pcap_codes = {opt["code"] for opt in pcap_data.get("options", [])}
        if 82 not in pcap_codes and "relay-agent-information" in lease_data.get("decoded_lease_options", {}):
            dec82 = lease_data["decoded_lease_options"]["relay-agent-information"]
            opt82_entry = {
                "code": 82,
                "name": INTERESTING_DHCP_OPTIONS[82],
                "raw_title": "relay-agent-information",
                "value": dec82["decoded_summary"],
                "decoded": dec82,
                "is_private_range": False,
                "is_highlighted": True,
            }
            pcap_data["options"].append(opt82_entry)
            pcap_data["highlighted_options"].append(opt82_entry)

        ip_addr_proc = run_command(["ip", "-4", "addr", "show", "dev", self.interface], timeout=10, check=False)
        ip_route_proc = run_command(["ip", "-4", "route", "show", "dev", self.interface], timeout=10, check=False)
        (run_dir / "ip_addr_route.txt").write_text(
            f"=== ip -4 addr show dev {self.interface} ===\n{ip_addr_proc.stdout}\n"
            f"=== ip -4 route show dev {self.interface} ===\n{ip_route_proc.stdout}\n",
            encoding="utf-8",
        )

        if not lease_data["assigned_ip"]:
            m_live_ip = re.search(r"inet\s+([0-9.]+)/(\d+)", ip_addr_proc.stdout)
            if m_live_ip:
                lease_data["assigned_ip"] = m_live_ip.group(1)
                lease_data["ip_class"] = classify_ipv4(lease_data["assigned_ip"])
                prefix_len = int(m_live_ip.group(2))
                net = ipaddress.IPv4Interface(f"{m_live_ip.group(1)}/{prefix_len}")
                lease_data["cidr_prefix"] = prefix_len
                lease_data["subnet_mask"] = str(net.netmask)
                lease_data["subnet_cidr"] = str(net.network)

        if not lease_data["assigned_ip"]:
            raise InterfaceError("Kein gültiger IPv4-Lease nach dhclient-Ausführung erhalten.")

        lease_data["pcap_analysis"] = pcap_data
        lease_data["dhcp_pcap_path"] = str(dhcp_pcap)
        lease_data["lease_file_path"] = str(dhclient_lease)
        lease_data["dhclient_log_path"] = str(dhclient_log)
        return lease_data

    def phase2_associate_and_dhcp(
        self,
        target_ssid: str,
        target_bssid: str,
        run_dir: Path,
        scan_timeout: int = 20,
        associate_timeout: int = 25,
        dhcp_timeout: int = 30,
        wifi_psk: Optional[str] = None,
    ) -> dict[str, Any]:
        """Führt Phase 2 aus: WLAN-Assoziation + DHCP oder Einlesen der bestehenden Interface-Konfig (`iface`)."""
        logger.info("=== Phase 2: Netzwerk-Anbindung & Adressanalyse (Modus=%s) ===", self.mode)
        if self.mode == "iface":
            net_info = _read_existing_interface_network_info(
                self.interface, run_dir=run_dir, timeout=self.command_timeout
            )
            return {
                "target_ap": {"ssid": f"iface:{self.interface}", "bssid": self.snapshot.original_mac},
                "iw_link_raw": "",
                "dhcp": net_info,
            }

        if self.mode == "wifi-monitor":
            return {
                "target_ap": {"ssid": "802.11-monitor-passive", "bssid": "–"},
                "iw_link_raw": "",
                "dhcp": {},
            }

        ap_info = self._scan_for_target(
            target_ssid=target_ssid,
            target_bssid=target_bssid,
            run_dir=run_dir,
            scan_timeout=scan_timeout,
            allow_encrypted=(self.mode == "wifi-psk"),
        )
        link_info = self._associate_wifi(
            target_ssid=target_ssid,
            target_bssid=target_bssid,
            freq_mhz=ap_info.get("freq_mhz"),
            run_dir=run_dir,
            associate_timeout=associate_timeout,
            wifi_psk=wifi_psk,
        )
        dhcp_info = self._acquire_dhcp_lease(run_dir=run_dir, dhcp_timeout=dhcp_timeout)
        return {
            "target_ap": ap_info,
            "iw_link_raw": link_info.strip(),
            "dhcp": dhcp_info,
        }

    # ------------------------------------------------------------------
    # Phase 5: Bereinigung & Rollback (garantiert über try...finally)
    # ------------------------------------------------------------------
    def phase5_rollback(
        self,
        extra_processes: Optional[list[subprocess.Popen[Any]]] = None,
    ) -> dict[str, Any]:
        logger.info("=== Phase 5: Bereinigung & Rollback (%s, Modus=%s) ===", self.interface, self.mode)
        actions: list[dict[str, Any]] = []
        errors: list[str] = []

        def _record(step: str, ok: bool, detail: str = "") -> None:
            actions.append({"step": step, "ok": ok, "detail": detail})
            if not ok:
                errors.append(f"{step}: {detail}")

        # 1. Laufende Capture- und Hilfsprozesse beenden
        all_procs: list[subprocess.Popen[Any]] = []
        if extra_processes:
            all_procs.extend(extra_processes)
        all_procs.extend(self.snapshot.tracked_processes)
        if self._dhcp_capture_proc is not None:
            all_procs.append(self._dhcp_capture_proc)
        if self._wpa_proc is not None:
            all_procs.append(self._wpa_proc)

        seen_pids: set[int] = set()
        terminated_count = 0
        for proc in all_procs:
            if proc is None or proc.pid in seen_pids:
                continue
            seen_pids.add(proc.pid)
            try:
                terminate_process(proc, name=f"pid-{proc.pid}")
                terminated_count += 1
            except Exception as exc:  # noqa: BLE001
                _record(f"terminate_pid_{proc.pid}", False, str(exc))
        _record("stop_child_processes", True, f"{terminated_count} Prozess(e) geprüft/beendet")

        if self.mode == "iface":
            _record("iface_mode_noop", True, f"Modus 'iface': Schnittstelle '{self.interface}' unverändert belassen")
            return {
                "success": len(errors) == 0,
                "restored_mac": self.snapshot.original_mac,
                "actions": actions,
                "errors": errors,
            }

        # 2. DHCP-Lease freigeben
        if self.snapshot.dhcp_started:
            try:
                release_cmd = ["dhclient", "-4", "-r"]
                if self.snapshot.dhclient_pid_file and self.snapshot.dhclient_pid_file.exists():
                    release_cmd += ["-pf", str(self.snapshot.dhclient_pid_file)]
                if self.snapshot.dhclient_lease_file and self.snapshot.dhclient_lease_file.exists():
                    release_cmd += ["-lf", str(self.snapshot.dhclient_lease_file)]
                release_cmd.append(self.interface)
                run_command(release_cmd, timeout=10, check=False)

                if self.snapshot.dhclient_pid_file and self.snapshot.dhclient_pid_file.exists():
                    pid_txt = self.snapshot.dhclient_pid_file.read_text(encoding="utf-8").strip()
                    if pid_txt.isdigit():
                        try:
                            os.kill(int(pid_txt), signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                _record("dhcp_release", True, "DHCP-Lease freigegeben")
            except Exception as exc:  # noqa: BLE001
                _record("dhcp_release", False, str(exc))

        # 3. WLAN trennen & IPs leeren
        try:
            run_command(["iw", "dev", self.interface, "disconnect"], timeout=10, check=False)
            run_command(["ip", "addr", "flush", "dev", self.interface], timeout=10, check=False)
            _record("wifi_disconnect_and_flush", True, "WLAN getrennt und IPs geleert")
        except Exception as exc:  # noqa: BLE001
            _record("wifi_disconnect_and_flush", False, str(exc))

        # 3b. Falls Monitor-Mode aktiviert war, sauber zurück auf Managed-Mode wechseln
        if self.snapshot.monitor_mode_enabled:
            try:
                run_command(["ip", "link", "set", "dev", self.interface, "down"], timeout=10, check=True)
                run_command(["iw", "dev", self.interface, "set", "type", "managed"], timeout=10, check=True)
                if self.snapshot.was_up:
                    run_command(["ip", "link", "set", "dev", self.interface, "up"], timeout=10, check=True)
                _record("restore_managed_mode", True, f"Interface '{self.interface}' zurück im Managed-Mode")
            except Exception as exc:  # noqa: BLE001
                _record("restore_managed_mode", False, str(exc))

        # 4. Ursprüngliche MAC wiederherstellen
        restored_mac = ""
        if self.snapshot.mac_changed and self.snapshot.original_mac:
            try:
                run_command(["ip", "link", "set", "dev", self.interface, "down"], timeout=10, check=True)
                run_command(
                    ["ip", "link", "set", "dev", self.interface, "address", self.snapshot.original_mac],
                    timeout=10,
                    check=True,
                )
                if self.snapshot.was_up:
                    run_command(["ip", "link", "set", "dev", self.interface, "up"], timeout=10, check=True)
                time.sleep(0.3)
                restored_mac = self._read_sys_mac()
                if restored_mac.lower() == self.snapshot.original_mac.lower():
                    _record("restore_mac", True, f"Original-MAC {restored_mac} wiederhergestellt")
                else:
                    _record(
                        "restore_mac",
                        False,
                        f"MAC-Abweichung nach Rollback: erwartet {self.snapshot.original_mac}, aktiv {restored_mac}",
                    )
            except Exception as exc:  # noqa: BLE001
                _record("restore_mac", False, str(exc))
        else:
            _record("restore_mac", True, "Keine MAC-Änderung erfolgt – kein Reset nötig")

        # 5. NetworkManager wiederherstellen
        if self.snapshot.nm_active and self.snapshot.nm_managed_before and self.snapshot.isolated:
            try:
                run_command(
                    ["nmcli", "device", "set", self.interface, "managed", "yes"],
                    timeout=15,
                    check=True,
                )
                _record("restore_network_manager", True, f"Interface '{self.interface}' wieder an NetworkManager übergeben")
            except Exception as exc:  # noqa: BLE001
                _record("restore_network_manager", False, str(exc))
        else:
            _record("restore_network_manager", True, "NetworkManager-Zustand unverändert")

        return {
            "success": len(errors) == 0,
            "restored_mac": restored_mac or self.snapshot.original_mac,
            "actions": actions,
            "errors": errors,
        }
