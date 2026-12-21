"""Gemeinsame Hilfsfunktionen für dlm-network v3 (IP-/CGNAT-Klassifizierung, TLV-/Hex-Decoder,
Dateirechte nach sudo-Lauf und Policy-Based Routing für Multi-Homing-Isolation).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_TIMEZONE = "Europe/Berlin"


def get_local_tz():
    """Gibt die konfigurierte Zeitzone (`DLM_TIMEZONE` / `TZ`, Standard: `Europe/Berlin`) zurück."""
    tz_name = (os.environ.get("DLM_TIMEZONE") or os.environ.get("TZ") or DEFAULT_TIMEZONE).strip()
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        try:
            return ZoneInfo(DEFAULT_TIMEZONE)
        except ZoneInfoNotFoundError:
            return datetime.now().astimezone().tzinfo or timezone.utc


def local_now() -> datetime:
    """Aktuelle Zeit in der projektspezifischen lokalen Zeitzone (`Europe/Berlin`)."""
    return datetime.now(get_local_tz())


def local_now_iso() -> str:
    """ISO-8601-Zeitstempel mit lokalem Offset (z. B. `2026-12-21T15:15:42+01:00`)."""
    return local_now().isoformat(timespec="seconds")


def local_stamp(fmt: str = "%Y%m%d_%H%M%S") -> str:
    """Kompakter lokaler Zeitstempel für Dateinamen, Run-IDs und Job-IDs."""
    return local_now().strftime(fmt)

logger = logging.getLogger("dlm_network.utils")

CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
TEST_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)


def classify_ipv4(ip_str: str) -> str:
    """Klassifiziert eine IPv4-Adresse für Netzwerk-/CTF-Reports (RFC 1918, CGNAT, Link-Local, etc.)."""
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ValueError:
        return "invalid"

    if addr.is_loopback:
        return "loopback"
    if addr.is_multicast:
        return "multicast"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_link_local:
        return "link-local"
    if addr in CGNAT_NETWORK:
        return "cgnat (RFC 6598)"
    if any(addr in net for net in RFC1918_NETWORKS):
        return "private (RFC 1918)"
    if any(addr in net for net in TEST_NETS):
        return "documentation (RFC 5737)"
    if addr.is_global:
        return "public"
    return "reserved"


def is_local_or_cgnat_ipv4(ip_str: str) -> bool:
    """True für RFC-1918-, CGNAT- (100.64.0.0/10) oder Link-Local-Adressen."""
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ValueError:
        return False
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
        return False
    return (
        addr in CGNAT_NETWORK
        or addr.is_link_local
        or any(addr in net for net in RFC1918_NETWORKS)
    )


def hex_to_bytes_safe(raw: str) -> Optional[bytes]:
    """Konvertiert Hex-Strings (mit `:` / `-` / Leerzeichen oder ohne Trenner) sicher in Bytes."""
    if not raw:
        return None
    cleaned = raw.strip()
    if ":" in cleaned:
        parts = cleaned.split(":")
        if all(1 <= len(p) <= 2 and re.fullmatch(r"[0-9a-fA-F]{1,2}", p) for p in parts):
            try:
                return bytes(int(p, 16) for p in parts)
            except ValueError:
                return None
    compact = re.sub(r"[\s:-]+", "", cleaned)
    if len(compact) >= 2 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        try:
            return bytes.fromhex(compact)
        except ValueError:
            return None
    return None


def try_decode_ascii(data: bytes, min_printable_ratio: float = 0.8) -> Optional[str]:
    """Gibt einen lesbaren ASCII-String zurück, wenn `data` überwiegend druckbare Zeichen enthält."""
    if not data:
        return None
    stripped = data.rstrip(b"\x00")
    if not stripped:
        return None
    printable = sum(1 for b in stripped if (32 <= b <= 126) or b in (9, 10, 13))
    if printable / len(stripped) >= min_printable_ratio:
        return stripped.decode("ascii", errors="replace")
    return None


def decode_dhcp_option_82(data: bytes) -> dict[str, Any]:
    """Dekodiert DHCP Option 82 (Relay Agent Information, RFC 3046) Sub-Optionen (TLV)."""
    subopt_names = {
        1: "Agent Circuit ID",
        2: "Agent Remote ID",
        5: "Link Selection",
        6: "Subscriber ID",
        9: "Vendor-Specific Information",
        11: "Server ID Override",
    }
    suboptions: list[dict[str, Any]] = []
    idx = 0
    n = len(data)
    while idx + 2 <= n:
        code = data[idx]
        length = data[idx + 1]
        idx += 2
        if idx + length > n:
            break
        val = data[idx : idx + length]
        idx += length
        ascii_val = try_decode_ascii(val)
        suboptions.append(
            {
                "suboption": code,
                "name": subopt_names.get(code, f"Sub-Option {code}"),
                "hex": val.hex(":"),
                "ascii": ascii_val,
            }
        )
    summary_parts = []
    for sub in suboptions:
        rendered = f'"{sub["ascii"]}"' if sub["ascii"] else sub["hex"]
        summary_parts.append(f"{sub['name']}({sub['suboption']})={rendered}")
    return {
        "suboptions": suboptions,
        "summary": "; ".join(summary_parts) if summary_parts else data.hex(":"),
    }


def decode_dhcp_option_121(data: bytes) -> list[str]:
    """Dekodiert RFC 3442 Classless Static Routes (Option 121) in CIDR -> Gateway."""
    routes: list[str] = []
    idx = 0
    n = len(data)
    while idx < n:
        prefix_len = data[idx]
        idx += 1
        if prefix_len > 32:
            break
        sig_octets = (prefix_len + 7) // 8
        if idx + sig_octets + 4 > n:
            break
        dest_bytes = list(data[idx : idx + sig_octets]) + [0] * (4 - sig_octets)
        idx += sig_octets
        gw_bytes = list(data[idx : idx + 4])
        idx += 4
        dest_ip = ".".join(str(b) for b in dest_bytes)
        gw_ip = ".".join(str(b) for b in gw_bytes)
        routes.append(f"{dest_ip}/{prefix_len} via {gw_ip}")
    return routes


def decode_dhcp_vendor_or_private(code: int, data: bytes) -> dict[str, Any]:
    """Dekodiert DHCP-Optionen mit potenziell versteckten/strukturierten Daten (82, 43, 121, 224-254)."""
    info: dict[str, Any] = {
        "raw_hex": data.hex(":"),
        "ascii": try_decode_ascii(data),
    }
    if code == 82:
        opt82 = decode_dhcp_option_82(data)
        info["option82"] = opt82["suboptions"]
        info["decoded_summary"] = opt82["summary"]
    elif code == 121:
        routes = decode_dhcp_option_121(data)
        info["routes"] = routes
        info["decoded_summary"] = ", ".join(routes) if routes else data.hex(":")
    elif code == 43:
        # Option 43 kann entweder ASCII oder Vendor-TLV sein
        if info["ascii"]:
            info["decoded_summary"] = info["ascii"]
        else:
            # Versuche generisches TLV
            tlvs = []
            i = 0
            while i + 2 <= len(data):
                t, l = data[i], data[i + 1]
                i += 2
                if i + l > len(data):
                    break
                v = data[i : i + l]
                i += l
                a = try_decode_ascii(v)
                tlvs.append(f"T{t}={a or v.hex(':')}")
            info["decoded_summary"] = "; ".join(tlvs) if tlvs else data.hex(":")
    else:
        info["decoded_summary"] = info["ascii"] if info["ascii"] else data.hex(":")
    return info


def chown_paths_to_sudo_user(paths: list[Path]) -> None:
    """Setzt Eigentümer/Gruppe erzeugter Dateien nach einem `sudo`-Lauf auf den ursprünglichen User zurück."""
    if os.geteuid() != 0:
        return
    sudo_uid_str = os.environ.get("SUDO_UID")
    sudo_gid_str = os.environ.get("SUDO_GID")
    if not (sudo_uid_str and sudo_gid_str and sudo_uid_str.isdigit() and sudo_gid_str.isdigit()):
        return

    uid = int(sudo_uid_str)
    gid = int(sudo_gid_str)
    if uid == 0:
        return

    for path in paths:
        if not path.exists():
            continue
        try:
            if path.is_dir():
                os.chown(path, uid, gid)
                for root, dirs, files in os.walk(path):
                    os.chown(root, uid, gid)
                    for d in dirs:
                        p = Path(root) / d
                        try:
                            os.chown(p, uid, gid)
                        except OSError:
                            pass
                    for f in files:
                        p = Path(root) / f
                        try:
                            os.chown(p, uid, gid)
                            # PCAPs (oft 0600 durch dumpcap/tshark) für User lesbar machen
                            if p.suffix in (".pcap", ".pcapng"):
                                os.chmod(p, 0o640)
                        except OSError:
                            pass
            else:
                os.chown(path, uid, gid)
                if path.suffix in (".pcap", ".pcapng"):
                    os.chmod(path, 0o640)
        except OSError as exc:
            logger.debug("Konnte Eigentümer für %s nicht anpassen: %s", path, exc)


class PolicyRouteGuard:
    """Richtet temporäres Policy-Based Routing für ein sekundäres Interface (Multi-Homing) ein.

    Sorgt dafür, dass ausgehender Traffic mit Source-IP `<assigned_ip>` (z. B. `dig -b`, `curl --interface`,
    `openssl`) zuverlässig über das Ziel-Interface und dessen Gateway läuft – auch wenn `eth0` oder `tun0`
    eine bevorzugte Default-Route besitzt. Räumt über Context-Manager (`with`) immer sauber auf.
    """

    def __init__(
        self,
        interface: str,
        assigned_ip: Optional[str],
        subnet_cidr: Optional[str],
        gateway: Optional[str],
        table_id: int = 242,
        priority: int = 10242,
    ) -> None:
        self.interface = interface
        self.assigned_ip = assigned_ip
        self.subnet_cidr = subnet_cidr
        self.gateway = gateway
        self.table_id = table_id
        self.priority = priority
        self._installed = False
        self._saved_rp_filter: Optional[str] = None

    def _run(self, cmd: list[str]) -> bool:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8, check=False)
            return proc.returncode == 0
        except Exception:  # noqa: BLE001
            return False

    def __enter__(self) -> "PolicyRouteGuard":
        if os.geteuid() != 0 or not self.assigned_ip or not self.gateway:
            return self

        # rp_filter auf dem Interface temporär auf loose (2) setzen, damit Antworten bei Multi-Homing nicht gedroppt werden
        rp_path = Path(f"/proc/sys/net/ipv4/conf/{self.interface}/rp_filter")
        try:
            if rp_path.exists():
                self._saved_rp_filter = rp_path.read_text(encoding="utf-8").strip()
                if self._saved_rp_filter != "2":
                    rp_path.write_text("2\n", encoding="utf-8")
        except OSError:
            self._saved_rp_filter = None

        # Eigene Routing-Tabelle für das Ziel-Interface füllen
        self._run(["ip", "route", "flush", "table", str(self.table_id)])
        if self.subnet_cidr:
            self._run(
                [
                    "ip",
                    "route",
                    "replace",
                    self.subnet_cidr,
                    "dev",
                    self.interface,
                    "src",
                    self.assigned_ip,
                    "table",
                    str(self.table_id),
                ]
            )
        ok_def = self._run(
            [
                "ip",
                "route",
                "replace",
                "default",
                "via",
                self.gateway,
                "dev",
                self.interface,
                "src",
                self.assigned_ip,
                "table",
                str(self.table_id),
            ]
        )
        ok_rule = self._run(
            [
                "ip",
                "rule",
                "add",
                "from",
                f"{self.assigned_ip}/32",
                "table",
                str(self.table_id),
                "priority",
                str(self.priority),
            ]
        )
        if ok_def and ok_rule:
            self._installed = True
            logger.info(
                "Policy-Routing aktiv (table=%d, from=%s via %s dev %s)",
                self.table_id,
                self.assigned_ip,
                self.gateway,
                self.interface,
            )
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        if self._installed:
            self._run(
                [
                    "ip",
                    "rule",
                    "del",
                    "from",
                    f"{self.assigned_ip}/32",
                    "table",
                    str(self.table_id),
                    "priority",
                    str(self.priority),
                ]
            )
            self._run(["ip", "route", "flush", "table", str(self.table_id)])
            self._installed = False
            logger.debug("Policy-Routing (table=%d) sauber entfernt.", self.table_id)

        if self._saved_rp_filter is not None:
            rp_path = Path(f"/proc/sys/net/ipv4/conf/{self.interface}/rp_filter")
            try:
                rp_path.write_text(f"{self._saved_rp_filter}\n", encoding="utf-8")
            except OSError:
                pass
