"""Hochgeschwindigkeits-Plugin-Architektur für dlm-network v7 (Protocol-Gating, Shared Scapy Cache & Parallel-Runner).

Performance-Optimierungen:
1. **Protocol-Gating (`io,phs`):** Jedes Plugin kann `required_protocols` deklarieren. Vor dem Start
   wird einmalig die `tshark -z io,phs`-Protokollmenge gelesen; Plugins, deren Protokolle gar nicht
   im PCAP vorkommen, werden in 0 ms sauber übersprungen (`skipped_by_protocol_gate=True`).
2. **Shared Scapy Packet Cache:** `ctx.get_scapy_packets()` liest das PCAP per Thread-Lock genau
   **einmal** (mit automatischem Größen-Schutz) und teilt die Pakete zwischen allen Scapy-Plugins.
3. **Paralleler Plugin-Runner:** Alle aktiven Plugins laufen parallel über `ThreadPoolExecutor`.
"""

from __future__ import annotations

import logging
import re
import subprocess
import threading
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger("dlm_network.analyzers")


def extract_present_protocols(phs_raw: str) -> set[str]:
    """Extrahiert alle im PCAP vorkommenden Wireshark-Protokollnamen aus `tshark -q -z io,phs`."""
    present: set[str] = set()
    for line in phs_raw.splitlines():
        m = re.match(r"^\s*([a-zA-Z0-9_.-]+)\s+frames:\d+", line)
        if m:
            present.add(m.group(1).lower())
    return present


@dataclass
class AnalysisContext:
    """Gemeinsamer, thread-sicherer Ausführungskontext für alle PCAP-Analyzer-Plugins."""

    pcap_path: Path
    run_dir: Optional[Path] = None
    ssl_keylog: Optional[Path] = None
    flag_patterns: list[str] = field(
        default_factory=lambda: [
            r"flag\{[^}\r\n]{2,120}\}",
            r"CTF\{[^}\r\n]{2,120}\}",
            r"HTB\{[^}\r\n]{2,120}\}",
            r"THM\{[^}\r\n]{2,120}\}",
            r"picoCTF\{[^}\r\n]{2,120}\}",
        ]
    )
    export_objects: bool = True
    timeout_sec: int = 90
    oui_lookup: Any = None
    rules_file: Optional[Path] = None
    present_protocols: Optional[set[str]] = None
    max_scapy_packets: int = 50000
    _scapy_cache: Optional[list[Any]] = field(default=None, init=False, repr=False)
    _scapy_loaded: bool = field(default=False, init=False, repr=False)
    _scapy_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def get_scapy_packets(self) -> list[Any]:
        """Lädt das PCAP genau einmal thread-sicher per Scapy (Streaming-Limit `max_scapy_packets`)."""
        if self._scapy_loaded:
            return self._scapy_cache or []
        with self._scapy_lock:
            if self._scapy_loaded:
                return self._scapy_cache or []
            loaded: list[Any] = []
            try:
                from scapy.all import PcapReader  # type: ignore[import-untyped]

                with PcapReader(str(self.pcap_path)) as reader:
                    for idx, pkt in enumerate(reader):
                        if idx >= self.max_scapy_packets:
                            logger.warning("Scapy-Paketlimit (%d) erreicht – restliche Pakete nur via tshark.", self.max_scapy_packets)
                            break
                        loaded.append(pkt)
            except Exception:  # noqa: BLE001
                try:
                    from scapy.all import rdpcap  # type: ignore[import-untyped]

                    loaded = list(rdpcap(str(self.pcap_path), count=self.max_scapy_packets))
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Scapy konnte %s nicht laden: %s", self.pcap_path, exc)
                    loaded = []
            self._scapy_cache = loaded
            self._scapy_loaded = True
            return loaded

    def ensure_present_protocols(self) -> set[str]:
        """Ermittelt einmalig die im PCAP vorhandenen Protokolle via `tshark -q -z io,phs`."""
        if self.present_protocols is not None:
            return self.present_protocols
        try:
            proc = subprocess.run(
                self.tshark_base_cmd() + ["-q", "-z", "io,phs"],
                capture_output=True,
                text=True, encoding="utf-8", errors="replace",
                timeout=min(45, self.timeout_sec),
                check=False,
            )
            if proc.returncode == 0:
                self.present_protocols = extract_present_protocols(proc.stdout)
                return self.present_protocols
        except subprocess.TimeoutExpired:
            pass
        self.present_protocols = set()
        return self.present_protocols

    def tshark_base_cmd(self) -> list[str]:
        cmd = ["tshark", "-r", str(self.pcap_path)]
        if self.ssl_keylog and self.ssl_keylog.is_file():
            cmd.extend(["-o", f"tls.keylog_file:{self.ssl_keylog}"])
        return cmd

    def run_tshark_fields(
        self,
        display_filter: str,
        fields: list[str],
        timeout: Optional[int] = None,
    ) -> list[list[str]]:
        cmd = self.tshark_base_cmd() + [
            "-Y",
            display_filter,
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-E",
            "occurrence=a",
            "-E",
            "aggregator=,",
        ]
        for fld in fields:
            cmd.extend(["-e", fld])

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True, encoding="utf-8", errors="replace",
                timeout=timeout or self.timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            logger.warning("tshark-Plugin-Filter '%s' lief in Timeout.", display_filter)
            return []

        if proc.returncode != 0:
            logger.debug("tshark Filter '%s' rc=%s: %s", display_filter, proc.returncode, proc.stderr.strip())
            return []

        rows: list[list[str]] = []
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            cols = line.split("\t")
            while len(cols) < len(fields):
                cols.append("")
            rows.append([c.strip() for c in cols[: len(fields)]])
        return rows


class BaseAnalyzer(ABC):
    """Basisklasse für alle CTF-/Recon-PCAP-Analyzer-Plugins."""

    name: str = "unnamed"
    title: str = "Unnamed Analyzer"
    description: str = ""
    # Wenn nicht leer: Plugin läuft nur, wenn mindestens eines dieser Protokolle im `io,phs` vorkommt
    required_protocols: set[str] = set()

    def empty_result(self) -> dict[str, Any]:
        """Leeres Standard-Ergebnis, wenn das Plugin durch Protocol-Gating übersprungen wird."""
        return {"skipped_by_protocol_gate": True}

    @abstractmethod
    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        """Analysiert das PCAP im Kontext `ctx` und gibt ein JSON-serialisierbares Dict zurück."""


# Deklarative Protokoll-Gates für schnelle Skips (Plugins ohne Gate laufen immer)
PLUGIN_PROTOCOL_GATES: dict[str, set[str]] = {
    "ipv6_recon": {"ipv6", "icmpv6", "dhcpv6"},
    "usb_ble": {"usb", "usbhid", "usbll", "btatt", "btle", "bthci_acl", "bthci_evt"},
    "wifi_frames": {"wlan", "wlan_radio", "radiotap"},
    "voip_rtp": {"sip", "sdp", "rtp", "udp"},
    "iot_ot": {"mqtt", "modbus", "mbtcp", "coap", "bacnet", "bacapp", "ssdp"},
    "mail_forensics": {"smtp", "imf", "pop", "imap"},
    "vpn_ike": {"isakmp", "esp", "wg", "openvpn"},
    "enterprise_ops": {"syslog", "radius", "ntp"},
    "ad_enterprise": {"smb", "smb2", "nbss", "kerberos", "ntlmssp", "eapol", "hsrp", "vrrp", "glbp", "ldap", "cldap"},
    "db_storage": {"mysql", "pgsql", "resp", "mongo", "websocket", "http2", "grpc", "nfs", "tftp", "dns", "tls"},
    "remote_access": {"tpkt", "rdp", "vnc", "smb2", "http"},
}


def get_builtin_analyzers() -> list[BaseAnalyzer]:
    """Instanziiert alle 25 eingebauten CTF-/Networking-Recon-Plugins (dlm-network v7)."""
    from dlm_network.analyzers.ad_enterprise import ADEnterpriseAnalyzer
    from dlm_network.analyzers.anomalies import AnomalyAnalyzer
    from dlm_network.analyzers.covert_channels import CovertChannelAnalyzer
    from dlm_network.analyzers.credentials import CredentialArtifactAnalyzer
    from dlm_network.analyzers.db_storage import DBStorageDNSIntelAnalyzer
    from dlm_network.analyzers.decoder_chain import MultiStageDecoderAnalyzer
    from dlm_network.analyzers.enterprise_ops import EnterpriseOpsAnalyzer
    from dlm_network.analyzers.flag_scanner import FlagScannerAnalyzer
    from dlm_network.analyzers.hardware_binary import HardwareBinaryAnalyzer
    from dlm_network.analyzers.iot_ot import IoTOTAnalyzer
    from dlm_network.analyzers.ipv6_recon import IPv6ReconAnalyzer
    from dlm_network.analyzers.l2_routing import L2RoutingInfraAnalyzer
    from dlm_network.analyzers.mail_forensics import MailForensicsAnalyzer
    from dlm_network.analyzers.modern_fingerprints import ModernFingerprintsAnalyzer
    from dlm_network.analyzers.object_exporter import ObjectExporterAnalyzer
    from dlm_network.analyzers.passive_fingerprinting import PassiveFingerprintingAnalyzer
    from dlm_network.analyzers.remote_access import RemoteAccessAnalyzer
    from dlm_network.analyzers.rule_engine import YAMLRuleEngineAnalyzer
    from dlm_network.analyzers.stream_carver import StreamCarverAnalyzer
    from dlm_network.analyzers.stream_exporter import StreamExporterAnalyzer
    from dlm_network.analyzers.traffic_patterns import TrafficPatternsAnalyzer
    from dlm_network.analyzers.usb_ble import USBBLEAnalyzer
    from dlm_network.analyzers.voip_rtp import VoIPRTPAnalyzer
    from dlm_network.analyzers.vpn_ike import VPNIKEAnalyzer
    from dlm_network.analyzers.wifi_frames import WifiFramesAnalyzer

    return [
        L2RoutingInfraAnalyzer(),
        CredentialArtifactAnalyzer(),
        CovertChannelAnalyzer(),
        FlagScannerAnalyzer(),
        AnomalyAnalyzer(),
        ObjectExporterAnalyzer(),
        PassiveFingerprintingAnalyzer(),
        StreamCarverAnalyzer(),
        IPv6ReconAnalyzer(),
        ADEnterpriseAnalyzer(),
        IoTOTAnalyzer(),
        USBBLEAnalyzer(),
        WifiFramesAnalyzer(),
        VoIPRTPAnalyzer(),
        DBStorageDNSIntelAnalyzer(),
        StreamExporterAnalyzer(),
        MultiStageDecoderAnalyzer(),
        ModernFingerprintsAnalyzer(),
        MailForensicsAnalyzer(),
        RemoteAccessAnalyzer(),
        TrafficPatternsAnalyzer(),
        YAMLRuleEngineAnalyzer(),
        VPNIKEAnalyzer(),
        EnterpriseOpsAnalyzer(),
        HardwareBinaryAnalyzer(),
    ]


def run_all_analyzers(
    ctx: AnalysisContext,
    enabled_names: Optional[list[str]] = None,
    max_workers: int = 6,
) -> dict[str, dict[str, Any]]:
    """Führt alle aktivierten Analyzer-Plugins mit Protocol-Gating & ThreadPoolExecutor parallel aus."""
    present = ctx.ensure_present_protocols()
    plugins = [
        p for p in get_builtin_analyzers()
        if enabled_names is None or p.name in enabled_names
    ]

    results: dict[str, dict[str, Any]] = {}
    to_run: list[BaseAnalyzer] = []

    for plugin in plugins:
        gate = plugin.required_protocols or PLUGIN_PROTOCOL_GATES.get(plugin.name, set())
        if gate and present and not (gate & present):
            res = plugin.empty_result()
            res["_meta"] = {"title": plugin.title, "description": plugin.description, "skipped": True}
            results[plugin.name] = res
            continue
        to_run.append(plugin)

    def _exec(plugin: BaseAnalyzer) -> tuple[str, dict[str, Any]]:
        try:
            res = plugin.analyze(ctx)
            res.setdefault("_meta", {"title": plugin.title, "description": plugin.description})
            return plugin.name, res
        except Exception as exc:  # noqa: BLE001
            logger.warning("Analyzer-Plugin '%s' fehlgeschlagen: %s", plugin.name, exc)
            return plugin.name, {
                "error": str(exc),
                "_meta": {"title": plugin.title, "description": plugin.description},
            }

    if len(to_run) <= 1 or max_workers <= 1:
        for p in to_run:
            name, res = _exec(p)
            results[name] = res
    else:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(to_run))) as pool:
            futs = [pool.submit(_exec, p) for p in to_run]
            for fut in as_completed(futs):
                name, res = fut.result()
                results[name] = res

    return results
