"""Adaptives Live-Recon-Modul (NIC-/WLAN-basiert, funktioniert ohne Flipper/Marauder)."""

from __future__ import annotations

from typing import Any

from dlm_network.suite_platform.contracts import (
    ActionParam,
    HardwareRequirement,
    ModuleAction,
    SuiteModule,
)
from dlm_network.suite_platform.security import (
    validate_duration,
    validate_interface_name,
    validate_port_profile,
    validate_safe_id,
)


class LiveReconModule(SuiteModule):
    module_id = "live-recon"
    name = "Adaptive Live Recon"
    category = "recon"
    description = (
        "Vollautomatischer Orchestrator (`auto`) und rein lesender WLAN-Scan (`scan`) "
        "auf lokalen Netzwerk-Interfaces – nutzbar mit oder ohne externe Hardware-Sensoren."
    )
    version = "1.0.0"
    hardware_requirement = HardwareRequirement.NONE
    safety_note = "Nur für eigene oder schriftlich autorisierte Netze. `--no-hardware` erzwingt reinen Software-/NIC-Betrieb."
    tags = ("live", "nic", "adaptive", "pcap")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="auto-scan",
                label="Autonomen Lauf starten",
                description="Adaptive 5-Phasen-Orchestrierung inkl. 25 CTF-Plugins, B5/B6/B7 & Self-Validation.",
                safety_tier="authorized-active",
                requires_root=True,
                params=(
                    ActionParam("interface", "Interface", "string", True, "wlan0", "z. B. wlan0 oder eth0"),
                    ActionParam("duration", "Capture-Dauer (s)", "integer", False, 60, "5 bis 14400 Sekunden", min_value=5, max_value=14400),
                    ActionParam("port_profile", "Port-Profil", "select", False, "standard", "Umfang der Phase-4-Probes", choices=("quick", "standard", "extended", "deep")),
                    ActionParam("keep_link", "Bestehenden Link halten", "boolean", False, True, "Kein NetworkManager-/MAC-Reset (`--keep-link`)"),
                    ActionParam("use_hardware", "Verbundene Hardware einbinden", "boolean", False, True, "Bindet Flipper/Marauder (H1) automatisch ein, falls verbunden"),
                    ActionParam("engagement", "Einsatzfreigabe-ID", "string", False, "", "Begrenzt den Lauf auf config/engagements/<id>.yaml (leer = keine)"),
                ),
            ),
            ModuleAction(
                action_id="wifi-scan",
                label="WLAN-Scan (lesend)",
                description="Listet sichtbare Access Points passiv/lesend per `iw dev <iface> scan` auf.",
                safety_tier="read-only",
                requires_root=True,
                hardware_requirement=HardwareRequirement.WIFI_INTERFACE,
                params=(
                    ActionParam("interface", "WLAN-Interface", "string", True, "wlan0", "Aktives WLAN-Interface"),
                ),
            ),
        ]

    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        if action_id == "auto-scan":
            iface = validate_interface_name(str(params.get("interface") or "wlan0"))
            dur = validate_duration(params.get("duration", 60))
            port_profile = validate_port_profile(str(params.get("port_profile") or "standard"))
            cmd = [*cli_bin, "auto", iface, "-d", str(dur), "--port-profile", port_profile, "--no-color"]
            if params.get("keep_link", True):
                cmd.append("--keep-link")
            if not params.get("use_hardware", True):
                cmd.append("--no-hardware")
            engagement = str(params.get("engagement") or "").strip()
            if engagement:
                cmd.extend(["--engagement", validate_safe_id(engagement, "Einsatz-ID")])
            return cmd
        if action_id == "wifi-scan":
            iface = validate_interface_name(str(params.get("interface") or "wlan0"))
            return [*cli_bin, "scan", "--interface", iface, "--no-color"]
        raise ValueError(f"Unbekannte Aktion: {action_id}")
