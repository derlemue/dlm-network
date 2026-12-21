"""Post-Capture-Analyse-Suite-Modul (Wireshark, TShark, Suricata 8, Zeek 9, Zui, NetworkMiner, CyberChef)."""

from __future__ import annotations

from typing import Any

from dlm_network.suite_platform.contracts import (
    HardwareRequirement,
    HardwareState,
    ModuleAction,
    SuiteModule,
)


class ExternalSuiteModule(SuiteModule):
    module_id = "external-suite"
    name = "Post-Capture Suite (B7)"
    category = "post-suite"
    description = "Prüft und orchestriert die 9 integrierten Open-Source-Forensik- & IDS-Werkzeuge (Suricata 8, Zeek 9, Zui, NetworkMiner, CyberChef)."
    version = "1.0.0"
    hardware_requirement = HardwareRequirement.NONE
    safety_note = "Read-only Tool-Check und lokale Offline-Nachverarbeitung."
    tags = ("suricata", "zeek", "wireshark", "cyberchef", "zui", "networkminer")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="suite-status",
                label="Suite-Tools prüfen (9/9)",
                description="Überprüft Verfügbarkeit und Pfade aller Post-Capture-Werkzeuge.",
                safety_tier="read-only",
            ),
        ]

    def extra_capabilities(self, hw: HardwareState) -> dict[str, Any]:
        return {
            "tools_ok": sum(1 for t in hw.suite_tools if t.get("installed")),
            "tools_total": len(hw.suite_tools),
            "installed_names": [t["tool"] for t in hw.suite_tools if t.get("installed")],
        }

    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        if action_id == "suite-status":
            return [*cli_bin, "suite", "--no-color"]
        raise ValueError(f"Unbekannte Aktion: {action_id}")
