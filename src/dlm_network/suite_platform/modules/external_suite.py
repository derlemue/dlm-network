"""Post-Capture-Analyse-Suite-Modul (Wireshark, TShark, Suricata 8, Zeek 9, Zui, NetworkMiner, CyberChef)."""

from __future__ import annotations

from typing import Any

from dlm_network.suite_integration import SUITE_INSTALL_TARGETS
from dlm_network.suite_platform.contracts import (
    ActionParam,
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
    version = "1.1.0"
    hardware_requirement = HardwareRequirement.NONE
    safety_note = "Read-only Tool-Check, Offline-Nachverarbeitung & erlaubnislisten-basierte Installation (ohne Container-Escape)."
    tags = ("suricata", "zeek", "wireshark", "cyberchef", "zui", "networkminer")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="suite-status",
                label="Suite-Tools prüfen (9/9)",
                description="Überprüft Verfügbarkeit und Pfade aller Post-Capture-Werkzeuge.",
                safety_tier="read-only",
            ),
            ModuleAction(
                action_id="install-tool",
                label="Werkzeug(e) installieren",
                description="Installiert erlaubte Post-Capture-Werkzeuge (CyberChef direkt im persistenten Userspace; System-/GUI-Pakete je nach Host-/Container-Rechten).",
                safety_tier="read-only",
                params=(
                    ActionParam(
                        "target",
                        "Installationsziel",
                        "select",
                        True,
                        "all",
                        "all (9/9), cli (Headless-Engines) oder einzelnes Werkzeug",
                        choices=SUITE_INSTALL_TARGETS,
                    ),
                ),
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
        if action_id == "install-tool":
            target = str(params.get("target") or "all").strip().lower()
            if target not in SUITE_INSTALL_TARGETS:
                raise ValueError(f"Ungültiges Installationsziel: {target!r}")
            return [*cli_bin, "suite", "--install", target, "--no-color"]
        raise ValueError(f"Unbekannte Aktion: {action_id}")
