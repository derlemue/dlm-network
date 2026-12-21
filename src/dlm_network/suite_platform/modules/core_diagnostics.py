"""Basis-Diagnose-Modul (immer verfügbar, keinerlei Spezial-Hardware nötig)."""

from __future__ import annotations

from typing import Any

from dlm_network.suite_platform.contracts import (
    HardwareRequirement,
    ModuleAction,
    SuiteModule,
)


class CoreDiagnosticsModule(SuiteModule):
    module_id = "core-diagnostics"
    name = "Core Diagnostics & Presets"
    category = "core"
    description = "Systemabhängigkeiten, Konfigurationsprüfung, Presets und adaptiver Entscheidungsbaum."
    version = "1.0.0"
    hardware_requirement = HardwareRequirement.NONE
    safety_note = "100 % lesende Selbstprüfung ohne Netzwerkpakete."
    tags = ("core", "always-on", "health")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="check-deps",
                label="Abhängigkeiten prüfen",
                description="Prüft alle Pflicht- und Optional-Tools sowie config/target.yaml.",
                safety_tier="read-only",
            ),
            ModuleAction(
                action_id="list-presets",
                label="Presets anzeigen",
                description="Listet alle vorkonfigurierten Recon- & Forensik-Profile auf.",
                safety_tier="read-only",
            ),
            ModuleAction(
                action_id="show-decision-tree",
                label="Entscheidungsbaum (31 Zweige)",
                description="Gibt alle adaptiven Zweige der Orchestrierungs-Engine aus.",
                safety_tier="read-only",
            ),
        ]

    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        if action_id == "check-deps":
            return [*cli_bin, "check-deps", "--no-color"]
        if action_id == "list-presets":
            return [*cli_bin, "presets", "--no-color"]
        if action_id == "show-decision-tree":
            return [*cli_bin, "auto", "--show-tree", "--no-color"]
        raise ValueError(f"Unbekannte Aktion: {action_id}")
