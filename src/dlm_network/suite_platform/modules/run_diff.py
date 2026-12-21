"""Drop-in-Modul für Run-Diff & Baseline-Drift-Vergleiche (100 % offline)."""

from __future__ import annotations

from typing import Any

from dlm_network.suite_platform.contracts import ActionParam, HardwareRequirement, ModuleAction, SuiteModule
from dlm_network.suite_platform.security import validate_safe_id


class RunDiffModule(SuiteModule):
    module_id = "run-diff"
    name = "Run Diff & Drift Monitor"
    category = "forensics"
    description = "Vergleicht zwei gespeicherte Läufe (APs, BLE, Hosts, Ports, TLS-Zertifikate & Risiko-Delta)."
    version = "1.0.0"
    hardware_requirement = HardwareRequirement.NONE
    safety_note = "Rein lesender Offline-Vergleich lokaler `summary.json`-Dateien."
    tags = ("diff", "baseline", "drift", "jaccard")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="compare-runs",
                label="Baseline-Diff erstellen",
                description="Vergleicht Baseline-Lauf A gegen Vergleichslauf B.",
                safety_tier="read-only",
                params=(
                    ActionParam("run_a", "Run A (Baseline)", "string", True, "", "Run-ID"),
                    ActionParam("run_b", "Run B (Aktuell)", "string", True, "", "Run-ID"),
                ),
            ),
        ]

    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        if action_id == "compare-runs":
            ra = validate_safe_id(str(params.get("run_a") or ""), "Run-ID A")
            rb = validate_safe_id(str(params.get("run_b") or ""), "Run-ID B")
            return [*cli_bin, "diff", f"data/runs/{ra}", f"data/runs/{rb}", "--no-color"]
        raise ValueError(f"Unbekannte Aktion: {action_id}")
