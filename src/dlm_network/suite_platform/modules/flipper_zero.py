"""Optionales Flipper-Zero-Modul (USB-Serial-Check + 12-Band RF-/SD-Inventar)."""

from __future__ import annotations

from typing import Any

from dlm_network.importers.rf_spectrum import RF_BAND_CATALOG
from dlm_network.suite_platform.contracts import (
    ActionParam,
    HardwareRequirement,
    HardwareState,
    ModuleAction,
    SuiteModule,
)
from dlm_network.suite_platform.security import validate_safe_id


class FlipperZeroModule(SuiteModule):
    module_id = "flipper-zero"
    name = "Flipper Zero (Optional · RF/SD)"
    category = "hardware"
    description = (
        "Passive 12-Band-RF-Spektrum-Inventarisierung (Sub-GHz, NFC, LF-RFID, IR, iButton) "
        "und SD-Asset-Import. Funktioniert per Live-USB oder offline aus kopierten SD-Ordnern."
    )
    version = "1.0.0"
    hardware_requirement = HardwareRequirement.FLIPPER_ZERO
    safety_note = "Strikt lesend/passiv: keinerlei Sub-GHz-/NFC-/RFID-/IR-Replay-, Cloning- oder BadUSB-Funktionen."
    tags = ("hardware", "optional", "flipper", "rf-spectrum", "subghz", "nfc")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="list-rf-bands",
                label="RF-Bänder & Status anzeigen",
                description="Zeigt alle 12 passiv unterstützten RF-/WPAN-Bänder und erkannte USB-Serial-Ports.",
                safety_tier="read-only",
                hardware_requirement=HardwareRequirement.NONE,
            ),
            ModuleAction(
                action_id="import-sd-merge",
                label="Flipper-SD mit Lauf zusammenführen",
                description="Inventarisiert einen lokal abgelegten SD-Backup-Ordner rein lesend und ergänzt einen Run.",
                safety_tier="read-only",
                hardware_requirement=HardwareRequirement.NONE,
                params=(
                    ActionParam("sd_subdir", "SD-Ordnername (unter data/)", "string", True, "flipper_sd", "Relativer Ordnername unter data/"),
                    ActionParam("merge_run_id", "Ziel-Run-ID (optional)", "string", False, "", "Leer lassen für eigenständigen Import"),
                ),
            ),
        ]

    def extra_capabilities(self, hw: HardwareState) -> dict[str, Any]:
        return {
            "rf_bands": len(RF_BAND_CATALOG),
            "live_usb_detected": hw.flipper_connected,
            "offline_sd_import_supported": True,
        }

    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        if action_id == "list-rf-bands":
            return [*cli_bin, "import-marauder", "--list-ports", "--no-color"]
        if action_id == "import-sd-merge":
            sd_name = validate_safe_id(str(params.get("sd_subdir") or "flipper_sd"), "SD-Ordnername")
            cmd = [*cli_bin, "import-flipper-sd", f"data/{sd_name}", "--no-color"]
            merge_rid = str(params.get("merge_run_id") or "").strip()
            if merge_rid:
                rid = validate_safe_id(merge_rid, "Ziel-Run-ID")
                cmd.extend(["--merge", f"data/runs/{rid}"])
            return cmd
        raise ValueError(f"Unbekannte Aktion: {action_id}")
