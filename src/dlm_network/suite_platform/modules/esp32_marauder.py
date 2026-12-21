"""Optionales ESP32/ESP32-C5-Marauder-Modul (strikt passiv über `ALLOWED_PASSIVE_COMMANDS`)."""

from __future__ import annotations

from typing import Any

from dlm_network.importers.esp32_marauder import ALLOWED_PASSIVE_COMMANDS, MarauderBackgroundSensor

_DEFAULT_MODES = MarauderBackgroundSensor.DEFAULT_MODES
from dlm_network.suite_platform.contracts import (
    ActionParam,
    HardwareRequirement,
    HardwareState,
    ModuleAction,
    SuiteModule,
)
from dlm_network.suite_platform.security import validate_duration, validate_serial_device


class Esp32MarauderModule(SuiteModule):
    module_id = "esp32-marauder"
    name = "ESP32 / ESP32-C5 Marauder (Optional · WIDS)"
    category = "hardware"
    description = (
        "Passiver Multi-Mode-RF-/BLE-/WIDS-Sensor (direkt per USB oder über Flipper USB-UART-Bridge) "
        "mit 13 streng Allowlist-gesicherten Nur-Empfangs-Modi."
    )
    version = "1.0.0"
    hardware_requirement = HardwareRequirement.FLIPPER_OR_MARAUDER
    safety_note = "Strikt auf ALLOWED_PASSIVE_COMMANDS beschränkt (kein Deauth, Jamming, Evil Twin, MITM, Injection oder PMKID/SAE-Harvesting)."
    tags = ("hardware", "optional", "esp32-c5", "marauder", "wids", "ble", "passive")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="list-ports",
                label="USB-Serial-Ports erkennen",
                description="Listet angeschlossene Flipper-Zero-/ESP32-Marauder-Ports rein lesend auf.",
                safety_tier="read-only",
                hardware_requirement=HardwareRequirement.NONE,
            ),
            ModuleAction(
                action_id="passive-capture",
                label="Passiver WIDS-Mitschnitt",
                description="Startet einen rein passiven Marauder-Befehl aus der Allowlist über USB-Serial.",
                safety_tier="passive",
                hardware_requirement=HardwareRequirement.FLIPPER_OR_MARAUDER,
                params=(
                    ActionParam("serial_port", "USB-Serial-Gerät", "string", True, "/dev/ttyACM0", "/dev/ttyACM* oder /dev/ttyUSB*"),
                    ActionParam("mode", "Passiver Modus", "select", False, "scanap", "Ausschließlich ALLOWED_PASSIVE_COMMANDS", choices=tuple(_DEFAULT_MODES)),
                    ActionParam("duration", "Dauer (s)", "integer", False, 30, "5 bis 3600 Sekunden", min_value=5, max_value=3600),
                ),
            ),
        ]

    def extra_capabilities(self, hw: HardwareState) -> dict[str, Any]:
        return {
            "allowlist_count": len(ALLOWED_PASSIVE_COMMANDS),
            "rotation_modes": list(_DEFAULT_MODES),
            "sensor_available": hw.flipper_connected or hw.marauder_connected,
        }

    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        if action_id == "list-ports":
            return [*cli_bin, "import-marauder", "--list-ports", "--no-color"]
        if action_id == "passive-capture":
            port = validate_serial_device(str(params.get("serial_port") or "/dev/ttyACM0"))
            mode = str(params.get("mode") or "scanap").strip()
            if mode not in ALLOWED_PASSIVE_COMMANDS or mode == "stopscan":
                raise ValueError(f"Modus nicht in ALLOWED_PASSIVE_COMMANDS: {mode!r}")
            dur = validate_duration(params.get("duration", 30), minimum=5, maximum=3600)
            return [*cli_bin, "import-marauder", port, "--live", "--mode", mode, "-d", str(dur), "--no-color"]
        raise ValueError(f"Unbekannte Aktion: {action_id}")
