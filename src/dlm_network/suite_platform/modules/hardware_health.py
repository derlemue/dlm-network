"""Drop-in-Modul für USB-Hotplug- & ESP32-C5/Flipper-Health-Diagnose."""

from __future__ import annotations

from typing import Any

from dlm_network.suite_platform.contracts import HardwareRequirement, HardwareState, ModuleAction, SuiteModule


class HardwareHealthModule(SuiteModule):
    module_id = "hardware-health"
    name = "USB Hotplug & Sensor Health"
    category = "hardware"
    description = "Überwacht `/dev/ttyACM*` & `/dev/ttyUSB*`, erkennt 0-Byte-Freezes, prüft Rechte & Firmware-Telemetrie."
    version = "1.0.0"
    hardware_requirement = HardwareRequirement.NONE
    safety_note = "Ausschließlich passiver/lesender Port-Check & `info`-Abfrage (kein Reset/Flash/TX)."
    tags = ("health", "usb", "hotplug", "watchdog", "esp32-c5")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="probe-ports",
                label="Sensoren & USB-Ports prüfen",
                description="Listet verbundene Flipper-/ESP32-Ports rein lesend auf.",
                safety_tier="read-only",
            ),
        ]

    def extra_capabilities(self, hw: HardwareState) -> dict[str, Any]:
        return {"serial_ports_detected": len(hw.serial_ports), "profile": hw.profile}

    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        if action_id == "probe-ports":
            return [*cli_bin, "import-marauder", "--list-ports", "--no-color"]
        raise ValueError(f"Unbekannte Aktion: {action_id}")
