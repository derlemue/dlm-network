"""dlm-network Modular Interactive Suite Platform (`suite_platform`).

Bietet eine erweiterbare Plugin-/Modul-Architektur für Betriebssystem-, NIC-,
PCAP-Forensik-, Flipper-Zero- und ESP32/ESP32-C5-Marauder-Funktionen – inklusive
einheitlicher WebUI-/API-Steuerung und strikt passiver/defensiver Sicherheitsgrenze.
"""

from __future__ import annotations

from dlm_network.suite_platform.contracts import (
    ActionParam,
    HardwareRequirement,
    HardwareState,
    ModuleAction,
    SuiteModule,
)
from dlm_network.suite_platform.hardware import detect_hardware_state
from dlm_network.suite_platform.registry import ModuleRegistry, build_default_registry

__all__ = [
    "ActionParam",
    "HardwareRequirement",
    "HardwareState",
    "ModuleAction",
    "ModuleRegistry",
    "SuiteModule",
    "build_default_registry",
    "detect_hardware_state",
]
