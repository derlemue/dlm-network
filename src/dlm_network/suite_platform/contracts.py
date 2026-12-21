"""Stabile Modul- & Hardware-Verträge für die `dlm-network` Interactive Suite.

Neue Funktionen – mit oder ohne Flipper Zero bzw. mit oder ohne ESP32 Marauder –
implementieren einfach eine Unterklasse von `SuiteModule` in
`src/dlm_network/suite_platform/modules/<name>.py` und werden automatisch entdeckt.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class HardwareRequirement(str, Enum):
    """Beschreibt, welche optionale Hardware ein Modul für Live-Aktionen benötigt."""

    NONE = "none"
    WIFI_INTERFACE = "wifi_interface"
    FLIPPER_ZERO = "flipper_zero"
    ESP32_MARAUDER = "esp32_marauder"
    FLIPPER_OR_MARAUDER = "flipper_or_marauder"
    FLIPPER_AND_MARAUDER = "flipper_and_marauder"


@dataclass(frozen=True)
class ActionParam:
    """Typisierte Beschreibung eines WebUI-/API-Parameters einer Modul-Aktion."""

    name: str
    label: str
    param_type: str = "string"  # string | integer | boolean | select | path
    required: bool = False
    default: Any = None
    description: str = ""
    choices: tuple[str, ...] = ()
    min_value: Optional[int] = None
    max_value: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "label": self.label,
            "type": self.param_type,
            "required": self.required,
            "default": self.default,
            "description": self.description,
            "choices": list(self.choices),
            "min": self.min_value,
            "max": self.max_value,
        }


@dataclass(frozen=True)
class ModuleAction:
    """Ausführbare Aktion eines Suite-Moduls (immer als list-basiertes CLI-Kommando)."""

    action_id: str
    label: str
    description: str
    safety_tier: str = "read-only"  # passive | read-only | authorized-active
    requires_root: bool = False
    hardware_requirement: HardwareRequirement = HardwareRequirement.NONE
    params: tuple[ActionParam, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "label": self.label,
            "description": self.description,
            "safety_tier": self.safety_tier,
            "requires_root": self.requires_root,
            "hardware_requirement": self.hardware_requirement.value,
            "params": [p.to_dict() for p in self.params],
        }


@dataclass
class HardwareState:
    """Live-Snapshot der aktuell verfügbaren Schnittstellen & Hardware-Sensoren."""

    profile: str  # software-only | flipper-only | marauder-only | flipper-marauder
    flipper_connected: bool = False
    marauder_connected: bool = False
    serial_ports: list[dict[str, str]] = field(default_factory=list)
    interfaces: list[dict[str, Any]] = field(default_factory=list)
    suite_tools: list[dict[str, Any]] = field(default_factory=list)
    forced_profile: Optional[str] = None

    def has_wifi_interface(self) -> bool:
        return any(bool(i.get("wireless")) for i in self.interfaces)

    def satisfies(self, req: HardwareRequirement) -> tuple[bool, str]:
        if req == HardwareRequirement.NONE:
            return True, "Keine Spezial-Hardware erforderlich"
        if req == HardwareRequirement.WIFI_INTERFACE:
            ok = self.has_wifi_interface()
            return ok, "WLAN-Interface verfügbar" if ok else "Kein WLAN-Interface erkannt"
        if req == HardwareRequirement.FLIPPER_ZERO:
            ok = self.flipper_connected
            return ok, "Flipper Zero erkannt" if ok else "Flipper Zero nicht verbunden (Offline-/SD-Import weiterhin nutzbar)"
        if req == HardwareRequirement.ESP32_MARAUDER:
            ok = self.marauder_connected
            return ok, "ESP32/Marauder erkannt" if ok else "ESP32/Marauder nicht verbunden (Log-Import weiterhin nutzbar)"
        if req == HardwareRequirement.FLIPPER_OR_MARAUDER:
            ok = self.flipper_connected or self.marauder_connected
            return ok, "Flipper Zero oder ESP32/Marauder verbunden" if ok else "Kein USB-Serial-Sensor verbunden (Log-Import weiterhin nutzbar)"
        if req == HardwareRequirement.FLIPPER_AND_MARAUDER:
            ok = self.flipper_connected and self.marauder_connected
            return ok, "Flipper Zero + ESP32/Marauder aktiv" if ok else "Beide Sensoren (Flipper + Marauder) erforderlich"
        return False, f"Unbekannte Hardware-Anforderung: {req}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "forced_profile": self.forced_profile,
            "flipper_connected": self.flipper_connected,
            "marauder_connected": self.marauder_connected,
            "has_wifi_interface": self.has_wifi_interface(),
            "serial_ports": self.serial_ports,
            "interfaces": self.interfaces,
            "suite_tools": self.suite_tools,
            "suite_tools_ok": sum(1 for t in self.suite_tools if t.get("installed")),
            "suite_tools_total": len(self.suite_tools),
        }


class SuiteModule(ABC):
    """Basisklasse für alle austauschbaren/erweiterbaren Module der Interactive Suite."""

    module_id: str = ""
    name: str = ""
    category: str = "core"  # core | recon | forensics | post-suite | hardware | custom
    description: str = ""
    version: str = "1.0.0"
    hardware_requirement: HardwareRequirement = HardwareRequirement.NONE
    safety_note: str = "Strikte passive/lesende bzw. autorisierte Sicherheitsgrenze."
    tags: tuple[str, ...] = ()

    @abstractmethod
    def actions(self) -> list[ModuleAction]:
        """Liefert alle durch WebUI/API ausführbaren Aktionen dieses Moduls."""

    @abstractmethod
    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        """Validiert `params` strikt und gibt ein sicheres argv-Array (ohne Shell) zurück."""

    def extra_capabilities(self, hw: HardwareState) -> dict[str, Any]:
        """Optionale zusätzliche Telemetrie für die WebUI-Modulkarte."""
        return {}

    def describe(self, hw: HardwareState) -> dict[str, Any]:
        avail, reason = hw.satisfies(self.hardware_requirement)
        action_list = []
        for act in self.actions():
            a_ok, a_reason = hw.satisfies(act.hardware_requirement)
            item = act.to_dict()
            item["available"] = a_ok
            item["availability_reason"] = a_reason
            action_list.append(item)
        return {
            "module_id": self.module_id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "version": self.version,
            "hardware_requirement": self.hardware_requirement.value,
            "available": avail,
            "availability_reason": reason,
            "safety_note": self.safety_note,
            "tags": list(self.tags),
            "actions": action_list,
            "capabilities": self.extra_capabilities(hw),
        }
