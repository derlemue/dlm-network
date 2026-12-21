"""Live-Hardware-Erkennung für die modulare `dlm-network` Suite.

Erkennt dynamisch alle vier Betriebsprofile:
- `software-only`    (kein Flipper, kein Marauder)
- `flipper-only`     (Flipper Zero ohne Marauder-Board)
- `marauder-only`    (ESP32/ESP32-C5 Marauder direkt per USB-Serial)
- `flipper-marauder` (Flipper Zero + ESP32/ESP32-C5 Marauder über USB-UART-Bridge)
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any, Optional

from dlm_network.importers.esp32_marauder import detect_serial_ports
from dlm_network.suite_integration import detect_suite_tools
from dlm_network.suite_platform.contracts import HardwareState

VALID_PROFILES = ("auto", "software-only", "flipper-only", "marauder-only", "flipper-marauder")


def _detect_interfaces() -> list[dict[str, Any]]:
    wireless: set[str] = set()
    if shutil.which("iw"):
        try:
            proc = subprocess.run(
                ["iw", "dev"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                check=False,
            )
            for m in re.finditer(r"^\s*Interface\s+(\S+)", proc.stdout, flags=re.MULTILINE):
                wireless.add(m.group(1))
        except Exception:  # noqa: BLE001
            pass

    ifaces: list[dict[str, Any]] = []
    if not shutil.which("ip"):
        return ifaces
    try:
        proc = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            check=False,
        )
        seen: dict[str, dict[str, Any]] = {}
        for ln in proc.stdout.splitlines():
            parts = ln.split()
            if len(parts) < 4:
                continue
            name = parts[1]
            if name == "lo":
                continue
            cidr = parts[3]
            seen[name] = {"name": name, "ipv4": cidr, "wireless": name in wireless, "state": "UP"}
        for w in sorted(wireless):
            seen.setdefault(w, {"name": w, "ipv4": None, "wireless": True, "state": "DOWN"})
        ifaces = sorted(seen.values(), key=lambda x: (not x["wireless"], x["name"]))
    except Exception:  # noqa: BLE001
        pass
    return ifaces


def detect_hardware_state(
    *,
    profile_override: Optional[str] = None,
    include_suite_tools: bool = True,
) -> HardwareState:
    """Ermittelt das aktuelle Hardware-/Schnittstellen-Profil (read-only)."""
    raw_override = (profile_override or os.environ.get("DLM_HARDWARE_PROFILE", "auto")).strip().lower()
    if raw_override not in VALID_PROFILES:
        raw_override = "auto"

    ports = [p for p in detect_serial_ports() if not str(p.get("device") or "").startswith("/dev/ttyS")]
    flipper_connected = any("flipper" in str(p.get("hint") or "").lower() for p in ports)
    marauder_connected = any("marauder" in str(p.get("hint") or "").lower() or "esp32" in str(p.get("hint") or "").lower() for p in ports)

    # Über Flipper USB-UART-Bridge (oder direkten Serial-Probe bei Docker/VM ohne hwid) erkannter Marauder.
    if not marauder_connected:
        bridge_env = os.environ.get("DLM_FLIPPER_BRIDGE_MARAUDER", "auto").strip().lower()
        if flipper_connected and bridge_env in ("1", "true", "yes"):
            marauder_connected = True
        elif bridge_env in ("auto", "1", "true", "yes"):
            active_devs = {str(p.get("device") or "") for p in ports if p.get("device")}
            try:
                from dlm_network.suite_platform.usb_health import get_cached_probe_modes

                cached = get_cached_probe_modes()
                if any(cached.get(d) in ("marauder-bridge", "marauder-direct") for d in active_devs):
                    marauder_connected = True
            except Exception:  # noqa: BLE001
                pass

    forced: Optional[str] = None
    if raw_override != "auto":
        forced = raw_override
        if raw_override == "software-only":
            flipper_connected = False
            marauder_connected = False
        elif raw_override == "flipper-only":
            flipper_connected = True
            marauder_connected = False
        elif raw_override == "marauder-only":
            flipper_connected = False
            marauder_connected = True
        elif raw_override == "flipper-marauder":
            flipper_connected = True
            marauder_connected = True

    if flipper_connected and marauder_connected:
        profile = "flipper-marauder"
    elif flipper_connected:
        profile = "flipper-only"
    elif marauder_connected:
        profile = "marauder-only"
    else:
        profile = "software-only"

    tools: list[dict[str, Any]] = []
    if include_suite_tools:
        try:
            tools = detect_suite_tools()
        except Exception:  # noqa: BLE001
            tools = []

    return HardwareState(
        profile=profile,
        flipper_connected=flipper_connected,
        marauder_connected=marauder_connected,
        serial_ports=ports,
        interfaces=_detect_interfaces(),
        suite_tools=tools,
        forced_profile=forced,
    )
