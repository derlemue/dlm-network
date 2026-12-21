"""USB-Hotplug-Wächter & ESP32-C5/Flipper-Zero Health-Diagnose (strikt passiv/lesend)."""

from __future__ import annotations

import os
import re
import time
from typing import Any

from dlm_network.importers.esp32_marauder import detect_serial_ports

# Laufzeit-Cache der letzten sicheren UART-/CLI-Probes (dev -> "marauder-bridge" | "flipper-native-cli" | ...)
_LAST_PROBE_MODE: dict[str, str] = {}


def get_cached_probe_modes() -> dict[str, str]:
    return dict(_LAST_PROBE_MODE)


def _serial_probe_cmd(dev: str, baud: int, payload: bytes, timeout_sec: float) -> bytes:
    import serial  # type: ignore[import-untyped]

    with serial.Serial(dev, baud, timeout=timeout_sec, write_timeout=timeout_sec) as ser:
        try:
            ser.dtr = True
            ser.rts = True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.1)
        ser.reset_input_buffer()
        ser.write(payload)
        ser.flush()
        time.sleep(min(0.55, timeout_sec))
        return ser.read(4096)


def inspect_usb_sensor_health(*, probe_serial: bool = False, timeout_sec: float = 0.8) -> dict[str, Any]:
    """Prüft angeschlossene USB-Serial-Sensoren auf Erreichbarkeit, Rechte, Modus & 0-Byte-Freeze.

    Unterstützt strikt lesend:
    - ESP32/ESP32-C5 Marauder (direkt oder über Flipper USB-UART-Bridge): `info\\r\\n` @ 115200
    - Flipper Zero (nativ, **ohne** Marauder): `device_info\\r\\n` @ 230400 / 115200
    """
    raw_ports = [p for p in detect_serial_ports() if not str(p.get("device") or "").startswith("/dev/ttyS")]
    sensors: list[dict[str, Any]] = []
    warnings: list[str] = []

    for p in raw_ports:
        dev = str(p.get("device") or "")
        hint = str(p.get("hint") or "USB-Serial")
        is_flipper = "flipper" in hint.lower()
        readable = os.access(dev, os.R_OK)
        writable = os.access(dev, os.W_OK)
        status = "DETECTED"
        mode = "unknown"
        bytes_received = None
        ram_free_bytes = None
        firmware = None
        diagnosis = (
            "Port erkannt. Optionalen Health-Probe starten, um UART/CLI-Antwort zu prüfen."
        )

        if not (readable and writable):
            status = "PERMISSION_DENIED"
            diagnosis = "Fehlende Rechte auf Gerät (Host-`dialout`-Gruppe / Docker `group_add: [\"20\"]` prüfen)."
            warnings.append(f"{dev}: Keine Lese-/Schreibrechte")
        elif probe_serial:
            try:
                # 1. Prüfe Marauder (direkt oder über Flipper USB-UART Bridge)
                data = _serial_probe_cmd(dev, 115200, b"info\r\n", timeout_sec)
                txt = data.decode("utf-8", errors="replace") if data else ""
                if data and ("marauder" in txt.lower() or "ram free" in txt.lower() or "esp32" in txt.lower()):
                    bytes_received = len(data)
                    status = "HEALTHY"
                    mode = "marauder-bridge" if is_flipper else "marauder-direct"
                    m_ram = re.search(r"RAM Free:\s*(\d+)", txt, re.IGNORECASE)
                    if m_ram:
                        ram_free_bytes = int(m_ram.group(1))
                    m_fw = re.search(r"Firmware:\s*([^\r\n]+)", txt, re.IGNORECASE)
                    if m_fw:
                        firmware = m_fw.group(1).strip()[:80]
                    diagnosis = "ESP32/Marauder antwortet aktiv über UART."
                elif is_flipper:
                    # 2. Flipper Zero ohne Marauder -> nativen Flipper CLI testen!
                    if not data:
                        data = _serial_probe_cmd(dev, 230400, b"\r\ndevice_info\r\n", timeout_sec)
                        txt = data.decode("utf-8", errors="replace") if data else ""
                    if data and ("hardware_model" in txt.lower() or "firmware_" in txt.lower() or ">:" in txt):
                        bytes_received = len(data)
                        status = "HEALTHY"
                        mode = "flipper-native-cli"
                        m_fw = re.search(r"firmware_version\s*:\s*([^\r\n]+)", txt, re.IGNORECASE)
                        m_br = re.search(r"firmware_branch_name\s*:\s*([^\r\n]+)", txt, re.IGNORECASE)
                        if m_fw:
                            firmware = f"Flipper {m_fw.group(1).strip()}" + (f" ({m_br.group(1).strip()})" if m_br else "")
                        else:
                            firmware = "Flipper Zero CLI"
                        diagnosis = "Flipper Zero nativ (ohne Marauder) erkannt und CLI erreichbar."
                    elif data:
                        bytes_received = len(data)
                        status = "HEALTHY"
                        mode = "serial-active"
                        diagnosis = f"Serial-Antwort erhalten ({bytes_received} Bytes)."
                    else:
                        bytes_received = 0
                        status = "UNRESPONSIVE_ZERO_BYTES"
                        mode = "silent-or-bridge"
                        diagnosis = (
                            "0 Bytes empfangen – falls KEIN Marauder steckt: auf dem Flipper 'USB-UART Bridge' / "
                            "qFlipper beenden und auf den normalen Home-Screen wechseln (nativer Flipper CLI). "
                            "Falls Marauder steckt: '5V on GPIO: ON' + RST am ESP32-C5 prüfen."
                        )
                        warnings.append(f"{dev}: 0 Bytes – Modus auf Flipper prüfen")
                elif data:
                    bytes_received = len(data)
                    status = "HEALTHY"
                    mode = "serial-active"
                    diagnosis = f"Serial-Antwort erhalten ({bytes_received} Bytes)."
                else:
                    bytes_received = 0
                    status = "UNRESPONSIVE_ZERO_BYTES"
                    diagnosis = "0 Bytes empfangen – ESP32/Marauder evtl. eingefroren (RST drücken / Kabel prüfen)."
                    warnings.append(f"{dev}: 0-Byte-Freeze / keine UART-Antwort")
            except Exception as exc:  # noqa: BLE001
                status = "PROBE_ERROR"
                diagnosis = f"Serial-Probe fehlgeschlagen: {str(exc)[:120]}"
                warnings.append(f"{dev}: Probe-Fehler")

        if mode != "unknown":
            _LAST_PROBE_MODE[dev] = mode
        elif status in ("PROBE_ERROR", "PERMISSION_DENIED"):
            _LAST_PROBE_MODE.pop(dev, None)
        sensors.append(
            {
                "device": dev,
                "hint": hint,
                "description": str(p.get("description") or ""),
                "readable": readable,
                "writable": writable,
                "status": status,
                "mode": mode,
                "bytes_received": bytes_received,
                "ram_free_bytes": ram_free_bytes,
                "firmware": firmware,
                "diagnosis": diagnosis,
            }
        )

    return {
        "sensor_count": len(sensors),
        "healthy_count": sum(1 for s in sensors if s["status"] == "HEALTHY"),
        "unresponsive_count": sum(1 for s in sensors if s["status"] == "UNRESPONSIVE_ZERO_BYTES"),
        "probed": bool(probe_serial),
        "warnings": warnings,
        "sensors": sensors,
    }
