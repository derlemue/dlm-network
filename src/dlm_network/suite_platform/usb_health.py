"""USB-Hotplug-Wächter & ESP32-C5/Flipper-Zero Health-Diagnose (strikt passiv/lesend)."""

from __future__ import annotations

import os
import re
import time
from typing import Any

from dlm_network.importers.esp32_marauder import detect_serial_ports


def inspect_usb_sensor_health(*, probe_serial: bool = False, timeout_sec: float = 0.8) -> dict[str, Any]:
    """Prüft angeschlossene USB-Serial-Sensoren auf Erreichbarkeit, Rechte & 0-Byte-Freeze.

    `probe_serial=True` sendet ausschließlich das lesende `info\\r\\n`-Kommando aus `ALLOWED_PASSIVE_COMMANDS`.
    """
    raw_ports = [p for p in detect_serial_ports() if not str(p.get("device") or "").startswith("/dev/ttyS")]
    sensors: list[dict[str, Any]] = []
    warnings: list[str] = []

    for p in raw_ports:
        dev = str(p.get("device") or "")
        hint = str(p.get("hint") or "USB-Serial")
        readable = os.access(dev, os.R_OK)
        writable = os.access(dev, os.W_OK)
        status = "DETECTED"
        bytes_received = None
        ram_free_bytes = None
        firmware = None
        diagnosis = "Port erkannt. Optionalen Health-Probe starten, um UART-Antwort zu prüfen."

        if not (readable and writable):
            status = "PERMISSION_DENIED"
            diagnosis = "Fehlende Rechte auf Gerät (dialout-Gruppe / Docker group_add prüfen)."
            warnings.append(f"{dev}: Keine Lese-/Schreibrechte")
        elif probe_serial:
            try:
                import serial  # type: ignore[import-untyped]

                with serial.Serial(dev, 115200, timeout=timeout_sec, write_timeout=timeout_sec) as ser:
                    ser.reset_input_buffer()
                    ser.write(b"info\r\n")
                    ser.flush()
                    time.sleep(min(0.6, timeout_sec))
                    data = ser.read(2048)
                bytes_received = len(data)
                if bytes_received == 0:
                    status = "UNRESPONSIVE_ZERO_BYTES"
                    diagnosis = (
                        "0 Bytes empfangen – ESP32-C5 evtl. eingefroren oder Bridge/5V-GPIO aus. "
                        "RST am ESP32-C5 drücken oder 5V on GPIO kurz AUS → AN schalten."
                    )
                    warnings.append(f"{dev}: 0-Byte-Freeze / keine UART-Antwort")
                else:
                    txt = data.decode("utf-8", errors="replace")
                    status = "HEALTHY"
                    m_ram = re.search(r"RAM Free:\s*(\d+)", txt, re.IGNORECASE)
                    if m_ram:
                        ram_free_bytes = int(m_ram.group(1))
                    m_fw = re.search(r"Firmware:\s*([^\r\n]+)", txt, re.IGNORECASE)
                    if m_fw:
                        firmware = m_fw.group(1).strip()[:80]
                    diagnosis = "Sensor antwortet aktiv und gesund."
            except Exception as exc:  # noqa: BLE001
                status = "PROBE_ERROR"
                diagnosis = f"Serial-Probe fehlgeschlagen: {str(exc)[:120]}"
                warnings.append(f"{dev}: Probe-Fehler")

        sensors.append(
            {
                "device": dev,
                "hint": hint,
                "description": str(p.get("description") or ""),
                "readable": readable,
                "writable": writable,
                "status": status,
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
