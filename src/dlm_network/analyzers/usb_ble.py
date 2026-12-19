"""CTF-Analyzer-Plugin: USB-HID-Keyboard-Scancode-Decoder & BLE/Bluetooth-ATT-Triage.

Typischer CTF-PCAP-Klassiker:
- Erkennt USB-HID-Interrupt-Transfers (`usb.capdata` / `usbhid.data`) und dekodiert
  8-Byte-Boot-Keyboard-Reports (inkl. Shift-Modifier, Backspace, Enter, Sonderzeichen)
  direkt in lesbaren Klartext.
- Erkennt Bluetooth-Low-Energy-ATT-Operationen (`btatt.handle`, `btatt.value`) und versucht
  ASCII-Dekodierung geschriebener/gelesener Charakteristiken.
"""

from __future__ import annotations

from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe, try_decode_ascii

# USB HID Usage IDs (US-QWERTY Standard-Tastatur-Scancodes)
USB_HID_NORMAL: dict[int, str] = {
    0x04: "a", 0x05: "b", 0x06: "c", 0x07: "d", 0x08: "e", 0x09: "f", 0x0A: "g",
    0x0B: "h", 0x0C: "i", 0x0D: "j", 0x0E: "k", 0x0F: "l", 0x10: "m", 0x11: "n",
    0x12: "o", 0x13: "p", 0x14: "q", 0x15: "r", 0x16: "s", 0x17: "t", 0x18: "u",
    0x19: "v", 0x1A: "w", 0x1B: "x", 0x1C: "y", 0x1D: "z",
    0x1E: "1", 0x1F: "2", 0x20: "3", 0x21: "4", 0x22: "5", 0x23: "6", 0x24: "7",
    0x25: "8", 0x26: "9", 0x27: "0",
    0x28: "\n", 0x2B: "\t", 0x2C: " ",
    0x2D: "-", 0x2E: "=", 0x2F: "[", 0x30: "]", 0x31: "\\",
    0x33: ";", 0x34: "'", 0x35: "`", 0x36: ",", 0x37: ".", 0x38: "/",
}

USB_HID_SHIFT: dict[int, str] = {
    0x04: "A", 0x05: "B", 0x06: "C", 0x07: "D", 0x08: "E", 0x09: "F", 0x0A: "G",
    0x0B: "H", 0x0C: "I", 0x0D: "J", 0x0E: "K", 0x0F: "L", 0x10: "M", 0x11: "N",
    0x12: "O", 0x13: "P", 0x14: "Q", 0x15: "R", 0x16: "S", 0x17: "T", 0x18: "U",
    0x19: "V", 0x1A: "W", 0x1B: "X", 0x1C: "Y", 0x1D: "Z",
    0x1E: "!", 0x1F: "@", 0x20: "#", 0x21: "$", 0x22: "%", 0x23: "^", 0x24: "&",
    0x25: "*", 0x26: "(", 0x27: ")",
    0x28: "\n", 0x2B: "\t", 0x2C: " ",
    0x2D: "_", 0x2E: "+", 0x2F: "{", 0x30: "}", 0x31: "|",
    0x33: ":", 0x34: '"', 0x35: "~", 0x36: "<", 0x37: ">", 0x38: "?",
}


def decode_usb_hid_keyboard_reports(reports: list[bytes]) -> str:
    """Dekodiert eine Folge von 8-Byte-USB-HID-Keyboard-Reports in rekonstruierten Klartext."""
    buf: list[str] = []
    prev_keys: set[int] = set()

    for rep in reports:
        if len(rep) < 8:
            continue
        modifier = rep[0]
        shift = bool(modifier & 0x22)  # Left Shift (0x02) oder Right Shift (0x20)
        keys = [k for k in rep[2:8] if k != 0]
        key_set = set(keys)

        for k in keys:
            # Nur neu gedrückte Tasten ausgeben (Key-Hold entprellen)
            if k in prev_keys:
                continue
            if k == 0x2A:  # Backspace
                if buf:
                    buf.pop()
                continue
            ch = USB_HID_SHIFT.get(k) if shift else USB_HID_NORMAL.get(k)
            if ch is not None:
                buf.append(ch)
        prev_keys = key_set

    return "".join(buf)


class USBBLEAnalyzer(BaseAnalyzer):
    name = "usb_ble"
    title = "USB-HID-Keystrokes & BLE/Bluetooth-ATT-Triage"
    description = "Dekodiert USB-HID-Tastatur-Scancodes (inkl. Shift) und BLE-ATT-Charakteristiken"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # 1. USB HID Reports (`usbhid.data` oder `usb.capdata`)
        usb_reports: list[bytes] = []
        for flt, fld in [("usbhid.data", "usbhid.data"), ("usb.capdata", "usb.capdata")]:
            rows = ctx.run_tshark_fields(flt, [fld])
            if rows:
                for (hex_val,) in rows:
                    raw = hex_to_bytes_safe(hex_val)
                    if raw and len(raw) == 8:
                        usb_reports.append(raw)
                if usb_reports:
                    break

        decoded_keystrokes = decode_usb_hid_keyboard_reports(usb_reports) if usb_reports else ""

        # 2. BLE / Bluetooth ATT
        ble_ops: list[dict[str, str]] = []
        ble_seen: set[tuple[str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "btatt.value",
            ["frame.number", "btatt.opcode", "btatt.handle", "btatt.value"],
        ):
            frame, op, handle, val_hex = row
            raw = hex_to_bytes_safe(val_hex)
            ascii_txt = try_decode_ascii(raw, 0.7) if raw else None
            sig = (op, handle, val_hex[:64])
            if sig in ble_seen:
                continue
            ble_seen.add(sig)
            ble_ops.append(
                {
                    "frame": frame,
                    "opcode": op,
                    "handle": handle,
                    "value_hex": val_hex[:120],
                    "value_ascii": ascii_txt or "",
                }
            )

        return {
            "usb_hid_reports": len(usb_reports),
            "usb_decoded_text": decoded_keystrokes[:1000],
            "ble_att_count": len(ble_ops),
            "ble_att_operations": ble_ops[:100],
        }
