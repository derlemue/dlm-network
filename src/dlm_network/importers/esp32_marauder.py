"""Passiver Flipper-Zero- & ESP32-Marauder-Importer (`src/dlm_network/importers/esp32_marauder.py`).

Unterstützt rein passive / lesende Sensor-Daten ohne Deauth, Jamming oder Paket-Injektion:
1. Parser für ESP32-Marauder-Serial-Logs (`scanap`, `scansta`, `sniffbeacon`, `sniffprobe`,
   `sniffbt`, `list -a`, `list -s`, `list -b`), CSV- und JSON/JSONL-Exporte.
2. Parser für Flipper-Zero-Metadaten (`.sub`, `.nfc`, `.rfid` — nur passive Inventar-Infos).
3. Optionaler Live-USB-Serial-Capture via `pyserial` mit strikter Allowlist rein passiver Befehle.
4. Nahtlose Zusammenführung (`--merge`) in bestehende `dlm-network` `summary.json`-Berichte.
"""

from __future__ import annotations

import copy
import json
import logging
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger("dlm_network.importers.esp32_marauder")

# Strikt passive / lesende & defensive WIDS-Allowlist — keinerlei Angriffs-/Deauth-/Spam-/Evil-Portal-/Injektionskommandos erlaubt
ALLOWED_PASSIVE_COMMANDS: set[str] = {
    "scanap",
    "scansta",
    "scanall",           # Dual-Band AP + Station passive Inventur
    "sniffbeacon",
    "sniffprobe",
    "sniffbt",
    "sniffbt -t airtag",   # Rein defensives BLE-Tracker-Erkennen (Apple AirTag / FindMy)
    "sniffbt -t flipper",  # Rein defensives Flipper-Zero-BLE-Beacon-Erkennen
    "sniffbt -t flock",    # Rein defensives Flock-Safety-/ALPR-BLE-Erkennen
    "sniffdeauth",       # Rein defensives WIDS: ERKENNT eingehende Deauth/Disassoc-Frames (sendet niemals!)
    "sniffskim",         # Rein defensives BLE-Skimmer-Erkennen
    "sniffesp",          # Passives Erkennen von ESP-/IoT-Geräten
    "sniffpwn",          # Rein defensives WIDS: erkennt Pwnagotchi-Beacons
    "sniffpinescan",     # Rein defensives WIDS: erkennt Wi-Fi-Pineapple-Signaturen
    "sniffmultissid",    # Rein defensives WIDS: erkennt Multi-SSID-/Beacon-Anomalien
    "packetcount",       # Passive 802.11-Frame-Zähler-Telemetrie
    "sigmon",            # Passiver RSSI-Signalmonitor
    "mactrack",          # Passive MAC-/RSSI-Präsenztelemetrie
    "gpsdata",           # Passives Auslesen von GPS-Koordinaten (optionales Tagging)
    "gps",               # Passiver GPS-Status / Fix
    "nmea",              # Passiver NMEA-Stream
    "info",              # Lesende Firmware-/Hardware-Info
    "settings",          # Lesende Konfigurationsanzeige
    "channel",           # Lesende Kanalabfrage
    "list -a",
    "list -s",
    "list -b",
    "list -c",
    "list -t",           # Lesende AirTag-/Tracker-Liste
    "list -i",           # Lesende IP-Liste (falls vorhanden)
    "list -p",           # Lesende Probe-/Partner-Liste
    "stopscan",
}

_MAC_RE = r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
# Variante 1: Optional "RSSI:" -> "-60 Ch: 6 BSSID: aa:bb:cc:dd:ee:ff ESSID: MyNet" (ESP32 / ESP32-C5 Marauder!)
_AP_KV_RE = re.compile(
    rf"(?:RSSI:\s*)?(?P<rssi>-\d{{1,3}})\s+Ch(?:annel)?:\s*(?P<ch>\d+).*?BSSID:\s*(?P<bssid>{_MAC_RE})(?:.*?ESSID:\s*(?P<ssid>.*))?",
    re.IGNORECASE,
)
# Variante 2: [0][CH:6] aa:bb:cc:dd:ee:ff -62 "MyNet"  oder  (0) aa:bb:cc:dd:ee:ff -62 [CH:6] MyNet
_AP_BRACKET_RE = re.compile(
    rf"CH[:\s]*(?P<ch>\d+)[^0-9a-fA-F]*?(?P<bssid>{_MAC_RE})\s+(?P<rssi>-?\d+)\s*(?:dBm)?\s*[\"' ]*(?P<ssid>[^\"'\r\n]*)",
    re.IGNORECASE,
)
# Variante 3a: Reale ESP32-C5-Marauder `sniffprobe`-Ausgabe:
# "-71 Ch: 5 Client: 02:11:22:33:44:07 Requesting: Example-CorpNet"
# "-87 Ch: 4 Client: 8a:6e:29:ba:38:69 Requesting: "
_PROBE_KV_RE = re.compile(
    rf"(?:RSSI:\s*)?(?P<rssi>-\d{{1,3}})\s+Ch(?:annel)?:\s*(?P<ch>\d+)\s+Client:\s*(?P<client>{_MAC_RE})\s+Requesting:\s*(?P<ssid>.*)",
    re.IGNORECASE,
)
# Variante 3b: Probe-Request / Station: Probe: aa:bb:cc:dd:ee:ff -> "CorpWiFi" RSSI: -70
_PROBE_RE = re.compile(
    rf"(?:Probe|STA|Client)\s*[:\-]?\s*(?P<client>{_MAC_RE})\s*(?:->|probed|SSID[:=])\s*[\"']?(?P<ssid>[^\"'\r\n,]+)[\"']?(?:.*?RSSI[:=]\s*(?P<rssi>-?\d+))?",
    re.IGNORECASE,
)
# Variante 4a: Reale ESP32-C5-Marauder `sniffbt`-Ausgabe (alle BLE-Einträge auf einer Zeile ohne Zeilenumbrüche!):
# "> -62 Device: 7C:44:F0:A5:4A:D7-91 Device: SensorBLE-01-75 Device: Headset-LE-36 Device: DemoFlipper"
_BLE_CONCAT_RE = re.compile(
    r"(?P<rssi>-\d{1,3})\s+Device:\s+(?P<val>[^\r\n]+?)(?=(?:-\d{1,3}\s+Device:)|$)"
)
_EXACT_MAC_RE = re.compile(rf"^{_MAC_RE}$")
_BLE_NOISE_TAIL_RE = re.compile(
    r"\s*(?:Stopping\s+(?:BT|BLE|WiFi|scan).*|Starting\s+.*|Failed\s+to\s+.*|list\s+-[asb]|stopscan|>+\s*)$",
    re.IGNORECASE,
)
# Variante 4b: BLE: Device: aa:bb:cc:dd:ee:ff RSSI: -75 Name: AirTag / Beacon
_BLE_RE = re.compile(
    rf"(?:BLE|BT|Device)\s*[:\-]?\s*(?P<mac>{_MAC_RE})(?:.*?RSSI[:=]\s*(?P<rssi>-?\d+))?(?:.*?Name[:=]\s*(?P<name>[^\r\n,]+))?",
    re.IGNORECASE,
)
# Variante 5: Einfache AP/Beacon-Zeile: aa:bb:cc:dd:ee:ff  -68  MySSID  (oder "[49] aa:bb:cc:dd:ee:ff -56:")
_AP_SIMPLE_RE = re.compile(
    rf"^\s*(?:\[\d+\]\s*)?(?P<bssid>{_MAC_RE})\s+(?P<rssi>-\d{{1,3}})\s*(?:dBm)?\s*:?\s*(?P<ssid>.+)?$"
)


def _is_hidden_or_noise_ssid(raw_ssid: str, bssid: str) -> bool:
    """True für leere, BSSID-identische oder reine Satzzeichen-/Platzhalter-SSIDs (z. B. ':')."""
    s = (raw_ssid or "").replace("\x00", "").strip().strip('"').strip("'")
    if not s:
        return True
    if s.lower() == bssid.lower():
        return True
    if s.lower() in ("<hidden>", "hidden", "(hidden)", "(versteckt)", "<unknown>", "unknown"):
        return True
    return not any(ch.isalnum() for ch in s)
# Variante 6: Defensives WIDS — Deauth-/Disassoc-Erkennung (`sniffdeauth`)
_DEAUTH_ALERT_RE = re.compile(
    rf"(?:deauth|disassoc).*?(?:src[:=\s]*|from\s*)?(?P<src>{_MAC_RE})(?:.*?(?:dst|to)[:=\s]*(?P<dst>{_MAC_RE}))?(?:.*?(?:reason|code)[:=\s]*(?P<reason>\d+))?",
    re.IGNORECASE,
)
# Variante 7: Defensives BLE-Skimmer-Erkennen (`sniffskim`)
_SKIM_ALERT_RE = re.compile(
    rf"(?:skimmer|hc-0[356]|rn-42).*?(?P<mac>{_MAC_RE})?(?:.*?rssi[:=\s]*(?P<rssi>-\d{{1,3}}))?",
    re.IGNORECASE,
)
# Variante 8: Passives GPS-Tagging (`gpsdata`)
_GPS_RE = re.compile(
    r"lat[:=\s]*(?P<lat>-?\d{1,2}\.\d+)[,\s]+(?:lon|lng)[:=\s]*(?P<lon>-?\d{1,3}\.\d+)",
    re.IGNORECASE,
)


def is_marauder_or_flipper_text(head: str, suffix: str = "") -> bool:
    """Heuristik für Zweig `A3.4` in `dlm-network auto` (erkennt Marauder-Logs & Flipper-Dateien)."""
    suf = suffix.lower()
    if suf in (".sub", ".nfc", ".rfid", ".ir", ".ibtn"):
        return True
    low = head.lower()
    markers = (
        "esp32 marauder",
        "marauder",
        "file: flipper subghz",
        "file: flipper nfc",
        "file: flipper rfid",
        "rssi:",
    )
    if any(m in low for m in markers) and ("bssid:" in low or "essid:" in low or "flipper" in low or "ble" in low):
        return True
    if "bssid:" in low and "rssi:" in low:
        return True
    if "sniffprobe" in low or "sniffbeacon" in low or "sniffbt" in low:
        return True
    return False


def detect_serial_ports() -> list[dict[str, str]]:
    """Listet angeschlossene USB-Serial-Ports (Flipper Zero / ESP32 Marauder) rein lesend auf."""
    ports: list[dict[str, str]] = []
    try:
        from serial.tools import list_ports  # type: ignore[import-untyped]

        for p in list_ports.comports():
            desc = str(p.description or "")
            hwid = str(p.hwid or "")
            hint = ""
            low = (desc + " " + hwid).lower()
            if "flipper" in low or "0483:5740" in low:
                hint = "Flipper Zero"
            elif any(k in low for k in ("cp210", "ch340", "ch910", "esp32", "espressif", "ftdi", "10c4:ea60", "1a86:")):
                hint = "ESP32 / Marauder (Verdacht)"
            ports.append({"device": p.device, "description": desc, "hwid": hwid, "hint": hint})
    except ImportError:
        for pat in ("/dev/ttyACM*", "/dev/ttyUSB*"):
            for dev in sorted(Path("/dev").glob(pat.removeprefix("/dev/"))):
                ports.append({"device": str(dev), "description": "serial device", "hwid": "", "hint": ""})
    return ports


def detect_marauder_ports() -> list[dict[str, str]]:
    """Liefert nur USB-Serial-Ports, die als Flipper Zero oder ESP32/Marauder erkannt wurden (ohne ttyS*)."""
    result: list[dict[str, str]] = []
    for p in detect_serial_ports():
        dev = str(p.get("device") or "")
        hint = str(p.get("hint") or "")
        if dev.startswith("/dev/ttyS"):
            continue
        if hint:
            result.append(p)
    return result


def _upsert_ble_entry(
    ble_devices: dict[str, dict[str, Any]],
    key: str,
    entry: dict[str, Any],
) -> None:
    """Führt BLE-Einträge zusammen, behält stärkstes RSSI und reichsten Namen/Vendor."""
    prev = ble_devices.get(key)
    if prev is None:
        entry.setdefault("seen_count", 1)
        ble_devices[key] = entry
        return
    prev["seen_count"] = int(prev.get("seen_count", 1)) + int(entry.get("seen_count", 1))
    new_rssi = entry.get("rssi")
    old_rssi = prev.get("rssi")
    if new_rssi is not None and (old_rssi is None or new_rssi > old_rssi):
        prev["rssi"] = new_rssi
    if not prev.get("name") and entry.get("name"):
        prev["name"] = entry["name"]
    if prev.get("mac") in ("", "–") and entry.get("mac") not in ("", "–"):
        prev["mac"] = entry["mac"]
    if prev.get("vendor") in ("", "Unbekannt") and entry.get("vendor") not in ("", "Unbekannt"):
        prev["vendor"] = entry["vendor"]


def _upsert_ap_entry(
    aps: dict[str, dict[str, Any]],
    bssid: str,
    entry: dict[str, Any],
) -> None:
    """Führt AP-Einträge zusammen, ohne reichere SSID/Band-Infos durch Kurzzeilen zu überschreiben."""
    prev = aps.get(bssid)
    if prev is None:
        entry.setdefault("seen_count", 1)
        aps[bssid] = entry
        return
    prev["seen_count"] = int(prev.get("seen_count", 1)) + int(entry.get("seen_count", 1))
    if (
        prev.get("hidden", True)
        and not entry.get("hidden", True)
        and entry.get("ssid")
        and not _is_hidden_or_noise_ssid(str(entry["ssid"]), bssid)
    ):
        prev["ssid"] = entry["ssid"]
        prev["hidden"] = False
    if prev.get("channel") is None and entry.get("channel") is not None:
        prev["channel"] = entry["channel"]
        prev["band"] = entry.get("band") or ("5 GHz" if int(entry["channel"]) > 14 else "2,4 GHz")
    new_rssi = entry.get("rssi")
    old_rssi = prev.get("rssi")
    if new_rssi is not None and (old_rssi is None or new_rssi > old_rssi):
        prev["rssi"] = new_rssi
    if prev.get("vendor") in ("", "Unbekannt") and entry.get("vendor") not in ("", "Unbekannt"):
        prev["vendor"] = entry["vendor"]


def _merge_parsed_marauder(target: dict[str, Any], chunk: dict[str, Any]) -> None:
    """Aggregiert ein geparstes Marauder-Ergebnis verlustfrei in ein bestehendes Gesamt-Dict."""
    aps = {a["bssid"]: dict(a) for a in target.get("access_points", []) if isinstance(a, dict) and a.get("bssid")}
    for ap in chunk.get("access_points", []):
        if isinstance(ap, dict) and ap.get("bssid"):
            _upsert_ap_entry(aps, ap["bssid"], dict(ap))

    probes: dict[tuple[str, str], dict[str, Any]] = {}
    for pr in target.get("probe_requests", []):
        if isinstance(pr, dict) and pr.get("client_mac") and pr.get("probed_ssid"):
            probes[(pr["client_mac"], pr["probed_ssid"])] = dict(pr)
    for pr in chunk.get("probe_requests", []):
        if isinstance(pr, dict) and pr.get("client_mac") and pr.get("probed_ssid"):
            key = (pr["client_mac"], pr["probed_ssid"])
            prev = probes.get(key)
            if prev is None:
                item = dict(pr)
                item.setdefault("seen_count", 1)
                probes[key] = item
            else:
                prev["seen_count"] = int(prev.get("seen_count", 1)) + int(pr.get("seen_count", 1))
                if pr.get("rssi") is not None and (prev.get("rssi") is None or pr["rssi"] > prev["rssi"]):
                    prev["rssi"] = pr["rssi"]

    ble_map: dict[str, dict[str, Any]] = {}
    for b in target.get("ble_devices", []):
        if not isinstance(b, dict):
            continue
        bmac = str(b.get("mac") or "")
        bkey = bmac.lower() if (bmac and bmac != "–") else f"name:{str(b.get('name') or '').lower()}"
        ble_map[bkey] = dict(b)
    for b in chunk.get("ble_devices", []):
        if not isinstance(b, dict):
            continue
        bmac = str(b.get("mac") or "")
        bkey = bmac.lower() if (bmac and bmac != "–") else f"name:{str(b.get('name') or '').lower()}"
        _upsert_ble_entry(ble_map, bkey, dict(b))

    pnl_map: dict[str, dict[str, Any]] = {}
    for item in probes.values():
        cmac = item["client_mac"]
        p_entry = pnl_map.setdefault(
            cmac,
            {"client_mac": cmac, "vendor": item.get("vendor", "Unbekannt"), "probed_ssids": set()},
        )
        p_entry["probed_ssids"].add(item["probed_ssid"])
    client_pnls = [
        {"client_mac": v["client_mac"], "vendor": v["vendor"], "probed_ssids": sorted(v["probed_ssids"])}
        for v in sorted(pnl_map.values(), key=lambda x: x["client_mac"])
    ]

    flip_assets = list(target.get("flipper_assets", []))
    seen_flip = {fa.get("file") for fa in flip_assets if isinstance(fa, dict)}
    for fa in chunk.get("flipper_assets", []):
        if isinstance(fa, dict) and fa.get("file") not in seen_flip:
            flip_assets.append(dict(fa))
            seen_flip.add(fa.get("file"))

    probe_clients: dict[str, dict[str, Any]] = {}
    for pc in target.get("probe_clients", []):
        if isinstance(pc, dict) and pc.get("client_mac"):
            probe_clients[pc["client_mac"]] = dict(pc)
    for pc in chunk.get("probe_clients", []):
        if isinstance(pc, dict) and pc.get("client_mac"):
            cmac = pc["client_mac"]
            prev = probe_clients.get(cmac)
            if prev is None:
                item = dict(pc)
                item.setdefault("seen_count", 1)
                probe_clients[cmac] = item
            else:
                prev["seen_count"] = int(prev.get("seen_count", 1)) + int(pc.get("seen_count", 1))
                if pc.get("rssi") is not None and (prev.get("rssi") is None or pc["rssi"] > prev["rssi"]):
                    prev["rssi"] = pc["rssi"]
                if prev.get("channel") is None and pc.get("channel") is not None:
                    prev["channel"] = pc["channel"]
                merged_ssids = set(prev.get("requested_ssids") or []) | set(pc.get("requested_ssids") or [])
                prev["requested_ssids"] = sorted(merged_ssids)

    ap_list = sorted(aps.values(), key=lambda x: (x.get("rssi") if x.get("rssi") is not None else -999), reverse=True)
    ble_list = sorted(ble_map.values(), key=lambda x: (x.get("rssi") if x.get("rssi") is not None else -999), reverse=True)
    pc_list = sorted(probe_clients.values(), key=lambda x: (x.get("rssi") if x.get("rssi") is not None else -999), reverse=True)
    band_counts = {
        "2,4 GHz": sum(1 for a in ap_list if a.get("band") == "2,4 GHz"),
        "5 GHz": sum(1 for a in ap_list if a.get("band") == "5 GHz"),
        "unknown": sum(1 for a in ap_list if a.get("band") not in ("2,4 GHz", "5 GHz")),
    }
    target.update(
        {
            "ap_count": len(ap_list),
            "hidden_ap_count": sum(1 for a in ap_list if a.get("hidden")),
            "band_counts": band_counts,
            "probe_count": len(probes),
            "probe_client_count": len(pc_list),
            "ble_count": len(ble_list),
            "named_ble_count": sum(1 for b in ble_list if b.get("name")),
            "flipper_asset_count": len(flip_assets),
            "access_points": ap_list,
            "probe_requests": list(probes.values()),
            "probe_clients": pc_list,
            "client_pnls": client_pnls,
            "ble_devices": ble_list,
            "deauth_alerts": _merge_simple_list(target.get("deauth_alerts", []), chunk.get("deauth_alerts", [])),
            "deauth_alert_count": len(_merge_simple_list(target.get("deauth_alerts", []), chunk.get("deauth_alerts", []))),
            "skimmer_alerts": _merge_simple_list(target.get("skimmer_alerts", []), chunk.get("skimmer_alerts", [])),
            "pwnagotchi_alerts": _merge_simple_list(target.get("pwnagotchi_alerts", []), chunk.get("pwnagotchi_alerts", [])),
            "pineapple_alerts": _merge_simple_list(target.get("pineapple_alerts", []), chunk.get("pineapple_alerts", [])),
            "multissid_alerts": _merge_simple_list(target.get("multissid_alerts", []), chunk.get("multissid_alerts", [])),
            "esp_nodes": _merge_simple_list(target.get("esp_nodes", []), chunk.get("esp_nodes", [])),
            "tracker_airtags": _merge_simple_list(target.get("tracker_airtags", []), chunk.get("tracker_airtags", [])),
            "tracker_flippers": _merge_simple_list(target.get("tracker_flippers", []), chunk.get("tracker_flippers", [])),
            "tracker_flock": _merge_simple_list(target.get("tracker_flock", []), chunk.get("tracker_flock", [])),
            "packet_count_samples": _merge_simple_list(target.get("packet_count_samples", []), chunk.get("packet_count_samples", []))[-30:],
            "firmware_info": target.get("firmware_info") or chunk.get("firmware_info") or "",
            "gps_points": _merge_simple_list(target.get("gps_points", []), chunk.get("gps_points", [])),
            "flipper_assets": flip_assets,
        }
    )


class MarauderBackgroundSensor:
    """Führt parallelen, rein passiven Multi-Mode-Serial-Mitschnitt über Flipper Zero / ESP32 Marauder aus.

    Wechselt zyklisch über `scanap`, `sniffbt`, `sniffprobe` und `sniffbeacon` (strikt Allowlist-geprüft)
    und speichert alle Roh-Logs unter `<run_dir>/hardware_sensors/`.
    """

    DEFAULT_MODES: tuple[str, ...] = (
        "scanap",
        "sniffbt",
        "sniffprobe",
        "sniffbeacon",
        "sniffdeauth",
        "sniffpwn",
        "sniffpinescan",
        "sniffmultissid",
        "sniffesp",
        "sniffbt -t airtag",
        "sniffbt -t flipper",
        "sniffbt -t flock",
        "sniffskim",
    )

    def __init__(
        self,
        port: str,
        run_dir: Path,
        *,
        baud: int = 115200,
        oui_lookup: Any = None,
        cycle_sec: int = 20,
        modes: Optional[tuple[str, ...]] = None,
    ) -> None:
        selected_modes = tuple((m.strip().lower() for m in (modes or self.DEFAULT_MODES)))
        for m in selected_modes:
            if m not in ALLOWED_PASSIVE_COMMANDS or m == "stopscan":
                raise ValueError(f"Sicherheits-Sperre: Unerlaubter Sensor-Modus '{m}'.")
        self.port = port
        self.run_dir = Path(run_dir)
        self.sensor_dir = self.run_dir / "hardware_sensors"
        self.baud = baud
        self.oui_lookup = oui_lookup
        self.cycle_sec = max(5, int(cycle_sec))
        self.modes = selected_modes
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self.cycles_completed = 0
        self.modes_executed: list[str] = []
        self.raw_logs: list[str] = []
        self.errors: list[str] = []
        self._combined_log_path = self.sensor_dir / "marauder_combined.log"
        self._data: dict[str, Any] = {
            "source": f"{port} (parallel multi-mode)",
            "port": port,
            "baud": baud,
            "modes": list(self.modes),
            "cycles_completed": 0,
            "modes_executed": [],
            "raw_logs": [],
            "errors": [],
            "ap_count": 0,
            "hidden_ap_count": 0,
            "band_counts": {"2,4 GHz": 0, "5 GHz": 0, "unknown": 0},
            "probe_count": 0,
            "probe_client_count": 0,
            "ble_count": 0,
            "named_ble_count": 0,
            "flipper_asset_count": 0,
            "access_points": [],
            "probe_requests": [],
            "probe_clients": [],
            "client_pnls": [],
            "ble_devices": [],
            "deauth_alerts": [],
            "deauth_alert_count": 0,
            "skimmer_alerts": [],
            "pwnagotchi_alerts": [],
            "pineapple_alerts": [],
            "multissid_alerts": [],
            "esp_nodes": [],
            "tracker_airtags": [],
            "tracker_flippers": [],
            "tracker_flock": [],
            "packet_count_samples": [],
            "firmware_info": "",
            "gps_points": [],
            "flipper_assets": [],
        }

    def start(self) -> None:
        """Startet den Hintergrund-Thread für den passiven Hardware-Mitschnitt."""
        if self._thread is not None and self._thread.is_alive():
            return
        self.sensor_dir.mkdir(parents=True, exist_ok=True)
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="marauder-sensor", daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        try:
            import serial  # type: ignore[import-untyped]
        except ImportError as exc:
            with self._lock:
                self.errors.append(f"pyserial nicht installiert: {exc}")
                self._data["errors"] = list(self.errors)
            return

        ser = None
        try:
            ser = serial.Serial(self.port, baudrate=self.baud, timeout=0.5)
            time.sleep(0.3)
            ser.reset_input_buffer()
            cycle_idx = 0
            while not self._stop_event.is_set():
                mode = self.modes[cycle_idx % len(self.modes)]
                cycle_idx += 1
                from dlm_network.utils import local_now_iso

                collected: list[str] = [
                    f"### dlm-network hardware cycle={cycle_idx} mode={mode} ts={local_now_iso()} ###"
                ]
                ser.write(b"stopscan\r\n")
                ser.flush()
                self._stop_event.wait(0.2)
                ser.reset_input_buffer()
                ser.write((mode + "\r\n").encode("ascii"))
                ser.flush()

                deadline = time.monotonic() + self.cycle_sec
                while not self._stop_event.is_set() and time.monotonic() < deadline:
                    raw = ser.readline()
                    if raw:
                        collected.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))

                # Laufenden Modus sauber stoppen & Liste abfragen
                ser.write(b"stopscan\r\n")
                ser.flush()
                time.sleep(0.2)
                if mode in ("scanap", "scanall", "sniffbeacon"):
                    ser.write(b"list -a\r\n")
                elif mode in ("scansta", "sniffprobe"):
                    ser.write(b"list -s\r\n")
                elif mode == "sniffbt":
                    ser.write(b"list -b\r\n")
                elif mode.startswith("sniffbt -t"):
                    ser.write(b"list -t\r\n")
                elif mode == "sniffmultissid":
                    ser.write(b"list -c\r\n")
                ser.flush()
                tail_deadline = time.monotonic() + 1.2
                while time.monotonic() < tail_deadline:
                    raw = ser.readline()
                    if raw:
                        collected.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))

                raw_text = "\n".join(collected) + "\n"
                log_file = self.sensor_dir / f"marauder_c{cycle_idx:03d}_{mode}.log"
                try:
                    log_file.write_text(raw_text, encoding="utf-8")
                    with self._combined_log_path.open("a", encoding="utf-8") as cf:
                        cf.write(raw_text)
                except OSError as exc:
                    logger.warning("Konnte Marauder-Cycle-Log nicht schreiben: %s", exc)

                parsed = parse_marauder_output(
                    raw_text,
                    source_name=f"{self.port}:{mode}",
                    oui_lookup=self.oui_lookup,
                )
                with self._lock:
                    _merge_parsed_marauder(self._data, parsed)
                    self.cycles_completed += 1
                    self.modes_executed.append(mode)
                    self.raw_logs.append(str(log_file))
                    self._data["cycles_completed"] = self.cycles_completed
                    self._data["modes_executed"] = list(self.modes_executed[-50:])
                    self._data["raw_logs"] = list(self.raw_logs[-50:])
                    if self._combined_log_path.is_file():
                        self._data["combined_log"] = str(self._combined_log_path)
        except Exception as exc:  # noqa: BLE001
            logger.warning("MarauderBackgroundSensor (%s) beendet mit Fehler: %s", self.port, exc)
            with self._lock:
                self.errors.append(str(exc))
                self._data["errors"] = list(self.errors)
        finally:
            if ser is not None:
                try:
                    ser.write(b"stopscan\r\n")
                    ser.flush()
                    time.sleep(0.1)
                    # Abschließende lesende Firmware-/Hardware-Info abfragen (verzögert Cycle 1 nicht)
                    ser.write(b"info\r\n")
                    ser.flush()
                    info_lines: list[str] = []
                    info_dl = time.monotonic() + 1.0
                    while time.monotonic() < info_dl:
                        raw_i = ser.readline()
                        if not raw_i:
                            break
                        info_lines.append(raw_i.decode("utf-8", errors="replace").rstrip("\r\n"))
                    info_txt = " | ".join(
                        ln.strip() for ln in info_lines if ln.strip() and not ln.strip().startswith(("#", ">"))
                    )
                    if info_txt:
                        with self._lock:
                            self._data["firmware_info"] = info_txt[:300]
                except Exception:  # noqa: BLE001
                    pass
                try:
                    ser.close()
                except Exception:  # noqa: BLE001
                    pass

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._data)

    def stop(self, timeout: float = 6.0) -> dict[str, Any]:
        """Signalisiert dem Hintergrund-Thread das Ende und liefert alle aggregierten Sensordaten."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        return self.get_snapshot()


def capture_marauder_serial(
    port: str,
    baud: int = 115200,
    duration_sec: int = 15,
    command: str = "scanap",
) -> str:
    """Liest passiv Serial-Ausgaben von ESP32 Marauder / Flipper Zero über `pyserial` aus."""
    cmd_norm = command.strip().lower()
    if cmd_norm not in ALLOWED_PASSIVE_COMMANDS:
        allowed_txt = ", ".join(sorted(ALLOWED_PASSIVE_COMMANDS))
        raise ValueError(
            f"Sicherheits-Sperre: Nur rein passive Marauder-Befehle erlaubt ({allowed_txt}), erhalten: '{command}'."
        )
    try:
        import serial  # type: ignore[import-untyped]
    except ImportError as exc:
        raise RuntimeError(
            "'pyserial' ist nicht installiert. Bitte installieren (z. B. `pip install pyserial`) "
            "oder gespeicherte Logdatei übergeben."
        ) from exc

    collected: list[str] = []
    with serial.Serial(port, baudrate=baud, timeout=1.0) as ser:
        time.sleep(0.3)
        ser.reset_input_buffer()
        ser.write((cmd_norm + "\r\n").encode("ascii"))
        ser.flush()
        deadline = time.monotonic() + max(1, duration_sec)
        while time.monotonic() < deadline:
            raw = ser.readline()
            if raw:
                collected.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
        # Laufenden passiven Scan sauber stoppen und Liste anfordern
        ser.write(b"stopscan\r\n")
        time.sleep(0.25)
        if cmd_norm in ("scanap", "sniffbeacon"):
            ser.write(b"list -a\r\n")
        elif cmd_norm in ("scansta", "sniffprobe"):
            ser.write(b"list -s\r\n")
        elif cmd_norm == "sniffbt":
            ser.write(b"list -b\r\n")
        ser.flush()
        tail_deadline = time.monotonic() + 1.5
        while time.monotonic() < tail_deadline:
            raw = ser.readline()
            if raw:
                collected.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
    return "\n".join(collected) + "\n"


def _merge_simple_list(base_l: list[Any], new_l: list[Any]) -> list[Any]:
    out: list[Any] = list(base_l or [])
    seen = {json.dumps(x, sort_keys=True, ensure_ascii=False) for x in out}
    for item in (new_l or []):
        sig = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if sig not in seen:
            out.append(item)
            seen.add(sig)
    return out


def _parse_flipper_asset_file(text: str, filename: str) -> Optional[dict[str, Any]]:
    """Extrahiert rein passive Metadaten aus Flipper-`.sub`, `.nfc`, `.rfid`, `.ir` oder `.ibtn`-Dateien."""
    first = text.splitlines()[0].strip() if text.splitlines() else ""
    if not first.lower().startswith("filetype:"):
        return None
    kv: dict[str, str] = {"file": filename}
    for line in text.splitlines()[:40]:
        if ":" in line:
            k, v = line.split(":", 1)
            k_clean = k.strip().lower()
            if k_clean in ("filetype", "version", "frequency", "preset", "protocol", "device type", "uid", "key type", "name", "type", "address", "command"):
                kv[k_clean] = v.strip()
    return kv


def parse_marauder_output(raw_text: str, source_name: str = "marauder.log", oui_lookup: Any = None) -> dict[str, Any]:
    """Parst ESP32-Marauder-Serial-Logs, JSON/JSONL oder Flipper-Zero-Metadaten strukturiert."""
    aps: dict[str, dict[str, Any]] = {}
    probes: dict[tuple[str, str], dict[str, Any]] = {}
    probe_clients: dict[str, dict[str, Any]] = {}
    ble_devices: dict[str, dict[str, Any]] = {}
    deauth_alerts: list[dict[str, Any]] = []
    skimmer_alerts: list[dict[str, Any]] = []
    pwnagotchi_alerts: list[dict[str, Any]] = []
    pineapple_alerts: list[dict[str, Any]] = []
    multissid_alerts: list[dict[str, Any]] = []
    esp_nodes: list[dict[str, Any]] = []
    tracker_airtags: list[dict[str, Any]] = []
    tracker_flippers: list[dict[str, Any]] = []
    tracker_flock: list[dict[str, Any]] = []
    packet_count_samples: list[dict[str, Any]] = []
    gps_points: list[dict[str, float]] = []
    flipper_assets: list[dict[str, Any]] = []
    src_low = source_name.lower()

    def _vendor(mac: str) -> str:
        if oui_lookup is not None:
            try:
                return str(oui_lookup.lookup(mac))
            except Exception:  # noqa: BLE001
                pass
        return "Unbekannt"

    # Flipper .sub / .nfc / .rfid Spezialformat
    flip_meta = _parse_flipper_asset_file(raw_text, source_name)
    if flip_meta:
        flipper_assets.append(flip_meta)

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # 1. JSON / JSONL Einträge (z. B. exportierte Serial-Streams)
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    kind = str(obj.get("type") or obj.get("kind") or "").lower()
                    if kind in ("ble", "bt") or ("ble" in obj):
                        mac = str(obj.get("mac") or obj.get("addr") or "").lower()
                        if mac:
                            ble_devices[mac] = {
                                "mac": mac,
                                "rssi": obj.get("rssi"),
                                "name": str(obj.get("name") or ""),
                                "vendor": _vendor(mac),
                            }
                            continue
                    if kind in ("probe", "sta", "client") or "probed_ssid" in obj:
                        cmac = str(obj.get("client_mac") or obj.get("mac") or "").lower()
                        ssid = str(obj.get("probed_ssid") or obj.get("ssid") or "").strip()
                        if cmac and ssid:
                            probes[(cmac, ssid)] = {
                                "client_mac": cmac,
                                "probed_ssid": ssid,
                                "rssi": obj.get("rssi"),
                                "vendor": _vendor(cmac),
                            }
                            continue
                    bssid = str(obj.get("bssid") or "").lower()
                    if bssid:
                        aps[bssid] = {
                            "bssid": bssid,
                            "ssid": str(obj.get("ssid") or obj.get("essid") or "").strip(),
                            "channel": int(obj["channel"]) if str(obj.get("channel", "")).isdigit() else None,
                            "rssi": int(obj["rssi"]) if obj.get("rssi") is not None else None,
                            "vendor": _vendor(bssid),
                        }
                        continue
            except (json.JSONDecodeError, ValueError):
                pass

        # 2. AP-Zeile (Key-Value-Format inkl. realer ESP32/ESP32-C5-Marauder-Ausgabe)
        m_ap = _AP_KV_RE.search(line)
        if m_ap:
            bssid = m_ap.group("bssid").lower()
            raw_ssid = (m_ap.group("ssid") or "").replace("\x00", "").strip().strip('"').strip("'")
            is_hidden = _is_hidden_or_noise_ssid(raw_ssid, bssid)
            ssid = "" if is_hidden else raw_ssid
            ch_val = int(m_ap.group("ch"))
            _upsert_ap_entry(
                aps,
                bssid,
                {
                    "bssid": bssid,
                    "ssid": ssid,
                    "hidden": is_hidden,
                    "channel": ch_val,
                    "band": "5 GHz" if ch_val > 14 else "2,4 GHz",
                    "rssi": int(m_ap.group("rssi")),
                    "vendor": _vendor(bssid),
                },
            )
            continue

        # 3. AP-Zeile ([CH:x] bssid rssi ssid) — bestehendes reicheres AP-Objekt nicht überschreiben
        m_br = _AP_BRACKET_RE.search(line)
        if m_br:
            bssid = m_br.group("bssid").lower()
            raw_ssid = (m_br.group("ssid") or "").replace("\x00", "").strip().strip('"').strip("'")
            ch_val = int(m_br.group("ch"))
            is_hidden = _is_hidden_or_noise_ssid(raw_ssid, bssid)
            _upsert_ap_entry(
                aps,
                bssid,
                {
                    "bssid": bssid,
                    "ssid": "" if is_hidden else raw_ssid,
                    "hidden": is_hidden,
                    "channel": ch_val,
                    "band": "5 GHz" if ch_val > 14 else "2,4 GHz",
                    "rssi": int(m_br.group("rssi")),
                    "vendor": _vendor(bssid),
                },
            )
            continue

        # 4a. Reale ESP32-C5-Marauder `sniffprobe`-Zeile ("-71 Ch: 5 Client: xx:xx:... Requesting: Example-CorpNet")
        m_pkv = _PROBE_KV_RE.search(line)
        if m_pkv:
            cmac = m_pkv.group("client").lower()
            ch_val = int(m_pkv.group("ch"))
            rssi_val = int(m_pkv.group("rssi"))
            ssid = (m_pkv.group("ssid") or "").replace("\x00", "").strip().strip('"').strip("'")
            pc = probe_clients.setdefault(
                cmac,
                {
                    "client_mac": cmac,
                    "channel": ch_val,
                    "band": "5 GHz" if ch_val > 14 else "2,4 GHz",
                    "rssi": rssi_val,
                    "vendor": _vendor(cmac),
                    "requested_ssids": [],
                    "seen_count": 0,
                },
            )
            pc["seen_count"] = int(pc["seen_count"]) + 1
            if rssi_val > int(pc["rssi"]):
                pc["rssi"] = rssi_val
            if ssid and ssid not in pc["requested_ssids"]:
                pc["requested_ssids"].append(ssid)
                pc["requested_ssids"].sort()
            if ssid:
                key = (cmac, ssid)
                prev_pr = probes.get(key)
                if prev_pr is None:
                    probes[key] = {
                        "client_mac": cmac,
                        "probed_ssid": ssid,
                        "channel": ch_val,
                        "rssi": rssi_val,
                        "vendor": _vendor(cmac),
                        "seen_count": 1,
                    }
                else:
                    prev_pr["seen_count"] = int(prev_pr.get("seen_count", 1)) + 1
                    if rssi_val > (prev_pr.get("rssi") if prev_pr.get("rssi") is not None else -999):
                        prev_pr["rssi"] = rssi_val
            continue

        # 4b. Client Probe Request / Station
        m_pr = _PROBE_RE.search(line)
        if m_pr:
            cmac = m_pr.group("client").lower()
            ssid = m_pr.group("ssid").strip().strip('"').strip("'")
            if ssid:
                probes[(cmac, ssid)] = {
                    "client_mac": cmac,
                    "probed_ssid": ssid,
                    "rssi": int(m_pr.group("rssi")) if m_pr.group("rssi") else None,
                    "vendor": _vendor(cmac),
                }
            continue

        # 5a. Konkatenierte ESP32-C5-Marauder `sniffbt`-Zeile ("-62 Device: <MAC|NAME>-91 Device: <NAME>...")
        concat_matches = list(_BLE_CONCAT_RE.finditer(line))
        if concat_matches:
            low_concat = line.lower()
            if "sniffbt -t airtag" in src_low or "airtag" in low_concat:
                tracker_airtags.append({"raw": line[:160]})
            elif "sniffbt -t flock" in src_low or "flock" in low_concat:
                tracker_flock.append({"raw": line[:160]})
            elif "sniffbt -t flipper" in src_low or "flipper" in low_concat:
                tracker_flippers.append({"raw": line[:160]})
            for cm in concat_matches:
                rssi_val = int(cm.group("rssi"))
                raw_val = _BLE_NOISE_TAIL_RE.sub("", cm.group("val").replace("\x00", "")).strip()
                if not raw_val:
                    continue
                if _EXACT_MAC_RE.match(raw_val):
                    mac = raw_val.lower()
                    _upsert_ble_entry(
                        ble_devices,
                        mac,
                        {
                            "mac": mac,
                            "rssi": rssi_val,
                            "name": "",
                            "vendor": _vendor(mac),
                        },
                    )
                else:
                    # Reiner BLE-Advertising-Gerätename (z. B. "SensorBLE-01", "Headset-LE", "DemoFlipper")
                    key = f"name:{raw_val.lower()}"
                    _upsert_ble_entry(
                        ble_devices,
                        key,
                        {
                            "mac": "–",
                            "rssi": rssi_val,
                            "name": raw_val,
                            "vendor": "BLE-Advertising (Name)",
                        },
                    )
            continue

        # 5b. BLE Device / Beacon (klassisches Einzelzeilen-Format)
        m_ble = _BLE_RE.search(line)
        if m_ble:
            mac = m_ble.group("mac").lower()
            _upsert_ble_entry(
                ble_devices,
                mac,
                {
                    "mac": mac,
                    "rssi": int(m_ble.group("rssi")) if m_ble.group("rssi") else None,
                    "name": (m_ble.group("name") or "").strip(),
                    "vendor": _vendor(mac),
                },
            )
            continue

        # 6a. Defensives WIDS: Eingehende Deauth-/Disassoc-Frames (`sniffdeauth`)
        m_da = _DEAUTH_ALERT_RE.search(line)
        if m_da and not line.lower().startswith(("starting", "stopping", "#")):
            deauth_alerts.append(
                {
                    "src_mac": m_da.group("src").lower(),
                    "dst_mac": (m_da.group("dst") or "").lower(),
                    "reason": int(m_da.group("reason")) if m_da.group("reason") else None,
                    "raw": line[:160],
                }
            )
            continue

        # 6b. Defensives BLE-Skimmer-Erkennen (`sniffskim`)
        low_ln = line.lower()
        _is_status_noise = any(
            tok in low_ln
            for tok in (
                "starting ",
                "stopping ",
                "stop with stopscan",
                "failed to set",
                "successfully set",
                "ram free:",
                "firmware:",
                "esp-idf:",
                "wsl bypass:",
                "station mac:",
                "ap mac:",
                "softap mac:",
            )
        ) or bool(_EXACT_MAC_RE.match(line.strip()))

        m_sk = _SKIM_ALERT_RE.search(line)
        if not _is_status_noise and m_sk and ("skimmer" in low_ln or "hc-0" in low_ln or "rn-42" in low_ln):
            skimmer_alerts.append(
                {
                    "mac": (m_sk.group("mac") or "").lower(),
                    "rssi": int(m_sk.group("rssi")) if m_sk.group("rssi") else None,
                    "raw": line[:160],
                }
            )
            continue

        # 6b2. Erweiterte ESP32-C5 WIDS- & Tracker-Erkennung (rein passiv/defensiv, frei von Boot-/Status-Rauschen!)
        if not _is_status_noise and not low_ln.startswith(("#", ">", "###")):
            if "pwnagotchi" in low_ln or ("sniffpwn" in src_low and "de:ad:be:ef" in low_ln):
                pwnagotchi_alerts.append({"raw": line[:160]})
                continue
            if "pineapple" in low_ln or (
                "sniffpinescan" in src_low and ("detected" in low_ln or "found" in low_ln or "bssid:" in low_ln)
            ):
                pineapple_alerts.append({"raw": line[:160]})
                continue
            if "multissid" in src_low and ("anomaly" in low_ln or "detected" in low_ln or "beacon" in low_ln):
                multissid_alerts.append({"raw": line[:160]})
                continue
            if "sniffesp" in src_low and re.search(_MAC_RE, line):
                esp_nodes.append({"raw": line[:160]})
                continue
            if "airtag" in low_ln or (
                "sniffbt -t airtag" in src_low and ("device:" in low_ln or "mac:" in low_ln)
            ):
                tracker_airtags.append({"raw": line[:160]})
                continue
            if "flock" in low_ln or (
                "sniffbt -t flock" in src_low and ("device:" in low_ln or "mac:" in low_ln)
            ):
                tracker_flock.append({"raw": line[:160]})
                continue
            if ("sniffbt -t flipper" in src_low or "flipper" in low_ln) and ("device:" in low_ln or "mac:" in low_ln):
                tracker_flippers.append({"raw": line[:160]})
                continue
            m_pcnt = re.search(r"(?:mgmt|ctrl|data|packets?)[:=\s]+(\d+)", low_ln)
            if "packetcount" in src_low and m_pcnt:
                packet_count_samples.append({"raw": line[:160], "value": int(m_pcnt.group(1))})
                continue

        # 6c. Passives GPS-Tagging (`gpsdata`)
        m_gps = _GPS_RE.search(line)
        if m_gps:
            try:
                gps_points.append({"lat": float(m_gps.group("lat")), "lon": float(m_gps.group("lon"))})
            except ValueError:
                pass
            continue

        # 7. Einfache AP-Zeile: MAC  RSSI  SSID
        m_sm = _AP_SIMPLE_RE.match(line)
        if m_sm:
            bssid = m_sm.group("bssid").lower()
            raw_ssid = (m_sm.group("ssid") or "").replace("\x00", "").strip().strip('"').strip("'")
            is_hidden = _is_hidden_or_noise_ssid(raw_ssid, bssid)
            _upsert_ap_entry(
                aps,
                bssid,
                {
                    "bssid": bssid,
                    "ssid": "" if is_hidden else raw_ssid,
                    "hidden": is_hidden,
                    "channel": None,
                    "band": "unknown",
                    "rssi": int(m_sm.group("rssi")),
                    "vendor": _vendor(bssid),
                },
            )

    # Client-PNLs je Client-MAC gruppieren (kompatibel zu wifi_frames-Plugin)
    pnl_map: dict[str, dict[str, Any]] = {}
    for item in probes.values():
        cmac = item["client_mac"]
        entry = pnl_map.setdefault(
            cmac,
            {"client_mac": cmac, "vendor": item["vendor"], "probed_ssids": set()},
        )
        entry["probed_ssids"].add(item["probed_ssid"])
    client_pnls = [
        {"client_mac": v["client_mac"], "vendor": v["vendor"], "probed_ssids": sorted(v["probed_ssids"])}
        for v in sorted(pnl_map.values(), key=lambda x: x["client_mac"])
    ]

    ap_list = sorted(aps.values(), key=lambda x: (x.get("rssi") if x.get("rssi") is not None else -999), reverse=True)
    ble_list = sorted(ble_devices.values(), key=lambda x: (x.get("rssi") if x.get("rssi") is not None else -999), reverse=True)
    pc_list = sorted(probe_clients.values(), key=lambda x: (x.get("rssi") if x.get("rssi") is not None else -999), reverse=True)
    band_counts = {
        "2,4 GHz": sum(1 for a in ap_list if a.get("band") == "2,4 GHz"),
        "5 GHz": sum(1 for a in ap_list if a.get("band") == "5 GHz"),
        "unknown": sum(1 for a in ap_list if a.get("band") not in ("2,4 GHz", "5 GHz")),
    }
    return {
        "source": source_name,
        "ap_count": len(ap_list),
        "hidden_ap_count": sum(1 for a in ap_list if a.get("hidden")),
        "band_counts": band_counts,
        "probe_count": len(probes),
        "probe_client_count": len(pc_list),
        "ble_count": len(ble_list),
        "named_ble_count": sum(1 for b in ble_list if b.get("name")),
        "flipper_asset_count": len(flipper_assets),
        "access_points": ap_list,
        "probe_requests": list(probes.values()),
        "probe_clients": pc_list,
        "client_pnls": client_pnls,
        "ble_devices": ble_list,
        "deauth_alerts": deauth_alerts,
        "deauth_alert_count": len(deauth_alerts),
        "skimmer_alerts": skimmer_alerts,
        "pwnagotchi_alerts": pwnagotchi_alerts,
        "pineapple_alerts": pineapple_alerts,
        "multissid_alerts": multissid_alerts,
        "esp_nodes": esp_nodes,
        "tracker_airtags": tracker_airtags,
        "tracker_flippers": tracker_flippers,
        "tracker_flock": tracker_flock,
        "packet_count_samples": packet_count_samples,
        "gps_points": gps_points,
        "flipper_assets": flipper_assets,
    }


def merge_marauder_into_summary(
    marauder_data: dict[str, Any],
    base_summary: Optional[dict[str, Any]] = None,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    """Erstellt oder erweitert ein `dlm-network` Summary-Dict um Flipper-/Marauder-Sensordaten."""
    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    rid = run_id or datetime.now().strftime("%Y%m%d_%H%M%S")

    if base_summary is not None:
        summary = copy.deepcopy(base_summary)
    else:
        summary = {
            "metadata": {
                "run_id": rid,
                "mode": "hardware-import",
                "profile": "passive-sensor",
                "dry_run": False,
                "started_at": now_iso,
                "finished_at": now_iso,
                "overall_status": "OK",
                "interface": str(marauder_data.get("source", "esp32-marauder")),
                "target_ssid": f"{marauder_data.get('ap_count', 0)} APs / {marauder_data.get('ble_count', 0)} BLE",
                "target_bssid": "–",
                "original_mac": "–",
                "laa_mac": "–",
            },
            "phases": {
                "phase_3": {
                    "status": "OK",
                    "duration_sec": 0.01,
                    "message": (
                        f"Flipper/Marauder-Import: {marauder_data['ap_count']} APs, "
                        f"{marauder_data['probe_count']} Probes, {marauder_data['ble_count']} BLE"
                    ),
                }
            },
            "dhcp": {},
            "passive_capture": {
                "stats": {"total_packets": 0, "file_size_bytes": 0, "protocol_hierarchy_raw": ""},
                "oui_db_used": "imported",
                "identified_subnets": [],
                "passive_hosts": [],
                "broadcast_multicast": {"mdns": [], "ssdp": [], "nbns": [], "lldp": [], "cdp": [], "stp": [], "ipv6_ra": []},
                "dns_observations": {"queries": [], "txt_records": [], "resolved_answers": []},
                "http_metadata": {"hosts": [], "user_agents": [], "requests": [], "responses": []},
                "ctf_plugins": {},
            },
            "metadata_probe": {},
            "rollback": {"success": True, "restored_mac": "–", "actions": [], "errors": []},
            "raw_references": {},
        }

    passive = summary.setdefault("passive_capture", {})
    hw = passive.setdefault("hardware_sensors", {})
    hw["esp32_marauder"] = marauder_data

    # In bestehende wifi_frames-Struktur mergen, damit PDF/HTML/Markdown sofort rendern
    plugins = passive.setdefault("ctf_plugins", {})
    wf = plugins.setdefault(
        "wifi_frames",
        {"has_80211_frames": False, "ap_count": 0, "aps": [], "revealed_hidden_ssids": [], "client_pnls": []},
    )
    if marauder_data.get("access_points") or marauder_data.get("client_pnls"):
        wf["has_80211_frames"] = True
        existing_bssids = {a.get("bssid") for a in wf.get("aps", []) if isinstance(a, dict)}
        for ap in marauder_data.get("access_points", []):
            if ap["bssid"] not in existing_bssids:
                wf.setdefault("aps", []).append(ap)
                existing_bssids.add(ap["bssid"])
        wf["ap_count"] = len(wf.get("aps", []))

        existing_pnl_macs = {p.get("client_mac") for p in wf.get("client_pnls", []) if isinstance(p, dict)}
        for pnl in marauder_data.get("client_pnls", []):
            if pnl["client_mac"] not in existing_pnl_macs:
                wf.setdefault("client_pnls", []).append(pnl)
                existing_pnl_macs.add(pnl["client_mac"])

    return summary


def import_marauder_log(
    source_path: Path,
    base_summary: Optional[dict[str, Any]] = None,
    run_id: Optional[str] = None,
    oui_lookup: Any = None,
) -> dict[str, Any]:
    """Liest eine gespeicherte ESP32-Marauder- oder Flipper-Zero-Datei ein und erzeugt ein Summary."""
    p = Path(source_path)
    if not p.is_file():
        raise FileNotFoundError(f"Marauder-/Flipper-Logdatei nicht gefunden: {p}")
    text = p.read_text(encoding="utf-8", errors="replace")
    parsed = parse_marauder_output(text, source_name=p.name, oui_lookup=oui_lookup)
    summary = merge_marauder_into_summary(parsed, base_summary=base_summary, run_id=run_id)
    summary.setdefault("raw_references", {})["marauder_source"] = str(p.resolve())
    return summary
