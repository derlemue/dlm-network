"""Passives Multi-Band RF-Spektrum- & Flipper-Zero-Inventar-Modul (`src/dlm_network/importers/rf_spectrum.py`).

Deckt alle Funk- & Nahfeldbänder, die Flipper Zero (CC1101, ST25R3916, LF-Spule, IR, 1-Wire)
und ESP32/ESP32-C5 Marauder (2,4/5 GHz WLAN, BLE, optional 802.15.4/Zigbee/Thread) **passiv
und lesend** erfassen können — strikt ohne Senden, Replay, Cloning, Jamming oder Paket-Injektion.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

# Vollständiger passiver Band-Katalog (Hardware-Matrix Flipper Zero + ESP32-C5 Marauder)
RF_BAND_CATALOG: list[dict[str, str]] = [
    {
        "band_id": "lf_rfid",
        "label": "LF RFID (125 kHz)",
        "freq_range": "125–134 kHz",
        "hardware": "Flipper Zero (LF-Spule)",
        "protocols": "EM4100, HID Prox, Indala, Viking",
        "mode": "passiv / Inventar (.rfid)",
    },
    {
        "band_id": "nfc_hf",
        "label": "HF NFC (13,56 MHz)",
        "freq_range": "13,56 MHz",
        "hardware": "Flipper Zero (ST25R3916)",
        "protocols": "ISO 14443-A/B, ISO 15693, FeliCa, NTAG, Mifare",
        "mode": "passiv / Inventar (.nfc)",
    },
    {
        "band_id": "subghz_315",
        "label": "Sub-GHz 315 MHz",
        "freq_range": "300–348 MHz",
        "hardware": "Flipper Zero (CC1101)",
        "protocols": "OOK/FSK, Sensoren, Fernbedienungen (US/JP)",
        "mode": "passiv / Analyse (.sub / Log)",
    },
    {
        "band_id": "subghz_433",
        "label": "Sub-GHz 433 MHz",
        "freq_range": "387–464 MHz",
        "hardware": "Flipper Zero (CC1101)",
        "protocols": "OOK/FSK, Princeton, Came, Nice, Wetterstationen (EU-ISM)",
        "mode": "passiv / Analyse (.sub / Log)",
    },
    {
        "band_id": "subghz_868",
        "label": "Sub-GHz 868 MHz",
        "freq_range": "779–890 MHz",
        "hardware": "Flipper Zero (CC1101)",
        "protocols": "EU-SRD, Smart-Home, Alarmanlagen, LoRa/FSK",
        "mode": "passiv / Analyse (.sub / Log)",
    },
    {
        "band_id": "subghz_915",
        "label": "Sub-GHz 915 MHz",
        "freq_range": "890–928 MHz",
        "hardware": "Flipper Zero (CC1101)",
        "protocols": "US/AU-ISM, LoRa, Telemetrie",
        "mode": "passiv / Analyse (.sub / Log)",
    },
    {
        "band_id": "wifi_24ghz",
        "label": "WLAN 2,4 GHz",
        "freq_range": "2400–2483,5 MHz (Ch 1–14)",
        "hardware": "ESP32 / ESP32-C5 Marauder",
        "protocols": "802.11 b/g/n/ax (Beacons, Probes, WIDS Deauth-Erkennung)",
        "mode": "passiv Live-Serial (scanap/sniffprobe/sniffbeacon/sniffdeauth)",
    },
    {
        "band_id": "ble_24ghz",
        "label": "Bluetooth Low Energy",
        "freq_range": "2402–2480 MHz (Ch 0–39)",
        "hardware": "ESP32 / ESP32-C5 Marauder",
        "protocols": "BLE Advertising, Beacons, Skimmer-WIDS",
        "mode": "passiv Live-Serial (sniffbt/sniffskim)",
    },
    {
        "band_id": "wpan_24ghz",
        "label": "802.15.4 / Zigbee / Thread",
        "freq_range": "2405–2480 MHz (Ch 11–26)",
        "hardware": "ESP32-C5/C6/H2 / PCAP (wpan)",
        "protocols": "IEEE 802.15.4, Zigbee, Thread, 6LoWPAN",
        "mode": "passiv (PCAP / Log)",
    },
    {
        "band_id": "wifi_5ghz",
        "label": "WLAN 5 GHz",
        "freq_range": "5150–5850 MHz (Ch 32–177 inkl. DFS)",
        "hardware": "ESP32-C5 Marauder (Dual-Band)",
        "protocols": "802.11 a/n/ac/ax",
        "mode": "passiv Live-Serial (scanap/sniffbeacon)",
    },
    {
        "band_id": "ir_optical",
        "label": "Infrarot (IR)",
        "freq_range": "940 nm / 30–56 kHz",
        "hardware": "Flipper Zero (IR-Empfänger)",
        "protocols": "NEC, Samsung32, RC5/RC6, SIRC (Sony)",
        "mode": "passiv / Inventar (.ir)",
    },
    {
        "band_id": "ibutton_1wire",
        "label": "iButton (1-Wire)",
        "freq_range": "Kontakt / 1-Wire",
        "hardware": "Flipper Zero (iButton-Kontakt)",
        "protocols": "Dallas DS1990A, Cyfral, Metakom",
        "mode": "passiv / Inventar (.ibtn)",
    },
]

# Statische / Fixed-Code Sub-GHz-Protokolle (defensiver Hinweis: auf Rolling-Code aufrüsten)
STATIC_SUBGHZ_PROTOCOLS: set[str] = {
    "princeton",
    "came",
    "nice flo",
    "gate tx",
    "holtek",
    "linear",
    "megacode",
    "intertechno",
    "ansonic",
}

_SUBGHZ_LOG_RE = re.compile(
    r"(?:Freq(?:uency)?[:=\s]+)(?P<freq>\d+(?:\.\d+)?)\s*(?P<unit>Hz|kHz|MHz)?(?:.*?RSSI[:=\s]+(?P<rssi>-?\d+))?(?:.*?Protocol[:=\s]+(?P<proto>[A-Za-z0-9_.\-/ ]+))?",
    re.IGNORECASE,
)
_WPAN_CH_RE = re.compile(r"\bch(?:annel)?[:=\s]+(\d{1,2})\b", re.IGNORECASE)
_WPAN_PAN_RE = re.compile(r"\bpan[_\s]*id[:=\s]+(0x[0-9a-fA-F]+|\d+)\b", re.IGNORECASE)
_WPAN_RSSI_RE = re.compile(r"\brssi[:=\s]+(-\d{1,3})\b", re.IGNORECASE)


def parse_wpan_802154_text(raw_text: str) -> list[dict[str, Any]]:
    """Parst passive 802.15.4-/Zigbee-/Thread-Logzeilen (PAN-ID, Kanal, RSSI)."""
    records: list[dict[str, Any]] = []
    for raw in raw_text.splitlines():
        line = raw.strip()
        if not line or not any(k in line.lower() for k in ("zigbee", "thread", "802.15.4", "wpan")):
            continue
        m_ch = _WPAN_CH_RE.search(line)
        m_pan = _WPAN_PAN_RE.search(line)
        m_rssi = _WPAN_RSSI_RE.search(line)
        if not (m_ch or m_pan):
            continue
        records.append(
            {
                "channel": int(m_ch.group(1)) if m_ch else None,
                "pan_id": m_pan.group(1) if m_pan else "",
                "rssi": int(m_rssi.group(1)) if m_rssi else None,
                "raw": line[:140],
            }
        )
    return records
def classify_subghz_frequency(freq_hz: float) -> dict[str, str]:
    """Ordnet eine Sub-GHz-Frequenz in Hz dem passenden Flipper-Band und ISM-Kontext zu."""
    mhz = freq_hz / 1_000_000.0 if freq_hz > 10_000 else freq_hz
    if 300.0 <= mhz <= 348.0:
        return {"band_id": "subghz_315", "mhz": f"{mhz:.3f}", "region": "US/JP (315 MHz Band)"}
    if 387.0 <= mhz <= 464.0:
        return {"band_id": "subghz_433", "mhz": f"{mhz:.3f}", "region": "EU-ISM (433 MHz Band)"}
    if 779.0 <= mhz <= 890.0:
        return {"band_id": "subghz_868", "mhz": f"{mhz:.3f}", "region": "EU-SRD (868 MHz Band)"}
    if 890.0 <= mhz <= 928.0:
        return {"band_id": "subghz_915", "mhz": f"{mhz:.3f}", "region": "US/AU-ISM (915 MHz Band)"}
    return {"band_id": "subghz_other", "mhz": f"{mhz:.3f}", "region": "Außerhalb Standard-ISM"}


def parse_subghz_log(raw_text: str) -> list[dict[str, Any]]:
    """Parst passive Sub-GHz Frequency-Analyzer- / Read-Logs (nur Metadaten, kein Replay)."""
    hits: list[dict[str, Any]] = []
    for raw in raw_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _SUBGHZ_LOG_RE.search(line)
        if not m:
            continue
        val = float(m.group("freq"))
        unit = (m.group("unit") or "").lower()
        if unit == "mhz":
            freq_hz = val * 1_000_000.0
        elif unit == "khz":
            freq_hz = val * 1_000.0
        elif val < 2000.0:
            freq_hz = val * 1_000_000.0
        else:
            freq_hz = val
        info = classify_subghz_frequency(freq_hz)
        proto = (m.group("proto") or "").strip()[:48]
        hits.append(
            {
                "freq_hz": int(round(freq_hz)),
                "freq_mhz": info["mhz"],
                "band_id": info["band_id"],
                "region": info["region"],
                "rssi": int(m.group("rssi")) if m.group("rssi") else None,
                "protocol": proto,
                "is_static_code": any(sp in proto.lower() for sp in STATIC_SUBGHZ_PROTOCOLS),
            }
        )
    return hits


def _extract_flipper_kv(text: str, filename: str, suffix: str) -> dict[str, Any]:
    """Liest ausschließlich schreibgeschützte Inventar-Metadaten (keine Schlüssel-/RAW-Wiedergabe)."""
    meta: dict[str, Any] = {"file": filename, "ext": suffix.lower()}
    raw_sample_tokens = 0
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("RAW_Data:"):
            raw_sample_tokens += len(s.split()) - 1
            continue
        if ":" in s:
            k, v = s.split(":", 1)
            kl = k.strip().lower()
            if kl in (
                "filetype", "version", "frequency", "preset", "protocol",
                "device type", "uid", "atqa", "sak", "key type", "data size",
                "name", "type", "address", "command", "bit",
            ):
                # Aus Hygiene-/Sicherheitsgründen niemals komplette Key-Blöcke speichern
                if kl == "data size":
                    meta[kl] = v.strip()
                else:
                    meta[kl] = v.strip()[:64]
    if raw_sample_tokens:
        meta["raw_sample_tokens"] = raw_sample_tokens
    if suffix.lower() == ".sub" and meta.get("frequency"):
        try:
            fhz = float(str(meta["frequency"]))
            cls = classify_subghz_frequency(fhz)
            meta["band_id"] = cls["band_id"]
            meta["freq_mhz"] = cls["mhz"]
            meta["region"] = cls["region"]
            proto_low = str(meta.get("protocol") or "").lower()
            meta["is_static_code"] = any(sp in proto_low for sp in STATIC_SUBGHZ_PROTOCOLS)
        except ValueError:
            pass
    elif suffix.lower() == ".nfc":
        meta["band_id"] = "nfc_hf"
    elif suffix.lower() == ".rfid":
        meta["band_id"] = "lf_rfid"
    elif suffix.lower() == ".ir":
        meta["band_id"] = "ir_optical"
    elif suffix.lower() == ".ibtn":
        meta["band_id"] = "ibutton_1wire"
    return meta


def parse_flipper_sd_directory(sd_root: Path) -> dict[str, Any]:
    """Inventarisiert rein lesend alle Flipper-Zero-Assets (`.sub`, `.nfc`, `.rfid`, `.ir`, `.ibtn`) eines Ordners."""
    root = Path(sd_root)
    exts = {".sub", ".nfc", ".rfid", ".ir", ".ibtn"}
    assets: list[dict[str, Any]] = []
    subghz_events: list[dict[str, Any]] = []
    wpan_events: list[dict[str, Any]] = []
    band_counts: dict[str, int] = {}
    static_subghz_count = 0

    for fp in sorted(root.rglob("*")):
        if not fp.is_file():
            continue
        suf = fp.suffix.lower()
        if suf in exts:
            txt = fp.read_text(encoding="utf-8", errors="replace")
            item = _extract_flipper_kv(txt, str(fp.relative_to(root)), suf)
            assets.append(item)
            bid = str(item.get("band_id") or suf.lstrip("."))
            band_counts[bid] = band_counts.get(bid, 0) + 1
            if item.get("is_static_code"):
                static_subghz_count += 1
        elif suf in (".log", ".txt"):
            txt = fp.read_text(encoding="utf-8", errors="replace")[:500_000]
            sub_hits = parse_subghz_log(txt)
            if sub_hits:
                subghz_events.extend(sub_hits)
                for h in sub_hits:
                    bid = str(h.get("band_id") or "subghz_other")
                    band_counts[bid] = band_counts.get(bid, 0) + 1
                    if h.get("is_static_code"):
                        static_subghz_count += 1
            wp_hits = parse_wpan_802154_text(txt)
            if wp_hits:
                wpan_events.extend(wp_hits)
                band_counts["wpan_24ghz"] = band_counts.get("wpan_24ghz", 0) + len(wp_hits)

    return {
        "source_dir": str(root),
        "asset_count": len(assets),
        "subghz_event_count": len(subghz_events),
        "wpan_event_count": len(wpan_events),
        "static_subghz_count": static_subghz_count,
        "band_counts": band_counts,
        "assets": assets,
        "subghz_events": subghz_events,
        "wpan_events": wpan_events,
    }


def build_rf_spectrum_summary(
    marauder_data: Optional[dict[str, Any]] = None,
    flipper_inventory: Optional[dict[str, Any]] = None,
    pcap_plugins: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Erstellt eine einheitliche Multi-Band-Spektrums-Matrix über alle 12 Flipper-/Marauder-Bänder."""
    mr = marauder_data or {}
    fi = flipper_inventory or {}
    pl = pcap_plugins or {}
    mr_bc = mr.get("band_counts") or {}
    fi_bc = fi.get("band_counts") or {}

    # Zähle Flipper-Assets je Band auch direkt aus mr['flipper_assets']
    mr_asset_bands: dict[str, int] = {}
    for fa in mr.get("flipper_assets") or []:
        bid = str(fa.get("band_id") or "")
        if not bid:
            ft = str(fa.get("filetype") or "").lower()
            if "subghz" in ft:
                try:
                    bid = classify_subghz_frequency(float(str(fa.get("frequency") or 0)))["band_id"]
                except ValueError:
                    bid = "subghz_433"
            elif "nfc" in ft:
                bid = "nfc_hf"
            elif "rfid" in ft:
                bid = "lf_rfid"
            elif "ir" in ft:
                bid = "ir_optical"
            elif "ibutton" in ft:
                bid = "ibutton_1wire"
        if bid:
            mr_asset_bands[bid] = mr_asset_bands.get(bid, 0) + 1

    rows: list[dict[str, Any]] = []
    active_bands = 0
    for spec in RF_BAND_CATALOG:
        bid = spec["band_id"]
        cnt = 0
        detail = ""
        status = "BEREIT"

        if bid == "wifi_24ghz":
            cnt = int(mr_bc.get("2,4 GHz", 0))
            if cnt:
                status = "AKTIV_ERFASST"
                detail = f"{cnt} APs (zzgl. Probes/Beacons)"
        elif bid == "wifi_5ghz":
            cnt = int(mr_bc.get("5 GHz", 0))
            if cnt:
                status = "AKTIV_ERFASST"
                detail = f"{cnt} Dual-Band 5-GHz-APs"
        elif bid == "ble_24ghz":
            cnt = int(mr.get("ble_count", 0))
            if cnt:
                status = "AKTIV_ERFASST"
                detail = f"{cnt} BLE-Geräte ({mr.get('named_ble_count', 0)} benannt)"
        elif bid == "wpan_24ghz":
            cnt = int(fi_bc.get(bid, 0)) + len(pl.get("iot_ot", {}).get("wpan_frames", []) or []) + len(mr.get("wpan_events", []) or [])
            if cnt:
                status = "IMPORTIERT"
                detail = f"{cnt} 802.15.4/Zigbee/Thread-Ereignis(se)"
        else:
            cnt = int(fi_bc.get(bid, 0)) + int(mr_asset_bands.get(bid, 0))
            if cnt:
                status = "IMPORTIERT"
                detail = f"{cnt} Flipper-Eintrag/Einträge"

        if cnt > 0:
            active_bands += 1
        rows.append(
            {
                "band_id": bid,
                "label": spec["label"],
                "freq_range": spec["freq_range"],
                "hardware": spec["hardware"],
                "protocols": spec["protocols"],
                "mode": spec["mode"],
                "status": status,
                "count": cnt,
                "detail": detail or "Keine Funde in diesem Lauf (passiv bereit)",
            }
        )

    return {
        "total_bands": len(RF_BAND_CATALOG),
        "active_bands": active_bands,
        "static_subghz_count": int(fi.get("static_subghz_count", 0)) + int(mr.get("static_subghz_count", 0)),
        "bands": rows,
    }
