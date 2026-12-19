"""Deterministische Anonymisierung (`--redact`) von kbo-Report-Daten für CTF-Writeups & Teilen.

Ersetzt MAC-Adressen konsistent durch pseudonyme LAA-MACs (`02:aa:bb:cc:XX:YY`) und maskiert
personenbezogene mDNS-Gerätenamen (z. B. `Maxs-iPad.local`), ohne die Netzwerk-Topologie
oder Korrelationen innerhalb eines Reports zu zerstören.
"""

from __future__ import annotations

import copy
import re
from typing import Any

MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
MDNS_PERSON_RE = re.compile(r"([A-Za-zÀ-ÿ][A-Za-zÀ-ÿ0-9’' -]{1,35})\.(_[a-z0-9-]+\._(?:tcp|udp)\.local|local)", flags=re.IGNORECASE)


class Redactor:
    """Deterministischer Mapper für MAC-Adressen und personenbezogene Gerätenamen."""

    def __init__(self) -> None:
        self._mac_map: dict[str, str] = {}
        self._name_map: dict[str, str] = {}

    def _map_mac(self, mac: str) -> str:
        key = mac.lower()
        if key in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return key
        if key not in self._mac_map:
            idx = len(self._mac_map) + 1
            self._mac_map[key] = f"02:de:ad:be:{(idx >> 8) & 0xFF:02x}:{idx & 0xFF:02x}"
        return self._mac_map[key]

    def _map_mdns_name(self, name: str) -> str:
        low = name.strip().lower()
        if low.startswith(("_", "android_", "portal", "gw", "router")):
            return name
        if low not in self._name_map:
            self._name_map[low] = f"Device-{len(self._name_map) + 1:02d}"
        return self._name_map[low]

    def redact_string(self, text: str) -> str:
        out = MAC_RE.sub(lambda m: self._map_mac(m.group(0)), text)
        out = MDNS_PERSON_RE.sub(lambda m: f"{self._map_mdns_name(m.group(1))}.{m.group(2)}", out)
        return out

    def redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_string(obj)
        if isinstance(obj, list):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.redact_obj(v) for k, v in obj.items()}
        return obj


def redact_summary(summary: dict[str, Any]) -> dict[str, Any]:
    """Gibt eine anonymisierte tiefe Kopie einer `summary.json`-Struktur zurück."""
    cloned = copy.deepcopy(summary)
    redactor = Redactor()
    redacted = redactor.redact_obj(cloned)
    redacted.setdefault("metadata", {})["redacted"] = True
    return redacted
