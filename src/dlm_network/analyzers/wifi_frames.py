"""CTF- & Recon-Analyzer-Plugin: Passiver 802.11-Wireless-Frame-Analyzer (Monitor-Mode-PCAPs).

Rein passiv (keine Paketinjektion, kein Deauth):
- Access-Point-Inventar aus Beacons/Probe-Responses (BSSID, SSID, Kanal, RSN/WPA3/PMF/WPS-Indikatoren)
- Hidden-SSID-Aufdeckung (Korrelation leerer Beacons mit Probe-Responses oder Association-Requests derselben BSSID)
- Client Preferred Network Lists (PNL): Welche Client-MACs senden Probe Requests nach welchen SSIDs?
- Beobachtete Client-zu-AP-Zuordnungen
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe, try_decode_ascii


def _decode_tshark_ssid(raw: str) -> str:
    """Dekodiert `wlan.ssid` aus TShark 4.x (FT_BYTES als Hex-String) oder älterem Klartext."""
    if not raw or raw.startswith("<MISSING>"):
        return ""
    raw_b = hex_to_bytes_safe(raw)
    if raw_b is not None:
        if all(b == 0 for b in raw_b):
            return ""
        txt = try_decode_ascii(raw_b, min_printable_ratio=0.7)
        if txt is not None:
            return txt
        try:
            return raw_b.decode("utf-8", errors="replace").strip("\x00")
        except Exception:  # noqa: BLE001
            pass
    return "" if all(ch == "\x00" for ch in raw) else raw


class WifiFramesAnalyzer(BaseAnalyzer):
    name = "wifi_frames"
    title = "Passives 802.11-Wireless-Frame-Recon (APs, Hidden SSIDs, Client-PNLs)"
    description = "Analysiert 802.11-Monitor-PCAPs nach AP-IEs, versteckten SSIDs und Client-Probe-Listen"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # Schneller Check, ob das PCAP überhaupt 802.11-Management-Frames enthält
        beacon_rows = ctx.run_tshark_fields(
            "wlan.fc.type_subtype == 0x0008",
            [
                "wlan.bssid",
                "wlan.ssid",
                "wlan_radio.channel",
                "wlan_radio.signal_dbm",
                "wlan.rsn.version",
                "wlan.rsn.akms.type",
                "wlan.rsn.capabilities.mfpr",
                "wps.wifi_protected_setup_state",
            ],
        )

        aps: dict[str, dict[str, Any]] = {}
        hidden_bssids: set[str] = set()

        for row in beacon_rows:
            bssid, ssid_raw, chan, sig, rsn_ver, akm, mfpr, wps_state = row
            bssid_l = bssid.lower()
            if not bssid_l:
                continue
            ssid = _decode_tshark_ssid(ssid_raw)
            is_hidden = ssid == ""
            if is_hidden:
                hidden_bssids.add(bssid_l)

            sec_tags: list[str] = []
            if rsn_ver:
                if "8" in akm.split(","):
                    sec_tags.append("WPA3-SAE")
                elif "1" in akm.split(",") or "5" in akm.split(","):
                    sec_tags.append("WPA2/3-Enterprise (802.1X)")
                else:
                    sec_tags.append("WPA2-PSK/RSN")
            else:
                sec_tags.append("OPEN/WEP")
            if mfpr in ("1", "True", "true"):
                sec_tags.append("PMF-Required")
            if wps_state:
                sec_tags.append(f"WPS({wps_state})")

            if bssid_l not in aps:
                aps[bssid_l] = {
                    "bssid": bssid_l,
                    "ssid": "" if is_hidden else ssid,
                    "was_hidden": is_hidden,
                    "channel": chan,
                    "signal_dbm": sig,
                    "security": ", ".join(sec_tags),
                }
            elif is_hidden and not aps[bssid_l]["ssid"]:
                aps[bssid_l]["was_hidden"] = True

        # Hidden-SSID-Aufdeckung über Probe Responses (0x05) und Association Requests (0x00)
        revealed_hidden: list[dict[str, str]] = []
        revealed_seen: set[tuple[str, str]] = set()
        for row in ctx.run_tshark_fields(
            "wlan.fc.type_subtype == 0x0005 or wlan.fc.type_subtype == 0x0000",
            ["wlan.bssid", "wlan.ssid", "wlan.fc.type_subtype"],
        ):
            bssid, ssid_raw, stype = row
            bssid_l = bssid.lower()
            ssid = _decode_tshark_ssid(ssid_raw)
            if not (bssid_l and ssid):
                continue
            if bssid_l in hidden_bssids and (bssid_l, ssid) not in revealed_seen:
                revealed_seen.add((bssid_l, ssid))
                revealed_hidden.append(
                    {
                        "bssid": bssid_l,
                        "revealed_ssid": ssid,
                        "source_frame": "Probe Response" if stype in ("5", "0x0005") else "Association Request",
                    }
                )
                if bssid_l in aps:
                    aps[bssid_l]["ssid"] = ssid

        # Client Preferred Network Lists (PNL) aus Probe Requests (0x04)
        client_pnls: dict[str, set[str]] = defaultdict(set)
        for row in ctx.run_tshark_fields(
            "wlan.fc.type_subtype == 0x0004",
            ["wlan.sa", "wlan.ssid"],
        ):
            sta_mac = row[0].lower()
            ssid = _decode_tshark_ssid(row[1])
            if sta_mac and ssid:
                client_pnls[sta_mac].add(ssid)

        oui = ctx.oui_lookup
        pnl_list = [
            {
                "client_mac": mac,
                "vendor": oui.lookup(mac) if oui is not None else "Unbekannt",
                "probed_ssids": sorted(ssids),
            }
            for mac, ssids in sorted(client_pnls.items())
        ]

        return {
            "has_80211_frames": bool(aps or pnl_list or revealed_hidden),
            "ap_count": len(aps),
            "aps": sorted(aps.values(), key=lambda x: x["bssid"])[:100],
            "revealed_hidden_ssids": revealed_hidden,
            "client_pnls": pnl_list[:100],
        }
