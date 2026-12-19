"""Vordefinierte Scan- & Forensik-Presets (`--preset`) für dlm-network v4."""

from __future__ import annotations

import copy
from typing import Any

PRESETS: dict[str, dict[str, Any]] = {
    "ctf-pcap": {
        "description": "Vollständige Offline-CTF-PCAP-Forensik (alle 25 Plugins, Carving, VoIP/Mail, VPN/IKE, CAN/Binary, YAML-Rules)",
        "mode": "pcap-offline",
        "profile": "passive",
        "enabled_plugins": [
            "l2_routing",
            "credentials",
            "covert_channels",
            "flag_scanner",
            "anomalies",
            "object_exporter",
            "passive_fingerprinting",
            "stream_carver",
            "ipv6_recon",
            "ad_enterprise",
            "iot_ot",
            "usb_ble",
            "wifi_frames",
            "voip_rtp",
            "db_storage",
            "stream_exporter",
            "decoder_chain",
            "modern_fingerprints",
            "mail_forensics",
            "remote_access",
            "traffic_patterns",
            "rule_engine",
            "vpn_ike",
            "enterprise_ops",
            "hardware_binary",
        ],
        "export_objects": True,
    },
    "corporate-lan": {
        "description": "Enterprise-/AD-LAN-Recon auf bestehendem Interface (AD/SMB/NTLM, LDAP RootDSE, VLAN, IPv6, HTTP-Triage)",
        "mode": "iface",
        "profile": "ctf-active",
        "enabled_plugins": [
            "l2_routing",
            "ad_enterprise",
            "passive_fingerprinting",
            "ipv6_recon",
            "credentials",
            "anomalies",
            "flag_scanner",
            "object_exporter",
        ],
    },
    "hotspot": {
        "description": "WLAN-/Captive-Portal-Audit (Scope-Lock, LAA-MAC, RFC 8908, Client-Isolation, Egress-Matrix)",
        "mode": "wifi-open",
        "profile": "ctf-active",
        "enabled_plugins": [
            "l2_routing",
            "passive_fingerprinting",
            "ipv6_recon",
            "credentials",
            "anomalies",
            "flag_scanner",
        ],
    },
    "iot-ot": {
        "description": "IoT-/OT-/ICS-Netzwerk-Recon (MQTT, Modbus/TCP, CoAP, BACnet, UPnP, UDP-Probes, Stream-Carving)",
        "mode": "iface",
        "profile": "ctf-active",
        "enabled_plugins": [
            "iot_ot",
            "l2_routing",
            "passive_fingerprinting",
            "credentials",
            "stream_carver",
            "anomalies",
            "flag_scanner",
        ],
    },
    "stealth": {
        "description": "100 % lautloses Passiv-Recon (keine aktiven Probes, volles OS-/JA3-/SNI-/IPv6-Fingerprinting)",
        "profile": "passive",
        "enabled_plugins": [
            "l2_routing",
            "passive_fingerprinting",
            "ipv6_recon",
            "ad_enterprise",
            "iot_ot",
            "credentials",
            "covert_channels",
            "anomalies",
            "flag_scanner",
        ],
    },
    "wifi-monitor": {
        "description": "Rein passiver 802.11-Monitor-Mode-Scan (AP-IEs, Hidden-SSID-Aufdeckung, Client-PNLs, 0 % Injektion)",
        "mode": "wifi-monitor",
        "profile": "passive",
        "enabled_plugins": [
            "wifi_frames",
            "flag_scanner",
        ],
        "export_objects": False,
    },
}


def apply_preset(cfg: dict[str, Any], preset_name: str) -> dict[str, Any]:
    """Wendet ein benanntes Preset sauber auf das geladene Konfigurations-Dict an."""
    key = preset_name.strip().lower()
    if key not in PRESETS:
        valid = ", ".join(sorted(PRESETS.keys()))
        raise ValueError(f"Unbekanntes Preset '{preset_name}'. Verfügbar: {valid}")

    spec = PRESETS[key]
    out = copy.deepcopy(cfg)
    if "mode" in spec:
        out["target"]["mode"] = spec["mode"]
    if "profile" in spec:
        out["target"]["profile"] = spec["profile"]
    if "enabled_plugins" in spec:
        out["ctf_analysis"]["enabled_plugins"] = list(spec["enabled_plugins"])
    if "export_objects" in spec:
        out["ctf_analysis"]["export_objects"] = bool(spec["export_objects"])
    out["target"]["preset"] = key
    return out
