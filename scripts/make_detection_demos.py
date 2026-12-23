#!/usr/bin/env python3
"""Erzeugt synthetische Erkennungs-Demos für dlm-network (defensiv).

Diese Demos zeigen, wie typische Angriffe in einem Mitschnitt *aussehen* und wie die Suite sie
*erkennt*. Es wird ausschließlich in Dateien geschrieben (`wrpcap`) — nichts wird gesendet, injiziert
oder über eine Funk-/Netzschnittstelle übertragen. Es gibt hier keine Angriffsfunktion, nur Beispiele
für die Detektion.

Alle Adressen sind Dokumentations-/Testbereiche (RFC 5737 TEST-NET, RFC 7042 Doku-MACs) und frei erfunden.

    python3 scripts/make_detection_demos.py            # -> data/demos/
    python3 scripts/make_detection_demos.py -o /pfad   # eigenes Zielverzeichnis

Danach z. B.:
    dlm-network analyze data/demos/demo_arp_mitm.pcapng
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from scapy.all import (  # type: ignore[import-untyped]
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    Dot11,
    Dot11Beacon,
    Dot11Elt,
    Ether,
    IP,
    RadioTap,
    TCP,
    UDP,
    wrpcap,
)

# Dokumentationsbereiche (keine realen Netze/Geräte)
GW_IP = "192.0.2.1"            # „Gateway“
LEGIT_MAC = "02:00:5e:10:00:01"
ROGUE_MAC = "02:00:5e:de:ad:99"  # Angreifer, der sich als Gateway ausgibt
VICTIM_IP, VICTIM_MAC = "192.0.2.50", "02:00:5e:10:00:50"
SCAN_SRC, SCAN_DST = "198.51.100.50", "198.51.100.10"


def demo_arp_mitm(out: Path) -> Path:
    """ARP-Spoofing: zwei MAC-Adressen beanspruchen die Gateway-IP (klassischer MITM-Einstieg)."""
    pkts = []
    for _ in range(4):
        pkts.append(Ether(src=LEGIT_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=GW_IP, hwsrc=LEGIT_MAC, pdst=VICTIM_IP, hwdst=VICTIM_MAC))
        pkts.append(Ether(src=ROGUE_MAC, dst=VICTIM_MAC) / ARP(op=2, psrc=GW_IP, hwsrc=ROGUE_MAC, pdst=VICTIM_IP, hwdst=VICTIM_MAC))
    path = out / "demo_arp_mitm.pcapng"
    wrpcap(str(path), pkts)
    return path


def demo_portscan(out: Path) -> Path:
    """TCP-SYN-Scan: ein Absender klopft viele Ports eines Ziels ab."""
    pkts = [
        Ether(src=VICTIM_MAC, dst=LEGIT_MAC) / IP(src=SCAN_SRC, dst=SCAN_DST) / TCP(sport=40000 + p, dport=p, flags="S")
        for p in (21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 8080, 8443, 9000)
    ]
    path = out / "demo_portscan.pcapng"
    wrpcap(str(path), pkts)
    return path


def demo_dns_spoof(out: Path) -> Path:
    """DNS-Spoofing: zwei Server beantworten dieselbe Anfrage mit unterschiedlichen A-Records."""
    q = DNSQR(qname="portal.example.", qtype="A")
    pkts = [
        Ether() / IP(src="192.0.2.53", dst=VICTIM_IP) / UDP(sport=53, dport=5000)
        / DNS(id=1, qr=1, qd=q, an=DNSRR(rrname="portal.example.", type="A", rdata="198.51.100.20")),
        Ether() / IP(src="192.0.2.66", dst=VICTIM_IP) / UDP(sport=53, dport=5000)
        / DNS(id=1, qr=1, qd=q, an=DNSRR(rrname="portal.example.", type="A", rdata="203.0.113.66")),
    ]
    path = out / "demo_dns_spoof.pcapng"
    wrpcap(str(path), pkts)
    return path


def demo_evil_twin_beacons(out: Path) -> Path:
    """Evil-Twin: zwei BSSIDs senden dieselbe SSID — eine verschlüsselt, eine offen (Downgrade)."""
    ssid = b"Demo-Lab-Netz"
    legit = RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="02:aa:bb:00:00:01", addr3="02:aa:bb:00:00:01") / Dot11Beacon(cap="privacy") / Dot11Elt(ID=0, info=ssid) / Dot11Elt(ID=3, info=b"\x06")
    rogue = RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="02:de:ad:00:00:99", addr3="02:de:ad:00:00:99") / Dot11Beacon(cap="ESS") / Dot11Elt(ID=0, info=ssid) / Dot11Elt(ID=3, info=b"\x0b")
    path = out / "demo_evil_twin_beacons.pcapng"
    wrpcap(str(path), [legit] * 3 + [rogue] * 3)
    return path


def demo_wids_fixtures(out: Path) -> list[Path]:
    """Summary-Fixtures für die WIDS/MITM-Erkennung (Hardware-Sensor- & Korrelationsebene)."""
    evil_twin = {
        "passive_capture": {
            "hardware_sensors": {
                "esp32_marauder": {
                    "aps": [
                        {"ssid": "Demo-Lab-Netz", "bssid": "02:aa:bb:00:00:01", "channel": 6, "encryption": "WPA3"},
                        {"ssid": "Demo-Lab-Netz", "bssid": "02:de:ad:00:00:99", "channel": 11, "encryption": "OPEN", "beacon_anomaly": True},
                    ],
                    "deauth_alert_count": 17,
                }
            }
        }
    }
    mitm = {
        "network_state": {"gateway_ip": GW_IP},
        "dhcp": {"router": GW_IP, "servers": ["192.0.2.1", "192.0.2.200"]},
        "correlated_assets": [{"ip": GW_IP, "macs": [ROGUE_MAC], "roles": ["gateway"]}],
        "passive_capture": {
            "ctf_plugins": {
                "anomalies": {"arp_conflicts": [{"ip": GW_IP, "macs": [LEGIT_MAC, ROGUE_MAC], "mac_count": 2}]}
            }
        },
    }
    paths = []
    for name, data in (("demo_evil_twin_deauth.json", evil_twin), ("demo_mitm_gateway.json", mitm)):
        p = out / name
        p.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        paths.append(p)
    return paths


def main() -> int:
    ap = argparse.ArgumentParser(description="Erzeugt synthetische Erkennungs-Demos (nur Dateien, kein Senden).")
    ap.add_argument("-o", "--out", type=Path, default=Path("data/demos"), help="Zielverzeichnis (Standard: data/demos)")
    args = ap.parse_args()
    out = args.out
    out.mkdir(parents=True, exist_ok=True)

    made = [demo_arp_mitm(out), demo_portscan(out), demo_dns_spoof(out), demo_evil_twin_beacons(out)]
    made += demo_wids_fixtures(out)
    print(f"{len(made)} Demo-Dateien in {out}/ erzeugt (synthetisch, nichts gesendet):")
    for p in made:
        print(f"  - {p}")
    print("\nAuswertung z. B.:")
    print(f"  dlm-network analyze {out}/demo_arp_mitm.pcapng")
    print(f"  dlm-network analyze {out}/demo_evil_twin_beacons.pcapng")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
