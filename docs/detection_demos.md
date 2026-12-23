# Defensive Erkennungs-Demos & Einsatzfreigabe

Diese Seite beschreibt zwei defensive Bausteine von `dlm-network` (ab `v15.0.0`):

1. **Einsatzfreigabe (Baustein 1)** – technische Begrenzung von Live-Läufen auf einen erlaubten Umfang.
2. **Erkennungs-Demos** – synthetische Beispiele, die zeigen, wie typische Angriffe *aussehen* und wie die Suite sie *erkennt*.

> `dlm-network` sendet, injiziert und manipuliert **keinen** Angriffsverkehr. Es gibt keine Deauth-, Jamming-,
> MITM- oder Exploit-Funktion. Die Demos entstehen ausschließlich durch Schreiben in Dateien; alles bleibt passiv-analytisch.

---

## 1. Einsatzfreigabe (`--engagement`)

Eine Einsatzdatei legt den erlaubten Rahmen fest und **ersetzt keine schriftliche Erlaubnis** – sie sorgt dafür,
dass ein Live-Lauf deren Grenzen technisch einhält. Vorlage: [`config/engagements/example.yaml.example`](../config/engagements/example.yaml.example).

```bash
# Freigabe prüfen (ohne Lauf)
dlm-network engagements kunde-beispiel-2026-01

# Live-Lauf innerhalb der Freigabe
sudo dlm-network auto wlan0 --engagement kunde-beispiel-2026-01 --keep-link

# Abgelaufene Läufe nach Ablauf der Aufbewahrungsfrist auflisten / löschen
dlm-network engagements --purge-expired
dlm-network engagements --purge-expired --yes
```

**Was die Freigabe technisch erzwingt**

| Bereich | Wirkung |
| --- | --- |
| Zeitraum | Vor `valid_from` / nach `valid_until` startet nichts; ein Mitschnitt, der über das Ende hinausliefe, wird abgelehnt. |
| Netze | BPF-Filter grenzt den Mitschnitt auf `networks` (minus `exclude`) ein; aktive Sonden kontaktieren nur erlaubte IPs. |
| Eigene Lage | Verbundenes Funknetz (SSID/BSSID) und eigene DHCP-Adresse müssen zur Freigabe passen. |
| Prüfungen | Nur die unter `allow` genannten Prüfungen laufen; alle anderen werden deaktiviert. |
| Nachweis | Einsatz-ID + SHA-256 der Datei stehen in `data/engagement_audit.jsonl` und im Bericht. |
| Datenschutz | Anonymisierung standardmäßig an; Läufe sind nach `retention_days` löschbar. |

Mit `DLM_ENGAGEMENT_REQUIRED=1` ist eine Freigabe für **jeden** Live-Lauf verpflichtend.

**Grenzen (ehrlich):** Die Datei ist eine technische Leitplanke, kein Rechtsnachweis. Private Netzbereiche können sich mit
anderen Standorten überschneiden – die CIDR-Angaben müssen zum tatsächlichen Zielnetz passen. Roh-PCAPs und Exporte im
Run-Verzeichnis sind nicht anonymisiert; dafür greift die Aufbewahrungsfrist.

---

## 2. Erkennungs-Demos

```bash
python3 scripts/make_detection_demos.py            # erzeugt data/demos/
dlm-network analyze data/demos/demo_arp_mitm.pcapng
dlm-network analyze data/demos/demo_evil_twin_beacons.pcapng
```

| Datei | Zeigt | Erkannt durch |
| --- | --- | --- |
| `demo_arp_mitm.pcapng` | ARP-Spoofing: zwei MACs für die Gateway-IP | `anomalies` → `arp_conflicts` |
| `demo_portscan.pcapng` | TCP-SYN-Port-Scan | `anomalies` → `port_scans` |
| `demo_dns_spoof.pcapng` | widersprüchliche DNS-Antworten | `anomalies` → `dns_conflicts` |
| `demo_evil_twin_beacons.pcapng` | zwei BSSIDs mit derselben SSID | `wifi_frames` → AP-Inventar |
| `demo_evil_twin_deauth.json` | Evil-Twin + Deauth-Korrelation | `wids_mitm_detect` (HIGH) |
| `demo_mitm_gateway.json` | ARP-MITM am Gateway + Rogue-DHCP | `wids_mitm_detect` (HIGH) |

Alle Adressen sind frei erfunden (RFC 5737 TEST-NET, RFC 7042 Doku-MACs).
