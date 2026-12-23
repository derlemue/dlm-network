<div align="center">

<a href="README.md"><img src="https://img.shields.io/badge/lang-English-475569?style=for-the-badge" alt="English" /></a>
&nbsp;
<a href="README.de.md"><img src="https://img.shields.io/badge/Sprache-Deutsch-f59e0b?style=for-the-badge" alt="Deutsch (aktiv)" /></a>

<br /><br />

<img src="docs/assets/banner.svg" alt="dlm-network v15.0.0 Interactive Suite Banner" width="100%" />

<br />

<p align="center">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-15.0.0-f59e0b?style=for-the-badge" alt="Version" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-3b82f6?style=for-the-badge&logo=python&logoColor=white" alt="Python" /></a>
  <a href="tests/"><img src="https://img.shields.io/badge/pytest-150%2F150%20bestanden-10b981?style=for-the-badge&logo=pytest&logoColor=white" alt="Tests" /></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-gr%C3%BCn-10b981?style=for-the-badge&logo=githubactions&logoColor=white" alt="CI" /></a>
  <a href="#passives-multiband-rf-spektrum-12-b%C3%A4nder"><img src="https://img.shields.io/badge/RF--Spektrum-12%20passive%20B%C3%A4nder-34d399?style=for-the-badge" alt="RF-Bänder" /></a>
  <a href="#hardware-integration-passiv--defensive-wids"><img src="https://img.shields.io/badge/ESP32--C5%20WIDS-13%20Modi-f59e0b?style=for-the-badge" alt="WIDS-Modi" /></a>
  <a href="docs/man/dlm-network.1"><img src="https://img.shields.io/badge/manpage-dlm--network-a78bfa?style=for-the-badge" alt="Manpage" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/lizenz-MIT-64748b?style=for-the-badge" alt="Lizenz" /></a>
  <a href="#einsatzbereich--nicht-ziele"><img src="https://img.shields.io/badge/einsatz-nur%20autorisiert%20%26%20defensiv-dc2626?style=for-the-badge" alt="Einsatzbereich" /></a>
</p>

**All-in-One-Netzwerkdiagnostik mit Freigabe · Dual-Hardware-Passivsensor für RF/BLE · PCAP-Forensik · Purple-/Blue-Team-Workbench**

*Deterministische 31-Zweig-Orchestrierung · 25 protokoll-gegatete PCAP-Plugins · 12 passive RF-/optische Bänder · Schichtübergreifende RF-↔-LAN-Korrelation · STIX 2.1 / ATT&CK / Suricata / Sigma-Exporte · Corporate-A4-PDF & interaktives Offline-HTML-Reporting*

</div>

---

<img src="docs/assets/disclaimers.svg" alt="Rechtlicher Hinweis, passive Sicherheitsgrenze & Datenschutz-Hygiene" width="100%" />

<details>
<summary><b>Vollständigen rechtlichen Hinweis, die defensive Sicherheitsgrenze &amp; die Datenschutzrichtlinie lesen (Klartext)</b></summary>

<br />

- **Nur rechtmäßiger & autorisierter Einsatz:** `dlm-network` ist ausschließlich für autorisierte Netzwerkdiagnostik, defensive Sicherheitsaudits, Homelab-Betrieb, Forschung und CTF-Forensik bestimmt. Setze diese Software **nur** gegen Netzwerke, Hosts, Funkumgebungen und Mitschnittdateien ein, die du **besitzt** oder für die du eine **ausdrückliche, dokumentierte vorherige Erlaubnis** hast. Unbefugtes Scannen oder Mitschneiden kann geltendes Recht verletzen (u. a. DSGVO, StGB §202a/§202b/§202c, CFAA, Computer Misuse Act oder entsprechende lokale Vorschriften). Die rechtliche und operative Verantwortung trägt allein die anwendende Person. Bereitgestellt **„WIE BESEHEN"**, ohne Gewährleistung, unter der [MIT-Lizenz](LICENSE).
- **Strikt passive & defensive Sicherheitsgrenze (`ALLOWED_PASSIVE_COMMANDS`):** Die Hardware-Integration mit Flipper Zero und ESP32/ESP32-C5 Marauder ist strukturell auf reinen Empfang, lesende Inventarisierung, Klassifizierung und defensives WIDS-Monitoring beschränkt. **Dauerhaft außerhalb des Einsatzbereichs:** AP-Cloning / Evil Twin / Rogue-AP-Spoofing · aktives MITM / Traffic-Interception · Deauthentication / Disassociation-Senden · RF-Jamming · Beacon-/Probe-/BLE-Spam · Evil-Portal-Phishing-APs · Paket-Injektion · Sub-GHz-/NFC-/RFID-/IR-Replay oder Badge-Cloning · Credential-Brute-Forcing · Exploit-Payloads · BadUSB-Payloads.
- **Datenschutz, Daten-Hygiene & No-Leak-Politik:** Niemals rohe `.pcap`/`.pcapng`-Dateien, `data/`, `reports/`, `logs/`, `exports/`, `config/target.yaml`, echte SSIDs/BSSIDs, lokale `/home/<user>`-Pfade, Zugangsdaten oder `.sub`/`.nfc`/`.rfid`/`.ir`/`.ibtn`-Assets committen, veröffentlichen oder anhängen. Vor jedem Release `make release-check` und `make release-export` ausführen.

</details>

---

## Inhaltsverzeichnis

- [Auf einen Blick](#auf-einen-blick)
- [Einsatzbereich & Nicht-Ziele](#einsatzbereich--nicht-ziele)
- [Architektur](#architektur)
- [Kernfunktionen](#kernfunktionen)
- [Passives Multiband-RF-Spektrum (12 Bänder)](#passives-multiband-rf-spektrum-12-bänder)
- [Hardware-Integration (Passiv & Defensives WIDS)](#hardware-integration-passiv--defensive-wids)
- [Schnellstart](#schnellstart)
- [CLI-Referenz](#cli-referenz)
- [Report-Fortführung (`--continue-run`)](#report-fortführung---continue-run)
- [Purple-/Blue-Team- & DFIR-Exporte](#purple-blue-team--dfir-exporte)
- [Projektstruktur](#projektstruktur)
- [Release-Hygiene & Datenschutz](#release-hygiene--datenschutz)
- [Dokumentation & Governance](#dokumentation--governance)

---

## Auf einen Blick

<img src="docs/assets/metrics_strip.svg" alt="dlm-network Kennzahlen: 31 Zweige, 25 Plugins, 12 RF-Bänder, 13 WIDS-Modi, 9/9 externe Suite-Tools, 150/150 Tests bestanden" width="100%" />

---

## Einsatzbereich & Nicht-Ziele

| ✅ Strikt enthalten (autorisiert & defensiv) | ⛔ Bewusst ausgeschlossen (außerhalb des Einsatzbereichs) |
| :--- | :--- |
| Adaptive Live-/Offline-Diagnostik & Entscheidungs-Audit-Trail | AP-Cloning, Evil Twin, Rogue-AP-Spoofing |
| Passive PCAP-Erfassung, Protokoll-Gating & 25 Forensik-Plugins | Aktives MITM, ARP-/DNS-Poisoning, Traffic-Hijacking |
| Reine Empfangs-Inventur für WLAN, BLE & 12-Band-RF/optisch | Deauthentication, Disassociation, Jamming, RF-DoS |
| Defensives WIDS-Alerting (`sniffdeauth`, `sniffskim`, Static-Codes) | Beacon-, Probe- oder BLE-Spam · Evil-Portal-Phishing-APs |
| Lesende Posture-Audits (HTTP, TLS, SSH, DNS, PTR, SNMPv2c/v3) | Exploit-Payloads, Brute-Force, Credential-Cracking |
| Schichtübergreifende RF-↔-LAN-Korrelation & physisches AP-Clustering | Paket-Injektion, RF-Replay, Karten-/Badge-Cloning |
| STIX 2.1, Suricata, Sigma, Zeek & SHA-256-Chain-of-Custody | BadUSB-Payloads oder offensives C2-Tooling |

---

## Architektur

<img src="docs/assets/pipeline.svg" alt="dlm-network 4-stufige autonome Architektur-Pipeline" width="100%" />

<details>
<summary><b>Editierbaren Mermaid-Flowchart-Quelltext anzeigen</b></summary>

```mermaid
flowchart LR
  subgraph IN["Eingänge & Passivsensoren"]
    A1["Live-NIC (wlan / eth / vpn)"]
    A2["Offline-PCAP / Batch-Ordner"]
    A3["Nmap / Zeek / Suricata-Logs"]
    A4["Flipper Zero + ESP32 (H1 WIDS)"]
    A5["Flipper-SD-Assets (A3.4 · 12 Bänder)"]
  end

  subgraph ORCH["Stufe 0 · Adaptiver Orchestrator"]
    O1["31-Zweig-Entscheidungsbaum\nA1–A4 · B1–B7 · C1–C7 · H1"]
  end

  subgraph ENGINE["Analyse- & Lese-Audit-Engine"]
    E1["Hochgeschwindigkeits-PCAP-Engine\n25 protokoll-gegatete Plugins"]
    E2["Phase-4 Lese-Probes\nfast / standard / deep / peak / full"]
    E3["tshark (B5) + Suricata & Zeek (B7)\nSHA-256 · capinfos · eve.json · Logs"]
  end

  subgraph OUT["Korrelation, Abwehr & Artefakte"]
    R1["RF-↔-LAN-Korrelation\nPhysisches AP-Clustering"]
    R2["5.31 WIDS · 5.33 Investigation · B6\nATT&CK · STIX · Rules · Manifest"]
    R3["A4-PDF · Interaktives HTML\nSelbstvalidierung · SQLite"]
  end

  IN --> ORCH --> ENGINE --> OUT
```

</details>

---

## Kernfunktionen

| Schicht | Highlights |
| :--- | :--- |
| **Adaptive Orchestrierung** | `dlm-network auto` klassifiziert Eingänge automatisch (PCAP, Batch-Ordner, Nmap-XML, Suricata-EVE, Zeek-Logs, Flipper-/Marauder-Logs, Flipper-SD-Asset-Ordner, VPN, Ethernet, WLAN mit/ohne Scope-Lock) und protokolliert eine vollständige Entscheidungs-Spur. |
| **Port-Profile & Skalierung** | `fast` (20) · `standard` (48) · `deep` (195+) · **`peak`** (300+ kuratierte Infra-/DB-/Cloud-/OT-/VoIP-/Admin-Ports) · `full` (1–65535). `--scale <0,25–5,0>` skaliert Capture-/Probe-Timeouts und Verweilzyklen; `--keep-link` erfasst auf aktivem WLAN, ohne NetworkManager zu trennen. |
| **PCAP-Forensik** | 25 protokoll-gegatete Plugins für 802.11, USB/BLE/CAN, AD/SMB/Kerberos/NTLM/LDAP, IoT/OT (MQTT/Modbus/CoAP/BACnet), VoIP/RTP (G.711-WAV), Mail, VPN/IKE, DB/Storage, JA3/JA4/HASSH/QUIC, Covert Channels (DNS/ICMP), Stream-Carving, mehrstufiges Auto-Decoding, YAML-Erkennungsregeln und Flag-Scanning. |
| **Tiefe Posture-Recon** | HTTP-Techstack/Cookie/CORS & lesende Pfad-Triage (`/health`, `/metrics`, `/api`, `/swagger.json`, `/openapi.json`, `/graphql`, `/status`, `/admin`, `/login`), TLS 1.0–1.3 & Zertifikats-Posture (Ablauf, selbstsigniert, Schlüssellänge, SANs), SSH-KEX/Cipher/MAC-Posture, DNS `TXT`/`CAA`/`SOA`/`NS`/`MX`/`SRV`/CHAOS/`DoT 853`, Reverse-DNS-PTR-Sweep, SNMPv2c/v3 lesende MIB-/EngineID-Erkennung, NetBIOS-NBSTAT, aktives mDNS-Browsing, Client-Isolation- & Egress-Matrix. |
| **RF-↔-LAN-Korrelation** | Gruppiert Dual-Band-BSSIDs anhand der Funk-Basis-MAC zu **physischen AP-Hardware-Clustern** (versteckte BSSIDs, Bänder, Kanäle, Hersteller, bestes RSSI) und korreliert exakte MACs/OUIs über WLAN-Probes, BLE-Geräte, ARP und IPv6-EUI-64-Hosts. |
| **Defensives WIDS & MITM-Erkennung** | Passive Evil-Twin-/Rogue-AP-Erkennung (Multi-OUI-SSID-Konflikte, WPA3/WPA2 → Open/WEP-Downgrades, Baseline-Abweichungen, Deauth-Korrelation) und passive MITM-Indikatoren (ARP-/Gateway-/DHCP-Konflikte, unerwartete TLS-SHA-256-Zertifikatswechsel, doppelte Zertifikate, IPv6-Rogue-RA), abgebildet auf ATT&CK (`T1557`, `T1600.001`, `T1200`), STIX 2.1, Suricata, Sigma und Report-Abschnitt **`5.31`**. |
| **Reporting & Persistenz** | Corporate-A4-Hochformat-PDF (via Headless Chromium), interaktiver Offline-HTML-Explorer, Markdown, strukturiertes JSON, JSONL-Events, Graphviz-DOT- & Mermaid-Topologiegraphen sowie persistente SQLite-Asset-Baseline (`data/dlm_network.db`). |

---

## Passives Multiband-RF-Spektrum (12 Bänder)

`src/dlm_network/importers/rf_spectrum.py` erweitert die passive Inventarisierung, Metadaten-Klassifizierung und defensive Alarmierung über **12 reine Empfangs-Spektrum- und optische Bänder** (ausgewiesen in **Abschnitt `5.30`** und in der CLI-KPI-Zusammenfassung):

| Band-ID | Frequenz / Medium | Quelle / Format | Analyse-Fokus (nur lesend) |
| :--- | :--- | :--- | :--- |
| `lf_rfid` | 125–134 kHz | `.rfid` | Protokoll-/Metadaten-Inventar (kein Cloning/Emulation) |
| `nfc_hf` | 13,56 MHz | `.nfc` | Karten-/Tag-Typ- & Metadaten-Inventar (kein Schreiben/Emulieren) |
| `subghz_315` | 315 MHz | `.sub` / Analyzer-Log | Modulation, Protokoll, Static-Fixed-Code-Risikoprüfung (`ADV-RF-SUBGHZ-STATIC`) |
| `subghz_433` | 433 MHz | `.sub` / Analyzer-Log | Modulation, Protokoll, Static-Fixed-Code-Risikoprüfung (`ADV-RF-SUBGHZ-STATIC`) |
| `subghz_868` | 868 MHz | `.sub` / Analyzer-Log | Modulation, Protokoll, Static-Fixed-Code-Risikoprüfung (`ADV-RF-SUBGHZ-STATIC`) |
| `subghz_915` | 915 MHz | `.sub` / Analyzer-Log | Modulation, Protokoll, Static-Fixed-Code-Risikoprüfung (`ADV-RF-SUBGHZ-STATIC`) |
| `wifi_24ghz` | 2,4 GHz (802.11) | Marauder / `tshark` | APs, versteckte SSIDs, Probes, defensives WIDS (`sniffdeauth`) |
| `ble_24ghz` | 2,4 GHz (BLE) | Marauder `sniffbt` / PCAP | Advertisements, OUI/Hersteller, Skimmer-Alarme (`sniffskim`) |
| `wpan_24ghz` | 2,4 GHz (802.15.4) | Logs / PCAP (`A1.2`) | Zigbee, Thread, 6LoWPAN, IEEE 802.15.4 & LoRaWAN-Erkennung |
| `wifi_5ghz` | 5 GHz (802.11) | Marauder / `tshark` | Dual-Band-APs, DFS-/Kanal-Statistik, physisches AP-Clustering |
| `ir_optical` | Infrarot | `.ir` | Protokoll-/Tasten-Metadaten-Inventar (kein TX/Replay) |
| `ibutton_1wire` | 1-Wire | `.ibtn` | Protokoll-/Key-Metadaten-Inventar (keine Emulation) |

> **Defensive-Advisor-Mapping:** Statische Sub-GHz-Fixed-Code-Assets lösen **`ADV-RF-SUBGHZ-STATIC`** aus (`LOW`, MITRE ATT&CK `T1557`).

---

## Hardware-Integration (Passiv & Defensives WIDS)

Ist ein **Flipper Zero** (USB-UART-Bridge) oder ein **ESP32/ESP32-C5 Marauder** per USB-Serial angeschlossen, startet `dlm-network auto` automatisch Zweig **`H1`** (`MarauderBackgroundSensor`) parallel zu `tshark`:

- **Passive Multi-Mode-Rotation (13 Modi, ESP32-C5-verifiziert):** `scanap` (2,4- & 5-GHz-APs + versteckte SSIDs), `sniffbt` (BLE-Advertisements), `sniffprobe` (gerichtete & Broadcast-Client-Probes), `sniffbeacon`, **`sniffdeauth`** (eingehende Deauth-/Disassoc-WIDS), **`sniffpwn`** (Pwnagotchi-Beacons), **`sniffpinescan`** (Wi-Fi-Pineapple-Signaturen), **`sniffmultissid`** (Multi-SSID-Beacon-Anomalien), **`sniffesp`** (ESP-/IoT-WLAN-Knoten), **`sniffbt -t airtag` / `flipper` / `flock`** (passive BLE-Tracker-Erkennung) und **`sniffskim`** (BLE-Skimmer-Erkennung).
- **Weitere lesende Befehle & SD-Importe:** `scanall`, `scansta`, `packetcount`, `sigmon`, `mactrack`, `info`, `settings`, `gps`, `gpsdata`, `nmea`, `channel`, `list -a/-s/-b/-c/-t/-i/-p` sowie Flipper-SD-Ordner-Auto-Erkennung (**Zweig `A3.4`** / `dlm-network import-flipper-sd <dir>`). Ausgewiesen in **Abschnitten `5.30`, `5.31` und `5.32`**.
- **Erzwungene Allowlist:** `ALLOWED_PASSIVE_COMMANDS` verhindert strukturell, dass ein offensiver, sendender, spoofender, Hash-erntender oder störender Serial-Befehl überhaupt abgesetzt werden kann.

## Integrierte Einzellauf-Selbstvalidierung

Jeder produktive `dlm-network auto`-Lauf führt automatisch eine **einmalige Post-Run-Selbstvalidierung** durch (`summary["run_self_validation"]`):

- Prüft, dass alle erzeugten Report-Artefakte (`Markdown`, `HTML`, `Interaktives HTML`, `A4-PDF`) existieren und nicht leer sind.
- Re-hasht jedes im `exports/forensic_manifest_sha256.json` gelistete Artefakt, um die durchgängige **SHA-256-Chain-of-Custody-Integrität** zu bestätigen.
- Kreuzvalidiert alle Advisor-Funde via `finding_validator.py` (`CONFIRMED`, `LIKELY_FALSE_POSITIVE`, `NEEDS_MANUAL_REVIEW`, `BENIGN_CONTEXT`) und zeigt das Ergebnis in der Terminal-KPI-Zusammenfassung.

Jederzeit nachträglich für frühere Läufe ausführbar via `dlm-network investigate <run_dir|summary.json>`.

---

## Schnellstart

```bash
# 1. CLI-Wrapper (~/.local/bin/dlm-network) & Dev-Abhängigkeiten installieren
python3 -m pip install -e ".[dev]"
make install

# 2. Benötigte Binaries prüfen & lokale Ziel-Konfiguration initialisieren
cp config/target.yaml.example config/target.yaml
make check

# 3. 31-Zweig-Entscheidungsbaum inspizieren & Routing vorschauen (0 Änderungen)
dlm-network auto --show-tree
dlm-network auto --plan-only

# 4. Voll automatisierte Live-Session (aktiven WLAN-Link erhaltend)
sudo /home/user/.local/bin/dlm-network auto wlan0 --keep-link -d 1800 --port-profile peak

# 5. Bestehenden Report mit schnellerer Folge-Session fortführen & erweitern
sudo /home/user/.local/bin/dlm-network auto wlan0 --keep-link -d 900 --scale 0.5 \
  --port-profile peak --continue-run data/runs/<run_id>

# 6. Offline-Forensik, 12-Band-Flipper-SD-Import, Batch-Triage & Diffs
dlm-network auto capture.pcapng --baseline baseline.pcapng
dlm-network import-flipper-sd /pfad/zu/flipper-sd-export
dlm-network pcap-diff vorher.pcapng nachher.pcapng --json-out diff.json
dlm-network import-marauder --list-ports
dlm-network query --port 443
```

> **Hinweis zu `sudo`:** `sudo` setzt `$PATH` zurück (`secure_path`). Entweder `/home/user/.local/bin/dlm-network` explizit aufrufen oder einmalig verlinken: `sudo ln -sf ~/.local/bin/dlm-network /usr/local/bin/dlm-network`.

---

## CLI-Referenz

<details>
<summary><b>Vollständige CLI-Befehlsreferenz ausklappen (21 Befehle)</b></summary>

<br />

| Befehl | Zweck |
| :--- | :--- |
| `dlm-network auto [target]` | Adaptiver Orchestrator (31 Zweige). Wichtige Flags: `--show-tree`, `--plan-only`, `--stealth`, `--monitor`, `--dry-run`, `--simulate-env`, `--port-profile {fast,standard,deep,peak,full}`, `--scale <0,25–5>`, `--keep-link`, `--no-hardware`, `--continue-run <pfad>`, `--baseline <pfad>`, `--merge <run>`, `--ssl-keylog`, `--rules`, `--redact`, `-d <sek>` (bis `14400`). |
| `dlm-network run` | Manueller Pipeline-Lauf, konfiguriert via `config/target.yaml` (`--mode`, `--profile`, `--preset`, `-i`, `-d`, `--dry-run`). |
| `dlm-network analyze <pcap>` | Offline-25-Plugin-PCAP-Forensik (`--preset`, `--ssl-keylog`, `--rules`, `--flag-regex`). |
| `dlm-network batch <dir>` | Multi-PCAP-Triage-Matrix, nach Risiko-Score & Funden sortiert. |
| `dlm-network diff <a> <b>` | Strukturierte Delta zwischen zwei Run-Verzeichnissen oder `summary.json`-Dateien. |
| `dlm-network pcap-diff <a> <b>` | Direktes PCAP-zu-PCAP-Delta (Hosts, Flows, DNS, TLS-SNIs, Flags). |
| `dlm-network import-nmap <xml>` | Importiert `nmap -oX`-XML (optional `--merge` in einen Run). |
| `dlm-network import-zeek <path>` | Importiert Zeek-TSV/JSON-Logs (`conn`, `dns`, `ssl`, `http`). |
| `dlm-network import-eve <eve.json>` | Importiert Suricata-EVE-Alarme, DNS, TLS & HTTP-Events. |
| `dlm-network import-marauder` | Importiert Flipper-/Marauder-Logs oder führt passiven Serial-Capture aus (`--live`, `--list-ports`, `--mode`, `--merge`). |
| `dlm-network import-flipper-sd <dir>` | Lesendes 12-Band-Flipper-SD-/Asset-Inventar (`.sub`/`.nfc`/`.rfid`/`.ir`/`.ibtn` + Sub-GHz-/802.15.4-Logs, `--merge`). |
| `dlm-network investigate <run>` | Automatische Post-Run-Finding-Investigation & -Validierung (`CONFIRMED` / `LIKELY_FALSE_POSITIVE` / `NEEDS_MANUAL_REVIEW` / `BENIGN_CONTEXT`, angepasster Risiko-Score, kopierbare lesende Verifizierungsbefehle, `--update-report`, `--json-out`). |
| `dlm-network suite [run_path]` | Prüft externe Suite-Tools (`wireshark`, `tshark`, `tcpdump`, `suricata`, `zeek`, `zui`, `networkminer`, `jq`, `cyberchef`), exportiert Filter-Bundles/Launcher & startet Tools via `--launch`. |
| `dlm-network query` | Durchsucht persistente SQLite-Asset-Baseline (`--ip`, `--mac`, `--port`, `--sni`, `--flags`). |
| `dlm-network watch -i <iface>` | Echtzeit-Terminal-Monitoring-Dashboard mit optionalem Ring-Buffer-PCAP. |
| `dlm-network slice <pcap> -o <out>` | Extrahiert gezielte Sub-PCAPs nach `--host`, `--stream`, `--vlan` oder `--filter`. |
| `dlm-network writeup <run>` | Erzeugt Markdown-CTF-/Forensik-Writeup-Gerüst. |
| `dlm-network report <run>` | Rendert PDF-/HTML-/Interaktiv-/Markdown-Reports neu (unterstützt `--redact`). |
| `dlm-network scan` | Lesender WLAN-AP-Scan (`iw dev <iface> scan`). |
| `dlm-network presets` | Listet integrierte Scan- & Forensik-Presets. |
| `dlm-network check-deps` | Validiert benötigte/optionale Binaries & YAML-Konfiguration. |

</details>

> Zusätzlich: `dlm-network engagements` (Einsatzfreigaben verwalten, `--purge-expired`), `dlm-network ui` (Web-Oberfläche) und `dlm-network worker` (Engine-Worker).

---

## Report-Fortführung (`--continue-run`)

`--continue-run <run_dir|summary.json>` (Aliase: `--resume`, `--extend-report`) erweitert einen bestehenden Report verlustfrei, statt bei null zu beginnen:

1. Legt einen automatischen Backup-Snapshot an (`summary_before_<new_run_id>.json`).
2. Führt passive Hosts, Pakete, `tshark`-Statistiken, 25 Plugin-Ausgaben, Flipper-/Marauder-AP/BLE/Probe/WIDS/RF-Spektrum-Inventare und aktive Phase-4-Funde zusammen (behält bestes RSSI, nicht-versteckte SSIDs und vereinigte offene Ports).
3. Erfasst die vollständige Session-Lineage und berechnet das exakte **Session-Delta** (`+packets`, `+hosts`, `+APs`, `+BLE`, `+probes`, `+open_ports`, `+flags`, `+SNIs`).
4. Lässt Korrelation, RF-↔-LAN-Clustering, Host-Rollen-Inferenz, Advisor-Scoring, Purple-/Blue-Exporte erneut laufen und aktualisiert alle Report-Formate (`PDF`, `HTML`, `Interaktiv-HTML`, `Markdown`, `JSON`).

---

## Purple-/Blue-Team- & DFIR-Exporte

Jeder Lauf erzeugt automatisch strukturierte Ausgaben unter `<run_dir>/exports/`:

| Artefakt | Zweck |
| :--- | :--- |
| `tshark_post/*` | `io_stat.txt`, dedupliziertes `protocol_hierarchy.txt`, `conversations_*.txt`, `endpoints_*.txt`, `dns_tree.txt`, `dns_queries_top.txt`, `http_tree.txt`, `http_hosts_urls.txt`, `tls_snis_versions.txt`, `expert_warnings.txt`, `ip_ttl_stats.txt`, `tcp_ports_seen.txt`, `arp_table_from_pcap.txt`, `ipv6_neighbors_ra.txt`, `mdns_services_detail.txt`, `ssdp_devices.txt` und `pcap_forensic_meta.txt` (SHA-256 + `capinfos`). |
| `purple_blue/iocs.{json,csv}` | Strukturierte Observables & IOCs, bereit für SIEM-/TIP-Ingest. |
| `purple_blue/stix_bundle.json` | Gültiges **STIX-2.1**-Threat-Intelligence-Bundle. |
| `purple_blue/generated_suricata.rules` | Defensive Suricata-Regeln aus den Lauf-Funden. |
| `purple_blue/generated_sigma.yml` | Defensives Sigma-YAML-Regelpaket. |
| `purple_blue/generated_zeek_notes.zeek` | Zeek-Post-Monitoring-Referenzskript. |
| `purple_blue/hardening_playbook.md` | Priorisiertes P1/P2/P3-Remediation-Playbook. |
| `forensic_manifest_sha256.json` | SHA-256-Chain-of-Custody-Manifest über Lauf-Artefakte. |
| `suite/*` | Sofort ausführbare `wireshark_filters.txt`, `open_wireshark.sh`, `open_zui.sh`, `open_networkminer.sh`, `open_cyberchef.sh`, `run_suricata.sh`, `run_zeek.sh` und `suite_handoff.md`. Zweig **`B7`** führt `suricata` & `zeek` automatisch aus, sobald installiert (`summary["suite_runs"]`, Report-Abschnitt **`5.34`**). |

---

## Projektstruktur

```text
dlm-network/
├── pyproject.toml                   # Paket-Metadaten, Abhängigkeiten & pytest-Konfig
├── Makefile                         # install, test, check, tree, plan, manual, release-*
├── .github/
│   ├── workflows/ci.yml             # Automatisierte pytest- + Hygiene-Audit-CI
│   ├── ISSUE_TEMPLATE/              # Sanitisierte Bug-/Feature-Vorlagen & Konfig
│   └── PULL_REQUEST_TEMPLATE.md     # PR-Checkliste für defensiven Scope & Hygiene
├── config/
│   ├── target.yaml.example          # Sanitisierte Konfigurationsvorlage
│   └── rules.yaml                   # Deklarative YAML-Erkennungsregeln
├── docs/
│   ├── assets/banner.svg            # Repository-Hero-Banner
│   ├── man/dlm-network.1            # Vollständige Linux-Manpage (make manpage)
│   └── hardware_and_analysis_suite.md
├── scripts/
│   ├── install.sh                   # Installiert ~/.local/bin/dlm-network & Manpage
│   ├── build_manual_pdf.py          # Erzeugt Corporate-A4-PDF-Handbuch
│   ├── check_release_hygiene.py     # Leak-/Secret-/Scan-Artefakt-Scanner
│   └── export_public_release.sh     # Allowlist-basierter GitHub-Release-Exporter
├── src/dlm_network/
│   ├── orchestrator.py              # 31-Zweig-Adaptiv-Orchestrierungs-Engine
│   ├── merge_engine.py              # Inkrementelle Run-Fortführung & Delta-Engine
│   ├── peak_recon.py                # RF-↔-LAN-Korrelation, Techstack, TLS/SSH/DNS/SNMP-Audits
│   ├── purple_blue_suite.py         # ATT&CK, Purple-Matrix, STIX 2.1, Rules, SHA-256-Manifest
│   ├── finding_validator.py         # Automatische Finding-Investigation & FP-/Evidenz-Validator
│   ├── wids_mitm_detect.py          # Defensive Evil-Twin-, Rogue-AP- & passive MITM-Erkennung
│   ├── metadata_probe.py            # Skaliertes lesendes Port-/HTTP-/TLS-/UDP-/DNS-/PTR-Probing
│   ├── passive_capture.py           # Capture-Manager, Protokoll-Gating & Shared-Cache
│   ├── suite_integration.py         # tshark-Nachbearbeitung & externe Suite-Übergabe
│   ├── advisor.py                   # Risiko-Scoring & priorisierte Empfehlungen
│   ├── reporter.py                  # Corporate-A4-PDF, HTML, interaktive UI & Markdown
│   ├── suite_platform/              # Modulare Plattform (8 Drop-in-Module, Queue, Konfig, USB-Health)
│   ├── web/                         # FastAPI-Control-Plane, WebSocket-Stream & Dark-Mode-WebUI
│   ├── importers/
│   │   ├── esp32_marauder.py        # Passiver/WIDS-Flipper-Zero- & ESP32-Marauder-Sensor
│   │   └── rf_spectrum.py           # 12-Band-passives RF-/optisches Inventar & Klassifizierung
│   └── analyzers/                   # 25 protokoll-gegatete PCAP-Forensik-Plugins
└── tests/                           # 150 automatisierte pytest-Tests
```

---

## Interaktive Suite, WebUI & Docker Compose

Seit **`v14.4.0`** liefert `dlm-network` die gehärtete **Interactive Suite Control Plane** (11 WebUI-Tabs, 8 Drop-in-Module, Drag-&-Drop-PCAP-/Log-Upload, interaktiver Asset-Topologiegraph, RF-/BLE-Charts, Run-Diff & Drift-Monitor, geplante Jobs + Webhooks, eingebetteter Report-Viewer mit isoliertem `REPORT_HTML_CSP` & signiertem DFIR-ZIP, Suricata-/Zeek-Log-Explorer, Post-Capture-Tools-Install-Plan-Modal, `POST /api/suite/install` & `scripts/install_postcapture_tools.sh` inkl. persistentem Offline-CyberChef direkt unter `/api/suite/cyberchef/` mit `CYBERCHEF_CSP` & `zeek-lts` in `Dockerfile.engine`, USB-Hotplug-/ESP32-C5-Health-Watchdog ohne `privileged: true`, isolierte `suite-engine`-Worker-Queue mit Live-Streaming-Logs & Capability-Heartbeat, Job-/Queue-Cleanup & Einzel-Delete, sicherer `config/target.yaml`-WebUI-Editor mit Secret-Masking & `.bak`-Backups, `ieee-data`-OUI-Hersteller-DB, `Europe/Berlin`-Zeitzonen-Standardisierung, TShark-4.x-`io,phs`-Fallback-Parsing, RBAC `operator`/`viewer`, JSONL-Audit-Log, vollständige `F5`-Refresh-State-Persistenz und optionales Caddy-TLS-Proxy-Profil).

```bash
# Lokale WebUI (erzeugt automatisch 0600-Token in data/.ui_token)
pip install -e ".[web]"
dlm-network ui --host 127.0.0.1 --port 8787

# Gehärteter Docker-Compose-Stack (non-root uid=10001, read-only rootfs, cap_drop: ALL)
cp .env.example .env
# Starkes DLM_API_TOKEN in .env setzen
docker compose up -d --build
```

Drop-in-Module liegen unter `src/dlm_network/suite_platform/modules/` (1 Datei = 1 Modul). Siehe **[docs/suite_architecture.md](docs/suite_architecture.md)** für Architektur, optionalen USB-Passthrough, Sicherheitsdesign und Modul-Authoring.

---

## Release-Hygiene & Datenschutz

Dieses Repository trennt Quellcode strikt von Laufzeit- und Mitschnitt-Artefakten. `.gitignore` schließt `data/`, `reports/`, `logs/`, `exports/`, `config/target.yaml`, `*.pcap*`, `*.db`, `*.keylog`, `*.log`, `*.sub`, `*.nfc`, `*.rfid` und `.env*` aus.

Vor jedem Commit oder Release ausführen:

```bash
make release-check     # Sucht nach verbotenen Ordnern/Endungen, Secrets & lokalen Zielwerten
make release-export    # Baut Allowlist-only-Staging-Verzeichnis & Tarball in dist/
```

---

## Dokumentation & Governance

| Dokument | Beschreibung |
| :--- | :--- |
| **[MANUAL.md](MANUAL.md)** | Vollständiges technisches Handbuch (`make manual` baut das Corporate-A4-PDF) |
| **[CHANGELOG.md](CHANGELOG.md)** | Versionshistorie & Release-Notes (`v8.0.0` – `v15.0.0`) |
| **[docs/suite_architecture.md](docs/suite_architecture.md)** | Interactive-Suite-Architektur, Docker-Compose-Stack, WebUI-Sicherheit & Modul-Authoring |
| **[docs/man/dlm-network.1](docs/man/dlm-network.1)** | Linux-Manpage (`make manpage` / `man -l docs/man/dlm-network.1`) |
| **[docs/hardware_and_analysis_suite.md](docs/hardware_and_analysis_suite.md)** | Hardware-Setup & Post-Capture-Suite-Integrationsleitfaden |
| **[SECURITY.md](SECURITY.md)** | Richtlinie zum autorisierten Einsatz, defensive Grenze & vertrauliche Schwachstellenmeldung |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | Beitragsregeln, UTF-8-Härtung & PR-Verifizierungs-Checkliste |
| **[LICENSE](LICENSE)** | MIT-Lizenz („WIE BESEHEN", ohne Gewährleistung) |

---

<div align="center">

<sub><b>NUR AUTORISIERTER &amp; DEFENSIVER EINSATZ</b> · Kein AP-Cloning · Kein MITM · Kein Deauth/Jamming · Keine Paket-Injektion · Kein Replay/Cloning<br />
Veröffentlicht unter der <a href="LICENSE">MIT-Lizenz</a> · Vor dem Veröffentlichen mit <code>make release-check</code> prüfen</sub>

</div>
