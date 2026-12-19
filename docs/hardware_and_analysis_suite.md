# Detaillierte Anleitung: Flipper Zero, ESP32 Marauder & Post-Capture-Analyse-Suite

Dieses Handbuch ergänzt **[MANUAL.md](../MANUAL.md)** und beschreibt praxisnah:
1. Den Unterschied zwischen **Hardware** (Laptop-Adapter, Flipper Zero, ESP32 Marauder) und **Software** (`dlm-network`, Treiber, `tshark`, Wireshark).
2. Die vollständige **Schritt-für-Schritt-Einbindung von Flipper Zero & ESP32 Marauder** inklusive des eingebauten Python-Importers **`dlm-network import-marauder`**.
3. Die produktive **Post-Capture-Analyse-Suite-Integration (`dlm-network suite`)** mit Bestandssoftware.

> **Sicherheits- & Scope-Grundsatz:** Alle beschriebenen Befehle und der Importer sind strikt auf **autorisierte, rein passive und diagnostische Erfassung** beschränkt. `ALLOWED_PASSIVE_COMMANDS` blockiert jegliche Deauth-, Jamming-, Beacon-Spam- oder Injektionskommandos automatisch auf Code-Ebene.

---

## 1. Grundbegriff: Ist der Laptop-Adapter Hardware oder Software?

**Der Laptop-Adapter ist Hardware.**

| Ebene | Beispiel | Typ | Aufgabe |
| :--- | :--- | :--- | :--- |
| **Physischer Adapter** | Internes WLAN-Modul (`wlan0`), Ethernet-Port (`eth0`), USB-WLAN-Stick, ESP32-Board | **Hardware** | Sendet und empfängt Funk-/Kabelsignale (2,4 / 5 / 6 GHz bzw. RJ45) |
| **Treiber & Kernel-Stack** | `iwlwifi`, `rtw88`, `mac80211`, Linux-Netzwerkstack | **Software** | Steuert den Hardware-Chip und stellt `wlan0`/`eth0` dem Betriebssystem bereit |
| **Capture- & Recon-Tools** | `dlm-network`, `tshark`, `tcpdump`, `iw`, `Wireshark` | **Software** | Liest Frames vom Interface, analysiert Protokolle und erzeugt Reports |

**Warum der Verbund stark ist:** Der Laptop-Adapter (`wlan0`) ist stark bei **hohem Durchsatz, 5/6 GHz, vollständigen Nutzdaten-PCAPs und Phase-4-Probes**. Der **ESP32 Marauder** ergänzt ihn als unabhängiger **2,4-GHz-/BLE-Passiv-Sensor**, ohne dass das Laptop-Interface umkonfiguriert oder unterbrochen werden muss.

---

## 2. Flipper Zero & ESP32 Marauder — Schritt-für-Schritt-Anleitung

### 2.1 Aufbau & Varianten
Du kannst die Geräte auf drei Arten nutzen:
1. **ESP32 Marauder direkt per USB am Laptop** (`/dev/ttyUSB0` oder `/dev/ttyACM0`, `115200 Baud`).
2. **ESP32 Marauder als Wi-Fi-Devboard auf dem Flipper Zero** (GPIO-Aufsatz; Flipper dient als Stromversorgung/Steuerung oder USB-UART-Bridge via *USB-UART Bridge App*).
3. **Offline per microSD-Karte:** Marauder speichert `.pcap`-Dateien und Scan-Logs auf die SD-Karte → anschließend direkt mit `dlm-network auto <datei>` auswerten.

### 2.2 Vorbereitung auf Linux (einmalig)
```bash
# Prüfen, ob pyserial installiert ist (auf diesem System: 3.5 vorhanden)
python3 -c "import serial; print(serial.__version__)"

# Optional: Benutzer in Gruppe dialout aufnehmen (Zugriff auf /dev/ttyACM* / /dev/ttyUSB* ohne sudo)
sudo usermod -aG dialout "$USER"
# Danach einmal ab- und wieder anmelden

# Angeschlossene Flipper-/ESP32-Ports mit dlm-network automatisch erkennen
dlm-network import-marauder --list-ports
```

### 2.3 Zulässige rein passive Marauder-Kommandos
Der Python-Importer **`src/dlm_network/importers/esp32_marauder.py`** erlaubt ausschließlich folgende **Read-only-/Passiv-Befehle** (`ALLOWED_PASSIVE_COMMANDS`):

| Kommando | Was es passiv erfasst | Ergebnis in `dlm-network` |
| :--- | :--- | :--- |
| `scanap` / `list -a` | Sichtbare 2,4-GHz-Access-Points (`BSSID`, `ESSID`, `Kanal`, `RSSI`) | `wifi_frames.aps` + OUI-Hersteller + Report-Sektion `5.26` |
| `scansta` / `sniffprobe` / `list -s` | Passive Client-Stations & Probe-Requests (gesuchte SSIDs) | `wifi_frames.client_pnls` (Probed Network Lists) |
| `sniffbeacon` | Passive 802.11-Beacon-Frames | AP-Inventar & Signalübersicht |
| `sniffbt` / `list -b` | Passive BLE-Geräte & Beacons (`MAC`, `RSSI`, `Name`) | `hardware_sensors.esp32_marauder.ble_devices` |
| `stopscan` | Beendet den laufenden passiven Scan sauber | Abschluss des Serial-Streams |

### 2.4 Drei konkrete Workflows mit dem Python-Importer

#### Workflow A — Live über USB-Serial (parallel zum Laptop-Lauf!)
Starte zuerst auf Terminal 1 deinen normalen `dlm-network`-Lauf (oder öffne ein bestehendes Run-Verzeichnis) und erfasse auf Terminal 2 parallel passiv mit dem ESP32 Marauder:
```bash
# Terminal 1: Normaler adaptiver Lauf auf dem Laptop-Adapter (5 GHz / LAN / VPN)
sudo /home/user/.local/bin/dlm-network auto -d 60

# Terminal 2: 20 Sekunden passiver AP-Scan vom ESP32 Marauder (115200 Baud)
dlm-network import-marauder --live /dev/ttyACM0 --mode scanap -d 20

# ODER passiver BLE-Scan + direktes Zusammenführen (--merge) in den Laptop-Lauf!
dlm-network import-marauder --live /dev/ttyACM0 --mode sniffbt -d 20 \
  --merge /home/user/dlm-network/data/runs/<run_id>
```

#### Workflow B — Gespeicherte Marauder-Logs oder Flipper-Dateien (`.log`, `.txt`, `.json`, `.sub`, `.nfc`, `.rfid`)
`dlm-network auto` erkennt das Format automatisch als **Entscheidungsbaum-Zweig `A3.4` (`OFFLINE_MARAUDER_LOG`)**:
```bash
# Automatische Erkennung & Report-Erstellung
dlm-network auto /pfad/zu/marauder_scan.log

# Mit Zusammenführung in einen bestehenden Laptop-PCAP-Lauf
dlm-network import-marauder /pfad/zu/marauder_scan.log \
  --merge /home/user/dlm-network/data/runs/<run_id>

# Flipper-Zero-Metadaten (rein passiv: Typ, Frequenz, Protokoll/UID)
dlm-network auto /pfad/zu/gate_info.sub
```

#### Workflow C — SD-Karten-PCAP vom Marauder direkt auswerten
```bash
# Marauder-PCAP löst automatisch Zweig A1.1 (Wireless 802.11) aus!
dlm-network auto /pfad/zu/beacon_0.pcap
```
Das aktiviert automatisch `wifi_frames` (AP-IEs, passive Hidden-SSID-Aufdeckung, Client-PNLs), `flag_scanner`, `credentials` und `anomalies` inklusive A4-PDF und Interactive HTML.

### 2.5 Typische Grenzen & Troubleshooting
- **Nur 2,4 GHz beim klassischen ESP32:** Für 5/6 GHz und vollen Nutzdaten-Verkehr (`HTTP`, `SMB`, `TLS`) bleibt der Laptop-Adapter (`tshark`) primär.
- **`Permission denied` auf `/dev/ttyACM0`:** Benutzer zur Gruppe `dialout` hinzufügen (siehe 2.2) oder `--live` gezielt testen.
- **Flipper als UART-Bridge:** Auf dem Flipper unter `Apps → GPIO → USB-UART Bridge` starten, dann den entsprechenden `/dev/ttyACM*`-Port an `dlm-network import-marauder --live` übergeben.

---

## 3. Post-Capture-Analyse-Suite (`dlm-network suite`)

`dlm-network` ersetzt bewusst **nicht** Wireshark, Suricata oder Zeek — es **orchestriert** sie. Bei jedem Lauf wird automatisch unter `<run_dir>/exports/suite/` ein fertiges **Handoff-Bundle** erzeugt:

| Datei im Bundle | Inhalt |
| :--- | :--- |
| `suite_handoff.md` | Lokaler Tool-Status + fertige Copy-Paste-Befehle für den jeweiligen Lauf |
| `wireshark_filters.txt` | Dynamisch generierte Display-Filter für genau die gefundenen Flags, Credentials, Streams, ARP-Konflikte, IKE/VPN-Sitzungen, Binary-Ports und YAML-Rule-Alerts |
| `open_wireshark.sh` | Öffnet `evidence_focus.pcapng` (oder das Voll-PCAP) direkt mit dem relevantesten Filter in Wireshark |
| `run_suricata.sh` | Führt `suricata -r <pcap>` aus und re-importiert `eve.json` automatisch via `dlm-network auto` |
| `run_zeek.sh` | Erzeugt Zeek-Protokolllogs (`conn/dns/ssl/http.log`) und re-importiert sie via `dlm-network import-zeek` |

### Direkte CLI-Steuerung
```bash
# 1. Prüfen, welche Suite-Tools lokal installiert sind
dlm-network suite

# 2. Handoff-Bundle für einen bestimmten Lauf (neu) erstellen & anzeigen
dlm-network suite /home/user/dlm-network/data/runs/<run_id>

# 3. Wireshark direkt auf dem Fokus-PCAP starten
dlm-network suite /home/user/dlm-network/data/runs/<run_id> --launch wireshark

# 4. Suricata oder Zeek ausführen und Ergebnisse automatisch zurückimportieren
dlm-network suite /home/user/dlm-network/data/runs/<run_id> --launch suricata
dlm-network suite /home/user/dlm-network/data/runs/<run_id> --launch zeek
```

### Aktueller Stand auf diesem System
- **Direkt verfügbar:** `wireshark` (`/usr/bin/wireshark`), `tshark` (`/usr/bin/tshark`), `tcpdump` (`/usr/bin/tcpdump`), `jq` (`/usr/bin/jq`), `pyserial` (`3.5`).
- **Optional nachrüstbar (bei Bedarf):** `sudo apt install suricata`, Zeek (über [zeek.org](https://zeek.org/get-zeek/)), Zui/Brim (für sehr große PCAPs + Zeek-Logs), NetworkMiner (Datei-Rekonstruktion) und CyberChef (interaktiver Decoder).
