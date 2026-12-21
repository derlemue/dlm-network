# `dlm-network` — Vollständiges Benutzer- & Betriebs-Manual

> **Aktueller Stand:** **`v14.4.0` (Interactive Suite — Clean HOST/Container Status UX)** (Stand: **2026-12-21**)  
> **Test- & Qualitätsstatus:** `110/110 pytest passed` (inkl. WebUI Config-Editor, Streaming-Queue, Job-Cleanup, Capability-Sync, Post-Capture Install-Plan & `POST /api/suite/install`, Batch-Partial-Success, eingebettetem CyberChef `/api/suite/cyberchef/` + `CYBERCHEF_CSP`, `REPORT_HTML_CSP`, TShark-4.x `io,phs`-Fallback, dynamischem `__version__`, 12-Band RF-Spektrum, Continuation-Merge, Purple/Blue/STIX, defensivem WIDS, Peak-Recon & GitHub-Hygiene-Tests)  
> **Installationspfad:** `/home/user/dlm-network` · CLI-Wrapper: `/home/user/.local/bin/dlm-network` **  
> **Begleitdokument:** [Hardware-Integration (Flipper Zero / ESP32 Marauder) & Analyse-Suite](file:///home/user/dlm-network/docs/hardware_and_analysis_suite.md)  
> **Pflegeregel (Living Document):** Dieses Manual wird bei jedem Feature-Release, Bugfix oder Patch über die Projektregel [GEMINI.md](file:///home/user/dlm-network/GEMINI.md) verbindlich mitaktualisiert.

---

## 1. Versions-, Patch- & Final-Stand (Changelog)

| Version | Stand | Schwerpunkte & Patches |
| :--- | :--- | :--- |
| **`v14.4.0`** *(aktuell · HOST/Container UX)* | 2026-12-21 | **Klare Status-Trennung im Container:** Optionale Desktop-/GUI-Tools (`wireshark`, `zui`, `networkminer`) werden in Übersicht & Install-Modal nicht mehr als gelbes `FEHLT` markiert, sondern sauber als blaues **`HOST`**-Badge (Kopfzeile **`6/6 Container · +3 Host`**, Button **`Installationsplan`**). **`110/110 pytest`.** |
| **`v14.3.0`** | 2026-12-21 | **Sauberes Batch-Ergebnis & Live-Log-Flush:** `--install all`/`cli` meldet in gehärteten Containern bei `0` Fehlern und nur optionalen GUI-Tools sauber **`completed`** (`partial=True`, Exit `0`) statt rotem `failed`; WebUI zeigt `HOST`-Badge + Copy statt irreführendem `Installieren`-Button für Desktop-Apps; `worker.py` flusht die erste Log-Zeile sofort (kein kurzes `(keine Ausgabe)`). **`110/110 pytest`.** |
| **`v14.2.0`** | 2026-12-21 | **Offline-CyberChef direkt im Browser + Asset-Regex-Fix:** (1) `GET /api/suite/cyberchef/` mit eigener isolierter `CYBERCHEF_CSP` (`worker-src 'self' blob:`, Traversal-Schutz via `safe_resolve_under`) und **Öffnen**-Button direkt in der Suite-Kachel & im Install-Modal (**`6/9 OK`** im Container!). (2) CyberChef-Release-Asset-Matcher auf `^CyberChef.*\.zip$` gefixt (fängt `CyberChef_<sha>.zip` ohne `v`-Präfix). **`109/109 pytest`.** |
| **`v14.1.0`** | 2026-12-21 | **Vollständiges Code-/Security-/Report-Audit & Minor-Release:** (1) **Isolierte `REPORT_HTML_CSP`** für `/api/reports/*.html` (`script-src 'unsafe-inline'; connect-src 'none'`), Viewer `#viewer-card` über der Report-Liste inkl. **In neuem Tab** & `sandbox="allow-scripts"`, keine `onclick=`-Handler (`data-copy`/`data-zoom`, `fallbackCopy`). (2) **TShark-4.x `io,phs`- & `overall_risk_score`-Fixes** in `passive_capture.py`, `interactive_html.py`, `reporter.py`, `web/app.py` und `analytics.py` (behebt `PAKETE: 0` und `risk_score: 0`). (3) **Post-Capture-Installer** (`scripts/install_postcapture_tools.sh`, `GET /api/suite/install-plan`, **`POST /api/suite/install`**, `zeek-lts` in `Dockerfile.engine`, persistenter Userspace-CyberChef-Install, WebUI-Modal **Fehlende installieren** mit **Installieren**- & Copy-Buttons & `CLI`/`GUI`-Badges). (4) **Globale `Europe/Berlin`-Zeitzone**, **Hotplug-USB ohne `privileged: true`** (`device_cgroup_rules` + `/dev:ro rslave`), gecachte Dockerfile-Python-Layer & **dynamisches `__version__`** in allen Modulen/Reports (`cli_ui.py`, `main.py`, `orchestrator.py`, `reporter.py`). **`108/108 pytest`.** |
| **`v14.0.0-alpha2`** | 2026-12-21 | **Alle 10 Suite-Ausbaustufen + Produktiv-Fixes:** Upload + Magic-Byte-Check, Asset-Topologie, RF-/BLE-Charts, Run-Diff/Jaccard, Schedules/Webhooks, Report-Viewer + DFIR-ZIP, Streaming-SQLite-Worker-Queue (`dlm-network worker` + Capability-Heartbeat + Cleanup/Einzel-Delete), Flipper/Marauder Bridge-Auto-Detect, sicherer WebUI `target.yaml`-Editor (Maskierung, Validierung, `.bak`), `ieee-data` OUI-DB (`39.627` Einträge), `DLM_*`-Container-Pfade, WebUI-Redesign + `F5`-Persistenz + WS-Reconnect, RBAC (`operator`/`viewer`), Audit-Log & Caddy-TLS-Profil. **8 Drop-in-Module, 11 WebUI-Tabs, `102/102 pytest`.** |
| **`v14.0.0-alpha1`** | 2026-12-21 | **Modulare Suite-Plattform (`suite_platform/`), 6 Drop-in-Module (mit/ohne Flipper & Marauder), FastAPI WebUI + WebSocket (`dlm-network ui`, `127.0.0.1:8787`, `DLM_API_TOKEN`, CSP), gehärteter Docker-Compose-Stack (`suite-api` Non-Root + `--profile engine`), `docs/suite_architecture.md`.** |
| **`v13.3.8-rc2`** | 2026-12-20 | **Live-Audit- & 120-Min-Golden-RC:** `H1` `hw_sensor.modes`-Fix, `sniffmultissid` `:`-Hidden-AP-Fix, `wids_mitm_detect`- & `covert_channels`-Einzel-Label-Fix, `B7` Suricata/Zeek echte Event-/Zeilen-Counts + Offload-Noise-Trennung + Rerun-Idempotenz, dynamische `__version__`-Labels, `README`-Badge ohne `(1)`. 2h-Live-Lauf verifiziert (`SHA-256 327/327 OK`). |
| **`v13.3.8-rc1`** | 2026-12-20 | **Automatische Finding-Investigation (`finding_validator.py`, CLI `investigate`, Sektion `5.33`), vollständige Post-Capture-Suite `9/9` (`suricata 8.0.8`, `zeek 9.0.2`, `zui 1.18.0`, `networkminer 3.2`, `cyberchef v11.7.0`, Branch **`B7`**, Sektion `5.34`), einmalige Self-Validation (`summary["run_self_validation"]`), XOR-Fix, CI-Fix (`✓ success`).** |
| **`v13.3.7-rc1`** | 2026-12-20 | **ESP32-C5 Extended Passive WIDS (13 Modi), TP-Link IoT, KI-freie Doppel-Lauf-Validierung (`autonomous_validate.py`), Linux-Manpage (`dlm-network(1)`), Report-Sektion `5.32`, Nullwert-Kontext-UX & Live-Bugfixes (`HiddenSSID(H1)`, `wids_mitm_detect`-Schema, Tracker-Parser).** `ALLOWED_PASSIVE_COMMANDS` bleibt strikt passiv/defensiv. |
| **`v12.2.0`** | 2026-12-20 | **Defensive Evil-Twin-, Rogue-AP- & Passive MITM-Erkennung (`wids_mitm_detect.py`):** Multi-OUI-SSID-Konflikte, Verschlüsselungs-Downgrades, Baseline-Abweichungen, Deauth-Korrelation, ARP-/Gateway-/DHCP-Anomalien, unerwartete TLS-Zertifikatswechsel & Duplikate; 6 Advisor-Regeln, ATT&CK-Mapping (`T1557`/`T1600.001`/`T1200`), STIX 2.1 / Suricata / Sigma-Exporte sowie Report-Sektion **`5.31`**. Rein passiv/defensiv (`ALLOWED_PASSIVE_COMMANDS` bleibt strikt aktiv). |
| **`v12.1.0`** | 2026-12-20 | **12-Band Multi-RF-Spektrum (`rf_spectrum.py`):** passive/lesende Abdeckung für LF-RFID (`125 kHz`), HF-NFC (`13,56 MHz`), Sub-GHz (`315/433/868/915 MHz`), WLAN `2,4/5 GHz`, BLE, `802.15.4`/Zigbee/Thread/6LoWPAN/LoRaWAN, IR & iButton; neuer CLI-Befehl **`import-flipper-sd <dir>`** (inkl. Auto-Erkennung in `A3.4`), Report-Sektion **`5.30`** und Advisor-Regel **`ADV-RF-SUBGHZ-STATIC`** (`LOW`). `ALLOWED_PASSIVE_COMMANDS` bleibt strikt aktiv. |
| `v12.0.0` | 2026-12-19 | **Vollständiges Rebrand-Cleanup & GitHub-Release:** alle verbliebenen Alt-Namen im Code/Tests/Scripts/Configs/Docs bereinigt, `README.md` mit Mermaid-Architekturdiagramm & CLI-Matrix neu aufgebaut, `ALLOWED_PASSIVE_COMMANDS` bewusst als defensive/passive WIDS-Sicherheitsgrenze erhalten. |
| `v10.0.0-rc1` | 2026-12-19 | **Major Release Candidate — All-In-One Peak Recon, Forensics & Purple/Blue-Team:** (1) **Lauf-Fortsetzung (`--continue-run` / `--resume` / `--extend-report`, Zweig `C7`, `merge_engine.py`)** setzt bestehende Reports verlustfrei fort (Backup `summary_before_<run_id>.json`, Session-Lineage, exaktes Session-Delta, Sektion `5.29`), (2) **Purple-/Blue-Team & DFIR Suite (`purple_blue_suite.py`, Zweig `B6`, Sektion `6.17`)**: MITRE ATT&CK Enterprise Mapping, Purple-Kontrollmatrix, IOC-JSON/CSV, **STIX 2.1 Bundle**, auto-generierte Suricata-/Sigma-/Zeek-Rules, Hardening-Playbook & **SHA-256 Chain-of-Custody Manifest**, (3) **Erweiterter defensiver Flipper/Marauder-WIDS-Modus** (`sniffdeauth`, `sniffskim`, `sniffesp`, `gpsdata`, `channel`, `list -c`, `.ir`/`.ibtn`, `ADV-WIDS-DEAUTH`/`ADV-WIDS-SKIMMER`; offensive Kommandos bleiben strikt blockiert), (4) **Unbounded Peak Reporting & `v10.0.1`-Speed-Fix** (`concurrency=48` / `rate_limit_ms=10 ms` auch bei `--scale < 2.0`), (5) **GitHub-fähige Release-Struktur** (gehärtetes `.gitignore`, `scripts/check_release_hygiene.py`, `scripts/export_public_release.sh`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.github/workflows/ci.yml`). Entscheidungsbaum: nun **31 Zweige**. |
| `v9.0.0` | 2026-12-19 | **Peak-Level Enterprise-Recon & Cross-Layer Korrelation (`peak_recon.py`):** (1) **RF ↔ LAN Korrelation (`correlate_rf_and_lan`, Sektion `5.28`)**: gruppiert Dual-Band-BSSIDs nach Radio-Basis-MAC zu physischen AP-Einheiten, korreliert exakte MACs & OUIs über Flipper/Marauder, Probe-Clients, BLE & LAN/IPv6-EUI-64, (2) **Port-Profil `peak`** (~**300+ Ports**, Default in `auto`), (3) **SSH-Algorithmus-Audit** (`deep_ssh_audit`), **TLS-Zertifikats-Posture** (`deep_tls_posture`), **HTTP Tech-Stack-, Cookie-Flag- & CORS-Audit**, **tiefes DNS-Intel** (`TXT`/`CAA`/`SOA`/`NS`/`MX`/`SRV`/CHAOS/`DoT 853`), **Read-only SNMP MIB-II Enum**, (4) **Host-Rollen-Inferenz (`6.14`)**, (5) **Chain-of-Custody `pcap_forensic_meta.txt` (SHA-256 + `capinfos`)**. |
| `v8.3.0` | 2026-12-19 | **Deep-Recon-Upgrade, `--scale`-Multiplikator & Real-Hardware-`sniffprobe`-Fix:** (1) **Reales ESP32-C5-`sniffprobe`-Format** (`-XX Ch: N Client: <MAC> Requesting: <SSID>`) inkl. `probe_clients`-Inventar (am Echtlog verifiziert: gerichtete Probes & Probe-Clients vollständig erfasst), (2) **`tshark_post`-Deduplizierung** (`io,phs` IPv4+IPv6 aggregiert, `expert,warn`-Header gefiltert + neu: `dns_queries_top.txt`, `http_hosts_urls.txt`, `ip_ttl_stats.txt`, `tcp_ports_seen.txt`), (3) **PDF-Header- & Fußzeilen-Harmonisierung** + Report-Tabellen für Probe-Requests/Clients, HTTP-Endpunkte (`6.7b`) & PTR-Sweep (`6.7c`), (4) **Next-Level Read-only Recon:** `PORT_PROFILES["deep"]` auf **~195+ Ports** erweitert, erweiterte HTTP-Metadaten- & Status-/API-Pfad-Triage (`/health`, `/metrics`, `/api`, `/swagger.json`, `/openapi.json`, `/graphql`, `/admin`, `/login` u. a. + Infra-Header), **Reverse-DNS-PTR-Sweep**, (5) **`--scale <1.0–5.0>`** in `dlm-network auto` (`duration_sec`-Obergrenze `14400 s` = 4 h). |
| `v8.2.0` | 2026-12-19 | **Pro-Grade Dual-Hardware-Automatisierung & Deep-Recon:** (1) **Bugfix für konkatenierte ESP32-C5-Marauder-`sniffbt`-BLE-Ausgabe** (`-XX Device: <MAC|NAME>` auf einer Zeile ohne Umbrüche), (2) **Paralleler Hintergrund-Hardware-Sensor `MarauderBackgroundSensor` (Zweig `H1`)** in `dlm-network auto` (Multi-Mode-Rotation `scanap`/`sniffbt`/`sniffprobe`/`sniffbeacon`, RSSI-Deduplizierung, `--no-hardware`), (3) **Automatisierte `tshark`-Deep-Post-Processing-Pipeline (Zweig `B5`)** (`exports/tshark_post/`: `io,stat`, `io,phs`, Conversations, Endpoints, DNS/HTTP-Trees, TLS-SNIs, `expert,warn` + Report-Sektion `5.27`/`4.17`), (4) **Port-Profile** (`fast`: 20, `standard`: 48, `deep`: ~120, `full`: 1–65535; Default in `auto`: `--port-profile deep`, `max_hosts=16`), `--keep-link`, erweitertes HTTP-Triage- & UDP-Limit (`8` Hosts). Entscheidungsbaum: **29 Zweige**. |
| `v8.1.0` | 2026-12-19 | **Flipper-Zero- & ESP32-Marauder-Python-Importer** (`src/dlm_network/importers/esp32_marauder.py`, strikt passive Allowlist, `pyserial`-Live-Capture, `.log`/`.json`/`.sub`/`.nfc`/`.rfid`, `--merge`, **Real-Hardware-Patch** für Dual-Band ESP32-C5-Ausgabe ohne `RSSI:`-Präfix inkl. `band` 2,4/5 GHz & `hidden`-SSID-Erkennung, verifiziert am Flipper Zero `/dev/ttyACM0`: 64 APs), neuer Entscheidungsbaum-Zweig **`A3.4`**, CLI **`import-marauder`**, Report-Sektion `5.26` / `4.16`, sowie **Post-Capture-Analyse-Suite-Integration** (`src/dlm_network/suite_integration.py`, CLI **`suite`**) + Guide [docs/hardware_and_analysis_suite.md](file:///home/user/dlm-network/docs/hardware_and_analysis_suite.md). |
| `v8.0.0` | 2026-12-19 | **Umzug & professionelle Neustrukturierung nach `/home/user/dlm-network`:** Standard-`src/dlm_network`-Package-Layout (saubere `dlm_network.*`-Imports in allen 49 Modulen/Tests, dynamische `PROJECT_ROOT`-Auflösung), `pyproject.toml` mit `setuptools` & `[project.scripts]`, `Makefile`, `.gitignore`, `scripts/install.sh` (CLI `dlm-network` +), umbenannte Datenbank `data/dlm_network.db` (alle Bestandsdaten übernommen), `config/target.yaml.example`, sowie Architektur-Doku [docs/hardware_and_analysis_suite.md](file:///home/user/dlm-network/docs/hardware_and_analysis_suite.md) (Flipper Zero, ESP32 Marauder & Post-Capture-Analyse-Suite). |
| `v7.1.0` | 2026-12-19 | **Vollautomatische adaptive Orchestrierung (`auto`)** mit 26 Entscheidungsbaum-Zweigen (`A1–A4`, `B1–B4`, `C1–C6`), 10 Simulationsumgebungen (`--simulate-env`), Echtzeit-Capture-Fortschrittsbalken (`capture_progress` + `status_spinner`), 30-s-Kompakt-Default für `auto`, **UTF-8-Härtung** (`encoding="utf-8", errors="replace"`) für alle `subprocess`-Aufrufe (Fix für binäre TLS-1.3-Tickets), **Phase-4-Fehlerisolation**, `chown` im `finally`-Block, **TShark-4.6-Feldnamen-Fixes** (`hsrp`, `vrrp.virt_rtr_id`, `eigrp.ipv4.destination`, `dhcpv6.dns_server`) und Living-Manual. |
| `v7.0.0` | 2026-12-18 | **High-Speed Engine** (Single-Pass `io,phs` Protocol-Gating, Thread-Safe Shared Scapy Cache, paralleler 6-Worker-Plugin-Runner), **Recon-Advisor & Risk-Scoring** (`advisor.py`), direkter **`pcap-diff`**, 3 neue Plugins (`vpn_ike`, `enterprise_ops`, `hardware_binary` = **25 Plugins**), 3 neue Active-Discovery-Probes (`SNMPv3 EngineID`, `NetBIOS NBSTAT`, `Active mDNS Browse`), A4-PDF-Pagination (`thead` repeating, `break-after: avoid`). |
| `v6.0.0` | 2026-12-18 | Enterprise- & Cloud-Workbench: `modern_fingerprints` (JA4, HASSH, QUIC, Cloud-OUIs, asymmetrisches Routing), `mail_forensics`, `remote_access` (RDP/VNC/SMB-Timeline), `traffic_patterns` (Burst-SVG-Sparkline + Interactive-Shell-Heuristik), `rule_engine` (`config/rules.yaml`), `cloud_proxy_recon` (Docker/K8s/WPAD/ASN), Zeek- & Suricata-EVE-Importer, `batch`, `slice`, `writeup`. |
| `v5.0.0` | 2026-12-18 | Interaktive Offline-HTML-Workbench (`report_*_interactive.html`), `voip_rtp` (SIP/G.711-to-WAV), `db_storage` (MySQL/PG/Redis/Mongo/DNS-Intel), `stream_exporter`, `decoder_chain` (Multi-Stage-Auto-Decoder), Deep Active Recon (`deep_recon.py`), SQLite-Asset-Wissensbasis (`query`), Echtzeit-Dashboard (`watch`), Nmap-XML-Importer (`import-nmap`). |
| `v4.0.0` | 2026-12-18 | `passive_fingerprinting` (p0f/JA3/JA3S/SNI), `stream_carver`, `ipv6_recon` (EUI-64/Rogue-RA), `ad_enterprise`, `iot_ot`, `usb_ble`, `wifi_frames`, Asset-Korrelator & dynamischer SVG-Topologiegraph (`correlator.py`), Presets (`presets`), Client-Isolation, Egress-Matrix & Path-MTU. |
| `v3.0.0` | 2026-12-18 | Subcommand-CLI, erste 6 CTF-Analyzer-Plugins, Scapy-DHCP-TLV-Decoder (inkl. Opt 82/114/121/224–254), Rich-Terminal-UI, `--redact`-Anonymisierung & Corporate-A4-PDF-Export. |
| `v2.0.0` | 2026-12-17 | Basis-Diagnoseskript für offene Test-Hotspots (Scope-Lock, LAA-MAC, DHCP, passives Capture, Policy-Routing, garantierter Rollback). |

---

## 2. Projektstruktur (`/home/user/dlm-network`)

```text
dlm-network/
├── pyproject.toml                   # Python-Paketdefinition (setuptools, src-Layout, CLI, pytest)
├── Makefile                         # Standard-Workflows (install, test, check, tree, plan, dry-run, clean)
├── .gitignore                       # Schließt Laufzeitdaten, Reports, Logs & lokale target.yaml aus
├── README.md                        # Kompakter Einstieg & Schnellreferenz
├── MANUAL.md                        # Vollständiges Living-Manual (diese Datei)
├── GEMINI.md                        # Verbindliche Pflege- & Sicherheitsregeln
├── config/
│   ├── target.yaml                  # Aktive Ziel-/Scope-Lock-Konfiguration
│   ├── target.yaml.example          # Saubere Vorlage ohne reale Umgebungswerte
│   └── rules.yaml                   # Deklarative YAML-Detection-Rules
├── docker-compose.yml               # Gehärteter Compose-Stack (suite-api, engine, proxy)
├── deploy/                          # Dockerfile.api (non-root + ieee-data), Dockerfile.engine, Caddyfile
├── docs/
│   ├── suite_architecture.md        # Architektur der Interactive Suite & Modul-Entwicklung
│   ├── man/dlm-network.1            # Linux-Manpage (dlm-network)
│   ├── dlm-network_manual.pdf       # Corporate-A4-PDF-Manual
│   └── hardware_and_analysis_suite.md  # Flipper Zero, ESP32 Marauder & Post-Capture-Analyse-Suite
├── scripts/
│   └── install.sh                   # Installiert ~/.local/bin/dlm-network (+ dlm-Alias)
├── src/
│   └── dlm_network/                 # Hauptpaket (alle 22 Kernmodule + 25 Analyzer-Plugins)
│       ├── __init__.py
│       ├── main.py                  # CLI-Einstiegspunkt (dlm-network)
│       ├── orchestrator.py          # Adaptiver Entscheidungsbaum (29 Zweige inkl. H1 & B5)
│       ├── advisor.py               # Recon-Advisor & Risk-Scoring
│       ├── suite_integration.py     # Post-Capture-Suite Handoff & Launcher (Wireshark/Suricata/Zeek)
│       ├── importers/
│       │   └── esp32_marauder.py    # Passiver Flipper-Zero- & ESP32-Marauder-Importer (Datei + USB-Serial)
│       └── analyzers/               # 25 modulare PCAP-Analyzer-Plugins
├── tests/                           # 9 Testmodule (45 automatisierte pytest-Tests)
├── data/
│   ├── dlm_network.db               # Persistente SQLite-Asset-Wissensbasis
│   └── runs/                        # Archivierte Durchläufe & PCAPs
├── reports/                         # Erzeugte PDF-, HTML-, Interactive-UI- & Markdown-Berichte
└── logs/
    └── execution.log                # Debug-Ausführungsprotokoll
```

---

## 3. Schnellstart & Aufruf (User vs. `sudo`)

### Installation & `sudo`-Hinweis
Der Benutzer-Wrapper liegt unter `/home/user/.local/bin/dlm-network`. Da `sudo` aus Sicherheitsgründen `$PATH` zurücksetzt (`secure_path`), gibt es zwei Wege für Live-Läufe mit Root-Rechten:

```bash
# Direktaufruf mit vollem Pfad
sudo /home/user/.local/bin/dlm-network auto

# ODER einmalig systemweit verlinken (danach reicht überall `sudo dlm-network ...`)
sudo ln -sf /home/user/.local/bin/dlm-network /usr/local/bin/dlm-network
```

### Die 6 wichtigsten Befehle im Alltag
```bash
# 1. Vollautomatischer Live-Lauf (erkennt Interface, Umgebung & selektive Probes automatisch)
sudo /home/user/.local/bin/dlm-network auto -d 60

# 2. Vollautomatisch auf PCAP, PCAP-Ordner oder Nmap-/Zeek-/Suricata-Logs
dlm-network auto capture.pcapng --baseline baseline.pcap

# 3. Vorab prüfen, welchen Entscheidungsbaum-Zweig dlm-network wählen würde (0 Änderungen)
dlm-network auto --plan-only
dlm-network auto --show-tree

# 4. Zwei PCAPs direkt vergleichen (neue Hosts, Flows, DNS, SNIs, Flags)
dlm-network pcap-diff before.pcap after.pcap --json-out diff.json

# 5. Lokale SQLite-Asset-Wissensbasis über alle bisherigen Läufe durchsuchen
dlm-network query --port 445
dlm-network query --flags

# 6. Bestehenden Lauf anonymisiert (--redact) als PDF/HTML/Markdown neu rendern
dlm-network report /home/user/dlm-network/data/runs/<run_id> --redact
```

---

## 4. Architektur & Funktion der Ablaufschritte

### 4.1 Die 5 Phasen eines Live-Laufs (`dlm-network auto` / `dlm-network run`)

| Phase | Modul | Aufgabe & technischer Ablauf |
| :--- | :--- | :--- |
| **Stage 0** | `orchestrator.py` | **Eingabe- & Environment-Erkennung:** Prüft, ob das Ziel eine PCAP-Datei, ein Ordner, ein Log-Export (Nmap/Zeek/Suricata) oder ein Live-Interface (VPN, LAN, WLAN mit/ohne Scope-Lock) ist. |
| **Phase 1** | `interface_mgr.py` | **Schnittstellen-Vorbereitung:** Sichert Originalzustand (MAC, NetworkManager-Status). Bei `wifi-open`/`wifi-psk` wird das Interface sauber von NetworkManager getrennt und auf eine zufällige **LAA-MAC** gesetzt. Bei `iface` (LAN/VPN) werden **keine** MAC-/Link-Änderungen vorgenommen. |
| **Phase 2** | `interface_mgr.py` | **Anbindung & IP-/DHCP-Analyse:** Bei WLAN strikter **Scope-Lock** (exakte SSID **und** BSSID via `iw scan`), Assoziation (`iw`/`wpa_supplicant`) und DHCP-Lease via `dhclient` inkl. parallelem DHCP-PCAP-Mitschnitt + vollständiger TLV-Dekodierung (Optionen 82, 114, 119, 121, 224–254). Bei `iface` werden bestehende IP/Routen/DNS rein lesend erfasst. |
| **Phase 3** | `passive_capture.py`, `analyzers/` | **Passiver Mitschnitt & 25 CTF-Plugins:** Zeichnet Traffic zeitgesteuert (`-d <sek>`, Default bei `auto`: 30 s, bei `run`: 120 s) mit **Live-Fortschrittsbalken** (`tshark`/`tcpdump`) als `.pcapng` auf. Danach liest die **High-Speed Engine** einmalig `tshark -z io,phs` (Protocol-Gating), lädt Pakete maximal einmal per Scapy (`Shared Cache`) und führt relevante Plugins parallel im `ThreadPoolExecutor` aus. |
| **Stage 2** | `orchestrator.py` | **Adaptive Live-Klassifikation (`C1–C6`):** Wertet DHCP-Optionen und Phase-3-Funde aus und konfiguriert Phase 4 gezielt für das erkannte Segment (Captive Portal, Corporate AD, IoT/OT, Cloud/Container, IPv6 oder Stealth). |
| **Phase 4** | `metadata_probe.py`, `deep_recon.py`, `cloud_proxy_recon.py` | **Selektive, rein diagnostische Probes:** Läuft im isolierten **Policy-Routing-Kontext** (`table 242`, damit parallele Uplinks unberührt bleiben). Führt je nach Profil/Zweig HTTP/RFC-8908, TLS/STARTTLS, DNS, parallelen rate-limitierten TCP-Port-Check, Banner/Service-Fingerprinting und Spezial-Probes aus. **Fehlerisoliert:** Einzelfehler verlieren niemals Phase-3-Daten. |
| **Phase 5** | `interface_mgr.py` | **Garantierter Rollback (`try...finally`):** Beendet alle Subprozesse, gibt DHCP-Leases frei, stellt Original-MAC und NetworkManager-Verwaltung wieder her und setzt Dateirechte per `chown` auf den aufrufenden Benutzer zurück — auch bei `Ctrl+C` oder Fehlern. |
| **Stage 3** | `correlator.py`, `advisor.py`, `reporter.py` | **Korrelation, Advisor, Post-Aktionen & Reporting:** Verschmilzt alle Funde je Host, erstellt Forensik-Timeline & dynamisches Topologie-SVG, berechnet den **Recon-Advisor Risk-Score (`0–100`)**, führt Post-Aktionen (`B1–B4`) aus, speichert in SQLite (`data/dlm_network.db`) und erzeugt JSON, Markdown, Interactive HTML und Corporate-A4-PDF. |

---

### 4.2 Vollständiger Entscheidungsbaum (`dlm-network auto` — alle 31 Zweige)

| Zweig | Phase | Auslöser / Erkanntes Environment | Automatische Durchführung |
| :--- | :--- | :--- | :--- |
| **`A1.1`** | Offline-PCAP | `wlan` / `radiotap` im `io,phs` | `wifi_frames`, `flag_scanner`, `credentials`, `anomalies` |
| **`A1.2`** | Offline-PCAP | `usb`, `usbhid`, `btatt`, `can` | `usb_ble`, `hardware_binary`, `flag_scanner`, `decoder_chain` |
| **`A1.3`** | Offline-PCAP | `smb2`, `kerberos`, `ntlmssp`, `ldap`, `rdp`, `syslog`, `radius`, `ntp` | `ad_enterprise`, `remote_access`, `enterprise_ops`, `credentials`, `modern_fingerprints`, `object_exporter` |
| **`A1.4`** | Offline-PCAP | `mqtt`, `modbus`, `coap`, `bacnet`, `ssdp` | `iot_ot`, `hardware_binary`, `credentials`, `stream_carver` |
| **`A1.5`** | Offline-PCAP | `sip`, `rtp`, `smtp`, `imap`, `pop`, `dns`, `icmp` | `voip_rtp`, `mail_forensics`, `covert_channels`, `db_storage`, `decoder_chain` |
| **`A1.6`** | Offline-PCAP | `isakmp`, `esp`, `wg`, `openvpn`, `gre`, `vxlan` | `vpn_ike`, `l2_routing`, `modern_fingerprints`, `traffic_patterns` |
| **`A1.7`** | Offline-PCAP | Gemischter / Custom-TCP/UDP-Traffic | Alle 25 protocol-gated Plugins (inkl. Binary-Profiler) |
| **`A2`** | Batch-Ordner | Verzeichnis mit `.pcap`/`.pcapng` | Adaptive Analyse je Datei, Risiko-Ranking, Auto-Writeups, Triage-Matrix |
| **`A3.1`** | Log-Import | Nmap-XML (`<nmaprun`) | `parse_nmap_xml` + optional `--merge`, Advisor & Reports |
| **`A3.2`** | Log-Import | Suricata `eve.json` | EVE-Import (Alerts/DNS/TLS/HTTP), Advisor & Reports |
| **`A3.3`** | Log-Import | Zeek `.log` / Log-Ordner | Zeek-Import (TSV/JSON), Advisor & Reports |
| **`A3.4`** | Hardware-Import | ESP32-Marauder-Serial-Log / Flipper (`.sub`/`.nfc`/`.rfid`) | Passiver Hardware-Sensor-Import (APs, Probes, BLE, Metadaten), optional `--merge` & Report |
| **`A4.1`** | Live-Interface | VPN-Tunnel (`tun*`, `wg*`, `tailscale*`, `utun*`) | Modus `iface` (keine L2-/MAC-Änderung) → Passiv-Capture → `C1–C6` |
| **`A4.2`** | Live-Interface | Ethernet / Bridge / VLAN (`eth*`, `en*`, `br*`) | Modus `iface` → Passiv-Capture → `C1–C6` |
| **`A4.3`** | Live-Interface | WLAN (`wlan*`) **mit** gültigem SSID+BSSID-Scope-Lock | `wifi-open`/`wifi-psk` (LAA-MAC, DHCP, Capture → `C1–C6` + Rollback) |
| **`A4.4`** | Live-Interface | WLAN **ohne** Scope-Lock oder `--monitor` | **Kein Auto-Connect!** Nur lesender `iw scan` / passiver Monitor + Scope-Lock-Info |
| **`A4.5`** | Live-Interface | Kein aktives Interface / kein Link | Sauberer Diagnose-Abbruch mit Checkliste |
| **`C1`** | Live-Adaptive | DHCP Opt 114, CGNAT `100.64.0.0/10` oder Redirect | Captive-Portal-/RFC-8908-, TLS-, Client-Isolation-, Egress- & WPAD-Probes |
| **`C2`** | Live-Adaptive | SMB, NTLM, Kerberos, VLAN, LLDP/CDP, RDP | AD-Ports (`53,88,135,139,389,445,636,3389,5985`), LDAP RootDSE, DNS AXFR/SRV, NBSTAT, SNMPv3 |
| **`C3`** | Live-Adaptive | MQTT, Modbus, CoAP, mDNS oder SSDP | IoT-Ports (`22,23,80,443,502,554,1883,8080,8883`), aktiver mDNS-Browse, UPnP-XML, SNMPv3 |
| **`C4`** | Live-Adaptive | Docker/K8s/DB-Traffic oder Cloud-/Virt-OUIs | Cloud-/DB-Ports (`2375,3306,5432,6379,6443,10250,27017`), Read-only Cloud-APIs, TLS-Audit |
| **`C5`** | Live-Adaptive | IPv6-RA, DHCPv6 oder IPv6-Hosts | Aktiver IPv6-Neighbor-/EUI-64-Audit (`probe_ipv6_active`) & AAAA-Checks |
| **`C6`** | Live-Adaptive | `--stealth` oder `profile: passive` | **Strikt 0 aktive Pakete** — direkter Übergang zu Stage 3 |
| **`B1`** | Post-Analyse | >= 1 Flag, Decoder-Treffer oder `HIGH`-Finding | Generiert automatisch `writeup_<run_id>.md` |
| **`B2`** | Post-Analyse | PCAP vorhanden + `HIGH`/Anomalie/Shell/Alert | Schneidet automatisch fokussiertes Beweis-PCAP (`evidence_focus.pcapng`) |
| **`B3`** | Post-Analyse | `--baseline <pcap\|run>` angegeben | Führt automatisch `pcap-diff` bzw. `run-diff` aus (`auto_diff.json`) |
| **`B4`** | Post-Analyse | TLS-Clients ohne `--ssl-keylog` | Protokolliert JA3/JA4/SNI-Hinweis & Keylog-Empfehlung |
| **`B5`** | Post-Analyse | Befülltes PCAP vorhanden & `tshark` installiert | Erzeugt automatisch `exports/tshark_post/*` (`io,stat`, `io,phs`, Conversations, Endpoints, DNS/HTTP-Trees, TLS-SNIs, `expert,warn`, Chain-of-Custody) |
| **`B6`** | Post-Analyse / Purple | Abschluss jedes Laufs | Erzeugt MITRE ATT&CK Mapping, Purple-Matrix, IOCs, STIX-2.1, Suricata/Sigma/Zeek-Rules, Hardening-Playbook & SHA-256-Manifest |
| **`C7`** | Continuation | `--continue-run <run_dir\|summary.json>` | Lädt bestehenden Report, führt alle neuen Daten verlustfrei zusammen, berechnet Session-Delta & erweitert das bestehende Reporting |
| **`H1`** | Live / Hardware | Flipper Zero oder ESP32/Marauder an USB-Serial (ohne `--no-hardware`) | Paralleler passiver Multi-Mode-Mitschnitt (`scanap`, `sniffbt`, `sniffprobe`, `sniffbeacon`), Merge in Summary & Report |

> **Sichere Trocken-Simulation aller 10 Live-Zweige:**  
> `dlm-network auto --simulate-env <captive_portal|corporate_ad|iot_ot|cloud_container|ipv6_dualstack|vpn_tunnel|stealth|wifi_scopelock|wifi_unassociated|no_link>`

---

## 5. Vollständige CLI-Befehlsreferenz (19 Subcommands)

Gemeinsame globale Flags vieler Subcommands: `-c/--config <yaml>`, `--no-pdf`, `--no-color`, `--redact` (anonymisiert MACs & persönliche Gerätenamen), `-v/--verbose`.

| Befehl | Zweck | Wichtige Optionen & Beispiele |
| :--- | :--- | :--- |
| **`dlm-network auto [target]`** | Vollautomatischer adaptiver Orchestrator (Standard-Ziel: `auto`) | `--show-tree`, `--plan-only`, `--stealth`, `--monitor`, `--dry-run`, `--simulate-env <env>`, `--baseline <path>`, `--merge <run>`, `--continue-run <run>`, `--ssl-keylog <file>`, `--rules <yaml>`, `-d <sek>` (bis `14400`), `--port-profile {fast,standard,deep,peak,full}`, `--scale <0.25–5>`, `--no-hardware`, `--keep-link` |
| **`dlm-network run`** | Manueller Live- oder Dry-Run-Lauf nach `config/target.yaml` | `--mode {wifi-open,wifi-psk,iface,wifi-monitor}`, `--profile {passive,recon,ctf-active}`, `--preset <name>`, `-i <iface>`, `-d <sek>`, `--dry-run` |
| **`dlm-network analyze <pcap>`** | Offline-Forensik auf einer einzelnen `.pcap`/`.pcapng`-Datei | `--preset ctf-pcap`, `--ssl-keylog <file>`, `--rules <yaml>`, `--flag-regex <rx>`, `--no-export-objects` |
| **`dlm-network scan`** | Rein lesender WLAN-AP-Scan (zeigt BSSID, Signal, Frequenz, Sicherheit, SSID) | `-i wlan0` |
| **`dlm-network diff <a> <b>`** | Vergleicht zwei abgeschlossene Läufe (Hosts, Ports, DHCP, VLANs, DNS, Flags) | `--json-out diff.json` |
| **`dlm-network pcap-diff <a> <b>`** | Direkter PCAP-zu-PCAP-Vergleich (Hosts, Flows, DNS, TLS-SNIs, Flags, Paket-Delta) | `--json-out pdiff.json` |
| **`dlm-network report <run>`** | Rendert JSON/MD/HTML/Interactive-UI/A4-PDF aus `summary.json` neu | `--redact`, `--no-pdf` |
| **`dlm-network check-deps`** | Prüft alle Pflicht-/Optional-Binaries & validiert `config/target.yaml` | `-c <yaml>` |
| **`dlm-network presets`** | Listet alle 6 vordefinierten Scan- & Forensik-Presets auf | `--no-color` |
| **`dlm-network query`** | Durchsucht die lokale SQLite-Asset-Wissensbasis (`data/dlm_network.db`) | `--ip`, `--mac`, `--port`, `--sni`, `--flags`, `--db <file>` |
| **`dlm-network watch -i <if>`** | Echtzeit-Terminal-Live-Dashboard für laufenden Traffic | `-d <sek>`, `--save-pcap <prefix>` (Ring-Buffer) |
| **`dlm-network import-nmap <xml>`** | Importiert `nmap -oX`-XML und korreliert/reportet sie | `--merge <run_dir>` (verschmilzt Nmap + PCAP-Lauf) |
| **`dlm-network import-zeek <p>`** | Importiert Zeek-Logs (`conn/dns/ssl/http.log`, TSV & JSON) | `--redact`, `--no-pdf` |
| **`dlm-network import-eve <json>`** | Importiert Suricata `eve.json` (Alerts, DNS, TLS, HTTP) | `--redact`, `--no-pdf` |
| **`dlm-network import-marauder`** | Passiver Flipper-Zero-/ESP32-Marauder-Import (Datei oder USB-Serial) | `--list-ports`, `--live /dev/ttyACM0`, `--mode scanap/sniffbt/sniffprobe`, `-d <sek>`, `--merge <run>` |
| **`dlm-network suite [run_path]`** | Prüft Post-Capture-Tools, erstellt `exports/suite/`-Bundle & startet optional | `--launch status/wireshark/suricata/zeek` |
| **`dlm-network batch <dir>`** | Analysiert alle PCAPs eines Ordners und erstellt eine Triage-Matrix | `--rules <yaml>`, `--no-pdf` |
| **`dlm-network slice <pcap>`** | Schneidet fokussierte Teil-PCAPs aus (`-o <out>`) | `--host <ip>`, `--stream <id>`, `--vlan <id>`, `--filter "<tshark>"` |
| **`dlm-network writeup <run>`** | Generiert ein CTF-Markdown-Writeup-Gerüst inkl. Wireshark-Filtern | `-o writeup.md` |

---

## 6. Modi, Profile & Presets

### Eingangsmodi (`target.mode`)
- `wifi-open`: Offenes Test-WLAN (LAA-MAC, Scope-Lock SSID+BSSID, DHCP-TLV, garantierter Rollback)
- `wifi-psk`: WPA2/WPA3-Personal Test-WLAN (PSK über `target.wifi_psk` oder Umgebungsvariable `DLM_WIFI_PSK` )
- `iface`: Bestehendes Interface / VPN / Labor-VLAN (`eth0`, `tun0`, `wg0`, `br0` — ohne MAC-/WLAN-Änderung)
- `wifi-monitor`: Rein passiver 802.11-Monitor-Modus (AP-IEs, Hidden-SSID-Aufdeckung, Client-PNLs, 0 % Injektion)
- `pcap-offline`: Reine Offline-Auswertung von `.pcap`/`.pcapng`-Dateien

### Aktivitätsprofile (`target.profile`)
- `passive`: 100 % passiv (Phase 4 wird vollständig übersprungen, 0 aktive Pakete)
- `recon`: Minimal-invasiv (HTTP/RFC-8908, TLS-Zertifikat, Read-only-DNS, paralleler rate-limitierter TCP-Port-Check)
- `ctf-active`: Erweiterte Read-only-Labordiagnose (Banner, Mini-`-sV`, TLS/STARTTLS-Audit, HTTP-Triage, Cloud-Health-Checks, LDAP RootDSE, UDP/SNMPv3/NBSTAT/mDNS, AXFR/DNSSEC, Client-Isolation, Egress-Matrix, Path-MTU, Traceroute)

### Scan-Presets (`--preset`)
| Preset | Modus / Profil | Einsatzbereich |
| :--- | :--- | :--- |
| `ctf-pcap` | `pcap-offline` / `passive` | Vollständige Offline-PCAP-Forensik mit allen 25 Plugins |
| `corporate-lan` | `iface` / `ctf-active` | Enterprise-/AD-LAN-Recon (SMB/NTLM/LDAP/VLAN/IPv6) |
| `hotspot` | `wifi-open` / `ctf-active` | WLAN-/Captive-Portal-Audit (RFC 8908, Isolation, Egress) |
| `iot-ot` | `iface` / `ctf-active` | IoT-/OT-/ICS-Netzwerke (MQTT, Modbus, CoAP, UPnP, Carving) |
| `stealth` | `config` / `passive` | Lautloses Passiv-Recon (0 aktive Pakete) |
| `wifi-monitor` | `wifi-monitor` / `passive` | Passiver 802.11-Monitor-Mode (APs, Hidden SSIDs, PNLs) |

---

## 7. Alle 25 PCAP-Analyzer-Plugins (`src/dlm_network/analyzers/`)

Die Engine nutzt **Single-Pass Protocol-Gating (`io,phs`)**, einen **Thread-Safe Shared Scapy Cache** (maximal ein Lesevorgang bis `50.000` Pakete) und **parallele Ausführung** (bis zu 6 Threads). Plugins ohne passendes Protokoll im PCAP werden in `0 ms` übersprungen.

| Nr. | Plugin-ID | Datei | Protocol-Gate / Hauptfunktion |
| :---: | :--- | :--- | :--- |
| 1 | `l2_routing` | `l2_routing.py` | 802.1Q VLAN/QinQ, OSPF/HSRP/VRRP/BGP/EIGRP/RIP (gated), LLMNR, SMB, DHCPv6, NDP, Tunnel |
| 2 | `credentials` | `credentials.py` | Passive Klartext-Auth-Artefakte (HTTP Basic/Bearer/Cookie/POST, FTP, SMTP/POP/IMAP, SNMP, LDAP, NTLM/Krb, MQTT, Telnet) |
| 3 | `covert_channels` | `covert_channels.py` | DNS-Tunneling (Entropie + Hex/Base32/Base64-Rekonstruktion) & ICMP-Payload-ASCII-Extraktion |
| 4 | `flag_scanner` | `flag_scanner.py` | Regex-Scanner für CTF-Flags (Plaintext & Base64, inkl. `--ssl-keylog` entschlüsseltem HTTP/TLS) |
| 5 | `anomalies` | `anomalies.py` | ARP-Spoofing (MAC-Konflikte), DNS-Antwortkonflikte, Port-Scan-Muster & Beaconing-Intervalle |
| 6 | `object_exporter` | `object_exporter.py` | `tshark --export-objects` (`http`, `smb`, `tftp`, `imf`) inkl. SHA-256 & `file`-Erkennung |
| 7 | `passive_fingerprinting` | `passive_fingerprinting.py` | Passives OS-Fingerprinting (`p0f`-TTL/Window/Options), TLS JA3/JA3S, SNI/SANs & Top-Flow-Matrix |
| 8 | `stream_carver` | `stream_carver.py` | Raw-Stream-Carving nach Magic-Bytes (`PNG`, `JPEG`, `GIF`, `PDF`, `ZIP`, `GZIP`, `ELF`, `SQLite`, `PEM`) |
| 9 | `ipv6_recon` | `ipv6_recon.py` | *Gate: `ipv6/icmpv6/dhcpv6`* — IPv6-Hosts, EUI-64-MAC-Dekodierung (`ff:fe`), Rogue-RA-Erkennung, DHCPv6 |
| 10 | `ad_enterprise` | `ad_enterprise.py` | *Gate: AD/SMB/EAPOL/HSRP* — NTLMSSP Type-2 Infos, SMB2-Dialects & Signing, Kerberos, 802.1X, Virtual-MACs |
| 11 | `iot_ot` | `iot_ot.py` | *Gate: `mqtt/modbus/coap/bacnet/ssdp`* — MQTT-Topics/Payloads, Modbus-Register, CoAP, BACnet, UPnP-URLs |
| 12 | `usb_ble` | `usb_ble.py` | *Gate: `usb/usbhid/btatt/btle`* — USB-HID-Tastatur-Scancodes (inkl. Shift) & BLE-ATT-Handles |
| 13 | `wifi_frames` | `wifi_frames.py` | *Gate: `wlan/radiotap`* — 802.11 AP-IEs, passive Hidden-SSID-Aufdeckung & Client-Probed-Network-Lists (PNL) |
| 14 | `voip_rtp` | `voip_rtp.py` | *Gate: `sip/sdp/rtp/udp`* — SIP-Signalisierung & G.711-μ-law/A-law-RTP-Extraktion direkt als `.wav` |
| 15 | `db_storage` | `db_storage.py` | *Gate: DB/DNS/TLS/Web* — MySQL, PostgreSQL, Redis, MongoDB, WebSocket/HTTP2/gRPC/GraphQL, NFS/TFTP, DoT/DoH/DGA/Fast-Flux |
| 16 | `stream_exporter` | `stream_exporter.py` | `Follow TCP Stream`-Export nach `streams/` & Wireshark-Display-Filter-Cheatsheet |
| 17 | `decoder_chain` | `decoder_chain.py` | Rekursiver Auto-Decoder (URL, Base64/32, Hex, Gzip/Zlib, ROT13, Single-Byte-XOR mit Flag-Crib) |
| 18 | `modern_fingerprints` | `modern_fingerprints.py` | **JA4**, **HASSH (SSH)**, **QUIC/HTTP3-SNI**, Cloud-/Virt-OUIs (Proxmox/Docker/VMware/KVM) & asymmetrisches Routing |
| 19 | `mail_forensics` | `mail_forensics.py` | *Gate: `smtp/imf/pop/imap`* — E-Mail-Header, `Received:`-Hops & automatischer MIME-/Base64-Anhang-Export |
| 20 | `remote_access` | `remote_access.py` | *Gate: `tpkt/rdp/vnc/smb2/http`* — RDP `mstshash`-User, VNC-RFB, WinRM & SMB2/3-Dateiaktivitäts-Timeline |
| 21 | `traffic_patterns` | `traffic_patterns.py` | Zeitreihen-Burst-Analyse inkl. eingebetteter **SVG-Sparkline** & Interactive-Shell-/PTY-Heuristik |
| 22 | `rule_engine` | `rule_engine.py` | Deklarative YAML-Detection-Rules aus [config/rules.yaml](file:///home/user/dlm-network/config/rules.yaml) |
| 23 | `vpn_ike` | `vpn_ike.py` | *Gate: `isakmp/esp/wg/openvpn`* — IKEv1/IKEv2 (Main vs. Aggressive Mode, Vendor-IDs: Cisco/Fortinet/StrongSwan/SonicWall, Proposals), WG/OpenVPN/ESP |
| 24 | `enterprise_ops` | `enterprise_ops.py` | *Gate: `syslog/radius/ntp`* — Syslog (`514/udp`), RADIUS (`1812/1813/udp`: Code/User/NAS-IP) & NTP-Peer-Graph (`123/udp`) |
| 25 | `hardware_binary` | `hardware_binary.py` | SocketCAN (`can.id`-Frequenz & dynamische Signal-Bytes) + **Custom Binary Protocol Profiler** (Magic-Prefix, 2B/4B BE/LE Längenpräfix, Header-Offsets) |

---

## 8. Aktive Read-only Recon-Probes (Phase 4)

Alle Phase-4-Probes sind rein lesend/diagnostisch (keine Exploits, kein Passwort-Brute-Force, striktes Rate-Limiting):
- **Captive Portal & HTTP:** Multi-Endpoint Connectivity-Check, DHCP-DNS-Resolution (`--resolve`), RFC-8908-Captive-Portal-JSON-API, HTTP-Service-Triage (`Server`, `<title>`, Favicon-MMH3/SHA-256, `OPTIONS`, `robots.txt`, `.well-known`, Security-Header), WPAD/PAC (`wpad.dat`) & Transparent-Proxy-Header.
- **Kryptografie & TLS:** Zertifikats-Extraktion (`openssl s_client` + `x509`: CN, Issuer, SANs, SHA-256) sowie TLS-/STARTTLS-Krypto-Audit (TLS 1.0–1.3, schwache Versionen, ALPN, Kettenlänge, STARTTLS auf 21/25/110/143/389/587).
- **DNS:** PTR-Lookups, TXT/SRV-Records, `version.bind` (CHAOS), `SOA/NS/MX/AAAA`, Read-only-AXFR-Prüfung, DNSSEC (`DNSKEY`/`DS`) & Split-Horizon-Vergleich.
- **Ports & Services:** Paralleler, rate-limitierter TCP-Connect-Check (`metadata_probe.py`), Banner-Grabbing, port-unabhängiges Service-Fingerprinting (SSH KEXINIT, SMBv2 Negotiate, MySQL, Redis, Memcached, SMTP, FTP), Read-only Cloud-/Container-Health-Checks (Docker `2375`, K8s `6443`/`10250`, etcd `2379`, Consul `8500`) & LDAP RootDSE (`389/tcp`).
- **UDP, Discovery & Pfad:** NTP-Stratum, SNMPv2c Read-only MIB-Triage, **SNMPv3 EngineID Discovery** (RFC 3414: Enterprise-PEN, MAC, Boots & Uptime), **NetBIOS Node Status (`NBSTAT`, `137/udp`)**, **aktiver mDNS-Service-Browse** (`224.0.0.251:5353`), UPnP-XML-Description-Fetch, Client-Isolation-Test, Egress-Filtering-Matrix, Path-MTU (`DF`-Ping), aktiver IPv6-Neighbor-Audit, Traceroute (UDP/ICMP + TCP-SYN-443 Fallback) & Team-Cymru-ASN-Anreicherung.

---

## 9. Recon-Advisor, Exporte & Report-Artefakte

- **Recon-Advisor (`advisor.py`):** Deterministische Bewertung (`HIGH=25`, `MEDIUM=12`, `LOW=5`, `INFO=0`, Max `100`) → `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO`.
- **Erzeugte Dateien:** `summary.json`, `passive_capture.pcapng`, `exports/` (`assets.csv`, `events.jsonl`, `targets.txt`, `topology.dot`, `topology.mmd`, **`suite/`** mit `suite_handoff.md`, `wireshark_filters.txt`, `open_wireshark.sh`, `run_suricata.sh`, `run_zeek.sh`), `writeup_<id>.md` (`B1`), `evidence_focus.pcapng` (`B2`), `auto_diff.json` (`B3`), `data/dlm_network.db`, `reports/report_<id>.{md,html,pdf,_interactive.html}` und `logs/execution.log`.

---

## 10. System-Tools, Hardware-Verbund & Nachbearbeitung

- **Kern-Tools:** `tshark`, `tcpdump`, `scapy`, `ip`, `iw`, `wpa_supplicant`, `dhclient`, `nmcli`, `systemctl`, `dig`, `curl`, `openssl`, `traceroute`, `ping`, `snmpget`/`snmpwalk`, `ldapsearch`, `file`, `google-chrome`, `rich`, `PyYAML`, `sqlite3`.
- **Hardware-Erweiterung & Analyse-Suite:** Siehe ausführliches Begleitdokument **[docs/hardware_and_analysis_suite.md](file:///home/user/dlm-network/docs/hardware_and_analysis_suite.md)** (Flipper Zero, ESP32 Marauder als passiver 2,4-GHz-/BLE-Zusatzsensor sowie Nachbearbeitung mit **Wireshark**, **Zui/Brim**, **Zeek**, **Suricata**, **NetworkMiner** & **CyberChef**).

---

## 11. Konfiguration, Sicherheitsgrenzen & Troubleshooting

- **[config/target.yaml](file:///home/user/dlm-network/config/target.yaml)** (aktiv, nicht in Git) & **[config/target.yaml.example](file:///home/user/dlm-network/config/target.yaml.example)** (Vorlage)
- **[config/rules.yaml](file:///home/user/dlm-network/config/rules.yaml)** (deklarative YAML-Detection-Rules)
- **Testsuite & Make-Targets:** `make test` (`cd /home/user/dlm-network && python3 -m pytest -v`), `make check`, `make tree`, `make plan`, `make dry-run`, `make install`.
- **Sicherheitsgrenzen:** Strikt autorisierte, rein passive/diagnostische Nutzung; ohne gültigen SSID+BSSID-Scope-Lock verbindet sich `dlm-network auto` niemals automatisch mit einem WLAN (`A4.4`); Phase-5-Rollback läuft garantiert im `finally`-Block.

---

## 12. Interaktive Suite, WebUI & Docker Compose (`v14.4.0`)

Die WebUI (`dlm-network ui`, Standard `http://127.0.0.1:8787`) bietet **11 Tabs** mit voller Refresh-Persistenz (`location.hash` + `localStorage`), Dark-Glass-Design und automatischem WebSocket-Reconnect:

1. **Übersicht** — KPIs, Hardware-Profil (`software-only`, `flipper-only`, `marauder-only`, `flipper-marauder`), letzter Lauf & 9/9 Post-Capture-Suite-Status.
2. **Module & Steuerung** — 8 auto-entdeckte Drop-in-Plugins unter `src/dlm_network/suite_platform/modules/`.
3. **Upload & Analyse** — Drag & Drop Upload (`.pcap`, `.pcapng`, `.cap`, `.json`, `.log`, `.txt`) mit Magic-Byte-Check & optionalem Auto-`analyze`.
4. **Live-Monitor & Jobs** — Echtzeit-Logs (WebSocket + Streaming-SQLite-Queue), Abbrechen, Einzel-**Löschen** (`DELETE /api/jobs/{id}`) & Bulk-**Aufräumen** (`POST /api/jobs/cleanup`). Laufende/wartende Jobs sind per `409` vor Löschen geschützt.
5. **Läufe, Topologie & Suite** — Run-Tabelle, Finding-Investigation, klickbarer SVG-Asset-Graph & Suricata/Zeek Log-Explorer (inkl. Offload-Filter).
6. **Run-Diff & Drift** — Jaccard-Stabilität, Risiko- & RF-/BLE-Delta zwischen zwei Läufen.
7. **RF/BLE & USB-Health** — Hotplug-Wächter, `Live-Probe (info)` (erkennt sowohl **Flipper nativ CLI @ `230400`** als auch **Marauder über USB-UART-Bridge @ `115200`** inkl. `RAM Free` & Firmware), Kanal- & RSSI-Histogramm.
8. **Schedules & Alerts** — Intervall-Baselines + optionale HTTP(S)-Webhooks.
9. **Reports & Viewer** — In-Tab-Vorschau (`sandbox`) für PDF/HTML/MD/JSON & signierter DFIR-ZIP-Export.
10. **Konfiguration (`target.yaml`)** — Formular + YAML-Editor (Live-`yaml_preview`), Schema-Validierung, maskierter `wifi_psk`, automatisches `.bak`-Backup & Restore (nur `operator`, Audit-Log).
11. **Audit-Log & RBAC** — `DLM_API_TOKEN` (`operator`) vs. optionales `DLM_VIEWER_TOKEN` (`viewer`), revisionssicheres `audit.jsonl`.

### Produktiver Split-Betrieb (`suite-api` + `suite-engine`)
- **`suite-api`** (Control Plane): Non-Root (`uid=10001`), `read_only: true`, `cap_drop: [ALL]`, `./data:ro`, `./reports:ro`, `suite_state:/app/state`, `DLM_WORKER_MODE=queue`.
- **`suite-engine`** (Capture-/Forensik-Worker, `--profile engine`): `network_mode: host`, `NET_RAW`/`NET_ADMIN`, `group_add` (`dialout`, Host-`data/`/`reports/`, `suite_state`), `/dev/ttyACM0`, `ieee-data` OUI-Datenbank (`39.627` Einträge). Publiziert seine realen Host-NICs (`wlan0`) & Werkzeuge über `engine_capabilities.json` zurück an `suite-api`, sodass auch `WLAN-Scan (lesend)` im `queue`-Modus freigeschaltet ist.
- **Pfade im Container:** `load_and_validate_config()` überschreibt Host-Pfade aus `target.yaml` automatisch über `DLM_PROJECT_ROOT`, `DLM_DATA_DIR`, `DLM_REPORTS_DIR` und `DLM_STATE_DIR`.
- **Detaillierte Referenz:** [docs/suite_architecture.md](file:///home/user/dlm-network/docs/suite_architecture.md).
