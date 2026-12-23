# Changelog

All notable changes to `dlm-network` are documented in this file.

## [15.0.0] - 2026-12-23 (Einsatzfreigabe & defensive Erkennungs-Demos)
### Added
- **Einsatzfreigabe / Baustein 1 (`engagement.py`, `--engagement`, `engagements`-Subcommand):** Technische Begrenzung von Live-Läufen auf einen schriftlich erlaubten Umfang. Eine Einsatzdatei (`config/engagements/<id>.yaml`, Vorlage `config/engagements/example.yaml.example`) legt Auftraggeber, Ansprechpartner, Nachweis der Erlaubnis, Zeitraum, erlaubte Netze (CIDR), ausgeschlossene Systeme, erlaubte Funknetze (SSID/BSSID) und erlaubte Prüfungen fest. Unvollständige, mehrdeutige oder abgelaufene Angaben werden abgewiesen (*fail closed*); der Zeitraum ist auf ein Jahr begrenzt.
  - **Technische Sperre (`orchestrator.py`, `metadata_probe.py`):** Ohne gültige Freigabe startet kein Live-Lauf (optional erzwungen über `DLM_ENGAGEMENT_REQUIRED=1`). Der Mitschnitt wird per BPF-Filter auf erlaubte Netze (abzüglich Ausnahmen) eingegrenzt, aktive Sonden kontaktieren nur freigegebene IPs, das verbundene Funknetz (`iw dev link`) und die eigene DHCP-Adresse werden gegen die Freigabe geprüft; nach Ablauf bzw. außerhalb der erlaubten Netze wird blockiert. Nicht erlaubte Prüfungen (`port_scan`, `service_audit`, `dns`, `zone_transfer`, `client_isolation`, `discovery`, `internet_checks`, `hardware_sensors`) werden deaktiviert.
  - **Nachweis & Datenschutz (`engagement.py`, `reporter.py`):** Jeder Lauf wird mit Einsatz-ID und SHA-256 der Freigabedatei in `data/engagement_audit.jsonl` und im Bericht (HTML + Markdown) protokolliert; ein `engagement.json`-Marker im Run-Verzeichnis deckt auch abgebrochene Läufe ab. Anonymisierung (`--redact`) ist bei aktiver Freigabe standardmäßig an; `dlm-network engagements --purge-expired [--yes]` löscht Läufe samt Berichten nach Ablauf der Aufbewahrungsfrist.
  - **WebUI (`modules/live_recon.py`):** Optionales Feld **Einsatzfreigabe-ID** für `auto-scan` (wird als `--engagement <id>` übergeben, ID-validiert).
- **Defensive Erkennungs-Demos (`scripts/make_detection_demos.py`, `docs/detection_demos.md`):** Erzeugt rein synthetische Beispiel-Mitschnitte und Summary-Fixtures (ARP-Spoofing/MITM, Port-Scan, DNS-Spoofing, Evil-Twin-Beacons, Deauth-Korrelation) **ausschließlich durch Schreiben in Dateien** (`wrpcap`) — nichts wird gesendet oder injiziert. Zeigt, wie solche Angriffe in einem Mitschnitt aussehen und wie die Suite sie erkennt (`anomalies`, `wifi_frames`, `wids_mitm_detect`). Alle Adressen stammen aus Dokumentationsbereichen (RFC 5737/7042).
### Fixed
- **Abbruch von `auto` (`main.py`):** SIGTERM löst jetzt wie bei `run` den Rollback aus (Exit `143`); weitere SIGTERM unterbrechen ihn nicht.
- **Engine-Worker (`worker.py`, `worker_queue.py`):** Zeitlimit richtet sich nach der Capture-Dauer (`-d` + 7200 s); Stopp per SIGTERM mit 45 s Rollback-Zeit, danach SIGKILL an die Prozessgruppe; sauberes Herunterfahren (`stop_grace_period: 60s`); nach einem Neustart unterbrochene Jobs werden als `failed` markiert; DB-Verbindungen werden geschlossen.
- **Zeitpläne (`scheduler.py`, `web/app.py`):** Kein erneutes Einreihen, solange derselbe Lauf noch wartet oder läuft (`skipped:active`); atomares Speichern; beschädigte `schedules.json` wird als `.corrupt-<Zeit>` gesichert statt überschrieben.
### Verified
- **Verifiziert:** `143/143 pytest` passing (inkl. 20 neue Einsatzfreigabe- + Erkennungs-Demo-Tests), Hygiene-Check grün, `docker compose config -q` ok.

## [14.4.0] - 2026-12-21 (Clear Container vs. HOST Status UX)
### Fixed
- **Übersicht & Install-Modal (`web/app.py`, `app.js`):** `/api/overview` liefert `restricted_container`; im gehärteten Container werden optionale Desktop-/GUI-Tools (`wireshark`, `zui`, `networkminer`) sauber als blaues **`HOST`**-Badge statt gelbem `FEHLT` angezeigt (Header: **`6/6 Container · +3 Host`**, KPI: **`6/6 (+3)`**, Button: **`Installationsplan`**).
- **Verifiziert:** `110/110 pytest` passing, Hygiene-Check grün, Live-UI aktualisiert.

## [14.3.0] - 2026-12-21 (Clean Install-All Status & Immediate Worker Log Flush)
### Fixed
- **Batch-Installer (`suite_integration.py`, `main.py`):** `run_suite_install("all"|"cli")` gibt in gehärteten Containern bei `0` Fehlern und nur verbleibenden Host-/GUI-Tools (`wireshark`, `zui`, `networkminer`) sauber `ok=True`, `partial=True` (Exit `0`, WebUI-Status `completed` + Hinweistext) zurück statt irreführendem `failed`.
- **WebUI Install-Modal (`app.js`):** Kennzeichnet reine Desktop-/GUI-Tools im Container (`restricted_container`) klar mit `HOST`-Badge + Copy-Befehl statt eines nicht ausführbaren `Installieren`-Buttons; `Installieren` bleibt für `cyberchef` und native Hosts aktiv.
- **Sofortiger Log-Flush (`worker.py`):** Schreibt die erste gestreamte Output-Zeile sofort in `suite_queue.db` (verhindert kurzes `(keine Ausgabe)` beim Job-Start).
- **Verifiziert:** `110/110 pytest` passing, Hygiene-Check grün, Live-Job `Install (all)` endet sauber `completed` (`6/9 OK`).

## [14.2.0] - 2026-12-21 (Embedded Offline CyberChef & Asset-Matcher Fix)
### Added
- **Offline CyberChef direkt im WebUI (`GET /api/suite/cyberchef/`, `CYBERCHEF_CSP`):** Hosted das lokale CyberChef-HTML/JS-Bundle auth-geschützt (`require_viewer`) mit Path-Traversal-Schutz (`safe_resolve_under`) und eigener CSP (`worker-src 'self' blob:`) direkt aus `DLM_STATE_DIR/suite_tools/cyberchef` (Fallback `/opt/cyberchef`); neuer **ÖFFNEN**-Button direkt auf der `cyberchef`-Kachel und im Install-Modal (**`6/9 OK`** im Container).
### Fixed
- **CyberChef GitHub-Release-Asset-Matching (`suite_integration.py`, `scripts/install_postcapture_tools.sh`):** Passt den Asset-Matcher von `^CyberChef_v.*\.zip$` auf `^CyberChef.*\.zip$` (case-insensitive + `.zip`-Fallback) an, damit Releases wie `CyberChef_<commit-sha>.zip` (ohne `v`-Präfix) zuverlässig erkannt und installiert werden.
- **Verifiziert:** `109/109 pytest` passing, Hygiene-Check grün, Live-Test `GET /api/suite/cyberchef/index.html` (`200`, `CYBERCHEF_CSP`) & `6/9 OK` im Docker-Stack.

## [14.1.0] - 2026-12-21 (Interactive Suite — Hardened Release & Full Audit)
### Added
- **Post-Capture Suite Installer & WebUI Modal (`scripts/install_postcapture_tools.sh`, `GET /api/suite/install-plan`, `POST /api/suite/install`):** Idempotentes Host-Skript (`--check`, `--cli-only`, `--all`, `--tool <name>`, `--dry-run`), WebUI-Installationsbuttons (**Alle in Suite installieren (9/9)**, **Nur CLI-Engines**, Einzel-**Installieren** je Zeile, RBAC `operator` + Audit-Log + strikte Allowlist), persistenter Userspace-CyberChef-Installer (`DLM_STATE_DIR/suite_tools/`), `zeek-lts` aus dem offiziellen Debian-13-OBS-Repository in `Dockerfile.engine` (`ARG INSTALL_ZEEK=1`) sowie `CLI`/`GUI`-Badges.
- **Globale `Europe/Berlin`-Zeitzone (`utils.py`):** Einheitliche lokale Zeitstempel (`local_now`, `local_now_iso`, `local_stamp`) in Runtime, Jobs, Queue, Scheduler, Audit-Log, Reports und Dockerfiles (`TZ=Europe/Berlin`, `DLM_TIMEZONE=Europe/Berlin`); X.509 & STIX 2.1 bleiben RFC-konform in UTC.
- **Permanent Hotplug USB Passthrough (`docker-compose.override.example.yml`):** `device_cgroup_rules: ["c 166:* rmw", "c 188:* rmw"]` + `/dev:/dev:ro` (`propagation: rslave`) ohne `privileged: true`.
- **Gecachte Dockerfile-Abhängigkeitslayer (`Dockerfile.api`, `Dockerfile.engine`):** Python-Wheels werden vor `COPY src ./src` gecacht (Code-Rebuilds in wenigen Sekunden).
### Fixed
- **Interaktive HTML-Reports & Viewer (`security.py`, `web/app.py`, `interactive_html.py`, `index.html`, `app.js`):** Eigene isolierte `REPORT_HTML_CSP` für `/api/reports/*.html` (`script-src 'unsafe-inline'; connect-src 'none'`; Haupt-WebUI bleibt strikt `script-src 'self'`), Vorschau `#viewer-card` über der Tabelle inkl. **In neuem Tab** & dynamischem `sandbox="allow-scripts"`, Entfernung aller Inline-`onclick=`-Handler (`data-copy`/`data-zoom`, `fallbackCopy`).
- **TShark-4.x `io,phs`- & `overall_risk_score`-Fallbacks (`passive_capture.py`, `interactive_html.py`, `reporter.py`, `web/app.py`, `analytics.py`):** Parst Link-Layer-Root-Zeilen (`eth`, `sll`, `radiotap`) auch ohne `frame`-Header (behebt `PAKETE: 0`) und liest `overall_risk_score` im Run-Diff, API-Summary & Report.
- **Dynamisches `__version__` (`cli_ui.py`, `main.py`, `orchestrator.py`, `reporter.py`):** Alle verbliebenen hartkodierten Versions-Strings (`14.0.0-alpha2`, `v8`, `Revision: 8.0`) auf `dlm_network.__version__` umgestellt.
- **Verifiziert:** `108/108 pytest` passing, `compileall` & `man -l --warnings` grün, `HTTP + REPORT_HTML_CSP` Headless-Chrome-Check mit `0` CSP-Fehlern, Hygiene-Check grün.

## [14.0.0-alpha2] - 2026-12-21 (Interactive Suite — Top-10 Complete)
### Added
- **#1 Drag & Drop PCAP-/Log-Upload (`POST /api/uploads`):** Magic-Byte- & Dateiendungs-Prüfung, Größenlimit (`DLM_MAX_UPLOAD_MB`), optionaler automatischer `dlm-network auto`-Start.
- **#2 Interaktive Asset-Topologie (`GET /api/runs/{run_id}/topology`):** klickbarer SVG-Graph aus `correlated_assets`, `rf_lan_correlation`, Gateway & DNS.
- **#3 RF-/BLE-Telemetrie & Charts (`GET /api/hardware/telemetry`):** Kanalbelegung, RSSI-Histogramm & Baseline-Delta (*neue APs/BLE*).
- **#4 Interaktiver Run-Diff & Drift-Monitor (`GET /api/runs/diff`, Modul `run-diff`):** Jaccard-Stabilität, Risiko- & RF-/BLE-Delta zwischen zwei Läufen.
- **#5 Zeitgesteuerte Baseline-Schedules (`suite_platform/scheduler.py`, `/api/schedules`):** persistente Intervall-Jobs + optionale HTTP(S)-Webhooks.
- **#6 Eingebetteter Report-Viewer & signiertes DFIR-ZIP (`GET /api/runs/{run_id}/bundle.zip`):** In-Tab-Vorschau (`sandbox`) + ZIP-Export mit `MANIFEST_SHA256.txt`.
- **#7 Isolierter `suite-engine` Worker (`suite_platform/worker_queue.py`, CLI `dlm-network worker`):** SQLite-Job-Queue (`DLM_WORKER_MODE=queue`) für strikte Trennung von Non-Root-API & Capture-Engine.
- **#8 USB-Hotplug-Wächter & ESP32-C5 Health-Panel (`suite_platform/usb_health.py`, Modul `hardware-health`):** erkennt `0-Byte`-Freezes, Rechtefehler, `RAM Free` & Firmware.
- **#9 Suricata/Zeek Log-Explorer (`GET /api/runs/{run_id}/suite-logs`):** Alerts inkl. Offload-Filter (`sid 2200074/2200075`) & Zeek-TSV-Ansicht im Run-Detail.
- **#10 RBAC, Audit-Log & Caddy-TLS-Profil:** `DLM_VIEWER_TOKEN` (read-only `viewer` vs. `operator`), append-only `data/audit.jsonl` & `docker compose --profile proxy` (`deploy/proxy/Caddyfile`).
### Added (Post-Top-10 Interactive Suite Refinements)
- **WebUI-Konfigurationseditor (`suite_platform/config_manager.py`, Tab `Konfiguration`):** `GET /api/config`, `POST /api/config/validate` (inkl. maskierter `yaml_preview`), `PUT /api/config` & `POST /api/config/restore-backup` mit streng maskiertem `wifi_psk`, Schema-Prüfung, atomarem `config/target.yaml.bak`-Backup, RBAC (`operator` only) & Audit-Logging (`config/target.yaml.bak` in `.gitignore` & Hygiene-Scanner).
- **Streaming `suite-engine` Worker-Queue & Capability-Sync (`worker_queue.py`, `worker.py`, `hardware.py`):** Echtzeit-Streaming über `subprocess.Popen` in `suite_queue.db`, `GET/DELETE /api/jobs/{job_id}`, `POST /api/jobs/cleanup` (schützt laufende/wartende Jobs via `409`), Abbruch-Unterstützung & periodischer `engine_capabilities.json`-Heartbeat (sync't Host-`wlan0` und Engine-Tools automatisch in `suite-api`, schaltet `wifi-scan` im `queue`-Modus frei).
- **IEEE OUI-Datenbank in Docker (`Dockerfile.api`, `Dockerfile.engine`):** `ieee-data` (`/usr/share/ieee-data/oui.txt`, `39.627` Einträge) als eigene gecachte Image-Schicht für vollständige MAC-Herstellerauflösung.
### Fixed
- **Flipper Zero & ESP32-C5 Marauder Bridge-Erkennung (`usb_health.py`, `hardware.py`, `app.js`):** DTR/RTS aktiviert, nativer Flipper-CLI-Fallback (`device_info` @ `230400`), `_LAST_PROBE_MODE`-Laufzeit-Cache (bei `PROBE_ERROR`/`PERMISSION_DENIED` geleert), automatische `flipper-marauder`-Erkennung bei `DLM_FLIPPER_BRIDGE_MARAUDER=1|auto` (inkl. Docker/VM-Ports ohne `hwid`) & sofortiger UI-Refresh nach `Live-Probe`.
- **Container-Pfadauflösung (`main.py`):** `PROJECT_ROOT`, `base_dir`, `data_runs_dir`, `reports_dir` und `log_file` respektieren `DLM_PROJECT_ROOT` / `DLM_DATA_DIR` / `DLM_REPORTS_DIR` / `DLM_STATE_DIR` (behebt `/usr/local/lib/python3.12/config/target.yaml` & `[Errno 30] '/home/user'`); `setup_logging()` fängt read-only `OSError` ab.
- **WebUI Design, Refresh-Persistenz & UX-Audit (`app.css`, `app.js`, `index.html`):** Dark-Glass-Redesign, `location.hash` + `localStorage` Persistenz über `F5`, synchronisierter aktiver Auswahlrahmen in Job-Liste / Runs / Reports, `updateJobRowStatus()`, Sequenz-Guards (`_jobReqSeq`, `_runReqSeq`), WebSocket Auto-Reconnect mit Backoff, `Escape`/Backdrop-Schließen im Modal, `Formular → YAML`-Vorschau, `hashchange` Sub-ID-Navigation & PDF-`nowrap`/Brand-Polish.
- **Verifiziert:** `102/102 pytest` passing, Hygiene-Check grün, Live-End-to-End `suite-api` + `suite-engine` + Flipper Zero / ESP32-C5 Marauder (`flipper-marauder`, `marauder-bridge`).

## [14.0.0-alpha1] - 2026-12-21 (Interactive Modular Suite)
### Added
- **Modulare Suite-Plattform (`src/dlm_network/suite_platform/`):**
  - Auto-Discovery-Plugin-Register (`ModuleRegistry`) mit klaren Hardware-Profilen (`software-only`, `flipper-only`, `marauder-only`, `flipper-marauder`).
  - 6 Drop-in-Module unter `suite_platform/modules/`: `core-diagnostics`, `live-recon`, `pcap-forensics`, `external-suite`, `flipper-zero` (optional / inkl. Offline-SD-Import), `esp32-marauder` (optional / strikt `ALLOWED_PASSIVE_COMMANDS`).
  - Sicherer `JobManager` (`shell=False`, Prozessgruppen-Abbruch, Ring-Buffer) & Async-WebSocket-`EventHub`.
- **Interaktive WebUI & REST-/WebSocket-Control-Plane (`src/dlm_network/web/`):**
  - FastAPI-Backend (`dlm-network ui`, Standard `127.0.0.1:8787`, `DLM_API_TOKEN`-Auth mit `hmac.compare_digest` & `HttpOnly; SameSite=Strict`-Cookie, Path-Traversal-Schutz, CSP/Security-Header).
  - Offline-fähige Dark-Mode-WebUI (ohne CDN): Übersicht, Modul- & Hardware-Matrix mit Profil-Umschalter, Live-Monitor (WebSocket), Run-/Finding-Explorer & Report-Downloads.
- **Gehärteter Docker-Compose-Stack:** `docker-compose.yml` (Non-Root `suite-api`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, Healthcheck, optionales Profil `engine`), `docker-compose.override.example.yml`, `.env.example`, `.dockerignore`, `deploy/docker/Dockerfile.{api,engine}`, `deploy/config/suite.yaml.example`.
- **Dokumentation & Tests:** `docs/suite_architecture.md`, `dlm-network ui` in `docs/man/dlm-network.1`, neue Make-Targets (`ui`, `docker-config`, `docker-build`, `docker-up`, `docker-down`) sowie `tests/test_v14_interactive_suite.py`.

## [13.3.8-rc2] - 2026-12-20 (Golden RC)
### Fixed
- **Live-Run-`H1`-Start-Bug (`orchestrator.py`):** `len(sensor.modes)` durch `len(hw_sensor.modes)` ersetzt (`NameError` hatte gestartete Hardware-Sensoren still auf `None` zurückgesetzt).
- **ESP32-C5 `sniffmultissid`-Hidden-AP-Parser (`esp32_marauder.py`):** abschließende Doppelpunkte (`[49] <mac> -56:`) werden korrekt als versteckte APs (`ssid=""`, `hidden=True`) erkannt und überschreiben echte `hidden=True`-Einträge nicht mehr zu `ssid=":"`.
- **WIDS- & Finding-Validator (`wids_mitm_detect.py`, `finding_validator.py`):** reine Satzzeichen-/Platzhalter-SSIDs werden niemals als Evil-Twin-Kandidaten gruppiert bzw. als `LIKELY_FALSE_POSITIVE` eingestuft; niedrig-entropische Cloud-/API-Subdomains (`<= 3` Subdomains, Entropie `< 3,0`, Einzel-Label `< 32`) werden sauber getrennt.
- **Covert-Channel-Label-Check (`covert_channels.py`):** Längenprüfung nutzt das längste **Einzel-Label** (`max_label_len >= 32`) statt der gesamten Punkt-getrennten Subdomain-Kette.
- **Post-Capture-Suite (`suite_integration.py`, `reporter.py`):** Suricata entfernt vorab alte `eve.json` (idempotente Reruns), liest echte `dns`/`tls`/`http`/`flow`/`quic`-Counts per Context-Manager und trennt NIC-Checksum-Offload-Decoder-Events (`sid 2200074/2200075`) sauber in `alerts_offload_noise`; Zeek zählt echte Datensätze aus `conn.log`, `dns.log`, `ssl.log`, `http.log`.
- **UI-/Metadaten-Konsistenz (`README.md`, `main.py`, `live_watch.py`, `purple_blue_suite.py`):** Manpage-Badge ohne `(1)` (`MANPAGE | DLM-NETWORK`); statische Versionsstrings (`v5`/`v8`/`v10`) dynamisch an `__version__` gebunden.
### Verified
- **Vollautonomer 120-Minuten-Live-Lauf (`2h 01m 57s`, `Exit 0`):** `75.394` Pakete (`33,52 MB`), `175` Hosts, `243` `H1`-Zyklen (`76` APs, `hidden=28`, `colon_aps=0`, `443` BLE, `0` Evil-Twin-Fehlalarme), `Covert(DNS=0, ICMP=0)`, Suricata (`37.086` Events, `435` Non-Offload-Alerts / `4.347` Offload-Noise), Zeek (`10` Logs, `12.059` `conn`, `22.764` `dns`, `337` `ssl`), `SHA-256` `327/327 OK`.

## [13.3.8-rc1] - 2026-12-20 (Golden RC)
### Added
- **Vollständige Post-Capture-Suite-Integration (Branch `B7`, Report-Sektion `5.34`):**
  - Alle 9 Suite-Werkzeuge (`wireshark`, `tshark`, `tcpdump`, `suricata 8.0.8` + 53.752 ET-Open-Regeln, `zeek 9.0.2`, `zui 1.18.0`, `networkminer 3.2`, `jq`, `cyberchef v11.7.0` offline) integriert (`9/9 ✔ OK`, Legacy-Duplikat `brim` bereinigt).
  - `run_external_suite_pipeline()` führt `suricata` & `zeek` bei jedem produktiven `dlm-network auto`-Lauf automatisch im Hintergrund auf dem PCAP aus und übernimmt Alerts/Logs nach `summary["suite_runs"]`.
  - Neue Launcher unter `exports/suite/`: `open_zui.sh`, `open_networkminer.sh`, `open_cyberchef.sh` sowie `--launch {zui,networkminer,cyberchef}`.
- **Automatische Post-Run Finding-Investigation & Evidenz-Validierung (`src/dlm_network/finding_validator.py`):**
  - Neuer CLI-Befehl **`dlm-network investigate <run_dir|summary.json>`** (`--update-report`, `--json-out`) sowie automatische Ausführung in `orchestrator.py` (`summary["finding_validation"]`).
  - Bewertet jedes Advisor-Finding deterministisch (`CONFIRMED`, `LIKELY_FALSE_POSITIVE`, `NEEDS_MANUAL_REVIEW`, `BENIGN_CONTEXT`) inkl. Konfidenz (`0–100 %`), bereinigtem Risk-Score, forensischer Begründung und kopierbarem Read-Only-Verifizierungsbefehl (`tshark`, `openssl`, `ping`, `dig`, `grep`).
  - Erkennt automatisch: ESP32-C5 Boot-/Status-Noise & eigene Sensor-MACs, gutartige CDN-/Cloud-Domains (`gvt1.com`, `cloudfront.net`, `akamaiedge.net` u. a.), Endpoint-TTL-Artefakte (`est_hops == 0`), nicht-druckbare XOR-Treffer, DNS-Server vs. echte Peer-Clients bei Client-Isolation, exakte IPv6-EUI-64-L2-Matches sowie VRRP/HSRP/GLBP-Redundanz-MACs.
  - Report-Sektion **`5.33`**, neue Tabelle im **Interactive HTML Explorer** (mit Copy-Button für Verifizierungsbefehle) sowie kompakte `Finding-Investigation`-Zeile in der CLI-Übersicht.
### Fixed
- **XOR-Decoder (`decoder_chain.py`):** verwirft Steuerzeichen/Binär-Rauschen aus XOR-Bruteforce auf verschlüsseltem TLS/QUIC-Traffic (verhindert falsche `HTB{...}`/`THM{...}`-Treffer).
- **Asymmetrisches Routing (`modern_fingerprints.py`):** schließt Endpoint-Capture-Artefakte (`est_hops_a_to_b == 0` oder `est_hops_b_to_a == 0`) aus.
### Changed
- **Einmalige autonome Produktiv-Validierung statt Doppel-Lauf:** `scripts/autonomous_validate.{py,sh}` & `make validate` entfernt (war nur als Pre-Release-Bugcheck gedacht); stattdessen führt jeder produktive `dlm-network auto`-Lauf automatisch eine einmalige Self-Validation aller Report-Artefakte & SHA-256-Manifeste (`validate_single_run_artifacts()`, `summary["run_self_validation"]`, KPI-Zeile `Self-Validation`) durch.
- **`.github/dependabot.yml` entfernt:** reine `main`-Branch-Arbeitsweise ohne automatisch erstellte Dependabot-Branches.

## [13.3.7-rc1] - 2026-12-20 (Golden RC)
### Added
- **ESP32-C5 Marauder Extended Passive WIDS Suite (`esp32_marauder.py`, 13 Rotationsmodi):** ergänzt strikt passive/defensive Befehle basierend auf realer `help`-Ausgabe der ESP32-C5-Hardware (`scanall`, `sniffpwn`, `sniffpinescan`, `sniffmultissid`, `sniffbt -t airtag|flipper|flock`, `packetcount`, `sigmon`, `mactrack`, `info`, `settings`, `gps`, `nmea`, `list -t/-i/-p`).
- **5 neue defensive WIDS-/Tracker-Advisor-Regeln & ATT&CK-Mappings:** `ADV-WIDS-PINEAPPLE` (`HIGH`, `T1557`), `ADV-WIDS-PWNAGOTCHI` (`MEDIUM`, `T1590.005`), `ADV-WIDS-MULTISSID` (`MEDIUM`, `T1498`), `ADV-WIDS-TRACKER-AIRTAG` (`INFO`, `T1200`), `ADV-WIDS-TRACKER-FLOCK` (`INFO`, `T1200`).
- **Report-Sektion `5.32`:** *ESP32-C5 Extended WIDS, Tracker- & Firmware-Telemetrie*.
- **TP-Link SmartHome (UDP 9999)** im `iot_ot`-Analyzer ergänzt (auf Basis realer Live-PCAP-Sichtung).
- **Vollautonome, KI-freie Doppel-Lauf-Validierung (`scripts/autonomous_validate.py` / `.sh`, `make validate`):** führt zwei unabhängige Live-Läufe aus, verifiziert SHA-256-Manifeste und Report-Artefakte einzeln, führt Run 2 gegen Run 1 als Baseline aus und berechnet Jaccard-Stabilitätsmetriken.
- **Ausführliche Linux-Manpage (`docs/man/dlm-network.1`):** automatisch installiert nach `~/.local/share/man/man1/dlm-network.1` (`make manpage`).
- **Neues Golden-RC-Hero-Banner (`docs/assets/banner.svg`)** & aktualisierte `README.md`.
### Fixed
- **Live-Schema-Fix in `wids_mitm_detect.py`:** unterstützt reale `esp32_marauder.access_points`, `dhcp.gateways`, `correlated_assets` und `metadata_probe.extra_tls_certs`.
- **CLI-UI `HiddenSSID`-Bug:** berücksichtigt nun auch `esp32_marauder.hidden_ap_count` (`27(H1)` statt `0`).
- **Interactive HTML (`interactive_html.py`):** veraltetes `v8.0`-Label aktualisiert, kontextuelle Untertitel für reale Nullwerte (`nur TLS / SSH`, `kein SIP/RTP im PCAP`, `kein CTF-Traffic`) sowie neue **`RF / BLE (H1)`**-KPI-Karte ergänzt.
- **Tracker-Parser in `esp32_marauder.py`:** `sniffbt -t airtag|flock|flipper`-Zeilen im konkatenierten Format füllen nun sowohl `ble_devices` als auch die jeweilige Tracker-Kategorie.

## [12.2.0] - 2026-12-20
### Added
- **Defensive Evil-Twin-, Rogue-AP- & Passive MITM-Erkennung (`src/dlm_network/wids_mitm_detect.py`):**
  - Rein passive/analytische Erkennung von Multi-BSSID-/Multi-OUI-Konflikten je SSID, Verschlüsselungs-Downgrades (`WPA3/WPA2` vs. `OPEN/WEP/WPA`), Beacon-Anomalien & Deauth-Korrelationen sowie Abweichungen gegen optionale Baselines.
  - Passive MITM-Indikatoren: ARP-Spoofing-/MAC-Konflikte (mit Gateway-Fokus), Gateway-MAC-/IP-Änderungen, mehrere DHCP-Server, unerwartete TLS-Zertifikatswechsel (SHA-256 vs. Baseline), Duplikat-Zertifikate über mehrere Hosts & IPv6 Rogue-RA-Korrelation.
  - 6 neue Advisor-Regeln (`ADV-WIDS-EVIL-TWIN`, `ADV-WIDS-ENC-DOWNGRADE`, `ADV-WIDS-BASELINE-ROGUE`, `ADV-MITM-GATEWAY-CHANGE`, `ADV-MITM-TLS-CHANGE`, `ADV-MITM-TLS-DUP-CERT`), gemappt auf MITRE ATT&CK (`T1557`, `T1557.002`, `T1600.001`, `T1200`, `T1587.003`).
  - Erweiterte Purple-Team-Matrix (3 neue defensive Kontrollen), IOC-/STIX-2.1-Export (`x509-certificate` SHA-256 & BSSIDs), Suricata- & Sigma-Regelgenerierung sowie Report-Sektion **`5.31 Defensive WIDS: Evil-Twin-, Rogue-AP- & MITM-Indikatoren`**.
### Fixed
- Null-Safety in `advisor.py` für `ADV-WIDS-DEAUTH`, falls `deauth_alert_count > 0` ohne `deauth_alerts`-Liste gesetzt ist.

## [12.1.0] - 2026-12-20
### Added
- **Multi-Band Passive RF-Spektrum-Abdeckung (`src/dlm_network/importers/rf_spectrum.py`, 12 Bänder):**
  - LF-RFID (`125–134 kHz`, `.rfid`), HF-NFC (`13,56 MHz`, `.nfc`), Sub-GHz (`315 / 433 / 868 / 915 MHz`, `.sub` + Frequency-Analyzer-Logs, inkl. Fixed-Code-Prüfung ohne RAW-Replay), WLAN `2,4 GHz` & `5 GHz`, BLE, **802.15.4 / Zigbee / Thread** (Logs + `A1.2` PCAP-Erkennung für `wpan`/`zbee_nwk`/`ieee802154`/`6lowpan`/`lorawan`), Infrarot (`.ir`), und iButton (`.ibtn`).
  - Neuer CLI-Befehl **`dlm-network import-flipper-sd <dir>`** (plus automatische Erkennung in `dlm-network auto <dir>` → Zweig `A3.4`).
  - Report-Sektion **`5.30 Multi-Band RF-Spektrum-Matrix`**, CLI-Dashboard-KPI-Zeile sowie defensive Advisor-Regel **`ADV-RF-SUBGHZ-STATIC`** (`LOW`, `T1557`).

## [12.0.0] - 2026-12-19
### Changed
- **Complete Rebrand Cleanup:** removed all remaining legacy `lmx`/`LMX` placeholder references across source code, tests, scripts, configs, docs, and reporting (including `SSH-2.0-dlm_network_recon_12.0`, `wpa_supplicant_dlm`, `dlm-diag`, `DLM_WIFI_PSK`, `dlm_network.db`, and removing the legacy CLI symlink in `scripts/install.sh`).
- **GitHub-Grade `README.md`:** comprehensive Mermaid architecture diagram, capability matrix, passive/WIDS hardware docs, CLI table, continuation guide, Purple/Blue/DFIR output docs, and release hygiene workflow.
- **Safety Boundary Preserved:** `ALLOWED_PASSIVE_COMMANDS` remains intentionally enforced for passive, read-only, and defensive WIDS operations only (no offensive/disruptive commands).

## [10.0.0-rc1] - 2026-12-19
### Added
- **Expanded Defensive/Passive Flipper Zero & ESP32 Marauder WIDS (`esp32_marauder.py`)**: added `sniffdeauth` (defensive incoming deauth/disassoc detection), `sniffskim` (BLE skimmer detection), `sniffesp`, `gpsdata`, `channel`, `list -c`, and read-only `.ir`/`.ibtn` inventory parsing. Offensive/disruptive commands remain strictly blocked.
- **Advisor & ATT&CK WIDS Rules**: `ADV-WIDS-DEAUTH` (`HIGH`, `T1498`) and `ADV-WIDS-SKIMMER` (`MEDIUM`, `T1200`).
- **Port-Scan Speed Optimization (`v10.0.1` fix)**: keeps `concurrency=48` and `rate_limit_ms=10` even when `--scale < 2.0`.
- **Run Continuation & Incremental Report Merge (`--continue-run` / `--resume` / `--extend-report`, Branch `C7`, `merge_engine.py`)** with full session lineage, backup snapshots (`summary_before_<run_id>.json`), and exact session delta calculation.
- **Purple/Blue-Team & DFIR Compliance Suite (`purple_blue_suite.py`, Branch `B6`)**: MITRE ATT&CK Enterprise mapping, Purple-Team control matrix, IOC JSON/CSV & STIX 2.1 bundle export, auto-generated Suricata/Sigma/Zeek rules, P1/P2/P3 hardening playbook, and SHA-256 chain-of-custody manifest (`exports/forensic_manifest_sha256.json`).
- **GitHub-Safe Public Release Infrastructure**: hardened `.gitignore`, `scripts/check_release_hygiene.py`, `scripts/export_public_release.sh`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `.github/workflows/ci.yml`.
- **Unbounded Peak Reporting**: removed artificial display truncation caps on APs, BLE devices, Probe requests, and Probe clients; raised host scan limits in `peak` profile; allowed `--scale` down to `0.25`.
- New report sections `5.29` (Continuation & Session Delta) and `6.17` (Purple-Team Matrix & MITRE ATT&CK).

## [9.0.0] - 2026-12-19
### Added
- `peak_recon.py`: Cross-Layer RF ↔ LAN correlation (physical AP clustering by radio base MAC), HTTP tech-stack/cookie/CORS audit, SSH algorithm posture audit, TLS certificate posture (`openssl`), extended DNS intel (`TXT`/`CAA`/`SOA`/`NS`/`MX`/`SRV`/CHAOS/`DoT 853`), read-only SNMP MIB-II enum, and inferred host roles.
- `PORT_PROFILES["peak"]` (300+ curated ports) and forensic `tshark_post` exports (`pcap_forensic_meta.txt` with SHA-256/`capinfos`, ARP, IPv6, mDNS, SSDP).

## [8.3.0] - 2026-12-19
### Added / Fixed
- Real ESP32-C5 Marauder `sniffprobe` parser (`_PROBE_KV_RE`) + `probe_clients` inventory.
- Deduplicated `io,phs` aggregation and filtered `expert,warn` headers in `tshark_post`, plus `dns_queries_top.txt`, `http_hosts_urls.txt`, `ip_ttl_stats.txt`, and `tcp_ports_seen.txt`.
- Expanded `deep` port profile (~195+ ports), HTTP status/API path enumeration, reverse-DNS PTR sweep, `--scale <factor>`, and raised `duration_sec` max to `14400 s`.

## [8.2.0] - 2026-12-19
### Added / Fixed
- Concatenated ESP32-C5 Marauder `sniffbt` BLE parser fix (`_BLE_CONCAT_RE`).
- Parallel passive `MarauderBackgroundSensor` (Branch `H1`), automated `tshark` deep post-processing (Branch `B5`), `PORT_PROFILES`, and `--keep-link`.

## [8.1.0] - 2026-12-19
- Passive Flipper Zero & ESP32 Marauder importer (`A3.4`), `suite_integration.py`, and PDF manual generator.

## [8.0.0] - 2026-12-19
- Modern `src/dlm_network/` Python package layout, `pyproject.toml`, `Makefile`, and CLI wrapper.
