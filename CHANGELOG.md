# Changelog

All notable changes to `dlm-network` are documented in this file.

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
