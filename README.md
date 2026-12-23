<div align="center">

<a href="README.md"><img src="https://img.shields.io/badge/lang-English-f59e0b?style=for-the-badge" alt="English (active)" /></a>
&nbsp;
<a href="README.de.md"><img src="https://img.shields.io/badge/Sprache-Deutsch-475569?style=for-the-badge" alt="Deutsch" /></a>

<br /><br />

<img src="docs/assets/banner.svg" alt="dlm-network v15.0.0 Interactive Suite Banner" width="100%" />

<br />

<p align="center">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-15.0.0-f59e0b?style=for-the-badge" alt="Version" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-3b82f6?style=for-the-badge&logo=python&logoColor=white" alt="Python" /></a>
  <a href="tests/"><img src="https://img.shields.io/badge/pytest-150%2F150%20passing-10b981?style=for-the-badge&logo=pytest&logoColor=white" alt="Tests" /></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-passing-10b981?style=for-the-badge&logo=githubactions&logoColor=white" alt="CI" /></a>
  <a href="#multi-band-passive-rf-spectrum-12-bands"><img src="https://img.shields.io/badge/RF%20spectrum-12%20passive%20bands-34d399?style=for-the-badge" alt="RF Bands" /></a>
  <a href="#hardware-integration-passive--defensive-wids"><img src="https://img.shields.io/badge/ESP32--C5%20WIDS-13%20modes-f59e0b?style=for-the-badge" alt="WIDS Modes" /></a>
  <a href="docs/man/dlm-network.1"><img src="https://img.shields.io/badge/manpage-dlm--network-a78bfa?style=for-the-badge" alt="Manpage" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=for-the-badge" alt="License" /></a>
  <a href="#scope--non-goals"><img src="https://img.shields.io/badge/scope-authorized%20%26%20defensive%20only-dc2626?style=for-the-badge" alt="Scope" /></a>
</p>

**All-In-One Authorized Network Diagnostics · Dual-Hardware Passive RF/BLE Sensor · PCAP Forensics · Purple-/Blue-Team Workbench**

*Deterministic 31-branch orchestration · 25 protocol-gated PCAP plugins · 12 passive RF/optical bands · Cross-layer RF ↔ LAN correlation · STIX 2.1 / ATT&CK / Suricata / Sigma exports · Corporate A4 PDF & interactive offline HTML reporting*

</div>

---

<img src="docs/assets/disclaimers.svg" alt="Legal Disclaimer, Passive Security Boundary & Privacy Hygiene" width="100%" />

<details>
<summary><b>Read full Legal Disclaimer, Defensive Security Boundary &amp; Privacy Policy (plain text)</b></summary>

<br />

- **Legal & Authorized Use Only:** `dlm-network` is strictly intended for authorized network diagnostics, defensive security auditing, homelab operations, research, and CTF forensics. Run this software **only** against networks, hosts, wireless environments, and capture files that you **own** or for which you hold **explicit, documented prior authorization**. Unauthorized scanning or monitoring may violate applicable laws (including GDPR/DSGVO, StGB §202a/§202b/§202c, CFAA, Computer Misuse Act, or equivalent local regulations). The user bears sole legal and operational responsibility. Provided **"AS IS"**, without warranty, under the [MIT License](LICENSE).
- **Strictly Passive & Defensive Security Boundary (`ALLOWED_PASSIVE_COMMANDS`):** Hardware integration with Flipper Zero and ESP32/ESP32-C5 Marauder is structurally restricted to receive-only, read-only inventory, classification, and defensive WIDS monitoring. **Permanently out of scope:** AP cloning / Evil Twin / Rogue-AP spoofing · active MITM / traffic interception · deauthentication / disassociation transmission · RF jamming · beacon / probe / BLE spam · Evil Portal phishing APs · packet injection · Sub-GHz / NFC / RFID / IR replay or badge cloning · credential brute-forcing · exploit payloads · BadUSB payloads.
- **Privacy, Data Hygiene & No-Leak Policy:** Never commit, publish, or attach raw `.pcap`/`.pcapng` files, `data/`, `reports/`, `logs/`, `exports/`, `config/target.yaml`, real SSIDs/BSSIDs, local `/home/<user>` paths, credentials, or `.sub`/`.nfc`/`.rfid`/`.ir`/`.ibtn` assets. Run `make release-check` and `make release-export` before every release.

</details>

---

## Table of Contents

- [At a Glance](#at-a-glance)
- [Scope & Non-Goals](#scope--non-goals)
- [Architecture](#architecture)
- [Core Capabilities](#core-capabilities)
- [Multi-Band Passive RF Spectrum (12 Bands)](#multi-band-passive-rf-spectrum-12-bands)
- [Hardware Integration (Passive & Defensive WIDS)](#hardware-integration-passive--defensive-wids)
- [Quickstart](#quickstart)
- [CLI Reference](#cli-reference)
- [Report Continuation (`--continue-run`)](#report-continuation---continue-run)
- [Purple-/Blue-Team & DFIR Exports](#purple-blue-team--dfir-exports)
- [Project Layout](#project-layout)
- [Release Hygiene & Privacy](#release-hygiene--privacy)
- [Documentation & Governance](#documentation--governance)

---

## At a Glance

<img src="docs/assets/metrics_strip.svg" alt="dlm-network Key Metrics: 31 Branches, 25 Plugins, 12 RF Bands, 13 WIDS Modes, 9/9 External Suite Tools, 110/110 Tests Passing" width="100%" />

---

## Scope & Non-Goals

| ✅ Strictly Included (Authorized & Defensive) | ⛔ Deliberately Excluded (Out of Scope) |
| :--- | :--- |
| Adaptive live/offline diagnostics & decision audit trail | AP cloning, Evil Twin, Rogue-AP spoofing |
| Passive PCAP capture, protocol gating & 25 forensic plugins | Active MITM, ARP/DNS poisoning, traffic hijacking |
| Receive-only Wi-Fi, BLE & 12-band RF/optical metadata inventory | Deauthentication, disassociation, jamming, RF DoS |
| Defensive WIDS alerting (`sniffdeauth`, `sniffskim`, static codes) | Beacon, probe, or BLE spam · Evil Portal phishing APs |
| Read-only posture audits (HTTP, TLS, SSH, DNS, PTR, SNMPv2c/v3) | Exploit payloads, brute-force, credential cracking |
| Cross-layer RF ↔ LAN correlation & physical AP clustering | Packet injection, RF replay, card/badge cloning |
| STIX 2.1, Suricata, Sigma, Zeek & SHA-256 chain-of-custody | BadUSB payloads or offensive C2 tooling |

---

## Architecture

<img src="docs/assets/pipeline.svg" alt="dlm-network 4-Stage Autonomous Architecture Pipeline" width="100%" />

<details>
<summary><b>View editable Mermaid flowchart source</b></summary>

```mermaid
flowchart LR
  subgraph IN["Inputs & Passive Sensors"]
    A1["Live NIC (wlan / eth / vpn)"]
    A2["Offline PCAP / Batch Dir"]
    A3["Nmap / Zeek / Suricata Logs"]
    A4["Flipper Zero + ESP32 (H1 WIDS)"]
    A5["Flipper SD Assets (A3.4 · 12 Bands)"]
  end

  subgraph ORCH["Stage 0 · Adaptive Orchestrator"]
    O1["31-Branch Decision Tree\nA1–A4 · B1–B7 · C1–C7 · H1"]
  end

  subgraph ENGINE["Analysis & Read-Only Audit Engine"]
    E1["High-Speed PCAP Engine\n25 Protocol-Gated Plugins"]
    E2["Phase 4 Read-Only Probes\nfast / standard / deep / peak / full"]
    E3["tshark (B5) + Suricata & Zeek (B7)\nSHA-256 · capinfos · eve.json · logs"]
  end

  subgraph OUT["Correlation, Defense & Artifacts"]
    R1["RF ↔ LAN Correlation\nPhysical AP Clustering"]
    R2["5.31 WIDS · 5.33 Investigation · B6\nATT&CK · STIX · Rules · Manifest"]
    R3["A4 PDF · Interactive HTML\nSelf-Validation · SQLite"]
  end

  IN --> ORCH --> ENGINE --> OUT
```

</details>

---

## Core Capabilities

| Layer | Highlights |
| :--- | :--- |
| **Adaptive Orchestration** | `dlm-network auto` classifies inputs automatically (PCAP, batch folder, Nmap XML, Suricata EVE, Zeek logs, Flipper/Marauder logs, Flipper SD asset directories, VPN, Ethernet, Wi-Fi with/without Scope-Lock) and logs a full decision trace. |
| **Port Profiles & Scaling** | `fast` (20) · `standard` (48) · `deep` (195+) · **`peak`** (300+ curated infra/DB/Cloud/OT/VoIP/Admin ports) · `full` (1–65535). `--scale <0.25–5.0>` scales capture/probe timeouts and dwell cycles; `--keep-link` captures on active Wi-Fi without dropping NetworkManager. |
| **PCAP Forensics** | 25 protocol-gated plugins covering 802.11, USB/BLE/CAN, AD/SMB/Kerberos/NTLM/LDAP, IoT/OT (MQTT/Modbus/CoAP/BACnet), VoIP/RTP (G.711 WAV), Mail, VPN/IKE, DB/Storage, JA3/JA4/HASSH/QUIC, Covert Channels (DNS/ICMP), Stream Carving, Multi-Stage Auto-Decoding, YAML Detection Rules, and Flag Scanning. |
| **Deep Posture Recon** | HTTP tech-stack/cookie/CORS & read-only path triage (`/health`, `/metrics`, `/api`, `/swagger.json`, `/openapi.json`, `/graphql`, `/status`, `/admin`, `/login`), TLS 1.0–1.3 & certificate posture (expiry, self-signed, key size, SANs), SSH KEX/cipher/MAC posture, DNS `TXT`/`CAA`/`SOA`/`NS`/`MX`/`SRV`/CHAOS/`DoT 853`, Reverse-DNS PTR sweep, SNMPv2c/v3 read-only MIB/EngineID discovery, NetBIOS NBSTAT, active mDNS browse, client-isolation & egress matrix. |
| **RF ↔ LAN Correlation** | Groups dual-band BSSIDs by radio base MAC into **physical AP hardware clusters** (hidden BSSIDs, bands, channels, vendors, best RSSI) and correlates exact MACs/OUIs across Wi-Fi probes, BLE devices, ARP, and IPv6 EUI-64 hosts. |
| **Defensive WIDS & MITM Detection** | Passive Evil-Twin / Rogue-AP detection (multi-OUI SSID conflicts, WPA3/WPA2 → Open/WEP downgrades, baseline deviations, deauth correlation) and passive MITM indicators (ARP/gateway/DHCP conflicts, unexpected TLS SHA-256 cert changes, duplicate certs, IPv6 Rogue-RA), mapped to ATT&CK (`T1557`, `T1600.001`, `T1200`), STIX 2.1, Suricata, Sigma, and Report Section **`5.31`**. |
| **Reporting & Persistence** | Corporate A4 Portrait PDF (via Headless Chromium), interactive offline HTML explorer, Markdown, structured JSON, JSONL events, Graphviz DOT & Mermaid topology graphs, and persistent SQLite asset baseline (`data/dlm_network.db`). |

---

## Multi-Band Passive RF Spectrum (12 Bands)

`src/dlm_network/importers/rf_spectrum.py` extends passive inventory, metadata classification, and defensive alerting across **12 receive-only spectrum and optical bands** (reported in **Section `5.30`** and surfaced in the CLI KPI summary):

| Band ID | Frequency / Medium | Source / Format | Analysis Focus (Read-Only) |
| :--- | :--- | :--- | :--- |
| `lf_rfid` | 125–134 kHz | `.rfid` | Protocol/metadata inventory (no cloning or emulation) |
| `nfc_hf` | 13,56 MHz | `.nfc` | Card/tag type & metadata inventory (no writing/emulation) |
| `subghz_315` | 315 MHz | `.sub` / Analyzer log | Modulation, protocol, static fixed-code risk check (`ADV-RF-SUBGHZ-STATIC`) |
| `subghz_433` | 433 MHz | `.sub` / Analyzer log | Modulation, protocol, static fixed-code risk check (`ADV-RF-SUBGHZ-STATIC`) |
| `subghz_868` | 868 MHz | `.sub` / Analyzer log | Modulation, protocol, static fixed-code risk check (`ADV-RF-SUBGHZ-STATIC`) |
| `subghz_915` | 915 MHz | `.sub` / Analyzer log | Modulation, protocol, static fixed-code risk check (`ADV-RF-SUBGHZ-STATIC`) |
| `wifi_24ghz` | 2,4 GHz (802.11) | Marauder / `tshark` | APs, hidden SSIDs, probes, defensive WIDS (`sniffdeauth`) |
| `ble_24ghz` | 2,4 GHz (BLE) | Marauder `sniffbt` / PCAP | Advertisements, OUI/vendor, skimmer alerts (`sniffskim`) |
| `wpan_24ghz` | 2,4 GHz (802.15.4) | Logs / PCAP (`A1.2`) | Zigbee, Thread, 6LoWPAN, IEEE 802.15.4 & LoRaWAN detection |
| `wifi_5ghz` | 5 GHz (802.11) | Marauder / `tshark` | Dual-band APs, DFS/channel stats, physical AP clustering |
| `ir_optical` | Infrared | `.ir` | Protocol/button metadata inventory (no TX/replay) |
| `ibutton_1wire` | 1-Wire | `.ibtn` | Protocol/key metadata inventory (no emulation) |

> **Defensive Advisor Mapping:** Static Sub-GHz fixed-code assets trigger **`ADV-RF-SUBGHZ-STATIC`** (`LOW`, MITRE ATT&CK `T1557`).

---

## Hardware Integration (Passive & Defensive WIDS)

When a **Flipper Zero** (USB-UART Bridge) or **ESP32/ESP32-C5 Marauder** is attached over USB serial, `dlm-network auto` automatically launches Branch **`H1`** (`MarauderBackgroundSensor`) in parallel with `tshark`:

- **Multi-mode passive rotation (13 modes, ESP32-C5 verified):** `scanap` (2,4 & 5 GHz APs + hidden SSIDs), `sniffbt` (BLE advertisements), `sniffprobe` (directed & broadcast client probes), `sniffbeacon`, **`sniffdeauth`** (incoming deauth/disassoc WIDS), **`sniffpwn`** (Pwnagotchi beacons), **`sniffpinescan`** (Wi-Fi Pineapple signatures), **`sniffmultissid`** (multi-SSID beacon anomalies), **`sniffesp`** (ESP/IoT Wi-Fi nodes), **`sniffbt -t airtag` / `flipper` / `flock`** (passive BLE tracker detection), and **`sniffskim`** (BLE skimmer detection).
- **Additional read-only commands & SD imports:** `scanall`, `scansta`, `packetcount`, `sigmon`, `mactrack`, `info`, `settings`, `gps`, `gpsdata`, `nmea`, `channel`, `list -a/-s/-b/-c/-t/-i/-p`, and Flipper SD directory auto-detection (**Branch `A3.4`** / `dlm-network import-flipper-sd <dir>`). Reported in **Sections `5.30`, `5.31`, and `5.32`**.
- **Enforced allowlist:** `ALLOWED_PASSIVE_COMMANDS` structurally prevents any offensive, transmitting, spoofing, hash-harvesting, or disruptive serial command from being dispatched.

## Built-In Single-Run Self-Validation

Every production `dlm-network auto` run automatically performs a **single-pass post-run self-validation** (`summary["run_self_validation"]`):

- Verifies all generated report artifacts (`Markdown`, `HTML`, `Interactive HTML`, `A4 PDF`) exist and are non-empty.
- Re-hashes every artifact listed in `exports/forensic_manifest_sha256.json` to confirm end-to-end **SHA-256 chain-of-custody integrity**.
- Cross-validates all advisor findings via `finding_validator.py` (`CONFIRMED`, `LIKELY_FALSE_POSITIVE`, `NEEDS_MANUAL_REVIEW`, `BENIGN_CONTEXT`) and surfaces the result in the terminal KPI summary.

Run it manually anytime for past runs via `dlm-network investigate <run_dir|summary.json>`.

---

## Quickstart

```bash
# 1. Install CLI wrapper (~/.local/bin/dlm-network) and dev dependencies
python3 -m pip install -e ".[dev]"
make install

# 2. Verify required binaries & initialize local target config
cp config/target.yaml.example config/target.yaml
make check

# 3. Inspect the 31-branch decision tree & preview routing (0 changes)
dlm-network auto --show-tree
dlm-network auto --plan-only

# 4. Run a fully automated live session (preserving an active Wi-Fi link)
sudo /home/user/.local/bin/dlm-network auto wlan0 --keep-link -d 1800 --port-profile peak

# 5. Continue & expand an existing report with a faster follow-up session
sudo /home/user/.local/bin/dlm-network auto wlan0 --keep-link -d 900 --scale 0.5 \
  --port-profile peak --continue-run data/runs/<run_id>

# 6. Offline forensics, 12-band Flipper SD import, batch triage & diffs
dlm-network auto capture.pcapng --baseline baseline.pcapng
dlm-network import-flipper-sd /path/to/flipper-sd-export
dlm-network pcap-diff before.pcapng after.pcapng --json-out diff.json
dlm-network import-marauder --list-ports
dlm-network query --port 443
```

> **Note on `sudo`:** `sudo` resets `$PATH` (`secure_path`). Either invoke `/home/user/.local/bin/dlm-network` explicitly or link it once via `sudo ln -sf ~/.local/bin/dlm-network /usr/local/bin/dlm-network`.

---

## CLI Reference

<details>
<summary><b>Expand full CLI command reference (21 commands)</b></summary>

<br />

| Command | Purpose |
| :--- | :--- |
| `dlm-network auto [target]` | Adaptive orchestrator (31 branches). Key flags: `--show-tree`, `--plan-only`, `--stealth`, `--monitor`, `--dry-run`, `--simulate-env`, `--port-profile {fast,standard,deep,peak,full}`, `--scale <0.25–5>`, `--keep-link`, `--no-hardware`, `--continue-run <path>`, `--baseline <path>`, `--merge <run>`, `--ssl-keylog`, `--rules`, `--redact`, `-d <sec>` (up to `14400`). |
| `dlm-network run` | Manual pipeline run configured via `config/target.yaml` (`--mode`, `--profile`, `--preset`, `-i`, `-d`, `--dry-run`). |
| `dlm-network analyze <pcap>` | Offline 25-plugin PCAP forensics (`--preset`, `--ssl-keylog`, `--rules`, `--flag-regex`). |
| `dlm-network batch <dir>` | Multi-PCAP triage matrix ranked by risk score and findings. |
| `dlm-network diff <a> <b>` | Structured delta between two run directories or `summary.json` files. |
| `dlm-network pcap-diff <a> <b>` | Direct PCAP-to-PCAP delta (hosts, flows, DNS, TLS SNIs, flags). |
| `dlm-network import-nmap <xml>` | Import `nmap -oX` XML (optionally `--merge` into a run). |
| `dlm-network import-zeek <path>` | Import Zeek TSV/JSON logs (`conn`, `dns`, `ssl`, `http`). |
| `dlm-network import-eve <eve.json>` | Import Suricata EVE alerts, DNS, TLS, and HTTP events. |
| `dlm-network import-marauder` | Import Flipper/Marauder logs or run passive serial capture (`--live`, `--list-ports`, `--mode`, `--merge`). |
| `dlm-network import-flipper-sd <dir>` | Read-only 12-band Flipper SD/asset inventory (`.sub`/`.nfc`/`.rfid`/`.ir`/`.ibtn` + Sub-GHz/802.15.4 logs, `--merge`). |
| `dlm-network investigate <run>` | Automated post-run finding investigation & validation (`CONFIRMED` / `LIKELY_FALSE_POSITIVE` / `NEEDS_MANUAL_REVIEW` / `BENIGN_CONTEXT`, adjusted risk score, copyable read-only verification commands, `--update-report`, `--json-out`). |
| `dlm-network suite [run_path]` | Check external suite tools (`wireshark`, `tshark`, `tcpdump`, `suricata`, `zeek`, `zui`, `networkminer`, `jq`, `cyberchef`), export filter bundles/launchers & launch tools via `--launch`. |
| `dlm-network query` | Search persistent SQLite asset baseline (`--ip`, `--mac`, `--port`, `--sni`, `--flags`). |
| `dlm-network watch -i <iface>` | Real-time terminal monitoring dashboard with optional ring-buffer PCAP. |
| `dlm-network slice <pcap> -o <out>` | Extract targeted sub-PCAPs by `--host`, `--stream`, `--vlan`, or `--filter`. |
| `dlm-network writeup <run>` | Generate Markdown CTF/forensics writeup scaffolding. |
| `dlm-network report <run>` | Re-render PDF/HTML/Interactive/Markdown reports (supports `--redact`). |
| `dlm-network scan` | Read-only Wi-Fi AP scan (`iw dev <iface> scan`). |
| `dlm-network presets` | List built-in scan and forensics presets. |
| `dlm-network check-deps` | Validate required/optional binaries and YAML config. |

</details>

---

## Report Continuation (`--continue-run`)

`--continue-run <run_dir|summary.json>` (aliases: `--resume`, `--extend-report`) extends an existing report losslessly instead of starting from scratch:

1. Saves an automatic backup snapshot (`summary_before_<new_run_id>.json`).
2. Merges passive hosts, packets, `tshark` stats, 25 plugin outputs, Flipper/Marauder AP/BLE/Probe/WIDS/RF-spectrum inventories, and active Phase-4 findings (preserving best RSSI, non-hidden SSIDs, and unioned open ports).
3. Records full session lineage and computes the exact **session delta** (`+packets`, `+hosts`, `+APs`, `+BLE`, `+probes`, `+open_ports`, `+flags`, `+SNIs`).
4. Re-runs correlation, RF ↔ LAN clustering, host-role inference, advisor scoring, Purple/Blue exports, and refreshes all report formats (`PDF`, `HTML`, `Interactive HTML`, `Markdown`, `JSON`).

---

## Purple-/Blue-Team & DFIR Exports

Every run automatically generates structured outputs under `<run_dir>/exports/`:

| Artifact | Purpose |
| :--- | :--- |
| `tshark_post/*` | `io_stat.txt`, deduplicated `protocol_hierarchy.txt`, `conversations_*.txt`, `endpoints_*.txt`, `dns_tree.txt`, `dns_queries_top.txt`, `http_tree.txt`, `http_hosts_urls.txt`, `tls_snis_versions.txt`, `expert_warnings.txt`, `ip_ttl_stats.txt`, `tcp_ports_seen.txt`, `arp_table_from_pcap.txt`, `ipv6_neighbors_ra.txt`, `mdns_services_detail.txt`, `ssdp_devices.txt`, and `pcap_forensic_meta.txt` (SHA-256 + `capinfos`). |
| `purple_blue/iocs.{json,csv}` | Structured observables & IOCs ready for SIEM/TIP ingestion. |
| `purple_blue/stix_bundle.json` | Valid **STIX 2.1** threat-intelligence bundle. |
| `purple_blue/generated_suricata.rules` | Defensive Suricata rules derived from run findings. |
| `purple_blue/generated_sigma.yml` | Defensive Sigma YAML rule pack. |
| `purple_blue/generated_zeek_notes.zeek` | Zeek post-monitoring reference script. |
| `purple_blue/hardening_playbook.md` | Prioritized P1/P2/P3 remediation playbook. |
| `forensic_manifest_sha256.json` | SHA-256 chain-of-custody manifest over run artifacts. |
| `suite/*` | Ready-to-run `wireshark_filters.txt`, `open_wireshark.sh`, `open_zui.sh`, `open_networkminer.sh`, `open_cyberchef.sh`, `run_suricata.sh`, `run_zeek.sh`, and `suite_handoff.md`. Branch **`B7`** runs `suricata` & `zeek` automatically whenever installed (`summary["suite_runs"]`, Report Section **`5.34`**). |

---

## Project Layout

```text
dlm-network/
├── pyproject.toml                   # Package metadata, dependencies & pytest config
├── Makefile                         # install, test, check, tree, plan, manual, release-*
├── .github/
│   ├── workflows/ci.yml             # Automated pytest + hygiene audit CI
│   ├── ISSUE_TEMPLATE/              # Sanitized bug/feature templates & config
│   └── PULL_REQUEST_TEMPLATE.md     # Defensive scope & hygiene PR checklist
├── config/
│   ├── target.yaml.example          # Sanitized configuration template
│   └── rules.yaml                   # Declarative YAML detection rules
├── docs/
│   ├── assets/banner.svg            # Repository Golden RC hero banner
│   ├── man/dlm-network.1            # Full Linux manpage (make manpage)
│   └── hardware_and_analysis_suite.md
├── scripts/
│   ├── install.sh                   # Installs ~/.local/bin/dlm-network & manpage
│   ├── build_manual_pdf.py          # Generates Corporate A4 PDF manual
│   ├── check_release_hygiene.py     # Leak/secret/scan-artifact scanner
│   └── export_public_release.sh     # Allowlist-based GitHub release exporter
├── src/dlm_network/
│   ├── orchestrator.py              # 31-branch adaptive orchestration engine
│   ├── merge_engine.py              # Incremental run continuation & delta engine
│   ├── peak_recon.py                # RF↔LAN correlation, tech-stack, TLS/SSH/DNS/SNMP audits
│   ├── purple_blue_suite.py         # ATT&CK, Purple matrix, STIX 2.1, rules, SHA-256 manifest
│   ├── finding_validator.py         # Automated finding investigation & FP/evidence validator
│   ├── wids_mitm_detect.py          # Defensive Evil-Twin, Rogue-AP & passive MITM detection
│   ├── metadata_probe.py            # Scaled read-only port/HTTP/TLS/UDP/DNS/PTR probing
│   ├── passive_capture.py           # Capture manager, protocol gating & shared cache
│   ├── suite_integration.py         # tshark post-processing & external suite handoff
│   ├── advisor.py                   # Risk scoring & prioritized recommendations
│   ├── reporter.py                  # Corporate A4 PDF, HTML, Interactive UI & Markdown
│   ├── suite_platform/              # Modular platform (8 drop-in modules, queue, config, USB health)
│   ├── web/                         # FastAPI control plane, WebSocket stream & dark-mode WebUI
│   ├── importers/
│   │   ├── esp32_marauder.py        # Passive/WIDS Flipper Zero & ESP32 Marauder sensor
│   │   └── rf_spectrum.py           # 12-band passive RF/optical inventory & classification
│   └── analyzers/                   # 25 protocol-gated PCAP forensic plugins
└── tests/                           # 150 automated pytest tests
```

---

## Interactive Suite, WebUI & Docker Compose

Starting with **`v14.4.0`**, `dlm-network` ships the hardened **Interactive Suite Control Plane** (11 WebUI tabs, 8 drop-in modules, drag & drop PCAP/log upload, interactive asset topology graph, RF/BLE charts, run-diff & drift monitor, scheduled jobs + webhooks, embedded report viewer with isolated `REPORT_HTML_CSP` & signed DFIR ZIP, Suricata/Zeek log explorer, post-capture tools install-plan modal, `POST /api/suite/install` & `scripts/install_postcapture_tools.sh` (incl. persistent offline CyberChef served right from `/api/suite/cyberchef/` with `CYBERCHEF_CSP` & `zeek-lts` in `Dockerfile.engine`), USB-hotplug/ESP32-C5 health watchdog without `privileged: true`, isolated `suite-engine` worker queue with live streaming logs & capability heartbeat, job/queue cleanup & single delete, secure `config/target.yaml` WebUI editor with secret masking & `.bak` backups, `ieee-data` OUI vendor DB, `Europe/Berlin` timezone standardization, TShark 4.x `io,phs` fallback parsing, RBAC `operator`/`viewer`, JSONL audit log, full `F5` refresh state persistence, and optional Caddy TLS proxy profile).

```bash
# Local WebUI (auto-generates 0600 token in data/.ui_token)
pip install -e ".[web]"
dlm-network ui --host 127.0.0.1 --port 8787

# Hardened Docker Compose stack (non-root uid=10001, read-only rootfs, cap_drop: ALL)
cp .env.example .env
# Set strong DLM_API_TOKEN inside .env
docker compose up -d --build
```

Drop-in modules live under `src/dlm_network/suite_platform/modules/` (1 file = 1 module). See **[docs/suite_architecture.md](docs/suite_architecture.md)** for architecture, optional USB passthrough, security design, and module authoring.

---

## Release Hygiene & Privacy

This repository strictly separates source code from runtime and capture artifacts. `.gitignore` excludes `data/`, `reports/`, `logs/`, `exports/`, `config/target.yaml`, `*.pcap*`, `*.db`, `*.keylog`, `*.log`, `*.sub`, `*.nfc`, `*.rfid`, and `.env*`.

Before every commit or release, run:

```bash
make release-check     # Scans for forbidden dirs/exts, secrets & local target values
make release-export    # Builds allowlist-only staging dir & tarball in dist/
```

---

## Documentation & Governance

| Document | Description |
| :--- | :--- |
| **[MANUAL.md](MANUAL.md)** | Full technical manual (`make manual` builds the Corporate A4 PDF) |
| **[CHANGELOG.md](CHANGELOG.md)** | Version history and release notes (`v8.0.0` – `v15.0.0`) |
| **[docs/suite_architecture.md](docs/suite_architecture.md)** | Interactive Suite architecture, Docker Compose stack, WebUI security & module authoring |
| **[docs/man/dlm-network.1](docs/man/dlm-network.1)** | Linux manpage (`make manpage` / `man -l docs/man/dlm-network.1`) |
| **[docs/hardware_and_analysis_suite.md](docs/hardware_and_analysis_suite.md)** | Hardware setup & post-capture suite integration guide |
| **[SECURITY.md](SECURITY.md)** | Authorized-use policy, defensive boundary & private vulnerability reporting |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | Contribution rules, UTF-8 hardening & PR verification checklist |
| **[LICENSE](LICENSE)** | MIT License ("AS IS", without warranty) |

---

<div align="center">

<sub><b>AUTHORIZED &amp; DEFENSIVE USE ONLY</b> · No AP cloning · No MITM · No deauth/jamming · No packet injection · No replay/cloning<br />
Released under the <a href="LICENSE">MIT License</a> · Verify with <code>make release-check</code> before publishing</sub>

</div>
