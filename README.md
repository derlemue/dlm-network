<div align="center">

# `dlm-network`

**All-In-One Enterprise Recon, Dual-Hardware Passive RF/BLE Sensor, PCAP Forensics & Purple/Blue-Team Workbench**

![Version](https://img.shields.io/badge/version-12.1.0-10b981?style=flat-square)
![Python](https://img.shields.io/badge/python-3.10%2B-3b82f6?style=flat-square)
![Tests](https://img.shields.io/badge/pytest-69%2F69%20passing-10b981?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-64748b?style=flat-square)
![Scope](https://img.shields.io/badge/scope-authorized%20%26%20defensive-0f172a?style=flat-square)

*Deterministic adaptive orchestration · 31-branch decision tree · 25 protocol-gated PCAP plugins · Cross-layer RF ↔ LAN correlation · STIX 2.1 / ATT&CK / Suricata / Sigma exports · Corporate A4 PDF & interactive offline HTML reporting*

</div>

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Core Capabilities](#core-capabilities)
- [Hardware Integration (Passive & Defensive WIDS)](#hardware-integration-passive--defensive-wids)
- [Quickstart](#quickstart)
- [CLI Reference](#cli-reference)
- [Report Continuation (`--continue-run`)](#report-continuation---continue-run)
- [Purple-/Blue-Team & DFIR Exports](#purple-blue-team--dfir-exports)
- [Project Layout](#project-layout)
- [Release Hygiene & Privacy](#release-hygiene--privacy)
- [Authorized Use & Security Boundary](#authorized-use--security-boundary)
- [Documentation](#documentation)

---

## Overview

`dlm-network` is a modular, production-grade Linux networking diagnostics, forensic PCAP analysis, and defensive security auditing framework. It combines:

- **Adaptive live & offline orchestration** (`dlm-network auto`) across **31 decision-tree branches** (`A1–A4`, `B1–B6`, `C1–C7`, `H1`).
- **Dual-hardware passive capture** correlating the laptop's NIC (`wlan0` / `eth0` / `tun0` / `wg0`) with an optional USB-serial **Flipper Zero + ESP32/ESP32-C5 Marauder** sensor.
- **High-speed PCAP forensics** using single-pass `tshark -z io,phs` protocol gating, a shared Scapy cache, and **25 parallel analyzer plugins**.
- **Investigative, read-only service auditing** (`peak` profile: 300+ curated ports, HTTP tech-stack/cookie/CORS/endpoint triage, TLS certificate & version posture, SSH algorithm posture, DNS intel, reverse-DNS PTR sweep, SNMPv2c/v3 read-only discovery).
- **Incremental report continuation** (`--continue-run`) that merges multiple capture sessions losslessly with exact session deltas and lineage snapshots.
- **Actionable Blue/Purple-Team outputs** including MITRE ATT&CK mapping, Purple-Team control matrix, IOC exports, STIX 2.1 bundles, Suricata/Sigma/Zeek rules, hardening playbooks, and SHA-256 chain-of-custody manifests.

---

## Architecture

```mermaid
flowchart LR
  subgraph IN["Inputs & Sensors"]
    A1["Live NIC (wlan/eth/vpn)"]
    A2["Offline PCAP / Batch Dir"]
    A3["Nmap / Zeek / Suricata Logs"]
    A4["Flipper Zero + ESP32 (H1 Passive WIDS)"]
  end

  subgraph ORCH["Stage 0 · Adaptive Orchestrator"]
    O1["31-Branch Decision Tree\nA1–A4 · B1–B6 · C1–C7 · H1"]
  end

  subgraph ENGINE["Analysis & Recon Engine"]
    E1["High-Speed PCAP Engine\n25 Protocol-Gated Plugins"]
    E2["Phase 4 Read-Only Probes\nfast/standard/deep/peak/full"]
    E3["tshark Post-Processing (B5)\nSHA-256 · capinfos · Trees"]
  end

  subgraph OUT["Correlation, Defense & Artifacts"]
    R1["RF ↔ LAN Correlation\nPhysical AP Clustering"]
    R2["Purple/Blue & DFIR (B6)\nATT&CK · STIX · Rules · Manifest"]
    R3["A4 PDF · Interactive HTML\nMarkdown · JSON · SQLite"]
  end

  IN --> ORCH --> ENGINE --> OUT
```

---

## Core Capabilities

| Layer | Highlights |
| :--- | :--- |
| **Orchestration** | `dlm-network auto` classifies inputs automatically (PCAP, PCAP batch folder, Nmap XML, Suricata EVE, Zeek logs, Flipper/Marauder logs, VPN, Ethernet, Wi-Fi with/without Scope-Lock) and records a full decision audit trace. |
| **Port Profiles** | `fast` (20) · `standard` (48) · `deep` (195+) · **`peak`** (300+ curated infra/DB/Cloud/OT/VoIP/Admin ports, full host coverage) · `full` (1–65535). |
| **Scaling & Link Safety** | `--scale <0.25–5.0>` scales capture/probe timeouts, hardware dwell cycles, and `tshark` timeouts; `--keep-link` captures on active Wi-Fi without tearing down NetworkManager or resetting MAC addresses. |
| **PCAP Forensics** | 25 protocol-gated plugins covering 802.11, USB/BLE/CAN, AD/SMB/Kerberos/NTLM/LDAP, IoT/OT (MQTT/Modbus/CoAP/BACnet), VoIP/RTP (G.711 WAV), Mail, VPN/IKE, DB/Storage, JA3/JA4/HASSH/QUIC, Covert Channels (DNS/ICMP), Stream Carving, Multi-Stage Auto-Decoding, YAML Detection Rules, and Flag Scanning. |
| **Deep Posture Recon** | HTTP tech-stack/cookie/CORS & read-only path triage (`/health`, `/metrics`, `/api`, `/swagger.json`, `/openapi.json`, `/graphql`, `/status`, `/admin`, `/login`), TLS 1.0–1.3 & certificate posture (expiry, self-signed, key size, SANs), SSH KEX/cipher/MAC posture, DNS `TXT`/`CAA`/`SOA`/`NS`/`MX`/`SRV`/CHAOS/`DoT 853`, Reverse-DNS PTR sweep, SNMPv2c/v3 read-only MIB/EngineID discovery, NetBIOS NBSTAT, active mDNS browse, client-isolation & egress matrix. |
| **RF ↔ LAN Correlation** | Groups dual-band BSSIDs by radio base MAC into **physical AP hardware clusters** (showing hidden BSSIDs, bands, channels, vendors, best RSSI) and correlates exact MACs/OUIs across Wi-Fi probes, BLE devices, ARP, and IPv6 EUI-64 hosts. |
| **Reporting & Persistence** | Corporate A4 Portrait PDF (via Headless Chromium), interactive offline HTML explorer, Markdown, structured JSON, JSONL events, Graphviz DOT & Mermaid topology graphs, and persistent SQLite asset baseline (`data/dlm_network.db`). |

---

## Hardware Integration (Passive & Defensive WIDS)

When a **Flipper Zero** (USB-UART Bridge) or **ESP32/ESP32-C5 Marauder** is attached over USB serial, `dlm-network auto` automatically starts Branch **`H1`** (`MarauderBackgroundSensor`) in parallel with `tshark`:

- **Multi-mode passive rotation:** `scanap` (2,4 & 5 GHz APs + hidden SSIDs), `sniffbt` (concatenated MAC & named BLE advertisements), `sniffprobe` (directed & broadcast client probe requests + `probe_clients` inventory), `sniffbeacon`, and **`sniffdeauth`** (defensive WIDS detection of incoming deauth/disassoc frames).
- **Additional read-only modes & files:** `scansta`, `sniffskim` (BLE skimmer detection), `sniffesp`, `gpsdata`, `channel`, `list -a/-s/-b/-c`, and Flipper inventory metadata (`.sub`, `.nfc`, `.rfid`, `.ir`, `.ibtn`).
- **Enforced safety allowlist:** `ALLOWED_PASSIVE_COMMANDS` structurally permits **only** passive, read-only, and defensive WIDS commands. Offensive/disruptive commands (deauth/disassoc transmission, jamming, beacon/probe/BLE spam, Evil Portal, packet injection, replay, BadUSB) are **strictly excluded and blocked**.

---

## Quickstart

```bash
# 1. Install CLI wrapper (~/.local/bin/dlm-network) and dev dependencies
python3 -m pip install -e ".[dev]"
make install

# 2. Verify required binaries & target config
cp config/target.yaml.example config/target.yaml
make check

# 3. Inspect the 31-branch decision tree & preview auto-routing (0 changes)
dlm-network auto --show-tree
dlm-network auto --plan-only

# 4. Run a fully automated live session (preserving an active Wi-Fi link)
sudo /home/user/.local/bin/dlm-network auto wlan0 --keep-link -d 1800 --port-profile peak

# 5. Continue & expand an existing report with a faster follow-up session
sudo /home/user/.local/bin/dlm-network auto wlan0 --keep-link -d 900 --scale 0.5 \
  --port-profile peak --continue-run data/runs/<run_id>

# 6. Offline forensics, batch triage & diffs
dlm-network auto capture.pcapng --baseline baseline.pcapng
dlm-network pcap-diff before.pcapng after.pcapng --json-out diff.json
dlm-network import-marauder --list-ports
dlm-network query --port 443
```

> **Note on `sudo`:** `sudo` resets `$PATH` (`secure_path`). Either invoke `/home/user/.local/bin/dlm-network` explicitly or link it once via `sudo ln -sf ~/.local/bin/dlm-network /usr/local/bin/dlm-network`.

---

## CLI Reference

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
| `dlm-network suite [run_path]` | Check external suite tools (`wireshark`, `tshark`, `suricata`, `zeek`, `jq`), export filter bundles & launch tools. |
| `dlm-network query` | Search persistent SQLite asset baseline (`--ip`, `--mac`, `--port`, `--sni`, `--flags`). |
| `dlm-network watch -i <iface>` | Real-time terminal monitoring dashboard with optional ring-buffer PCAP. |
| `dlm-network slice <pcap> -o <out>` | Extract targeted sub-PCAPs by `--host`, `--stream`, `--vlan`, or `--filter`. |
| `dlm-network writeup <run>` | Generate Markdown CTF/forensics writeup scaffolding. |
| `dlm-network report <run>` | Re-render PDF/HTML/Interactive/Markdown reports (supports `--redact`). |
| `dlm-network scan` | Read-only Wi-Fi AP scan (`iw dev <iface> scan`). |
| `dlm-network presets` | List built-in scan and forensics presets. |
| `dlm-network check-deps` | Validate required/optional binaries and YAML config. |

---

## Report Continuation (`--continue-run`)

`--continue-run <run_dir|summary.json>` (aliases: `--resume`, `--extend-report`) extends an existing report losslessly instead of starting from scratch:

1. Saves an automatic backup snapshot (`summary_before_<new_run_id>.json`).
2. Merges passive hosts, packets, `tshark` stats, 25 plugin outputs, Flipper/Marauder AP/BLE/Probe/WIDS inventories, and active Phase-4 findings (preserving best RSSI, non-hidden SSIDs, and unioned open ports).
3. Records full session lineage and computes the exact **session delta** (`+packets`, `+hosts`, `+APs`, `+BLE`, `+probes`, `+open_ports`, `+flags`, `+SNIs`).
4. Re-runs correlation, RF ↔ LAN clustering, host-role inference, advisor scoring, Purple/Blue exports, and refreshes all report formats (`PDF`, `HTML`, `Interactive HTML`, `Markdown`, `JSON`).

---

## Purple-/Blue-Team & DFIR Exports

Every run automatically generates under `<run_dir>/exports/`:

| Artifact | Purpose |
| :--- | :--- |
| `tshark_post/*` | `io_stat.txt`, deduplicated `protocol_hierarchy.txt`, `conversations_*.txt`, `endpoints_*.txt`, `dns_tree.txt`, `dns_queries_top.txt`, `http_tree.txt`, `http_hosts_urls.txt`, `tls_snis_versions.txt`, `expert_warnings.txt`, `ip_ttl_stats.txt`, `tcp_ports_seen.txt`, `arp_table_from_pcap.txt`, `ipv6_neighbors_ra.txt`, `mdns_services_detail.txt`, `ssdp_devices.txt`, and `pcap_forensic_meta.txt` (SHA-256 + `capinfos`). |
| `purple_blue/iocs.{json,csv}` | Structured observables & IOCs ready for SIEM/TIP ingestion. |
| `purple_blue/stix_bundle.json` | Valid **STIX 2.1** threat-intel bundle. |
| `purple_blue/generated_suricata.rules` | Defensive Suricata rules derived from run findings. |
| `purple_blue/generated_sigma.yml` | Defensive Sigma YAML rule pack. |
| `purple_blue/generated_zeek_notes.zeek` | Zeek post-monitoring reference script. |
| `purple_blue/hardening_playbook.md` | Prioritized P1/P2/P3 remediation playbook. |
| `forensic_manifest_sha256.json` | SHA-256 chain-of-custody manifest over run artifacts. |
| `suite/*` | Ready-to-run `wireshark_filters.txt`, `open_wireshark.sh`, `run_suricata.sh`, `run_zeek.sh`, and `suite_handoff.md`. |

---

## Project Layout

```text
dlm-network/
├── pyproject.toml                   # Package metadata, dependencies & pytest config
├── Makefile                         # install, test, check, tree, plan, manual, release-*
├── .github/workflows/ci.yml         # Automated pytest + hygiene audit CI
├── config/
│   ├── target.yaml.example          # Sanitized configuration template
│   └── rules.yaml                   # Declarative YAML detection rules
├── docs/
│   └── hardware_and_analysis_suite.md
├── scripts/
│   ├── install.sh                   # Installs ~/.local/bin/dlm-network
│   ├── build_manual_pdf.py          # Generates Corporate A4 PDF manual
│   ├── check_release_hygiene.py     # Leak/secret/scan-artifact scanner
│   └── export_public_release.sh     # Allowlist-based GitHub release exporter
├── src/dlm_network/
│   ├── orchestrator.py              # 31-branch adaptive orchestration engine
│   ├── merge_engine.py              # Incremental run continuation & delta engine
│   ├── peak_recon.py                # RF↔LAN correlation, tech-stack, TLS/SSH/DNS/SNMP audits
│   ├── purple_blue_suite.py         # ATT&CK, Purple matrix, STIX 2.1, rules, SHA-256 manifest
│   ├── metadata_probe.py            # Scaled read-only port/HTTP/TLS/UDP/DNS/PTR probing
│   ├── passive_capture.py           # Capture manager, protocol gating & shared cache
│   ├── suite_integration.py         # tshark post-processing & external suite handoff
│   ├── advisor.py                   # Risk scoring & prioritized recommendations
│   ├── reporter.py                  # Corporate A4 PDF, HTML, Interactive UI & Markdown
│   ├── importers/esp32_marauder.py  # Passive/WIDS Flipper Zero & ESP32 Marauder sensor
│   └── analyzers/                   # 25 protocol-gated PCAP forensic plugins
└── tests/                           # 66 automated pytest tests
```

---

## Release Hygiene & Privacy

This repository strictly separates code from local runtime/scan data. `.gitignore` excludes `data/`, `reports/`, `logs/`, `exports/`, `config/target.yaml`, `*.pcap*`, `*.db`, `*.keylog`, `*.log`, `*.sub`, `*.nfc`, `*.rfid`, and `.env*`.

Before any commit or release, verify zero leaks with:

```bash
make release-check     # Scans for forbidden dirs/exts, secrets & local target values
make release-export    # Builds allowlist-only staging dir & tarball in dist/
```

---

## Authorized Use & Security Boundary

`dlm-network` is strictly intended for **authorized** network diagnostics, defensive auditing, homelab operations, and CTF forensics. It deliberately excludes exploit payloads, credential brute-forcing, deauthentication/disassociation attacks, jamming, beacon/probe/BLE spam, Evil Portal phishing APs, RF replay/spoofing, BadUSB payloads, and packet injection.

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md) for reporting and contribution guidelines.

---

## Documentation

- **Full Manual (Markdown):** [MANUAL.md](MANUAL.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Hardware & Post-Capture Suite Guide:** [docs/hardware_and_analysis_suite.md](docs/hardware_and_analysis_suite.md)
- **Generate A4 PDF Manual locally:** `make manual`
