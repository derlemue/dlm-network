# `dlm-network` v10.0.0-rc1

**All-In-One Peak Recon, Dual-Hardware, Forensics & Purple/Blue-Team Workbench** mit:
- **31-Zweig-Entscheidungsbaum (`dlm-network auto`)** inkl. **`H1`** (paralleler Dual-Band-Flipper-Zero-/ESP32-C5-Sensor), **`B5`** (`tshark`-Forensik), **`B6`** (Purple/Blue-Suite) und **`C7`** (`--continue-run` / Fortsetzung bestehender Reports!)
- **Cross-Layer RF ↔ LAN Korrelation (`correlate_rf_and_lan`)** — gruppiert Dual-Band-BSSIDs zu physischen AP-Einheiten
- **Port-Profil `peak`** (~300+ Ports, unbegrenzte Host-Abdeckung) + **TLS/SSH/HTTP/DNS/SNMP-Posture-Audits** + **Host-Rollen-Inferenz**
- **Purple-/Blue-Team & DFIR Suite (`purple_blue_suite.py`):** MITRE ATT&CK Mapping, Purple-Kontrollmatrix, IOCs (`json`/`csv`), **STIX 2.1 Bundle**, auto-generierte **Suricata/Sigma/Zeek-Regeln**, Hardening-Playbook & **SHA-256 Chain-of-Custody Manifest**
- **GitHub-fähige Release-Hygiene:** `make release-check` & `make release-export` (strikt Allowlist-basiert, null Scan-/Personendaten!)

- **Vollständiges PDF-Manual (A4, aktuell):** [docs/dlm-network_manual.pdf](docs/dlm-network_manual.pdf) *(neu erzeugen via `make manual`)*
- **Vollständiges Markdown-Handbuch & Patch-Stand:** [MANUAL.md](MANUAL.md)
- **Flipper Zero / ESP32 Marauder & Post-Capture-Analyse-Suite:** [docs/hardware_and_analysis_suite.md](docs/hardware_and_analysis_suite.md)

## Schnellstart

```bash
# CLI installieren (~/.local/bin/dlm-network + Alias kbo)
make install

# Systemcheck, Entscheidungsbaum & Vorschau
make check
dlm-network auto --show-tree
dlm-network auto --plan-only

# Vollautomatischer Live-Lauf (mit Root)
sudo /home/user/.local/bin/dlm-network auto -d 60

# Vollautomatisch auf PCAP, Ordner oder Nmap-/Zeek-/Suricata-Logs
dlm-network auto capture.pcapng --baseline baseline.pcap

# Zwei PCAPs direkt vergleichen
dlm-network pcap-diff before.pcap after.pcap --json-out diff.json

# Flipper Zero / ESP32 Marauder (rein passiv) & Post-Capture Suite
dlm-network import-marauder --list-ports
dlm-network import-marauder marauder_scan.log --merge /home/user/dlm-network/data/runs/<run_id>
dlm-network suite /home/user/dlm-network/data/runs/<run_id> --launch status

# Testsuite ausführen
make test
```

> **Sicherheitshinweis:** Ausschließlich für autorisierte Labor-, Homelab- und CTF-Umgebungen (rein diagnostisch/lesend, keine Exploits, kein Brute-Force, strikter WLAN-Scope-Lock).
