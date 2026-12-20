# Security Policy

> [!CAUTION]
> **Authorized Use Only:** `dlm-network` is strictly designed for **authorized** network diagnostics, defensive auditing, homelab operations, research, and CTF forensics. Unauthorized use against third-party systems or networks is strictly prohibited.

> [!IMPORTANT]
> **Defensive Scope Boundary (`ALLOWED_PASSIVE_COMMANDS`):** Offensive, spoofing, disruptive, and exploitation capabilities are deliberately excluded. This project does **not** implement AP cloning / Evil Twin, active MITM / traffic interception, deauthentication / disassociation transmission, RF jamming, beacon / probe / BLE spam, Evil Portal phishing APs, packet injection, RF replay / badge cloning, credential brute-forcing, exploit payloads, or BadUSB payloads.

## Data & Privacy Hygiene

> [!WARNING]
> Never commit, publish, or attach real capture data, local configs, or sensitive RF assets to public repositories or issue trackers.

Excluded paths and extensions:
- `data/`, `reports/`, `logs/`, `exports/`
- `config/target.yaml` (use `config/target.yaml.example` only)
- `.pcap`, `.pcapng`, `.cap`, `.db`, `.keylog`, `.sub`, `.nfc`, `.rfid`, `.log`, `.env`

Always run the automated hygiene scanner before publishing a release:

```bash
make release-check
make release-export
```

## Reporting a Vulnerability

Please report security issues privately through **GitHub Security Advisories** rather than opening a public issue containing sensitive logs, screenshots, or capture data.

When reporting, include:
1. Affected version/commit and module path
2. Minimal synthetic reproduction steps
3. Potential impact and suggested mitigation (if known)
