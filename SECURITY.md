# Security Policy

## Authorized Use Only

`dlm-network` is strictly designed for **authorized** network diagnostics, defensive auditing, CTF forensics, and lab operations. It deliberately excludes exploit payloads, credential brute-forcing, deauthentication/jamming, and packet injection.

## Data & Privacy Hygiene

Never commit the following files or directories to a public repository:
- `data/`, `reports/`, `logs/`, `exports/`
- `config/target.yaml` (use `config/target.yaml.example` only)
- `.pcap`, `.pcapng`, `.db`, `.keylog`, `.sub`, `.nfc`, `.rfid`, `.log`, `.env`

Always run the automated hygiene scanner before publishing a release:

```bash
make release-check
make release-export
```

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories rather than opening a public issue containing sensitive logs or capture data.
