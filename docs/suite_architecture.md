# dlm-network Interactive Suite — Architektur, Docker Compose & Modul-Entwicklung

Diese Dokumentation beschreibt den modularen Umbau von `dlm-network` zur interaktiven, Docker-Compose-fähigen Suite mit WebUI-Steuerung, Live-Monitoring und strikt passiver/defensiver Sicherheitsgrenze.

---

## 1. Standard-Verzeichnisstruktur

```text
dlm-network/
├── docker-compose.yml                 # Gehärteter Compose-Stack (suite-api + Profil engine)
├── docker-compose.override.example.yml# Optionaler USB-Serial-Passthrough (Flipper / Marauder)
├── .env.example                       # Sichere Standard-Umgebungsvariablen (127.0.0.1, Token)
├── .dockerignore                      # Sperrt data/, reports/, secrets, target.yaml, PCAPs
├── deploy/
│   ├── docker/
│   │   ├── Dockerfile.api             # Non-root Python 3.12 Slim WebUI-/API-Control-Plane
│   │   └── Dockerfile.engine          # Capture-/Forensik-Engine (`--profile engine`)
│   └── config/
│       └── suite.yaml.example         # Suite-Konfigurationsvorlage
├── src/dlm_network/
│   ├── suite_platform/                # Modulare Plattform (Contracts, Registry, Hardware, Jobs, Security)
│   │   ├── contracts.py               # `SuiteModule`, `ModuleAction`, `HardwareRequirement`
│   │   ├── hardware.py                # 4-Profile-Hardware-Erkennung
│   │   ├── registry.py                # Auto-Discovery aus `suite_platform/modules/`
│   │   ├── job_manager.py             # `shell=False` Job-Runner + WebSocket-Event-Hub
│   │   ├── security.py                # Token/Cookie-Auth, Traversal-Schutz, Input-Validierung, CSP
│   │   └── modules/                   # Drop-in-Plugins (1 Datei = 1 neues Modul)
│   │       ├── core_diagnostics.py    # Immer verfügbar
│   │       ├── live_recon.py          # NIC-basiert (ohne Spezial-Hardware)
│   │       ├── pcap_forensics.py      # Rein offline
│   │       ├── external_suite.py      # Post-Capture Suite (9/9)
│   │       ├── flipper_zero.py        # Optional (Live-USB oder Offline-SD-Import)
│   │       └── esp32_marauder.py      # Optional (strikt `ALLOWED_PASSIVE_COMMANDS`)
│   └── web/
│       ├── app.py                     # FastAPI REST-API & WebSocket `/ws/events`
│       ├── schemas.py                 # Pydantic-v2-Schemas
│       ├── templates/index.html       # Dark-Mode WebUI-Shell (100 % offline, ohne CDN)
│       └── static/{app.css,app.js}    # Corporate Dark-Glass UI & modulare ES6-Logik
├── docs/
│   ├── suite_architecture.md          # Dieses Dokument
│   ├── man/dlm-network.1              # Linux-Manpage inkl. `dlm-network ui`
│   └── dlm-network_manual.pdf         # PDF-Manual
└── tests/
    └── test_v14_interactive_suite.py  # Tests für Registry, Hardware-Matrix, Security, API & WS
```

---

## 2. Vier Hardware-Profile (jederzeit kombinierbar)

| Profil | Beschreibung | Aktive Module |
| :--- | :--- | :--- |
| `software-only` | Kein Flipper, kein Marauder | Core, Live-Recon (NIC), PCAP-Forensik, Post-Capture Suite, Offline-SD-Import |
| `flipper-only` | Flipper Zero ohne Marauder | + Live-Flipper-Status & 12-Band-RF-Spektrum |
| `marauder-only` | ESP32/ESP32-C5 direkt per USB | + 13 passive/defensive Marauder-WIDS-Modi |
| `flipper-marauder` | Flipper + Marauder (USB-UART-Bridge) | Voller Umfang inkl. parallelem `H1`-Sensor |

Per `DLM_HARDWARE_PROFILE` (oder `--profile` bzw. Dropdown in der WebUI) lässt sich jedes Profil jederzeit testen oder erzwingen.

---

## 3. Schnellstart (Lokal & Docker Compose)

### Lokal ohne Docker
```bash
pip install -e ".[web]"
dlm-network ui --host 127.0.0.1 --port 8787
```
Das automatisch erzeugte Token liegt geschützt (`0600`) in `data/.ui_token` (alternativ `DLM_API_TOKEN` setzen).

### Docker Compose (empfohlen)
```bash
cp .env.example .env
# Starkes Token erzeugen und in .env eintragen:
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
docker compose up -d --build
# Aufrufen: http://127.0.0.1:8787
```

Optionales USB-Hardware-Passthrough (Flipper Zero / ESP32 Marauder):
```bash
cp docker-compose.override.example.yml docker-compose.override.yml
# Dort `devices:` & passende Host-`dialout`-GID einkommentieren
docker compose up -d
```

Optionaler CLI-/Capture-Worker:
```bash
docker compose --profile engine run --rm suite-engine check-deps
```

---

## 4. Neues Modul hinzufügen (Drop-in)

Einfach eine neue Datei `src/dlm_network/suite_platform/modules/my_module.py` anlegen:

```python
from dlm_network.suite_platform.contracts import HardwareRequirement, ModuleAction, SuiteModule

class MyModule(SuiteModule):
    module_id = "my-module"
    name = "Mein Neues Modul"
    category = "custom"
    description = "Beschreibt die Funktion."
    hardware_requirement = HardwareRequirement.NONE  # oder FLIPPER_ZERO / ESP32_MARAUDER / FLIPPER_OR_MARAUDER

    def actions(self) -> list[ModuleAction]:
        return [ModuleAction(action_id="run", label="Ausführen", description="...")]

    def build_command(self, action_id: str, params: dict, cli_bin: list[str]) -> list[str]:
        if action_id == "run":
            return [*cli_bin, "check-deps", "--no-color"]
        raise ValueError(f"Unbekannte Aktion: {action_id}")
```

Nach dem Neustart erscheint das Modul automatisch in der WebUI, in `GET /api/modules` und im Live-Monitor.

---

## 5. Security-Design

- **Bindung:** Standardmäßig strikt `127.0.0.1:8787` (kein offenes `0.0.0.0` auf dem Host).
- **Authentifizierung:** `DLM_API_TOKEN` mit `hmac.compare_digest` (Bearer-Header oder `HttpOnly; SameSite=Strict`-Cookie).
- **Subprozess-Sicherheit:** Ausschließlich list-basierte Kommandos (`shell=False`), Regex-/Enum-Validierung aller Parameter, keine Shell-Interpolation.
- **Dateizugriffe:** `safe_resolve_under()` blockiert Path-Traversal (`..`, absolute Pfade, Symlink-Ausbrüche).
- **Container-Hardening:** `suite-api` läuft als Non-Root (`uid=10001`), `read_only: true`, `tmpfs: /tmp (noexec,nosuid)`, `cap_drop: [ALL]`, `no-new-privileges:true`.
- **Hardware-Sicherheitsgrenze:** `ALLOWED_PASSIVE_COMMANDS` bleibt strikt passiv und defensiv (kein Deauth, Jamming, Evil Twin, MITM, Injection oder Credential-/Hash-Harvesting).
