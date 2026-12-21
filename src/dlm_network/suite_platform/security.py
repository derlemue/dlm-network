"""Security-Primitives für die `dlm-network` Interactive Suite (Auth, Traversal-Schutz, Validierung)."""

from __future__ import annotations

import hmac
import os
import re
import secrets
from pathlib import Path
from typing import Optional

_IFACE_RE = re.compile(r"^[a-zA-Z0-9._-]{1,32}$")
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,96}$")
_PORT_PROFILES = ("quick", "standard", "extended", "deep")
_SERIAL_RE = re.compile(r"^/dev/(?:ttyACM|ttyUSB)[0-9]{1,3}$")

SESSION_COOKIE_NAME = "dlm_suite_session"

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self' ws: wss:; "
        "frame-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self';"
    ),
}

# Scoped CSP for self-contained offline interactive HTML reports (`report_*_interactive.html`).
# Allows embedded tab/search/zoom/copy JS while strictly blocking all external network traffic.
REPORT_HTML_CSP = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'self';"
)

# Scoped CSP for locally hosted offline CyberChef bundle (`/api/suite/cyberchef/`).
# Allows CyberChef's local JS, WebWorkers, WASM and inline styles while blocking external egress.
CYBERCHEF_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "worker-src 'self' blob:; "
    "connect-src 'self' data: blob:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'self';"
)


def resolve_api_token(data_dir: Path) -> tuple[str, str]:
    """Liest `DLM_API_TOKEN` aus der Umgebung oder erzeugt ein lokales 0600-Token.

    Gibt `(token, source)` zurück, ohne das Token zu loggen.
    """
    env_tok = os.environ.get("DLM_API_TOKEN", "").strip()
    if env_tok:
        return env_tok, "env:DLM_API_TOKEN"

    data_dir.mkdir(parents=True, exist_ok=True)
    tok_file = data_dir / ".ui_token"
    if tok_file.is_file():
        existing = tok_file.read_text(encoding="utf-8", errors="replace").strip()
        if len(existing) >= 24:
            return existing, f"file:{tok_file}"

    new_tok = secrets.token_urlsafe(32)
    tok_file.write_text(new_tok + "\n", encoding="utf-8")
    try:
        os.chmod(tok_file, 0o600)
    except OSError:
        pass
    return new_tok, f"generated:{tok_file}"


def verify_token(provided: Optional[str], expected: str) -> bool:
    """Konstantzeit-Vergleich gegen Timing-Seitenkanäle."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def safe_resolve_under(base_dir: Path, raw_rel: str) -> Path:
    """Verhindert Path-Traversal (`..`, absolute Pfade, Symlink-Ausbrüche)."""
    if not raw_rel or "\x00" in raw_rel:
        raise ValueError("Ungültiger Dateipfad")
    rel = Path(raw_rel)
    if rel.is_absolute():
        raise ValueError("Absolute Pfade sind nicht erlaubt")
    base_resolved = base_dir.resolve()
    target = (base_resolved / rel).resolve()
    if not target.is_relative_to(base_resolved):
        raise ValueError("Pfad verlässt das erlaubte Basisverzeichnis")
    return target


def validate_interface_name(value: str) -> str:
    v = str(value or "").strip()
    if not _IFACE_RE.match(v):
        raise ValueError(f"Ungültiger Interface-Name: {v!r}")
    return v


def validate_safe_id(value: str, label: str = "ID") -> str:
    v = str(value or "").strip()
    if not v or ".." in v or "/" in v or "\\" in v or not _SAFE_ID_RE.match(v):
        raise ValueError(f"Ungültige {label}: {v!r}")
    return v


def validate_duration(value: object, *, minimum: int = 5, maximum: int = 14400) -> int:
    try:
        dur = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError("Dauer muss eine Ganzzahl in Sekunden sein") from exc
    if dur < minimum or dur > maximum:
        raise ValueError(f"Dauer muss zwischen {minimum} und {maximum} Sekunden liegen")
    return dur


def validate_port_profile(value: str) -> str:
    v = str(value or "standard").strip().lower()
    if v not in _PORT_PROFILES:
        raise ValueError(f"Unbekanntes Port-Profil: {v!r} (erlaubt: {', '.join(_PORT_PROFILES)})")
    return v


def validate_serial_device(value: str) -> str:
    v = str(value or "").strip()
    if not _SERIAL_RE.match(v):
        raise ValueError(f"Ungültiges USB-Serial-Gerät: {v!r} (erlaubt: /dev/ttyACM* oder /dev/ttyUSB*)")
    return v
