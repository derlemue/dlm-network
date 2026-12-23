"""Einsatzfreigabe (`--engagement`): technische Begrenzung von Live-Läufen auf einen schriftlich erlaubten Umfang.

Eine Einsatzdatei (`config/engagements/<id>.yaml`) legt Auftraggeber, Zeitraum, erlaubte Netze und Funknetze,
ausgeschlossene Systeme und erlaubte Prüfungen fest. Sie ersetzt keine schriftliche Erlaubnis, sondern sorgt
dafür, dass Live-Läufe deren Grenzen einhalten. Im Zweifel wird blockiert (fail closed).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any, Iterable, Optional, Union

import yaml

from dlm_network.utils import get_local_tz, local_now, local_now_iso

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# Erlaubte Prüfungen: Alles, was nicht unter `allow` steht, bleibt gesperrt
CHECKS: dict[str, str] = {
    "passive_capture": "Passiver Mitschnitt im angeschlossenen Netz",
    "wifi_scan": "Sichtbare Access Points der erlaubten Funknetze auflisten",
    "hardware_sensors": "Flipper Zero / ESP32 als passive Sensoren (erfassen auch Geräte Dritter in Reichweite)",
    "port_scan": "TCP-Port-Scan der erlaubten Netze",
    "service_audit": "Lesende Prüfung gefundener Dienste (HTTP, TLS, SSH, LDAP, SNMP, NetBIOS)",
    "dns": "Lesende Abfragen an DNS-Server innerhalb der erlaubten Netze",
    "zone_transfer": "DNS-Zonentransfer (AXFR) testen",
    "client_isolation": "Erreichbarkeit erlaubter Nachbargeräte per Ping prüfen",
    "discovery": "Multicast-, ARP-, IPv6- und Traceroute-Erkundung",
    "internet_checks": "Captive-Portal-, Egress- und ASN-Prüfung gegen externe Server",
}

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_RUN_ID_RE = re.compile(r"^\d{8}_\d{6}$")
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
MARKER_NAME = "engagement.json"
MAX_VALIDITY_DAYS = 366


class EngagementError(RuntimeError):
    """Einsatzfreigabe fehlt, ist ungültig oder deckt die Aktion nicht ab."""


def engagement_required() -> bool:
    """`DLM_ENGAGEMENT_REQUIRED=1` sperrt jeden Live-Lauf ohne Einsatzfreigabe."""
    return os.environ.get("DLM_ENGAGEMENT_REQUIRED", "0").strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Engagement:
    engagement_id: str
    customer: str
    contact: str
    reference: str
    valid_from: datetime
    valid_until: datetime
    networks: tuple[IPNetwork, ...]
    exclude: tuple[IPNetwork, ...]
    ssids: tuple[str, ...]
    bssids: tuple[str, ...]
    allow: frozenset[str]
    redact: bool
    retention_days: int
    capture_only_scope: bool
    sha256: str

    # --- Prüfungen -----------------------------------------------------
    def allows(self, check: str) -> bool:
        if check not in CHECKS:
            raise ValueError(f"Unbekannte Prüfung: {check}")
        return check in self.allow

    def require(self, check: str) -> None:
        if not self.allows(check):
            raise EngagementError(f"Einsatz {self.engagement_id} erlaubt '{check}' nicht ({CHECKS[check]}).")

    def require_active(self, duration_sec: int = 0) -> None:
        now = local_now()
        if now < self.valid_from:
            raise EngagementError(f"Einsatz {self.engagement_id} gilt erst ab {self.valid_from:%d.%m.%Y %H:%M}.")
        if now > self.valid_until:
            raise EngagementError(f"Einsatz {self.engagement_id} ist seit {self.valid_until:%d.%m.%Y %H:%M} abgelaufen.")
        if now + timedelta(seconds=max(0, duration_sec)) > self.valid_until:
            raise EngagementError(
                f"Der Mitschnitt würde über das Ende von Einsatz {self.engagement_id} ({self.valid_until:%d.%m.%Y %H:%M}) hinauslaufen."
            )

    def permits_ip(self, value: Any) -> bool:
        """`True` nur für Adressen in einem erlaubten und keinem ausgeschlossenen Netz."""
        try:
            ip = ipaddress.ip_address(str(value).split("%", 1)[0])
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return any(ip in n for n in self.networks) and not any(ip in n for n in self.exclude)

    def covers_network(self, cidr: Any) -> bool:
        """`True`, wenn das gesamte Netz erlaubt ist und keine Ausnahme enthält."""
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError:
            return False
        inside = any(net.version == n.version and net.subnet_of(n) for n in self.networks)  # type: ignore[arg-type]
        return inside and not any(net.version == n.version and net.overlaps(n) for n in self.exclude)

    def permits_wifi(self, ssid: str, bssid: str = "") -> bool:
        if ssid not in self.ssids:
            return False
        return not self.bssids or bssid.strip().lower() in self.bssids

    def verify_address(self, assigned_ip: Any) -> None:
        """Verhindert Läufe im falschen Netz: die eigene Adresse muss in einem erlaubten Netz liegen."""
        try:
            ip = ipaddress.ip_address(str(assigned_ip))
        except ValueError:
            raise EngagementError("Eigene IP-Adresse unbekannt, Netz kann nicht gegen die Einsatzfreigabe geprüft werden.") from None
        if not any(ip in n for n in self.networks):
            raise EngagementError(f"Eigene Adresse {ip} liegt in keinem erlaubten Netz von Einsatz {self.engagement_id}.")

    def verify_link(self, interface: str) -> None:
        """Prüft bei WLAN-Schnittstellen das tatsächlich verbundene Funknetz."""
        if not is_wireless(interface):
            return
        ssid, bssid = current_wifi(interface)
        if not ssid:
            raise EngagementError(f"Verbundenes Funknetz auf {interface} nicht feststellbar.")
        if not self.permits_wifi(ssid, bssid):
            raise EngagementError(f"Funknetz '{ssid}' ({bssid or 'BSSID unbekannt'}) ist in Einsatz {self.engagement_id} nicht freigegeben.")

    def bpf_filter(self, base: str = "") -> str:
        """Capture-Filter, der nur Verkehr erlaubter Netze (ohne Ausnahmen) aufzeichnet."""
        if not self.capture_only_scope:
            return base
        expr = "(" + " or ".join(f"net {n}" for n in self.networks) + ")"
        if self.exclude:
            expr += " and not (" + " or ".join(f"net {n}" for n in self.exclude) + ")"
        return f"({base}) and {expr}" if base else expr

    # --- Nachweis ------------------------------------------------------
    def to_metadata(self) -> dict[str, Any]:
        """Angaben für den Bericht (ohne Kontaktdaten)."""
        return {
            "id": self.engagement_id,
            "customer": self.customer,
            "authorization_reference": self.reference,
            "valid_from": self.valid_from.isoformat(timespec="minutes"),
            "valid_until": self.valid_until.isoformat(timespec="minutes"),
            "networks": [str(n) for n in self.networks],
            "exclude": [str(n) for n in self.exclude],
            "ssids": list(self.ssids),
            "allow": sorted(self.allow),
            "retention_days": self.retention_days,
            "file_sha256": self.sha256,
        }

    def write_marker(self, run_dir: Path, run_id: str) -> None:
        """Kennzeichnet den Lauf vor dem ersten Paket, damit auch abgebrochene Läufe gelöscht werden können."""
        marker = {
            "engagement_id": self.engagement_id,
            "run_id": run_id,
            "created_at": local_now_iso(),
            "delete_after": (local_now() + timedelta(days=self.retention_days)).isoformat(timespec="seconds"),
            "file_sha256": self.sha256,
        }
        (run_dir / MARKER_NAME).write_text(json.dumps(marker, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


# ----------------------------------------------------------------------
# Laden & Validieren
# ----------------------------------------------------------------------
def _mapping(raw: Any, label: str, allowed: Iterable[str]) -> dict[str, Any]:
    if raw in (None, ""):
        return {}
    if not isinstance(raw, dict):
        raise EngagementError(f"'{label}' muss ein Abschnitt mit Schlüsseln sein.")
    unknown = sorted(set(raw) - set(allowed))
    if unknown:
        # Tippfehler (z. B. `exlude`) dürfen keine Schutzangabe stillschweigend aufheben
        raise EngagementError(f"Unbekannte Angabe in '{label}': {', '.join(map(str, unknown))}")
    return raw


def _text(raw: Any, label: str) -> str:
    val = str(raw or "").strip() if not isinstance(raw, (dict, list)) else ""
    if not val or val.startswith("<"):
        raise EngagementError(f"'{label}' fehlt oder ist noch ein Platzhalter.")
    return val


def _list(raw: Any, label: str) -> list[str]:
    if raw in (None, ""):
        return []
    if not isinstance(raw, list) or any(isinstance(x, (dict, list)) for x in raw):
        raise EngagementError(f"'{label}' muss eine einfache Liste sein.")
    return [str(x).strip() for x in raw if str(x).strip()]


def _networks(raw: Any, label: str, limit_size: bool) -> tuple[IPNetwork, ...]:
    out: list[IPNetwork] = []
    for item in _list(raw, label):
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError as exc:
            raise EngagementError(f"Ungültiges Netz in '{label}': {item} ({exc})") from None
        if limit_size and net.prefixlen < (8 if net.version == 4 else 32):
            raise EngagementError(f"Netz in '{label}' ist zu groß: {item}")
        out.append(net)
    return tuple(out)


def _moment(raw: Any, label: str, end_of_day: bool) -> datetime:
    val = _text(raw, label)
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", val):
            dt = datetime.combine(date.fromisoformat(val), time(23, 59, 59) if end_of_day else time(0, 0))
        else:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        raise EngagementError(f"'{label}' ist kein gültiges Datum (JJJJ-MM-TT oder JJJJ-MM-TTTHH:MM): {val}") from None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=get_local_tz())


def _flag(raw: Any, label: str, default: bool) -> bool:
    if raw in (None, ""):
        return default
    val = str(raw).strip().lower()
    if val not in ("true", "false", "yes", "no"):
        raise EngagementError(f"'{label}' muss true oder false sein.")
    return val in ("true", "yes")


def load_engagement(path: Path) -> Engagement:
    """Lädt eine Einsatzdatei und weist unvollständige oder mehrdeutige Angaben ab."""
    try:
        blob = Path(path).read_bytes()
        # BaseLoader: alle Werte bleiben Text (keine automatische Datums-/Zahlen-Umdeutung)
        doc = yaml.load(blob.decode("utf-8"), Loader=yaml.BaseLoader)  # noqa: S506
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise EngagementError(f"Einsatzdatei {path} nicht lesbar: {exc}") from None

    root = _mapping(doc, "Datei", ("engagement",))
    e = _mapping(
        root.get("engagement"),
        "engagement",
        ("id", "customer", "contact", "authorization", "valid_from", "valid_until", "networks", "exclude", "wifi", "allow", "privacy"),
    )
    if not e:
        raise EngagementError("Abschnitt 'engagement' fehlt.")
    eid = _text(e.get("id"), "id")
    if not ID_RE.match(eid):
        raise EngagementError(f"Ungültige Einsatz-ID: {eid}")
    auth = _mapping(e.get("authorization"), "authorization", ("reference",))
    wifi = _mapping(e.get("wifi"), "wifi", ("ssids", "bssids"))
    privacy = _mapping(e.get("privacy"), "privacy", ("redact", "retention_days", "capture_only_scope"))

    start, end = _moment(e.get("valid_from"), "valid_from", False), _moment(e.get("valid_until"), "valid_until", True)
    if end <= start:
        raise EngagementError("'valid_until' muss nach 'valid_from' liegen.")
    if end - start > timedelta(days=MAX_VALIDITY_DAYS):
        raise EngagementError(f"Der Zeitraum darf höchstens {MAX_VALIDITY_DAYS} Tage umfassen.")

    networks = _networks(e.get("networks"), "networks", True)
    if not networks:
        raise EngagementError("'networks' muss mindestens ein erlaubtes Netz enthalten.")

    allow = frozenset(_list(e.get("allow"), "allow"))
    unknown = sorted(allow - set(CHECKS))
    if unknown:
        raise EngagementError(f"Unbekannte Prüfung in 'allow': {', '.join(unknown)}")
    if not allow:
        raise EngagementError("'allow' muss mindestens eine erlaubte Prüfung enthalten.")
    for check, needs in (("service_audit", "port_scan"), ("zone_transfer", "dns")):
        if check in allow and needs not in allow:
            raise EngagementError(f"'{check}' setzt '{needs}' voraus.")

    bssids = tuple(b.lower() for b in _list(wifi.get("bssids"), "wifi.bssids"))
    if any(not _MAC_RE.match(b) for b in bssids):
        raise EngagementError("'wifi.bssids' enthält eine ungültige Adresse.")
    ssids = tuple(_list(wifi.get("ssids"), "wifi.ssids"))
    if bssids and not ssids:
        raise EngagementError("'wifi.bssids' setzt 'wifi.ssids' voraus.")

    try:
        retention = int(str(privacy.get("retention_days") or "30"))
    except ValueError:
        retention = 0
    if not 1 <= retention <= 365:
        raise EngagementError("'privacy.retention_days' muss zwischen 1 und 365 liegen.")

    return Engagement(
        engagement_id=eid,
        customer=_text(e.get("customer"), "customer"),
        contact=_text(e.get("contact"), "contact"),
        reference=_text(auth.get("reference"), "authorization.reference"),
        valid_from=start,
        valid_until=end,
        networks=networks,
        exclude=_networks(e.get("exclude"), "exclude", False),
        ssids=ssids,
        bssids=bssids,
        allow=allow,
        redact=_flag(privacy.get("redact"), "privacy.redact", True),
        retention_days=retention,
        capture_only_scope=_flag(privacy.get("capture_only_scope"), "privacy.capture_only_scope", True),
        sha256=hashlib.sha256(blob).hexdigest(),
    )


def resolve_engagement(value: Optional[str], project_root: Path) -> Optional[Engagement]:
    """Lädt eine Einsatzfreigabe per ID (`config/engagements/<id>.yaml`) oder Dateipfad."""
    raw = str(value or "").strip()
    if not raw:
        return None
    if ID_RE.match(raw) and not raw.lower().endswith((".yaml", ".yml")):
        eng = load_engagement(Path(project_root) / "config" / "engagements" / f"{raw}.yaml")
        if eng.engagement_id != raw:
            raise EngagementError(f"Einsatz-ID in der Datei ({eng.engagement_id}) passt nicht zum Dateinamen ({raw}).")
        return eng
    return load_engagement(Path(raw))


def require_live_engagement(engagement: Optional[Engagement], check: str, duration_sec: int = 0) -> None:
    """Sperre vor jedem Live-Zugriff."""
    if engagement is None:
        if engagement_required():
            raise EngagementError("Live-Läufe sind nur mit Einsatzfreigabe erlaubt (`--engagement <id>`, DLM_ENGAGEMENT_REQUIRED=1).")
        return
    engagement.require(check)
    engagement.require_active(duration_sec)


# ----------------------------------------------------------------------
# Funknetz-Erkennung
# ----------------------------------------------------------------------
def is_wireless(interface: str) -> bool:
    base = Path("/sys/class/net") / interface
    return (base / "wireless").exists() or (base / "phy80211").exists()


def _decode_iw_ssid(raw: str) -> str:
    """`iw` gibt Nicht-ASCII-Bytes als `\\xNN` aus."""
    data = re.sub(rb"\\x([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), raw.encode("utf-8"))
    return data.decode("utf-8", errors="replace")


def current_wifi(interface: str) -> tuple[str, str]:
    """Liefert `(SSID, BSSID)` der aktuellen Verbindung oder leere Werte."""
    if not shutil.which("iw"):
        return "", ""
    try:
        out = subprocess.run(
            ["iw", "dev", interface, "link"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5, check=False
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return "", ""
    m_ssid = re.search(r"^\s*SSID: (.*)$", out, flags=re.MULTILINE)
    m_bssid = re.search(r"Connected to ([0-9a-fA-F:]{17})", out)
    return (_decode_iw_ssid(m_ssid.group(1)) if m_ssid else "", m_bssid.group(1).lower() if m_bssid else "")


# ----------------------------------------------------------------------
# Audit-Log & Löschfrist
# ----------------------------------------------------------------------
def audit_engagement(
    base_dir: Path, engagement: Optional[Engagement], action: str, *, run_id: str = "", status: str = "ok", detail: str = "", strict: bool = False
) -> None:
    """Schreibt nach `data/engagement_audit.jsonl`. `strict` blockiert, wenn kein Nachweis möglich ist."""
    entry = {
        "ts": local_now_iso(),
        "action": action,
        "engagement_id": engagement.engagement_id if engagement else "",
        "file_sha256": engagement.sha256 if engagement else "",
        "run_id": run_id,
        "status": status,
        "detail": detail[:240],
    }
    path = Path(base_dir) / "data" / "engagement_audit.jsonl"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        if strict:
            raise EngagementError(f"Audit-Log {path} nicht beschreibbar, Lauf ohne Nachweis wird nicht gestartet: {exc}") from None


def find_expired_runs(runs_dir: Path, reports_dir: Path, now: Optional[datetime] = None) -> list[dict[str, Any]]:
    """Findet nur Läufe mit Einsatz-Kennzeichnung, deren Löschfrist abgelaufen ist."""
    now = now or local_now()
    found: list[dict[str, Any]] = []
    if not Path(runs_dir).is_dir():
        return found
    for run_dir in sorted(Path(runs_dir).iterdir()):
        marker = run_dir / MARKER_NAME
        if run_dir.is_symlink() or not run_dir.is_dir() or not marker.is_file():
            continue
        try:
            data = json.loads(marker.read_text(encoding="utf-8"))
            due = datetime.fromisoformat(str(data["delete_after"]))
            run_id = str(data["run_id"])
            expired = due <= now
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if not expired or not _RUN_ID_RE.match(run_id):
            continue
        reports = [p for p in sorted(Path(reports_dir).glob(f"report_{run_id}*")) if p.is_file() and re.match(rf"^report_{run_id}[._]", p.name)]
        found.append({"engagement_id": str(data.get("engagement_id", "")), "run_id": run_id, "run_dir": run_dir, "reports": reports, "delete_after": due})
    return found


def purge_runs(items: list[dict[str, Any]]) -> list[str]:
    """Löscht die übergebenen Läufe samt Berichten und liefert Fehlermeldungen."""
    errors: list[str] = []
    for item in items:
        try:
            for report in item["reports"]:
                report.unlink()
            shutil.rmtree(item["run_dir"])
        except OSError as exc:
            errors.append(f"{item['run_dir'].name}: {exc}")
    return errors
