"""Sichere Verwaltung, Maskierung, Validierung & atomares Speichern von `config/target.yaml`."""

from __future__ import annotations

import copy
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Optional

import yaml

SECRET_MASK = "••••••••"
VALID_MODES = ("wifi-open", "wifi-psk", "iface", "wifi-monitor", "pcap-offline")
VALID_PROFILES = ("passive", "recon", "ctf-active")
VALID_BACKENDS = ("tshark", "tcpdump")
PLACEHOLDER_BSSIDS = {"", "00:00:00:00:00:00", "aa:bb:cc:dd:ee:ff", "<deine-test-bssid>"}
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.IGNORECASE)


def _is_valid_mac(value: str) -> bool:
    return bool(_MAC_RE.match((value or "").strip()))


def _is_placeholder(value: str) -> bool:
    low = (value or "").strip().lower()
    return (not low) or low in PLACEHOLDER_BSSIDS or low.startswith("<") or "placeholder" in low


def _is_masked_value(value: Any) -> bool:
    s = str(value or "").strip()
    return s == SECRET_MASK or (len(s) >= 4 and set(s) <= {"•", "*"})


def _load_yaml_dict(path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("Konfigurationsdatei enthält kein gültiges YAML-Mapping.")
    return raw


def _mask_secrets(cfg: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    masked = copy.deepcopy(cfg)
    target = masked.get("target")
    has_psk = False
    if isinstance(target, dict):
        raw_psk = str(target.get("wifi_psk") or "")
        if raw_psk.strip():
            has_psk = True
            target["wifi_psk"] = SECRET_MASK
        else:
            target["wifi_psk"] = ""
    return masked, has_psk


def _dump_yaml(cfg: dict[str, Any]) -> str:
    return yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False, default_flow_style=False)


def _deep_merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, val in patch.items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], val)
        else:
            out[key] = copy.deepcopy(val)
    return out


def _backup_path(config_path: Path) -> Path:
    return config_path.with_name(f"{config_path.name}.bak")


def _is_writable(config_path: Path) -> bool:
    parent = config_path.parent
    if not parent.is_dir():
        return False
    # Prüfe sowohl Verzeichnis-Rechte (für atomares Rename & .bak) als auch Datei-Rechte
    return os.access(parent, os.W_OK) and (not config_path.exists() or os.access(config_path, os.W_OK))


def validate_target_config_dict(cfg: dict[str, Any]) -> dict[str, Any]:
    """Prüft `target.yaml`-Struktur ohne Schreibzugriff. Gibt `{valid, errors, warnings}` zurück."""
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(cfg, dict):
        return {"valid": False, "errors": ["YAML-Wurzel muss ein Mapping (Key/Value) sein."], "warnings": []}

    target = cfg.get("target") if isinstance(cfg.get("target"), dict) else {}
    capture = cfg.get("capture") if isinstance(cfg.get("capture"), dict) else {}
    probe = cfg.get("probe") if isinstance(cfg.get("probe"), dict) else {}
    port_scan = probe.get("port_scan") if isinstance(probe.get("port_scan"), dict) else {}

    mode = str(target.get("mode", "wifi-open")).strip().lower()
    if mode not in VALID_MODES:
        errors.append(f"Ungültiger Modus '{mode}'. Erlaubt: {', '.join(VALID_MODES)}.")

    profile = str(target.get("profile", "recon")).strip().lower()
    if profile not in VALID_PROFILES:
        errors.append(f"Ungültiges Profil '{profile}'. Erlaubt: {', '.join(VALID_PROFILES)}.")

    interface = str(target.get("interface", "")).strip()
    if mode != "pcap-offline" and not interface:
        errors.append("'target.interface' darf für Live-Modi nicht leer sein.")
    elif interface and not re.match(r"^[a-zA-Z0-9_.\-:]{1,32}$", interface):
        errors.append(f"Ungültiger Interface-Name: '{interface}'.")

    ssid = str(target.get("target_ssid", "")).strip()
    bssid = str(target.get("target_bssid", "")).strip().lower()
    psk = str(target.get("wifi_psk", "")).strip()

    if mode in ("wifi-open", "wifi-psk"):
        if not ssid:
            errors.append("'target.target_ssid' darf im WLAN-Modus nicht leer sein.")
        elif ssid.startswith("<"):
            warnings.append("'target.target_ssid' steht noch auf einem Platzhalterwert (Scope-Lock vor Echtlauf anpassen).")
        if _is_placeholder(bssid):
            warnings.append("'target.target_bssid' ist nicht gesetzt oder ein Platzhalterwert.")
    if bssid and not _is_valid_mac(bssid) and not _is_placeholder(bssid):
        errors.append(f"'target.target_bssid' ist keine gültige MAC-Adresse: '{bssid}'.")
    if mode == "wifi-psk" and not psk:
        warnings.append("Modus 'wifi-psk' ohne gespeicherten PSK (kann alternativ über Env DLM_WIFI_PSK gesetzt werden).")

    if "duration_sec" in capture:
        try:
            dur = int(capture["duration_sec"])
            if dur < 1 or dur > 14400:
                errors.append("'capture.duration_sec' muss zwischen 1 und 14400 Sekunden liegen.")
        except (TypeError, ValueError):
            errors.append("'capture.duration_sec' muss eine ganze Zahl sein.")

    if "backend" in capture:
        backend = str(capture["backend"]).strip().lower()
        if backend not in VALID_BACKENDS:
            errors.append(f"'capture.backend' muss einer von {', '.join(VALID_BACKENDS)} sein.")

    if "max_packets" in capture:
        try:
            mp = int(capture["max_packets"])
            if mp < 0:
                errors.append("'capture.max_packets' darf nicht negativ sein.")
        except (TypeError, ValueError):
            errors.append("'capture.max_packets' muss eine ganze Zahl sein.")

    if "ports" in port_scan:
        raw_ports = port_scan["ports"]
        if not isinstance(raw_ports, list):
            errors.append("'probe.port_scan.ports' muss eine Liste von Portnummern sein.")
        else:
            for item in raw_ports:
                try:
                    pnum = int(item)
                    if pnum < 1 or pnum > 65535:
                        errors.append(f"Port außerhalb 1..65535: {pnum}.")
                        break
                except (TypeError, ValueError):
                    errors.append(f"Ungültige Portnummer: {item!r}.")
                    break

    return {"valid": len(errors) == 0, "errors": errors, "warnings": warnings}


def parse_config_input(
    *,
    existing_cfg: dict[str, Any],
    data: Optional[dict[str, Any]] = None,
    yaml_text: Optional[str] = None,
    clear_wifi_psk: bool = False,
) -> dict[str, Any]:
    """Löst Formular- oder YAML-Eingabe auf und bewahrt maskierte Secrets sicher."""
    if yaml_text is not None:
        parsed = yaml.safe_load(yaml_text)
        if not isinstance(parsed, dict):
            raise ValueError("YAML-Eingabe muss ein gültiges Key/Value-Mapping sein.")
        candidate = copy.deepcopy(parsed)
    elif data is not None:
        if not isinstance(data, dict):
            raise ValueError("Ungültiges Konfigurations-Objekt.")
        candidate = _deep_merge(existing_cfg, data)
    else:
        raise ValueError("Entweder 'data' oder 'yaml_text' muss übergeben werden.")

    # Secret-Erhaltung: maskierte oder leere Eingabe im Formular erhält den bestehenden PSK
    existing_psk = str(((existing_cfg.get("target") or {}) if isinstance(existing_cfg.get("target"), dict) else {}).get("wifi_psk") or "")
    target = candidate.setdefault("target", {})
    if isinstance(target, dict):
        if clear_wifi_psk:
            target["wifi_psk"] = ""
        else:
            incoming_psk = target.get("wifi_psk")
            if _is_masked_value(incoming_psk) or (yaml_text is None and (incoming_psk is None or str(incoming_psk) == "")):
                target["wifi_psk"] = existing_psk
            else:
                target["wifi_psk"] = str(incoming_psk or "")

        if "target_bssid" in target and target["target_bssid"] is not None:
            bssid = str(target["target_bssid"]).strip()
            target["target_bssid"] = bssid.lower() if _is_valid_mac(bssid) else bssid

    return candidate


def read_target_config(config_path: Path, example_path: Optional[Path] = None) -> dict[str, Any]:
    """Liest `target.yaml` (maskiert, ohne Secrets im Klartext zurückzugeben)."""
    exists = config_path.is_file()
    source_path = config_path if exists else (example_path if (example_path and example_path.is_file()) else None)
    if source_path is None:
        raw: dict[str, Any] = {
            "target": {"mode": "wifi-open", "profile": "recon", "interface": "wlan0", "target_ssid": "", "target_bssid": "", "wifi_psk": ""},
            "capture": {"duration_sec": 120, "backend": "tshark", "max_packets": 0, "bpf_filter": ""},
        }
    else:
        raw = _load_yaml_dict(source_path)

    masked, has_psk = _mask_secrets(raw)
    val = validate_target_config_dict(raw)
    bak = _backup_path(config_path)
    return {
        "exists": exists,
        "from_example": (not exists and source_path is not None),
        "writable": _is_writable(config_path),
        "path": "config/target.yaml",
        "has_wifi_psk": has_psk,
        "backup_exists": bak.is_file(),
        "mtime": int(config_path.stat().st_mtime) if exists else None,
        "data": masked,
        "yaml_text": _dump_yaml(masked),
        "validation": val,
    }


def save_target_config(
    config_path: Path,
    *,
    example_path: Optional[Path] = None,
    data: Optional[dict[str, Any]] = None,
    yaml_text: Optional[str] = None,
    clear_wifi_psk: bool = False,
) -> dict[str, Any]:
    """Validiert, sichert `.bak` und schreibt `target.yaml` atomar."""
    if not _is_writable(config_path):
        raise PermissionError(
            "Konfigurationsverzeichnis ist schreibgeschützt (read-only Mount). "
            "Für Bearbeitung im Browser './config:/app/config:rw' in docker-compose.override.yml setzen."
        )

    existing_cfg: dict[str, Any] = {}
    if config_path.is_file():
        existing_cfg = _load_yaml_dict(config_path)
    elif example_path and example_path.is_file():
        existing_cfg = _load_yaml_dict(example_path)

    candidate = parse_config_input(
        existing_cfg=existing_cfg,
        data=data,
        yaml_text=yaml_text,
        clear_wifi_psk=clear_wifi_psk,
    )
    validation = validate_target_config_dict(candidate)
    if not validation["valid"]:
        raise ValueError(" | ".join(validation["errors"]))

    rendered = _dump_yaml(candidate)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    if config_path.is_file():
        bak = _backup_path(config_path)
        shutil.copy2(config_path, bak)
        try:
            os.chmod(bak, 0o664)
        except OSError:
            pass

    fd, tmp_name = tempfile.mkstemp(prefix=".target.yaml.", suffix=".tmp", dir=str(config_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_name, 0o664)
        except OSError:
            pass
        os.replace(tmp_name, config_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    out = read_target_config(config_path, example_path=example_path)
    out["validation"] = validation
    return out


def restore_target_config_backup(config_path: Path, example_path: Optional[Path] = None) -> dict[str, Any]:
    """Stellt `config/target.yaml.bak` wieder her (atomar)."""
    if not _is_writable(config_path):
        raise PermissionError("Konfigurationsverzeichnis ist schreibgeschützt (read-only Mount).")
    bak = _backup_path(config_path)
    if not bak.is_file():
        raise FileNotFoundError("Kein Backup (`config/target.yaml.bak`) vorhanden.")
    bak_cfg = _load_yaml_dict(bak)
    validation = validate_target_config_dict(bak_cfg)
    if not validation["valid"]:
        raise ValueError("Backup ist ungültig: " + " | ".join(validation["errors"]))
    tmp_path = config_path.with_name(f".{config_path.name}.restore.tmp")
    shutil.copy2(bak, tmp_path)
    try:
        os.chmod(tmp_path, 0o664)
    except OSError:
        pass
    os.replace(tmp_path, config_path)
    return read_target_config(config_path, example_path=example_path)
