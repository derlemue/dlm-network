#!/usr/bin/env python3
"""Pre-Release- & GitHub-Hygiene-Scanner (`scripts/check_release_hygiene.py`) für `dlm-network`.

Prüft ein Verzeichnis (Standard: Projektroot Allowlist oder Staging-Ordner via `--root`) auf:
- Verbotene Scan-/Laufzeit-/Report-Ordner (`data/runs`, `reports`, `logs`, `exports`, `hardware_sensors`)
- Verbotene Dateiendungen (`.pcap`, `.pcapng`, `.cap`, `.db`, `.keylog`, `.sub`, `.nfc`, `.rfid`, `.log`, `.lease`)
- Lokale Benutzer-/Host-Pfade (z. B. `/home/<user>`)
- Private Keys / Tokens / API-Credentials
- Dynamisch aus `config/target.yaml` geladene reale SSIDs/BSSIDs/PSKs (ohne diese im Scanner zu hardcoden!)
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

FORBIDDEN_DIR_PARTS = {
    "data",
    "runs",
    "reports",
    "logs",
    "exports",
    "hardware_sensors",
    "suite_suricata",
    "suite_zeek",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
}
FORBIDDEN_SUFFIXES = {
    ".pcap",
    ".pcapng",
    ".cap",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".keylog",
    ".sub",
    ".nfc",
    ".rfid",
    ".log",
    ".lease",
    ".wav",
}
FORBIDDEN_FILENAMES = {
    "target.yaml",
    "target.yaml.bak",
    "suite.yaml",
    ".ui_token",
    ".env",
    "summary.json",
    "auto_diff.json",
    "wifi_scan_inventory.json",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub Token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack Token", re.compile(r"\bxox[bp]-[A-Za-z0-9\-]{20,}\b")),
]


def _load_local_target_tokens(cfg_path: Path) -> list[tuple[str, str]]:
    """Liest reale Werte aus lokaler `config/target.yaml`, um versehentliche Leaks zu erkennen."""
    tokens: list[tuple[str, str]] = []
    if not cfg_path.is_file():
        return tokens
    try:
        import yaml

        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        t = raw.get("target") or {}
        for key in ("target_ssid", "target_bssid", "wifi_psk"):
            val = str(t.get(key) or "").strip()
            if val and not val.startswith("<") and val.lower() not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                tokens.append((f"target.{key}", val))
    except Exception:  # noqa: BLE001
        pass
    return tokens


def scan_tree(root: Path, local_cfg: Path | None = None, check_home_paths: bool = True) -> list[str]:
    issues: list[str] = []
    dyn_tokens = _load_local_target_tokens(local_cfg) if local_cfg else []
    home_rx = re.compile(r"/home/[a-zA-Z0-9._\-]+")

    for fp in sorted(root.rglob("*")):
        if not fp.is_file():
            continue
        rel = fp.relative_to(root)
        rel_str = str(rel)
        # Skip Git's own repository metadata when scanning a live checkout (CI / local clone)
        if ".git" in rel.parts[:-1]:
            continue
        # Erlaube nur Konfig-Vorlage unter config/
        if set(rel.parts[:-1]) & FORBIDDEN_DIR_PARTS:
            issues.append(f"[FORBIDDEN_DIR] {rel_str}")
            continue
        if fp.name in FORBIDDEN_FILENAMES:
            issues.append(f"[FORBIDDEN_FILE] {rel_str}")
            continue
        if fp.suffix.lower() in FORBIDDEN_SUFFIXES:
            issues.append(f"[FORBIDDEN_EXT] {rel_str}")
            continue
        if fp.name.startswith("report_") and fp.suffix.lower() in (".pdf", ".html", ".md"):
            issues.append(f"[REPORT_ARTIFACT] {rel_str}")
            continue
        # Nur Textdateien bis 2 MB inhaltlich scannen
        if fp.stat().st_size > 2 * 1024 * 1024 or fp.suffix.lower() in (".pdf", ".png", ".jpg", ".gz", ".tar", ".zip"):
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for label, rx in SECRET_PATTERNS:
            if rx.search(text):
                issues.append(f"[SECRET:{label}] {rel_str}")
        low = text.lower()
        for tlabel, tval in dyn_tokens:
            if len(tval) >= 4 and tval.lower() in low:
                issues.append(f"[LOCAL_TARGET_LEAK:{tlabel}] {rel_str}")
        if check_home_paths and fp.name != "check_release_hygiene.py":
            # Nur echte lokale User-Home-Pfade melden (nicht Beispielpfade wie /home/user)
            for m in home_rx.finditer(text):
                found = m.group(0)
                if found not in ("/home/user", "/home/alice", "/home/example"):
                    issues.append(f"[LOCAL_HOME_PATH:{found}] {rel_str}")
                    break
    return issues


def main() -> int:
    parser = argparse.ArgumentParser(description="Prüft Release-/Staging-Ordner auf persönliche/Scan-Daten & Secrets.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="Zu prüfendes Verzeichnis")
    parser.add_argument(
        "--local-config",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "config" / "target.yaml",
        help="Lokale target.yaml zum dynamischen Abgleich",
    )
    parser.add_argument("--allow-home-paths", action="store_true", help="Erlaubt lokale /home/...-Pfade in Arbeits-Repo")
    args = parser.parse_args()

    issues = scan_tree(args.root, local_cfg=args.local_config, check_home_paths=not args.allow_home_paths)
    if issues:
        print(f"HYGIENE CHECK FAILED ({len(issues)} Befund(e)):")
        for item in issues[:50]:
            print(f"  - {item}")
        return 1
    print(f"HYGIENE CHECK PASSED: Keine Secrets, Scan-Artefakte oder privaten Daten in {args.root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
