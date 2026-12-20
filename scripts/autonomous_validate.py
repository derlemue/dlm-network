#!/usr/bin/env python3
"""Vollautonome, KI-freie Doppel-Lauf-Validierung für `dlm-network v13.3.7-rc1`.

Führt zwei unabhängige Live-Durchläufe (Standard: 2 × 480 s Capture ≈ ~20 Min gesamt)
komplett ohne KI-Unterstützung aus, validiert beide Läufe einzeln (Artefakte, SHA-256-Manifest,
Schema-Integrität) und vergleicht sie gegeneinander (Jaccard-Überlappung für APs/BLE/Hosts/Ports,
WIDS-Baseline-Check Run 2 gegen Run 1, Stabilitäts-Score).

Ausgabe: `reports/validation_<ts>.{json,md}`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def _resolve_cli_cmd() -> list[str]:
    candidates = [
        Path.home() / ".local" / "bin" / "dlm-network",
        REPO_ROOT.parent / ".local" / "bin" / "dlm-network",
    ]
    for c in candidates:
        if c.is_file():
            return [str(c)]
    return [sys.executable, "-m", "dlm_network.main"]


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return round(len(a & b) / len(a | b), 4)


def _extract_sets(summary: dict[str, Any]) -> dict[str, set[str]]:
    pc = summary.get("passive_capture") or {}
    mr = ((pc.get("hardware_sensors") or {}).get("esp32_marauder")) or {}
    aps = {
        str(a.get("bssid") or "").lower()
        for a in (mr.get("access_points") or [])
        if isinstance(a, dict) and a.get("bssid")
    }
    ble = {
        str(b.get("mac") or b.get("name") or "").lower()
        for b in (mr.get("ble_devices") or [])
        if isinstance(b, dict) and (b.get("mac") not in (None, "", "–") or b.get("name"))
    }
    hosts = {
        str(h.get("ip") or "")
        for h in (summary.get("correlated_assets") or [])
        if isinstance(h, dict) and h.get("ip")
    }
    ports = {
        f"{h.get('ip')}:{op.get('port')}"
        for h in ((summary.get("metadata_probe") or {}).get("port_scan") or {}).get("hosts") or []
        for op in (h.get("open_ports") or [])
    }
    return {"aps": aps, "ble": ble, "hosts": hosts, "ports": ports}


def verify_run_artifacts(run_dir: Path) -> dict[str, Any]:
    """Prüft Artefakt-Vollständigkeit und Stichproben-/Voll-Integrität des SHA-256-Manifests."""
    summary_path = run_dir / "summary.json"
    manifest_path = run_dir / "exports" / "forensic_manifest_sha256.json"
    errors: list[str] = []
    if not summary_path.is_file():
        errors.append("summary.json fehlt")
        return {"ok": False, "errors": errors, "manifest_verified": 0, "manifest_failed": 0}
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    for key in ("markdown_report", "html_report", "interactive_html_report", "pdf_report"):
        p = Path(str((summary.get("raw_references") or {}).get(key) or ""))
        if not p.is_file():
            errors.append(f"{key} fehlt: {p}")

    verified = 0
    failed = 0
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")).get("files", {})
        for rel, meta in manifest.items():
            fp = run_dir / rel
            if not fp.is_file():
                failed += 1
                errors.append(f"Manifest-Datei fehlt: {rel}")
                continue
            h = hashlib.sha256()
            with fp.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            if h.hexdigest() == meta.get("sha256"):
                verified += 1
            else:
                failed += 1
                errors.append(f"SHA-256 Abweichung: {rel}")
    else:
        errors.append("forensic_manifest_sha256.json fehlt")

    return {
        "ok": len(errors) == 0,
        "errors": errors[:20],
        "manifest_verified": verified,
        "manifest_failed": failed,
        "summary": summary,
    }


def compare_runs(sum1: dict[str, Any], sum2: dict[str, Any]) -> dict[str, Any]:
    """Berechnet Konsistenz- & Stabilitätsmetriken zwischen zwei unabhängigen Läufen."""
    s1 = _extract_sets(sum1)
    s2 = _extract_sets(sum2)
    j_aps = _jaccard(s1["aps"], s2["aps"])
    j_ble = _jaccard(s1["ble"], s2["ble"])
    j_hosts = _jaccard(s1["hosts"], s2["hosts"])
    j_ports = _jaccard(s1["ports"], s2["ports"])
    stability = round(((j_aps * 0.35) + (j_hosts * 0.35) + (j_ble * 0.15) + (j_ports * 0.15)) * 100, 1)

    wids2 = sum2.get("wids_mitm_detection") or {}
    return {
        "run1_id": (sum1.get("metadata") or {}).get("run_id"),
        "run2_id": (sum2.get("metadata") or {}).get("run_id"),
        "counts": {
            "run1": {k: len(v) for k, v in s1.items()},
            "run2": {k: len(v) for k, v in s2.items()},
            "shared": {k: len(s1[k] & s2[k]) for k in s1},
        },
        "jaccard": {"aps": j_aps, "ble": j_ble, "hosts": j_hosts, "ports": j_ports},
        "stability_score_pct": stability,
        "wids_baseline_check": {
            "baseline_used": bool(wids2.get("baseline_used")),
            "observed_ap_count": int(wids2.get("observed_ap_count") or 0),
            "baseline_ap_count": int(wids2.get("baseline_ap_count") or 0),
            "total_alerts": int(wids2.get("total_alerts") or 0),
            "highest_severity": str(wids2.get("highest_severity") or "INFO"),
        },
        "risk": {
            "run1": (sum1.get("recon_advisor") or {}).get("risk_level"),
            "run2": (sum2.get("recon_advisor") or {}).get("risk_level"),
        },
        "packets": {
            "run1": ((sum1.get("passive_capture") or {}).get("stats") or {}).get("total_packets", 0),
            "run2": ((sum2.get("passive_capture") or {}).get("stats") or {}).get("total_packets", 0),
        },
    }


def _newest_auto_run(before: set[str]) -> Path | None:
    runs_dir = REPO_ROOT / "data" / "runs"
    if not runs_dir.is_dir():
        return None
    candidates = sorted(
        (p for p in runs_dir.iterdir() if p.is_dir() and p.name.startswith("auto_") and p.name not in before),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return candidates[0] if candidates else None


def _run_once(iface: str, duration: int, port_profile: str, keep_link: bool, baseline: Path | None) -> Path:
    runs_dir = REPO_ROOT / "data" / "runs"
    before = {p.name for p in runs_dir.iterdir() if p.is_dir()} if runs_dir.is_dir() else set()
    cmd = [*_resolve_cli_cmd(), "auto", iface, "-d", str(duration), "--port-profile", port_profile]
    if keep_link:
        cmd.append("--keep-link")
    if baseline is not None:
        cmd.extend(["--baseline", str(baseline)])
    print(f"[autonomous-validate] START: {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, check=False, text=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        raise RuntimeError(f"dlm-network exited with rc={res.returncode}")
    run_dir = _newest_auto_run(before)
    if run_dir is None:
        raise RuntimeError("Kein neuer auto_* Run-Ordner gefunden!")
    return run_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Vollautonome KI-freie Doppel-Lauf-Validierung für dlm-network.")
    parser.add_argument("iface", nargs="?", default="wlan0", help="Live-Interface (Standard: wlan0)")
    parser.add_argument("-d", "--duration", type=int, default=480, help="Capture-Dauer je Lauf in Sek. (Standard: 480)")
    parser.add_argument("--port-profile", default="standard", choices=("fast", "standard", "deep", "peak", "full"))
    parser.add_argument("--no-keep-link", action="store_true", help="Deaktiviert --keep-link")
    args = parser.parse_args()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    t0 = time.monotonic()

    run1_dir = _run_once(args.iface, args.duration, args.port_profile, not args.no_keep_link, baseline=None)
    v1 = verify_run_artifacts(run1_dir)
    if not v1["ok"]:
        print(f"[autonomous-validate] Run 1 Validierungsfehler: {v1['errors']}", file=sys.stderr)
        return 1

    run2_dir = _run_once(args.iface, args.duration, args.port_profile, not args.no_keep_link, baseline=run1_dir)
    v2 = verify_run_artifacts(run2_dir)
    if not v2["ok"]:
        print(f"[autonomous-validate] Run 2 Validierungsfehler: {v2['errors']}", file=sys.stderr)
        return 1

    cmp_data = compare_runs(v1["summary"], v2["summary"])
    elapsed = round(time.monotonic() - t0, 1)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_duration_sec": elapsed,
        "parameters": {
            "iface": args.iface,
            "duration_per_run_sec": args.duration,
            "port_profile": args.port_profile,
            "keep_link": not args.no_keep_link,
        },
        "run1": {
            "dir": str(run1_dir),
            "ok": v1["ok"],
            "manifest_verified": v1["manifest_verified"],
            "manifest_failed": v1["manifest_failed"],
        },
        "run2": {
            "dir": str(run2_dir),
            "ok": v2["ok"],
            "manifest_verified": v2["manifest_verified"],
            "manifest_failed": v2["manifest_failed"],
        },
        "comparison": cmp_data,
    }

    rep_dir = REPO_ROOT / "reports"
    rep_dir.mkdir(parents=True, exist_ok=True)
    json_out = rep_dir / f"validation_{ts}.json"
    md_out = rep_dir / f"validation_{ts}.md"
    json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    md = [
        f"# Autonome Doppel-Lauf-Validierung — `{ts}`",
        "",
        f"- **Gesamtdauer:** `{elapsed} s` ({elapsed / 60:.1f} Min)",
        f"- **Run 1:** `{run1_dir.name}` · Manifest `{v1['manifest_verified']}` OK / `{v1['manifest_failed']}` Fail",
        f"- **Run 2 (vs. Baseline Run 1):** `{run2_dir.name}` · Manifest `{v2['manifest_verified']}` OK / `{v2['manifest_failed']}` Fail",
        f"- **Stabilitäts-Score:** **`{cmp_data['stability_score_pct']} %`**",
        "",
        "| Metrik | Run 1 | Run 2 | Gemeinsam | Jaccard |",
        "| :--- | ---: | ---: | ---: | ---: |",
        f"| Pakete | {cmp_data['packets']['run1']} | {cmp_data['packets']['run2']} | – | – |",
        f"| APs (BSSIDs) | {cmp_data['counts']['run1']['aps']} | {cmp_data['counts']['run2']['aps']} | {cmp_data['counts']['shared']['aps']} | `{cmp_data['jaccard']['aps']}` |",
        f"| BLE-Geräte | {cmp_data['counts']['run1']['ble']} | {cmp_data['counts']['run2']['ble']} | {cmp_data['counts']['shared']['ble']} | `{cmp_data['jaccard']['ble']}` |",
        f"| Korrelierte Hosts | {cmp_data['counts']['run1']['hosts']} | {cmp_data['counts']['run2']['hosts']} | {cmp_data['counts']['shared']['hosts']} | `{cmp_data['jaccard']['hosts']}` |",
        f"| Offene Ports | {cmp_data['counts']['run1']['ports']} | {cmp_data['counts']['run2']['ports']} | {cmp_data['counts']['shared']['ports']} | `{cmp_data['jaccard']['ports']}` |",
        "",
        "## WIDS-Baseline-Gegenprüfung (Run 2 vs. Run 1)",
        f"- `baseline_used`: `{cmp_data['wids_baseline_check']['baseline_used']}`",
        f"- `observed_ap_count`: `{cmp_data['wids_baseline_check']['observed_ap_count']}` vs. `baseline_ap_count`: `{cmp_data['wids_baseline_check']['baseline_ap_count']}`",
        f"- `total_alerts`: `{cmp_data['wids_baseline_check']['total_alerts']}` (`{cmp_data['wids_baseline_check']['highest_severity']}`)",
        "",
    ]
    md_out.write_text("\n".join(md), encoding="utf-8")
    print(f"[autonomous-validate] DONE: {json_out} | {md_out} | stability={cmp_data['stability_score_pct']}%", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
