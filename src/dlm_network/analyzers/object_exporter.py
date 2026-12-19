"""CTF-Analyzer-Plugin: Automatischer Export übertragener Dateien aus PCAPs via tshark.

Exportiert HTTP-, SMB-, TFTP- und IMF-Objekte in `<run_dir>/exported_objects/<proto>/`,
berechnet SHA-256-Hashes und ermittelt den Dateityp über `file`.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_file_type(path: Path) -> str:
    if not shutil.which("file"):
        return "unbekannt"
    try:
        proc = subprocess.run(
            ["file", "-b", str(path)],
            capture_output=True,
            text=True, encoding="utf-8", errors="replace",
            timeout=5,
            check=False,
        )
        return proc.stdout.strip()[:120] if proc.returncode == 0 else "unbekannt"
    except Exception:  # noqa: BLE001
        return "unbekannt"


class ObjectExporterAnalyzer(BaseAnalyzer):
    name = "object_exporter"
    title = "Exportierte Datei-Objekte (HTTP / SMB / TFTP / IMF)"
    description = "Extrahiert übertragene Dateien aus dem PCAP inkl. SHA-256 und Magic-Dateityp"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        if not ctx.export_objects or ctx.run_dir is None:
            return {"enabled": False, "count": 0, "export_dir": None, "objects": []}

        export_root = ctx.run_dir / "exported_objects"
        exported: list[dict[str, Any]] = []

        for proto in ("http", "smb", "tftp", "imf"):
            proto_dir = export_root / proto
            proto_dir.mkdir(parents=True, exist_ok=True)
            cmd = ctx.tshark_base_cmd() + ["-q", "--export-objects", f"{proto},{proto_dir}"]
            try:
                subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True, encoding="utf-8", errors="replace",
                    timeout=ctx.timeout_sec,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                continue

            files = sorted(p for p in proto_dir.iterdir() if p.is_file())
            if not files:
                try:
                    proto_dir.rmdir()
                except OSError:
                    pass
                continue

            for fpath in files:
                exported.append(
                    {
                        "protocol": proto,
                        "filename": fpath.name,
                        "path": str(fpath),
                        "size_bytes": fpath.stat().st_size,
                        "sha256": _sha256_file(fpath),
                        "file_type": _detect_file_type(fpath),
                    }
                )

        if not exported and export_root.exists():
            try:
                export_root.rmdir()
            except OSError:
                pass

        return {
            "enabled": True,
            "count": len(exported),
            "export_dir": str(export_root) if exported else None,
            "objects": exported[:200],
        }
