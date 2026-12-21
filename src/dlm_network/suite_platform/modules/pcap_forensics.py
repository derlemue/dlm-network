"""Offline-PCAP-Forensik-, Investigation- & Asset-Modul (komplett ohne Hardware)."""

from __future__ import annotations

from typing import Any

from dlm_network.suite_platform.contracts import (
    ActionParam,
    HardwareRequirement,
    ModuleAction,
    SuiteModule,
)
from dlm_network.suite_platform.security import validate_safe_id


class PcapForensicsModule(SuiteModule):
    module_id = "pcap-forensics"
    name = "PCAP Forensics & Investigation"
    category = "forensics"
    description = "25 Offline-CTF-Plugins, automatische Finding-Investigation (`investigate`), Writeups, Diffs und Asset-Suche."
    version = "1.0.0"
    hardware_requirement = HardwareRequirement.NONE
    safety_note = "Rein lokale Offline-Auswertung ohne ausgehenden Netzwerkverkehr."
    tags = ("offline", "pcap", "forensics", "cve-free", "investigation")

    def actions(self) -> list[ModuleAction]:
        return [
            ModuleAction(
                action_id="investigate-run",
                label="Finding-Investigation ausführen",
                description="Validiert alle Advisor-Findings eines bestehenden Laufs (CONFIRMED / LIKELY_FP / REVIEW).",
                safety_tier="read-only",
                params=(
                    ActionParam("run_id", "Run-ID", "string", True, "", "z. B. auto_20261220_181020"),
                ),
            ),
            ModuleAction(
                action_id="generate-writeup",
                label="CTF-Writeup erzeugen",
                description="Erstellt ein strukturiertes Markdown-Writeup-Gerüst aus einem bestehenden Lauf.",
                safety_tier="read-only",
                params=(
                    ActionParam("run_id", "Run-ID", "string", True, "", "z. B. auto_20261220_181020"),
                ),
            ),
            ModuleAction(
                action_id="diff-runs",
                label="Zwei Läufe vergleichen",
                description="Vergleicht APs, Hosts, Ports, DNS/SNIs & WIDS-Baseline zwischen zwei Run-IDs.",
                safety_tier="read-only",
                params=(
                    ActionParam("run_a", "Baseline Run-ID", "string", True, "", "Älterer Lauf"),
                    ActionParam("run_b", "Vergleichs Run-ID", "string", True, "", "Neuerer Lauf"),
                ),
            ),
            ModuleAction(
                action_id="query-assets",
                label="Asset-DB abfragen",
                description="Durchsucht die lokale SQLite-Wissensbasis (`data/dlm_network.db`).",
                safety_tier="read-only",
                params=(
                    ActionParam("filter_type", "Filter-Typ", "select", False, "all", "Auswahl des DB-Filters", choices=("all", "ip", "mac", "port", "sni", "flags")),
                    ActionParam("value", "Filter-Wert", "string", False, "", "z. B. 10.0.0.1, aa:bb:cc:..., 443 oder Hostname"),
                ),
            ),
        ]

    def build_command(self, action_id: str, params: dict[str, Any], cli_bin: list[str]) -> list[str]:
        if action_id == "investigate-run":
            rid = validate_safe_id(str(params.get("run_id") or ""), "Run-ID")
            return [*cli_bin, "investigate", f"data/runs/{rid}", "--no-color"]
        if action_id == "generate-writeup":
            rid = validate_safe_id(str(params.get("run_id") or ""), "Run-ID")
            return [*cli_bin, "writeup", f"data/runs/{rid}", "--no-color"]
        if action_id == "diff-runs":
            ra = validate_safe_id(str(params.get("run_a") or ""), "Baseline Run-ID")
            rb = validate_safe_id(str(params.get("run_b") or ""), "Vergleichs Run-ID")
            return [*cli_bin, "diff", f"data/runs/{ra}", f"data/runs/{rb}", "--no-color"]
        if action_id == "query-assets":
            ftype = str(params.get("filter_type") or "all").strip().lower()
            val = str(params.get("value") or "").strip()[:80]
            cmd = [*cli_bin, "query"]
            if ftype == "flags":
                cmd.append("--flags")
            elif ftype in ("ip", "mac", "port", "sni") and val:
                if ftype == "port":
                    if not val.isdigit():
                        raise ValueError("Port-Filter muss eine Ganzzahl sein")
                    cmd.extend(["--port", val])
                else:
                    if not all(c.isalnum() or c in ".:-_*" for c in val):
                        raise ValueError("Filter-Wert enthält unzulässige Zeichen")
                    cmd.extend([f"--{ftype}", val])
            cmd.append("--no-color")
            return cmd
        raise ValueError(f"Unbekannte Aktion: {action_id}")
