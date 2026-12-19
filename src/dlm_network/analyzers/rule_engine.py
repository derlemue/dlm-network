"""Deklarative YAML-Detection-Rules-Engine (`config/rules.yaml`) für dlm-network v6.

Wertet benutzerdefinierte Sigma-ähnliche PCAP-Regeln (Display-Filter + Feld + Regex /
Mindestlänge / Shannon-Entropie) ohne Python-Änderungen direkt gegen jedes PCAP aus.
"""

from __future__ import annotations

import logging
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer

logger = logging.getLogger("dlm_network.analyzers.rule_engine")

DEFAULT_RULES_PATH = Path(__file__).resolve().parents[3] / "config" / "rules.yaml"


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def load_detection_rules(rules_path: Path) -> list[dict[str, Any]]:
    if not rules_path.is_file():
        return []
    raw = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("rules"), list):
        return [r for r in raw["rules"] if isinstance(r, dict) and r.get("id") and r.get("display_filter")]
    return []


class YAMLRuleEngineAnalyzer(BaseAnalyzer):
    name = "rule_engine"
    title = "Deklarative YAML-Detection-Rules (config/rules.yaml)"
    description = "Prüft benutzerdefinierte PCAP-Signaturregeln (Filter, Feld, Regex, Länge, Entropie)"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        rules_path = ctx.rules_file if (ctx.rules_file and ctx.rules_file.is_file()) else DEFAULT_RULES_PATH
        rules = load_detection_rules(rules_path)
        if not rules:
            return {"rules_loaded": 0, "alert_count": 0, "alerts": [], "rules_file": str(rules_path)}

        alerts: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()

        for rule in rules:
            rid = str(rule["id"])
            title = str(rule.get("title", rid))
            severity = str(rule.get("severity", "INFO")).upper()
            dfilter = str(rule["display_filter"])
            field = str(rule.get("field", "frame.number"))
            rx_pat = rule.get("regex")
            min_len = int(rule.get("min_length", 0))
            min_ent = float(rule.get("min_entropy", 0.0))

            compiled_rx = None
            if rx_pat:
                try:
                    compiled_rx = re.compile(str(rx_pat))
                except re.error:
                    continue

            rows = ctx.run_tshark_fields(dfilter, ["frame.number", "ip.src", "ip.dst", field])
            for frame, src, dst, val in rows:
                if not val:
                    continue
                if min_len > 0 and len(val) < min_len:
                    continue
                if min_ent > 0.0 and _shannon_entropy(val) < min_ent:
                    continue
                if compiled_rx is not None and not compiled_rx.search(val):
                    continue
                sig = (rid, src, val[:80])
                if sig in seen:
                    continue
                seen.add(sig)
                alerts.append(
                    {
                        "rule_id": rid,
                        "title": title,
                        "severity": severity,
                        "frame": frame,
                        "src_ip": src,
                        "dst_ip": dst,
                        "matched_value": val[:160],
                        "wireshark_filter": f"frame.number == {frame}" if frame else dfilter,
                    }
                )
                if len(alerts) >= 150:
                    break

        return {
            "rules_loaded": len(rules),
            "rules_file": str(rules_path),
            "alert_count": len(alerts),
            "alerts": alerts,
        }
