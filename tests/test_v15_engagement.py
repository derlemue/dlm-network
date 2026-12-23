"""Tests für die Einsatzfreigabe (Baustein 1): Laden, Validierung, Scope-Durchsetzung & Aufbewahrung."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from dlm_network.engagement import (
    EngagementError,
    audit_engagement,
    find_expired_runs,
    load_engagement,
    purge_runs,
    resolve_engagement,
)
from dlm_network.utils import local_now

_TEMPLATE = """
engagement:
  id: "{id}"
  customer: "Beispiel GmbH"
  contact: "Max <sec@beispiel.example>"
  authorization:
    reference: "Auftrag v1, 2026-01-05"
  valid_from: "{frm}"
  valid_until: "{unt}"
  networks:
    - "10.20.0.0/16"
  exclude:
    - "10.20.9.0/24"
  wifi:
    ssids: ["Corp-Lab"]
    bssids: ["aa:bb:cc:dd:ee:ff"]
  allow:
    - passive_capture
    - wifi_scan
    - port_scan
    - service_audit
  privacy:
    redact: true
    retention_days: 7
    capture_only_scope: true
"""


_FROM = (local_now() - timedelta(days=1)).strftime("%Y-%m-%d")
_UNTIL = (local_now() + timedelta(days=180)).strftime("%Y-%m-%d")


def VALID_TEXT(name: str = "kunde-01", frm: str = _FROM, unt: str = _UNTIL) -> str:
    return _TEMPLATE.format(id=name, frm=frm, unt=unt)


# Rückwärtskompatibler Name für bestehende Tests
VALID = _TEMPLATE.replace("{id}", "kunde-01").replace("{frm}", _FROM).replace("{unt}", _UNTIL)


def _write(tmp_path: Path, text: str, name: str = "kunde-01") -> Path:
    path = tmp_path / f"{name}.yaml"
    out = text.format(id=name) if "{id}" in text else text
    path.write_text(out, encoding="utf-8")
    return path


def test_load_valid_engagement(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    assert eng.engagement_id == "kunde-01"
    assert eng.customer == "Beispiel GmbH"
    assert eng.retention_days == 7
    assert eng.redact is True
    assert "port_scan" in eng.allow
    assert len(eng.sha256) == 64


def test_scope_networks_and_exclusions(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    assert eng.permits_ip("10.20.5.5") is True
    assert eng.permits_ip("10.20.9.10") is False  # ausgeschlossen
    assert eng.permits_ip("10.21.0.1") is False  # außerhalb
    assert eng.permits_ip("8.8.8.8") is False
    assert eng.permits_ip("not-an-ip") is False
    assert eng.covers_network("10.20.5.0/24") is True
    assert eng.covers_network("10.20.9.0/24") is False
    assert eng.covers_network("10.0.0.0/8") is False


def test_exclusion_takes_precedence_over_ipv4_mapped(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    assert eng.permits_ip("::ffff:10.20.5.5") is True
    assert eng.permits_ip("::ffff:10.20.9.5") is False


def test_wifi_scope(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    assert eng.permits_wifi("Corp-Lab", "aa:bb:cc:dd:ee:ff") is True
    assert eng.permits_wifi("Corp-Lab", "11:22:33:44:55:66") is False
    assert eng.permits_wifi("Gast-WLAN", "aa:bb:cc:dd:ee:ff") is False


def test_allow_gating(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    eng.require("port_scan")  # erlaubt -> keine Ausnahme
    with pytest.raises(EngagementError):
        eng.require("dns")  # nicht in allow
    assert eng.allows("hardware_sensors") is False


def test_capture_bpf_filter_restricts_to_networks(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    bpf = eng.bpf_filter("tcp")
    assert "net 10.20.0.0/16" in bpf
    assert "not (net 10.20.9.0/24)" in bpf
    assert bpf.startswith("(tcp) and")


def test_verify_address_and_active_window(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    eng.verify_address("10.20.5.5")
    with pytest.raises(EngagementError):
        eng.verify_address("192.168.1.5")
    eng.require_active(duration_sec=60)  # Zeitraum 2000–2999 -> aktiv


def test_expired_and_future_windows(tmp_path: Path) -> None:
    y0 = (local_now() - timedelta(days=10)).strftime("%Y-%m-%d")
    y1 = (local_now() - timedelta(days=1)).strftime("%Y-%m-%d")
    past = VALID_TEXT("abgelaufen", frm=y0, unt=y1)
    with pytest.raises(EngagementError, match="abgelaufen"):
        load_engagement(_write(tmp_path, past, "abgelaufen")).require_active()
    f0 = (local_now() + timedelta(days=5)).strftime("%Y-%m-%d")
    f1 = (local_now() + timedelta(days=40)).strftime("%Y-%m-%d")
    future = VALID_TEXT("zukunft", frm=f0, unt=f1)
    with pytest.raises(EngagementError, match="gilt erst ab"):
        load_engagement(_write(tmp_path, future, "zukunft")).require_active()


def test_duration_must_fit_in_window(tmp_path: Path) -> None:
    now = local_now()
    soon = (now + timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M")
    text = VALID_TEXT("knapp", unt=soon)
    eng = load_engagement(_write(tmp_path, text, "knapp"))
    with pytest.raises(EngagementError, match="hinauslaufen"):
        eng.require_active(duration_sec=3600)


@pytest.mark.parametrize(
    "mutation,match",
    [
        ('allow:\n    - passive_capture', "networks"),
        ('networks:\n    - "10.20.0.0/16"', "allow"),
        ('exclude:', "exlude:"),  # Tippfehler-Schlüssel
        ('- port_scan', "- portscan"),  # unbekannte Prüfung
        ('- "10.20.0.0/16"', '- "10.20.0.5/16"'),  # kein echtes Netz (strict)
    ],
)
def test_invalid_engagements_are_rejected(tmp_path: Path, mutation: str, match: str) -> None:
    broken = VALID.replace(mutation, match) if mutation in VALID else VALID + "\n" + match
    with pytest.raises(EngagementError):
        load_engagement(_write(tmp_path, broken, "kaputt"))


def test_end_before_start_rejected(tmp_path: Path) -> None:
    f0 = (local_now()).strftime("%Y-%m-%d")
    f1 = (local_now() - timedelta(days=5)).strftime("%Y-%m-%d")
    with pytest.raises(EngagementError, match="muss nach"):
        load_engagement(_write(tmp_path, VALID_TEXT("rueckwaerts", frm=f0, unt=f1), "rueckwaerts"))


def test_service_audit_requires_port_scan(tmp_path: Path) -> None:
    text = VALID.replace("    - port_scan\n", "")  # service_audit bleibt, port_scan weg
    with pytest.raises(EngagementError, match="setzt 'port_scan' voraus"):
        load_engagement(_write(tmp_path, text, "ohneports"))


def test_resolve_by_id_and_mismatch(tmp_path: Path) -> None:
    eng_dir = tmp_path / "config" / "engagements"
    eng_dir.mkdir(parents=True)
    (eng_dir / "kunde-01.yaml").write_text(VALID, encoding="utf-8")
    assert resolve_engagement("kunde-01", tmp_path).engagement_id == "kunde-01"
    assert resolve_engagement("", tmp_path) is None
    assert resolve_engagement(None, tmp_path) is None
    # Datei-ID weicht vom Dateinamen ab
    (eng_dir / "falsch.yaml").write_text(VALID, encoding="utf-8")
    with pytest.raises(EngagementError, match="passt nicht"):
        resolve_engagement("falsch", tmp_path)


def test_marker_and_retention_cleanup(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    runs = tmp_path / "runs"
    reports = tmp_path / "reports"
    reports.mkdir()

    fresh = runs / "auto_20990101_120000"
    fresh.mkdir(parents=True)
    eng.write_marker(fresh, "20990101_120000")  # delete_after in 7 Tagen -> nicht fällig

    old = runs / "auto_20000101_120000"
    old.mkdir(parents=True)
    (old / "passive_capture.pcapng").write_bytes(b"x")
    marker = {
        "engagement_id": "kunde-01",
        "run_id": "20000101_120000",
        "created_at": "2000-01-01T12:00:00+01:00",
        "delete_after": "2000-01-08T12:00:00+01:00",
        "file_sha256": eng.sha256,
    }
    (old / "engagement.json").write_text(json.dumps(marker), encoding="utf-8")
    rep = reports / "report_20000101_120000.md"
    rep.write_text("x", encoding="utf-8")
    (reports / "report_20000101_120000_interactive.html").write_text("x", encoding="utf-8")

    # Lauf ohne Marker wird nie angefasst
    (runs / "auto_19990101_000000").mkdir()

    expired = find_expired_runs(runs, reports)
    assert [e["run_id"] for e in expired] == ["20000101_120000"]
    assert len(expired[0]["reports"]) == 2

    assert purge_runs(expired) == []
    assert not old.exists()
    assert not rep.exists()
    assert fresh.exists()  # noch innerhalb der Frist
    assert (runs / "auto_19990101_000000").exists()  # kein Marker -> bleibt


def test_audit_log_written(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    audit_engagement(tmp_path, eng, "run.start", run_id="20260101_000000", detail="iface=wlan0")
    log = tmp_path / "data" / "engagement_audit.jsonl"
    entry = json.loads(log.read_text(encoding="utf-8").strip())
    assert entry["engagement_id"] == "kunde-01"
    assert entry["action"] == "run.start"
    assert entry["file_sha256"] == eng.sha256


def test_strict_audit_raises_when_unwritable(tmp_path: Path) -> None:
    eng = load_engagement(_write(tmp_path, VALID))
    blocker = tmp_path / "data"
    blocker.write_text("not a directory", encoding="utf-8")  # erzwingt OSError beim mkdir
    with pytest.raises(EngagementError, match="Audit-Log"):
        audit_engagement(tmp_path, eng, "run.start", run_id="x", strict=True)
