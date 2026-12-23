"""Tests für die defensiven Erkennungs-Demos (`scripts/make_detection_demos.py`).

Stellt sicher, dass die synthetischen Demos (nur Dateien, kein Senden) von der Suite erkannt werden.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dlm_network.analyzers import AnalysisContext
from dlm_network.analyzers.anomalies import AnomalyAnalyzer
from dlm_network.analyzers.wifi_frames import WifiFramesAnalyzer
from dlm_network.wids_mitm_detect import run_defensive_wids_mitm_analysis

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "make_detection_demos.py"
pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark für PCAP-Auswertung erforderlich")


@pytest.fixture(scope="module")
def demos(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("demos")
    proc = subprocess.run([sys.executable, str(SCRIPT), "-o", str(out)], capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    return out


def _ctx(demos: Path, name: str) -> AnalysisContext:
    pcap = demos / name
    assert pcap.is_file(), name
    return AnalysisContext(pcap_path=pcap)


def test_generator_writes_expected_files(demos: Path) -> None:
    for name in (
        "demo_arp_mitm.pcapng",
        "demo_portscan.pcapng",
        "demo_dns_spoof.pcapng",
        "demo_evil_twin_beacons.pcapng",
        "demo_evil_twin_deauth.json",
        "demo_mitm_gateway.json",
    ):
        assert (demos / name).is_file(), name


def test_arp_mitm_detected(demos: Path) -> None:
    res = AnomalyAnalyzer().analyze(_ctx(demos, "demo_arp_mitm.pcapng"))
    conflicts = res["arp_conflicts"]
    assert len(conflicts) == 1
    assert conflicts[0]["ip"] == "192.0.2.1"
    assert conflicts[0]["mac_count"] == 2


def test_portscan_detected(demos: Path) -> None:
    res = AnomalyAnalyzer().analyze(_ctx(demos, "demo_portscan.pcapng"))
    scans = res["port_scans"]
    assert scans and scans[0]["src_ip"] == "198.51.100.50"
    assert scans[0]["unique_dst_ports"] >= 15


def test_dns_spoof_detected(demos: Path) -> None:
    res = AnomalyAnalyzer().analyze(_ctx(demos, "demo_dns_spoof.pcapng"))
    conflicts = res["dns_conflicts"]
    assert len(conflicts) == 1
    assert conflicts[0]["query_name"] == "portal.example"
    assert len(conflicts[0]["answer_sets"]) == 2


def test_evil_twin_beacons_inventoried(demos: Path) -> None:
    res = WifiFramesAnalyzer().analyze(_ctx(demos, "demo_evil_twin_beacons.pcapng"))
    assert res["has_80211_frames"] is True
    ssids = {ap["ssid"] for ap in res["aps"]}
    assert ssids == {"Demo-Lab-Netz"}  # zwei BSSIDs, dieselbe SSID
    assert res["ap_count"] == 2


def test_wids_evil_twin_fixture_high(demos: Path) -> None:
    data = json.loads((demos / "demo_evil_twin_deauth.json").read_text(encoding="utf-8"))
    res = run_defensive_wids_mitm_analysis(data)
    assert res["highest_severity"] == "HIGH"
    assert len(res["evil_twin_candidates"]) == 1
    assert res["evil_twin_candidates"][0]["deauth_correlated"] is True


def test_wids_mitm_fixture_high(demos: Path) -> None:
    data = json.loads((demos / "demo_mitm_gateway.json").read_text(encoding="utf-8"))
    res = run_defensive_wids_mitm_analysis(data)
    assert res["highest_severity"] == "HIGH"
    assert res["arp_spoofing_alerts"]
    assert res["arp_spoofing_alerts"][0]["involves_gateway"] is True
    assert any(a["kind"] == "multiple-dhcp-servers" for a in res["gateway_anomalies"])
