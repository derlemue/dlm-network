"""Tests für dlm-network v8.2: Konkatenierter ESP32-C5 `sniffbt`-BLE-Parser,
paralleler `MarauderBackgroundSensor` (`H1`), `PORT_PROFILES` (`fast`/`standard`/`deep`/`full`),
`tshark`-Deep-Post-Processing (`B5`) und 29-Zweig-Entscheidungsbaum."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from scapy.all import Ether, IP, TCP, Raw, wrpcap  # type: ignore[import-untyped]

from dlm_network.importers import MarauderBackgroundSensor, detect_marauder_ports, parse_marauder_output
from dlm_network.metadata_probe import resolve_port_profile
from dlm_network.orchestrator import DECISION_TREE_CATALOG
from dlm_network.suite_integration import postprocess_pcap_with_tshark


def test_parse_concatenated_real_sniffbt_ble_output() -> None:
    """Reale ESP32-C5-Marauder `sniffbt`-Ausgabe konkateniert alle Einträge auf einer Zeile."""
    raw = (
        "> -62 Device: 7C:44:F0:A5:4A:D7"
        "-91 Device: SensorBLE-01"
        "-73 Device: 33:77:59:F1:C0:E1"
        "-75 Device: Headset-LE"
        "-36 Device: DemoFlipper"
        "-80 Device: 7C:44:F0:A5:4A:D7"
        "-55 Device: Headset-LE Stopping BT scan\n"
    )
    parsed = parse_marauder_output(raw, source_name="sniffbt.log")
    assert parsed["ble_count"] == 5
    assert parsed["named_ble_count"] == 3

    by_key = {
        (b["mac"] if b["mac"] != "–" else b["name"]): b
        for b in parsed["ble_devices"]
    }
    assert by_key["7c:44:f0:a5:4a:d7"]["rssi"] == -62
    assert by_key["7c:44:f0:a5:4a:d7"]["seen_count"] == 2
    assert by_key["SensorBLE-01"]["rssi"] == -91
    assert by_key["Headset-LE"]["rssi"] == -55
    assert by_key["Headset-LE"]["seen_count"] == 2
    assert by_key["DemoFlipper"]["rssi"] == -36


def test_port_profiles_and_validation() -> None:
    """Prüft alle vier Port-Profile inkl. `deep` (>= 100 Ports) und `full` (65535)."""
    fast_p = resolve_port_profile("fast")
    std_p = resolve_port_profile("standard")
    deep_p = resolve_port_profile("deep")
    full_p = resolve_port_profile("full")
    assert len(fast_p) == 20
    assert len(std_p) == 48
    assert len(deep_p) >= 100
    assert len(full_p) == 65535
    assert 443 in deep_p and 8006 in deep_p and 502 in deep_p and 27017 in deep_p
    with pytest.raises(ValueError):
        resolve_port_profile("invalid-profile")


def test_decision_tree_contains_h1_and_b5_29_branches() -> None:
    """Der Entscheidungsbaum umfasst ab v10.0 exakt 31 Zweige inkl. H1, B5, B6 und C7."""
    ids = {item["id"] for item in DECISION_TREE_CATALOG}
    assert len(DECISION_TREE_CATALOG) == 31
    assert {"H1", "B5", "B6", "C7", "A3.4"} <= ids


def test_detect_marauder_ports_filters_ttyS(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nur erkannte Flipper-/ESP32-Ports werden für H1 zurückgegeben (keine /dev/ttyS*)."""
    fake_ports = [
        {"device": "/dev/ttyS0", "description": "16550A", "hwid": "PNP", "hint": ""},
        {"device": "/dev/ttyACM0", "description": "Flipper DemoUnit", "hwid": "USB VID:PID=0483:5740", "hint": "Flipper Zero"},
        {"device": "/dev/ttyUSB0", "description": "CP2102", "hwid": "USB VID:PID=10C4:EA60", "hint": "ESP32 / Marauder (Verdacht)"},
    ]
    monkeypatch.setattr("dlm_network.importers.esp32_marauder.detect_serial_ports", lambda: fake_ports)
    res = detect_marauder_ports()
    assert [p["device"] for p in res] == ["/dev/ttyACM0", "/dev/ttyUSB0"]


def test_marauder_background_sensor_mocked_cycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Testet `MarauderBackgroundSensor` mit gemockter Serial-Verbindung inkl. Aggregation & sauberem Stop."""
    responses = [
        b"-58 Ch: 6 BSSID: 02:aa:bb:cc:38:96 ESSID: Example-Hotspot\r\n",
        b"-52 Ch: 52 BSSID: 02:aa:bb:cc:fb:64 ESSID: \x00\x00\x00 02:aa:bb:cc:fb:64\r\n",
        b"> -62 Device: 7C:44:F0:A5:4A:D7-36 Device: DemoFlipper\r\n",
        b"",
    ]

    class _FakeSerial:
        def __init__(self, port: str, baudrate: int = 115200, timeout: float = 0.5) -> None:
            self.port = port
            self.baudrate = baudrate
            self.timeout = timeout
            self._idx = 0
            self.closed = False
            self.written: list[bytes] = []

        def reset_input_buffer(self) -> None:
            pass

        def write(self, data: bytes) -> int:
            self.written.append(data)
            return len(data)

        def flush(self) -> None:
            pass

        def readline(self) -> bytes:
            if self._idx < len(responses):
                val = responses[self._idx]
                self._idx += 1
                return val
            return b""

        def close(self) -> None:
            self.closed = True

    fake_mod = types.ModuleType("serial")
    fake_mod.Serial = _FakeSerial  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "serial", fake_mod)

    # Wartezeit minimal halten für schnellen Unit-Test
    sensor = MarauderBackgroundSensor(
        port="/dev/ttyACM0",
        run_dir=tmp_path,
        cycle_sec=5,
        modes=("scanap", "sniffbt"),
    )
    sensor._stop_event.wait = lambda timeout=None: True  # type: ignore[method-assign]
    # Direkt `_run_loop` einmal deterministisch ausführen, indem nach erstem Zyklus stop gesetzt wird
    orig_cycle = sensor.cycle_sec
    assert orig_cycle == 5

    # Kurzer E2E-Test über Fake-Loop-Steuerung
    def _fast_readline_wrapper() -> None:
        sensor._stop_event.set()

    sensor.sensor_dir.mkdir(parents=True, exist_ok=True)
    # Mit direktem Aufruf von `_run_loop` nach einem kurzen Timeout-Check testen wir die Parsing/Merge-Logik:
    sensor.cycle_sec = 0.05  # type: ignore[assignment]
    sensor._stop_event.wait = lambda timeout=None: False  # type: ignore[method-assign]

    # Stoppe nach 1 Zyklus sauber durch Überschreiben von write
    real_write = _FakeSerial.write

    def _stopping_write(self_s: _FakeSerial, data: bytes) -> int:
        if data == b"list -a\r\n":
            sensor._stop_event.set()
        return real_write(self_s, data)

    monkeypatch.setattr(_FakeSerial, "write", _stopping_write)
    sensor._run_loop()
    snap = sensor.get_snapshot()

    assert snap["cycles_completed"] >= 1
    assert snap["ap_count"] == 2
    assert snap["hidden_ap_count"] == 1
    assert snap["band_counts"]["2,4 GHz"] == 1
    assert snap["band_counts"]["5 GHz"] == 1
    assert snap["ble_count"] == 2
    assert snap["named_ble_count"] == 1
    assert (tmp_path / "hardware_sensors" / "marauder_combined.log").is_file()


def test_postprocess_pcap_with_tshark_outputs_bundle(tmp_path: Path) -> None:
    """Erstellt ein synthetisches PCAP und prüft alle `exports/tshark_post/*`-Dateien & JSON-Metriken."""
    pcap_path = tmp_path / "synth.pcap"
    pkts = [
        Ether(src="aa:bb:cc:00:00:01", dst="aa:bb:cc:00:00:02")
        / IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=54321, dport=80, flags="PA")
        / Raw(load=b"GET / HTTP/1.1\r\nHost: demo.local\r\n\r\n"),
        Ether(src="aa:bb:cc:00:00:02", dst="aa:bb:cc:00:00:01")
        / IP(src="192.0.2.20", dst="192.0.2.10")
        / TCP(sport=80, dport=54321, flags="PA")
        / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"),
    ]
    wrpcap(str(pcap_path), pkts)

    res = postprocess_pcap_with_tshark(pcap_path, tmp_path, timeout=30)
    assert res["enabled"] is True
    assert res["ip_conversations"] >= 1
    assert res["tcp_conversations"] >= 1
    assert len(res["top_protocols"]) >= 1

    out_dir = tmp_path / "exports" / "tshark_post"
    for fname in (
        "io_stat.txt",
        "protocol_hierarchy.txt",
        "conversations_ip.txt",
        "conversations_tcp.txt",
        "conversations_udp.txt",
        "endpoints_ip.txt",
        "endpoints_eth.txt",
        "dns_tree.txt",
        "http_tree.txt",
        "expert_warnings.txt",
        "tls_snis_versions.txt",
        "postprocess_summary.json",
    ):
        assert (out_dir / fname).is_file(), f"Fehlende Datei: {fname}"

    loaded = json.loads((out_dir / "postprocess_summary.json").read_text(encoding="utf-8"))
    assert loaded["enabled"] is True
    assert loaded["tcp_conversations"] >= 1
    assert (out_dir / "dns_queries_top.txt").is_file()
    assert (out_dir / "http_hosts_urls.txt").is_file()
    assert (out_dir / "ip_ttl_stats.txt").is_file()
    assert (out_dir / "tcp_ports_seen.txt").is_file()
    # Protokollnamen in top_protocols sind dedupliziert
    protos = [p["protocol"] for p in loaded["top_protocols"]]
    assert len(protos) == len(set(protos))
    # Header-Zeile darf nicht in top_expert_warnings stehen
    assert not any(w.lower().startswith("frequency") for w in loaded["top_expert_warnings"])


def test_parse_real_esp32c5_sniffprobe_format() -> None:
    """Prüft das reale ESP32-C5-Marauder-`sniffprobe`-Format (gerichtete & Broadcast-Probes)."""
    raw = (
        "-87 Ch: 4 Client: 8a:6e:29:ba:38:69 Requesting: \n"
        "-71 Ch: 5 Client: 02:11:22:33:44:07 Requesting: Example-CorpNet\n"
        "-67 Ch: 9 Client: 02:11:22:33:44:07 Requesting: Example-CorpNet\n"
        "-91 Ch: 1 Client: e8:62:be:99:60:e7 Requesting: Example-WiFi\n"
    )
    parsed = parse_marauder_output(raw, source_name="sniffprobe.log")
    assert parsed["probe_count"] == 2
    assert parsed["probe_client_count"] == 3
    by_pair = {(p["client_mac"], p["probed_ssid"]): p for p in parsed["probe_requests"]}
    assert by_pair[("02:11:22:33:44:07", "Example-CorpNet")]["rssi"] == -67
    assert by_pair[("02:11:22:33:44:07", "Example-CorpNet")]["seen_count"] == 2
    assert ("e8:62:be:99:60:e7", "Example-WiFi") in by_pair


def test_deep_port_profile_and_timeout_scale() -> None:
    """Prüft erweitertes `deep`-Profil (>= 180 Ports) und `timeout_scale=3.0` im `MetadataProber`."""
    from dlm_network.metadata_probe import MetadataProber

    deep_p = resolve_port_profile("deep")
    assert len(deep_p) >= 180
    assert 10443 in deep_p and 16992 in deep_p and 49152 in deep_p
    mp = MetadataProber(interface="wlan0", profile="ctf-active", timeout_scale=3.0)
    assert mp.timeout_scale == 3.0
    assert mp.http_timeout == 45
    assert mp.tls_timeout == 30
    assert mp.dns_timeout == 30
    assert mp.traceroute_max_hops == 30
    assert mp.port_scan_timeout >= 2.0
