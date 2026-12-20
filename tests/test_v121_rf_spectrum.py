"""Tests für Multi-Band RF-Spektrum-Abdeckung (`rf_spectrum.py`, `import-flipper-sd`, 12 Bänder)."""

from __future__ import annotations

from pathlib import Path

from dlm_network.advisor import evaluate_recon_findings
from dlm_network.importers import (
    RF_BAND_CATALOG,
    build_rf_spectrum_summary,
    classify_subghz_frequency,
    parse_flipper_sd_directory,
    parse_subghz_log,
    parse_wpan_802154_text,
)


def test_subghz_frequency_classification_and_log_parser() -> None:
    assert classify_subghz_frequency(315_000_000)["band_id"] == "subghz_315"
    assert classify_subghz_frequency(433_920_000)["band_id"] == "subghz_433"
    assert classify_subghz_frequency(868_350_000)["band_id"] == "subghz_868"
    assert classify_subghz_frequency(915_000_000)["band_id"] == "subghz_915"

    log = (
        "Freq: 433.920 MHz RSSI: -62 dBm Protocol: Princeton\n"
        "Frequency: 868350000 Hz RSSI: -74 Protocol: LoRa\n"
    )
    hits = parse_subghz_log(log)
    assert len(hits) == 2
    assert hits[0]["band_id"] == "subghz_433"
    assert hits[0]["is_static_code"] is True
    assert hits[1]["band_id"] == "subghz_868"
    assert hits[1]["is_static_code"] is False


def test_wpan_802154_parser() -> None:
    raw = "Zigbee beacon ch: 15 pan_id: 0x1a2b rssi: -69\nThread router channel: 20 pan id: 0xbeef rssi: -75\n"
    recs = parse_wpan_802154_text(raw)
    assert len(recs) == 2
    assert recs[0]["channel"] == 15
    assert recs[0]["pan_id"] == "0x1a2b"
    assert recs[1]["channel"] == 20


def test_flipper_sd_directory_inventory_and_spectrum_matrix(tmp_path: Path) -> None:
    (tmp_path / "gate.sub").write_text(
        "Filetype: Flipper SubGhz Key File\nVersion: 1\nFrequency: 433920000\nProtocol: Princeton\nRAW_Data: 100 -200 300\n",
        encoding="utf-8",
    )
    (tmp_path / "badge.nfc").write_text(
        "Filetype: Flipper NFC device\nVersion: 4\nDevice type: Mifare Classic\nUID: 02 11 22 33\n",
        encoding="utf-8",
    )
    (tmp_path / "key.rfid").write_text(
        "Filetype: Flipper RFID key\nVersion: 1\nKey type: EM4100\n",
        encoding="utf-8",
    )
    (tmp_path / "tv.ir").write_text(
        "Filetype: IR signals file\nVersion: 1\nname: Power\ntype: parsed\nprotocol: NEC\n",
        encoding="utf-8",
    )
    (tmp_path / "door.ibtn").write_text(
        "Filetype: Flipper iButton key\nVersion: 1\nKey type: Dallas\n",
        encoding="utf-8",
    )
    (tmp_path / "zigbee_scan.log").write_text(
        "Zigbee ch: 11 pan_id: 0x1234 rssi: -61\n",
        encoding="utf-8",
    )

    inv = parse_flipper_sd_directory(tmp_path)
    assert inv["asset_count"] == 5
    assert inv["static_subghz_count"] == 1
    assert inv["wpan_event_count"] == 1

    mr = {
        "band_counts": {"2,4 GHz": 4, "5 GHz": 3},
        "ble_count": 12,
        "named_ble_count": 2,
    }
    spec = build_rf_spectrum_summary(marauder_data=mr, flipper_inventory=inv)
    assert spec["total_bands"] == len(RF_BAND_CATALOG) == 12
    assert spec["active_bands"] == 9  # 2.4G, 5G, BLE, wpan, 433, nfc, lf, ir, ibtn

    adv = evaluate_recon_findings({"rf_spectrum": spec, "passive_capture": {"ctf_plugins": {}}, "metadata_probe": {}})
    assert any(f["id"] == "ADV-RF-SUBGHZ-STATIC" for f in adv["findings"])
