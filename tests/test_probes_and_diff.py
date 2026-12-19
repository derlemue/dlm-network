"""Tests für parallelen Port-Scan, Banner-Grabbing, Diff-Engine und Redactor."""

from __future__ import annotations

import socket
import threading
from pathlib import Path

from dlm_network.diff_engine import diff_runs
from dlm_network.metadata_probe import MetadataProber
from dlm_network.redactor import redact_summary


def test_parallel_port_scan_and_banner_grab(tmp_path: Path) -> None:
    # Kleinen lokalen TCP-Server starten, der ein SSH-ähnliches Banner sendet
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(4)

    stop_evt = threading.Event()

    def _serve() -> None:
        srv.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
                conn.sendall(b"SSH-2.0-dlm-test-banner\r\n")
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        prober = MetadataProber(
            interface="",
            profile="ctf-active",
            port_scan_cfg={"enabled": True, "ports": [port], "connect_timeout_sec": 0.5, "rate_limit_ms": 0, "concurrency": 4},
        )
        banner = prober._grab_tcp_banner("127.0.0.1", port, assigned_ip=None)
        assert "SSH-2.0-dlm-test-banner" in banner["banner"]
    finally:
        stop_evt.set()
        srv.close()
        t.join(timeout=2)


def test_diff_runs_detects_changes() -> None:
    run_a = {
        "metadata": {"run_id": "run_a", "mode": "iface"},
        "dhcp": {"assigned_ip": "10.0.0.10", "gateways": ["10.0.0.1"]},
        "passive_capture": {
            "passive_hosts": [{"ip": "10.0.0.1", "mac": "aa:bb:cc:00:00:01"}],
            "dns_observations": {"queries": [{"query_name": "old.ctf.local"}]},
            "ctf_plugins": {"flag_scanner": {"matches": []}, "l2_routing": {"vlans": []}},
        },
        "metadata_probe": {"port_scan": {"hosts": [{"ip": "10.0.0.1", "open_ports": [{"port": 80, "protocol": "tcp"}]}]}},
    }
    run_b = {
        "metadata": {"run_id": "run_b", "mode": "iface"},
        "dhcp": {"assigned_ip": "10.0.0.11", "gateways": ["10.0.0.1"]},
        "passive_capture": {
            "passive_hosts": [
                {"ip": "10.0.0.1", "mac": "aa:bb:cc:00:00:01"},
                {"ip": "10.0.0.2", "mac": "aa:bb:cc:00:00:02"},
            ],
            "dns_observations": {"queries": [{"query_name": "new.ctf.local"}]},
            "ctf_plugins": {
                "flag_scanner": {"matches": [{"match": "CTF{diff_ok}"}]},
                "l2_routing": {"vlans": [{"vlan_stack": ["42"]}]},
            },
        },
        "metadata_probe": {
            "port_scan": {
                "hosts": [{"ip": "10.0.0.1", "open_ports": [{"port": 80, "protocol": "tcp"}, {"port": 22, "protocol": "tcp"}]}]
            }
        },
    }
    diff = diff_runs(run_a, run_b)
    assert len(diff["hosts"]["added"]) == 1 and diff["hosts"]["added"][0]["ip"] == "10.0.0.2"
    assert diff["open_ports"]["added"] == ["10.0.0.1:22/tcp"]
    assert diff["ctf_flags"]["added"] == ["CTF{diff_ok}"]
    assert diff["vlans"]["added"] == ["42"]
    assert any(ch["field"] == "assigned_ip" for ch in diff["dhcp_changes"])


def test_redact_summary_is_deterministic() -> None:
    sample = {
        "metadata": {"original_mac": "3c:6a:a7:8c:a4:1f"},
        "passive_capture": {
            "passive_hosts": [{"ip": "10.0.0.5", "mac": "3c:6a:a7:8c:a4:1f"}],
            "broadcast_multicast": {
                "mdns": [{"ptr": "Max Mustermann._companion-link._tcp.local", "srv_target": "Max-iPad.local"}]
            },
        },
    }
    red = redact_summary(sample)
    assert red["metadata"]["redacted"] is True
    # Gleiche MAC wird konsistent auf denselben Pseudonym-Wert abgebildet
    assert red["metadata"]["original_mac"] == red["passive_capture"]["passive_hosts"][0]["mac"]
    assert red["metadata"]["original_mac"] != "3c:6a:a7:8c:a4:1f"
    assert "Max Mustermann" not in red["passive_capture"]["broadcast_multicast"]["mdns"][0]["ptr"]
