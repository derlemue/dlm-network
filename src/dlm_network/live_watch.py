"""Echtzeit-Watch-Modus (`dlm-network watch -i <iface>`) mit Rich-Live-Dashboard & Ring-Buffer-PCAP (dlm-network v5).

Streamt Pakete live aus `tshark -l -T fields`, aktualisiert kontinuierlich Hosts, VLANs,
DNS-Queries, HTTP-Hosts, ARP-Konflikte und CTF-Flag-Treffer im Terminal und beendet
alle Subprozesse sauber bei `Ctrl+C` oder Ablauf von `--duration`.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Optional

from dlm_network.interface_mgr import terminate_process

try:
    from rich import box
    from rich.console import Console
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table

    RICH_OK = True
except ImportError:  # pragma: no cover
    RICH_OK = False


DEFAULT_WATCH_FLAGS = [
    re.compile(r"flag\{[^}\r\n]{2,100}\}", re.IGNORECASE),
    re.compile(r"CTF\{[^}\r\n]{2,100}\}", re.IGNORECASE),
    re.compile(r"HTB\{[^}\r\n]{2,100}\}", re.IGNORECASE),
]


class LiveWatchState:
    """In-Memory-Zustand für die Echtzeit-Auswertung eingehender tshark-Zeilen."""

    def __init__(self, interface: str, flag_patterns: Optional[list[str]] = None) -> None:
        self.interface = interface
        self.started = time.monotonic()
        self.packets = 0
        self.hosts: dict[str, str] = {}
        self.ip_macs: dict[str, set[str]] = defaultdict(set)
        self.arp_alerts: list[str] = []
        self.vlans: set[str] = set()
        self.recent_dns: deque[str] = deque(maxlen=10)
        self.recent_http: deque[str] = deque(maxlen=10)
        self.flag_hits: list[str] = []
        self._flag_rx = [re.compile(p, re.IGNORECASE) for p in flag_patterns] if flag_patterns else DEFAULT_WATCH_FLAGS

    def ingest_line(self, line: str) -> None:
        """Verarbeitet eine tab-getrennte tshark-Ausgabezeile."""
        cols = line.rstrip("\r\n").split("\t")
        if len(cols) < 9:
            cols.extend([""] * (9 - len(cols)))
        ip_src, eth_src, arp_ip, arp_mac, vlan_id, dns_q, http_host, http_uri, sni = [c.strip() for c in cols[:9]]
        self.packets += 1

        if ip_src and eth_src:
            self.hosts[ip_src] = eth_src.lower()
        if arp_ip and arp_mac and arp_mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            mac_l = arp_mac.lower()
            self.hosts[arp_ip] = mac_l
            self.ip_macs[arp_ip].add(mac_l)
            if len(self.ip_macs[arp_ip]) > 1:
                alert = f"ARP-Konflikt {arp_ip}: {', '.join(sorted(self.ip_macs[arp_ip]))}"
                if alert not in self.arp_alerts:
                    self.arp_alerts.append(alert)
        if vlan_id:
            for v in vlan_id.split(","):
                if v.strip():
                    self.vlans.add(v.strip())
        if dns_q:
            entry = dns_q.split(",")[0]
            if not self.recent_dns or self.recent_dns[-1] != entry:
                self.recent_dns.append(entry)
        if http_host or http_uri:
            entry = f"{http_host}{http_uri}"[:80]
            if not self.recent_http or self.recent_http[-1] != entry:
                self.recent_http.append(entry)
        elif sni:
            entry = f"TLS:{sni}"
            if not self.recent_http or self.recent_http[-1] != entry:
                self.recent_http.append(entry)

        # Schnelle Flag-Erkennung auf allen sichtbaren Feldern
        joined = " ".join((dns_q, http_host, http_uri, sni))
        if joined.strip():
            for rx in self._flag_rx:
                for m in rx.finditer(joined):
                    if m.group(0) not in self.flag_hits:
                        self.flag_hits.append(m.group(0))

    def render_table(self) -> Any:
        elapsed = int(time.monotonic() - self.started)
        if not RICH_OK:
            return f"[watch {self.interface} {elapsed}s] pkts={self.packets} hosts={len(self.hosts)} alerts={len(self.arp_alerts)} flags={len(self.flag_hits)}"

        from dlm_network import __version__

        tbl = Table(
            title=f"dlm-network v{__version__} Live-Watch · {self.interface} ({elapsed}s | {self.packets} Pakete)",
            box=box.ROUNDED,
            header_style="bold cyan",
            expand=True,
        )
        tbl.add_column("Bereich", style="bold", width=22)
        tbl.add_column("Live-Beobachtung")
        tbl.add_row("Aktive Hosts", f"[bold green]{len(self.hosts)}[/bold green] (" + ", ".join(list(self.hosts.keys())[:8]) + ")")
        tbl.add_row("802.1Q VLANs", ", ".join(sorted(self.vlans)) or "–")
        tbl.add_row("ARP-Alerts", f"[bold red]{'; '.join(self.arp_alerts[:3])}[/bold red]" if self.arp_alerts else "[green]keine[/green]")
        tbl.add_row("Letzte DNS-Queries", ", ".join(list(self.recent_dns)[-5:]) or "–")
        tbl.add_row("HTTP / TLS-SNI", ", ".join(list(self.recent_http)[-5:]) or "–")
        tbl.add_row("CTF-Flag-Treffer", f"[bold green]{', '.join(self.flag_hits[:5])}[/bold green]" if self.flag_hits else "–")
        return Panel(tbl, border_style="cyan", subtitle="Beenden mit Ctrl+C")


def run_live_watch(
    interface: str,
    duration_sec: int = 0,
    save_pcap_prefix: Optional[Path] = None,
    ring_filesize_kb: int = 5120,
    no_color: bool = False,
) -> int:
    """Startet den Echtzeit-Watch-Modus auf `interface` (optional mit Ring-Buffer-PCAP)."""
    if not shutil.which("tshark"):
        print("Fehler: 'tshark' ist nicht installiert.")
        return 1

    ring_proc: Optional[subprocess.Popen[Any]] = None
    if save_pcap_prefix is not None:
        save_pcap_prefix.parent.mkdir(parents=True, exist_ok=True)
        ring_cmd = [
            "tshark", "-i", interface, "-F", "pcapng",
            "-b", f"filesize:{ring_filesize_kb}", "-b", "files:3",
            "-w", str(save_pcap_prefix),
        ]
        ring_proc = subprocess.Popen(ring_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    stream_cmd = [
        "tshark", "-i", interface, "-l", "-n",
        "-T", "fields", "-E", "separator=\t",
        "-e", "ip.src", "-e", "eth.src",
        "-e", "arp.src.proto_ipv4", "-e", "arp.src.hw_mac",
        "-e", "vlan.id", "-e", "dns.qry.name",
        "-e", "http.host", "-e", "http.request.uri",
        "-e", "tls.handshake.extensions_server_name",
    ]
    if duration_sec > 0:
        stream_cmd.extend(["-a", f"duration:{duration_sec}"])

    state = LiveWatchState(interface=interface)
    proc = subprocess.Popen(stream_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", bufsize=1)
    console = Console(no_color=no_color) if RICH_OK else None

    try:
        if console is not None:
            with Live(state.render_table(), console=console, refresh_per_second=4) as live:
                assert proc.stdout is not None
                for line in proc.stdout:
                    state.ingest_line(line)
                    live.update(state.render_table())
        else:
            assert proc.stdout is not None
            for line in proc.stdout:
                state.ingest_line(line)
                if state.packets % 10 == 0:
                    print(state.render_table())
    except KeyboardInterrupt:
        pass
    finally:
        terminate_process(proc, name="tshark_watch")
        terminate_process(ring_proc, name="tshark_ring")

    if console is not None:
        console.print(state.render_table())
    return 0
