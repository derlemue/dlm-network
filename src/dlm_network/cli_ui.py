"""Farbige, strukturierte Terminal-Ausgabe für dlm-network v3 (Rich mit sauberem ANSI-Fallback)."""

from __future__ import annotations

from contextlib import contextmanager
import os
import sys
from typing import Any, Callable, Iterator, Optional

from dlm_network import __version__

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn, TimeRemainingColumn
    from rich.table import Table
    from rich.text import Text

    RICH_AVAILABLE = True
except ImportError:  # pragma: no cover
    RICH_AVAILABLE = False


STATUS_STYLES: dict[str, tuple[str, str]] = {
    "OK": ("bold green", "✔"),
    "DRY_RUN_OK": ("bold cyan", "✔"),
    "TIMEOUT": ("bold yellow", "⏱"),
    "ERROR": ("bold red", "✖"),
    "ROLLBACK_ERROR": ("bold red", "✖"),
    "ABORTED_WITH_ROLLBACK": ("bold yellow", "⚠"),
    "PARTIAL": ("bold yellow", "⚠"),
    "SKIPPED": ("dim", "–"),
}


class TerminalUI:
    """Kapselt alle farbigen Status-, Tabellen-, CTF- und Diff-Ausgaben im Terminal."""

    def __init__(self, version: str = __version__, no_color: bool = False) -> None:
        self.version = version
        env_no_color = bool(os.environ.get("NO_COLOR"))
        self.color_disabled = no_color or env_no_color
        self._console: Optional[Any] = None
        if RICH_AVAILABLE:
            self._console = Console(
                no_color=self.color_disabled,
                highlight=False,
                soft_wrap=False,
            )

    def print_banner(
        self,
        mode: str,
        interface: str,
        target_ssid: str,
        target_bssid: str,
        config_path: str,
        run_id: str,
        profile: str = "recon",
    ) -> None:
        if self._console is not None:
            mode_style = "bold cyan" if "DRY" in mode or "PCAP" in mode else "bold green"
            body = Text()
            body.append("dlm-network ", style="bold white")
            body.append(f"v{self.version}", style="bold green")
            body.append("  |  CTF-Networking-, WLAN- & PCAP-Forensik-Framework\n", style="dim white")
            body.append("Modus: ", style="bold")
            body.append(f"{mode}", style=mode_style)
            body.append("   Profil: ", style="bold")
            body.append(f"{profile}", style="bold magenta")
            body.append("   Run-ID: ", style="bold")
            body.append(f"{run_id}\n", style="cyan")
            body.append("Ziel:  ", style="bold")
            body.append(f"{interface}", style="magenta")
            if target_ssid:
                body.append("  →  ", style="dim")
                body.append(f"'{target_ssid}'", style="bold yellow")
            if target_bssid:
                body.append("  /  ", style="dim")
                body.append(f"{target_bssid}", style="yellow")
            body.append("\nKonfig: ", style="bold")
            body.append(config_path, style="dim")
            self._console.print(
                Panel(
                    body,
                    border_style="bright_green" if "LIVE" in mode else "cyan",
                    box=box.ROUNDED,
                    padding=(0, 2),
                )
            )
            return

        print("=" * 72)
        print(f" dlm-network v{self.version} | Modus: {mode} | Profil: {profile} | Run-ID: {run_id}")
        print(f" Ziel: {interface} -> '{target_ssid}' / {target_bssid}")
        print(f" Konfig: {config_path}")
        print("=" * 72)

    def print_phase_start(self, number: int, total: int, title: str) -> None:
        if self._console is not None:
            self._console.rule(
                f"[bold cyan]Phase {number}/{total}[/bold cyan] · [bold white]{title}[/bold white]",
                style="bright_black",
            )
            return
        print(f"\n--- [Phase {number}/{total}] {title} ---")

    def print_phase_result(self, number: int, title: str, status: str, duration_sec: float, message: str) -> None:
        style, icon = STATUS_STYLES.get(status, ("white", "•"))
        if self._console is not None:
            self._console.print(
                f"  [{style}]{icon} Phase {number} [{status:<7}][/{style}] "
                f"[dim]({duration_sec:5.2f} s)[/dim]  {title} — {message}"
            )
            return
        print(f"  {icon} Phase {number} [{status:<7}] ({duration_sec:5.2f} s) {title} - {message}")

    def print_info(self, text: str) -> None:
        if self._console is not None:
            self._console.print(f"  [cyan]ℹ[/cyan] {text}")
        else:
            print(f"  [INFO] {text}")

    def print_warning(self, text: str) -> None:
        if self._console is not None:
            self._console.print(f"  [bold yellow]⚠[/bold yellow] [yellow]{text}[/yellow]")
        else:
            print(f"  [WARN] {text}")

    def print_error(self, text: str) -> None:
        if self._console is not None:
            self._console.print(f"  [bold red]✖[/bold red] [red]{text}[/red]")
        else:
            print(f"  [ERROR] {text}", file=sys.stderr)

    @contextmanager
    def capture_progress(self, interface: str, duration_sec: int) -> Iterator[Callable[[int, int, int], None]]:
        """Zeigt während eines Live-Captures eine Echtzeit-Fortschrittsanzeige inkl. PCAP-Größe an."""
        if self._console is not None and not self.color_disabled:
            with Progress(
                SpinnerColumn(style="cyan"),
                TextColumn("[bold cyan]{task.description}[/bold cyan]"),
                BarColumn(bar_width=24, complete_style="green"),
                TextColumn("[bold]{task.completed}/{task.total} s[/bold]"),
                TextColumn("[dim]· PCAP: {task.fields[kb]}[/dim]"),
                TimeRemainingColumn(),
                console=self._console,
                transient=False,
            ) as prog:
                tid = prog.add_task(f"Capture {interface}", total=max(1, duration_sec), kb="0.0 KB")

                def _cb(elapsed: int, total: int, size_bytes: int) -> None:
                    kb_txt = f"{size_bytes / 1024.0:.1f} KB" if size_bytes < 1024 * 1024 else f"{size_bytes / (1024.0 * 1024.0):.2f} MB"
                    prog.update(tid, completed=min(elapsed, max(1, total)), kb=kb_txt)

                yield _cb
            return

        last_printed = [-5]

        def _plain_cb(elapsed: int, total: int, size_bytes: int) -> None:
            if elapsed == 0 or elapsed >= total or (elapsed - last_printed[0]) >= 5:
                last_printed[0] = elapsed
                print(
                    f"  [CAPTURE] {interface}: {elapsed}/{total} s | PCAP: {size_bytes / 1024.0:.1f} KB",
                    flush=True,
                )

        yield _plain_cb

    @contextmanager
    def status_spinner(self, text: str) -> Iterator[None]:
        """Zeigt während längerer Verarbeitungsschritte (PCAP-Analyse, Probes, PDF) einen Live-Spinner an."""
        if self._console is not None and not self.color_disabled:
            with self._console.status(f"[cyan]{text}[/cyan]", spinner="dots"):
                yield
            return
        self.print_info(text)
        yield

    def print_dependencies(self, deps: dict[str, Any], config_info: Optional[str] = None) -> None:
        if self._console is not None:
            tbl = Table(
                title=f"dlm-network v{self.version} · Systemabhängigkeiten",
                box=box.ROUNDED,
                header_style="bold cyan",
                border_style="bright_black",
            )
            tbl.add_column("Typ", style="bold", width=6)
            tbl.add_column("Werkzeug", style="white", width=18)
            tbl.add_column("Status", width=10)
            tbl.add_column("Pfad", style="dim")

            for cmd, path in deps["required"].items():
                st = "[bold green]✔ OK[/bold green]" if path else "[bold red]✖ FEHLT[/bold red]"
                tbl.add_row("REQ", cmd, st, path or "–")
            for cmd, path in deps["optional"].items():
                st = "[green]✔ OK[/green]" if path else "[yellow]– OPT[/yellow]"
                tbl.add_row("OPT", cmd, st, path or "nicht installiert")

            self._console.print(tbl)
            if config_info:
                self._console.print(f"[bold green]✔[/bold green] {config_info}")
            return

        print("=== Abhängigkeitsprüfung ===")
        for cmd, path in deps["required"].items():
            print(f"  [REQ] {cmd:<15}: {path or 'FEHLT'}")
        for cmd, path in deps["optional"].items():
            print(f"  [OPT] {cmd:<15}: {path or 'nicht installiert'}")
        if config_info:
            print(f"\n{config_info}")

    def print_scan_results(self, interface: str, aps: list[dict[str, Any]], config_path: str) -> None:
        if self._console is not None:
            tbl = Table(
                title=f"Sichtbare WLAN-APs auf {interface} ({len(aps)} gefunden)",
                box=box.ROUNDED,
                header_style="bold cyan",
                border_style="bright_black",
            )
            tbl.add_column("BSSID", style="yellow", no_wrap=True)
            tbl.add_column("Signal", justify="right", no_wrap=True)
            tbl.add_column("Freq (MHz)", justify="right", no_wrap=True)
            tbl.add_column("Sicherheit", no_wrap=True)
            tbl.add_column("SSID", style="bold white")

            for ap in aps:
                sig_val = ap.get("signal_dbm")
                if sig_val is None:
                    sig_str = "[dim]n/a[/dim]"
                elif sig_val >= -60:
                    sig_str = f"[green]{sig_val:.1f} dBm[/green]"
                elif sig_val >= -75:
                    sig_str = f"[yellow]{sig_val:.1f} dBm[/yellow]"
                else:
                    sig_str = f"[red]{sig_val:.1f} dBm[/red]"

                freq = str(ap["freq_mhz"]) if ap.get("freq_mhz") else "n/a"
                if ap.get("has_rsn_or_wpa"):
                    sec = "[dim]WPA/RSN[/dim]"
                elif ap.get("has_privacy"):
                    sec = "[yellow]WEP/Priv[/yellow]"
                else:
                    sec = "[bold green]OFFEN[/bold green]"

                tbl.add_row(ap["bssid"], sig_str, freq, sec, ap.get("ssid") or "<versteckt>")

            self._console.print(tbl)
            self.print_info(f"Ziel-SSID & BSSID in {config_path} eintragen (Scope-Lock).")
            return

        print(f"=== Sichtbare WLAN-APs auf {interface} ({len(aps)} gefunden) ===")
        for ap in aps:
            sec = "WPA/RSN" if ap.get("has_rsn_or_wpa") else ("WEP/Priv" if ap.get("has_privacy") else "OFFEN")
            print(f"  {ap['bssid']}  {ap.get('signal_dbm')} dBm  {ap.get('freq_mhz')} MHz  {sec:<8}  {ap.get('ssid')}")

    def print_diff_report(self, diff_data: dict[str, Any]) -> None:
        """Rendert den Vergleich zweier Durchläufe (`dlm-network diff`)."""
        ra = diff_data["run_a"]
        rb = diff_data["run_b"]
        if self._console is None:
            print(f"=== dlm-network diff: {ra['run_id']} -> {rb['run_id']} ===")
            print(f"  Hosts: +{len(diff_data['hosts']['added'])} / -{len(diff_data['hosts']['removed'])}")
            print(f"  Ports: +{len(diff_data['open_ports']['added'])} / -{len(diff_data['open_ports']['removed'])}")
            if "flows" in diff_data:
                print(f"  Flows: +{len(diff_data['flows']['added'])} / -{len(diff_data['flows']['removed'])}")
            if "tls_snis" in diff_data:
                print(f"  SNIs : +{len(diff_data['tls_snis']['added'])} / -{len(diff_data['tls_snis']['removed'])}")
            print(f"  Flags: +{len(diff_data['ctf_flags']['added'])} / -{len(diff_data['ctf_flags']['removed'])}")
            return

        tbl = Table(
            title=f"dlm-network Diff · {ra['run_id']}  →  {rb['run_id']}",
            box=box.ROUNDED,
            header_style="bold cyan",
            border_style="bright_black",
            expand=True,
        )
        tbl.add_column("Kategorie", style="bold", width=22)
        tbl.add_column("Hinzugekommen (+)", style="green")
        tbl.add_column("Entfernt (-)", style="red")

        tbl.add_row(
            "Passive Hosts",
            ", ".join(f"{h['ip']} ({h['mac']})" for h in diff_data["hosts"]["added"][:8]) or "–",
            ", ".join(f"{h['ip']} ({h['mac']})" for h in diff_data["hosts"]["removed"][:8]) or "–",
        )
        tbl.add_row(
            "Offene Ports",
            ", ".join(diff_data["open_ports"]["added"][:10]) or "–",
            ", ".join(diff_data["open_ports"]["removed"][:10]) or "–",
        )
        tbl.add_row(
            "VLANs",
            ", ".join(diff_data["vlans"]["added"]) or "–",
            ", ".join(diff_data["vlans"]["removed"]) or "–",
        )
        tbl.add_row(
            "CTF-Flags",
            ", ".join(diff_data["ctf_flags"]["added"][:6]) or "–",
            ", ".join(diff_data["ctf_flags"]["removed"][:6]) or "–",
        )
        tbl.add_row(
            "Credentials (Passiv)",
            f"{len(diff_data['credentials']['added'])} neu" if diff_data["credentials"]["added"] else "–",
            f"{len(diff_data['credentials']['removed'])} weg" if diff_data["credentials"]["removed"] else "–",
        )
        tbl.add_row(
            "DNS-Queries",
            ", ".join(diff_data["dns_queries"]["added"][:6]) or "–",
            ", ".join(diff_data["dns_queries"]["removed"][:6]) or "–",
        )
        if "flows" in diff_data:
            tbl.add_row(
                "Netzwerk-Flows",
                ", ".join(diff_data["flows"]["added"][:5]) or "–",
                ", ".join(diff_data["flows"]["removed"][:5]) or "–",
            )
        if "tls_snis" in diff_data:
            tbl.add_row(
                "TLS-SNIs",
                ", ".join(diff_data["tls_snis"]["added"][:6]) or "–",
                ", ".join(diff_data["tls_snis"]["removed"][:6]) or "–",
            )
        if "pcap_metrics" in diff_data:
            pm = diff_data["pcap_metrics"]
            tbl.add_row("Paket-Delta", f"A={pm['packets_a']} → B={pm['packets_b']}", f"Δ {pm['packets_b'] - pm['packets_a']:+d}")
        self._console.print(tbl)

        if diff_data["dhcp_changes"]:
            dtbl = Table(title="Geänderte DHCP-/Netzwerkparameter", box=box.SIMPLE_HEAVY, header_style="bold yellow")
            dtbl.add_column("Feld", style="bold")
            dtbl.add_column("Vorher (A)")
            dtbl.add_column("Nachher (B)")
            for ch in diff_data["dhcp_changes"]:
                dtbl.add_row(str(ch["field"]), str(ch["before"]), str(ch["after"]))
            self._console.print(dtbl)

    def print_decision_tree(self, catalog: list[dict[str, str]]) -> None:
        """Zeigt alle Entscheidungsbaum-Zweige für `dlm-network auto --show-tree` an."""
        if self._console is None:
            for item in catalog:
                print(f"  [{item['id']:<4}] ({item['stage']}) {item['name']}: {item['condition']} -> {item['actions']}")
            return
        tbl = Table(
            title=f"dlm-network v{self.version} · Adaptiver Entscheidungsbaum ({len(catalog)} Zweige)",
            box=box.ROUNDED,
            header_style="bold cyan",
            border_style="bright_black",
            expand=True,
        )
        tbl.add_column("Zweig", style="bold green", width=6, no_wrap=True)
        tbl.add_column("Phase", style="yellow", width=22)
        tbl.add_column("Bedingung / Scan-Ergebnis")
        tbl.add_column("Automatische Durchführung")
        for item in catalog:
            tbl.add_row(item["id"], item["stage"], item["condition"], item["actions"])
        self._console.print(tbl)

    def print_orchestration_plan(self, plan: Any) -> None:
        """Zeigt das geplante Routing für `dlm-network auto --plan-only` an."""
        if self._console is None:
            print(f"=== dlm-network auto plan: {plan.input_kind} | Branches={plan.matched_branches} ===")
            for r in plan.reasons:
                print(f"  - {r}")
            return
        body = (
            f"[bold]Eingabetyp:[/bold] [cyan]{plan.input_kind}[/cyan]\n"
            f"[bold]Primärzweig:[/bold] [bold green]{plan.primary_branch}[/bold green]  "
            f"([dim]Alle erkannten Zweige: {', '.join(plan.matched_branches)}[/dim])\n"
            f"[bold]Ziel:[/bold] {plan.target_display}\n"
            f"[bold]Begründung:[/bold] {'; '.join(plan.reasons)}"
        )
        if plan.selected_plugins:
            body += f"\n[bold]Selektierte Plugins ({len(plan.selected_plugins)}):[/bold] {', '.join(plan.selected_plugins)}"
        self._console.print(Panel(body, title="[bold]dlm-network auto · Ablaufplan (--plan-only)[/bold]", border_style="cyan", box=box.ROUNDED))

    def print_orchestration_trace(self, orch: dict[str, Any]) -> None:
        """Rendert den Entscheidungs-Audit-Trail eines `dlm-network auto`-Laufs."""
        steps = orch.get("decision_trace", [])
        if not steps:
            return
        if self._console is None:
            print(f"=== Adaptive Orchestrierung ({orch.get('primary_branch')}) ===")
            for s in steps:
                print(f"  [{s['branch_id']}] {s['status']:<8} {s['decision']} — {s['reason']}")
            return
        tbl = Table(
            title=f"Adaptive Orchestrierung · Entscheidungs-Trace ({orch.get('primary_branch')} · {orch.get('total_duration_sec', 0):.2f} s)",
            box=box.ROUNDED,
            header_style="bold cyan",
            border_style="bright_black",
            expand=True,
        )
        tbl.add_column("Zweig", style="bold green", width=10, no_wrap=True)
        tbl.add_column("Phase", style="cyan", width=26)
        tbl.add_column("Status", width=10, no_wrap=True)
        tbl.add_column("Entscheidung & Begründung")
        tbl.add_column("Detail", style="dim")
        for s in steps:
            st = s.get("status", "EXECUTED")
            st_fmt = f"[bold green]{st}[/bold green]" if st == "EXECUTED" else (f"[yellow]{st}[/yellow]" if st == "ADVISORY" else (f"[red]{st}[/red]" if st == "ERROR" else f"[dim]{st}[/dim]"))
            tbl.add_row(s["branch_id"], s["stage"], st_fmt, f"{s['decision']} — {s['reason']}", s.get("detail") or "–")
        self._console.print(tbl)

    def print_suite_status(self, tools: list[dict[str, Any]], bundle: Optional[dict[str, str]] = None) -> None:
        """Zeigt Status der Post-Capture-Analyse-Suite (Wireshark/Suricata/Zeek/Zui/jq)."""
        if self._console is None:
            print("=== Post-Capture Analyse-Suite ===")
            for t in tools:
                st = "OK" if t["installed"] else "FEHLT"
                print(f"  [{st:<5}] {t['tool']:<14} {t['role']} ({t['path'] or t['install_hint']})")
            if bundle:
                for k, v in bundle.items():
                    print(f"  {k}: {v}")
            return
        tbl = Table(
            title=f"dlm-network v{self.version} · Post-Capture Analyse-Suite",
            box=box.ROUNDED,
            header_style="bold cyan",
            border_style="bright_black",
            expand=True,
        )
        tbl.add_column("Tool", style="bold white", width=15, no_wrap=True)
        tbl.add_column("Status", width=10, no_wrap=True)
        tbl.add_column("Aufgabe")
        tbl.add_column("Pfad / Installation", style="dim")
        for t in tools:
            st = "[bold green]✔ OK[/bold green]" if t["installed"] else "[yellow]– OPT[/yellow]"
            tbl.add_row(t["tool"], st, t["role"], t["path"] or t["install_hint"])
        self._console.print(tbl)
        if bundle:
            self.print_info(f"Suite-Handoff-Sheet erstellt: {bundle.get('suite_handoff_md')}")
            self.print_info(f"Wireshark-Filterliste: {bundle.get('suite_wireshark_filters')}")

    def print_presets(self, presets: dict[str, dict[str, Any]]) -> None:
        """Zeigt alle verfügbaren Scan- & Forensik-Presets an (`dlm-network presets`)."""
        if self._console is None:
            for name, spec in sorted(presets.items()):
                print(f"  {name:<15} : {spec.get('description', '')}")
            return
        tbl = Table(
            title=f"dlm-network v{self.version} · Verfügbare Presets (--preset)",
            box=box.ROUNDED,
            header_style="bold cyan",
            border_style="bright_black",
            expand=True,
        )
        tbl.add_column("Preset", style="bold green", width=16, no_wrap=True)
        tbl.add_column("Modus / Profil", style="yellow", width=22, no_wrap=True)
        tbl.add_column("Beschreibung")
        for name, spec in sorted(presets.items()):
            mp = f"{spec.get('mode', 'config')} / {spec.get('profile', 'config')}"
            tbl.add_row(name, mp, spec.get("description", ""))
        self._console.print(tbl)

    def print_batch_triage(self, rows: list[dict[str, Any]]) -> None:
        """Rendert die Master-Triage-Matrix für `dlm-network batch <dir>`."""
        if self._console is None:
            for r in rows:
                print(f"  {r['file']}: pkts={r['packets']} flags={r['flags']} creds={r['creds']} alerts={r['alerts']}")
            return
        tbl = Table(
            title=f"dlm-network v{self.version} · Batch-PCAP-Triage-Matrix ({len(rows)} Dateien)",
            box=box.ROUNDED,
            header_style="bold cyan",
            expand=True,
        )
        tbl.add_column("PCAP-Datei", style="bold white")
        tbl.add_column("Pakete", justify="right")
        tbl.add_column("Hosts", justify="right")
        tbl.add_column("Flags/Dec", justify="right", style="bold green")
        tbl.add_column("Creds", justify="right", style="yellow")
        tbl.add_column("Carved/VoIP/Mail", justify="right")
        tbl.add_column("Rule-Alerts", justify="right", style="red")
        for r in rows:
            tbl.add_row(
                r["file"],
                str(r["packets"]),
                str(r["hosts"]),
                str(r["flags"]),
                str(r["creds"]),
                f"{r['carved']}/{r['voip']}/{r['mail']}",
                str(r["alerts"]),
            )
        self._console.print(tbl)

    def print_db_query_results(self, qdata: dict[str, Any]) -> None:
        """Rendert Suchergebnisse aus der SQLite-Asset-Wissensbasis (`dlm-network query`)."""
        st = qdata.get("stats", {})
        if self._console is None:
            print(f"=== dlm-network DB Stats: {st} ===")
            print(f"  Assets: {len(qdata.get('assets', []))} | Ports: {len(qdata.get('ports', []))} | Flags: {len(qdata.get('flags', []))}")
            return

        self._console.print(
            Panel(
                f"Runs: [bold cyan]{st.get('runs', 0)}[/bold cyan]  |  IPs: [bold green]{st.get('unique_ips', 0)}[/bold green]  |  "
                f"MACs: [bold]{st.get('unique_macs', 0)}[/bold]  |  Ports: [bold yellow]{st.get('open_ports', 0)}[/bold yellow]  |  "
                f"SNIs: [bold]{st.get('snis', 0)}[/bold]  |  Flags: [bold green]{st.get('flags', 0)}[/bold green]",
                title=f"[bold]dlm-network v{self.version} · SQLite-Asset-Wissensbasis[/bold]",
                border_style="cyan",
                box=box.ROUNDED,
            )
        )
        if qdata.get("assets"):
            at = Table(title="Gefundene Assets", box=box.SIMPLE_HEAVY, header_style="bold cyan", expand=True)
            at.add_column("IP", style="cyan")
            at.add_column("MAC", style="yellow")
            at.add_column("Hersteller")
            at.add_column("OS")
            at.add_column("Seen", justify="right")
            at.add_column("Zuletzt gesehen", style="dim")
            for a in qdata["assets"][:30]:
                at.add_row(a["ip"], a["mac"], a.get("vendor") or "–", a.get("os_guess") or "–", str(a.get("seen_count", 1)), str(a.get("last_seen", ""))[:19])
            self._console.print(at)
        if qdata.get("ports"):
            pt = Table(title="Gefundene Ports", box=box.SIMPLE_HEAVY, header_style="bold green")
            pt.add_column("IP", style="cyan")
            pt.add_column("Port/Proto", style="bold green")
            pt.add_column("Dienst")
            pt.add_column("Zuletzt gesehen", style="dim")
            for p in qdata["ports"][:30]:
                pt.add_row(p["ip"], f"{p['port']}/{p['protocol']}", p.get("service") or "–", str(p.get("last_seen", ""))[:19])
            self._console.print(pt)
        if qdata.get("snis"):
            stbl = Table(title="Gefundene TLS-SNIs", box=box.SIMPLE_HEAVY, header_style="bold magenta")
            stbl.add_column("SNI", style="cyan")
            stbl.add_column("Ziel-IP")
            stbl.add_column("Zuletzt gesehen", style="dim")
            for s in qdata["snis"][:30]:
                stbl.add_row(s["sni"], s["ip"], str(s.get("last_seen", ""))[:19])
            self._console.print(stbl)
        if qdata.get("flags"):
            ft = Table(title="Gespeicherte CTF-Flags", box=box.SIMPLE_HEAVY, header_style="bold green")
            ft.add_column("Flag", style="bold green")
            ft.add_column("Quelle")
            ft.add_column("Run-ID", style="dim")
            for f in qdata["flags"][:20]:
                ft.add_row(f["flag_value"], f.get("source") or "–", f.get("run_id") or "–")
            self._console.print(ft)

    def print_summary_dashboard(self, summary: dict[str, Any], report_files: dict[str, str]) -> None:
        meta = summary.get("metadata", {})
        phases = summary.get("phases", {})
        dhcp = summary.get("dhcp", {})
        passive = summary.get("passive_capture", {})
        probes = summary.get("metadata_probe", {})
        http_p = probes.get("http_probe", {})
        tls_p = probes.get("tls_probe", {})
        port_p = probes.get("port_scan", {})
        bm = passive.get("broadcast_multicast", {})
        plugins = passive.get("ctf_plugins", {})

        overall = meta.get("overall_status", "UNKNOWN")
        overall_style, overall_icon = STATUS_STYLES.get(overall, ("white", "•"))

        if self._console is None:
            print(f"\n=== Zusammenfassung ({meta.get('run_id')}) : {overall} ===")
            for k, v in report_files.items():
                print(f"  {k}: {v}")
            return

        self._console.print()

        # 1. Phasen-Tabelle (nur wenn Phasen vorhanden)
        if phases:
            p_tbl = Table(title="Phasenübersicht", box=box.SIMPLE_HEAVY, header_style="bold cyan", expand=True)
            p_tbl.add_column("Phase", style="bold white", width=28, no_wrap=True)
            p_tbl.add_column("Status", width=11, no_wrap=True)
            p_tbl.add_column("Dauer", justify="right", width=8, no_wrap=True)
            p_tbl.add_column("Details", style="dim")

            phase_names = [
                ("phase_1", "1 · Schnittstelle & Modus"),
                ("phase_2", "2 · Anbindung & DHCP"),
                ("phase_3", "3 · PCAP & CTF-Analyzer"),
                ("phase_4", "4 · Probes & Active Recon"),
                ("phase_5", "5 · Bereinigung & Rollback"),
            ]
            for key, label in phase_names:
                if key not in phases:
                    continue
                p = phases[key]
                st = p.get("status", "SKIPPED")
                st_style, st_icon = STATUS_STYLES.get(st, ("white", "•"))
                dur = f"{p.get('duration_sec', 0.0):.2f} s"
                p_tbl.add_row(label, f"[{st_style}]{st_icon} {st}[/{st_style}]", dur, p.get("message", "–"))
            self._console.print(p_tbl)

        # 2. KPI & CTF-Funde
        kpi_tbl = Table(
            title="Diagnose- & CTF-Kennzahlen",
            box=box.ROUNDED,
            header_style="bold magenta",
            border_style="bright_black",
            expand=True,
        )
        kpi_tbl.add_column("Bereich", style="bold", width=26)
        kpi_tbl.add_column("Ergebnis")

        if dhcp:
            ip_str = dhcp.get("assigned_ip") or "–"
            cidr_str = dhcp.get("subnet_cidr") or "–"
            gw_str = ", ".join(dhcp.get("gateways") or []) or "–"
            dns_str = ", ".join(dhcp.get("dns_servers") or []) or "–"
            opt_cnt = len(dhcp.get("pcap_analysis", {}).get("options", []))
            kpi_tbl.add_row(
                "Netzwerk & DHCP",
                f"IP [cyan]{ip_str}[/cyan] ({cidr_str}) | GW [yellow]{gw_str}[/yellow] | DNS [yellow]{dns_str}[/yellow] | {opt_cnt} DHCP-Optionen",
            )

        pkt_cnt = passive.get("stats", {}).get("total_packets", 0)
        host_cnt = len(passive.get("passive_hosts", []))
        proto_summary = (
            f"mDNS={len(bm.get('mdns', []))} · SSDP={len(bm.get('ssdp', []))} · "
            f"LLDP={len(bm.get('lldp', []))} · CDP={len(bm.get('cdp', []))} · RA={len(bm.get('ipv6_ra', []))}"
        )
        kpi_tbl.add_row("PCAP-Basis", f"[bold]{pkt_cnt}[/bold] Pakete | [bold]{host_cnt}[/bold] Hosts | {proto_summary}")

        if plugins:
            flags_cnt = plugins.get("flag_scanner", {}).get("count", 0)
            creds_cnt = plugins.get("credentials", {}).get("count", 0)
            dns_ex = len(plugins.get("covert_channels", {}).get("dns_exfil_suspects", []))
            icmp_ex = len(plugins.get("covert_channels", {}).get("icmp_anomalies", []))
            vlans_cnt = len(plugins.get("l2_routing", {}).get("vlans", []))
            rout_cnt = len(plugins.get("l2_routing", {}).get("routing_protocols", []))
            anom_cnt = plugins.get("anomalies", {}).get("total_anomalies", 0)
            obj_cnt = plugins.get("object_exporter", {}).get("count", 0)
            carved_cnt = plugins.get("stream_carver", {}).get("carved_count", 0)
            ja3_cnt = len(plugins.get("passive_fingerprinting", {}).get("tls", {}).get("ja3_clients", []))
            os_cnt = len(plugins.get("passive_fingerprinting", {}).get("os_fingerprints", []))
            v6_cnt = plugins.get("ipv6_recon", {}).get("host_count", 0)
            iot_cnt = plugins.get("iot_ot", {}).get("total_findings", 0)
            hw_mr_hid = passive.get("hardware_sensors", {}).get("esp32_marauder", {}).get("hidden_ap_count", 0)
            hid_cnt = max(len(plugins.get("wifi_frames", {}).get("revealed_hidden_ssids", [])), hw_mr_hid)
            hid_lbl = f"{hid_cnt}(H1)" if (hw_mr_hid and hw_mr_hid >= len(plugins.get("wifi_frames", {}).get("revealed_hidden_ssids", []))) else str(hid_cnt)
            flag_style = "bold green" if flags_cnt else "dim"
            kpi_tbl.add_row(
                "CTF-Analyzer (25 Plugins)",
                f"[{flag_style}]Flags={flags_cnt}[/{flag_style}] | Creds={creds_cnt} | "
                f"Covert(DNS={dns_ex}, ICMP={icmp_ex}) | Carved={carved_cnt} | Objekte={obj_cnt} | "
                f"OS={os_cnt} | JA3={ja3_cnt} | IPv6={v6_cnt} | IoT/OT={iot_cnt} | VLANs={vlans_cnt} | "
                f"HiddenSSID={hid_lbl} | Anomalien={anom_cnt}",
            )
            advisor = summary.get("recon_advisor", {})
            if advisor:
                rl = advisor.get("risk_level", "INFO")
                rscore = advisor.get("overall_risk_score", 0)
                cnts = advisor.get("counts_by_severity", {})
                rstyle = "bold red" if rl in ("CRITICAL", "HIGH") else ("bold yellow" if rl == "MEDIUM" else "bold green")
                kpi_tbl.add_row(
                    "Recon-Advisor & Risk",
                    f"[{rstyle}]{rl} ({rscore}/100)[/{rstyle}] | "
                    f"HIGH={cnts.get('HIGH', 0)} · MED={cnts.get('MEDIUM', 0)} · LOW={cnts.get('LOW', 0)} · INFO={cnts.get('INFO', 0)}",
                )
                fval = summary.get("finding_validation", {})
                if fval and fval.get("total_findings"):
                    cv = fval.get("counts_by_verdict", {})
                    kpi_tbl.add_row(
                        "Finding-Investigation",
                        f"Bereinigt: [bold]{fval.get('adjusted_risk_level')} ({fval.get('adjusted_risk_score')}/100)[/bold] | "
                        f"Bestätigt={cv.get('CONFIRMED', 0)} · FP={cv.get('LIKELY_FALSE_POSITIVE', 0)} · "
                        f"Prüfen={cv.get('NEEDS_MANUAL_REVIEW', 0)} · Kontext={cv.get('BENIGN_CONTEXT', 0)}",
                    )
                top_f = [f for f in advisor.get("findings", []) if f["severity"] in ("HIGH", "MEDIUM")][:3]
                if top_f:
                    kpi_tbl.add_row(
                        "Priorisierte Funde",
                        " ; ".join(f"[{f['severity']}] {f['title']} ({f['target']})" for f in top_f),
                    )
            assets = summary.get("correlated_assets", [])
            if assets:
                kpi_tbl.add_row(
                    "Korrelierte Assets",
                    f"[bold cyan]{len(assets)} Host-Profile[/bold cyan] | Forensik-Timeline: {len(summary.get('forensic_timeline', []))} Events",
                )
            flag_matches = plugins.get("flag_scanner", {}).get("matches", [])
            if flag_matches:
                preview = ", ".join(m["match"] for m in flag_matches[:5])
                kpi_tbl.add_row("Gefundene Flags", f"[bold green]{preview}[/bold green]")

        if http_p:
            cp_det = http_p.get("captive_portal_detected")
            cp_badge = "[bold yellow]Ja[/bold yellow]" if cp_det else "[green]Nein[/green]"
            tls_cn = tls_p.get("common_name") if tls_p.get("inspected") else "keine HTTPS-Prüfung"
            kpi_tbl.add_row(
                "Captive Portal & TLS",
                f"Portal: {cp_badge} | HTTP: [cyan]{http_p.get('http_status_code', '–')}[/cyan] | TLS-CN: [dim]{tls_cn}[/dim]",
            )

        ps_hosts = port_p.get("hosts", [])
        if ps_hosts:
            open_entries = [
                f"{h['ip']}:{op['port']}/{op.get('service', '?')}"
                for h in ps_hosts
                for op in h.get("open_ports", [])
            ]
            ports_text = (
                f"[bold green]{len(open_entries)} offen[/bold green] ({', '.join(open_entries[:8])})"
                if open_entries
                else "[dim]keine offenen Ports[/dim]"
            )
            kpi_tbl.add_row("TCP-Port-Check", f"{len(ps_hosts)} Host(s) geprüft | {ports_text}")

        hw_mr = passive.get("hardware_sensors", {}).get("esp32_marauder", {})
        if hw_mr:
            bc = hw_mr.get("band_counts", {})
            kpi_tbl.add_row(
                "Hardware-Sensor (H1)",
                f"APs=[bold]{hw_mr.get('ap_count', 0)}[/bold] (2,4G={bc.get('2,4 GHz', 0)}, 5G={bc.get('5 GHz', 0)}, "
                f"hidden={hw_mr.get('hidden_ap_count', 0)}) | BLE=[bold]{hw_mr.get('ble_count', 0)}[/bold] "
                f"(benannt={hw_mr.get('named_ble_count', 0)}) | Probes={hw_mr.get('probe_count', 0)} | "
                f"Zyklen={hw_mr.get('cycles_completed', 0)}",
            )

        tpost = summary.get("tshark_postprocess", {})
        if tpost and tpost.get("enabled"):
            kpi_tbl.add_row(
                "TShark Post-Process (B5)",
                f"Conv(IP={tpost.get('ip_conversations', 0)}, TCP={tpost.get('tcp_conversations', 0)}, "
                f"UDP={tpost.get('udp_conversations', 0)}) | TLS-SNIs={tpost.get('unique_tls_snis', 0)} | "
                f"Expert-Warn={tpost.get('expert_warning_lines', 0)}",
            )

        rf_corr = summary.get("rf_lan_correlation", {})
        if rf_corr and rf_corr.get("physical_ap_count", 0) > 0:
            kpi_tbl.add_row(
                "RF ↔ LAN Korrelation",
                f"[bold cyan]{rf_corr.get('physical_ap_count', 0)} physische APs[/bold cyan] "
                f"({rf_corr.get('total_bssids', 0)} BSSIDs) | Exact-MAC={len(rf_corr.get('exact_mac_matches', []))} | "
                f"OUI-Overlap={len(rf_corr.get('oui_overlaps', []))}",
            )

        pb = summary.get("purple_blue_intel", {})
        if pb:
            kpi_tbl.add_row(
                "Purple/Blue & DFIR (B6)",
                f"ATT&CK={len(pb.get('attack_mapping', []))} | IOCs={pb.get('ioc_count', 0)} | "
                f"STIX={pb.get('stix_indicator_count', 0)} | Manifest={pb.get('manifest_file_count', 0)} Dateien",
            )

        cont = summary.get("metadata", {}).get("continuation", {})
        if cont.get("continued"):
            dl = cont.get("latest_delta", {})
            kpi_tbl.add_row(
                "Fortsetzung (C7)",
                f"Sessions={cont.get('session_count', 2)} | Delta: +{dl.get('packet_delta', 0)} Pkts · "
                f"+{dl.get('new_hosts_count', 0)} Hosts · +{dl.get('new_aps_count', 0)} APs · "
                f"+{dl.get('new_ble_count', 0)} BLE · +{dl.get('new_open_ports_count', 0)} Ports",
            )

        rf_spec = summary.get("rf_spectrum", {})
        if rf_spec and rf_spec.get("total_bands"):
            kpi_tbl.add_row(
                "RF-Spektrum (Multi-Band)",
                f"[bold cyan]{rf_spec.get('active_bands', 0)}/{rf_spec.get('total_bands', 12)} Bänder[/bold cyan] "
                f"mit Funden (Static Sub-GHz={rf_spec.get('static_subghz_count', 0)})",
            )

        sruns = summary.get("suite_runs", {})
        if sruns and sruns.get("enabled"):
            sr_s = sruns.get("suricata") or {}
            sr_z = sruns.get("zeek") or {}
            kpi_tbl.add_row(
                "Externe Suite (B7)",
                f"Suricata={sr_s.get('status')} (Alerts={sr_s.get('alerts', 0)}, Events={sr_s.get('events_total', 0)}) | "
                f"Zeek={sr_z.get('status')} (Logs={sr_z.get('log_files', 0)}) | "
                f"Tools={len(sruns.get('tools_installed', []))}",
            )

        sval = summary.get("run_self_validation", {})
        if sval:
            sv_style = "bold green" if sval.get("ok") else "bold red"
            sv_lbl = "✔ OK" if sval.get("ok") else "✖ FEHLER"
            kpi_tbl.add_row(
                "Self-Validation",
                f"[{sv_style}]{sv_lbl}[/{sv_style}] | Reports={sval.get('reports_checked', 0)} "
                f"(fehlend={len(sval.get('reports_missing', []))}) | "
                f"SHA-256={sval.get('manifest_verified', 0)} OK / {sval.get('manifest_failed', 0)} Fail",
            )

        self._console.print(kpi_tbl)

        # 3. Artefakte-Panel
        out_text = Text()
        out_text.append("Gesamtstatus: ", style="bold")
        out_text.append(f"{overall_icon} {overall}\n", style=overall_style)
        for label, key in [
            ("Markdown-Report", "markdown_report"),
            ("PDF-Report (A4)", "pdf_report"),
            ("Interactive UI", "interactive_html_report"),
            ("HTML-Report", "html_report"),
            ("JSON-Daten", "summary_json"),
        ]:
            if report_files.get(key):
                out_text.append(f"  {label:<16}: ", style="bold dim")
                out_text.append(f"{report_files[key]}\n", style="cyan")

        self._console.print(
            Panel(
                out_text,
                title="[bold]Erzeugte Artefakte[/bold]",
                border_style="green" if overall in ("OK", "DRY_RUN_OK") else "yellow",
                box=box.ROUNDED,
            )
        )
