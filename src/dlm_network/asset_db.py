"""Lokale SQLite-Asset-Datenbank & Baseline-Alerting (`data/dlm_network.db`) für dlm-network v5.

Indexiert automatisch jeden dlm-Durchlauf (`run`, `analyze`, `import-nmap`), verfolgt
`first_seen` / `last_seen` pro Host, MAC, Port, TLS-SNI und CTF-Flag, erkennt neue
Hosts/MAC-Wechsel/Ports gegenüber der historischen Baseline und bedient `dlm-network query`.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    mode TEXT,
    profile TEXT,
    interface TEXT,
    started_at TEXT,
    overall_status TEXT,
    summary_path TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    ip TEXT NOT NULL,
    mac TEXT NOT NULL,
    vendor TEXT,
    os_guess TEXT,
    hostnames TEXT,
    roles TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (ip, mac)
);
CREATE TABLE IF NOT EXISTS ports (
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    service TEXT,
    banner TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (ip, port, protocol)
);
CREATE TABLE IF NOT EXISTS snis (
    sni TEXT NOT NULL,
    ip TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (sni, ip)
);
CREATE TABLE IF NOT EXISTS flags (
    flag_value TEXT PRIMARY KEY,
    source TEXT,
    run_id TEXT,
    first_seen TEXT NOT NULL
);
"""


class AssetDatabase:
    """Kapselt die persistente SQLite-Wissensbasis unter `data/dlm_network.db`."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def ingest_summary(self, summary: dict[str, Any]) -> dict[str, Any]:
        """Speichert einen Durchlauf und meldet Abweichungen (neue Hosts, MAC-Wechsel, neue Ports, neue Flags)."""
        meta = summary.get("metadata", {})
        run_id = str(meta.get("run_id") or datetime.now().strftime("%Y%m%d_%H%M%S"))
        ts = str(meta.get("started_at") or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"))
        refs = summary.get("raw_references", {})

        alerts: dict[str, list[Any]] = {
            "new_hosts": [],
            "mac_changes": [],
            "new_ports": [],
            "new_flags": [],
        }

        with self._connect() as conn:
            # Vorhandene Baseline-Anzahl prüfen (beim allerersten Run keine "Alert-Flut")
            prior_runs = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            has_baseline = prior_runs > 0

            conn.execute(
                "INSERT OR REPLACE INTO runs (run_id, mode, profile, interface, started_at, overall_status, summary_path) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    meta.get("mode", ""),
                    meta.get("profile", ""),
                    meta.get("interface", ""),
                    ts,
                    meta.get("overall_status", ""),
                    refs.get("summary_json", ""),
                ),
            )

            # 1. Assets indexieren
            assets = summary.get("correlated_assets") or []
            if not assets:
                # Fallback für ältere v2/v3 Summaries ohne correlated_assets
                for h in summary.get("passive_capture", {}).get("passive_hosts", []):
                    assets.append(
                        {
                            "ip": h.get("ip", ""),
                            "macs": [h.get("mac", "")] if h.get("mac") else [],
                            "vendor": h.get("vendor", ""),
                            "os_guess": "–",
                            "hostnames": [],
                            "roles": [],
                            "open_tcp_ports": [],
                            "open_udp_ports": [],
                        }
                    )

            for a in assets:
                ip_s = str(a.get("ip", "")).strip()
                if not ip_s:
                    continue
                macs = a.get("macs") or ["unknown"]
                vendor = str(a.get("vendor") or "")
                os_g = str(a.get("os_guess") or "")
                hnames = json.dumps(a.get("hostnames") or [], ensure_ascii=False)
                roles = json.dumps(a.get("roles") or [], ensure_ascii=False)

                existing_macs = {
                    r["mac"] for r in conn.execute("SELECT mac FROM assets WHERE ip = ?", (ip_s,)).fetchall()
                }
                for mac in macs:
                    mac_l = str(mac).lower()
                    row = conn.execute("SELECT seen_count FROM assets WHERE ip = ? AND mac = ?", (ip_s, mac_l)).fetchone()
                    if row is None:
                        if has_baseline:
                            if existing_macs and mac_l != "unknown":
                                alerts["mac_changes"].append({"ip": ip_s, "old_macs": sorted(existing_macs), "new_mac": mac_l})
                            else:
                                alerts["new_hosts"].append({"ip": ip_s, "mac": mac_l, "vendor": vendor})
                        conn.execute(
                            "INSERT INTO assets (ip, mac, vendor, os_guess, hostnames, roles, first_seen, last_seen, seen_count) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)",
                            (ip_s, mac_l, vendor, os_g, hnames, roles, ts, ts),
                        )
                    else:
                        conn.execute(
                            "UPDATE assets SET vendor = COALESCE(NULLIF(?, ''), vendor), "
                            "os_guess = COALESCE(NULLIF(?, '–'), os_guess), hostnames = ?, roles = ?, "
                            "last_seen = ?, seen_count = seen_count + 1 WHERE ip = ? AND mac = ?",
                            (vendor, os_g, hnames, roles, ts, ip_s, mac_l),
                        )

            # 2. Offene Ports indexieren
            for h in summary.get("metadata_probe", {}).get("port_scan", {}).get("hosts", []):
                ip_s = h.get("ip", "")
                for op in h.get("open_ports", []):
                    pnum = int(op["port"])
                    proto = str(op.get("protocol", "tcp"))
                    svc = str(op.get("service", ""))
                    exists = conn.execute(
                        "SELECT 1 FROM ports WHERE ip = ? AND port = ? AND protocol = ?",
                        (ip_s, pnum, proto),
                    ).fetchone()
                    if exists is None:
                        if has_baseline:
                            alerts["new_ports"].append(f"{ip_s}:{pnum}/{proto} ({svc})")
                        conn.execute(
                            "INSERT INTO ports (ip, port, protocol, service, banner, first_seen, last_seen) "
                            "VALUES (?, ?, ?, ?, '', ?, ?)",
                            (ip_s, pnum, proto, svc, ts, ts),
                        )
                    else:
                        conn.execute(
                            "UPDATE ports SET service = COALESCE(NULLIF(?, ''), service), last_seen = ? "
                            "WHERE ip = ? AND port = ? AND protocol = ?",
                            (svc, ts, ip_s, pnum, proto),
                        )

            # 3. TLS SNIs indexieren
            plugins = summary.get("passive_capture", {}).get("ctf_plugins", {})
            sni_by_ip = plugins.get("passive_fingerprinting", {}).get("tls", {}).get("sni_by_ip", {})
            for ip_s, sni_list in sni_by_ip.items():
                for sni in sni_list:
                    conn.execute(
                        "INSERT INTO snis (sni, ip, first_seen, last_seen) VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(sni, ip) DO UPDATE SET last_seen = excluded.last_seen",
                        (sni, ip_s, ts, ts),
                    )

            # 4. Flags indexieren (aus flag_scanner & decoder_chain)
            all_flags: list[tuple[str, str]] = []
            for m in plugins.get("flag_scanner", {}).get("matches", []):
                if m.get("match"):
                    all_flags.append((str(m["match"]), str(m.get("source", "flag_scanner"))))
            for d in plugins.get("decoder_chain", {}).get("decoded_findings", []):
                if d.get("decoded"):
                    all_flags.append((str(d["decoded"]), f"decoder:{d.get('chain', '')}"))

            for fl_val, fl_src in all_flags:
                exists = conn.execute("SELECT 1 FROM flags WHERE flag_value = ?", (fl_val,)).fetchone()
                if exists is None:
                    alerts["new_flags"].append(fl_val)
                    conn.execute(
                        "INSERT INTO flags (flag_value, source, run_id, first_seen) VALUES (?, ?, ?, ?)",
                        (fl_val, fl_src, run_id, ts),
                    )

            conn.commit()

        return {
            "db_path": str(self.db_path),
            "had_baseline": has_baseline,
            "alerts": alerts,
        }

    def query(
        self,
        ip: Optional[str] = None,
        mac: Optional[str] = None,
        port: Optional[int] = None,
        sni: Optional[str] = None,
        only_flags: bool = False,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Führt strukturierte Querabfragen über alle gespeicherten Durchläufe aus."""
        with self._connect() as conn:
            res: dict[str, Any] = {"stats": self._stats_conn(conn), "assets": [], "ports": [], "snis": [], "flags": []}

            if only_flags:
                rows = conn.execute("SELECT * FROM flags ORDER BY first_seen DESC LIMIT ?", (limit,)).fetchall()
                res["flags"] = [dict(r) for r in rows]
                return res

            if port is not None:
                rows = conn.execute(
                    "SELECT * FROM ports WHERE port = ? ORDER BY last_seen DESC LIMIT ?", (int(port), limit)
                ).fetchall()
                res["ports"] = [dict(r) for r in rows]

            if sni:
                rows = conn.execute(
                    "SELECT * FROM snis WHERE sni LIKE ? ORDER BY last_seen DESC LIMIT ?", (f"%{sni}%", limit)
                ).fetchall()
                res["snis"] = [dict(r) for r in rows]

            if ip or mac or (port is None and not sni):
                clauses = []
                params: list[Any] = []
                if ip:
                    clauses.append("ip LIKE ?")
                    params.append(f"%{ip}%")
                if mac:
                    clauses.append("mac LIKE ?")
                    params.append(f"%{mac.lower()}%")
                where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
                rows = conn.execute(
                    f"SELECT * FROM assets {where} ORDER BY last_seen DESC LIMIT ?",
                    (*params, limit),
                ).fetchall()
                res["assets"] = [dict(r) for r in rows]

            flag_rows = conn.execute("SELECT * FROM flags ORDER BY first_seen DESC LIMIT 20").fetchall()
            res["flags"] = [dict(r) for r in flag_rows]
            return res

    def _stats_conn(self, conn: sqlite3.Connection) -> dict[str, int]:
        return {
            "runs": conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0],
            "unique_ips": conn.execute("SELECT COUNT(DISTINCT ip) FROM assets").fetchone()[0],
            "unique_macs": conn.execute("SELECT COUNT(DISTINCT mac) FROM assets WHERE mac != 'unknown'").fetchone()[0],
            "open_ports": conn.execute("SELECT COUNT(*) FROM ports").fetchone()[0],
            "snis": conn.execute("SELECT COUNT(*) FROM snis").fetchone()[0],
            "flags": conn.execute("SELECT COUNT(*) FROM flags").fetchone()[0],
        }

    def stats(self) -> dict[str, int]:
        with self._connect() as conn:
            return self._stats_conn(conn)
