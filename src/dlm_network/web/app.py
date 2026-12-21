"""FastAPI-Anwendung & WebSocket-Steuerung für die `dlm-network` Interactive Suite.

Security-Defaults:
- Standard-Bindung: `127.0.0.1:8787` (kein offenes `0.0.0.0` ohne explizite Freigabe)
- Auth per `DLM_API_TOKEN` (Bearer-Header oder `HttpOnly; SameSite=Strict` Session-Cookie)
- Konstantzeit-Token-Vergleich (`hmac.compare_digest`)
- Striktes `shell=False` über `ModuleRegistry` + `JobManager`
- Path-Traversal-Schutz auf allen Report-/Run-Zugriffen
- Security-Header (CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`)
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from dlm_network import __version__
from dlm_network.suite_platform import build_default_registry, detect_hardware_state
from dlm_network.suite_platform.job_manager import EventHub, JobManager
from dlm_network.suite_platform.security import (
    SECURITY_HEADERS,
    SESSION_COOKIE_NAME,
    resolve_api_token,
    safe_resolve_under,
    validate_safe_id,
    verify_token,
)
from dlm_network.web.schemas import LoginRequest, RunActionRequest

_WEB_DIR = Path(__file__).resolve().parent
_STATIC_DIR = _WEB_DIR / "static"
_TEMPLATE_INDEX = _WEB_DIR / "templates" / "index.html"
_REPORT_ALLOWED_EXTS = {".pdf", ".html", ".md", ".json"}


def _default_cli_bin() -> list[str]:
    return [sys.executable, "-m", "dlm_network.main"]


def _safe_run_summary_card(run_dir: Path) -> dict[str, Any]:
    """Extrahiert kompakte, sichere Kennzahlen aus `summary.json` für das Dashboard."""
    run_id = run_dir.name
    sp = run_dir / "summary.json"
    card: dict[str, Any] = {
        "run_id": run_id,
        "has_summary": sp.is_file(),
        "size_bytes": sp.stat().st_size if sp.is_file() else 0,
        "mtime": int(sp.stat().st_mtime) if sp.is_file() else int(run_dir.stat().st_mtime),
    }
    if not sp.is_file():
        return card
    try:
        s = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return card

    meta = s.get("metadata") or {}
    pc = s.get("passive_capture") or {}
    stats = pc.get("stats") or {}
    mr = (pc.get("hardware_sensors") or {}).get("esp32_marauder") or {}
    adv = s.get("recon_advisor") or {}
    fv = s.get("finding_validation") or {}
    sv = s.get("run_self_validation") or {}
    sr = s.get("suite_runs") or {}
    wids = s.get("wids_mitm_detection") or {}

    card.update(
        {
            "timestamp": meta.get("timestamp") or run_id,
            "mode": meta.get("mode") or "–",
            "profile": meta.get("profile") or "–",
            "packets": int(stats.get("packet_count") or stats.get("total_packets") or 0),
            "hosts": len(pc.get("passive_hosts") or []),
            "risk_level": adv.get("risk_level") or "INFO",
            "risk_score": int(adv.get("risk_score") or 0),
            "adjusted_risk_level": fv.get("adjusted_risk_level") or adv.get("risk_level") or "INFO",
            "adjusted_risk_score": int(fv.get("adjusted_risk_score") if fv.get("adjusted_risk_score") is not None else (adv.get("risk_score") or 0)),
            "finding_counts": fv.get("counts_by_verdict") or {},
            "h1_aps": int(mr.get("ap_count") or 0),
            "h1_hidden": int(mr.get("hidden_ap_count") or 0),
            "h1_ble": int(mr.get("ble_count") or 0),
            "h1_cycles": int(mr.get("cycles_completed") or 0),
            "evil_twin_suspect": bool(wids.get("has_evil_twin_suspect")),
            "mitm_suspect": bool(wids.get("has_mitm_suspect")),
            "suricata_status": (sr.get("suricata") or {}).get("status") or "SKIPPED",
            "suricata_alerts": int((sr.get("suricata") or {}).get("alerts") or 0),
            "suricata_events": int((sr.get("suricata") or {}).get("events_total") or 0),
            "zeek_status": (sr.get("zeek") or {}).get("status") or "SKIPPED",
            "zeek_logs": int((sr.get("zeek") or {}).get("log_files") or 0),
            "self_validation_ok": sv.get("ok"),
            "manifest_verified": int(sv.get("manifest_verified") or 0),
            "manifest_failed": int(sv.get("manifest_failed") or 0),
        }
    )
    return card


def _extract_auth_token_from_request(request: Request) -> Optional[str]:
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.cookies.get(SESSION_COOKIE_NAME)


def create_app(
    *,
    project_root: Optional[Path] = None,
    api_token: Optional[str] = None,
    cli_bin: Optional[list[str]] = None,
    auth_enabled: bool = True,
) -> FastAPI:
    """Erstellt eine vollständig konfigurierte `FastAPI`-Instanz der Interactive Suite."""
    root = Path(project_root or os.environ.get("DLM_PROJECT_ROOT") or Path.cwd()).resolve()
    data_dir = Path(os.environ.get("DLM_DATA_DIR") or (root / "data")).resolve()
    runs_dir = data_dir / "runs"
    reports_dir = Path(os.environ.get("DLM_REPORTS_DIR") or (root / "reports")).resolve()

    if api_token is not None:
        expected_token, token_source = api_token, "explicit"
    else:
        expected_token, token_source = resolve_api_token(data_dir)

    registry = build_default_registry()
    hub = EventHub()
    jobs = JobManager(
        workdir=root,
        max_concurrent_jobs=int(os.environ.get("DLM_MAX_JOBS", "2")),
        on_event=hub.publish_threadsafe,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        hub.bind_loop(asyncio.get_running_loop())
        yield

    app = FastAPI(
        title="dlm-network Interactive Suite",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.project_root = root
    app.state.data_dir = data_dir
    app.state.runs_dir = runs_dir
    app.state.reports_dir = reports_dir
    app.state.token_source = token_source
    app.state.registry = registry
    app.state.jobs = jobs
    app.state.hub = hub
    app.state.cli_bin = list(cli_bin or _default_cli_bin())

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response: Response = await call_next(request)
        for hk, hv in SECURITY_HEADERS.items():
            response.headers.setdefault(hk, hv)
        return response

    def require_auth(request: Request) -> None:
        if not auth_enabled:
            return
        tok = _extract_auth_token_from_request(request)
        if not verify_token(tok, expected_token):
            raise HTTPException(status_code=401, detail="Nicht authentifiziert – gültiges API-Token erforderlich.")

    if _STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    # ------------------------------------------------------------------
    # Public Shell & Healthcheck
    # ------------------------------------------------------------------
    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "ok": True,
            "service": "dlm-network-suite",
            "version": __version__,
            "modules_loaded": len(registry.all_modules()),
        }

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        if not _TEMPLATE_INDEX.is_file():
            return HTMLResponse("<h1>dlm-network Suite UI fehlt</h1>", status_code=500)
        html = _TEMPLATE_INDEX.read_text(encoding="utf-8").replace("{{VERSION}}", __version__)
        return HTMLResponse(html)

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------
    @app.get("/api/auth/status")
    async def auth_status(request: Request) -> dict[str, Any]:
        if not auth_enabled:
            return {"authenticated": True, "auth_enabled": False}
        tok = _extract_auth_token_from_request(request)
        return {"authenticated": verify_token(tok, expected_token), "auth_enabled": True}

    @app.post("/api/auth/login")
    async def auth_login(body: LoginRequest, response: Response) -> dict[str, Any]:
        if not verify_token(body.token.strip(), expected_token):
            raise HTTPException(status_code=401, detail="Ungültiges Token.")
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=expected_token,
            httponly=True,
            samesite="strict",
            secure=(os.environ.get("DLM_COOKIE_SECURE", "0") == "1"),
            path="/",
            max_age=60 * 60 * 12,
        )
        return {"authenticated": True}

    @app.post("/api/auth/logout")
    async def auth_logout(response: Response) -> dict[str, Any]:
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"authenticated": False}

    # ------------------------------------------------------------------
    # Overview, Hardware & Modular Registry
    # ------------------------------------------------------------------
    @app.get("/api/overview", dependencies=[Depends(require_auth)])
    async def api_overview(profile: Optional[str] = Query(default=None)) -> dict[str, Any]:
        hw = detect_hardware_state(profile_override=profile, include_suite_tools=True)
        mods = registry.describe_all(hw)
        run_dirs = sorted(
            [p for p in runs_dir.iterdir() if p.is_dir() and (p / "summary.json").is_file()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        ) if runs_dir.is_dir() else []
        rep_files = [
            p for p in reports_dir.iterdir()
            if p.is_file() and p.suffix.lower() in _REPORT_ALLOWED_EXTS
        ] if reports_dir.is_dir() else []
        latest = _safe_run_summary_card(run_dirs[0]) if run_dirs else None
        return {
            "version": __version__,
            "safety_mode": "STRICT_PASSIVE_DEFENSIVE",
            "hardware": hw.to_dict(),
            "modules_total": len(mods),
            "modules_ready": sum(1 for m in mods if m["available"]),
            "runs_total": len(run_dirs),
            "reports_total": len(rep_files),
            "active_jobs": jobs.active_count(),
            "latest_run": latest,
        }

    @app.get("/api/hardware", dependencies=[Depends(require_auth)])
    async def api_hardware(profile: Optional[str] = Query(default=None)) -> dict[str, Any]:
        return detect_hardware_state(profile_override=profile, include_suite_tools=True).to_dict()

    @app.get("/api/modules", dependencies=[Depends(require_auth)])
    async def api_modules(profile: Optional[str] = Query(default=None)) -> dict[str, Any]:
        hw = detect_hardware_state(profile_override=profile, include_suite_tools=True)
        return {"profile": hw.profile, "modules": registry.describe_all(hw)}

    @app.post("/api/modules/{module_id}/actions/{action_id}", dependencies=[Depends(require_auth)])
    async def api_run_module_action(
        module_id: str,
        action_id: str,
        body: RunActionRequest,
    ) -> dict[str, Any]:
        mod = registry.get(module_id)
        if mod is None:
            raise HTTPException(status_code=404, detail=f"Modul nicht gefunden: {module_id}")
        action = next((a for a in mod.actions() if a.action_id == action_id), None)
        if action is None:
            raise HTTPException(status_code=404, detail=f"Aktion nicht gefunden: {action_id}")

        hw = detect_hardware_state(include_suite_tools=False)
        ok, reason = hw.satisfies(action.hardware_requirement)
        if not ok:
            raise HTTPException(status_code=409, detail=f"Hardware-Voraussetzung nicht erfüllt: {reason}")

        try:
            argv = mod.build_command(action_id, body.params or {}, app.state.cli_bin)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        try:
            job = jobs.start_job(
                module_id=mod.module_id,
                action_id=action.action_id,
                label=f"{mod.name} · {action.label}",
                command=argv,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        return {"job": job.to_dict(include_logs=False)}

    # ------------------------------------------------------------------
    # Jobs & Live Monitoring
    # ------------------------------------------------------------------
    @app.get("/api/jobs", dependencies=[Depends(require_auth)])
    async def api_list_jobs(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
        return {"jobs": jobs.list_jobs(limit=limit)}

    @app.get("/api/jobs/{job_id}", dependencies=[Depends(require_auth)])
    async def api_get_job(job_id: str, tail: int = Query(default=300, ge=10, le=1500)) -> dict[str, Any]:
        data = jobs.get_job(job_id, include_logs=True, log_tail=tail)
        if data is None:
            raise HTTPException(status_code=404, detail="Job nicht gefunden")
        return {"job": data}

    @app.post("/api/jobs/{job_id}/cancel", dependencies=[Depends(require_auth)])
    async def api_cancel_job(job_id: str) -> dict[str, Any]:
        data = jobs.cancel_job(job_id)
        if data is None:
            raise HTTPException(status_code=404, detail="Job nicht gefunden")
        return {"job": data}

    # ------------------------------------------------------------------
    # Runs, Findings & Reports
    # ------------------------------------------------------------------
    @app.get("/api/runs", dependencies=[Depends(require_auth)])
    async def api_list_runs(limit: int = Query(default=40, ge=1, le=200)) -> dict[str, Any]:
        if not runs_dir.is_dir():
            return {"runs": []}
        dirs = sorted(
            [p for p in runs_dir.iterdir() if p.is_dir() and (p / "summary.json").is_file()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )[:limit]
        return {"runs": [_safe_run_summary_card(d) for d in dirs]}

    @app.get("/api/runs/{run_id}", dependencies=[Depends(require_auth)])
    async def api_run_detail(run_id: str) -> dict[str, Any]:
        try:
            rid = validate_safe_id(run_id, "Run-ID")
            run_dir = safe_resolve_under(runs_dir, rid)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        sp = run_dir / "summary.json"
        if not sp.is_file():
            raise HTTPException(status_code=404, detail="Run nicht gefunden")
        s = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
        card = _safe_run_summary_card(run_dir)
        findings = (s.get("finding_validation") or {}).get("results") or []
        raw_findings = (s.get("recon_advisor") or {}).get("findings") or []
        suite_runs = s.get("suite_runs") or {}
        ports = [
            {"ip": h.get("ip"), "port": op.get("port"), "service": op.get("service") or op.get("banner", "")[:40]}
            for h in ((s.get("metadata_probe") or {}).get("port_scan") or {}).get("hosts") or []
            for op in (h.get("open_ports") or [])
        ][:60]
        return {
            "card": card,
            "validated_findings": findings,
            "advisor_findings": raw_findings,
            "open_ports": ports,
            "suite_runs": suite_runs,
            "rf_spectrum_active": int((s.get("rf_spectrum") or {}).get("active_bands") or 0),
            "rf_spectrum_total": int((s.get("rf_spectrum") or {}).get("total_bands") or 12),
        }

    @app.get("/api/reports", dependencies=[Depends(require_auth)])
    async def api_list_reports(limit: int = Query(default=60, ge=1, le=300)) -> dict[str, Any]:
        if not reports_dir.is_dir():
            return {"reports": []}
        files = sorted(
            [p for p in reports_dir.iterdir() if p.is_file() and p.suffix.lower() in _REPORT_ALLOWED_EXTS],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )[:limit]
        return {
            "reports": [
                {
                    "name": f.name,
                    "ext": f.suffix.lower().lstrip("."),
                    "size_bytes": f.stat().st_size,
                    "mtime": int(f.stat().st_mtime),
                    "url": f"/api/reports/{f.name}",
                }
                for f in files
            ]
        }

    @app.get("/api/reports/{filename}", dependencies=[Depends(require_auth)])
    async def api_get_report(filename: str) -> FileResponse:
        try:
            target = safe_resolve_under(reports_dir, filename)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not target.is_file() or target.suffix.lower() not in _REPORT_ALLOWED_EXTS:
            raise HTTPException(status_code=404, detail="Report nicht gefunden")
        media_map = {
            ".pdf": "application/pdf",
            ".html": "text/html; charset=utf-8",
            ".md": "text/markdown; charset=utf-8",
            ".json": "application/json",
        }
        return FileResponse(path=str(target), media_type=media_map.get(target.suffix.lower(), "application/octet-stream"))

    # ------------------------------------------------------------------
    # Real-Time WebSocket Event Stream
    # ------------------------------------------------------------------
    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        if auth_enabled:
            tok = websocket.query_params.get("token") or websocket.cookies.get(SESSION_COOKIE_NAME)
            if not verify_token(tok, expected_token):
                await websocket.close(code=4401)
                return
        await hub.connect(websocket)
        try:
            await websocket.send_json({"type": "hello", "version": __version__, "active_jobs": jobs.active_count()})
            while True:
                try:
                    msg = await asyncio.wait_for(websocket.receive_text(), timeout=25.0)
                    if msg == "ping":
                        await websocket.send_json({"type": "pong"})
                except asyncio.TimeoutError:
                    await websocket.send_json({"type": "heartbeat", "active_jobs": jobs.active_count()})
        except WebSocketDisconnect:
            pass
        finally:
            hub.disconnect(websocket)

    return app


def create_app_from_env() -> FastAPI:
    """Uvicorn `--factory` Entry-Point."""
    return create_app(auth_enabled=(os.environ.get("DLM_DISABLE_AUTH", "0") != "1"))
