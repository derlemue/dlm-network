"""FastAPI-Anwendung & WebSocket-Steuerung für die `dlm-network` Interactive Suite (Top-10 Complete).

Features:
1. PCAP-/Log-Upload (`POST /api/uploads`) mit Größenlimit & Magic-Byte-Prüfung
2. Interaktive Asset-Topologie (`GET /api/runs/{run_id}/topology`)
3. RF-/BLE-Telemetrie & Baseline-Deltas (`GET /api/hardware/telemetry`)
4. Run-Diff & Drift-Monitor (`GET /api/runs/diff?a=...&b=...`)
5. Zeitgesteuerte Baseline-/WIDS-Jobs (`/api/schedules`) inkl. Webhook-Alerting
6. Eingebetteter Report-Viewer & signiertes DFIR-ZIP (`GET /api/runs/{run_id}/bundle.zip`)
7. Isolierter `suite-engine` Worker-Queue-Modus (`DLM_WORKER_MODE=local|queue`)
8. USB-Hotplug-Wächter & ESP32-C5 Health-Panel (`GET /api/hardware/health`)
9. Post-Capture-Suite-Explorer (`GET /api/runs/{run_id}/suite-logs`) + B7 Re-Run
10. RBAC (`operator` vs. optional `DLM_VIEWER_TOKEN` `viewer`), Audit-Log (`GET /api/audit`) & Caddy-TLS-Profil
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response as RawResponse
from fastapi.staticfiles import StaticFiles

from dlm_network import __version__
from dlm_network.utils import local_stamp
from dlm_network.suite_integration import (
    SUITE_INSTALL_TARGETS,
    _in_restricted_container,
    build_suite_install_plan,
    resolve_cyberchef_dir,
)
from dlm_network.suite_platform import build_default_registry, detect_hardware_state
from dlm_network.suite_platform.hardware import apply_engine_capabilities
from dlm_network.suite_platform.analytics import (
    build_dfir_zip_bytes,
    build_rf_telemetry,
    build_topology_graph,
    compute_run_diff,
    read_suite_logs,
    validate_upload_bytes,
)
from dlm_network.suite_platform.audit import AuditLogger
from dlm_network.suite_platform.job_manager import EventHub, JobManager
from dlm_network.suite_platform.scheduler import ScheduleStore, tick_scheduler
from dlm_network.suite_platform.security import (
    CYBERCHEF_CSP,
    REPORT_HTML_CSP,
    SECURITY_HEADERS,
    SESSION_COOKIE_NAME,
    resolve_api_token,
    safe_resolve_under,
    validate_safe_id,
    verify_token,
)
from dlm_network.suite_platform.config_manager import (
    _dump_yaml,
    _mask_secrets,
    parse_config_input,
    read_target_config,
    restore_target_config_backup,
    save_target_config,
    validate_target_config_dict,
)
from dlm_network.suite_platform.usb_health import inspect_usb_sensor_health
from dlm_network.suite_platform.worker_queue import WorkerQueue
from dlm_network.web.schemas import (
    CleanupJobsRequest,
    CreateScheduleRequest,
    LoginRequest,
    RunActionRequest,
    SuiteInstallRequest,
    ToggleScheduleRequest,
    UpdateConfigRequest,
)

_WEB_DIR = Path(__file__).resolve().parent
_STATIC_DIR = _WEB_DIR / "static"
_TEMPLATE_INDEX = _WEB_DIR / "templates" / "index.html"
_REPORT_ALLOWED_EXTS = {".pdf", ".html", ".md", ".json"}


def _default_cli_bin() -> list[str]:
    return [sys.executable, "-m", "dlm_network.main"]


def _load_summary(run_dir: Path) -> dict[str, Any]:
    sp = run_dir / "summary.json"
    if not sp.is_file():
        return {}
    try:
        return json.loads(sp.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}


def _extract_packet_count(stats: dict[str, Any]) -> int:
    cnt = int(stats.get("packet_count") or stats.get("total_packets") or 0)
    if cnt > 0:
        return cnt
    phs = str(stats.get("protocol_hierarchy_raw") or "")
    if not phs:
        return 0
    m_frame = re.search(r"^\s*frame\s+frames:(\d+)", phs, flags=re.MULTILINE)
    if m_frame:
        return int(m_frame.group(1))
    roots = [int(m.group(1)) for m in re.finditer(r"^[^\s=]+\s+frames:(\d+)", phs, flags=re.MULTILINE)]
    return sum(roots)


def _safe_run_summary_card(run_dir: Path) -> dict[str, Any]:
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
    s = _load_summary(run_dir)
    if not s:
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
            "packets": _extract_packet_count(stats),
            "hosts": len(pc.get("passive_hosts") or []),
            "risk_level": adv.get("risk_level") or "INFO",
            "risk_score": int(adv.get("risk_score") if adv.get("risk_score") is not None else (adv.get("overall_risk_score") or 0)),
            "adjusted_risk_level": fv.get("adjusted_risk_level") or adv.get("risk_level") or "INFO",
            "adjusted_risk_score": int(
                fv.get("adjusted_risk_score")
                if fv.get("adjusted_risk_score") is not None
                else (adv.get("risk_score") if adv.get("risk_score") is not None else (adv.get("overall_risk_score") or 0))
            ),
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
            "suricata_offload_noise": int((sr.get("suricata") or {}).get("alerts_offload_noise") or 0),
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


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def create_app(
    *,
    project_root: Optional[Path] = None,
    api_token: Optional[str] = None,
    viewer_token: Optional[str] = None,
    cli_bin: Optional[list[str]] = None,
    auth_enabled: bool = True,
    enable_scheduler_loop: bool = True,
) -> FastAPI:
    root = Path(project_root or os.environ.get("DLM_PROJECT_ROOT") or Path.cwd()).resolve()
    data_dir = Path(os.environ.get("DLM_DATA_DIR") or (root / "data")).resolve()
    state_dir = Path(os.environ.get("DLM_STATE_DIR") or data_dir).resolve()
    runs_dir = data_dir / "runs"
    uploads_dir = state_dir / "uploads"
    reports_dir = Path(os.environ.get("DLM_REPORTS_DIR") or (root / "reports")).resolve()
    config_dir = Path(os.environ.get("DLM_CONFIG_DIR") or (root / "config")).resolve()
    target_config_path = config_dir / "target.yaml"
    target_config_example = config_dir / "target.yaml.example"
    max_upload_bytes = max(1, int(os.environ.get("DLM_MAX_UPLOAD_MB", "100"))) * 1024 * 1024
    worker_mode = os.environ.get("DLM_WORKER_MODE", "local").strip().lower()

    if api_token is not None:
        operator_token, token_source = api_token, "explicit"
    else:
        operator_token, token_source = resolve_api_token(state_dir)
    read_only_token = (viewer_token if viewer_token is not None else os.environ.get("DLM_VIEWER_TOKEN", "")).strip()

    registry = build_default_registry()
    audit = AuditLogger(state_dir / "audit.jsonl")
    schedules = ScheduleStore(state_dir / "schedules.json")
    worker_queue = WorkerQueue(state_dir / "suite_queue.db")
    hub = EventHub()
    jobs = JobManager(
        workdir=root,
        max_concurrent_jobs=int(os.environ.get("DLM_MAX_JOBS", "2")),
        on_event=hub.publish_threadsafe,
    )

    def _detect_hw(*, profile_override: Optional[str] = None, include_suite_tools: bool = True):
        hw = detect_hardware_state(profile_override=profile_override, include_suite_tools=include_suite_tools)
        if worker_mode == "queue":
            hw = apply_engine_capabilities(hw, state_dir)
        cc_dir = resolve_cyberchef_dir(state_dir)
        if cc_dir is not None and hw.suite_tools:
            for item in hw.suite_tools:
                if item.get("tool") == "cyberchef" and not item.get("installed"):
                    item["installed"] = True
                    item["path"] = str(cc_dir / "index.html")
        return hw

    def _dispatch_command(*, module_id: str, action_id: str, label: str, argv: list[str]) -> dict[str, Any]:
        if worker_mode == "queue":
            queued = worker_queue.enqueue(module_id=module_id, action_id=action_id, label=label, command=argv)
            hub.publish_threadsafe({"type": "job_created", "job": queued})
            return queued
        job = jobs.start_job(module_id=module_id, action_id=action_id, label=label, command=argv)
        return job.to_dict(include_logs=False)

    def _trigger_schedule(item: dict[str, Any]) -> str:
        mod = registry.get(str(item["module_id"]))
        if mod is None:
            return "error:module_missing"
        argv = mod.build_command(str(item["action_id"]), item.get("params") or {}, list(cli_bin or _default_cli_bin()))
        active = worker_queue.has_active(argv) if worker_mode == "queue" else jobs.has_active(argv)
        if active:
            audit.record(action="schedule.skip", role="scheduler", target=str(item["schedule_id"]), detail="Vorheriger Lauf noch aktiv")
            return "skipped:active"
        _dispatch_command(
            module_id=mod.module_id,
            action_id=str(item["action_id"]),
            label=f"[Schedule] {item['name']}",
            argv=argv,
        )
        audit.record(action="schedule.run", role="scheduler", target=str(item["schedule_id"]), detail=item["name"])
        return "triggered"

    async def _scheduler_task() -> None:
        while True:
            await asyncio.sleep(30.0)
            try:
                tick_scheduler(schedules, _trigger_schedule)
            except Exception:  # noqa: BLE001
                pass

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        hub.bind_loop(asyncio.get_running_loop())
        bg = asyncio.create_task(_scheduler_task()) if enable_scheduler_loop else None
        try:
            yield
        finally:
            if bg is not None:
                bg.cancel()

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
    app.state.uploads_dir = uploads_dir
    app.state.reports_dir = reports_dir
    app.state.token_source = token_source
    app.state.worker_mode = worker_mode
    app.state.registry = registry
    app.state.jobs = jobs
    app.state.worker_queue = worker_queue
    app.state.schedules = schedules
    app.state.audit = audit
    app.state.hub = hub
    app.state.cli_bin = list(cli_bin or _default_cli_bin())

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response: Response = await call_next(request)
        for hk, hv in SECURITY_HEADERS.items():
            response.headers.setdefault(hk, hv)
        return response

    def resolve_role(tok: Optional[str]) -> Optional[str]:
        if not auth_enabled:
            return "operator"
        if verify_token(tok, operator_token):
            return "operator"
        if read_only_token and verify_token(tok, read_only_token):
            return "viewer"
        return None

    def require_viewer(request: Request) -> str:
        role = resolve_role(_extract_auth_token_from_request(request))
        if role is None:
            raise HTTPException(status_code=401, detail="Nicht authentifiziert – gültiges API-Token erforderlich.")
        return role

    def require_operator(request: Request) -> str:
        role = require_viewer(request)
        if role != "operator":
            raise HTTPException(status_code=403, detail="Operator-Berechtigung erforderlich (Viewer ist read-only).")
        return role

    if _STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    def _list_run_dirs() -> list[Path]:
        if not runs_dir.is_dir():
            return []
        return sorted(
            [p for p in runs_dir.iterdir() if p.is_dir() and (p / "summary.json").is_file()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )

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
            "worker_mode": worker_mode,
        }

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        if not _TEMPLATE_INDEX.is_file():
            return HTMLResponse("<h1>dlm-network Suite UI fehlt</h1>", status_code=500)
        return HTMLResponse(_TEMPLATE_INDEX.read_text(encoding="utf-8").replace("{{VERSION}}", __version__))

    # ------------------------------------------------------------------
    # Auth & RBAC
    # ------------------------------------------------------------------
    @app.get("/api/auth/status")
    async def auth_status(request: Request) -> dict[str, Any]:
        role = resolve_role(_extract_auth_token_from_request(request))
        return {
            "authenticated": role is not None,
            "auth_enabled": auth_enabled,
            "role": role,
            "rbac_viewer_configured": bool(read_only_token),
        }

    @app.post("/api/auth/login")
    async def auth_login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
        role = resolve_role(body.token.strip())
        if role is None:
            audit.record(action="auth.login", role="anonymous", client_ip=_client_ip(request), status="denied")
            raise HTTPException(status_code=401, detail="Ungültiges Token.")
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=body.token.strip(),
            httponly=True,
            samesite="strict",
            secure=(os.environ.get("DLM_COOKIE_SECURE", "0") == "1"),
            path="/",
            max_age=60 * 60 * 12,
        )
        audit.record(action="auth.login", role=role, client_ip=_client_ip(request), status="ok")
        return {"authenticated": True, "role": role}

    @app.post("/api/auth/logout")
    async def auth_logout(request: Request, response: Response) -> dict[str, Any]:
        role = resolve_role(_extract_auth_token_from_request(request)) or "anonymous"
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        audit.record(action="auth.logout", role=role, client_ip=_client_ip(request), status="ok")
        return {"authenticated": False}

    # ------------------------------------------------------------------
    # Overview, Hardware, USB Health (#8) & RF Telemetry (#3)
    # ------------------------------------------------------------------
    @app.get("/api/overview")
    async def api_overview(
        profile: Optional[str] = Query(default=None),
        role: str = Depends(require_viewer),
    ) -> dict[str, Any]:
        hw = _detect_hw(profile_override=profile, include_suite_tools=True)
        mods = registry.describe_all(hw)
        run_dirs = _list_run_dirs()
        rep_files = [
            p for p in reports_dir.iterdir()
            if p.is_file() and p.suffix.lower() in _REPORT_ALLOWED_EXTS
        ] if reports_dir.is_dir() else []
        latest = _safe_run_summary_card(run_dirs[0]) if run_dirs else None
        return {
            "version": __version__,
            "role": role,
            "worker_mode": worker_mode,
            "queue_stats": worker_queue.stats(),
            "safety_mode": "STRICT_PASSIVE_DEFENSIVE",
            "restricted_container": _in_restricted_container(),
            "hardware": hw.to_dict(),
            "modules_total": len(mods),
            "modules_ready": sum(1 for m in mods if m["available"]),
            "runs_total": len(run_dirs),
            "reports_total": len(rep_files),
            "schedules_total": len(schedules.list_all()),
            "active_jobs": jobs.active_count() + worker_queue.stats().get("running", 0) + worker_queue.stats().get("queued", 0),
            "latest_run": latest,
        }

    @app.get("/api/hardware", dependencies=[Depends(require_viewer)])
    async def api_hardware(profile: Optional[str] = Query(default=None)) -> dict[str, Any]:
        return _detect_hw(profile_override=profile, include_suite_tools=True).to_dict()

    @app.get("/api/suite/install-plan", dependencies=[Depends(require_viewer)])
    async def api_suite_install_plan() -> dict[str, Any]:
        hw = _detect_hw(include_suite_tools=True)
        plan = build_suite_install_plan(hw.suite_tools)
        cc_dir = resolve_cyberchef_dir(state_dir)
        plan["cyberchef_web_url"] = "/api/suite/cyberchef/index.html" if cc_dir is not None else ""
        for item in plan.get("tools") or []:
            if item.get("tool") == "cyberchef" and cc_dir is not None:
                item["web_url"] = "/api/suite/cyberchef/index.html"
                item["installed"] = True
                if not item.get("path"):
                    item["path"] = str(cc_dir / "index.html")
        plan["tools_ok"] = sum(1 for t in (plan.get("tools") or []) if t.get("installed"))
        plan["all_installed"] = plan["tools_ok"] == plan["tools_total"] and plan["tools_total"] > 0
        return plan

    @app.get("/api/suite/cyberchef", dependencies=[Depends(require_viewer)])
    async def api_suite_cyberchef_root() -> RedirectResponse:
        if resolve_cyberchef_dir(state_dir) is None:
            raise HTTPException(status_code=404, detail="CyberChef ist noch nicht installiert. Bitte im Install-Modal installieren.")
        return RedirectResponse(url="/api/suite/cyberchef/index.html", status_code=302)

    @app.get("/api/suite/cyberchef/{subpath:path}", dependencies=[Depends(require_viewer)])
    async def api_suite_cyberchef_asset(subpath: str) -> FileResponse:
        cc_dir = resolve_cyberchef_dir(state_dir)
        if cc_dir is None:
            raise HTTPException(status_code=404, detail="CyberChef ist noch nicht installiert.")
        rel = subpath.strip("/") or "index.html"
        if rel == "index.html" and not (cc_dir / "index.html").is_file():
            cands = sorted(cc_dir.glob("CyberChef_v*.html"))
            if cands:
                rel = cands[-1].name
        try:
            target = safe_resolve_under(cc_dir, rel)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not target.is_file():
            raise HTTPException(status_code=404, detail="CyberChef-Datei nicht gefunden")
        headers = {"Content-Security-Policy": CYBERCHEF_CSP} if target.suffix.lower() == ".html" else None
        return FileResponse(path=str(target), headers=headers)

    @app.post("/api/suite/install")
    async def api_suite_install(
        body: SuiteInstallRequest,
        request: Request,
        role: str = Depends(require_operator),
    ) -> dict[str, Any]:
        target = str(body.target or "all").strip().lower()
        if target not in SUITE_INSTALL_TARGETS:
            raise HTTPException(status_code=400, detail=f"Ungültiges Installationsziel: {target!r}")
        cmd = [*app.state.cli_bin, "suite", "--install", target, "--no-color"]
        try:
            job = _dispatch_command(
                module_id="external-suite",
                action_id="install-tool",
                label=f"Post-Capture Suite · Install ({target})",
                argv=cmd,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        audit.record(action="suite.install", role=role, client_ip=_client_ip(request), target=target, detail=worker_mode)
        return {"job": job, "mode": worker_mode}

    @app.get("/api/hardware/health", dependencies=[Depends(require_viewer)])
    async def api_hardware_health(probe: bool = Query(default=False)) -> dict[str, Any]:
        return inspect_usb_sensor_health(probe_serial=probe)

    @app.get("/api/hardware/telemetry", dependencies=[Depends(require_viewer)])
    async def api_hardware_telemetry(run_id: Optional[str] = Query(default=None)) -> dict[str, Any]:
        run_dirs = _list_run_dirs()
        if not run_dirs:
            return build_rf_telemetry({})
        if run_id:
            try:
                rid = validate_safe_id(run_id, "Run-ID")
                cur_dir = safe_resolve_under(runs_dir, rid)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            cur_dir = run_dirs[0]
        cur_sum = _load_summary(cur_dir)
        base_sum = _load_summary(run_dirs[1]) if len(run_dirs) >= 2 and cur_dir == run_dirs[0] else None
        out = build_rf_telemetry(cur_sum, base_sum)
        out["run_id"] = cur_dir.name
        return out

    # ------------------------------------------------------------------
    # Modular Registry & Actions (#7 Queue Support)
    # ------------------------------------------------------------------
    @app.get("/api/modules", dependencies=[Depends(require_viewer)])
    async def api_modules(profile: Optional[str] = Query(default=None)) -> dict[str, Any]:
        hw = _detect_hw(profile_override=profile, include_suite_tools=True)
        return {"profile": hw.profile, "modules": registry.describe_all(hw)}

    @app.post("/api/modules/{module_id}/actions/{action_id}")
    async def api_run_module_action(
        module_id: str,
        action_id: str,
        body: RunActionRequest,
        request: Request,
        role: str = Depends(require_operator),
    ) -> dict[str, Any]:
        mod = registry.get(module_id)
        if mod is None:
            raise HTTPException(status_code=404, detail=f"Modul nicht gefunden: {module_id}")
        action = next((a for a in mod.actions() if a.action_id == action_id), None)
        if action is None:
            raise HTTPException(status_code=404, detail=f"Aktion nicht gefunden: {action_id}")
        hw = _detect_hw(include_suite_tools=False)
        ok, reason = hw.satisfies(action.hardware_requirement)
        if not ok:
            raise HTTPException(status_code=409, detail=f"Hardware-Voraussetzung nicht erfüllt: {reason}")
        try:
            argv = mod.build_command(action_id, body.params or {}, app.state.cli_bin)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            job_data = _dispatch_command(
                module_id=mod.module_id,
                action_id=action.action_id,
                label=f"{mod.name} · {action.label}",
                argv=argv,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        audit.record(action="module.execute", role=role, client_ip=_client_ip(request), target=f"{module_id}/{action_id}", detail=job_data["job_id"])
        return {"job": job_data}

    # ------------------------------------------------------------------
    # #1 Drag & Drop PCAP-/Log-Upload
    # ------------------------------------------------------------------
    @app.post("/api/uploads")
    async def api_upload_file(
        request: Request,
        file: UploadFile = File(...),
        auto_analyze: bool = Form(default=True),
        role: str = Depends(require_operator),
    ) -> dict[str, Any]:
        raw = await file.read(max_upload_bytes + 1)
        if len(raw) > max_upload_bytes:
            raise HTTPException(status_code=413, detail=f"Datei überschreitet Limit ({max_upload_bytes // (1024 * 1024)} MB)")
        if not raw:
            raise HTTPException(status_code=400, detail="Leere Datei abgelehnt")
        try:
            safe_name, kind = validate_upload_bytes(file.filename or "upload.bin", raw[:64])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        uploads_dir.mkdir(parents=True, exist_ok=True)
        ts = local_stamp()
        dest = safe_resolve_under(uploads_dir, f"{ts}_{safe_name}")
        dest.write_bytes(raw)
        audit.record(action="upload.file", role=role, client_ip=_client_ip(request), target=dest.name, detail=f"{len(raw)}B ({kind})")

        job_data = None
        if auto_analyze:
            argv = [*app.state.cli_bin, "auto", str(dest), "--no-color"]
            job_data = _dispatch_command(
                module_id="pcap-forensics",
                action_id="upload-auto-analyze",
                label=f"Upload-Analyse · {safe_name}",
                argv=argv,
            )
        return {"filename": dest.name, "kind": kind, "size_bytes": len(raw), "job": job_data}

    # ------------------------------------------------------------------
    # Jobs & Worker Queue
    # ------------------------------------------------------------------
    @app.get("/api/jobs", dependencies=[Depends(require_viewer)])
    async def api_list_jobs(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
        return {"jobs": jobs.list_jobs(limit=limit), "queue_jobs": worker_queue.list_jobs(limit=limit), "worker_mode": worker_mode}

    @app.post("/api/jobs/cleanup")
    async def api_cleanup_jobs(
        body: CleanupJobsRequest,
        request: Request,
        role: str = Depends(require_operator),
    ) -> dict[str, Any]:
        scope_map = {
            "finished": ("completed", "failed", "cancelled"),
            "failed_cancelled": ("failed", "cancelled"),
            "completed": ("completed",),
            "failed": ("failed",),
            "cancelled": ("cancelled",),
        }
        statuses = scope_map[body.scope]
        del_local = jobs.cleanup(statuses)
        del_queue = worker_queue.cleanup(statuses)
        total = del_local + del_queue
        audit.record(
            action="job.cleanup",
            role=role,
            client_ip=_client_ip(request),
            target=body.scope,
            detail=f"deleted={total} (local={del_local}, queue={del_queue})",
        )
        hub.publish_threadsafe({"type": "job_status", "job_id": "", "status": "cleaned"})
        return {
            "scope": body.scope,
            "deleted_local": del_local,
            "deleted_queue": del_queue,
            "deleted_total": total,
        }

    @app.get("/api/jobs/{job_id}", dependencies=[Depends(require_viewer)])
    async def api_get_job(job_id: str, tail: int = Query(default=300, ge=10, le=1500)) -> dict[str, Any]:
        data = jobs.get_job(job_id, include_logs=True, log_tail=tail)
        if data is None:
            data = worker_queue.get_job(job_id, log_tail=tail)
        if data is None:
            raise HTTPException(status_code=404, detail="Job nicht gefunden")
        return {"job": data}

    @app.delete("/api/jobs/{job_id}")
    async def api_delete_job(job_id: str, request: Request, role: str = Depends(require_operator)) -> dict[str, Any]:
        res = jobs.delete_job(job_id)
        if res == "missing":
            res = worker_queue.delete_job(job_id)
        if res == "active":
            raise HTTPException(status_code=409, detail="Laufende oder wartende Jobs können nicht gelöscht werden – bitte zuerst abbrechen.")
        if res == "missing":
            raise HTTPException(status_code=404, detail="Job nicht gefunden")
        audit.record(action="job.delete", role=role, client_ip=_client_ip(request), target=job_id)
        hub.publish_threadsafe({"type": "job_status", "job_id": job_id, "status": "deleted"})
        return {"deleted": True, "job_id": job_id}

    @app.post("/api/jobs/{job_id}/cancel")
    async def api_cancel_job(job_id: str, request: Request, role: str = Depends(require_operator)) -> dict[str, Any]:
        data = jobs.cancel_job(job_id)
        if data is None:
            data = worker_queue.cancel_job(job_id)
        if data is None:
            raise HTTPException(status_code=404, detail="Job nicht gefunden")
        audit.record(action="job.cancel", role=role, client_ip=_client_ip(request), target=job_id)
        return {"job": data}

    # ------------------------------------------------------------------
    # #5 Schedules
    # ------------------------------------------------------------------
    @app.get("/api/schedules", dependencies=[Depends(require_viewer)])
    async def api_list_schedules() -> dict[str, Any]:
        return {"schedules": schedules.list_all()}

    @app.post("/api/schedules")
    async def api_create_schedule(
        body: CreateScheduleRequest,
        request: Request,
        role: str = Depends(require_operator),
    ) -> dict[str, Any]:
        mod = registry.get(body.module_id)
        if mod is None:
            raise HTTPException(status_code=404, detail="Modul nicht gefunden")
        try:
            # Validate command immediately so invalid schedules are rejected upfront
            mod.build_command(body.action_id, body.params, app.state.cli_bin)
            item = schedules.create(
                name=body.name,
                module_id=body.module_id,
                action_id=body.action_id,
                params=body.params,
                interval_minutes=body.interval_minutes,
                webhook_url=body.webhook_url,
                enabled=body.enabled,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        audit.record(action="schedule.create", role=role, client_ip=_client_ip(request), target=item["schedule_id"], detail=item["name"])
        return {"schedule": item}

    @app.patch("/api/schedules/{schedule_id}")
    async def api_toggle_schedule(
        schedule_id: str,
        body: ToggleScheduleRequest,
        request: Request,
        role: str = Depends(require_operator),
    ) -> dict[str, Any]:
        updated = schedules.set_enabled(schedule_id, body.enabled)
        if updated is None:
            raise HTTPException(status_code=404, detail="Schedule nicht gefunden")
        audit.record(action="schedule.toggle", role=role, client_ip=_client_ip(request), target=schedule_id, detail=str(body.enabled))
        return {"schedule": updated}

    @app.delete("/api/schedules/{schedule_id}")
    async def api_delete_schedule(schedule_id: str, request: Request, role: str = Depends(require_operator)) -> dict[str, Any]:
        if not schedules.delete(schedule_id):
            raise HTTPException(status_code=404, detail="Schedule nicht gefunden")
        audit.record(action="schedule.delete", role=role, client_ip=_client_ip(request), target=schedule_id)
        return {"deleted": True}

    @app.post("/api/schedules/{schedule_id}/run")
    async def api_run_schedule_now(schedule_id: str, request: Request, role: str = Depends(require_operator)) -> dict[str, Any]:
        item = next((x for x in schedules.list_all() if x["schedule_id"] == schedule_id), None)
        if item is None:
            raise HTTPException(status_code=404, detail="Schedule nicht gefunden")
        status = _trigger_schedule(item)
        schedules.mark_run(schedule_id, status)
        audit.record(action="schedule.manual_run", role=role, client_ip=_client_ip(request), target=schedule_id, detail=status)
        return {"status": status}

    # ------------------------------------------------------------------
    # Runs, #4 Diff, #2 Topology, #9 Suite Logs, #6 DFIR ZIP
    # ------------------------------------------------------------------
    @app.get("/api/runs", dependencies=[Depends(require_viewer)])
    async def api_list_runs(limit: int = Query(default=40, ge=1, le=200)) -> dict[str, Any]:
        return {"runs": [_safe_run_summary_card(d) for d in _list_run_dirs()[:limit]]}

    @app.get("/api/runs/diff", dependencies=[Depends(require_viewer)])
    async def api_diff_runs(a: str = Query(...), b: str = Query(...)) -> dict[str, Any]:
        try:
            ida = validate_safe_id(a, "Run-ID A")
            idb = validate_safe_id(b, "Run-ID B")
            dir_a = safe_resolve_under(runs_dir, ida)
            dir_b = safe_resolve_under(runs_dir, idb)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not (dir_a / "summary.json").is_file() or not (dir_b / "summary.json").is_file():
            raise HTTPException(status_code=404, detail="Mindestens ein Lauf wurde nicht gefunden")
        return compute_run_diff(_load_summary(dir_a), _load_summary(dir_b), ida, idb)

    @app.get("/api/runs/{run_id}", dependencies=[Depends(require_viewer)])
    async def api_run_detail(run_id: str) -> dict[str, Any]:
        try:
            rid = validate_safe_id(run_id, "Run-ID")
            run_dir = safe_resolve_under(runs_dir, rid)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not (run_dir / "summary.json").is_file():
            raise HTTPException(status_code=404, detail="Run nicht gefunden")
        s = _load_summary(run_dir)
        ports = [
            {"ip": h.get("ip"), "port": op.get("port"), "service": op.get("service") or op.get("banner", "")[:40]}
            for h in ((s.get("metadata_probe") or {}).get("port_scan") or {}).get("hosts") or []
            for op in (h.get("open_ports") or [])
        ][:60]
        return {
            "card": _safe_run_summary_card(run_dir),
            "validated_findings": (s.get("finding_validation") or {}).get("results") or [],
            "advisor_findings": (s.get("recon_advisor") or {}).get("findings") or [],
            "open_ports": ports,
            "suite_runs": s.get("suite_runs") or {},
            "rf_spectrum_active": int((s.get("rf_spectrum") or {}).get("active_bands") or 0),
            "rf_spectrum_total": int((s.get("rf_spectrum") or {}).get("total_bands") or 12),
        }

    @app.get("/api/runs/{run_id}/topology", dependencies=[Depends(require_viewer)])
    async def api_run_topology(run_id: str) -> dict[str, Any]:
        try:
            rid = validate_safe_id(run_id, "Run-ID")
            run_dir = safe_resolve_under(runs_dir, rid)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not (run_dir / "summary.json").is_file():
            raise HTTPException(status_code=404, detail="Run nicht gefunden")
        return build_topology_graph(_load_summary(run_dir))

    @app.get("/api/runs/{run_id}/suite-logs", dependencies=[Depends(require_viewer)])
    async def api_run_suite_logs(
        run_id: str,
        engine: str = Query(default="suricata", pattern="^(suricata|zeek)$"),
        file: str = Query(default="conn.log"),
        hide_offload: bool = Query(default=True),
        limit: int = Query(default=80, ge=1, le=300),
    ) -> dict[str, Any]:
        try:
            rid = validate_safe_id(run_id, "Run-ID")
            run_dir = safe_resolve_under(runs_dir, rid)
            return read_suite_logs(run_dir, engine=engine, log_file=file, hide_offload=hide_offload, limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/runs/{run_id}/bundle.zip")
    async def api_run_bundle_zip(run_id: str, request: Request, role: str = Depends(require_viewer)) -> RawResponse:
        try:
            rid = validate_safe_id(run_id, "Run-ID")
            run_dir = safe_resolve_under(runs_dir, rid)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not (run_dir / "summary.json").is_file():
            raise HTTPException(status_code=404, detail="Run nicht gefunden")
        raw, fname = build_dfir_zip_bytes(run_dir, reports_dir)
        audit.record(action="bundle.download", role=role, client_ip=_client_ip(request), target=rid, detail=f"{len(raw)}B")
        return RawResponse(
            content=raw,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    # ------------------------------------------------------------------
    # Reports & #10 Audit Log
    # ------------------------------------------------------------------
    @app.get("/api/reports", dependencies=[Depends(require_viewer)])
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

    @app.get("/api/reports/{filename}", dependencies=[Depends(require_viewer)])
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
        headers = {"Content-Security-Policy": REPORT_HTML_CSP} if target.suffix.lower() == ".html" else None
        return FileResponse(
            path=str(target),
            media_type=media_map.get(target.suffix.lower(), "application/octet-stream"),
            headers=headers,
        )

    @app.get("/api/audit", dependencies=[Depends(require_viewer)])
    async def api_audit_log(limit: int = Query(default=80, ge=1, le=300)) -> dict[str, Any]:
        return {"events": audit.tail(limit=limit)}

    # ------------------------------------------------------------------
    # Target Configuration (`config/target.yaml`) Editor (masked secrets)
    # ------------------------------------------------------------------
    @app.get("/api/config", dependencies=[Depends(require_viewer)])
    async def api_get_config() -> dict[str, Any]:
        try:
            return read_target_config(target_config_path, example_path=target_config_example)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=500, detail=f"Konfiguration konnte nicht gelesen werden: {exc}") from exc

    @app.post("/api/config/validate", dependencies=[Depends(require_viewer)])
    async def api_validate_config(body: UpdateConfigRequest) -> dict[str, Any]:
        existing = {}
        if target_config_path.is_file():
            try:
                import yaml

                loaded = yaml.safe_load(target_config_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except Exception:  # noqa: BLE001
                existing = {}
        try:
            candidate = parse_config_input(
                existing_cfg=existing,
                data=body.data,
                yaml_text=body.yaml_text,
                clear_wifi_psk=body.clear_wifi_psk,
            )
        except Exception as exc:  # noqa: BLE001
            return {"valid": False, "errors": [str(exc)], "warnings": []}
        res = validate_target_config_dict(candidate)
        masked, _ = _mask_secrets(candidate)
        res["yaml_preview"] = _dump_yaml(masked)
        return res

    @app.put("/api/config")
    async def api_update_config(
        body: UpdateConfigRequest,
        request: Request,
        role: str = Depends(require_operator),
    ) -> dict[str, Any]:
        try:
            saved = save_target_config(
                target_config_path,
                example_path=target_config_example,
                data=body.data,
                yaml_text=body.yaml_text,
                clear_wifi_psk=body.clear_wifi_psk,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        tgt = (saved.get("data") or {}).get("target") or {}
        detail = f"mode={tgt.get('mode')} profile={tgt.get('profile')} iface={tgt.get('interface')} clear_psk={body.clear_wifi_psk}"
        audit.record(action="config.update", role=role, client_ip=_client_ip(request), target="config/target.yaml", detail=detail)
        return saved

    @app.post("/api/config/restore-backup")
    async def api_restore_config_backup(request: Request, role: str = Depends(require_operator)) -> dict[str, Any]:
        try:
            restored = restore_target_config_backup(target_config_path, example_path=target_config_example)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        audit.record(action="config.restore_backup", role=role, client_ip=_client_ip(request), target="config/target.yaml")
        return restored

    # ------------------------------------------------------------------
    # Real-Time WebSocket Event Stream
    # ------------------------------------------------------------------
    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        tok = websocket.query_params.get("token") or websocket.cookies.get(SESSION_COOKIE_NAME)
        if resolve_role(tok) is None:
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
    return create_app(auth_enabled=(os.environ.get("DLM_DISABLE_AUTH", "0") != "1"))
