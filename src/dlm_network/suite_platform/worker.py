"""Isolierter Engine-Worker (`dlm-network worker`) für `WorkerQueue` (Docker `--profile engine`)."""

from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Optional

from dlm_network.suite_platform.worker_queue import WorkerQueue

logger = logging.getLogger(__name__)

BASE_TIMEOUT_SEC = 7200
# Zeit für den Rollback eines Jobs nach SIGTERM (muss unter `stop_grace_period` in docker-compose.yml liegen)
STOP_GRACE_SEC = 45.0


def job_timeout_sec(command: list[str]) -> int:
    """Zeitlimit eines Jobs: angeforderte Capture-Dauer plus `BASE_TIMEOUT_SEC` für Auswertung und Reports."""

    def _value(*flags: str) -> float:
        for idx, arg in enumerate(command):
            for flag in flags:
                raw = None
                if arg == flag and idx + 1 < len(command):
                    raw = command[idx + 1]
                elif flag.startswith("--") and arg.startswith(f"{flag}="):
                    raw = arg.split("=", 1)[1]
                if raw is not None:
                    try:
                        return max(0.0, float(raw))
                    except ValueError:
                        return 0.0
        return 0.0

    return BASE_TIMEOUT_SEC + int(_value("-d", "--duration") * max(1.0, _value("--scale")))


def _stop_process(proc: subprocess.Popen[Any], grace_sec: float = STOP_GRACE_SEC) -> None:
    """SIGTERM an den Job (Rollback möglich), nach `grace_sec` SIGKILL an die gesamte Prozessgruppe."""
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=grace_sec)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)  # pid == pgid durch start_new_session
        except OSError:
            proc.kill()
        proc.wait(timeout=10)


def _write_engine_capabilities(state_dir: Path, worker_id: str) -> None:
    """Publiziert reale Schnittstellen & Tools von `suite-engine` für `suite-api` (`DLM_WORKER_MODE=queue`)."""
    try:
        from dlm_network.suite_platform.hardware import detect_hardware_state

        hw = detect_hardware_state(include_suite_tools=True)
        payload = {
            "worker_id": worker_id,
            "updated_ts": time.time(),
            "interfaces": hw.interfaces,
            "suite_tools": hw.suite_tools,
            "flipper_connected": hw.flipper_connected,
            "marauder_connected": hw.marauder_connected,
            "serial_ports": hw.serial_ports,
        }
        state_dir.mkdir(parents=True, exist_ok=True)
        target = state_dir / "engine_capabilities.json"
        fd, tmp_name = tempfile.mkstemp(prefix=".engcap.", suffix=".tmp", dir=str(state_dir))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        try:
            os.chmod(tmp_name, 0o664)
        except OSError:
            pass
        os.replace(tmp_name, target)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Engine-Capabilities konnten nicht geschrieben werden: %s", exc)


def _run_streaming(
    queue: WorkerQueue,
    job_id: str,
    command: list[str],
    workdir: Path,
    timeout_sec: int = BASE_TIMEOUT_SEC,
    shutdown_evt: Optional[threading.Event] = None,
    grace_sec: float = STOP_GRACE_SEC,
) -> tuple[int, str]:
    buf: list[str] = []
    lock = threading.Lock()
    last_flush = [-1.0]
    proc = subprocess.Popen(
        command,
        cwd=str(workdir),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        shell=False,
        start_new_session=True,
    )

    def _reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            with lock:
                buf.append(line.rstrip("\r\n"))
                if len(buf) > 800:
                    del buf[: len(buf) - 800]
            now = time.monotonic()
            if last_flush[0] < 0 or (now - last_flush[0]) >= 1.0:
                last_flush[0] = now
                with lock:
                    snapshot = "\n".join(buf)
                try:
                    queue.update_log(job_id, snapshot)
                except Exception:  # noqa: BLE001
                    pass

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    deadline = time.monotonic() + timeout_sec
    try:
        while proc.poll() is None:
            if queue.is_cancel_requested(job_id):
                _stop_process(proc, grace_sec)
                break
            if shutdown_evt is not None and shutdown_evt.is_set():
                with lock:
                    buf.append("[WORKER SHUTDOWN] Worker wird beendet, Job abgebrochen.")
                _stop_process(proc, grace_sec)
                break
            if time.monotonic() > deadline:
                with lock:
                    buf.append(f"[WORKER TIMEOUT] Job nach {timeout_sec}s beendet.")
                _stop_process(proc, grace_sec)
                break
            time.sleep(0.6)
    finally:
        _stop_process(proc, grace_sec)
        t.join(timeout=3)

    with lock:
        out = "\n".join(buf)
    rc = proc.returncode if proc.returncode is not None else 1
    if rc == 0 and ("[WORKER TIMEOUT]" in out or "[WORKER SHUTDOWN]" in out):
        rc = 1
    return rc, out


def run_queue_worker(
    *,
    queue_db: Path,
    workdir: Path,
    worker_id: str = "suite-engine",
    poll_sec: float = 2.0,
    max_jobs: int = 0,
) -> int:
    """Pollt die SQLite-Job-Queue und führt erlaubte Jobs isoliert mit `shell=False` aus."""
    queue = WorkerQueue(queue_db)
    state_dir = queue_db.parent
    processed = 0
    last_cap_ts = 0.0
    shutdown_evt = threading.Event()
    previous_handlers: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous_handlers[sig] = signal.signal(sig, lambda _s, _f: shutdown_evt.set())
    orphans = queue.recover_orphans(worker_id)
    if orphans:
        logger.warning("%d durch Neustart unterbrochene(r) Job(s) als failed markiert", orphans)
    logger.info("dlm-network Worker %s gestartet (DB=%s)", worker_id, queue_db)
    try:
        while not shutdown_evt.is_set():
            now = time.monotonic()
            if (now - last_cap_ts) >= 15.0 or last_cap_ts == 0.0:
                _write_engine_capabilities(state_dir, worker_id)
                last_cap_ts = now
            job = queue.claim_next(worker_id=worker_id)
            if job is None:
                if max_jobs and processed >= max_jobs:
                    return 0
                shutdown_evt.wait(max(0.5, poll_sec))
                continue
            logger.info("Bearbeite Job %s: %s", job["job_id"], job["label"])
            try:
                rc, out = _run_streaming(
                    queue,
                    job["job_id"],
                    job["command"],
                    workdir,
                    timeout_sec=job_timeout_sec(job["command"]),
                    shutdown_evt=shutdown_evt,
                )
                queue.complete(job["job_id"], returncode=rc, log_tail=out)
            except Exception as exc:  # noqa: BLE001
                queue.complete(job["job_id"], returncode=1, log_tail=f"[WORKER ERROR] {exc}")
            processed += 1
            if max_jobs and processed >= max_jobs:
                return 0
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
