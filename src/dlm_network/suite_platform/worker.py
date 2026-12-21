"""Isolierter Engine-Worker (`dlm-network worker`) für `WorkerQueue` (Docker `--profile engine`)."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from dlm_network.suite_platform.worker_queue import WorkerQueue

logger = logging.getLogger(__name__)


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
    timeout_sec: int = 7200,
) -> tuple[int, str]:
    buf: list[str] = []
    lock = threading.Lock()
    stop_evt = threading.Event()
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
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                break
            if time.monotonic() > deadline:
                proc.terminate()
                with lock:
                    buf.append(f"[WORKER TIMEOUT] Job nach {timeout_sec}s beendet.")
                break
            time.sleep(0.6)
    finally:
        stop_evt.set()
        t.join(timeout=3)

    with lock:
        out = "\n".join(buf)
    rc = proc.returncode if proc.returncode is not None else 1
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
    logger.info("dlm-network Worker %s gestartet (DB=%s)", worker_id, queue_db)
    try:
        while True:
            now = time.monotonic()
            if (now - last_cap_ts) >= 15.0 or last_cap_ts == 0.0:
                _write_engine_capabilities(state_dir, worker_id)
                last_cap_ts = now
            job = queue.claim_next(worker_id=worker_id)
            if job is None:
                if max_jobs and processed >= max_jobs:
                    return 0
                time.sleep(max(0.5, poll_sec))
                continue
            logger.info("Bearbeite Job %s: %s", job["job_id"], job["label"])
            try:
                rc, out = _run_streaming(queue, job["job_id"], job["command"], workdir)
                queue.complete(job["job_id"], returncode=rc, log_tail=out)
            except Exception as exc:  # noqa: BLE001
                queue.complete(job["job_id"], returncode=1, log_tail=f"[WORKER ERROR] {exc}")
            processed += 1
            if max_jobs and processed >= max_jobs:
                return 0
    except KeyboardInterrupt:
        return 0
