"""Isolierter Engine-Worker (`dlm-network worker`) für `WorkerQueue` (Docker `--profile engine`)."""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from pathlib import Path

from dlm_network.suite_platform.worker_queue import WorkerQueue

logger = logging.getLogger(__name__)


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
    last_flush = [0.0]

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
            if now - last_flush[0] >= 1.2:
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
    processed = 0
    logger.info("dlm-network Worker %s gestartet (DB=%s)", worker_id, queue_db)
    try:
        while True:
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
