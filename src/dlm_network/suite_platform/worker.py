"""Isolierter Engine-Worker (`dlm-network worker`) für `WorkerQueue` (Docker `--profile engine`)."""

from __future__ import annotations

import logging
import subprocess
import time
from pathlib import Path

from dlm_network.suite_platform.worker_queue import WorkerQueue

logger = logging.getLogger(__name__)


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
                proc = subprocess.run(
                    job["command"],
                    cwd=str(workdir),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    shell=False,
                    timeout=7200,
                    check=False,
                )
                out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
                queue.complete(job["job_id"], returncode=proc.returncode, log_tail=out)
            except Exception as exc:  # noqa: BLE001
                queue.complete(job["job_id"], returncode=1, log_tail=f"[WORKER ERROR] {exc}")
            processed += 1
            if max_jobs and processed >= max_jobs:
                return 0
    except KeyboardInterrupt:
        return 0
