"""Background heartbeat monitor for detecting and recovering stuck workers."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class WorkerHeartbeat:
    """Tracked liveness state for a single worker instance."""

    worker_id: str
    last_beat_monotonic: float
    current_order_id: str | None = None
    state: str = "IDLE"
    stuck_recoveries: int = 0


StuckRecoveryCallback = Callable[[WorkerHeartbeat], None]


class RuntimeWatchdog:
    """Daemon heartbeat monitor triggering deterministic recovery on stuck workers."""

    def __init__(
        self,
        *,
        check_interval_seconds: float = 0.5,
        stuck_threshold_seconds: float = 5.0,
        on_stuck_worker: StuckRecoveryCallback | None = None,
    ) -> None:
        self.check_interval_seconds = max(0.02, float(check_interval_seconds))
        self.stuck_threshold_seconds = max(0.05, float(stuck_threshold_seconds))
        self.on_stuck_worker = on_stuck_worker

        self._lock = threading.Lock()
        self._workers: dict[str, WorkerHeartbeat] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._total_recoveries = 0

    def beat(
        self,
        worker_id: str,
        *,
        state: str,
        current_order_id: str | None = None,
    ) -> None:
        """Record a fresh heartbeat timestamp for worker_id."""
        now = time.monotonic()
        with self._lock:
            existing = self._workers.get(worker_id)
            if existing is None:
                self._workers[worker_id] = WorkerHeartbeat(
                    worker_id=worker_id,
                    last_beat_monotonic=now,
                    current_order_id=current_order_id,
                    state=state,
                )
            else:
                existing.last_beat_monotonic = now
                existing.state = state
                existing.current_order_id = current_order_id

    def clear_worker(self, worker_id: str) -> None:
        """Unregister a stopped worker from heartbeat supervision."""
        with self._lock:
            self._workers.pop(worker_id, None)

    def check_once(self, *, now_monotonic: float | None = None) -> list[str]:
        """Inspect all registered workers once and trigger recovery for stuck ones."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        stuck: list[WorkerHeartbeat] = []
        with self._lock:
            for hb in self._workers.values():
                if hb.state == "STOPPED":
                    continue
                elapsed = now - hb.last_beat_monotonic
                if elapsed >= self.stuck_threshold_seconds:
                    hb.stuck_recoveries += 1
                    hb.last_beat_monotonic = now
                    self._total_recoveries += 1
                    stuck.append(
                        WorkerHeartbeat(
                            worker_id=hb.worker_id,
                            last_beat_monotonic=hb.last_beat_monotonic,
                            current_order_id=hb.current_order_id,
                            state=hb.state,
                            stuck_recoveries=hb.stuck_recoveries,
                        )
                    )

        recovered_ids: list[str] = []
        for hb in stuck:
            logger.warning(
                "Watchdog detected stuck worker '%s' (state=%s, order=%s); triggering recovery.",
                hb.worker_id,
                hb.state,
                hb.current_order_id,
            )
            if self.on_stuck_worker is not None:
                try:
                    self.on_stuck_worker(hb)
                except Exception as exc:
                    logger.error(
                        "Watchdog recovery callback failed for '%s': %s", hb.worker_id, exc
                    )
            recovered_ids.append(hb.worker_id)
        return recovered_ids

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self.check_interval_seconds):
            self.check_once()

    def start(self) -> None:
        """Start the watchdog monitoring thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="rpa-runtime-watchdog",
            daemon=True,
        )
        self._thread.start()

    def stop(self, *, timeout_seconds: float = 2.0) -> None:
        """Stop the watchdog monitoring thread cleanly."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_seconds)
            self._thread = None

    @property
    def total_recoveries(self) -> int:
        """Return total stuck-worker recoveries triggered."""
        with self._lock:
            return self._total_recoveries
