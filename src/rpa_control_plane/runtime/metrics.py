"""Atomic JSON operational metrics persistence with automatic daily rollover."""

from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class MetricsSnapshot:
    """Persisted operational counters for control-plane execution."""

    last_rollover_date: str
    today_successful_orders: int = 0
    total_successful_orders: int = 0
    failed_orders: int = 0
    session_recoveries: int = 0
    row24_recoveries: int = 0
    db_recoveries: int = 0
    watchdog_recoveries: int = 0
    uncertain_aborts: int = 0
    webhook_dispatched: int = 0
    updated_at: str = ""


class MetricsStore:
    """Thread-safe metrics store using temp-file + fsync + os.replace atomic writes."""

    def __init__(self, metrics_path: Path | str) -> None:
        self.metrics_path = Path(metrics_path)
        self._lock = threading.Lock()
        self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if not self.metrics_path.is_file():
                self._save_unlocked(self._default_snapshot())

    @staticmethod
    def _today_str() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d")

    def _default_snapshot(self) -> MetricsSnapshot:
        return MetricsSnapshot(
            last_rollover_date=self._today_str(),
            updated_at=datetime.now(UTC).isoformat(),
        )

    def _load_unlocked(self) -> MetricsSnapshot:
        if not self.metrics_path.is_file():
            return self._default_snapshot()
        try:
            raw = json.loads(self.metrics_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("Metrics JSON root must be an object.")
            return MetricsSnapshot(
                last_rollover_date=str(raw.get("last_rollover_date") or self._today_str()),
                today_successful_orders=int(raw.get("today_successful_orders", 0)),
                total_successful_orders=int(raw.get("total_successful_orders", 0)),
                failed_orders=int(raw.get("failed_orders", 0)),
                session_recoveries=int(raw.get("session_recoveries", 0)),
                row24_recoveries=int(raw.get("row24_recoveries", 0)),
                db_recoveries=int(raw.get("db_recoveries", 0)),
                watchdog_recoveries=int(raw.get("watchdog_recoveries", 0)),
                uncertain_aborts=int(raw.get("uncertain_aborts", 0)),
                webhook_dispatched=int(raw.get("webhook_dispatched", 0)),
                updated_at=str(raw.get("updated_at") or ""),
            )
        except Exception as exc:
            logger.warning("Corrupt or unreadable metrics file (%s); resetting defaults.", exc)
            return self._default_snapshot()

    def _save_unlocked(self, snapshot: MetricsSnapshot) -> None:
        snapshot.updated_at = datetime.now(UTC).isoformat()
        tmp_path = self.metrics_path.with_name(
            f"{self.metrics_path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        try:
            with open(tmp_path, "w", encoding="utf-8") as fp:
                json.dump(asdict(snapshot), fp, indent=2)
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp_path, self.metrics_path)
        except OSError as exc:
            logger.error("Failed to atomically write metrics file (%s).", exc)
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def _apply_rollover(self, snapshot: MetricsSnapshot) -> MetricsSnapshot:
        today = self._today_str()
        if snapshot.last_rollover_date != today:
            snapshot.last_rollover_date = today
            snapshot.today_successful_orders = 0
        return snapshot

    def snapshot(self) -> MetricsSnapshot:
        """Load current metrics snapshot, applying daily rollover if needed."""
        with self._lock:
            snap = self._apply_rollover(self._load_unlocked())
            self._save_unlocked(snap)
            return snap

    def record_success(self) -> MetricsSnapshot:
        """Atomically increment daily and historical success counters."""
        with self._lock:
            snap = self._apply_rollover(self._load_unlocked())
            snap.today_successful_orders += 1
            snap.total_successful_orders += 1
            self._save_unlocked(snap)
            return snap

    def increment(self, **deltas: int) -> MetricsSnapshot:
        """Atomically increment one or more operational counters."""
        with self._lock:
            snap = self._apply_rollover(self._load_unlocked())
            for field_name, delta in deltas.items():
                if not hasattr(snap, field_name):
                    raise AttributeError(f"Unknown metrics field '{field_name}'.")
                current = int(getattr(snap, field_name))
                setattr(snap, field_name, current + int(delta))
            self._save_unlocked(snap)
            return snap
