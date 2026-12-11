"""Tests for runtime watchdog, atomic metrics persistence, and non-blocking webhook notifier."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from rpa_control_plane.runtime.metrics import MetricsStore
from rpa_control_plane.runtime.notifier import (
    AlertEvent,
    AsyncWebhookNotifier,
    MockWebhookSink,
)
from rpa_control_plane.runtime.watchdog import RuntimeWatchdog, WorkerHeartbeat
from rpa_control_plane.safety.rollout_policy import resolve_rollout_policy


def test_metrics_store_atomic_persistence_and_daily_rollover(tmp_path: Path) -> None:
    metrics_path = tmp_path / "metrics.json"
    store = MetricsStore(metrics_path)

    snap1 = store.record_success()
    assert snap1.today_successful_orders == 1
    assert snap1.total_successful_orders == 1

    # Simulate yesterday's rollover date on disk
    raw = json.loads(metrics_path.read_text(encoding="utf-8"))
    yesterday = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%d")
    raw["last_rollover_date"] = yesterday
    metrics_path.write_text(json.dumps(raw), encoding="utf-8")

    snap2 = store.record_success()
    assert snap2.today_successful_orders == 1
    assert snap2.total_successful_orders == 2


def test_non_blocking_notifier_keeps_main_thread_under_5ms_with_slow_sink() -> None:
    policy = resolve_rollout_policy("simulation", "0")
    slow_sink = MockWebhookSink(simulated_io_delay_ms=30.0)
    notifier = AsyncWebhookNotifier(policy, sink=slow_sink)
    notifier.start()

    try:
        results = [
            notifier.notify(
                AlertEvent(
                    event_type="TEST_ALERT",
                    severity="INFO",
                    worker_id="worker-01",
                    order_id=f"ORD-{i}",
                    message=f"Processed order with contact ops{i}@example.com",
                )
            )
            for i in range(5)
        ]
        assert all(r.accepted for r in results)
        assert notifier.max_main_thread_latency_ms < 5.0
        assert notifier.flush(timeout_seconds=2.0) is True
        events = slow_sink.snapshot()
        assert len(events) == 5
        assert all("[REDACTED_EMAIL]" in ev.message for ev in events)
    finally:
        notifier.stop()


def test_watchdog_detects_stuck_worker_and_invokes_recovery_callback() -> None:
    recovered: list[WorkerHeartbeat] = []
    wd = RuntimeWatchdog(
        check_interval_seconds=0.05,
        stuck_threshold_seconds=0.1,
        on_stuck_worker=recovered.append,
    )
    wd.beat("worker-stuck", state="TERMINAL_SYNC", current_order_id="ORD-77")
    wd.beat("worker-stopped", state="STOPPED", current_order_id=None)

    time.sleep(0.15)
    triggered = wd.check_once()
    assert triggered == ["worker-stuck"]
    assert len(recovered) == 1
    assert recovered[0].worker_id == "worker-stuck"
    assert recovered[0].current_order_id == "ORD-77"
    assert wd.total_recoveries == 1
