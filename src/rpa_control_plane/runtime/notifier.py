"""Non-blocking background webhook alert dispatcher with latency telemetry."""

from __future__ import annotations

import contextlib
import json
import logging
import queue
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from rpa_control_plane.safety.log_sanitizer import LogSanitizer, sanitize_text
from rpa_control_plane.safety.rollout_policy import Capability, RolloutPolicy

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AlertEvent:
    """Structured alert payload emitted by control-plane workers."""

    event_type: str
    severity: str
    worker_id: str
    message: str
    order_id: str | None = None
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)

    def sanitized(self, sanitizer: LogSanitizer | None = None) -> AlertEvent:
        """Return a copy of the alert with DLP-sensitive tokens/emails masked."""
        clean_meta = {
            str(k): sanitize_text(v, sanitizer) for k, v in self.metadata.items()
        }
        return AlertEvent(
            event_type=self.event_type,
            severity=self.severity,
            worker_id=self.worker_id,
            message=sanitize_text(self.message, sanitizer),
            order_id=self.order_id,
            timestamp=self.timestamp,
            metadata=clean_meta,
        )


@dataclass(frozen=True, slots=True)
class WebhookDispatchResult:
    """Result returned immediately on the caller thread after enqueuing."""

    accepted: bool
    main_thread_latency_ms: float
    dropped_reason: str | None = None


class WebhookSink(Protocol):
    """Transport sink for webhook alert events."""

    def send(self, event: AlertEvent) -> int:
        """Deliver an alert event and return an HTTP-style status code."""


class MockWebhookSink:
    """Offline webhook receiver storing delivered alerts with optional simulated I/O delay."""

    def __init__(self, *, simulated_io_delay_ms: float = 10.0) -> None:
        self.simulated_io_delay_ms = simulated_io_delay_ms
        self._lock = threading.Lock()
        self.received_events: list[AlertEvent] = []

    def send(self, event: AlertEvent) -> int:
        """Simulate downstream HTTP latency on the background dispatcher thread."""
        if self.simulated_io_delay_ms > 0:
            time.sleep(self.simulated_io_delay_ms / 1000.0)
        with self._lock:
            self.received_events.append(event)
        return 202

    def snapshot(self) -> list[AlertEvent]:
        """Return a thread-safe copy of delivered alerts."""
        with self._lock:
            return list(self.received_events)


class HttpWebhookSink:
    """Production HTTP JSON webhook sink using stdlib urllib."""

    def __init__(self, webhook_url: str, *, timeout_seconds: float = 5.0) -> None:
        self.webhook_url = webhook_url
        self.timeout_seconds = timeout_seconds

    def send(self, event: AlertEvent) -> int:
        """POST JSON alert event to the configured webhook URL."""
        payload = json.dumps(asdict(event)).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return int(getattr(resp, "status", 200))


class AsyncWebhookNotifier:
    """Non-blocking background queue dispatcher keeping main-thread overhead < 5 ms."""

    def __init__(
        self,
        policy: RolloutPolicy,
        sink: WebhookSink | None = None,
        *,
        target_channel: str = "canary-ops-channel",
        max_queue_size: int = 256,
        sanitizer: LogSanitizer | None = None,
    ) -> None:
        self.policy = policy
        self.sink: WebhookSink = sink if sink is not None else MockWebhookSink()
        self.target_channel = target_channel
        self.sanitizer = sanitizer
        self._queue: queue.Queue[AlertEvent | None] = queue.Queue(maxsize=max_queue_size)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._latencies_ms: list[float] = []
        self._delivered_count = 0
        self._failed_count = 0
        self._stats_lock = threading.Lock()

    def start(self) -> None:
        """Start the background webhook worker thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="rpa-webhook-dispatcher",
            daemon=True,
        )
        self._thread.start()

    def stop(self, *, timeout_seconds: float = 3.0) -> None:
        """Flush queued events and terminate the background worker thread."""
        if self._thread is None:
            return
        self._stop_event.set()
        with contextlib.suppress(queue.Full):
            self._queue.put_nowait(None)
        self._thread.join(timeout=timeout_seconds)
        self._thread = None

    def flush(self, *, timeout_seconds: float = 3.0) -> bool:
        """Block until all currently queued alerts have been processed."""
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if self._queue.unfinished_tasks == 0:
                return True
            time.sleep(0.01)
        return self._queue.unfinished_tasks == 0

    def _run_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                break
            try:
                if (
                    isinstance(self.sink, HttpWebhookSink)
                    and not self.policy.can_dispatch_webhook
                ):
                    self.policy.assert_capability(
                        Capability.DISPATCH_WEBHOOK,
                        "http_webhook_dispatch",
                    )
                status = self.sink.send(item)
                if 200 <= status < 300:
                    with self._stats_lock:
                        self._delivered_count += 1
                else:
                    with self._stats_lock:
                        self._failed_count += 1
            except Exception as exc:
                logger.warning("Async webhook dispatch error: %s", exc)
                with self._stats_lock:
                    self._failed_count += 1
            finally:
                self._queue.task_done()

    def notify(self, event: AlertEvent) -> WebhookDispatchResult:
        """Enqueue a sanitized alert without blocking the caller's main thread."""
        start_ns = time.perf_counter_ns()
        if self._thread is None or not self._thread.is_alive():
            self.start()

        clean_event = event.sanitized(self.sanitizer)
        try:
            self._queue.put_nowait(clean_event)
            accepted = True
            reason = None
        except queue.Full:
            accepted = False
            reason = "queue_full"
            with self._stats_lock:
                self._failed_count += 1

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        with self._stats_lock:
            self._latencies_ms.append(elapsed_ms)

        return WebhookDispatchResult(
            accepted=accepted,
            main_thread_latency_ms=elapsed_ms,
            dropped_reason=reason,
        )

    @property
    def max_main_thread_latency_ms(self) -> float:
        """Return the maximum observed main-thread enqueue latency in milliseconds."""
        with self._stats_lock:
            return max(self._latencies_ms) if self._latencies_ms else 0.0

    @property
    def avg_main_thread_latency_ms(self) -> float:
        """Return mean main-thread enqueue latency in milliseconds."""
        with self._stats_lock:
            if not self._latencies_ms:
                return 0.0
            return sum(self._latencies_ms) / len(self._latencies_ms)

    @property
    def delivered_count(self) -> int:
        """Return total alerts successfully delivered by background thread."""
        with self._stats_lock:
            return self._delivered_count

    @property
    def failed_count(self) -> int:
        """Return total alerts that failed or were dropped."""
        with self._stats_lock:
            return self._failed_count
