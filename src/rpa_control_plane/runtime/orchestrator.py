"""Main worker state machine orchestrating queue, 5250 terminal, OTP 2FA, and self-healing."""

from __future__ import annotations

import logging
import sqlite3
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum

from rpa_control_plane.auth.imap_otp_reader import ImapOtpReader
from rpa_control_plane.runtime.metrics import MetricsStore
from rpa_control_plane.runtime.notifier import AlertEvent, AsyncWebhookNotifier
from rpa_control_plane.runtime.watchdog import RuntimeWatchdog, WorkerHeartbeat
from rpa_control_plane.safety.canary_queue import (
    CanaryAccountStatus,
    CanaryExecutionController,
)
from rpa_control_plane.safety.rollout_policy import ProfileSecurityError, RolloutPolicy
from rpa_control_plane.storage.queue_gateway import (
    OrderStatus,
    QueueRepository,
    UncertainTransactionError,
    WorkOrder,
)
from rpa_control_plane.terminal.adapter import (
    FunctionKey,
    TerminalError,
    TerminalProtocol,
    TerminalSessionExpiredError,
)
from rpa_control_plane.terminal.screen_verifier import ScreenStatus, ScreenVerifier

logger = logging.getLogger(__name__)


class WorkerState(StrEnum):
    """Explicit operational states of the control-plane worker."""

    IDLE = "IDLE"
    ACQUIRING_ORDER = "ACQUIRING_ORDER"
    TERMINAL_SYNC = "TERMINAL_SYNC"
    OTP_AUTH = "OTP_AUTH"
    COMPLETING = "COMPLETING"
    RECOVERING = "RECOVERING"
    STOPPED = "STOPPED"


@dataclass(frozen=True, slots=True)
class OrderExecutionResult:
    """Outcome of processing a single queued work order."""

    order_id: str
    account_id: str
    succeeded: bool
    resolution_code: str
    recoveries: int = 0
    uncertain: bool = False


@dataclass(slots=True)
class CycleSummary:
    """Aggregated telemetry from running one orchestrator batch."""

    processed: int = 0
    succeeded: int = 0
    failed: int = 0
    recoveries: int = 0
    session_recoveries: int = 0
    row24_recoveries: int = 0
    db_recoveries: int = 0
    uncertain_aborts: int = 0
    elapsed_ms: float = 0.0
    webhook_max_main_latency_ms: float = 0.0
    results: list[OrderExecutionResult] = field(default_factory=list)


class ControlPlaneOrchestrator:
    """Coordinates transactional queue processing with self-healing terminal recovery."""

    def __init__(
        self,
        *,
        worker_id: str,
        policy: RolloutPolicy,
        queue_repo: QueueRepository,
        terminal: TerminalProtocol,
        verifier: ScreenVerifier,
        otp_reader: ImapOtpReader | None,
        metrics: MetricsStore,
        notifier: AsyncWebhookNotifier,
        terminal_user: str,
        terminal_password: str,
        canary_controller: CanaryExecutionController | None = None,
        watchdog: RuntimeWatchdog | None = None,
        max_terminal_retries: int = 3,
        max_db_retries: int = 3,
    ) -> None:
        self.worker_id = worker_id
        self.policy = policy
        self.queue_repo = queue_repo
        self.terminal = terminal
        self.verifier = verifier
        self.otp_reader = otp_reader
        self.metrics = metrics
        self.notifier = notifier
        self.terminal_user = terminal_user
        self.terminal_password = terminal_password
        self.canary_controller = canary_controller
        self.watchdog = watchdog
        self.max_terminal_retries = max_terminal_retries
        self.max_db_retries = max_db_retries
        self.state = WorkerState.IDLE

    def _transition(self, new_state: WorkerState, order_id: str | None = None) -> None:
        self.state = new_state
        if self.watchdog is not None:
            self.watchdog.beat(
                self.worker_id,
                state=new_state.value,
                current_order_id=order_id,
            )

    def handle_stuck_worker(self, _heartbeat: WorkerHeartbeat) -> None:
        """Watchdog callback resetting terminal to Main Menu if a worker stalls."""
        self._transition(WorkerState.RECOVERING)
        try:
            self.verifier.execute_escape_sequence(self.terminal)
        except Exception as exc:
            logger.warning("Stuck-worker terminal escape failed: %s", exc)
        self.metrics.increment(watchdog_recoveries=1)

    def _ensure_terminal_ready(self, summary: CycleSummary) -> None:
        if not self.terminal.is_connected():
            self.terminal.connect()
        try:
            screen = self.terminal.read_screen()
            inspection = self.verifier.inspect(screen)
        except TerminalSessionExpiredError:
            inspection = None

        if inspection is not None and inspection.status == ScreenStatus.READY:
            if screen.screen_name == "MAIN_MENU":
                return
            self.verifier.execute_escape_sequence(self.terminal)
            return

        self._transition(WorkerState.RECOVERING)
        if inspection is None or inspection.status in (
            ScreenStatus.SESSION_EXPIRED,
            ScreenStatus.SIGN_ON_REQUIRED,
        ):
            summary.session_recoveries += 1
            self.metrics.increment(session_recoveries=1)
        else:
            summary.row24_recoveries += 1
            self.metrics.increment(row24_recoveries=1)

        summary.recoveries += 1
        self.verifier.recover_to_ready(
            self.terminal,
            self.terminal_user,
            self.terminal_password,
            max_attempts=self.max_terminal_retries,
        )

    def _sync_order_on_terminal(
        self,
        order: WorkOrder,
        summary: CycleSummary,
    ) -> str:
        last_error: Exception | None = None
        for attempt in range(1, self.max_terminal_retries + 1):
            try:
                self._ensure_terminal_ready(summary)
                self.terminal.send_text("1")
                self.terminal.send_key(FunctionKey.ENTER)
                self.terminal.set_field("account_id", order.account_id)
                self.terminal.set_field("order_id", order.order_id)
                self.terminal.send_key(FunctionKey.ENTER)

                lookup_screen = self.terminal.read_screen()
                lookup_insp = self.verifier.inspect(lookup_screen)
                if lookup_insp.status != ScreenStatus.READY:
                    raise TerminalError(
                        f"Row 24 lookup error ({lookup_insp.error_code}): "
                        f"{lookup_insp.row_24_text}"
                    )

                detail_screen = self.terminal.send_key(FunctionKey.F9)
                detail_insp = self.verifier.inspect(detail_screen)
                if detail_insp.status != ScreenStatus.READY or (
                    detail_screen.screen_name != "BILLING_DETAIL"
                ):
                    raise TerminalError(
                        f"Detail navigation fault ({detail_insp.error_code}): "
                        f"{detail_insp.row_24_text}"
                    )

                self.terminal.set_field("action_type", order.action_type)
                self.terminal.set_field("unit_count", str(order.unit_count))
                self.terminal.set_field("status_flag", "SYNCED")
                confirm_screen = self.terminal.send_key(FunctionKey.ENTER)
                confirm_insp = self.verifier.inspect(confirm_screen)
                if confirm_insp.status != ScreenStatus.READY or (
                    confirm_screen.screen_name != "CONFIRM_PANEL"
                ):
                    raise TerminalError(
                        f"Confirmation rejected ({confirm_insp.error_code}): "
                        f"{confirm_insp.row_24_text}"
                    )

                self.terminal.send_key(FunctionKey.F3)
                return "SYNCED_OK"
            except TerminalSessionExpiredError as exc:
                last_error = exc
                logger.warning(
                    "Terminal session expired on order %s (attempt %d/%d): %s",
                    order.order_id,
                    attempt,
                    self.max_terminal_retries,
                    exc,
                )
                self._transition(WorkerState.RECOVERING, order.order_id)
                summary.session_recoveries += 1
                summary.recoveries += 1
                self.metrics.increment(session_recoveries=1)
                self.verifier.recover_to_ready(
                    self.terminal,
                    self.terminal_user,
                    self.terminal_password,
                    max_attempts=self.max_terminal_retries,
                )
            except TerminalError as exc:
                last_error = exc
                logger.warning(
                    "Recoverable terminal error on order %s (attempt %d/%d): %s",
                    order.order_id,
                    attempt,
                    self.max_terminal_retries,
                    exc,
                )
                self._transition(WorkerState.RECOVERING, order.order_id)
                summary.row24_recoveries += 1
                summary.recoveries += 1
                self.metrics.increment(row24_recoveries=1)
                self.verifier.recover_to_ready(
                    self.terminal,
                    self.terminal_user,
                    self.terminal_password,
                    max_attempts=self.max_terminal_retries,
                )

        raise TerminalError(f"Exhausted terminal retries for order {order.order_id}: {last_error}")

    def _fetch_and_acquire_with_retry(
        self,
        excluded_accounts: Sequence[str],
        summary: CycleSummary,
    ) -> WorkOrder | None:
        for attempt in range(1, self.max_db_retries + 1):
            try:
                candidate = self.queue_repo.fetch_next_pending(
                    self.worker_id,
                    excluded_accounts=excluded_accounts,
                )
                if candidate is None:
                    return None
                if candidate.status == OrderStatus.PENDING:
                    self.queue_repo.acquire_order(
                        candidate.order_id,
                        candidate.version,
                        self.worker_id,
                    )
                    refreshed = self.queue_repo.get_order(candidate.order_id)
                    return refreshed or candidate
                return candidate
            except sqlite3.OperationalError as exc:
                logger.warning(
                    "Transient DB lock during fetch/acquire (attempt %d/%d): %s",
                    attempt,
                    self.max_db_retries,
                    exc,
                )
                summary.db_recoveries += 1
                summary.recoveries += 1
                self.metrics.increment(db_recoveries=1)
                time.sleep(0.02 * attempt)
        raise sqlite3.OperationalError("Exceeded max retries acquiring queued work order.")

    def run_cycle(
        self,
        *,
        max_orders: int = 10,
        require_otp: bool = False,
    ) -> CycleSummary:
        """Process up to ``max_orders`` queued work orders with full self-healing."""
        cycle_start_ns = time.perf_counter_ns()
        summary = CycleSummary()
        excluded_accounts: list[str] = []

        self.notifier.start()
        if self.watchdog is not None:
            self.watchdog.start()

        try:
            for _ in range(max_orders):
                self._transition(WorkerState.ACQUIRING_ORDER)
                try:
                    order = self._fetch_and_acquire_with_retry(excluded_accounts, summary)
                except UncertainTransactionError as exc:
                    summary.uncertain_aborts += 1
                    self.metrics.increment(uncertain_aborts=1)
                    self.notifier.notify(
                        AlertEvent(
                            event_type="ACQUIRE_UNCERTAIN_HALT",
                            severity="CRITICAL",
                            worker_id=self.worker_id,
                            message=f"Uncertain acquire halted safely: {exc}",
                        )
                    )
                    self.metrics.increment(webhook_dispatched=1)
                    break
                if order is None:
                    break

                if self.policy.requires_canary_allowlist:
                    if self.canary_controller is None:
                        raise ProfileSecurityError(
                            "CanaryExecutionController is required for canary rollout levels."
                        )
                    if not self.canary_controller.is_authorized(order.account_id):
                        excluded_accounts.append(order.account_id)
                        self.queue_repo.release_or_fail_order(
                            order.order_id,
                            order.version,
                            OrderStatus.QUARANTINED,
                            "NON_ALLOWLISTED_CANARY_ACCOUNT",
                        )
                        continue
                    if not self.canary_controller.reserve_account(order.account_id):
                        excluded_accounts.append(order.account_id)
                        self.queue_repo.release_or_fail_order(
                            order.order_id,
                            order.version,
                            OrderStatus.PENDING,
                            "CANARY_QUOTA_EXHAUSTED",
                        )
                        break

                summary.processed += 1
                self._transition(WorkerState.TERMINAL_SYNC, order.order_id)

                try:
                    resolution = self._sync_order_on_terminal(order, summary)

                    if require_otp and self.otp_reader is not None:
                        self._transition(WorkerState.OTP_AUTH, order.order_id)
                        prev_uid = self.otp_reader.get_latest_uid()
                        otp = self.otp_reader.poll_for_otp(
                            previous_uid=prev_uid,
                            sent_timestamp=time.time(),
                        )
                        if not otp:
                            raise RuntimeError("2FA OTP polling timed out.")
                        resolution = f"{resolution}:OTP_{otp}"

                    self._transition(WorkerState.COMPLETING, order.order_id)
                    write_res = self.queue_repo.complete_order(
                        order.order_id,
                        order.version,
                        self.worker_id,
                        resolution,
                    )
                    if write_res.dry_run_blocked:
                        excluded_accounts.append(order.account_id)

                    if self.canary_controller is not None and self.policy.requires_canary_allowlist:
                        self.canary_controller.record_outcome(
                            order.account_id,
                            CanaryAccountStatus.EXECUTED,
                            resolution,
                        )

                    summary.succeeded += 1
                    self.metrics.record_success()
                    self.notifier.notify(
                        AlertEvent(
                            event_type="ORDER_COMPLETED",
                            severity="INFO",
                            worker_id=self.worker_id,
                            order_id=order.order_id,
                            message=f"Order {order.order_id} completed ({resolution})",
                            metadata={
                                "dry_run_blocked": write_res.dry_run_blocked,
                                "account_id": order.account_id,
                            },
                        )
                    )
                    self.metrics.increment(webhook_dispatched=1)
                    summary.results.append(
                        OrderExecutionResult(
                            order_id=order.order_id,
                            account_id=order.account_id,
                            succeeded=True,
                            resolution_code=resolution,
                            recoveries=summary.recoveries,
                        )
                    )
                except UncertainTransactionError as exc:
                    summary.failed += 1
                    summary.uncertain_aborts += 1
                    self.metrics.increment(failed_orders=1, uncertain_aborts=1)
                    if self.canary_controller is not None and self.policy.requires_canary_allowlist:
                        self.canary_controller.record_outcome(
                            order.account_id,
                            CanaryAccountStatus.UNCERTAIN_RESULT,
                            str(exc),
                        )
                    self.notifier.notify(
                        AlertEvent(
                            event_type="ORDER_UNCERTAIN_HALT",
                            severity="CRITICAL",
                            worker_id=self.worker_id,
                            order_id=order.order_id,
                            message=f"Uncertain commit on {order.order_id}: {exc}",
                        )
                    )
                    self.metrics.increment(webhook_dispatched=1)
                    summary.results.append(
                        OrderExecutionResult(
                            order_id=order.order_id,
                            account_id=order.account_id,
                            succeeded=False,
                            resolution_code="UNCERTAIN_ABORT",
                            uncertain=True,
                        )
                    )
                    break
                except Exception as exc:
                    summary.failed += 1
                    self.metrics.increment(failed_orders=1)
                    if self.canary_controller is not None and self.policy.requires_canary_allowlist:
                        self.canary_controller.record_outcome(
                            order.account_id,
                            CanaryAccountStatus.ABORTED_PRE_SEND,
                            str(exc),
                        )
                    try:
                        self.queue_repo.release_or_fail_order(
                            order.order_id,
                            order.version,
                            OrderStatus.FAILED,
                            str(exc),
                        )
                    except UncertainTransactionError:
                        summary.uncertain_aborts += 1
                    self.notifier.notify(
                        AlertEvent(
                            event_type="ORDER_FAILED",
                            severity="ERROR",
                            worker_id=self.worker_id,
                            order_id=order.order_id,
                            message=f"Order {order.order_id} failed: {exc}",
                        )
                    )
                    self.metrics.increment(webhook_dispatched=1)
                    summary.results.append(
                        OrderExecutionResult(
                            order_id=order.order_id,
                            account_id=order.account_id,
                            succeeded=False,
                            resolution_code="FAILED",
                        )
                    )
        finally:
            self._transition(WorkerState.STOPPED)
            if self.watchdog is not None:
                self.watchdog.clear_worker(self.worker_id)
                self.watchdog.stop()
            self.notifier.flush(timeout_seconds=2.0)
            self.notifier.stop()

        summary.elapsed_ms = (time.perf_counter_ns() - cycle_start_ns) / 1_000_000.0
        summary.webhook_max_main_latency_ms = self.notifier.max_main_thread_latency_ms
        return summary
