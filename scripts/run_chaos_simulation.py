"""Run reproducible chaos engineering simulations measuring self-healing & latency."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from rpa_control_plane.auth.imap_otp_reader import (  # noqa: E402
    ImapOtpConfig,
    ImapOtpReader,
    MockEmailMessage,
    MockImapOtpProvider,
)
from rpa_control_plane.runtime.metrics import MetricsStore  # noqa: E402
from rpa_control_plane.runtime.notifier import (  # noqa: E402
    AsyncWebhookNotifier,
    MockWebhookSink,
)
from rpa_control_plane.runtime.orchestrator import ControlPlaneOrchestrator  # noqa: E402
from rpa_control_plane.runtime.watchdog import RuntimeWatchdog  # noqa: E402
from rpa_control_plane.safety.log_sanitizer import LogSanitizer  # noqa: E402
from rpa_control_plane.safety.rollout_policy import resolve_rollout_policy  # noqa: E402
from rpa_control_plane.storage.queue_gateway import (  # noqa: E402
    OrderStatus,
    SqliteQueueGateway,
    WorkOrder,
)
from rpa_control_plane.terminal.adapter import (  # noqa: E402
    MockTerminal5250,
    TerminalFault,
)
from rpa_control_plane.terminal.screen_verifier import ScreenVerifier  # noqa: E402


def run_chaos_suite(work_dir: Path) -> dict[str, object]:
    """Execute 4 deterministic chaos scenarios and return measured SRE benchmarks."""
    policy = resolve_rollout_policy("simulation", "0")
    work_dir.mkdir(parents=True, exist_ok=True)
    sanitizer = LogSanitizer()
    sanitizer.register_secret("mock-imap-pass", "IMAP_PASS")

    # ------------------------------------------------------------------
    # Scenario 1: Session Expiration & Transient Disconnect Recovery
    # ------------------------------------------------------------------
    s1_db = work_dir / "s1_session.db"
    gw1 = SqliteQueueGateway(s1_db, policy, allow_local_sandbox=True)
    gw1.initialize()
    gw1.seed_orders(
        [WorkOrder(order_id=f"S1-{i:03d}", account_id=f"ACC-1{i:03d}") for i in range(1, 6)]
    )
    term1 = MockTerminal5250(policy=policy, allow_local_sandbox=True)
    term1.inject_fault(TerminalFault.SESSION_EXPIRED)
    term1.inject_fault(TerminalFault.TRANSIENT_DISCONNECT)
    term1.inject_fault(TerminalFault.SESSION_EXPIRED)

    sink1 = MockWebhookSink(simulated_io_delay_ms=25.0)
    not1 = AsyncWebhookNotifier(policy, sink=sink1, sanitizer=sanitizer)
    met1 = MetricsStore(work_dir / "s1_metrics.json")
    orch1 = ControlPlaneOrchestrator(
        worker_id="chaos-s1",
        policy=policy,
        queue_repo=gw1,
        terminal=term1,
        verifier=ScreenVerifier(),
        otp_reader=None,
        metrics=met1,
        notifier=not1,
        terminal_user=term1.username,
        terminal_password=term1.password,
        max_terminal_retries=5,
    )
    sum1 = orch1.run_cycle(max_orders=5)
    gw1.close()

    # ------------------------------------------------------------------
    # Scenario 2: Row 24 Error + X II Input Inhibited + F9 Timeout
    # ------------------------------------------------------------------
    s2_db = work_dir / "s2_row24.db"
    gw2 = SqliteQueueGateway(s2_db, policy, allow_local_sandbox=True)
    gw2.initialize()
    gw2.seed_orders(
        [WorkOrder(order_id=f"S2-{i:03d}", account_id=f"ACC-2{i:03d}") for i in range(1, 6)]
    )
    term2 = MockTerminal5250(policy=policy, allow_local_sandbox=True)
    term2.inject_fault(TerminalFault.ROW24_ERROR)
    term2.inject_fault(TerminalFault.INPUT_INHIBITED)
    term2.inject_fault(TerminalFault.F9_TIMEOUT)

    sink2 = MockWebhookSink(simulated_io_delay_ms=25.0)
    not2 = AsyncWebhookNotifier(policy, sink=sink2, sanitizer=sanitizer)
    met2 = MetricsStore(work_dir / "s2_metrics.json")
    orch2 = ControlPlaneOrchestrator(
        worker_id="chaos-s2",
        policy=policy,
        queue_repo=gw2,
        terminal=term2,
        verifier=ScreenVerifier(),
        otp_reader=None,
        metrics=met2,
        notifier=not2,
        terminal_user=term2.username,
        terminal_password=term2.password,
        max_terminal_retries=5,
    )
    sum2 = orch2.run_cycle(max_orders=5)
    gw2.close()

    # ------------------------------------------------------------------
    # Scenario 3: DB Transient Lock Recovery + Uncertain Commit Guard
    # ------------------------------------------------------------------
    s3_db = work_dir / "s3_db_fault.db"
    gw3 = SqliteQueueGateway(s3_db, policy, allow_local_sandbox=True)
    try:
        gw3.initialize()
        gw3.seed_orders(
            [WorkOrder(order_id=f"S3-{i:03d}", account_id=f"ACC-3{i:03d}") for i in range(1, 5)]
        )
        # First two orders face transient DB read/acquire locks; 3rd hits uncertain commit (-1)
        gw3.inject_fault("db_lock")
        gw3.inject_fault("db_lock")

        term3 = MockTerminal5250(policy=policy, allow_local_sandbox=True)
        sink3 = MockWebhookSink(simulated_io_delay_ms=25.0)
        not3 = AsyncWebhookNotifier(policy, sink=sink3, sanitizer=sanitizer)
        met3 = MetricsStore(work_dir / "s3_metrics.json")
        orch3 = ControlPlaneOrchestrator(
            worker_id="chaos-s3",
            policy=policy,
            queue_repo=gw3,
            terminal=term3,
            verifier=ScreenVerifier(),
            otp_reader=None,
            metrics=met3,
            notifier=not3,
            terminal_user=term3.username,
            terminal_password=term3.password,
            max_db_retries=4,
        )
        sum3_recovered = orch3.run_cycle(max_orders=2)
        gw3.inject_fault("uncertain_commit")
        sum3_uncertain = orch3.run_cycle(max_orders=2)
        remaining_pending = len(gw3.list_orders(OrderStatus.PENDING))
    finally:
        gw3.close()

    # ------------------------------------------------------------------
    # Scenario 4: Delayed IMAPS OTP (with transient IMAP abort) + Watchdog
    # ------------------------------------------------------------------
    s4_db = work_dir / "s4_otp_watchdog.db"
    gw4 = SqliteQueueGateway(s4_db, policy, allow_local_sandbox=True)
    gw4.initialize()
    gw4.seed_orders(
        [WorkOrder(order_id=f"S4-{i:03d}", account_id=f"ACC-4{i:03d}") for i in range(1, 3)]
    )
    term4 = MockTerminal5250(policy=policy, allow_local_sandbox=True)
    imap_provider = MockImapOtpProvider(
        inject_abort_polls=1,
        messages=[
            MockEmailMessage(
                uid=10,
                sender="noreply@example.com",
                subject="Verification PIN",
                plain_body="Old OTP 111111",
            ),
            MockEmailMessage(
                uid=11,
                sender="noreply@example.com",
                subject="Verification PIN",
                html_body="<div style='color:#666666'>Code: <b>842951</b></div>",
                deliver_after_polls=4,
            ),
            MockEmailMessage(
                uid=12,
                sender="noreply@example.com",
                subject="Verification PIN",
                html_body="<div style='color:#666666'>Code: <b>931742</b></div>",
                deliver_after_polls=7,
            ),
        ],
    )
    otp_reader = ImapOtpReader(
        ImapOtpConfig(
            host="127.0.0.1",
            username="otp-inbox@example.com",
            password="mock-imap-pass",
            poll_interval_seconds=0.02,
            timeout_seconds=1.5,
        ),
        client_factory=imap_provider.create_client,
    )
    sink4 = MockWebhookSink(simulated_io_delay_ms=25.0)
    not4 = AsyncWebhookNotifier(policy, sink=sink4, sanitizer=sanitizer)
    met4 = MetricsStore(work_dir / "s4_metrics.json")
    orch4 = ControlPlaneOrchestrator(
        worker_id="chaos-s4",
        policy=policy,
        queue_repo=gw4,
        terminal=term4,
        verifier=ScreenVerifier(),
        otp_reader=otp_reader,
        metrics=met4,
        notifier=not4,
        terminal_user=term4.username,
        terminal_password=term4.password,
    )
    wd = RuntimeWatchdog(
        check_interval_seconds=0.5,
        stuck_threshold_seconds=0.1,
        on_stuck_worker=orch4.handle_stuck_worker,
    )
    wd.beat("chaos-s4", state="TERMINAL_SYNC", current_order_id="S4-001")
    time.sleep(0.15)
    stuck_detected = wd.check_once()
    wd.stuck_threshold_seconds = 5.0
    orch4.watchdog = wd
    sum4 = orch4.run_cycle(max_orders=2, require_otp=True)
    gw4.close()

    all_latencies = [
        not1.avg_main_thread_latency_ms,
        not2.avg_main_thread_latency_ms,
        not3.avg_main_thread_latency_ms,
        not4.avg_main_thread_latency_ms,
    ]
    max_latency = max(
        not1.max_main_thread_latency_ms,
        not2.max_main_thread_latency_ms,
        not3.max_main_thread_latency_ms,
        not4.max_main_thread_latency_ms,
    )

    return {
        "scenarios": {
            "session_expiration_recovery": {
                "processed": sum1.processed,
                "succeeded": sum1.succeeded,
                "session_recoveries": sum1.session_recoveries,
                "recovery_rate_pct": round(sum1.succeeded / max(1, sum1.processed) * 100.0, 2),
                "elapsed_ms": round(sum1.elapsed_ms, 2),
            },
            "row24_and_input_lock_recovery": {
                "processed": sum2.processed,
                "succeeded": sum2.succeeded,
                "row24_recoveries": sum2.row24_recoveries,
                "recovery_rate_pct": round(sum2.succeeded / max(1, sum2.processed) * 100.0, 2),
                "elapsed_ms": round(sum2.elapsed_ms, 2),
            },
            "db_lock_and_uncertain_guard": {
                "lock_recovered_succeeded": sum3_recovered.succeeded,
                "db_recoveries": sum3_recovered.db_recoveries,
                "uncertain_aborts": sum3_uncertain.uncertain_aborts,
                "duplicate_retry_prevented": (
                    sum3_uncertain.uncertain_aborts == 1 and remaining_pending == 2
                ),
                "elapsed_ms": round(sum3_recovered.elapsed_ms + sum3_uncertain.elapsed_ms, 2),
            },
            "imaps_otp_and_watchdog": {
                "processed": sum4.processed,
                "succeeded": sum4.succeeded,
                "watchdog_stuck_triggered": len(stuck_detected),
                "metrics_snapshot": asdict(met4.snapshot()),
                "elapsed_ms": round(sum4.elapsed_ms, 2),
            },
        },
        "webhook_telemetry": {
            "simulated_downstream_io_ms": 25.0,
            "avg_main_thread_latency_ms": round(sum(all_latencies) / len(all_latencies), 4),
            "max_main_thread_latency_ms": round(max_latency, 4),
            "under_5ms_sla": max_latency < 5.0,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run RPA control-plane chaos simulation")
    parser.add_argument("--work-dir", type=Path, default=None)
    args = parser.parse_args()

    if args.work_dir is not None:
        report = run_chaos_suite(args.work_dir)
    else:
        with tempfile.TemporaryDirectory(prefix="rpa_chaos_") as tmp:
            report = run_chaos_suite(Path(tmp))

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
