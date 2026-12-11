"""Unified CLI for the Resilient RPA Control Plane."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from rpa_control_plane.auth.imap_otp_reader import (
    ImapOtpConfig,
    ImapOtpReader,
    MockEmailMessage,
    MockImapOtpProvider,
)
from rpa_control_plane.config import ControlPlaneSettings
from rpa_control_plane.runtime.metrics import MetricsStore
from rpa_control_plane.runtime.notifier import AsyncWebhookNotifier, MockWebhookSink
from rpa_control_plane.runtime.orchestrator import ControlPlaneOrchestrator
from rpa_control_plane.runtime.watchdog import RuntimeWatchdog
from rpa_control_plane.safety.canary_queue import CanaryExecutionController
from rpa_control_plane.safety.log_sanitizer import LogSanitizer, install_dlp_filter
from rpa_control_plane.safety.rollout_policy import (
    Capability,
    SafetyLevel,
    resolve_rollout_policy,
)
from rpa_control_plane.storage.queue_gateway import (
    OrderStatus,
    SqliteQueueGateway,
    WorkOrder,
)
from rpa_control_plane.terminal.adapter import MockTerminal5250, TerminalFault
from rpa_control_plane.terminal.macro_compiler import XmlMacroCompiler
from rpa_control_plane.terminal.screen_verifier import ScreenVerifier


def _configure_logging(settings: ControlPlaneSettings, *, verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    sanitizer = LogSanitizer()
    sanitizer.register_env_secrets()
    sanitizer.register_secret(settings.terminal_password, "TERMINAL_PASSWORD")
    sanitizer.register_secret(settings.imap_password, "IMAP_PASSWORD")
    install_dlp_filter(sanitizer=sanitizer)


def _seed_default_orders_if_empty(gateway: SqliteQueueGateway) -> None:
    if gateway.list_orders():
        return
    sample_orders = [
        WorkOrder(order_id="ORD-9001", account_id="ACC-1001", unit_count=2),
        WorkOrder(order_id="ORD-9002", account_id="ACC-1002", unit_count=1),
        WorkOrder(order_id="ORD-9003", account_id="ACC-1003", unit_count=4),
        WorkOrder(order_id="ORD-9004", account_id="ACC-1004", unit_count=3),
    ]
    gateway.seed_orders(sample_orders)


def _cmd_run(args: argparse.Namespace) -> int:
    env_overrides = dict(os.environ)
    if args.mode is not None:
        env_overrides["RPA_MODE"] = args.mode
    if args.safety_level is not None:
        env_overrides["RPA_SAFETY_LEVEL"] = str(args.safety_level)
    if args.db_path is not None:
        env_overrides["RPA_SQLITE_PATH"] = str(args.db_path)
    if args.metrics_path is not None:
        env_overrides["RPA_METRICS_PATH"] = str(args.metrics_path)

    settings = ControlPlaneSettings.from_env(env_overrides)
    _configure_logging(settings, verbose=args.verbose)
    policy = settings.policy

    # Local SQLite sandbox is enabled automatically in Level 0 simulation, or Level 1-3,6
    # where SQL storage is isolated locally while Level 4/5 exercise strict SQL policy rules.
    allow_local_sandbox = policy.level in (
        SafetyLevel.SIMULATION,
        SafetyLevel.TERMINAL_OBSERVE,
        SafetyLevel.TERMINAL_CANARY_WRITE,
        SafetyLevel.PORTAL_ISOLATED,
        SafetyLevel.ALERT_WEBHOOK_CANARY,
    )
    gateway = SqliteQueueGateway(
        settings.sqlite_path,
        policy,
        allow_local_sandbox=True if policy.is_simulation else allow_local_sandbox,
    )
    gateway.initialize()
    if policy.is_simulation or allow_local_sandbox:
        _seed_default_orders_if_empty(gateway)

    canary_ctrl: CanaryExecutionController | None = None
    if policy.requires_canary_allowlist:
        canary_ctrl = CanaryExecutionController(
            settings.canary_accounts_raw,
            settings.canary_state_path,
        )

    terminal = MockTerminal5250(
        policy=policy,
        username=settings.terminal_user,
        password=settings.terminal_password,
        allow_local_sandbox=True,
    )
    verifier = ScreenVerifier()
    imap_provider = MockImapOtpProvider(
        valid_username=settings.imap_user,
        valid_password=settings.imap_password,
        messages=[
            MockEmailMessage(
                uid=101,
                sender=settings.imap_sender_filter,
                subject="Enterprise Portal Verification PIN",
                plain_body="Your one-time verification code is 482913.",
            )
        ],
    )
    otp_reader = ImapOtpReader(
        ImapOtpConfig(
            host=settings.imap_host,
            port=settings.imap_port,
            username=settings.imap_user,
            password=settings.imap_password,
            sender_filter=settings.imap_sender_filter,
            subject_keyword=settings.imap_subject_keyword,
            timeout_seconds=1.5,
            poll_interval_seconds=0.05,
        ),
        client_factory=imap_provider.create_client,
    )
    metrics = MetricsStore(settings.metrics_path)
    sink = MockWebhookSink(simulated_io_delay_ms=10.0)
    notifier = AsyncWebhookNotifier(
        policy,
        sink=sink,
        target_channel=settings.webhook_target_channel,
    )
    orchestrator = ControlPlaneOrchestrator(
        worker_id=settings.worker_id,
        policy=policy,
        queue_repo=gateway,
        terminal=terminal,
        verifier=verifier,
        otp_reader=otp_reader,
        metrics=metrics,
        notifier=notifier,
        terminal_user=settings.terminal_user,
        terminal_password=settings.terminal_password,
        canary_controller=canary_ctrl,
    )
    watchdog = RuntimeWatchdog(
        check_interval_seconds=settings.watchdog_interval_seconds,
        stuck_threshold_seconds=settings.watchdog_timeout_seconds,
        on_stuck_worker=orchestrator.handle_stuck_worker,
    )
    orchestrator.watchdog = watchdog

    try:
        summary = orchestrator.run_cycle(
            max_orders=args.max_orders,
            require_otp=args.require_otp,
        )
    finally:
        gateway.close()

    output = {
        "policy": {
            "mode": policy.mode,
            "level": int(policy.level) if policy.level is not None else None,
            "description": policy.description,
            "fail_closed_triggered": policy.fail_closed_triggered,
        },
        "summary": {
            "processed": summary.processed,
            "succeeded": summary.succeeded,
            "failed": summary.failed,
            "recoveries": summary.recoveries,
            "elapsed_ms": round(summary.elapsed_ms, 3),
            "webhook_max_main_latency_ms": round(summary.webhook_max_main_latency_ms, 4),
        },
        "metrics": asdict(metrics.snapshot()),
    }
    print(json.dumps(output, indent=2))
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    env_overrides = dict(os.environ)
    if args.mode is not None:
        env_overrides["RPA_MODE"] = args.mode
    if args.safety_level is not None:
        env_overrides["RPA_SAFETY_LEVEL"] = str(args.safety_level)
    settings = ControlPlaneSettings.from_env(env_overrides)
    policy = settings.policy

    capabilities = {cap.value: policy.has_capability(cap) for cap in Capability}
    queue_counts: dict[str, int] = {}
    if settings.sqlite_path.is_file():
        sandbox_policy = resolve_rollout_policy("simulation", "0")
        gw = SqliteQueueGateway(settings.sqlite_path, sandbox_policy, allow_local_sandbox=True)
        try:
            for st in OrderStatus:
                queue_counts[st.value] = len(gw.list_orders(st))
        finally:
            gw.close()

    metrics_data: dict[str, Any] = {}
    if settings.metrics_path.is_file():
        metrics_data = asdict(MetricsStore(settings.metrics_path).snapshot())

    payload = {
        "worker_id": settings.worker_id,
        "mode": policy.mode,
        "safety_level": int(policy.level) if policy.level is not None else None,
        "description": policy.description,
        "fail_closed_triggered": policy.fail_closed_triggered,
        "capabilities": capabilities,
        "sqlite_path": str(settings.sqlite_path),
        "queue_counts": queue_counts,
        "metrics": metrics_data,
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_chaos_sim(args: argparse.Namespace) -> int:
    policy = resolve_rollout_policy("simulation", "0")
    base_dir = Path(args.work_dir)
    base_dir.mkdir(parents=True, exist_ok=True)
    db_path = base_dir / "chaos_sim.db"
    if db_path.exists():
        db_path.unlink()
    metrics_path = base_dir / "chaos_metrics.json"
    if metrics_path.exists():
        metrics_path.unlink()

    gateway = SqliteQueueGateway(db_path, policy, allow_local_sandbox=True)
    gateway.initialize()
    orders = [
        WorkOrder(order_id=f"CHAOS-{idx:04d}", account_id=f"ACC-{2000 + idx}", unit_count=1)
        for idx in range(1, args.orders + 1)
    ]
    gateway.seed_orders(orders)

    terminal = MockTerminal5250(policy=policy, allow_local_sandbox=True)
    terminal.inject_fault(TerminalFault.SESSION_EXPIRED)
    terminal.inject_fault(TerminalFault.ROW24_ERROR)
    terminal.inject_fault(TerminalFault.INPUT_INHIBITED)
    terminal.inject_fault(TerminalFault.F9_TIMEOUT)
    gateway.inject_fault("db_lock")

    sink = MockWebhookSink(simulated_io_delay_ms=25.0)
    notifier = AsyncWebhookNotifier(policy, sink=sink)
    metrics = MetricsStore(metrics_path)
    imap_provider = MockImapOtpProvider(
        messages=[
            MockEmailMessage(
                uid=10,
                sender="noreply@example.com",
                subject="Verification PIN",
                html_body="<p style='color:#666666'>OTP: <b>739204</b></p>",
                deliver_after_polls=2,
            )
        ]
    )
    otp_reader = ImapOtpReader(
        ImapOtpConfig(
            host="127.0.0.1",
            username="otp-inbox@example.com",
            password="mock-imap-pass",
            poll_interval_seconds=0.02,
            timeout_seconds=2.0,
        ),
        client_factory=imap_provider.create_client,
    )
    orchestrator = ControlPlaneOrchestrator(
        worker_id="chaos-worker-01",
        policy=policy,
        queue_repo=gateway,
        terminal=terminal,
        verifier=ScreenVerifier(),
        otp_reader=otp_reader,
        metrics=metrics,
        notifier=notifier,
        terminal_user=terminal.username,
        terminal_password=terminal.password,
        max_terminal_retries=5,
        max_db_retries=3,
    )

    try:
        summary = orchestrator.run_cycle(max_orders=args.orders, require_otp=False)
        snap = metrics.snapshot()
    finally:
        gateway.close()

    result = {
        "orders_total": args.orders,
        "processed": summary.processed,
        "succeeded": summary.succeeded,
        "failed": summary.failed,
        "recoveries": summary.recoveries,
        "session_recoveries": summary.session_recoveries,
        "row24_recoveries": summary.row24_recoveries,
        "db_recoveries": summary.db_recoveries,
        "recovery_rate_pct": round(
            (summary.succeeded / max(1, summary.processed)) * 100.0, 2
        ),
        "webhook_avg_main_latency_ms": round(notifier.avg_main_thread_latency_ms, 4),
        "webhook_max_main_latency_ms": round(notifier.max_main_thread_latency_ms, 4),
        "elapsed_ms": round(summary.elapsed_ms, 3),
        "metrics_snapshot": asdict(snap),
    }
    print(json.dumps(result, indent=2))
    return 0


def _cmd_compile_macros(args: argparse.Namespace) -> int:
    compiler = XmlMacroCompiler()
    if args.list_tasks:
        print(json.dumps({"tasks": compiler.registry.list_tasks()}, indent=2))
        return 0
    xml_doc = compiler.compile(args.task, args.orders)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(xml_doc, encoding="utf-8")
        print(f"Compiled macro written to {out_path} ({len(xml_doc)} bytes)")
    else:
        print(xml_doc)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build top-level CLI parser for rpa-control-plane."""
    parser = argparse.ArgumentParser(
        prog="rpa-control-plane",
        description="Resilient RPA Control Plane CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run worker orchestration cycle")
    run_p.add_argument("--mode", choices=("simulation", "staging", "production"), default=None)
    run_p.add_argument("--safety-level", type=int, choices=range(0, 7), default=None)
    run_p.add_argument("--db-path", type=Path, default=None)
    run_p.add_argument("--metrics-path", type=Path, default=None)
    run_p.add_argument("--max-orders", type=int, default=10)
    run_p.add_argument("--require-otp", action="store_true")
    run_p.add_argument("--verbose", action="store_true")
    run_p.set_defaults(func=_cmd_run)

    status_p = sub.add_parser("status", help="Inspect policy, queue counts, and metrics")
    status_p.add_argument("--mode", choices=("simulation", "staging", "production"), default=None)
    status_p.add_argument("--safety-level", type=int, choices=range(0, 7), default=None)
    status_p.set_defaults(func=_cmd_status)

    chaos_p = sub.add_parser("chaos-sim", help="Run controlled fault-injection chaos simulation")
    chaos_p.add_argument("--orders", type=int, default=8)
    chaos_p.add_argument("--work-dir", type=Path, default=Path("data/chaos"))
    chaos_p.set_defaults(func=_cmd_chaos_sim)

    macro_p = sub.add_parser("compile-macros", help="Compile declarative 5250 XML macros")
    macro_p.add_argument("--task", default="close_service_ticket")
    macro_p.add_argument("--orders", nargs="*", default=["ORD-9001", "ORD-9002"])
    macro_p.add_argument("--output", type=Path, default=None)
    macro_p.add_argument("--list-tasks", action="store_true")
    macro_p.set_defaults(func=_cmd_compile_macros)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    func = args.func
    result: int = func(args)
    return result


if __name__ == "__main__":
    time.sleep(0)
    sys.exit(main())
