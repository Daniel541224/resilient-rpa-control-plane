"""Tests for 5250 terminal simulator, row-24 verification, and orchestrator self-healing."""

from __future__ import annotations

from pathlib import Path

import pytest

from rpa_control_plane.runtime.metrics import MetricsStore
from rpa_control_plane.runtime.notifier import AsyncWebhookNotifier, MockWebhookSink
from rpa_control_plane.runtime.orchestrator import ControlPlaneOrchestrator
from rpa_control_plane.safety.rollout_policy import ProfileSecurityError, resolve_rollout_policy
from rpa_control_plane.storage.queue_gateway import (
    OrderStatus,
    SqliteQueueGateway,
    WorkOrder,
)
from rpa_control_plane.terminal.adapter import (
    SCREEN_COLS,
    SCREEN_ROWS,
    FunctionKey,
    MockTerminal5250,
    TerminalFault,
)
from rpa_control_plane.terminal.screen_verifier import ScreenStatus, ScreenVerifier


def test_mock_terminal_24x80_geometry_and_observation_level_1_guard() -> None:
    lvl1_policy = resolve_rollout_policy("staging", "1")
    term = MockTerminal5250(policy=lvl1_policy, allow_local_sandbox=False)
    term.connect()
    assert term.authenticate(term.username, term.password) is True

    snap = term.read_screen()
    assert len(snap.rows) == SCREEN_ROWS
    assert all(len(row) == SCREEN_COLS for row in snap.rows)

    term.send_text("1")
    term.send_key(FunctionKey.ENTER)
    term.set_field("account_id", "ACC-1001")
    term.set_field("order_id", "ORD-9001")
    term.send_key(FunctionKey.ENTER)
    term.send_key(FunctionKey.F9)

    # Level 1 permits observation/navigation but blocks field mutation and confirmation
    with pytest.raises(ProfileSecurityError):
        term.set_field("status_flag", "SYNCED")


def test_screen_verifier_recovers_row24_error_and_x_ii_lock() -> None:
    policy = resolve_rollout_policy("simulation", "0")
    term = MockTerminal5250(policy=policy, allow_local_sandbox=True)
    verifier = ScreenVerifier()
    term.connect()
    term.authenticate(term.username, term.password)

    term.inject_fault(TerminalFault.INPUT_INHIBITED)
    snap = term.read_screen()
    insp = verifier.inspect(snap)
    assert insp.status == ScreenStatus.INPUT_INHIBITED

    recovered = verifier.recover_to_ready(term, term.username, term.password)
    assert recovered.status == ScreenStatus.READY
    assert recovered.screen_name == "MAIN_MENU"


def test_orchestrator_self_heals_session_drop_row24_and_db_lock(tmp_path: Path) -> None:
    policy = resolve_rollout_policy("simulation", "0")
    gw = SqliteQueueGateway(tmp_path / "self_heal.db", policy, allow_local_sandbox=True)
    gw.initialize()
    gw.seed_orders(
        [
            WorkOrder(order_id="ORD-101", account_id="ACC-101"),
            WorkOrder(order_id="ORD-102", account_id="ACC-102"),
            WorkOrder(order_id="ORD-103", account_id="ACC-103"),
        ]
    )

    term = MockTerminal5250(policy=policy, allow_local_sandbox=True)
    term.inject_fault(TerminalFault.SESSION_EXPIRED)
    term.inject_fault(TerminalFault.ROW24_ERROR)
    term.inject_fault(TerminalFault.TRANSIENT_DISCONNECT)
    gw.inject_fault("db_lock")

    metrics = MetricsStore(tmp_path / "metrics.json")
    notifier = AsyncWebhookNotifier(policy, sink=MockWebhookSink(simulated_io_delay_ms=2.0))
    orch = ControlPlaneOrchestrator(
        worker_id="heal-worker",
        policy=policy,
        queue_repo=gw,
        terminal=term,
        verifier=ScreenVerifier(),
        otp_reader=None,
        metrics=metrics,
        notifier=notifier,
        terminal_user=term.username,
        terminal_password=term.password,
        max_terminal_retries=5,
        max_db_retries=3,
    )

    summary = orch.run_cycle(max_orders=3)
    assert summary.processed == 3
    assert summary.succeeded == 3
    assert summary.failed == 0
    assert summary.recoveries >= 3
    assert len(gw.list_orders(OrderStatus.COMPLETED)) == 3
    assert len(term.committed_orders) == 3
    gw.close()
