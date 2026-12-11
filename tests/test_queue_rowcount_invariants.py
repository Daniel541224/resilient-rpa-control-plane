"""Tests for SQL queue gateway rowcount invariants, Level 4 read-only guard, and MySQL adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from rpa_control_plane.safety.rollout_policy import ProfileSecurityError, resolve_rollout_policy
from rpa_control_plane.storage.queue_gateway import (
    MySqlQueueAdapter,
    OrderStatus,
    RowCountInvariantError,
    SqliteQueueGateway,
    StorageReadOnlyViolationError,
    UncertainTransactionError,
    WorkOrder,
)


def test_sqlite_gateway_enforces_optimistic_locking_and_rowcount_invariant(tmp_path: Path) -> None:
    policy = resolve_rollout_policy("staging", "5")
    gw = SqliteQueueGateway(tmp_path / "lvl5.db", policy)
    gw.initialize()
    gw.seed_orders([WorkOrder(order_id="ORD-1", account_id="ACC-1")])

    fetched = gw.fetch_next_pending("worker-a")
    assert fetched is not None
    assert fetched.version == 1

    res = gw.acquire_order("ORD-1", expected_version=1, worker_id="worker-a")
    assert res.affected_rows == 1

    # Stale version or wrong worker must raise RowCountInvariantError (rowcount == 0)
    with pytest.raises(RowCountInvariantError):
        gw.acquire_order("ORD-1", expected_version=1, worker_id="worker-b")

    with pytest.raises(RowCountInvariantError):
        gw.complete_order("ORD-1", expected_version=2, worker_id="worker-b", resolution_code="OK")

    done = gw.complete_order(
        "ORD-1", expected_version=2, worker_id="worker-a", resolution_code="OK"
    )
    assert done.affected_rows == 1
    assert gw.get_order("ORD-1").status == OrderStatus.COMPLETED  # type: ignore[union-attr]
    gw.close()


def test_level_4_read_only_blocks_mutating_sql_and_dry_run_writes(tmp_path: Path) -> None:
    db_file = tmp_path / "lvl4.db"
    setup_gw = SqliteQueueGateway(db_file, resolve_rollout_policy("staging", "5"))
    setup_gw.initialize()
    setup_gw.seed_orders([WorkOrder(order_id="ORD-40", account_id="ACC-40")])
    setup_gw.close()

    gw = SqliteQueueGateway(db_file, resolve_rollout_policy("staging", "4"))
    rows = gw.execute_read_query("/* audit */ SELECT order_id, status FROM work_orders")
    assert len(rows) == 1
    assert rows[0]["order_id"] == "ORD-40"

    # Mutating SQL disguised with comments or batched statements must fail closed
    with pytest.raises(StorageReadOnlyViolationError):
        gw.execute_read_query("-- disguised comment\nDELETE FROM work_orders")

    with pytest.raises(StorageReadOnlyViolationError):
        gw.execute_read_query("SELECT * FROM work_orders; DROP TABLE work_orders")

    # Level 4 write calls are dry-run blocked with zero DB footprint
    write_res = gw.acquire_order("ORD-40", expected_version=1, worker_id="worker-audit")
    assert write_res.dry_run_blocked is True
    assert gw.get_order("ORD-40").status == OrderStatus.PENDING  # type: ignore[union-attr]
    gw.close()


def test_level_below_4_blocks_non_sandbox_storage_access(tmp_path: Path) -> None:
    gw = SqliteQueueGateway(
        tmp_path / "blocked.db",
        resolve_rollout_policy("staging", "2"),
        allow_local_sandbox=False,
    )
    gw.initialize()
    with pytest.raises(ProfileSecurityError):
        gw.fetch_next_pending("worker-1")
    gw.close()


def test_uncertain_commit_fault_raises_without_silent_retry(tmp_path: Path) -> None:
    gw = SqliteQueueGateway(tmp_path / "uncertain.db", resolve_rollout_policy("staging", "5"))
    gw.initialize()
    gw.seed_orders([WorkOrder(order_id="ORD-99", account_id="ACC-99")])
    gw.acquire_order("ORD-99", expected_version=1, worker_id="worker-1")

    gw.inject_fault("uncertain_commit")
    with pytest.raises(UncertainTransactionError):
        gw.complete_order("ORD-99", expected_version=2, worker_id="worker-1", resolution_code="OK")
    gw.close()


class _FakeCursor:
    def __init__(self, rowcount: int, rows: list[dict[str, Any]]) -> None:
        self.rowcount = rowcount
        self._rows = rows

    def execute(self, _op: str, _params: Any = ()) -> None:
        return None

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)

    def close(self) -> None:
        return None


class _FakeConn:
    def __init__(self, rowcount: int, rows: list[dict[str, Any]]) -> None:
        self._cursor = _FakeCursor(rowcount, rows)

    def cursor(self) -> _FakeCursor:
        return self._cursor

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None

    def close(self) -> None:
        return None


def test_mysql_adapter_enforces_rowcount_invariant() -> None:
    policy = resolve_rollout_policy("staging", "5")
    adapter = MySqlQueueAdapter(lambda: _FakeConn(rowcount=0, rows=[]), policy)
    with pytest.raises(RowCountInvariantError):
        adapter.acquire_order("ORD-M1", 1, "worker-m")
