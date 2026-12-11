"""Transactional SQL queue gateway with optimistic locking and strict rowcount invariants."""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from rpa_control_plane.safety.rollout_policy import (
    Capability,
    ProfileSecurityError,
    RolloutPolicy,
    SafetyLevel,
)

logger = logging.getLogger(__name__)

_MUTATING_SQL_KEYWORDS: frozenset[str] = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "TRUNCATE",
        "REPLACE",
        "LOCK",
        "GRANT",
        "REVOKE",
        "CREATE",
        "CALL",
        "EXECUTE",
        "OUTFILE",
        "DUMPFILE",
        "PRAGMA",
        "ATTACH",
    }
)


class OrderStatus(StrEnum):
    """Lifecycle states of a work order in the transactional queue."""

    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    UNCERTAIN = "UNCERTAIN"
    QUARANTINED = "QUARANTINED"


class RowCountInvariantError(RuntimeError):
    """Raised when a mutating SQL statement affects zero rows (rowcount <= 0)."""


class StorageReadOnlyViolationError(ProfileSecurityError):
    """Raised when a mutating SQL statement is attempted under read-only storage policy."""


class UncertainTransactionError(RuntimeError):
    """Raised when a write fails mid-commit and server state is uncertain (-1).

    Callers must NOT blindly retry uncertain writes to avoid duplicate side effects.
    """


@dataclass(frozen=True, slots=True)
class WorkOrder:
    """Typed representation of a queued enterprise billing/sync work order."""

    order_id: str
    account_id: str
    unit_count: int = 1
    action_type: str = "BILLING_SYNC"
    status: OrderStatus = OrderStatus.PENDING
    version: int = 1
    locked_by: str | None = None
    resolution_code: str | None = None
    updated_at: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class WriteResult:
    """Result of a transactional write operation."""

    affected_rows: int
    dry_run_blocked: bool = False
    uncertain: bool = False


class QueueRepository(Protocol):
    """Storage protocol decoupled from concrete SQLite or MySQL drivers."""

    def initialize(self) -> None:
        """Create schema tables if they do not exist."""

    def seed_orders(self, orders: Sequence[WorkOrder]) -> int:
        """Insert synthetic or initial work orders idempotently."""

    def fetch_next_pending(
        self,
        worker_id: str,
        *,
        excluded_accounts: Sequence[str] = (),
    ) -> WorkOrder | None:
        """Fetch an active in-progress order for worker_id or the next pending order."""

    def acquire_order(self, order_id: str, expected_version: int, worker_id: str) -> WriteResult:
        """Optimistically lock an order for processing (requires rowcount > 0)."""

    def complete_order(
        self,
        order_id: str,
        expected_version: int,
        worker_id: str,
        resolution_code: str,
    ) -> WriteResult:
        """Mark an acquired order as COMPLETED (requires rowcount > 0)."""

    def release_or_fail_order(
        self,
        order_id: str,
        expected_version: int,
        target_status: OrderStatus,
        reason: str,
    ) -> WriteResult:
        """Transition an order to PENDING, FAILED, UNCERTAIN, or QUARANTINED."""

    def get_order(self, order_id: str) -> WorkOrder | None:
        """Retrieve a single order by order_id."""

    def list_orders(self, status: OrderStatus | None = None) -> list[WorkOrder]:
        """List orders optionally filtered by status."""

    def execute_read_query(
        self,
        query: str,
        params: Sequence[Any] = (),
    ) -> list[dict[str, Any]]:
        """Execute a strictly read-only SELECT query with SQL token inspection."""


def validate_read_only_sql(query: str) -> None:
    """Inspect SQL tokens after stripping comments and reject non-SELECT statements.

    Raises:
        StorageReadOnlyViolationError: If the statement is empty, does not begin
            with SELECT, or contains any mutating SQL keyword.
    """
    no_block_comments = re.sub(r"/\*.*?\*/", " ", query, flags=re.DOTALL)
    no_line_comments = re.sub(r"--[^\r\n]*", " ", no_block_comments)
    cleaned = no_line_comments.strip()

    # Reject multi-statement batches hidden behind semicolons
    statements = [part.strip() for part in cleaned.split(";") if part.strip()]
    if len(statements) != 1:
        raise StorageReadOnlyViolationError(
            "Read-only SQL guard rejected multi-statement or empty query."
        )

    tokens = [tok.upper() for tok in re.findall(r"[A-Za-z_]+", statements[0])]
    if not tokens or tokens[0] != "SELECT":
        found_tok = tokens[0] if tokens else ""
        raise StorageReadOnlyViolationError(
            f"Read-only SQL guard only permits SELECT statements (found '{found_tok}')."
        )

    forbidden = _MUTATING_SQL_KEYWORDS.intersection(tokens)
    if forbidden:
        raise StorageReadOnlyViolationError(
            f"Read-only SQL guard rejected mutating keywords: {sorted(forbidden)}."
        )


def _row_to_work_order(row: MappingRow | dict[str, Any]) -> WorkOrder:
    try:
        raw_meta = row["metadata_json"]
    except (KeyError, IndexError):
        raw_meta = "{}"
    try:
        meta = json.loads(raw_meta) if isinstance(raw_meta, str) else dict(raw_meta or {})
    except (ValueError, TypeError):
        meta = {}
    return WorkOrder(
        order_id=str(row["order_id"]),
        account_id=str(row["account_id"]),
        unit_count=int(row["unit_count"]),
        action_type=str(row["action_type"]),
        status=OrderStatus(str(row["status"])),
        version=int(row["version"]),
        locked_by=str(row["locked_by"]) if row["locked_by"] is not None else None,
        resolution_code=(
            str(row["resolution_code"]) if row["resolution_code"] is not None else None
        ),
        updated_at=str(row["updated_at"]),
        metadata=meta,
    )


class MappingRow(Protocol):
    """Minimal mapping row protocol satisfied by sqlite3.Row and dict."""

    def __getitem__(self, key: str) -> Any: ...

    def __contains__(self, key: object) -> bool: ...


class SqliteQueueGateway:
    """Thread-safe SQLite implementation of QueueRepository with fail-closed policy checks."""

    def __init__(
        self,
        db_path: Path | str,
        policy: RolloutPolicy,
        *,
        allow_local_sandbox: bool = False,
    ) -> None:
        self.db_path = Path(db_path)
        self.policy = policy
        self.allow_local_sandbox = allow_local_sandbox
        self._lock = threading.RLock()
        self._injected_faults: list[str] = []

        if self.db_path != Path(":memory:"):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=2000;")

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def inject_fault(self, fault_name: str) -> None:
        """Queue a controlled storage fault ('db_lock' or 'uncertain_commit')."""
        with self._lock:
            self._injected_faults.append(fault_name)

    def _pop_fault(self, expected: str) -> bool:
        if self._injected_faults and self._injected_faults[0] == expected:
            self._injected_faults.pop(0)
            return True
        return False

    def _is_sandbox_allowed(self) -> bool:
        return self.allow_local_sandbox and self.policy.is_simulation

    def _assert_can_read(self, context: str) -> None:
        if self._is_sandbox_allowed():
            return
        self.policy.assert_capability(Capability.READ_STORAGE, context)

    def _check_write_mode(self, context: str) -> bool:
        """Return True if real write should proceed, False if Level 4 read-only blocks it."""
        if self._is_sandbox_allowed():
            return True
        if self.policy.level == SafetyLevel.STORAGE_READ_ONLY:
            logger.info(
                "[LEVEL 4 AUDIT] Dry-run blocked write '%s' with zero storage mutation.", context
            )
            return False
        self.policy.assert_capability(Capability.WRITE_STORAGE, context)
        return True

    def initialize(self) -> None:
        """Create work_orders table and index if absent."""
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS work_orders (
                    order_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    unit_count INTEGER NOT NULL DEFAULT 1,
                    action_type TEXT NOT NULL DEFAULT 'BILLING_SYNC',
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    version INTEGER NOT NULL DEFAULT 1,
                    locked_by TEXT,
                    resolution_code TEXT,
                    updated_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_work_orders_status ON work_orders(status)"
            )

    def seed_orders(self, orders: Sequence[WorkOrder]) -> int:
        """Insert orders idempotently for local sandbox initialization or testing."""
        if not orders:
            return 0
        now_iso = datetime.now(UTC).isoformat()
        inserted = 0
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                for order in orders:
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO work_orders (
                            order_id, account_id, unit_count, action_type, status,
                            version, locked_by, resolution_code, updated_at, metadata_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            order.order_id,
                            order.account_id,
                            order.unit_count,
                            order.action_type,
                            order.status.value,
                            order.version,
                            order.locked_by,
                            order.resolution_code,
                            order.updated_at or now_iso,
                            json.dumps(order.metadata),
                        ),
                    )
                    inserted += cur.rowcount
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return inserted

    def execute_read_query(
        self,
        query: str,
        params: Sequence[Any] = (),
    ) -> list[dict[str, Any]]:
        """Execute a validated SELECT query and return rows as dictionaries."""
        self._assert_can_read("execute_read_query")
        validate_read_only_sql(query)
        with self._lock:
            if self._pop_fault("db_lock"):
                raise sqlite3.OperationalError("Simulated transient SQLite database lock.")
            cur = self._conn.execute(query, tuple(params))
            rows = cur.fetchall()
            return [dict(r) for r in rows]

    def fetch_next_pending(
        self,
        worker_id: str,
        *,
        excluded_accounts: Sequence[str] = (),
    ) -> WorkOrder | None:
        """Return an in-progress order owned by worker_id, or the next PENDING order."""
        self._assert_can_read("fetch_next_pending")
        with self._lock:
            if self._pop_fault("db_lock"):
                raise sqlite3.OperationalError("Simulated transient SQLite database lock.")

            owned_cur = self._conn.execute(
                """
                SELECT * FROM work_orders
                WHERE locked_by = ? AND status = ?
                ORDER BY updated_at ASC
                LIMIT 1
                """,
                (worker_id, OrderStatus.IN_PROGRESS.value),
            )
            owned = owned_cur.fetchone()
            if owned is not None:
                return _row_to_work_order(owned)

            excluded_set = {acc.strip() for acc in excluded_accounts if acc.strip()}
            if excluded_set:
                placeholders = ",".join("?" for _ in excluded_set)
                sql = (
                    "SELECT * FROM work_orders "
                    f"WHERE status = ? AND account_id NOT IN ({placeholders}) "
                    "ORDER BY updated_at ASC, order_id ASC LIMIT 1"
                )
                args: tuple[Any, ...] = (OrderStatus.PENDING.value, *sorted(excluded_set))
            else:
                sql = (
                    "SELECT * FROM work_orders "
                    "WHERE status = ? ORDER BY updated_at ASC, order_id ASC LIMIT 1"
                )
                args = (OrderStatus.PENDING.value,)

            cur = self._conn.execute(sql, args)
            row = cur.fetchone()
            return _row_to_work_order(row) if row is not None else None

    def _execute_checked_write(
        self,
        sql: str,
        params: Sequence[Any],
        *,
        context: str,
    ) -> WriteResult:
        if not self._check_write_mode(context):
            return WriteResult(affected_rows=1, dry_run_blocked=True, uncertain=False)

        with self._lock:
            if self._pop_fault("db_lock"):
                raise sqlite3.OperationalError("Simulated transient SQLite write lock.")
            if self._pop_fault("uncertain_commit"):
                raise UncertainTransactionError(
                    f"Connection lost during '{context}'; server state is uncertain (-1)."
                )
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(sql, tuple(params))
                affected = cur.rowcount
                if affected <= 0:
                    self._conn.execute("ROLLBACK")
                    raise RowCountInvariantError(
                        f"Strict rowcount > 0 invariant violated during '{context}' "
                        f"(affected_rows={affected})."
                    )
                self._conn.execute("COMMIT")
                return WriteResult(affected_rows=affected, dry_run_blocked=False, uncertain=False)
            except RowCountInvariantError:
                raise
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def acquire_order(self, order_id: str, expected_version: int, worker_id: str) -> WriteResult:
        """Optimistically acquire a PENDING order (or refresh own lock)."""
        now_iso = datetime.now(UTC).isoformat()
        return self._execute_checked_write(
            """
            UPDATE work_orders
            SET status = ?, locked_by = ?, version = version + 1, updated_at = ?
            WHERE order_id = ?
              AND version = ?
              AND (status = ? OR (status = ? AND locked_by = ?))
            """,
            (
                OrderStatus.IN_PROGRESS.value,
                worker_id,
                now_iso,
                order_id,
                expected_version,
                OrderStatus.PENDING.value,
                OrderStatus.IN_PROGRESS.value,
                worker_id,
            ),
            context=f"acquire_order({order_id})",
        )

    def complete_order(
        self,
        order_id: str,
        expected_version: int,
        worker_id: str,
        resolution_code: str,
    ) -> WriteResult:
        """Transition an owned IN_PROGRESS order to COMPLETED with strict rowcount > 0."""
        now_iso = datetime.now(UTC).isoformat()
        return self._execute_checked_write(
            """
            UPDATE work_orders
            SET status = ?, locked_by = NULL, resolution_code = ?,
                version = version + 1, updated_at = ?
            WHERE order_id = ?
              AND version = ?
              AND status = ?
              AND locked_by = ?
            """,
            (
                OrderStatus.COMPLETED.value,
                resolution_code,
                now_iso,
                order_id,
                expected_version,
                OrderStatus.IN_PROGRESS.value,
                worker_id,
            ),
            context=f"complete_order({order_id})",
        )

    def release_or_fail_order(
        self,
        order_id: str,
        expected_version: int,
        target_status: OrderStatus,
        reason: str,
    ) -> WriteResult:
        """Transition an order to PENDING, FAILED, UNCERTAIN, or QUARANTINED."""
        if target_status == OrderStatus.COMPLETED:
            raise ValueError("Use complete_order() to transition an order to COMPLETED.")
        now_iso = datetime.now(UTC).isoformat()
        return self._execute_checked_write(
            """
            UPDATE work_orders
            SET status = ?, locked_by = NULL, resolution_code = ?,
                version = version + 1, updated_at = ?
            WHERE order_id = ? AND version = ? AND status != ?
            """,
            (
                target_status.value,
                reason[:250],
                now_iso,
                order_id,
                expected_version,
                OrderStatus.COMPLETED.value,
            ),
            context=f"release_or_fail_order({order_id}->{target_status.value})",
        )

    def get_order(self, order_id: str) -> WorkOrder | None:
        """Fetch an order by ID."""
        self._assert_can_read("get_order")
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM work_orders WHERE order_id = ?",
                (order_id,),
            ).fetchone()
            return _row_to_work_order(row) if row is not None else None

    def list_orders(self, status: OrderStatus | None = None) -> list[WorkOrder]:
        """List orders optionally filtered by status."""
        self._assert_can_read("list_orders")
        with self._lock:
            if status is None:
                rows = self._conn.execute(
                    "SELECT * FROM work_orders ORDER BY order_id ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM work_orders WHERE status = ? ORDER BY order_id ASC",
                    (status.value,),
                ).fetchall()
            return [_row_to_work_order(row) for row in rows]


class DbApiCursorProtocol(Protocol):
    """Subset of DB-API 2.0 cursor required by MySqlQueueAdapter."""

    rowcount: int

    def execute(self, operation: str, parameters: Sequence[Any] = ()) -> Any: ...

    def fetchone(self) -> dict[str, Any] | None: ...

    def fetchall(self) -> list[dict[str, Any]]: ...

    def close(self) -> None: ...


class DbApiConnectionProtocol(Protocol):
    """Subset of DB-API 2.0 connection required by MySqlQueueAdapter (PyMySQL compatible)."""

    def cursor(self) -> DbApiCursorProtocol: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...

    def close(self) -> None: ...


class MySqlQueueAdapter:
    """Decoupled MySQL/PyMySQL-compatible queue adapter enforcing identical invariants."""

    def __init__(
        self,
        connection_factory: Callable[[], DbApiConnectionProtocol],
        policy: RolloutPolicy,
        *,
        table_name: str = "work_orders",
    ) -> None:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table_name):
            raise ValueError(f"Unsafe SQL table identifier '{table_name}'.")
        self.connection_factory = connection_factory
        self.policy = policy
        self.table_name = table_name

    def _open_connection(self) -> DbApiConnectionProtocol:
        self.policy.assert_capability(Capability.READ_STORAGE, "mysql_connect")
        return self.connection_factory()

    def initialize(self) -> None:
        """MySQL schemas are managed via migrations; verify connectivity only."""
        self.policy.assert_capability(Capability.READ_STORAGE, "mysql_initialize")
        conn = self._open_connection()
        conn.close()

    def seed_orders(self, orders: Sequence[WorkOrder]) -> int:
        """Seed orders into MySQL when write storage is permitted."""
        self.policy.assert_capability(Capability.WRITE_STORAGE, "mysql_seed_orders")
        if not orders:
            return 0
        now_iso = datetime.now(UTC).isoformat()
        conn = self._open_connection()
        inserted = 0
        try:
            cur = conn.cursor()
            for order in orders:
                cur.execute(
                    f"""
                    INSERT IGNORE INTO {self.table_name} (
                        order_id, account_id, unit_count, action_type, status,
                        version, locked_by, resolution_code, updated_at, metadata_json
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        order.order_id,
                        order.account_id,
                        order.unit_count,
                        order.action_type,
                        order.status.value,
                        order.version,
                        order.locked_by,
                        order.resolution_code,
                        order.updated_at or now_iso,
                        json.dumps(order.metadata),
                    ),
                )
                inserted += max(0, cur.rowcount)
            conn.commit()
            cur.close()
        finally:
            conn.close()
        return inserted

    def execute_read_query(
        self,
        query: str,
        params: Sequence[Any] = (),
    ) -> list[dict[str, Any]]:
        """Execute a validated SELECT query against MySQL."""
        self.policy.assert_capability(Capability.READ_STORAGE, "mysql_select")
        validate_read_only_sql(query)
        conn = self._open_connection()
        try:
            cur = conn.cursor()
            cur.execute(query, tuple(params))
            rows = cur.fetchall()
            cur.close()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def fetch_next_pending(
        self,
        worker_id: str,
        *,
        excluded_accounts: Sequence[str] = (),
    ) -> WorkOrder | None:
        """Fetch an owned IN_PROGRESS or next PENDING order from MySQL."""
        rows = self.execute_read_query(
            f"SELECT * FROM {self.table_name} WHERE locked_by = %s AND status = %s LIMIT 1",
            (worker_id, OrderStatus.IN_PROGRESS.value),
        )
        if rows:
            return _row_to_work_order(rows[0])

        excluded = [a.strip() for a in excluded_accounts if a.strip()]
        if excluded:
            placeholders = ",".join("%s" for _ in excluded)
            rows = self.execute_read_query(
                f"SELECT * FROM {self.table_name} "
                f"WHERE status = %s AND account_id NOT IN ({placeholders}) "
                "ORDER BY updated_at ASC LIMIT 1",
                (OrderStatus.PENDING.value, *excluded),
            )
        else:
            rows = self.execute_read_query(
                f"SELECT * FROM {self.table_name} "
                "WHERE status = %s ORDER BY updated_at ASC LIMIT 1",
                (OrderStatus.PENDING.value,),
            )
        return _row_to_work_order(rows[0]) if rows else None

    def _checked_write(self, sql: str, params: Sequence[Any], context: str) -> WriteResult:
        if self.policy.level == SafetyLevel.STORAGE_READ_ONLY:
            logger.info("[LEVEL 4 AUDIT] Dry-run blocked MySQL write '%s'.", context)
            return WriteResult(affected_rows=1, dry_run_blocked=True, uncertain=False)
        self.policy.assert_capability(Capability.WRITE_STORAGE, context)

        conn = self._open_connection()
        try:
            cur = conn.cursor()
            cur.execute(sql, tuple(params))
            conn.commit()
            affected = cur.rowcount
            cur.close()
            if affected <= 0:
                raise RowCountInvariantError(
                    f"MySQL rowcount > 0 invariant violated during '{context}' "
                    f"(affected_rows={affected})."
                )
            return WriteResult(affected_rows=affected)
        except RowCountInvariantError:
            raise
        except OSError as exc:
            raise UncertainTransactionError(
                f"MySQL connection dropped during '{context}'; state uncertain (-1)."
            ) from exc
        finally:
            conn.close()

    def acquire_order(self, order_id: str, expected_version: int, worker_id: str) -> WriteResult:
        """Optimistically acquire a work order in MySQL."""
        now_iso = datetime.now(UTC).isoformat()
        return self._checked_write(
            f"""
            UPDATE {self.table_name}
            SET status = %s, locked_by = %s, version = version + 1, updated_at = %s
            WHERE order_id = %s AND version = %s
              AND (status = %s OR (status = %s AND locked_by = %s))
            """,
            (
                OrderStatus.IN_PROGRESS.value,
                worker_id,
                now_iso,
                order_id,
                expected_version,
                OrderStatus.PENDING.value,
                OrderStatus.IN_PROGRESS.value,
                worker_id,
            ),
            f"mysql_acquire({order_id})",
        )

    def complete_order(
        self,
        order_id: str,
        expected_version: int,
        worker_id: str,
        resolution_code: str,
    ) -> WriteResult:
        """Complete an owned work order in MySQL."""
        now_iso = datetime.now(UTC).isoformat()
        return self._checked_write(
            f"""
            UPDATE {self.table_name}
            SET status = %s, locked_by = NULL, resolution_code = %s,
                version = version + 1, updated_at = %s
            WHERE order_id = %s AND version = %s AND status = %s AND locked_by = %s
            """,
            (
                OrderStatus.COMPLETED.value,
                resolution_code,
                now_iso,
                order_id,
                expected_version,
                OrderStatus.IN_PROGRESS.value,
                worker_id,
            ),
            f"mysql_complete({order_id})",
        )

    def release_or_fail_order(
        self,
        order_id: str,
        expected_version: int,
        target_status: OrderStatus,
        reason: str,
    ) -> WriteResult:
        """Release or fail an order in MySQL."""
        if target_status == OrderStatus.COMPLETED:
            raise ValueError("Use complete_order() to transition an order to COMPLETED.")
        now_iso = datetime.now(UTC).isoformat()
        return self._checked_write(
            f"""
            UPDATE {self.table_name}
            SET status = %s, locked_by = NULL, resolution_code = %s,
                version = version + 1, updated_at = %s
            WHERE order_id = %s AND version = %s AND status != %s
            """,
            (
                target_status.value,
                reason[:250],
                now_iso,
                order_id,
                expected_version,
                OrderStatus.COMPLETED.value,
            ),
            f"mysql_release({order_id}->{target_status.value})",
        )

    def get_order(self, order_id: str) -> WorkOrder | None:
        """Fetch an order by ID from MySQL."""
        rows = self.execute_read_query(
            f"SELECT * FROM {self.table_name} WHERE order_id = %s LIMIT 1",
            (order_id,),
        )
        return _row_to_work_order(rows[0]) if rows else None

    def list_orders(self, status: OrderStatus | None = None) -> list[WorkOrder]:
        """List orders from MySQL."""
        if status is None:
            rows = self.execute_read_query(
                f"SELECT * FROM {self.table_name} ORDER BY order_id ASC"
            )
        else:
            rows = self.execute_read_query(
                f"SELECT * FROM {self.table_name} WHERE status = %s ORDER BY order_id ASC",
                (status.value,),
            )
        return [_row_to_work_order(row) for row in rows]
