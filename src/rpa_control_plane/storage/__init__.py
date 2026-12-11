"""Transactional queue storage protocols, SQLite gateway, and MySQL-compatible adapter."""

from rpa_control_plane.storage.queue_gateway import (
    MySqlQueueAdapter,
    OrderStatus,
    QueueRepository,
    RowCountInvariantError,
    SqliteQueueGateway,
    StorageReadOnlyViolationError,
    UncertainTransactionError,
    WorkOrder,
    WriteResult,
    validate_read_only_sql,
)

__all__ = [
    "MySqlQueueAdapter",
    "OrderStatus",
    "QueueRepository",
    "RowCountInvariantError",
    "SqliteQueueGateway",
    "StorageReadOnlyViolationError",
    "UncertainTransactionError",
    "WorkOrder",
    "WriteResult",
    "validate_read_only_sql",
]
