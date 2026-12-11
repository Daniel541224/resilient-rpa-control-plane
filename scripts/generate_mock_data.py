"""Seed synthetic SQLite queue, canary fixtures, and sample compiled XML macros."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from rpa_control_plane.safety.rollout_policy import resolve_rollout_policy  # noqa: E402
from rpa_control_plane.storage.queue_gateway import (  # noqa: E402
    SqliteQueueGateway,
    WorkOrder,
)
from rpa_control_plane.terminal.macro_compiler import XmlMacroCompiler  # noqa: E402


def generate_mock_workspace(
    data_dir: Path,
    *,
    order_count: int = 12,
    reset_db: bool = True,
) -> dict[str, object]:
    """Create reproducible local SQLite queue and XML macro fixtures."""
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "control_plane.db"
    if reset_db and db_path.exists():
        db_path.unlink()

    policy = resolve_rollout_policy("simulation", "0")
    gateway = SqliteQueueGateway(db_path, policy, allow_local_sandbox=True)
    gateway.initialize()

    action_cycle = (
        "BILLING_SYNC",
        "PROVISION_VERIFY",
        "LEDGER_RECONCILE",
        "TICKET_CLOSE",
    )
    orders = [
        WorkOrder(
            order_id=f"ORD-{9000 + idx}",
            account_id=f"ACC-{1000 + idx}",
            unit_count=(idx % 4) + 1,
            action_type=action_cycle[(idx - 1) % len(action_cycle)],
            metadata={"batch": "synthetic-seed", "priority": "standard"},
        )
        for idx in range(1, order_count + 1)
    ]
    inserted = gateway.seed_orders(orders)
    total = len(gateway.list_orders())
    gateway.close()

    compiler = XmlMacroCompiler()
    macro_xml = compiler.compile(
        "close_service_ticket",
        [o.order_id for o in orders[:3]],
    )
    macro_path = data_dir / "sample_macro.xml"
    macro_path.write_text(macro_xml, encoding="utf-8")

    return {
        "sqlite_path": str(db_path),
        "seeded_inserted": inserted,
        "total_orders": total,
        "sample_macro_path": str(macro_path),
        "macro_bytes": len(macro_xml),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate synthetic control-plane fixtures")
    parser.add_argument("--data-dir", type=Path, default=ROOT_DIR / "data")
    parser.add_argument("--count", type=int, default=12)
    args = parser.parse_args()

    result = generate_mock_workspace(args.data_dir, order_count=args.count, reset_db=True)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
