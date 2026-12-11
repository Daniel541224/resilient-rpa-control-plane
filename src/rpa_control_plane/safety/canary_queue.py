"""Strict allow-listed canary execution controller with persistent atomic fencing."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from rpa_control_plane.safety.rollout_policy import ProfileSecurityError

try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None  # type: ignore[assignment]

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

MAX_CANARY_ACCOUNTS = 2


class CanaryAccountStatus(StrEnum):
    """Lifecycle states tracked per canary account."""

    RESERVED = "RESERVED"
    EXECUTED = "EXECUTED"
    UNCERTAIN_RESULT = "UNCERTAIN_RESULT"
    ABORTED_PRE_SEND = "ABORTED_PRE_SEND"


@dataclass(frozen=True, slots=True)
class CanaryAccountSpec:
    """Allow-listed account and optional associated order identifier."""

    account_id: str
    order_id: str = "ORD-CANARY-DEFAULT"

    @classmethod
    def parse_list(
        cls,
        raw_items: str | Sequence[str | tuple[str, str] | CanaryAccountSpec],
        *,
        max_accounts: int = MAX_CANARY_ACCOUNTS,
    ) -> list[CanaryAccountSpec]:
        """Parse and validate canary allow-list entries with a strict account cap."""
        if max_accounts < 1 or max_accounts > MAX_CANARY_ACCOUNTS:
            raise ProfileSecurityError(
                f"Canary account cap must be between 1 and {MAX_CANARY_ACCOUNTS}, "
                f"got {max_accounts}."
            )

        items: list[str | tuple[str, str] | CanaryAccountSpec]
        if isinstance(raw_items, str):
            items = [part.strip() for part in raw_items.split(",") if part.strip()]
        else:
            items = list(raw_items)

        parsed: list[CanaryAccountSpec] = []
        seen_accounts: set[str] = set()
        for entry in items:
            if isinstance(entry, CanaryAccountSpec):
                acc = entry.account_id.strip()
                oid = entry.order_id.strip() or "ORD-CANARY-DEFAULT"
            elif isinstance(entry, tuple):
                acc = str(entry[0]).strip()
                raw_oid = str(entry[1]).strip() if len(entry) > 1 else ""
                oid = raw_oid or "ORD-CANARY-DEFAULT"
            else:
                text = str(entry).strip()
                if not text:
                    continue
                if ":" in text:
                    acc_part, oid_part = text.split(":", 1)
                    acc = acc_part.strip()
                    oid = oid_part.strip() or "ORD-CANARY-DEFAULT"
                else:
                    acc = text
                    oid = "ORD-CANARY-DEFAULT"

            if not acc:
                continue
            if acc in seen_accounts:
                continue
            seen_accounts.add(acc)
            parsed.append(cls(account_id=acc, order_id=oid))

        if not parsed:
            raise ProfileSecurityError(
                "Canary allow-list cannot be empty. Provide 1 or 2 authorized accounts."
            )
        if len(parsed) > max_accounts:
            raise ProfileSecurityError(
                f"Canary allow-list exceeds hard limit of {max_accounts} accounts "
                f"(received {len(parsed)})."
            )
        return parsed


class CanaryExecutionController:
    """Fail-closed allow-list guard and persistent quota tracker for canary rollouts.

    Guarantees:
    1. Rejects empty allow-lists or allow-lists exceeding ``MAX_CANARY_ACCOUNTS`` (2).
    2. Uses cross-platform inter-process file locks (``msvcrt`` / ``fcntl``) to prevent
       TOCTOU races during reservation.
    3. Persists execution state atomically to JSON so restarts cannot exceed quota.
    4. Consumes quota permanently on ``EXECUTED`` or ``UNCERTAIN_RESULT`` to prevent
       duplicate mutations on blind retries, while allowing ``ABORTED_PRE_SEND``
       without wasting quota.
    5. Fails closed if the state file is corrupted or unreadable.
    """

    def __init__(
        self,
        authorized_accounts: str | Sequence[str | tuple[str, str] | CanaryAccountSpec],
        state_file: Path,
        *,
        max_accounts: int = MAX_CANARY_ACCOUNTS,
        lock_timeout_seconds: float = 5.0,
    ) -> None:
        self.specs = CanaryAccountSpec.parse_list(
            authorized_accounts,
            max_accounts=max_accounts,
        )
        self.authorized_accounts: tuple[str, ...] = tuple(s.account_id for s in self.specs)
        self.max_accounts = max_accounts
        self.state_file = Path(state_file)
        self.lock_file = Path(f"{self.state_file}.lock")
        self.lock_timeout_seconds = lock_timeout_seconds
        self.state_corrupted = False
        self.write_error = False

        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        with self._acquire_lock():
            self._state = self._load_state_unlocked()

    @contextlib.contextmanager
    def _acquire_lock(self) -> Iterator[None]:
        deadline = time.monotonic() + self.lock_timeout_seconds
        with contextlib.ExitStack() as stack:
            lock_fp = None
            while True:
                try:
                    candidate = stack.enter_context(open(self.lock_file, "a+b"))
                    if _msvcrt is not None:
                        candidate.seek(0)
                        _msvcrt.locking(candidate.fileno(), _msvcrt.LK_NBLCK, 1)
                    elif _fcntl is not None:
                        _fcntl.flock(candidate.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                    lock_fp = candidate
                    break
                except OSError as exc:
                    stack.pop_all().close()
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out acquiring canary state lock '{self.lock_file}'."
                        ) from exc
                    time.sleep(0.02)

            try:
                yield
            finally:
                if lock_fp is not None:
                    with contextlib.suppress(OSError):
                        if _msvcrt is not None:
                            lock_fp.seek(0)
                            _msvcrt.locking(lock_fp.fileno(), _msvcrt.LK_UNLCK, 1)
                        elif _fcntl is not None:
                            _fcntl.flock(lock_fp.fileno(), _fcntl.LOCK_UN)

    def _empty_state(self) -> dict[str, Any]:
        return {
            "created_at": datetime.now(UTC).isoformat(),
            "authorized_accounts": list(self.authorized_accounts),
            "consumed_accounts": [],
            "accounts": {},
        }

    def _load_state_unlocked(self) -> dict[str, Any]:
        if not self.state_file.exists():
            self.state_corrupted = False
            return self._empty_state()
        try:
            raw = self.state_file.read_text(encoding="utf-8").strip()
            if not raw:
                self.state_corrupted = False
                return self._empty_state()
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("Canary state root must be a JSON object.")
            if not isinstance(data.get("accounts"), dict):
                raise ValueError("Canary state missing 'accounts' mapping.")
            if not isinstance(data.get("consumed_accounts"), list):
                raise ValueError("Canary state missing 'consumed_accounts' list.")
            self.state_corrupted = False
            return data
        except Exception as exc:
            self.state_corrupted = True
            logger.critical("Canary state corrupted (%s); activating fail-closed block.", exc)
            corrupt_state = self._empty_state()
            corrupt_state["corrupted"] = True
            return corrupt_state

    def _save_state_unlocked(self, state: dict[str, Any]) -> None:
        tmp_path = self.state_file.with_name(f"{self.state_file.name}.tmp.{os.getpid()}")
        try:
            state["updated_at"] = datetime.now(UTC).isoformat()
            state["authorized_accounts"] = list(self.authorized_accounts)
            with open(tmp_path, "w", encoding="utf-8") as fp:
                json.dump(state, fp, indent=2)
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp_path, self.state_file)
            self.write_error = False
        except OSError as exc:
            self.write_error = True
            logger.critical("Failed to persist canary state (%s); blocking further execution.", exc)
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise ProfileSecurityError(f"Failed atomic persistence of canary state: {exc}") from exc

    @staticmethod
    def _consumed_count(state: dict[str, Any]) -> int:
        consumed = set(str(a) for a in state.get("consumed_accounts", []))
        for acc, info in state.get("accounts", {}).items():
            if isinstance(info, dict) and info.get("status") in (
                CanaryAccountStatus.RESERVED,
                CanaryAccountStatus.EXECUTED,
                CanaryAccountStatus.UNCERTAIN_RESULT,
            ):
                consumed.add(str(acc))
        return len(consumed)

    def is_authorized(self, account_id: str) -> bool:
        """Return True if account_id belongs to the configured canary allow-list."""
        return account_id.strip() in self.authorized_accounts

    def get_consumed_count(self) -> int:
        """Return the number of accounts that have consumed canary quota."""
        with self._acquire_lock():
            if not self.state_corrupted:
                self._state = self._load_state_unlocked()
            return self._consumed_count(self._state)

    def get_account_status(self, account_id: str) -> CanaryAccountStatus | None:
        """Return the persisted status for a given account, or None if unseen."""
        key = account_id.strip()
        with self._acquire_lock():
            if not self.state_corrupted:
                self._state = self._load_state_unlocked()
            info = self._state.get("accounts", {}).get(key)
            if isinstance(info, dict) and isinstance(info.get("status"), str):
                return CanaryAccountStatus(info["status"])
            return None

    def reserve_account(self, account_id: str) -> bool:
        """Atomically reserve an allow-listed account if quota remains.

        Raises:
            ProfileSecurityError: If the state is corrupted, account is not allow-listed,
                or the hard canary quota has been exhausted.
        """
        acc = account_id.strip()
        if not self.is_authorized(acc):
            raise ProfileSecurityError(
                f"Account '{acc}' is not in the canary allow-list {self.authorized_accounts}."
            )

        with self._acquire_lock():
            self._state = self._load_state_unlocked()
            if self.state_corrupted or self.write_error:
                raise ProfileSecurityError(
                    "Canary state is corrupted or unwritable; execution blocked (fail-closed)."
                )

            existing = self._state["accounts"].get(acc)
            if isinstance(existing, dict) and existing.get("status") in (
                CanaryAccountStatus.RESERVED,
                CanaryAccountStatus.EXECUTED,
                CanaryAccountStatus.UNCERTAIN_RESULT,
            ):
                return False

            if self._consumed_count(self._state) >= self.max_accounts:
                return False

            self._state["accounts"][acc] = {
                "status": CanaryAccountStatus.RESERVED.value,
                "reserved_at": datetime.now(UTC).isoformat(),
            }
            if acc not in self._state["consumed_accounts"]:
                self._state["consumed_accounts"].append(acc)
            self._save_state_unlocked(self._state)
            return True

    def record_outcome(
        self,
        account_id: str,
        status: CanaryAccountStatus,
        reason: str = "",
    ) -> None:
        """Record terminal outcome for a reserved canary account."""
        acc = account_id.strip()
        if not self.is_authorized(acc):
            raise ProfileSecurityError(
                f"Cannot record outcome for non-allowlisted account '{acc}'."
            )

        with self._acquire_lock():
            self._state = self._load_state_unlocked()
            if self.state_corrupted:
                raise ProfileSecurityError("Canary state corrupted; cannot record outcome.")

            self._state["accounts"][acc] = {
                "status": status.value,
                "updated_at": datetime.now(UTC).isoformat(),
                "reason": reason,
            }
            consumed: list[str] = list(self._state.get("consumed_accounts", []))
            if status == CanaryAccountStatus.ABORTED_PRE_SEND:
                consumed = [item for item in consumed if item != acc]
            elif acc not in consumed:
                consumed.append(acc)
            self._state["consumed_accounts"] = consumed
            self._save_state_unlocked(self._state)

    def reset(self) -> None:
        """Reset persisted canary tracking state."""
        with self._acquire_lock():
            self.state_corrupted = False
            self.write_error = False
            self._state = self._empty_state()
            self._save_state_unlocked(self._state)

    def build_canary_orders(self) -> list[dict[str, str]]:
        """Build synthetic structured orders strictly for allow-listed canary accounts."""
        return [
            {
                "order_id": spec.order_id,
                "account_id": spec.account_id,
                "unit_count": "1",
                "action_type": "BILLING_SYNC",
                "status": "PENDING",
            }
            for spec in self.specs
        ]
