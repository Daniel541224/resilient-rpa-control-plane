"""Seven-tier graduated rollout safety policy with fail-closed enforcement."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import IntEnum, StrEnum

logger = logging.getLogger(__name__)


class ProfileSecurityError(RuntimeError):
    """Raised when an operation violates the active safety level or fail-closed profile."""


class SafetyLevel(IntEnum):
    """Graduated 7-tier safety architecture (0..6) for progressive RPA rollout."""

    SIMULATION = 0
    TERMINAL_OBSERVE = 1
    TERMINAL_CANARY_WRITE = 2
    PORTAL_ISOLATED = 3
    STORAGE_READ_ONLY = 4
    STORAGE_ATOMIC_WRITE = 5
    ALERT_WEBHOOK_CANARY = 6


class Capability(StrEnum):
    """Granular runtime capabilities gated by the active rollout policy."""

    READ_TERMINAL = "read_terminal"
    WRITE_TERMINAL = "write_terminal"
    ACCESS_PORTAL = "access_portal"
    READ_STORAGE = "read_storage"
    WRITE_STORAGE = "write_storage"
    DISPATCH_WEBHOOK = "dispatch_webhook"


LEVEL_DESCRIPTIONS: dict[SafetyLevel, str] = {
    SafetyLevel.SIMULATION: "Level 0 - Full Sandbox Simulation (zero external side effects)",
    SafetyLevel.TERMINAL_OBSERVE: (
        "Level 1 - Mainframe Terminal Observation (read-only screen capture and navigation)"
    ),
    SafetyLevel.TERMINAL_CANARY_WRITE: (
        "Level 2 - Canary Terminal Mutations (allow-listed accounts, max 2 accounts)"
    ),
    SafetyLevel.PORTAL_ISOLATED: (
        "Level 3 - Isolated Web Portal & 2FA Verification (terminal writes & SQL isolated)"
    ),
    SafetyLevel.STORAGE_READ_ONLY: (
        "Level 4 - SQL Storage Read-Only Audit (SELECT queries only; writes dry-run blocked)"
    ),
    SafetyLevel.STORAGE_ATOMIC_WRITE: (
        "Level 5 - Transactional E2E Pilot (atomic SQL writes with strict rowcount checks)"
    ),
    SafetyLevel.ALERT_WEBHOOK_CANARY: (
        "Level 6 - Canary Webhook Alerting (allow-listed target channel only)"
    ),
}

_LEVEL_CAPABILITIES: dict[SafetyLevel, frozenset[Capability]] = {
    SafetyLevel.SIMULATION: frozenset(),
    SafetyLevel.TERMINAL_OBSERVE: frozenset({Capability.READ_TERMINAL}),
    SafetyLevel.TERMINAL_CANARY_WRITE: frozenset(
        {Capability.READ_TERMINAL, Capability.WRITE_TERMINAL}
    ),
    SafetyLevel.PORTAL_ISOLATED: frozenset({Capability.ACCESS_PORTAL}),
    SafetyLevel.STORAGE_READ_ONLY: frozenset({Capability.READ_STORAGE}),
    SafetyLevel.STORAGE_ATOMIC_WRITE: frozenset(
        {
            Capability.READ_TERMINAL,
            Capability.WRITE_TERMINAL,
            Capability.ACCESS_PORTAL,
            Capability.READ_STORAGE,
            Capability.WRITE_STORAGE,
        }
    ),
    SafetyLevel.ALERT_WEBHOOK_CANARY: frozenset({Capability.DISPATCH_WEBHOOK}),
}

_ALL_CAPABILITIES: frozenset[Capability] = frozenset(Capability)


@dataclass(frozen=True, slots=True)
class RolloutPolicy:
    """Immutable security policy governing permitted runtime side effects.

    Attributes:
        mode: Active execution mode ('simulation', 'staging', or 'production').
        level: Resolved SafetyLevel (0..6) when in simulation or staging; None in
            unrestricted production mode.
        fail_closed_triggered: True if contradictory or invalid inputs forced a
            safety downgrade to Level 0 simulation.
        reason: Human-readable explanation of how the policy was resolved.
    """

    mode: str
    level: SafetyLevel | None
    fail_closed_triggered: bool = False
    reason: str = "resolved"

    @property
    def is_simulation(self) -> bool:
        """Return True when all external integrations must remain simulated."""
        return self.mode == "simulation" or self.level == SafetyLevel.SIMULATION

    @property
    def is_production(self) -> bool:
        """Return True only for formal production mode with no staged level override."""
        return self.mode == "production" and self.level is None

    @property
    def requires_canary_allowlist(self) -> bool:
        """Return True for graduated levels that require strict canary account fencing."""
        return self.level in (
            SafetyLevel.TERMINAL_CANARY_WRITE,
            SafetyLevel.PORTAL_ISOLATED,
        )

    @property
    def description(self) -> str:
        """Return a concise banner describing the active safety tier."""
        if self.is_production:
            return "Production Mode - Full Transactional Control Plane"
        effective_level = SafetyLevel.SIMULATION if self.level is None else self.level
        return LEVEL_DESCRIPTIONS[effective_level]

    def has_capability(self, capability: Capability) -> bool:
        """Check whether a given capability is permitted under this policy."""
        if self.is_production:
            return True
        effective_level = SafetyLevel.SIMULATION if self.level is None else self.level
        return capability in _LEVEL_CAPABILITIES[effective_level]

    def assert_capability(self, capability: Capability, action_context: str = "") -> None:
        """Enforce that a capability is active, raising ProfileSecurityError otherwise."""
        if self.has_capability(capability):
            return
        ctx = f" during '{action_context}'" if action_context else ""
        level_label = "production" if self.level is None else f"Level {int(self.level)}"
        raise ProfileSecurityError(
            f"Capability '{capability.value}' is denied under mode='{self.mode}' "
            f"({level_label}){ctx}."
        )

    @property
    def can_read_terminal(self) -> bool:
        """Return True if terminal screen capture/navigation is permitted."""
        return self.has_capability(Capability.READ_TERMINAL)

    @property
    def can_write_terminal(self) -> bool:
        """Return True if terminal field mutations are permitted."""
        return self.has_capability(Capability.WRITE_TERMINAL)

    @property
    def can_access_portal(self) -> bool:
        """Return True if web/2FA portal access is permitted."""
        return self.has_capability(Capability.ACCESS_PORTAL)

    @property
    def can_read_storage(self) -> bool:
        """Return True if SQL storage read queries are permitted."""
        return self.has_capability(Capability.READ_STORAGE)

    @property
    def can_write_storage(self) -> bool:
        """Return True if transactional SQL writes are permitted."""
        return self.has_capability(Capability.WRITE_STORAGE)

    @property
    def can_dispatch_webhook(self) -> bool:
        """Return True if live webhook alert dispatch is permitted."""
        return self.has_capability(Capability.DISPATCH_WEBHOOK)


def resolve_rollout_policy(
    raw_mode: str | None,
    raw_level: str | int | None,
    *,
    strict: bool = False,
) -> RolloutPolicy:
    """Resolve the effective RolloutPolicy using strict fail-closed precedence.

    Precedence rules:
    1. Unknown or empty mode defaults to 'simulation' (fail-closed).
    2. 'simulation' mode acts as a master safeguard and always forces Level 0,
       ignoring any requested level > 0.
    3. 'production' mode combined with a non-empty safety level is contradictory
       and fails closed to simulation Level 0 (or raises ProfileSecurityError
       when ``strict=True``).
    4. 'staging' (or 'test') mode validates ``raw_level`` within 0..6; invalid
       or out-of-range values fail closed to Level 0 (or raise when ``strict=True``).
    """
    normalized_mode = (raw_mode or "").strip().lower()
    raw_level_str = "" if raw_level is None else str(raw_level).strip()

    if normalized_mode in ("", "simulation", "sim"):
        if raw_level_str not in ("", "0"):
            msg = (
                f"Master safeguard: mode='simulation' overrides requested safety level "
                f"'{raw_level_str}' and enforces Level 0."
            )
            logger.warning(msg)
            if strict:
                raise ProfileSecurityError(msg)
            return RolloutPolicy(
                mode="simulation",
                level=SafetyLevel.SIMULATION,
                fail_closed_triggered=True,
                reason=msg,
            )
        return RolloutPolicy(
            mode="simulation",
            level=SafetyLevel.SIMULATION,
            fail_closed_triggered=False,
            reason="default simulation isolation",
        )

    if normalized_mode == "production":
        if raw_level_str != "":
            msg = (
                f"Contradictory configuration: mode='production' cannot be combined with "
                f"safety_level='{raw_level_str}'. Failing closed to Level 0 simulation."
            )
            logger.error(msg)
            if strict:
                raise ProfileSecurityError(msg)
            return RolloutPolicy(
                mode="simulation",
                level=SafetyLevel.SIMULATION,
                fail_closed_triggered=True,
                reason=msg,
            )
        return RolloutPolicy(
            mode="production",
            level=None,
            fail_closed_triggered=False,
            reason="explicit formal production mode",
        )

    if normalized_mode in ("staging", "test", "testing"):
        if not raw_level_str:
            return RolloutPolicy(
                mode="staging",
                level=SafetyLevel.SIMULATION,
                fail_closed_triggered=False,
                reason="staging defaulted to Level 0",
            )
        try:
            parsed = int(raw_level_str)
            level = SafetyLevel(parsed)
        except (ValueError, TypeError) as exc:
            msg = (
                f"Invalid safety level '{raw_level_str}' for mode='{normalized_mode}'. "
                "Failing closed to Level 0 simulation."
            )
            logger.warning(msg)
            if strict:
                raise ProfileSecurityError(msg) from exc
            return RolloutPolicy(
                mode="simulation",
                level=SafetyLevel.SIMULATION,
                fail_closed_triggered=True,
                reason=msg,
            )
        return RolloutPolicy(
            mode="staging",
            level=level,
            fail_closed_triggered=False,
            reason=f"staging safety level {int(level)}",
        )

    msg = f"Unrecognized mode '{normalized_mode}'. Failing closed to Level 0 simulation."
    logger.warning(msg)
    if strict:
        raise ProfileSecurityError(msg)
    return RolloutPolicy(
        mode="simulation",
        level=SafetyLevel.SIMULATION,
        fail_closed_triggered=True,
        reason=msg,
    )
