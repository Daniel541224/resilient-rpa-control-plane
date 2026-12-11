"""Fail-closed typed configuration loader from environment variables and .env files."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from rpa_control_plane.safety.rollout_policy import (
    RolloutPolicy,
    resolve_rollout_policy,
)


class ControlPlaneMode(StrEnum):
    """Supported execution modes for the RPA control plane."""

    SIMULATION = "simulation"
    STAGING = "staging"
    PRODUCTION = "production"


def parse_dotenv_file(path: Path) -> dict[str, str]:
    """Parse a standard KEY=VALUE .env file without external dependencies."""
    parsed: dict[str, str] = {}
    if not path.is_file():
        return parsed
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            parsed[key] = val
    return parsed


def _parse_int(raw: str | None, default: int, *, minimum: int = 1) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(float(raw.strip()))
        return value if value >= minimum else default
    except (ValueError, TypeError):
        return default


def _parse_float(raw: str | None, default: float, *, minimum: float = 0.01) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
        return value if value >= minimum else default
    except (ValueError, TypeError):
        return default


@dataclass(frozen=True, slots=True)
class ControlPlaneSettings:
    """Typed control-plane configuration resolved with fail-closed defaults."""

    policy: RolloutPolicy
    worker_id: str
    canary_accounts_raw: str
    sqlite_path: Path
    metrics_path: Path
    canary_state_path: Path
    terminal_user: str
    terminal_password: str
    imap_host: str
    imap_port: int
    imap_user: str
    imap_password: str
    imap_sender_filter: str
    imap_subject_keyword: str
    imap_timeout_seconds: float
    imap_poll_interval_seconds: float
    webhook_url: str
    webhook_target_channel: str
    watchdog_interval_seconds: float
    watchdog_timeout_seconds: float

    @property
    def mode(self) -> ControlPlaneMode:
        """Return the resolved ControlPlaneMode enum."""
        return ControlPlaneMode(self.policy.mode)

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        dotenv_path: Path | None = None,
        strict_policy: bool = False,
    ) -> ControlPlaneSettings:
        """Load typed settings from mapping/environment with optional .env fallback."""
        merged: dict[str, str] = {}
        if dotenv_path is not None and dotenv_path.is_file():
            merged.update(parse_dotenv_file(dotenv_path))
        source = os.environ if env is None else env
        merged.update({k: str(v) for k, v in source.items()})

        policy = resolve_rollout_policy(
            merged.get("RPA_MODE"),
            merged.get("RPA_SAFETY_LEVEL"),
            strict=strict_policy,
        )

        return cls(
            policy=policy,
            worker_id=(merged.get("RPA_WORKER_ID") or "worker-01").strip(),
            canary_accounts_raw=(
                merged.get("RPA_CANARY_ACCOUNTS") or "ACC-1001:ORD-9001,ACC-1002:ORD-9002"
            ).strip(),
            sqlite_path=Path((merged.get("RPA_SQLITE_PATH") or "data/control_plane.db").strip()),
            metrics_path=Path((merged.get("RPA_METRICS_PATH") or "data/metrics.json").strip()),
            canary_state_path=Path(
                (merged.get("RPA_CANARY_STATE_PATH") or "data/.canary_execution_state.json").strip()
            ),
            terminal_user=(merged.get("RPA_TERMINAL_USER") or "OPUSER01").strip(),
            terminal_password=(merged.get("RPA_TERMINAL_PASSWORD") or "mock-terminal-pass").strip(),
            imap_host=(merged.get("RPA_IMAP_HOST") or "127.0.0.1").strip(),
            imap_port=_parse_int(merged.get("RPA_IMAP_PORT"), 993, minimum=1),
            imap_user=(merged.get("RPA_IMAP_USER") or "otp-inbox@example.com").strip(),
            imap_password=(merged.get("RPA_IMAP_PASSWORD") or "mock-imap-pass").strip(),
            imap_sender_filter=(
                merged.get("RPA_IMAP_SENDER_FILTER") or "noreply@example.com"
            ).strip(),
            imap_subject_keyword=(
                merged.get("RPA_IMAP_SUBJECT_KEYWORD") or "verification pin"
            ).strip(),
            imap_timeout_seconds=_parse_float(merged.get("RPA_IMAP_TIMEOUT_SEC"), 10.0),
            imap_poll_interval_seconds=_parse_float(
                merged.get("RPA_IMAP_POLL_INTERVAL_SEC"), 0.5
            ),
            webhook_url=(merged.get("RPA_WEBHOOK_URL") or "http://127.0.0.1:18080/alerts").strip(),
            webhook_target_channel=(
                merged.get("RPA_WEBHOOK_TARGET_CHANNEL") or "canary-ops-channel"
            ).strip(),
            watchdog_interval_seconds=_parse_float(
                merged.get("RPA_WATCHDOG_INTERVAL_SEC"), 1.0, minimum=0.05
            ),
            watchdog_timeout_seconds=_parse_float(
                merged.get("RPA_WATCHDOG_TIMEOUT_SEC"), 5.0, minimum=0.1
            ),
        )
