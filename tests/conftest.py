"""Shared pytest fixtures for Resilient RPA Control Plane."""

from __future__ import annotations

from pathlib import Path

import pytest

from rpa_control_plane.safety.rollout_policy import RolloutPolicy, resolve_rollout_policy


@pytest.fixture
def sim_policy() -> RolloutPolicy:
    """Return default Level 0 simulation RolloutPolicy."""
    return resolve_rollout_policy("simulation", "0")


@pytest.fixture
def tmp_db_path(tmp_path: Path) -> Path:
    """Return an isolated temporary SQLite database path."""
    return tmp_path / "test_queue.db"


@pytest.fixture
def tmp_metrics_path(tmp_path: Path) -> Path:
    """Return an isolated temporary metrics JSON path."""
    return tmp_path / "metrics.json"
