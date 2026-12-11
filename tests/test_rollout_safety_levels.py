"""Tests for 7-tier graduated rollout safety levels and fail-closed precedence."""

from __future__ import annotations

import pytest

from rpa_control_plane.config import ControlPlaneSettings
from rpa_control_plane.safety.rollout_policy import (
    Capability,
    ProfileSecurityError,
    SafetyLevel,
    resolve_rollout_policy,
)


def test_default_env_fails_closed_to_simulation_level_0() -> None:
    settings = ControlPlaneSettings.from_env({})
    assert settings.policy.mode == "simulation"
    assert settings.policy.level == SafetyLevel.SIMULATION
    assert settings.policy.is_simulation is True
    assert settings.policy.is_production is False


def test_simulation_master_safeguard_overrides_requested_level() -> None:
    policy = resolve_rollout_policy("simulation", "5")
    assert policy.mode == "simulation"
    assert policy.level == SafetyLevel.SIMULATION
    assert policy.fail_closed_triggered is True
    assert not policy.can_write_storage
    assert not policy.can_write_terminal


def test_production_combined_with_safety_level_fails_closed() -> None:
    policy = resolve_rollout_policy("production", "3")
    assert policy.mode == "simulation"
    assert policy.level == SafetyLevel.SIMULATION
    assert policy.fail_closed_triggered is True

    with pytest.raises(ProfileSecurityError):
        resolve_rollout_policy("production", "3", strict=True)


def test_invalid_mode_and_out_of_range_levels_fail_closed() -> None:
    bad_mode = resolve_rollout_policy("unknown-mode", "5")
    assert bad_mode.level == SafetyLevel.SIMULATION
    assert bad_mode.fail_closed_triggered is True

    out_of_range = resolve_rollout_policy("staging", "99")
    assert out_of_range.level == SafetyLevel.SIMULATION
    assert out_of_range.fail_closed_triggered is True

    non_numeric = resolve_rollout_policy("staging", "abc")
    assert non_numeric.level == SafetyLevel.SIMULATION
    assert non_numeric.fail_closed_triggered is True


@pytest.mark.parametrize(
    ("level", "expected_caps"),
    [
        (0, set()),
        (1, {Capability.READ_TERMINAL}),
        (2, {Capability.READ_TERMINAL, Capability.WRITE_TERMINAL}),
        (3, {Capability.ACCESS_PORTAL}),
        (4, {Capability.READ_STORAGE}),
        (
            5,
            {
                Capability.READ_TERMINAL,
                Capability.WRITE_TERMINAL,
                Capability.ACCESS_PORTAL,
                Capability.READ_STORAGE,
                Capability.WRITE_STORAGE,
            },
        ),
        (6, {Capability.DISPATCH_WEBHOOK}),
    ],
)
def test_graduated_capability_matrix(level: int, expected_caps: set[Capability]) -> None:
    policy = resolve_rollout_policy("staging", str(level))
    assert policy.level == SafetyLevel(level)
    for cap in Capability:
        if cap in expected_caps:
            assert policy.has_capability(cap)
            policy.assert_capability(cap, "test")
        else:
            assert not policy.has_capability(cap)
            with pytest.raises(ProfileSecurityError):
                policy.assert_capability(cap, "test")


def test_formal_production_without_level_enables_all_capabilities() -> None:
    policy = resolve_rollout_policy("production", "")
    assert policy.is_production is True
    assert policy.level is None
    for cap in Capability:
        assert policy.has_capability(cap)
