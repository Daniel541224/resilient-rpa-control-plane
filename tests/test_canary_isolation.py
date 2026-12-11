"""Tests for canary allow-list enforcement, hard 2-account cap, and persistent state."""

from __future__ import annotations

from pathlib import Path

import pytest

from rpa_control_plane.safety.canary_queue import (
    CanaryAccountSpec,
    CanaryAccountStatus,
    CanaryExecutionController,
)
from rpa_control_plane.safety.rollout_policy import ProfileSecurityError


def test_canary_rejects_empty_or_over_limit_allowlist(tmp_path: Path) -> None:
    with pytest.raises(ProfileSecurityError):
        CanaryAccountSpec.parse_list("")

    with pytest.raises(ProfileSecurityError):
        CanaryExecutionController("ACC-1,ACC-2,ACC-3", tmp_path / "state.json")


def test_canary_enforces_allowlist_and_persistent_quota(tmp_path: Path) -> None:
    state_file = tmp_path / "canary_state.json"
    ctrl = CanaryExecutionController("ACC-1001:ORD-1,ACC-1002:ORD-2", state_file)

    assert ctrl.is_authorized("ACC-1001") is True
    assert ctrl.is_authorized("ACC-9999") is False

    with pytest.raises(ProfileSecurityError):
        ctrl.reserve_account("ACC-9999")

    assert ctrl.reserve_account("ACC-1001") is True
    # Re-reserving already consumed account is denied
    assert ctrl.reserve_account("ACC-1001") is False

    # Mark ACC-1001 as UNCERTAIN_RESULT -> quota remains permanently consumed across restarts
    ctrl.record_outcome("ACC-1001", CanaryAccountStatus.UNCERTAIN_RESULT, "socket_drop")
    reloaded = CanaryExecutionController("ACC-1001:ORD-1,ACC-1002:ORD-2", state_file)
    assert reloaded.get_consumed_count() == 1
    assert reloaded.get_account_status("ACC-1001") == CanaryAccountStatus.UNCERTAIN_RESULT
    assert reloaded.reserve_account("ACC-1001") is False

    # ACC-1002 succeeds and reaches hard cap of 2
    assert reloaded.reserve_account("ACC-1002") is True
    reloaded.record_outcome("ACC-1002", CanaryAccountStatus.EXECUTED, "ok")
    assert reloaded.get_consumed_count() == 2


def test_canary_aborted_pre_send_does_not_waste_quota(tmp_path: Path) -> None:
    state_file = tmp_path / "canary_state.json"
    ctrl = CanaryExecutionController("ACC-1001,ACC-1002", state_file)

    assert ctrl.reserve_account("ACC-1001") is True
    ctrl.record_outcome("ACC-1001", CanaryAccountStatus.ABORTED_PRE_SEND, "pre_check_failed")
    assert ctrl.get_consumed_count() == 0
    assert ctrl.reserve_account("ACC-1001") is True


def test_canary_fails_closed_on_corrupted_state_file(tmp_path: Path) -> None:
    state_file = tmp_path / "corrupt_state.json"
    state_file.write_text("{corrupt-json", encoding="utf-8")

    ctrl = CanaryExecutionController("ACC-1001", state_file)
    assert ctrl.state_corrupted is True
    with pytest.raises(ProfileSecurityError):
        ctrl.reserve_account("ACC-1001")
