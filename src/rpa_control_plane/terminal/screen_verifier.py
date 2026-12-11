"""Row-24 error detection and deterministic escape/recovery sequences."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum

from rpa_control_plane.terminal.adapter import (
    FunctionKey,
    TerminalError,
    TerminalProtocol,
    TerminalScreen,
    TerminalSessionExpiredError,
)

logger = logging.getLogger(__name__)


class ScreenStatus(StrEnum):
    """Classified operational state of a 24x80 terminal screen."""

    READY = "READY"
    SIGN_ON_REQUIRED = "SIGN_ON_REQUIRED"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    ROW24_ERROR = "ROW24_ERROR"
    INPUT_INHIBITED = "INPUT_INHIBITED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class ScreenInspection:
    """Result of inspecting a 24x80 screen snapshot."""

    status: ScreenStatus
    screen_name: str
    row_24_text: str
    error_code: str | None = None
    recoverable: bool = True


class ScreenVerifier:
    """Inspects 5250-style terminal screens and performs deterministic recovery."""

    _ERROR_PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(r"\bERROR:\s*([A-Z0-9_-]+)?", re.IGNORECASE),
        re.compile(r"\bRECORD LOCKED\b", re.IGNORECASE),
        re.compile(r"\bTIMEOUT\b", re.IGNORECASE),
        re.compile(r"\bINVALID\b", re.IGNORECASE),
        re.compile(r"\bCPF\d{4}\b", re.IGNORECASE),
    )

    def inspect(self, screen: TerminalScreen) -> ScreenInspection:
        """Classify the terminal screen state including row 24 errors and OIA lock."""
        row24 = screen.row_24_message.strip()
        upper_row24 = row24.upper()

        if screen.input_inhibited or "X II" in upper_row24:
            return ScreenInspection(
                status=ScreenStatus.INPUT_INHIBITED,
                screen_name=screen.screen_name,
                row_24_text=row24,
                error_code="X_II_LOCK",
                recoverable=True,
            )

        if "SESSION EXPIRED" in upper_row24 or "SESSION LOST" in upper_row24:
            return ScreenInspection(
                status=ScreenStatus.SESSION_EXPIRED,
                screen_name=screen.screen_name,
                row_24_text=row24,
                error_code="SESSION_EXPIRED",
                recoverable=True,
            )

        if screen.screen_name == "SIGN_ON":
            return ScreenInspection(
                status=ScreenStatus.SIGN_ON_REQUIRED,
                screen_name=screen.screen_name,
                row_24_text=row24,
                error_code="SIGN_ON_REQUIRED",
                recoverable=True,
            )

        for pattern in self._ERROR_PATTERNS:
            match = pattern.search(row24)
            if match:
                code = match.group(1) if match.lastindex and match.group(1) else match.group(0)
                return ScreenInspection(
                    status=ScreenStatus.ROW24_ERROR,
                    screen_name=screen.screen_name,
                    row_24_text=row24,
                    error_code=code.upper(),
                    recoverable=True,
                )

        if screen.screen_name in ("MAIN_MENU", "ORDER_LOOKUP", "BILLING_DETAIL", "CONFIRM_PANEL"):
            return ScreenInspection(
                status=ScreenStatus.READY,
                screen_name=screen.screen_name,
                row_24_text=row24,
                error_code=None,
                recoverable=True,
            )

        return ScreenInspection(
            status=ScreenStatus.UNKNOWN,
            screen_name=screen.screen_name,
            row_24_text=row24,
            error_code="UNKNOWN_SCREEN",
            recoverable=True,
        )

    def execute_escape_sequence(self, terminal: TerminalProtocol) -> TerminalScreen:
        """Run deterministic recovery sequence: RESET -> F3 -> F2 -> SHIFT_ESC + 2 + ENTER."""
        logger.info("Executing deterministic 5250 escape sequence to return to Main Menu.")
        screen = terminal.send_key(FunctionKey.RESET)
        screen = terminal.send_key(FunctionKey.F3)
        screen = terminal.send_key(FunctionKey.F2)
        if screen.screen_name != "MAIN_MENU":
            terminal.send_key(FunctionKey.SHIFT_ESC)
            terminal.send_text("2")
            screen = terminal.send_key(FunctionKey.ENTER)
        return screen

    def recover_to_ready(
        self,
        terminal: TerminalProtocol,
        username: str,
        password: str,
        *,
        max_attempts: int = 3,
    ) -> ScreenInspection:
        """Verify terminal health and recover expired sessions, X II locks, or row-24 errors."""
        last_inspection: ScreenInspection | None = None
        for attempt in range(1, max_attempts + 1):
            try:
                if not terminal.is_connected():
                    terminal.connect()
                screen = terminal.read_screen()
            except TerminalSessionExpiredError:
                logger.warning(
                    "Terminal transport dropped on attempt %d/%d; reconnecting.",
                    attempt,
                    max_attempts,
                )
                terminal.connect()
                screen = terminal.read_screen()

            inspection = self.inspect(screen)
            last_inspection = inspection

            if inspection.status == ScreenStatus.READY and screen.screen_name == "MAIN_MENU":
                return inspection

            if inspection.status in (ScreenStatus.SESSION_EXPIRED, ScreenStatus.SIGN_ON_REQUIRED):
                logger.info("Re-authenticating 5250 terminal session (attempt %d).", attempt)
                if terminal.authenticate(username, password):
                    post_screen = terminal.read_screen()
                    post_insp = self.inspect(post_screen)
                    if post_insp.status == ScreenStatus.READY:
                        return post_insp
                continue

            if inspection.status in (
                ScreenStatus.INPUT_INHIBITED,
                ScreenStatus.ROW24_ERROR,
                ScreenStatus.UNKNOWN,
            ):
                logger.info(
                    "Recovering terminal state '%s' (code=%s) on attempt %d.",
                    inspection.status.value,
                    inspection.error_code,
                    attempt,
                )
                escaped = self.execute_escape_sequence(terminal)
                post_insp = self.inspect(escaped)
                if post_insp.status in (
                    ScreenStatus.SESSION_EXPIRED,
                    ScreenStatus.SIGN_ON_REQUIRED,
                ):
                    terminal.authenticate(username, password)
                    post_insp = self.inspect(terminal.read_screen())
                if post_insp.status == ScreenStatus.READY:
                    return post_insp

        raise TerminalError(
            f"Terminal failed to recover after {max_attempts} attempts "
            f"(last_status={last_inspection.status.value if last_inspection else 'NONE'})."
        )
