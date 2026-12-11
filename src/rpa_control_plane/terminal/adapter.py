"""Protocol and deterministic 24x80 simulated 5250-style mainframe terminal."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

from rpa_control_plane.safety.rollout_policy import Capability, RolloutPolicy

logger = logging.getLogger(__name__)

SCREEN_ROWS = 24
SCREEN_COLS = 80


class TerminalError(RuntimeError):
    """Base error raised by terminal adapter operations."""


class TerminalSessionExpiredError(TerminalError):
    """Raised when the mainframe session disconnects or returns to SIGN_ON."""


class FunctionKey(StrEnum):
    """Supported 5250-style terminal function and control keys."""

    ENTER = "ENTER"
    TAB = "TAB"
    F2 = "F2"
    F3 = "F3"
    F9 = "F9"
    F12 = "F12"
    SHIFT_ESC = "SHIFT_ESC"
    RESET = "RESET"


class TerminalFault(StrEnum):
    """Controlled fault modes injectable into MockTerminal5250 for chaos testing."""

    SESSION_EXPIRED = "session_expired"
    ROW24_ERROR = "row24_error"
    INPUT_INHIBITED = "input_inhibited"
    F9_TIMEOUT = "f9_timeout"
    TRANSIENT_DISCONNECT = "transient_disconnect"


class ScreenName(StrEnum):
    """Internal screen states of the simulated legacy green-screen terminal."""

    SIGN_ON = "SIGN_ON"
    MAIN_MENU = "MAIN_MENU"
    ORDER_LOOKUP = "ORDER_LOOKUP"
    BILLING_DETAIL = "BILLING_DETAIL"
    CONFIRM_PANEL = "CONFIRM_PANEL"


@dataclass(frozen=True, slots=True)
class TerminalScreen:
    """Immutable 24x80 snapshot of the terminal display buffer."""

    screen_name: str
    rows: tuple[str, ...]
    fields: dict[str, str]
    cursor_row: int
    cursor_col: int
    row_24_message: str
    input_inhibited: bool = False

    def render_text(self) -> str:
        """Render the full 24x80 screen buffer as a single newline-delimited string."""
        return "\n".join(self.rows)


class TerminalProtocol(Protocol):
    """Abstract interface for legacy green-screen terminal adapters."""

    def connect(self) -> bool:
        """Establish a connection to the terminal session."""

    def disconnect(self) -> None:
        """Close the terminal session."""

    def is_connected(self) -> bool:
        """Return True if the terminal session is active."""

    def authenticate(self, username: str, password: str) -> bool:
        """Sign on when the terminal is on the SIGN_ON screen."""

    def read_screen(self) -> TerminalScreen:
        """Capture the current 24x80 terminal screen buffer."""

    def read_row_24(self) -> str:
        """Return the trimmed status/error line on row 24."""

    def set_field(self, field_name: str, value: str) -> None:
        """Write an input field value on the active screen."""

    def send_text(self, text: str) -> None:
        """Send character input to the focused field or command prompt."""

    def send_key(self, key: FunctionKey) -> TerminalScreen:
        """Dispatch a 5250-style function or control key."""


@dataclass
class MockTerminal5250:
    """Deterministic in-memory 24x80 simulated 5250-style mainframe terminal.

    Supports field buffers, function keys (F2, F3, F9, F12, RESET, SHIFT_ESC),
    row 24 status/error banners, policy gating, and controlled fault injection.
    """

    policy: RolloutPolicy
    username: str = "OPUSER01"
    password: str = "mock-terminal-pass"
    allow_local_sandbox: bool = True
    _connected: bool = False
    _authenticated: bool = False
    _screen: ScreenName = ScreenName.SIGN_ON
    _fields: dict[str, str] = field(default_factory=dict)
    _row_24: str = ""
    _input_inhibited: bool = False
    _shift_esc_armed: bool = False
    _cursor_row: int = 6
    _cursor_col: int = 20
    _injected_faults: list[TerminalFault] = field(default_factory=list)
    _committed_orders: dict[str, dict[str, str]] = field(default_factory=dict)
    key_history: list[str] = field(default_factory=list)

    def _can_read(self) -> bool:
        if self.allow_local_sandbox and self.policy.level not in (1, 2, 5):
            return True
        return (self.allow_local_sandbox and self.policy.is_simulation) or (
            self.policy.can_read_terminal
        )

    def _can_write(self) -> bool:
        if self.allow_local_sandbox and self.policy.level not in (1, 2, 5):
            return True
        return (self.allow_local_sandbox and self.policy.is_simulation) or (
            self.policy.can_write_terminal
        )

    def inject_fault(self, fault: TerminalFault) -> None:
        """Schedule a deterministic fault to fire on the next relevant terminal action."""
        self._injected_faults.append(fault)

    def connect(self) -> bool:
        """Connect to the simulated 5250 terminal session."""
        if not self._can_read():
            self.policy.assert_capability(Capability.READ_TERMINAL, "terminal_connect")
        self._connected = True
        if not self._authenticated:
            self._screen = ScreenName.SIGN_ON
            self._row_24 = "SIGN ON REQUIRED - ENTER CREDENTIALS"
        return True

    def disconnect(self) -> None:
        """Disconnect from the simulated terminal session."""
        self._connected = False
        self._authenticated = False
        self._screen = ScreenName.SIGN_ON
        self._row_24 = ""

    def is_connected(self) -> bool:
        """Return True if the terminal session is currently connected."""
        return self._connected

    def authenticate(self, username: str, password: str) -> bool:
        """Sign into the simulated mainframe session."""
        if not self._connected:
            self.connect()
        if not username or not password:
            self._row_24 = "ERROR: CPF1102 CREDENTIALS REQUIRED"
            return False
        if username != self.username or password != self.password:
            self._row_24 = "ERROR: CPF1120 INVALID SIGN-ON CREDENTIALS"
            return False
        self._authenticated = True
        self._input_inhibited = False
        self._screen = ScreenName.MAIN_MENU
        self._row_24 = "MAIN MENU READY - SELECT OPTION"
        self._fields.clear()
        return True

    def _apply_pending_fault(self, trigger_context: str) -> None:
        if not self._injected_faults:
            return
        fault = self._injected_faults[0]
        if fault == TerminalFault.TRANSIENT_DISCONNECT:
            self._injected_faults.pop(0)
            self._connected = False
            self._authenticated = False
            self._screen = ScreenName.SIGN_ON
            self._row_24 = "SESSION LOST - RECONNECT REQUIRED"
            raise TerminalSessionExpiredError("Simulated transient 5250 transport disconnect.")
        if fault == TerminalFault.SESSION_EXPIRED:
            self._injected_faults.pop(0)
            self._authenticated = False
            self._screen = ScreenName.SIGN_ON
            self._row_24 = "ERROR: SESSION EXPIRED DUE TO INACTIVITY"
            return
        if fault == TerminalFault.INPUT_INHIBITED and trigger_context != "RESET":
            self._injected_faults.pop(0)
            self._input_inhibited = True
            self._row_24 = "X II - INPUT INHIBITED OPERATOR LOCK"
            return
        if fault == TerminalFault.ROW24_ERROR and trigger_context in ("ENTER", "F9", "WRITE"):
            self._injected_faults.pop(0)
            self._row_24 = "ERROR: RECORD LOCKED ON HOST SUBFILE (RC=2401)"
            return
        if fault == TerminalFault.F9_TIMEOUT and trigger_context == "F9":
            self._injected_faults.pop(0)
            self._row_24 = "ERROR: DETAIL PANEL TIMEOUT - RETRY F9"
            return

    def _build_rows(self) -> tuple[str, ...]:
        lines = [" " * SCREEN_COLS for _ in range(SCREEN_ROWS)]

        def put(row_idx: int, col_idx: int, text: str) -> None:
            if not (0 <= row_idx < SCREEN_ROWS):
                return
            current = lines[row_idx]
            prefix = current[:col_idx]
            clipped = text[: max(0, SCREEN_COLS - col_idx)]
            suffix = current[col_idx + len(clipped) :]
            lines[row_idx] = (prefix + clipped + suffix)[:SCREEN_COLS]

        put(0, 2, f"SYSTEM: ENTERPRISE-CONTROL-PLANE   SCREEN: {self._screen.value}")
        put(1, 2, "=" * 76)

        if self._screen == ScreenName.SIGN_ON:
            put(4, 24, "SIGN ON - MAINFRAME TERMINAL")
            put(7, 15, f"User  . . . . : [{self._fields.get('username', ''):<16}]")
            put(9, 15, "Password  . . : [****************]")
        elif self._screen == ScreenName.MAIN_MENU:
            put(4, 20, "ENTERPRISE BILLING MAIN MENU (HOME)")
            put(7, 10, "1. Billing Order Lookup & Synchronization")
            put(8, 10, "2. Cancel Active Subfile / Return Home")
            put(11, 10, f"Option ===> {self._fields.get('command', '')}")
        elif self._screen == ScreenName.ORDER_LOOKUP:
            put(4, 20, "WORK ORDER LOOKUP & SYNC QUEUE")
            put(7, 10, f"Account ID  . : {self._fields.get('account_id', '')}")
            put(8, 10, f"Order ID  . . : {self._fields.get('order_id', '')}")
            put(10, 10, "Press F9 for Billing Detail, F3 to Exit, F12 to Cancel")
        elif self._screen == ScreenName.BILLING_DETAIL:
            put(4, 20, "BILLING ADJUSTMENT & SYNC DETAIL")
            put(7, 10, f"Account ID  . : {self._fields.get('account_id', '')}")
            put(8, 10, f"Order ID  . . : {self._fields.get('order_id', '')}")
            put(9, 10, f"Action Code . : {self._fields.get('action_type', 'BILLING_SYNC')}")
            put(10, 10, f"Unit Count  . : {self._fields.get('unit_count', '1')}")
            put(11, 10, f"Status Flag . : {self._fields.get('status_flag', 'OPEN')}")
            put(13, 10, "Press ENTER to Apply Update, F2 Clear Notes, F12 Back")
        elif self._screen == ScreenName.CONFIRM_PANEL:
            put(4, 20, "UPDATE CONFIRMED ON HOST")
            put(7, 10, f"Order ID  . . : {self._fields.get('order_id', '')}")
            put(8, 10, f"Account ID  . : {self._fields.get('account_id', '')}")
            put(9, 10, "Status  . . . : SYNCHRONIZED")

        oia_flag = "X II" if self._input_inhibited else "READY"
        put(22, 2, f"OIA: [{oia_flag}]  CURSOR=({self._cursor_row:02d},{self._cursor_col:02d})")
        put(23, 2, self._row_24[:76])
        return tuple(lines)

    def read_screen(self) -> TerminalScreen:
        """Capture a 24x80 snapshot of the terminal state."""
        if not self._can_read():
            self.policy.assert_capability(Capability.READ_TERMINAL, "read_screen")
        if not self._connected:
            raise TerminalSessionExpiredError("Terminal is not connected.")
        self._apply_pending_fault("READ")
        rows = self._build_rows()
        return TerminalScreen(
            screen_name=self._screen.value,
            rows=rows,
            fields=dict(self._fields),
            cursor_row=self._cursor_row,
            cursor_col=self._cursor_col,
            row_24_message=self._row_24,
            input_inhibited=self._input_inhibited,
        )

    def read_row_24(self) -> str:
        """Return trimmed row 24 message."""
        return self.read_screen().row_24_message.strip()

    def set_field(self, field_name: str, value: str) -> None:
        """Populate a field in the active terminal screen."""
        if not self._can_read():
            self.policy.assert_capability(Capability.READ_TERMINAL, f"set_field:{field_name}")
        if self._input_inhibited:
            raise TerminalError("Cannot set field while terminal is input-inhibited (X II).")
        if field_name in ("status_flag", "adjustment_code") and not self._can_write():
            self.policy.assert_capability(Capability.WRITE_TERMINAL, f"set_field:{field_name}")
        self._fields[field_name] = value

    def send_text(self, text: str) -> None:
        """Send text to the current command input buffer."""
        if not self._can_read():
            self.policy.assert_capability(Capability.READ_TERMINAL, "send_text")
        if self._input_inhibited:
            raise TerminalError("Terminal keyboard locked (X II); send RESET first.")
        self._fields["command"] = text

    def send_key(self, key: FunctionKey) -> TerminalScreen:
        """Execute a deterministic 5250-style key transition."""
        if not self._can_read():
            self.policy.assert_capability(Capability.READ_TERMINAL, f"send_key:{key.value}")
        if not self._connected:
            raise TerminalSessionExpiredError("Cannot send key on disconnected terminal.")

        self.key_history.append(key.value)

        if key == FunctionKey.RESET:
            self._input_inhibited = False
            self._shift_esc_armed = False
            if "X II" in self._row_24 or "INHIBITED" in self._row_24:
                self._row_24 = ""
            return self.read_screen()

        self._apply_pending_fault(key.value)

        if self._input_inhibited:
            raise TerminalError("Keyboard inhibited (X II); dispatch RESET before sending keys.")

        if key == FunctionKey.SHIFT_ESC:
            self._shift_esc_armed = True
            self._row_24 = "SYSREQ ARMED - ENTER 2 TO ABORT TO MAIN MENU"
            return self.read_screen()

        if key == FunctionKey.F2:
            if "LOCKED" in self._row_24 or "ERROR:" in self._row_24:
                self._row_24 = ""
            return self.read_screen()

        if key == FunctionKey.F3:
            if self._authenticated:
                self._screen = ScreenName.MAIN_MENU
                self._row_24 = "RETURNED TO MAIN MENU"
            return self.read_screen()

        if key == FunctionKey.F12:
            if self._screen in (ScreenName.BILLING_DETAIL, ScreenName.CONFIRM_PANEL):
                self._screen = ScreenName.ORDER_LOOKUP
                self._row_24 = "RETURNED TO ORDER LOOKUP"
            elif self._screen == ScreenName.ORDER_LOOKUP:
                self._screen = ScreenName.MAIN_MENU
                self._row_24 = "RETURNED TO MAIN MENU"
            return self.read_screen()

        if key == FunctionKey.F9:
            if not self._authenticated:
                self._row_24 = "ERROR: SIGN ON REQUIRED"
                return self.read_screen()
            if self._screen == ScreenName.ORDER_LOOKUP and self._fields.get("order_id"):
                if "TIMEOUT" in self._row_24:
                    return self.read_screen()
                self._screen = ScreenName.BILLING_DETAIL
                self._row_24 = "DETAIL LOADED"
            else:
                self._row_24 = "ERROR: ORDER ID REQUIRED BEFORE F9"
            return self.read_screen()

        if key == FunctionKey.ENTER:
            cmd = self._fields.get("command", "").strip()
            if self._shift_esc_armed and cmd == "2":
                self._shift_esc_armed = False
                self._fields["command"] = ""
                if self._authenticated:
                    self._screen = ScreenName.MAIN_MENU
                    self._row_24 = "ABORTED TO MAIN MENU"
                return self.read_screen()

            if self._screen == ScreenName.MAIN_MENU:
                self._fields["command"] = ""
                if cmd == "1":
                    self._screen = ScreenName.ORDER_LOOKUP
                    self._row_24 = "ENTER ACCOUNT AND ORDER ID"
                elif cmd == "2":
                    self._row_24 = "MAIN MENU READY - SELECT OPTION"
                return self.read_screen()

            if self._screen == ScreenName.ORDER_LOOKUP:
                if self._fields.get("order_id") and self._fields.get("account_id"):
                    self._row_24 = "ORDER LOCATED - PRESS F9 FOR DETAIL"
                else:
                    self._row_24 = "ERROR: MISSING ACCOUNT OR ORDER ID"
                return self.read_screen()

            if self._screen == ScreenName.BILLING_DETAIL:
                if not self._can_write():
                    self.policy.assert_capability(
                        Capability.WRITE_TERMINAL, "confirm_billing_detail"
                    )
                if "ERROR:" in self._row_24:
                    return self.read_screen()
                order_id = self._fields.get("order_id", "")
                self._committed_orders[order_id] = dict(self._fields)
                self._screen = ScreenName.CONFIRM_PANEL
                self._row_24 = f"ORDER {order_id} SYNCHRONIZED"
                return self.read_screen()

        return self.read_screen()

    @property
    def committed_orders(self) -> dict[str, dict[str, str]]:
        """Return a copy of all orders committed inside the simulated terminal."""
        return dict(self._committed_orders)
