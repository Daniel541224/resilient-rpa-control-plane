"""Simulated 5250-style mainframe terminal adapter, screen verifier, and macro compiler."""

from rpa_control_plane.terminal.adapter import (
    SCREEN_COLS,
    SCREEN_ROWS,
    FunctionKey,
    MockTerminal5250,
    TerminalError,
    TerminalFault,
    TerminalProtocol,
    TerminalScreen,
    TerminalSessionExpiredError,
)
from rpa_control_plane.terminal.macro_compiler import (
    MacroTaskRegistry,
    MacroTaskSpec,
    XmlMacroCompiler,
    build_default_registry,
    sanitize_ebcdic_ascii,
)
from rpa_control_plane.terminal.screen_verifier import (
    ScreenInspection,
    ScreenStatus,
    ScreenVerifier,
)

__all__ = [
    "FunctionKey",
    "MacroTaskRegistry",
    "MacroTaskSpec",
    "MockTerminal5250",
    "SCREEN_COLS",
    "SCREEN_ROWS",
    "ScreenInspection",
    "ScreenStatus",
    "ScreenVerifier",
    "TerminalError",
    "TerminalFault",
    "TerminalProtocol",
    "TerminalScreen",
    "TerminalSessionExpiredError",
    "XmlMacroCompiler",
    "build_default_registry",
    "sanitize_ebcdic_ascii",
]
