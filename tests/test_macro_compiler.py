"""Tests for dynamic macro plugin registry and XML HAScript compiler."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import UTC, datetime

import pytest

from rpa_control_plane.terminal.macro_compiler import (
    MacroTaskRegistry,
    XmlMacroCompiler,
    sanitize_ebcdic_ascii,
)


def test_ebcdic_ascii_sanitizer_strips_accents_and_symbols() -> None:
    cleaned = sanitize_ebcdic_ascii("Automated résumé — Order #123 café naïve façade")
    assert cleaned == "Automated resume - Order #123 cafe naive facade"


def test_compile_built_in_tasks_produces_valid_escaped_xml() -> None:
    compiler = XmlMacroCompiler()
    tasks = compiler.registry.list_tasks()
    assert "close_service_ticket" in tasks
    assert "cancel_work_order" in tasks
    assert "verify_session_health" in tasks

    ts = datetime(2026, 6, 15, 14, 30, tzinfo=UTC)
    xml_doc = compiler.compile(
        "close_service_ticket",
        ['ORD-"100"&1', "ORD-200"],
        timestamp=ts,
    )
    root = ET.fromstring(xml_doc)
    assert root.tag == "HAScript"
    assert root.attrib["name"] == "close_service_ticket"
    screens = root.findall("screen")
    assert len(screens) == 5  # 2 lookup + 2 detail + 1 exit sentinel
    assert screens[0].attrib["entryscreen"] == "true"
    assert screens[-1].attrib["exitscreen"] == "true"


def test_dynamic_plugin_registration_and_validation() -> None:
    registry = MacroTaskRegistry()

    @registry.register(
        name="custom_audit_ping",
        description="Custom plugin macro without required orders",
        requires_orders=False,
    )
    def _custom_builder(_orders: list[str], _ts: datetime | None = None) -> str:
        return (
            '<screen name="PING" entryscreen="true" exitscreen="true" transient="false">'
            "<description/><actions/><nextscreens timeout=\"0\"/></screen>"
        )

    compiler = XmlMacroCompiler(registry)
    xml_doc = compiler.compile("custom_audit_ping")
    assert ET.fromstring(xml_doc).attrib["name"] == "custom_audit_ping"

    with pytest.raises(KeyError):
        compiler.compile("nonexistent_task", ["ORD-1"])

    default_compiler = XmlMacroCompiler()
    with pytest.raises(ValueError):
        default_compiler.compile("close_service_ticket", [])
