"""Dynamic plugin task registry and declarative XML macro compiler."""

from __future__ import annotations

import re
import unicodedata
import xml.etree.ElementTree as ET
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime


def sanitize_ebcdic_ascii(text: str) -> str:
    """Normalize text to printable ASCII compatible with legacy 5250 terminal codepages."""
    if not text:
        return ""
    cleaned = str(text).replace("\u2014", "-").replace("\u2013", "-")
    nfkd = unicodedata.normalize("NFKD", cleaned)
    no_combining = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    ascii_only = no_combining.encode("ascii", "ignore").decode("ascii")
    printable = "".join(ch for ch in ascii_only if ch.isprintable())
    return re.sub(r"[ ]+", " ", printable).strip()


def escape_xml_attr(text: str) -> str:
    """Escape XML-reserved characters for safe attribute serialization."""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


MacroBodyBuilder = Callable[[list[str], datetime | None], str]


@dataclass(frozen=True, slots=True)
class MacroTaskSpec:
    """Metadata and builder callback for a registered terminal macro task."""

    name: str
    description: str
    requires_orders: bool
    initial_navigation: tuple[str, ...]
    builder: MacroBodyBuilder


class MacroTaskRegistry:
    """Dynamic plugin registry for declarative 5250 XML macro tasks."""

    def __init__(self) -> None:
        self._tasks: dict[str, MacroTaskSpec] = {}

    def register(
        self,
        *,
        name: str,
        description: str,
        requires_orders: bool = True,
        initial_navigation: Sequence[str] = (),
    ) -> Callable[[MacroBodyBuilder], MacroBodyBuilder]:
        """Decorator registering a macro task builder into this registry."""

        def decorator(func: MacroBodyBuilder) -> MacroBodyBuilder:
            self._tasks[name] = MacroTaskSpec(
                name=name,
                description=description,
                requires_orders=requires_orders,
                initial_navigation=tuple(initial_navigation),
                builder=func,
            )
            return func

        return decorator

    def register_spec(self, spec: MacroTaskSpec) -> None:
        """Programmatically register a MacroTaskSpec plugin."""
        self._tasks[spec.name] = spec

    def list_tasks(self) -> list[str]:
        """Return sorted list of registered macro task names."""
        return sorted(self._tasks.keys())

    def get_task(self, name: str) -> MacroTaskSpec | None:
        """Retrieve task metadata by name."""
        return self._tasks.get(name)


def _build_order_sequence_screens(
    orders: list[str],
    *,
    action_label: str,
    resolution_code: str,
    closing_note: str,
    timestamp: datetime | None = None,
) -> str:
    ts = timestamp or datetime.now(UTC)
    date_str = ts.strftime("%y/%m/%d")
    time_str = ts.strftime("%H%M")
    safe_note = escape_xml_attr(sanitize_ebcdic_ascii(closing_note))
    safe_code = escape_xml_attr(sanitize_ebcdic_ascii(resolution_code))
    safe_label = escape_xml_attr(sanitize_ebcdic_ascii(action_label))

    fragments: list[str] = []
    total = len(orders)
    for idx, raw_order in enumerate(orders):
        order = escape_xml_attr(sanitize_ebcdic_ascii(raw_order))
        step_num = idx + 1
        entry_flag = "true" if idx == 0 else "false"
        exit_flag = "true" if idx == total - 1 else "false"
        next_target = (
            f'<nextscreen name="S{step_num}_DONE"/>'
            if idx == total - 1
            else f'<nextscreen name="S{step_num + 1}_LOOKUP"/>'
        )

        fragments.append(
            f'<screen name="S{step_num}_LOOKUP" entryscreen="{entry_flag}" '
            f'exitscreen="false" transient="false">'
            f"<description>"
            f'<oia status="NOTINHIBITED" optional="false" invertmatch="false"/>'
            f'<string value="ORDER LOOKUP" optional="false" invertmatch="false"/>'
            f"</description>"
            f"<actions>"
            f'<input value="{order}[tab][pf9]" row="8" col="26" '
            f'movecursor="true" xlatehostkeys="true" encrypted="false"/>'
            f"</actions>"
            f'<nextscreens timeout="10000">'
            f'<nextscreen name="S{step_num}_DETAIL"/>'
            f"{next_target}"
            f"</nextscreens>"
            f"</screen>"
        )

        detail_next = (
            '<nextscreens timeout="0"></nextscreens>'
            if idx == total - 1
            else (
                '<nextscreens timeout="10000">'
                f'<nextscreen name="S{step_num + 1}_LOOKUP"/></nextscreens>'
            )
        )
        fragments.append(
            f'<screen name="S{step_num}_DETAIL" entryscreen="false" '
            f'exitscreen="{exit_flag}" transient="false">'
            f"<description>"
            f'<oia status="NOTINHIBITED" optional="false" invertmatch="false"/>'
            f'<string value="{safe_label}" optional="false" invertmatch="false"/>'
            f"</description>"
            f"<actions>"
            f'<input value="{safe_note}" row="11" col="26" '
            f'movecursor="true" xlatehostkeys="true" encrypted="false"/>'
            f'<input value="{safe_code}" row="12" col="26" '
            f'movecursor="true" xlatehostkeys="true" encrypted="false"/>'
            f'<input value="{date_str}" row="13" col="26" '
            f'movecursor="true" xlatehostkeys="true" encrypted="false"/>'
            f'<input value="{time_str}" row="13" col="38" '
            f'movecursor="true" xlatehostkeys="true" encrypted="false"/>'
            f'<input value="[enter]" row="0" col="0" '
            f'movecursor="true" xlatehostkeys="true" encrypted="false"/>'
            f"</actions>"
            f"{detail_next}"
            f"</screen>"
        )

        if idx == total - 1:
            fragments.append(
                f'<screen name="S{step_num}_DONE" entryscreen="false" '
                f'exitscreen="true" transient="false">'
                f"<description>"
                f'<oia status="NOTINHIBITED" optional="false" invertmatch="false"/>'
                f"</description>"
                f"<actions></actions>"
                f'<nextscreens timeout="0"></nextscreens>'
                f"</screen>"
            )

    return "".join(fragments)


def build_default_registry() -> MacroTaskRegistry:
    """Create the default plugin registry of enterprise billing/provisioning macro tasks."""
    registry = MacroTaskRegistry()

    @registry.register(
        name="close_service_ticket",
        description="Close completed billing service tickets in the 5250 detail screen.",
        requires_orders=True,
        initial_navigation=("1[enter]",),
    )
    def _close_ticket(orders: list[str], ts: datetime | None = None) -> str:
        return _build_order_sequence_screens(
            orders,
            action_label="BILLING ADJUSTMENT",
            resolution_code="RES_OK",
            closing_note="SERVICE CONFIRMED AND SYNCHRONIZED",
            timestamp=ts,
        )

    @registry.register(
        name="cancel_work_order",
        description="Cancel aged or duplicate work orders with deterministic F3/F12 guards.",
        requires_orders=True,
        initial_navigation=("1[enter]",),
    )
    def _cancel_order(orders: list[str], ts: datetime | None = None) -> str:
        return _build_order_sequence_screens(
            orders,
            action_label="BILLING ADJUSTMENT",
            resolution_code="RES_CANCEL",
            closing_note="ORDER CANCELLED BY CONTROL PLANE POLICY",
            timestamp=ts,
        )

    @registry.register(
        name="apply_billing_adjustment",
        description="Apply standardized billing credit/sync adjustment code across orders.",
        requires_orders=True,
        initial_navigation=("1[enter]",),
    )
    def _billing_adj(orders: list[str], ts: datetime | None = None) -> str:
        return _build_order_sequence_screens(
            orders,
            action_label="BILLING ADJUSTMENT",
            resolution_code="ADJ_SYNC",
            closing_note="AUTOMATED LEDGER RECONCILIATION COMPLETE",
            timestamp=ts,
        )

    @registry.register(
        name="verify_session_health",
        description="Health-check macro that validates Main Menu readiness without order input.",
        requires_orders=False,
        initial_navigation=(),
    )
    def _health_check(_orders: list[str], _ts: datetime | None = None) -> str:
        return (
            '<screen name="HEALTH_CHECK" entryscreen="true" exitscreen="true" transient="false">'
            "<description>"
            '<oia status="NOTINHIBITED" optional="false" invertmatch="false"/>'
            '<string value="MAIN MENU" optional="false" invertmatch="false"/>'
            "</description>"
            "<actions>"
            '<input value="[pf2]" row="0" col="0" '
            'movecursor="true" xlatehostkeys="true" encrypted="false"/>'
            "</actions>"
            '<nextscreens timeout="0"></nextscreens>'
            "</screen>"
        )

    return registry


class XmlMacroCompiler:
    """Compiles registered macro tasks into validated 5250 HAScript XML documents."""

    def __init__(self, registry: MacroTaskRegistry | None = None) -> None:
        self.registry = registry or build_default_registry()

    def compile(
        self,
        task_name: str,
        orders: Sequence[str] = (),
        *,
        timestamp: datetime | None = None,
    ) -> str:
        """Compile a task into an XML HAScript document and validate XML well-formedness."""
        spec = self.registry.get_task(task_name)
        if spec is None:
            raise KeyError(f"Unknown macro task '{task_name}'.")

        cleaned_orders = [
            sanitize_ebcdic_ascii(str(item))
            for item in orders
            if sanitize_ebcdic_ascii(str(item))
        ]
        if spec.requires_orders and not cleaned_orders:
            raise ValueError(f"Macro task '{task_name}' requires at least one non-empty order ID.")

        body_xml = spec.builder(cleaned_orders, timestamp)
        safe_name = escape_xml_attr(sanitize_ebcdic_ascii(task_name))
        safe_desc = escape_xml_attr(sanitize_ebcdic_ascii(spec.description))
        document = (
            f'<HAScript name="{safe_name}" description="{safe_desc}" '
            f'timeout="60000" pausetime="300" promptall="true" blockinput="false">'
            f"{body_xml}"
            f"</HAScript>"
        )
        # Validate well-formedness before returning
        ET.fromstring(document)
        return document
