"""Tests for DLP regex log sanitizer and logging filter."""

from __future__ import annotations

import io
import logging

from rpa_control_plane.safety.log_sanitizer import (
    DlpLogFilter,
    LogSanitizer,
    sanitize_text,
)


def test_sanitizer_masks_tokens_emails_uris_and_kv_secrets() -> None:
    sanitizer = LogSanitizer()
    synthetic_password = "SuperSecret" + "Mainframe99!"
    synthetic_bot_token = "123456789" + ":" + ("AAbbCCddEEff" * 3)
    synthetic_jwt = ".".join(["eyJhbGciOiJIUzI1NiJ9", "payload", "sig"])
    sanitizer.register_secret(synthetic_password, "TERMINAL_PASSWORD")

    raw = (
        f"Connecting with token=abc123xyz999, Bearer {synthetic_jwt}, "
        f"bot={synthetic_bot_token}, "
        "user=operator.ops@example.com, "
        "mysql://svc_rpa:MyPass42!@127.0.0.1:3306/queue, "
        f"pass={synthetic_password}"
    )
    cleaned = sanitize_text(raw, sanitizer)

    assert "abc123xyz999" not in cleaned
    assert synthetic_jwt not in cleaned
    assert synthetic_bot_token not in cleaned
    assert "operator.ops@example.com" not in cleaned
    assert "MyPass42!" not in cleaned
    assert synthetic_password not in cleaned
    assert "[REDACTED_BOT_TOKEN]" in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_TERMINAL_PASSWORD]" in cleaned


def test_dlp_log_filter_scrubs_formatted_logger_records() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    test_logger = logging.getLogger("test.dlp.filter")
    test_logger.handlers.clear()
    test_logger.propagate = False
    test_logger.setLevel(logging.INFO)
    test_logger.addHandler(handler)
    test_logger.addFilter(DlpLogFilter())

    synthetic_api_key = "sk-" + "1234567890abcdef" + "1234"
    test_logger.info(
        "Auth failed for %s with api_key=%s",
        "alice@example.org",
        synthetic_api_key,
    )

    output = stream.getvalue()
    assert "alice@example.org" not in output
    assert synthetic_api_key not in output
    assert "[REDACTED_EMAIL]" in output
    assert "[REDACTED_SECRET]" in output
