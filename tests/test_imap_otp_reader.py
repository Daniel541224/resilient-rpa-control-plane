"""Tests for direct IMAPS OTP extraction with UID cursor and offline MockImapOtpProvider."""

from __future__ import annotations

import time

from rpa_control_plane.auth.imap_otp_reader import (
    ImapOtpConfig,
    ImapOtpReader,
    MockEmailMessage,
    MockImapOtpProvider,
    clean_html_body,
    extract_otp_from_text,
)


def test_html_cleaner_ignores_css_hex_colors_and_extracts_6_digit_otp() -> None:
    raw_html = (
        "<html><head><style>.code{color:#666666;border:#123456}</style></head>"
        "<body><p style='color:#999999'>Your verification code is <b>593827</b>.</p></body></html>"
    )
    cleaned = clean_html_body(raw_html)
    assert "#666666" not in cleaned
    assert "#123456" not in cleaned
    assert extract_otp_from_text(cleaned) == "593827"


def test_imap_otp_reader_uid_cursor_delayed_delivery_and_abort_recovery() -> None:
    provider = MockImapOtpProvider(
        valid_username="otp-inbox@example.com",
        valid_password="mock-imap-pass",
        messages=[
            # Old message already in mailbox before cursor snapshot
            MockEmailMessage(
                uid=40,
                sender="noreply@example.com",
                subject="Verification PIN",
                plain_body="Expired OTP 111222",
            ),
            # Unrelated sender/subject decoy
            MockEmailMessage(
                uid=41,
                sender="marketing@example.com",
                subject="Weekly Newsletter",
                plain_body="Promo code 999888",
            ),
            # Target OTP arriving on poll #3 with diacritics in subject
            MockEmailMessage(
                uid=42,
                sender="Security <noreply@example.com>",
                subject="Naïve Café Verification PIN",
                html_body="<span style='color:#666666'>PIN: <strong>648201</strong></span>",
                deliver_after_polls=3,
            ),
        ],
    )

    cfg = ImapOtpConfig(
        host="127.0.0.1",
        port=993,
        username="otp-inbox@example.com",
        password="mock-imap-pass",
        sender_filter="noreply@example.com",
        subject_keyword="naive cafe verification pin",
        timeout_seconds=2.0,
        poll_interval_seconds=0.01,
    )
    reader = ImapOtpReader(cfg, client_factory=provider.create_client)

    prev_uid = reader.get_latest_uid()
    assert prev_uid == 40

    provider.inject_abort_polls = 1
    otp = reader.poll_for_otp(
        previous_uid=prev_uid,
        sent_timestamp=time.time(),
        sleep_fn=lambda _s: True,
    )
    assert otp == "648201"


def test_imap_otp_reader_respects_cooperative_stop_and_timeout() -> None:
    provider = MockImapOtpProvider(messages=[])
    cfg = ImapOtpConfig(
        host="127.0.0.1",
        username="otp-inbox@example.com",
        password="mock-imap-pass",
        timeout_seconds=0.15,
        poll_interval_seconds=0.02,
    )
    reader = ImapOtpReader(cfg, client_factory=provider.create_client)

    cancelled = reader.poll_for_otp(
        previous_uid=0,
        sent_timestamp=time.time(),
        stop_check=lambda: True,
    )
    assert cancelled is None

    timed_out = reader.poll_for_otp(
        previous_uid=0,
        sent_timestamp=time.time(),
    )
    assert timed_out is None
