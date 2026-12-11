"""IMAPS 2FA OTP extractor and offline mock IMAP provider."""

from rpa_control_plane.auth.imap_otp_reader import (
    ImapClientProtocol,
    ImapOtpConfig,
    ImapOtpReader,
    MockEmailMessage,
    MockImapOtpProvider,
    clean_html_body,
    extract_otp_from_email_message,
    extract_otp_from_text,
)

__all__ = [
    "ImapClientProtocol",
    "ImapOtpConfig",
    "ImapOtpReader",
    "MockEmailMessage",
    "MockImapOtpProvider",
    "clean_html_body",
    "extract_otp_from_email_message",
    "extract_otp_from_text",
]
