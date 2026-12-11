"""Direct IMAPS 2FA OTP reader over imaplib.IMAP4_SSL with UID cursors and offline mock."""

from __future__ import annotations

import contextlib
import email
import html
import imaplib
import logging
import re
import socket
import ssl
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.header import decode_header
from email.message import EmailMessage, Message
from email.utils import format_datetime, parsedate_to_datetime
from typing import Any, Protocol

logger = logging.getLogger(__name__)

DEFAULT_SOCKET_TIMEOUT = 15.0


class ImapClientProtocol(Protocol):
    """Minimal IMAPS client protocol compatible with imaplib.IMAP4_SSL."""

    def login(self, user: str, password: str) -> tuple[str, list[Any]]: ...

    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> tuple[str, list[Any]]: ...

    def uid(self, command: str, *args: str) -> tuple[str, list[Any]]: ...

    def logout(self) -> tuple[str, list[Any]]: ...


@dataclass(frozen=True, slots=True)
class ImapOtpConfig:
    """Configuration for IMAPS OTP retrieval."""

    host: str
    port: int = 993
    username: str = ""
    password: str = ""
    sender_filter: str = "noreply@example.com"
    subject_keyword: str = "verification pin"
    timeout_seconds: float = 10.0
    poll_interval_seconds: float = 0.5
    socket_timeout_seconds: float = DEFAULT_SOCKET_TIMEOUT
    verify_tls: bool = True


def build_imap_ssl_context(*, verify_tls: bool = True) -> ssl.SSLContext:
    """Build an SSLContext for IMAPS connections."""
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def safe_logout(client: Any) -> None:
    """Close an IMAPS session gracefully without propagating errors."""
    if client is None:
        return
    try:
        client.logout()
    except Exception:
        shutdown_fn = getattr(client, "shutdown", None)
        if callable(shutdown_fn):
            with contextlib.suppress(Exception):
                shutdown_fn()


def decode_mime_header(value: object) -> str:
    """Decode RFC 2047 MIME headers into clean UTF-8 strings."""
    if not value:
        return ""
    raw = str(value)
    fragments: list[str] = []
    for chunk, charset in decode_header(raw):
        if isinstance(chunk, bytes):
            encoding = charset or "utf-8"
            try:
                fragments.append(chunk.decode(encoding, errors="replace"))
            except LookupError:
                fragments.append(chunk.decode("utf-8", errors="replace"))
        else:
            fragments.append(str(chunk))
    return "".join(fragments).strip()


def normalize_ascii_lower(text: str) -> str:
    """Strip diacritics using NFKD normalization and return lowercase ASCII."""
    if not text:
        return ""
    normalized = unicodedata.normalize("NFKD", str(text))
    return normalized.encode("ascii", "ignore").decode("ascii").lower()


def clean_html_body(html_text: str) -> str:
    """Strip style/script blocks, HTML tags, entities, and CSS hex color codes."""
    if not html_text:
        return ""
    cleaned = re.sub(r"(?is)<(style|script|noscript)\b[^>]*>.*?</\1>", " ", html_text)
    cleaned = re.sub(r"(?s)<!--.*?-->", " ", cleaned)
    cleaned = re.sub(r"(?s)<[^>]+>", " ", cleaned)
    cleaned = html.unescape(cleaned)
    cleaned = re.sub(r"#[0-9a-fA-F]{3,8}", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def extract_otp_from_text(text: str) -> str | None:
    """Extract a 6-digit OTP (prioritized) or 4-to-8-digit fallback from clean text."""
    if not text:
        return None
    sanitized = re.sub(r"#[0-9a-fA-F]{3,8}", " ", str(text))
    match_6 = re.search(r"\b(\d{6})\b", sanitized)
    if match_6:
        return match_6.group(1)
    match_fallback = re.search(r"\b(\d{4,8})\b", sanitized)
    if match_fallback:
        return match_fallback.group(1)
    return None


def _decode_part_payload(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    if not isinstance(payload, (bytes, bytearray)):
        return str(payload)
    charset = part.get_content_charset() or "utf-8"
    for encoding in (charset, "utf-8", "latin-1"):
        try:
            return bytes(payload).decode(encoding, errors="replace")
        except LookupError:
            continue
    return bytes(payload).decode("utf-8", errors="replace")


def extract_otp_from_email_message(msg: Message | None) -> str | None:
    """Extract OTP from an email.message.Message, preferring text/plain over text/html."""
    if msg is None:
        return None

    plain_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = str(part.get("Content-Disposition", "") or "").lower()
            if "attachment" in disposition:
                continue
            content_type = (part.get_content_type() or "").lower()
            if content_type == "text/plain":
                plain_parts.append(_decode_part_payload(part))
            elif content_type == "text/html":
                html_parts.append(_decode_part_payload(part))
    else:
        content_type = (msg.get_content_type() or "").lower()
        body = _decode_part_payload(msg)
        if content_type == "text/html":
            html_parts.append(body)
        else:
            plain_parts.append(body)

    for plain_text in plain_parts:
        otp = extract_otp_from_text(plain_text)
        if otp:
            return otp

    for html_text in html_parts:
        otp = extract_otp_from_text(clean_html_body(html_text))
        if otp:
            return otp

    return None


def parse_message_timestamp(msg: Message | None) -> float | None:
    """Parse RFC 2822 Date header to UTC epoch timestamp."""
    if msg is None:
        return None
    date_hdr = msg.get("Date")
    if not date_hdr:
        return None
    try:
        dt = parsedate_to_datetime(str(date_hdr))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except Exception:
        return None


def _parse_uid_list(search_data: list[Any]) -> list[int]:
    if not search_data:
        return []
    first = search_data[0]
    if not first:
        return []
    text = first.decode("ascii", errors="ignore") if isinstance(first, bytes) else str(first)
    uids = [int(token) for token in text.strip().split() if token.isdigit()]
    uids.sort()
    return uids


def _default_cooperative_sleep(
    seconds: float,
    stop_check: Callable[[], bool] | None = None,
) -> bool:
    deadline = time.monotonic() + max(0.0, float(seconds))
    while time.monotonic() < deadline:
        if stop_check and stop_check():
            return False
        time.sleep(min(0.1, max(0.005, deadline - time.monotonic())))
    return not (stop_check and stop_check())


class ImapOtpReader:
    """IMAPS 2FA OTP extractor with UID cursor tracking and bounded cooperative polling."""

    def __init__(
        self,
        config: ImapOtpConfig,
        *,
        client_factory: Callable[[ImapOtpConfig], ImapClientProtocol] | None = None,
    ) -> None:
        self.config = config
        self._client_factory = client_factory

    def _connect(self) -> ImapClientProtocol:
        if self._client_factory is not None:
            client = self._client_factory(self.config)
        else:
            if not self.config.host or not self.config.username or not self.config.password:
                raise ValueError("IMAPS host, username, and password are required.")
            ssl_ctx = build_imap_ssl_context(verify_tls=self.config.verify_tls)
            prev_timeout = socket.getdefaulttimeout()
            try:
                socket.setdefaulttimeout(self.config.socket_timeout_seconds)
                client = imaplib.IMAP4_SSL(
                    self.config.host,
                    int(self.config.port),
                    ssl_context=ssl_ctx,
                )
            finally:
                socket.setdefaulttimeout(prev_timeout)

        try:
            status_login, _ = client.login(self.config.username, self.config.password)
            if status_login != "OK":
                raise imaplib.IMAP4.error(f"IMAPS login failed with status: {status_login}")
            status_sel, _ = client.select("INBOX", readonly=True)
            if status_sel != "OK":
                raise RuntimeError(f"Failed to select INBOX (status={status_sel})")
            return client
        except Exception:
            safe_logout(client)
            raise

    def _is_target_message(self, msg: Message | None) -> bool:
        if msg is None:
            return False
        from_hdr = decode_mime_header(msg.get("From", "")).lower()
        if self.config.sender_filter.lower() not in from_hdr:
            return False
        subject_norm = normalize_ascii_lower(decode_mime_header(msg.get("Subject", "")))
        keyword_norm = normalize_ascii_lower(self.config.subject_keyword)
        return keyword_norm in subject_norm

    @staticmethod
    def _fetch_message(client: ImapClientProtocol, uid: int) -> Message | None:
        status, msg_data = client.uid("FETCH", str(uid), "(RFC822)")
        if status != "OK" or not msg_data:
            return None
        for item in msg_data:
            if (
                isinstance(item, tuple)
                and len(item) >= 2
                and isinstance(item[1], (bytes, bytearray))
            ):
                return email.message_from_bytes(bytes(item[1]))
        return None

    def get_latest_uid(self) -> int:
        """Capture the highest existing UID matching sender_filter before requesting an OTP."""
        for attempt in range(2):
            client: ImapClientProtocol | None = None
            try:
                client = self._connect()
                status, data = client.uid("SEARCH", f'(FROM "{self.config.sender_filter}")')
                if status != "OK":
                    raise RuntimeError(f"IMAPS UID SEARCH failed with status: {status}")
                uids = _parse_uid_list(data)
                return max(uids) if uids else 0
            except imaplib.IMAP4.abort:
                if attempt >= 1:
                    raise
            finally:
                safe_logout(client)
        return 0

    def poll_for_otp(
        self,
        *,
        previous_uid: int | None,
        sent_timestamp: float,
        stop_check: Callable[[], bool] | None = None,
        sleep_fn: Callable[[float], bool] | None = None,
    ) -> str | None:
        """Poll IMAPS INBOX for an OTP message newer than previous_uid or sent_timestamp."""
        if stop_check and stop_check():
            return None

        wait_fn = (
            sleep_fn
            if sleep_fn is not None
            else (lambda sec: _default_cooperative_sleep(sec, stop_check))
        )
        poll_interval = max(0.01, float(self.config.poll_interval_seconds))
        deadline = time.monotonic() + max(0.1, float(self.config.timeout_seconds))

        client = self._connect()
        checked_uids: set[int] = set()
        consecutive_errors = 0

        try:
            while True:
                if stop_check and stop_check():
                    return None

                try:
                    client.select("INBOX", readonly=True)
                    status, search_data = client.uid(
                        "SEARCH", f'(FROM "{self.config.sender_filter}")'
                    )
                    if status != "OK":
                        raise RuntimeError(f"IMAPS UID SEARCH failed with status: {status}")

                    consecutive_errors = 0
                    uids = _parse_uid_list(search_data)
                    candidates = (
                        [uid for uid in uids if uid > previous_uid]
                        if previous_uid is not None
                        else uids[-10:]
                    )

                    for uid in reversed(candidates):
                        if stop_check and stop_check():
                            return None
                        if uid in checked_uids:
                            continue
                        checked_uids.add(uid)

                        msg = self._fetch_message(client, uid)
                        if not self._is_target_message(msg):
                            continue

                        if previous_uid is None:
                            msg_ts = parse_message_timestamp(msg)
                            if msg_ts is None or msg_ts < (sent_timestamp - 15.0):
                                continue

                        otp = extract_otp_from_email_message(msg)
                        if otp:
                            logger.info("Extracted 2FA OTP successfully via IMAPS UID=%d.", uid)
                            return otp
                except (imaplib.IMAP4.abort, imaplib.IMAP4.error, OSError, RuntimeError) as exc:
                    consecutive_errors += 1
                    logger.warning(
                        "Transient IMAPS error (%s), reconnect %d/3.",
                        type(exc).__name__,
                        consecutive_errors,
                    )
                    safe_logout(client)
                    if consecutive_errors >= 3:
                        raise
                    client = self._connect()

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break

                if not wait_fn(min(poll_interval, remaining)):
                    return None

            logger.warning(
                "Timed out after %.1fs waiting for IMAPS 2FA OTP.",
                self.config.timeout_seconds,
            )
            return None
        finally:
            safe_logout(client)


@dataclass(slots=True)
class MockEmailMessage:
    """In-memory synthetic email message for offline IMAPS testing."""

    uid: int
    sender: str
    subject: str
    plain_body: str = ""
    html_body: str = ""
    timestamp: float = field(default_factory=lambda: datetime.now(UTC).timestamp())
    deliver_after_polls: int = 0

    def to_rfc822_bytes(self) -> bytes:
        """Serialize this fixture into an RFC 822 byte payload."""
        msg = EmailMessage()
        msg["From"] = self.sender
        msg["To"] = "otp-inbox@example.com"
        msg["Subject"] = self.subject
        msg["Date"] = format_datetime(datetime.fromtimestamp(self.timestamp, tz=UTC))
        if self.plain_body and self.html_body:
            msg.set_content(self.plain_body)
            msg.add_alternative(self.html_body, subtype="html")
        elif self.html_body:
            msg.add_alternative(self.html_body, subtype="html")
        else:
            msg.set_content(self.plain_body)
        return msg.as_bytes()


@dataclass
class MockImapOtpProvider:
    """Offline IMAPS server double implementing ImapClientProtocol."""

    valid_username: str = "otp-inbox@example.com"
    valid_password: str = "mock-imap-pass"
    messages: list[MockEmailMessage] = field(default_factory=list)
    inject_abort_polls: int = 0
    _authenticated: bool = False
    _selected_mailbox: str | None = None
    _poll_count: int = 0

    def create_client(self, _config: ImapOtpConfig) -> MockImapOtpProvider:
        """Factory method returning this provider as an ImapClientProtocol instance."""
        return self

    def add_message(self, message: MockEmailMessage) -> None:
        """Append a synthetic email fixture to the mock INBOX."""
        self.messages.append(message)

    def login(self, user: str, password: str) -> tuple[str, list[Any]]:
        """Validate credentials and open authenticated session."""
        if user != self.valid_username or password != self.valid_password:
            raise imaplib.IMAP4.error("Authentication failed")
        self._authenticated = True
        return ("OK", [b"Logged in"])

    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> tuple[str, list[Any]]:
        """Select a mailbox."""
        if not self._authenticated:
            raise imaplib.IMAP4.error("Not authenticated")
        self._selected_mailbox = mailbox
        return ("OK", [b"1"])

    def uid(self, command: str, *args: str) -> tuple[str, list[Any]]:
        """Simulate UID SEARCH and UID FETCH operations."""
        if not self._authenticated or self._selected_mailbox is None:
            raise imaplib.IMAP4.error("Mailbox not selected")

        cmd = command.upper()
        if cmd == "SEARCH":
            self._poll_count += 1
            if self.inject_abort_polls > 0:
                self.inject_abort_polls -= 1
                raise imaplib.IMAP4.abort("Simulated transient IMAPS socket abort")

            criteria = " ".join(str(a) for a in args if a)
            sender_match = re.search(r'FROM\s+"([^"]+)"', criteria, flags=re.IGNORECASE)
            sender_sub = sender_match.group(1).lower() if sender_match else ""

            matching_uids = [
                str(msg.uid)
                for msg in sorted(self.messages, key=lambda m: m.uid)
                if self._poll_count >= msg.deliver_after_polls
                and (not sender_sub or sender_sub in msg.sender.lower())
            ]
            payload = " ".join(matching_uids).encode("ascii")
            return ("OK", [payload])

        if cmd == "FETCH":
            uid_num = int(str(args[0]))
            for msg in self.messages:
                if msg.uid == uid_num:
                    return ("OK", [(b"1 (RFC822)", msg.to_rfc822_bytes())])
            return ("OK", [])

        raise imaplib.IMAP4.error(f"Unsupported UID command: {command}")

    def logout(self) -> tuple[str, list[Any]]:
        """Log out of the mock IMAPS session."""
        self._authenticated = False
        self._selected_mailbox = None
        return ("BYE", [b"Logged out"])
