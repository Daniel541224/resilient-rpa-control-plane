"""Regex-based DLP log sanitization filter to mask secrets, tokens, and PII."""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class RedactionRule:
    """Single regex pattern and replacement token for log sanitization."""

    name: str
    pattern: re.Pattern[str]
    replacement: str


DEFAULT_REDACTION_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        name="bot_api_token",
        pattern=re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,50}\b"),
        replacement="[REDACTED_BOT_TOKEN]",
    ),
    RedactionRule(
        name="bearer_token",
        pattern=re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
        replacement="Bearer [REDACTED_BEARER_TOKEN]",
    ),
    RedactionRule(
        name="jwt_token",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"),
        replacement="[REDACTED_JWT]",
    ),
    RedactionRule(
        name="api_key_prefix",
        pattern=re.compile(r"\b(?:sk|pk|rk|ghp|glpat)[-_][A-Za-z0-9_-]{12,}\b"),
        replacement="[REDACTED_API_KEY]",
    ),
    RedactionRule(
        name="uri_credentials",
        pattern=re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^:/\s]+):([^@\s]+)@"),
        replacement=r"\1\2:[REDACTED_PASSWORD]@",
    ),
    RedactionRule(
        name="kv_secret",
        pattern=re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|token)"
            r"(\s*[=:]\s*)([^\s,;\"'&]+)"
        ),
        replacement=r"\1\2[REDACTED_SECRET]",
    ),
    RedactionRule(
        name="email_address",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        replacement="[REDACTED_EMAIL]",
    ),
)

DEFAULT_SECRET_ENV_KEYS: tuple[str, ...] = (
    "RPA_TERMINAL_PASSWORD",
    "RPA_IMAP_PASSWORD",
    "RPA_DB_PASSWORD",
    "RPA_WEBHOOK_SECRET",
    "DB_PASSWORD",
    "IMAP_PASSWORD",
)


@dataclass
class LogSanitizer:
    """Sanitizes strings and log payloads against DLP patterns and explicit secrets."""

    rules: tuple[RedactionRule, ...] = DEFAULT_REDACTION_RULES
    explicit_secrets: list[tuple[str, str]] = field(default_factory=list)

    def register_secret(self, value: str | None, label: str = "SECRET") -> None:
        """Register a runtime secret literal so exact occurrences are masked."""
        if not value:
            return
        cleaned = str(value).strip()
        if len(cleaned) < 4:
            return
        tag = f"[REDACTED_{label.upper()}]"
        entry = (cleaned, tag)
        if entry not in self.explicit_secrets:
            self.explicit_secrets.append(entry)
            self.explicit_secrets.sort(key=lambda item: len(item[0]), reverse=True)

    def register_env_secrets(self, env_keys: Iterable[str] = DEFAULT_SECRET_ENV_KEYS) -> None:
        """Load non-empty secret values from environment variables for exact masking."""
        for key in env_keys:
            val = os.getenv(key)
            if val:
                self.register_secret(val, label=key)

    def sanitize(self, text: object) -> str:
        """Return a sanitized string representation with all sensitive patterns masked."""
        if text is None:
            return ""
        result = str(text)
        for secret_val, replacement in self.explicit_secrets:
            if secret_val in result:
                result = result.replace(secret_val, replacement)
        for rule in self.rules:
            result = rule.pattern.sub(rule.replacement, result)
        return result


_DEFAULT_SANITIZER = LogSanitizer()
_DEFAULT_SANITIZER.register_env_secrets()


def sanitize_text(text: object, sanitizer: LogSanitizer | None = None) -> str:
    """Convenience function to mask secrets, tokens, and emails in arbitrary text."""
    active = sanitizer or _DEFAULT_SANITIZER
    return active.sanitize(text)


class DlpLogFilter(logging.Filter):
    """Logging filter that scrubs sensitive patterns before records leave the process."""

    def __init__(self, sanitizer: LogSanitizer | None = None) -> None:
        super().__init__()
        self.sanitizer = sanitizer or _DEFAULT_SANITIZER

    def filter(self, record: logging.LogRecord) -> bool:
        """Sanitize record message and formatting arguments in place."""
        if record.args:
            try:
                formatted = record.getMessage()
                record.msg = self.sanitizer.sanitize(formatted)
                record.args = ()
            except Exception:
                record.msg = self.sanitizer.sanitize(record.msg)
                record.args = ()
        else:
            record.msg = self.sanitizer.sanitize(record.msg)
        return True


def install_dlp_filter(
    target_logger: logging.Logger | None = None,
    sanitizer: LogSanitizer | None = None,
) -> DlpLogFilter:
    """Attach a DlpLogFilter idempotently to a logger (defaults to root logger)."""
    log = target_logger if target_logger is not None else logging.getLogger()
    for existing in log.filters:
        if isinstance(existing, DlpLogFilter):
            return existing
    dlp_filter = DlpLogFilter(sanitizer=sanitizer)
    log.addFilter(dlp_filter)
    return dlp_filter
