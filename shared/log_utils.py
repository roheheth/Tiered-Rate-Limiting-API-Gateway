"""Shared structured single-line JSON logging, secret redaction, and safe sanitization helpers."""

from __future__ import annotations

import datetime
import json
import logging
import os
import re
import traceback
from typing import Any

LOG_MAX_FIELD_LEN = int(os.getenv("LOG_MAX_FIELD_LEN", "256"))
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")

_SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(authorization|cookie|set-cookie)\s*[:=]\s*[^\s,;\"']+"), r"\1=[REDACTED]"),
    (
        re.compile(
            r'(?i)("(?:password|refresh_token|access_token|token|secret)"\s*:\s*")([^"]+)(")'
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(r"(?i)\b(password|refresh_token|access_token|secret)=([^\s&;,]+)"),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"([a-zA-Z0-9+.-]+://[^:\s/@]*:)[^@\s/]+(@)"), r"\1[REDACTED]\2"),
]

_SECRET_ENV_NAMES = (
    "JWT_SECRET",
    "INTERNAL_AUTH_SECRET",
    "PASSWORD_PEPPER",
    "REDIS_PASSWORD",
    "MONGO_INITDB_ROOT_PASSWORD",
    "MONGO_APP_PASSWORD",
)


def _active_secret_needles() -> list[str]:
    needles: list[str] = []
    for name in _SECRET_ENV_NAMES:
        val = os.getenv(name, "").strip()
        if len(val) >= 6:
            needles.append(val)
    return needles


def redact_sensitive_text(text: str) -> str:
    """Scrub credentials, Bearer/Basic tokens, cookies, URIs with passwords, and env secrets."""
    out = text
    for pat, repl in _SENSITIVE_PATTERNS:
        out = pat.sub(repl, out)
    for needle in _active_secret_needles():
        if needle in out:
            out = out.replace(needle, "[REDACTED]")
    return out


def sanitize_for_log(value: Any, max_len: int | None = None) -> str:
    """Escape control chars and ANSI sequences to prevent log injection, and cap length."""
    if value is None:
        return ""
    limit = LOG_MAX_FIELD_LEN if max_len is None else max_len
    text = redact_sensitive_text(_ANSI_RE.sub("", str(value)))

    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or (0x7F <= code <= 0x9F):
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)

    cleaned = "".join(out)
    if limit > 0 and len(cleaned) > limit:
        return cleaned[:limit] + "..."
    return cleaned


def is_valid_request_id(value: str | None) -> bool:
    return bool(value and _REQUEST_ID_RE.match(value))


class SecretRedactionFilter(logging.Filter):
    """Defense-in-depth logging filter scrubbing known secret substrings from messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = redact_sensitive_text(record.getMessage())
            record.msg = rendered
            record.args = ()
        except (TypeError, ValueError):
            record.msg = redact_sensitive_text(str(record.msg))
            record.args = ()
        return True


class JsonLogFormatter(logging.Formatter):
    """Single-line JSON log formatter so all structured fields and exceptions stay single-line."""

    def __init__(self, service_name: str = "service") -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        dt = datetime.datetime.fromtimestamp(record.created, datetime.UTC)
        payload: dict[str, Any] = {
            "timestamp": dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "service": self.service_name,
            "message": sanitize_for_log(record.getMessage(), max_len=1024),
        }
        if record.exc_info and record.exc_info[0] is not None:
            exc_text = "".join(traceback.format_exception(*record.exc_info))
            payload["exception"] = sanitize_for_log(exc_text, max_len=2048)

        extra = getattr(record, "extra_fields", None)
        if isinstance(extra, dict):
            for k, v in extra.items():
                if isinstance(v, (int, float, bool)) or v is None:
                    payload[k] = v
                else:
                    payload[k] = sanitize_for_log(v)
        return json.dumps(payload, ensure_ascii=True)


def configure_logging(service_name: str, *, enable_file_logs: bool = False) -> logging.Logger:
    """
    Configure application logger plus uvicorn loggers to emit one JSON object per line.
    Disables plain-text uvicorn.access so gateway logs are never duplicated.
    """
    from logging.handlers import RotatingFileHandler

    formatter = JsonLogFormatter(service_name=service_name)
    redactor = SecretRedactionFilter()

    app_logger = logging.getLogger(service_name)
    app_logger.setLevel(logging.INFO)
    app_logger.propagate = False
    for old_h in list(app_logger.handlers):
        app_logger.removeHandler(old_h)
        old_h.close()

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    stream_handler.setLevel(logging.INFO)
    stream_handler.addFilter(redactor)
    app_logger.addHandler(stream_handler)

    if enable_file_logs:
        try:
            os.makedirs("logs", exist_ok=True)
            for filename, lvl in (
                ("logs/combined.log", logging.INFO),
                ("logs/error.log", logging.ERROR),
            ):
                fh = RotatingFileHandler(
                    filename, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
                )
                fh.setFormatter(formatter)
                fh.setLevel(lvl)
                fh.addFilter(redactor)
                app_logger.addHandler(fh)
        except OSError:
            pass

    for uv_name in ("uvicorn", "uvicorn.error"):
        uv_log = logging.getLogger(uv_name)
        for old_h in list(uv_log.handlers):
            uv_log.removeHandler(old_h)
            old_h.close()
        uv_log.propagate = False
        uv_log.setLevel(logging.INFO)
        uv_handler = logging.StreamHandler()
        uv_handler.setFormatter(formatter)
        uv_handler.addFilter(redactor)
        uv_log.addHandler(uv_handler)

    uv_access = logging.getLogger("uvicorn.access")
    uv_access.handlers.clear()
    uv_access.propagate = False
    uv_access.disabled = True

    return app_logger
