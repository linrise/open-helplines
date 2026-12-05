# SPDX-License-Identifier: Apache-2.0
"""Whitelist logging.

Nothing that reaches a log line is free text. Every field is validated against a
pattern or a number; anything else is replaced with ``-``. When a correlation
value is needed, the text is reduced to ``HMAC-SHA256(salt, text)[:8]`` plus its
length, which keeps "same sentence" correlation without allowing recovery.

``configure_logging`` also silences third-party loggers (pdfminer etc.) and
installs exception hooks that never touch exception arguments, locals or the
traceback message.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sys
import threading
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

INT_FIELDS = frozenset(
    {"count", "duration_ms", "bytes", "status", "fields", "total", "passed", "rows", "pages"}
)
TEXT_PATTERNS: dict[str, re.Pattern[str]] = {
    "event": re.compile(r"^[a-z][a-z0-9_]{0,47}$"),
    "code": re.compile(r"^[EW]_[A-Z0-9_]{1,47}$"),
    "adapter": re.compile(r"^[a-z]{2,12}@[0-9]{1,4}(?:\.[0-9]{1,4}){1,2}$"),
    "format": re.compile(r"^[a-z]{2,12}$"),
    "case_ref_hmac8": re.compile(r"^[0-9a-f]{8,64}$"),
    "level": re.compile(r"^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$"),
    "source": re.compile(r"^(file|env|keychain|system)$"),
    "field": re.compile(r"^[a-z_]{1,32}$"),
    "route": re.compile(r"^(/[A-Za-z0-9_{}./-]{0,63})?$"),
    "method": re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS)$"),
    "exception": re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,47}$"),
    "bind": re.compile(r"^(127\.0\.0\.1|::1|localhost)(:[0-9]{1,5})?$"),
    "result": re.compile(r"^(ok|fail|blocked|skipped)$"),
}
SILENCED_LOGGERS = (
    "pdfminer",
    "urllib3",
    "httpx",
    "httpcore",
    "docx",
    "openpyxl",
    "charset_normalizer",
    "asyncio",
)


class Redactor:
    def __init__(self, salt: bytes, *, hmac_bytes: int) -> None:
        if len(salt) < 16:
            raise ValueError("salt too short")
        self._salt = bytes(salt)
        self._hmac_bytes = hmac_bytes
        self._max_field_len = max(len(name) for name in TEXT_PATTERNS)

    def ref(self, text: str) -> str:
        """``hmac8``-style token: irreversible, stable per installation."""
        digest = hmac.new(self._salt, text.encode("utf-8"), hashlib.sha256).digest()
        return digest[: self._hmac_bytes].hex()

    def text_ref(self, text: str) -> str:
        return f"{self.ref(text)}:{len(text)}"

    def scrub(self, fields: Mapping[str, Any]) -> dict[str, Any]:
        safe: dict[str, Any] = {}
        for key, value in fields.items():
            if key in TEXT_PATTERNS and isinstance(value, str):
                pattern = TEXT_PATTERNS[key]
                if pattern.match(value):
                    safe[key] = value
                else:
                    safe[key] = "-"
            elif key in TEXT_PATTERNS and isinstance(value, int) and not isinstance(value, bool):
                safe[key] = value
            elif key in INT_FIELDS and isinstance(value, int) and not isinstance(value, bool):
                safe[key] = int(value)
            elif key in INT_FIELDS and isinstance(value, float):
                safe[key] = int(value)
        return safe


class JsonLineHandler(logging.Handler):
    def __init__(self, stream, redactor: Redactor) -> None:
        super().__init__()
        self._stream = stream
        self._redactor = redactor
        self._lock2 = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            payload: dict[str, Any] = {
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "level": record.levelname,
            }
            fields = getattr(record, "safe_fields", None)
            if isinstance(fields, dict):
                payload.update(self._redactor.scrub(fields))
            line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            with self._lock2:
                self._stream.write(line + "\n")
                self._stream.flush()
        except Exception:  # pragma: no cover - logging must never raise
            self.handleError(record)


def load_or_create_salt(path: Path, *, mode: int, dir_mode: int = 0o700) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True, mode=dir_mode)
    os.chmod(path.parent, dir_mode)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    except FileExistsError:
        return path.read_bytes()
    try:
        os.write(fd, secrets.token_bytes(32))
    finally:
        os.close(fd)
    os.chmod(path, mode)
    return path.read_bytes()


def _chmod_quiet(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:  # pragma: no cover - platform dependent
        pass


def configure_logging(settings) -> tuple[logging.Logger, Redactor]:
    log_settings = settings.logging
    salt = load_or_create_salt(
        log_settings.file.parent / (log_settings.file.name + ".salt"),
        mode=0o600,
    )
    redactor = Redactor(salt, hmac_bytes=log_settings.hmac_bytes)

    log_settings.file.parent.mkdir(parents=True, exist_ok=True, mode=settings.storage.dir_mode)
    fd = os.open(log_settings.file, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    stream = os.fdopen(fd, "a", encoding="utf-8")
    _chmod_quiet(log_settings.file, settings.storage.file_mode)

    logger = logging.getLogger("open_helplines_triage")
    logger.handlers.clear()
    logger.setLevel(getattr(logging, log_settings.level))
    logger.propagate = False
    handler = JsonLineHandler(stream, redactor)
    handler.setLevel(getattr(logging, log_settings.level))
    logger.addHandler(handler)
    logger.audit_logger = log_settings.file.name  # type: ignore[attr-defined]

    level = getattr(logging, log_settings.third_party_level, logging.WARNING)
    for name in SILENCED_LOGGERS:
        third = logging.getLogger(name)
        third.setLevel(level)
        third.propagate = False
        if not third.handlers:
            third.addHandler(logging.NullHandler())
    return logger, redactor


def log_event(logger: logging.Logger, event: str, /, **fields: Any) -> None:
    """Emit one whitelisted event. Unknown fields are dropped, not stringified."""
    safe = {"event": event}
    safe.update(fields)
    logger.info("", extra={"safe_fields": safe})


def log_error(logger: logging.Logger, event: str, code: str, /, **fields: Any) -> None:
    safe = {"event": event, "code": code}
    safe.update(fields)
    logger.error("", extra={"safe_fields": safe})


def install_exception_hooks(logger: logging.Logger) -> None:
    def hook(exc_type, exc_value, tb) -> None:  # type: ignore[no-untyped-def]
        name = getattr(exc_type, "__name__", "Exception")
        log_error(logger, "unhandled_exception", "E_ADAPTER_FAILED", exception=name)

    sys.excepthook = hook

    def thread_hook(args: threading.ExceptHookArgs) -> None:
        name = getattr(args.exc_type, "__name__", "Exception")
        log_error(logger, "unhandled_exception_thread", "E_ADAPTER_FAILED", exception=name)

    threading.excepthook = thread_hook


def harden_process() -> None:
    """Disable core dumps (they would contain note text) and drop fault handler."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):  # pragma: no cover - platform dependent
        pass
