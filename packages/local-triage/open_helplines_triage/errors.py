# SPDX-License-Identifier: Apache-2.0
"""Error codes with safe, structural details.

A ``TriageError`` never carries raw note text, file names or key material.
``detail`` is a small mapping of structural facts (adapter id, byte count,
header name) that is safe to log and show.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class Codes:
    """Stable error / warning codes (also used in logs and the UI)."""

    # configuration
    CONFIG_MISSING = "E_CONFIG_MISSING"
    CONFIG_INVALID = "E_CONFIG_INVALID"
    CONFIG_UNSAFE = "E_CONFIG_UNSAFE"

    # network
    BIND_UNSAFE = "E_BIND_UNSAFE"
    EGRESS_BLOCKED = "E_EGRESS_BLOCKED"
    LAN_DISABLED = "E_LAN_DISABLED"

    # http
    BAD_HOST = "E_BAD_HOST"
    UNAUTHORIZED = "E_UNAUTHORIZED"
    FORBIDDEN_ORIGIN = "E_FORBIDDEN_ORIGIN"
    METHOD_NOT_ALLOWED = "E_METHOD_NOT_ALLOWED"
    UNSUPPORTED_MEDIA = "E_UNSUPPORTED_MEDIA"
    BODY_TOO_LARGE = "E_BODY_TOO_LARGE"
    BAD_REQUEST = "E_BAD_REQUEST"
    NOT_FOUND = "E_NOT_FOUND"
    INTERNAL = "E_INTERNAL"

    # keys / crypto / storage
    KEY_MISSING = "E_KEY_MISSING"
    KEY_PERMISSION = "E_KEY_PERMISSION"
    KEY_INVALID = "E_KEY_INVALID"
    DECRYPT_FAILED = "E_DECRYPT_FAILED"
    NONCE_EXHAUSTED = "E_NONCE_EXHAUSTED"
    CASE_NOT_FOUND = "E_CASE_NOT_FOUND"
    CASE_UNRECOVERABLE = "E_CASE_UNRECOVERABLE"
    STORE_FAILED = "E_STORE_FAILED"
    SCHEMA_INVALID = "E_SCHEMA_INVALID"

    # parser
    FORMAT_UNSUPPORTED = "E_FORMAT_UNSUPPORTED"
    FORMAT_CONVERT_REQUIRED = "E_FORMAT_CONVERT_REQUIRED"
    ENCRYPTED_DOC = "E_ENCRYPTED_DOC"
    TIMEOUT = "E_TIMEOUT"
    TOO_LARGE = "E_TOO_LARGE"
    ZIP_LIMIT = "E_ZIP_LIMIT"
    XML_ENTITY = "E_XML_ENTITY"
    CORRUPT = "E_CORRUPT"
    NO_TEXT = "E_NO_TEXT"
    PROFILE_MISSING = "E_PROFILE_MISSING"
    ADAPTER_FAILED = "E_ADAPTER_FAILED"
    WORKER_PROTOCOL = "E_WORKER_PROTOCOL"

    # warnings (non-fatal, attached to a result)
    W_SCANNED_PDF = "W_SCANNED_PDF"
    W_PARTIAL = "W_PARTIAL"
    W_ENCODING_FALLBACK = "W_ENCODING_FALLBACK"
    W_UNMAPPED_LABELS = "W_UNMAPPED_LABELS"


class TriageError(Exception):
    """Base error: a code plus safe structural detail."""

    def __init__(self, code: str, *, detail: Mapping[str, Any] | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.detail: dict[str, Any] = dict(detail or {})

    def __str__(self) -> str:  # pragma: no cover - trivial
        if not self.detail:
            return self.code
        safe = " ".join(f"{k}={v}" for k, v in sorted(self.detail.items()))
        return f"{self.code} ({safe})"

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "detail": self.detail}
