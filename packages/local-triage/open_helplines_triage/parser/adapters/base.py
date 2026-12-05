# SPDX-License-Identifier: Apache-2.0
"""Shared adapter contract.

An adapter turns bytes into a canonical partial record plus ``extra`` entries.
It never drops a value it cannot classify: unknown labels go to ``extra`` with
the position in the original structure (JSON Pointer or cell address).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from ...errors import Codes, TriageError

ADAPTER_VERSION = "0.1"

CANONICAL_FIELDS = ("occurred_at", "channel", "operator", "age_band", "region_code")


@dataclass(frozen=True)
class ExtractContext:
    limits: Mapping[str, int]
    decode_candidates: Sequence[str]
    profiles: Any
    options: Mapping[str, Any]

    def limit(self, name: str) -> int:
        return int(self.limits[name])


@dataclass
class Extraction:
    adapter_id: str
    format: str
    max_value_chars: int = 0
    fields: dict[str, Any] = field(default_factory=dict)
    extra: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    text: str = ""

    @property
    def adapter_ref(self) -> str:
        return f"{self.adapter_id}@{ADAPTER_VERSION}"

    def set_field(self, name: str, value: Any, *, pointer: str, label: str | None) -> bool:
        """First accepted value wins; later duplicates are preserved in extra."""
        if name not in CANONICAL_FIELDS:  # pragma: no cover - programming error
            raise TriageError(Codes.ADAPTER_FAILED, detail={"reason": "unknown-field"})
        if value is None:
            return False
        if name in self.fields and self.fields[name] is not None:
            self.add_extra(pointer, label, value, conf=0.5)
            return False
        self.fields[name] = value
        return True

    def add_extra(
        self,
        pointer: str,
        label: str | None,
        value: Any,
        *,
        conf: float = 1.0,
        pii_like: bool = False,
    ) -> None:
        if self.max_value_chars and isinstance(value, str) and len(value) > self.max_value_chars:
            value = value[: self.max_value_chars]
            self.warn(Codes.W_PARTIAL)
        self.extra.append(
            {
                "pointer": pointer,
                "label": (label or "")[:120] or None,
                "value": value,
                "type": value_type(value),
                "conf": round(float(conf), 2),
                "adapter": self.adapter_ref,
                **({"pii_like": True} if pii_like else {}),
            }
        )

    def warn(self, code: str) -> None:
        if code not in self.warnings:
            self.warnings.append(code)

    def to_dict(self) -> dict[str, Any]:
        return {
            "adapter_id": self.adapter_id,
            "adapter_ver": ADAPTER_VERSION,
            "format": self.format,
            "fields": self.fields,
            "extra": self.extra,
            "warnings": self.warnings,
            "text": self.text,
        }


def value_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str) and _looks_like_date(value):
        return "date"
    return "string"


def _looks_like_date(text: str) -> bool:
    import re

    return bool(
        re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?", text.strip())
    )


def decode_text(data: bytes, candidates: Sequence[str]) -> tuple[str, str, bool]:
    """Decode with the configured candidate order. Returns (text, encoding, fell_back)."""
    for index, encoding in enumerate(candidates):
        try:
            return data.decode(encoding), encoding, index > 0
        except (UnicodeDecodeError, LookupError):
            continue
    raise TriageError(Codes.FORMAT_UNSUPPORTED, detail={"reason": "decode"})


def split_label_value(line: str) -> tuple[str, str] | None:
    """``라벨: 값`` / ``라벨\t값`` / ``라벨 = 값`` — returns (label, value)."""
    for separator in (":", "\t", "="):
        if separator in line:
            label, _, value = line.partition(separator)
            label = label.strip()
            value = value.strip()
            if label and value and len(label) <= 40:
                return label, value
    return None


def apply_label_row(extraction, profile, cells: Sequence[tuple[str, str]]) -> None:
    """A table row is either ``label | value`` or a list of independent cells.

    ``cells`` is a sequence of (pointer, text). In the label/value shape the
    second cell inherits the first cell's label; everything else is preserved in
    ``extra``. Both shapes are lossless.
    """
    from ..profile import apply_profile

    remaining = list(cells)
    if len(remaining) >= 2 and split_label_value(remaining[0][1]) is None:
        label = remaining[0][1]
        value_pointer, value = remaining[1]
        apply_profile(extraction, profile, label, value, pointer=value_pointer)
        remaining = remaining[2:]
    for pointer, text in remaining:
        pair = split_label_value(text)
        if pair is not None:
            apply_profile(extraction, profile, pair[0], pair[1], pointer=pointer)
        else:
            extraction.add_extra(pointer, None, text)
