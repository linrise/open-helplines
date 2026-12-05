# SPDX-License-Identifier: Apache-2.0
"""Declarative field-mapping profile.

Profiles decide which label means which canonical field. Adding a form or a
partner format is a config change, not a code change. A value that cannot be
transformed safely stays in ``extra``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - 3.10 only
    import tomli as tomllib  # type: ignore[no-redef]

from ..errors import Codes, TriageError

_NORMALIZE_RE = re.compile(r"[\s:·ㆍ\-_()\[\]{}<>\"'`.,/\\|]+")
_AGE_BAND_RE = re.compile(r"(?P<band>[1-7]0)\s*대")
_AGE_RE = re.compile(r"만?\s*(?P<age>\d{1,3})\s*세")
_REGION_RE = re.compile(r"^\s*(\d{5})\s*$")


def normalize_label(text: str) -> str:
    return _NORMALIZE_RE.sub("", text).lower()


@dataclass(frozen=True)
class Profile:
    fields: Mapping[str, tuple[str, ...]]
    channel_map: Mapping[str, str]
    pii_labels: frozenset[str]
    datetime_formats: tuple[str, ...]
    tz_offset: timezone

    def field_for_label(self, label: str) -> str | None:
        key = normalize_label(label)
        for field_name, labels in self.fields.items():
            if key in {normalize_label(item) for item in labels}:
                return field_name
        return None

    def is_pii(self, label: str) -> bool:
        return normalize_label(label) in self.pii_labels

    def channel(self, value: str) -> str | None:
        return self.channel_map.get(normalize_label(value))

    def parse_datetime(self, value: str) -> str | None:
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            parsed = None
            for fmt in self.datetime_formats:
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
        if parsed is None:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=self.tz_offset)
        return parsed.isoformat(timespec="seconds")

    def age_band(self, value: str) -> str | None:
        text = value.strip()
        match = _AGE_BAND_RE.search(text)
        if match:
            band = match.group("band")
            return "70s+" if band in {"70", "80", "90"} else f"{band[0]}0s"
        if "이상" in text and "70" in text:
            return "70s+"
        match = _AGE_RE.search(text)
        if match:
            age = int(match.group("age"))
            if 10 <= age < 70:
                return f"{(age // 10) * 10}s"
            if age >= 70:
                return "70s+"
        return None

    def region_code(self, value: str) -> str | None:
        match = _REGION_RE.match(value)
        return match.group(1) if match else None

    def operator(self, value: str) -> str | None:
        text = value.strip()
        return text if re.fullmatch(r"[A-Za-z0-9_-]{1,24}", text) else None


def _offset(text: str) -> timezone:
    match = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text.strip())
    if not match:
        raise TriageError(Codes.CONFIG_INVALID, detail={"key": "profiles.timezone_offset"})
    sign = 1 if match.group(1) == "+" else -1
    delta = timedelta(hours=int(match.group(2)), minutes=int(match.group(3)))
    return timezone(sign * delta)


def load_profile(path: Path) -> Profile:
    if not path.is_file():
        raise TriageError(Codes.CONFIG_MISSING, detail={"key": "parser.profile.file"})
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise TriageError(Codes.CONFIG_INVALID, detail={"key": "profiles"}) from exc

    fields = raw.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise TriageError(Codes.CONFIG_INVALID, detail={"key": "profiles.fields"})
    normalized_fields: dict[str, tuple[str, ...]] = {
        str(name): tuple(str(item) for item in labels) for name, labels in fields.items()
    }
    channel_map = {
        normalize_label(str(key)): str(value)
        for key, value in dict(raw.get("channel_map", {})).items()
    }
    pii = dict(raw.get("pii", {}))
    pii_labels = frozenset(normalize_label(str(item)) for item in pii.get("labels", []))
    formats = tuple(str(item) for item in raw.get("datetime_formats", ()))
    return Profile(
        fields=normalized_fields,
        channel_map=channel_map,
        pii_labels=pii_labels,
        datetime_formats=formats,
        tz_offset=_offset(str(raw.get("timezone_offset", "+00:00"))),
    )


def apply_profile(
    extraction,
    profile: Profile,
    label: str,
    value: Any,
    *,
    pointer: str,
) -> None:
    """Map one label/value pair into the record, or keep it in ``extra``.

    ``value`` keeps its original type when it lands in ``extra`` (an XLSX cell
    that held a number stays a number); transformations only ever see text.
    """
    field_name = profile.field_for_label(label)
    pii_like = profile.is_pii(label)
    if field_name is None:
        extraction.add_extra(pointer, label, value, pii_like=pii_like)
        return
    if field_name in extraction.fields and extraction.fields[field_name] is not None:
        # A second value for the same canonical field: keep the original value.
        extraction.add_extra(pointer, label, value, conf=0.5, pii_like=pii_like)
        return
    text = value if isinstance(value, str) else str(value)

    transformed: Any = None
    if field_name == "occurred_at":
        transformed = profile.parse_datetime(text)
    elif field_name == "channel":
        transformed = profile.channel(text)
    elif field_name == "age_band":
        transformed = profile.age_band(text)
    elif field_name == "region_code":
        transformed = profile.region_code(text)
    elif field_name == "operator":
        transformed = profile.operator(text)

    if transformed is None:
        extraction.add_extra(pointer, label, value, conf=0.3, pii_like=pii_like)
        return
    extraction.set_field(field_name, transformed, pointer=pointer, label=label)
