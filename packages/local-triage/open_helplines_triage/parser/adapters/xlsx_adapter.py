# SPDX-License-Identifier: Apache-2.0
"""XLSX: read-only, values only (no formula evaluation), every cell positioned."""

from __future__ import annotations

import io

from openpyxl import load_workbook

from ...errors import Codes, TriageError
from ..profile import apply_profile
from .base import ExtractContext, Extraction, split_label_value

ADAPTER_ID = "xlsx"


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def extract(data: bytes, ctx: ExtractContext) -> Extraction:
    try:
        workbook = load_workbook(
            io.BytesIO(data), read_only=True, data_only=True, keep_vba=False
        )
    except Exception as exc:  # openpyxl raises several package-specific errors
        raise TriageError(Codes.CORRUPT, detail={"reason": "xlsx"}) from exc

    result = Extraction(
        adapter_id=ADAPTER_ID, format="xlsx", max_value_chars=ctx.limit("max_value_chars")
    )
    lines: list[str] = []
    try:
        for sheet in workbook.worksheets:
            sheet_name = _escape(sheet.title)
            for row in sheet.iter_rows():
                values = [
                    (cell.coordinate, cell.value)
                    for cell in row
                    if cell.value not in (None, "")
                ]
                if not values:
                    continue
                lines.append("\t".join(str(value) for _, value in values))
                rest = values
                if (
                    len(values) >= 2
                    and isinstance(values[0][1], str)
                    and split_label_value(values[0][1]) is None
                ):
                    pointer = f"/{sheet_name}/{_escape(str(values[0][0]))}"
                    apply_profile(result, ctx.profiles, values[0][1], values[1][1], pointer=pointer)
                    rest = values[2:]
                for coordinate, value in rest:
                    pointer = f"/{sheet_name}/{_escape(str(coordinate))}"
                    result.add_extra(
                        pointer, None, _safe_value(value, ctx.limit("max_value_chars"))
                    )
                if len(lines) > ctx.limit("csv_max_rows"):
                    raise TriageError(Codes.TOO_LARGE, detail={"rows": len(lines)})
    finally:
        workbook.close()

    result.text = "\n".join(lines)
    if not result.text and not result.extra:
        raise TriageError(Codes.NO_TEXT, detail={"format": "xlsx"})
    return result


def _safe_value(value, max_chars: int) -> object:  # type: ignore[no-untyped-def]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    text = value if isinstance(value, str) else str(value)
    return text[:max_chars]
