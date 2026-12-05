# SPDX-License-Identifier: Apache-2.0
"""CSV (cp949/euc-kr included): header labels are mapped, every unknown cell is kept."""

from __future__ import annotations

import csv
import io
import re

from ...errors import Codes, TriageError
from ..profile import apply_profile
from .base import ExtractContext, Extraction, decode_text

ADAPTER_ID = "csv"
_NUMERIC = re.compile(r"^-?\d+(?:[.,]\d+)?$")


def _looks_like_header(first: list[str], second: list[str] | None) -> bool:
    if not first or not any(cell.strip() for cell in first):
        return False
    first_cells = [cell.strip() for cell in first if cell.strip()]
    if any(_NUMERIC.match(cell) for cell in first_cells):
        return False
    if any(re.search(r"\d", cell) for cell in first_cells):
        return False  # a data row almost always carries a digit
    if second is None:
        return True
    return any(re.search(r"\d", cell) for cell in second if cell.strip())


def extract(data: bytes, ctx: ExtractContext) -> Extraction:
    text, encoding, fell_back = decode_text(data, ctx.decode_candidates)
    result = Extraction(
        adapter_id=ADAPTER_ID, format="csv", max_value_chars=ctx.limit("max_value_chars")
    )
    result.text = text
    if fell_back:
        result.warn(Codes.W_ENCODING_FALLBACK)
        result.add_extra("/meta/encoding", "encoding", encoding)

    delimiter = ","
    if ctx.options.get("csv_sniff_delimiter"):
        try:
            dialect = csv.Sniffer().sniff("\n".join(text.splitlines()[:20]), delimiters=",\t;|")
            delimiter = dialect.delimiter
        except csv.Error:
            first_line = text.splitlines()[0] if text.splitlines() else ""
            for candidate in (",", "\t", ";", "|"):
                if candidate in first_line:
                    delimiter = candidate
                    break

    try:
        rows = list(csv.reader(io.StringIO(text), delimiter=delimiter))
    except csv.Error as exc:
        raise TriageError(Codes.CORRUPT, detail={"reason": "csv"}) from exc
    if len(rows) > ctx.limit("csv_max_rows"):
        raise TriageError(Codes.TOO_LARGE, detail={"rows": len(rows)})

    first, second = rows[0] if rows else [], rows[1] if len(rows) > 1 else None
    has_header = _looks_like_header(first, second)
    header = first if has_header else []
    start = 1 if has_header else 0
    width = max(len(row) for row in rows) if rows else 0

    for column in range(width):
        label = header[column].strip() if column < len(header) else ""
        if label:
            result.add_extra(f"/header/{column}", "header", label, conf=1.0)
        for row_index in range(start, len(rows)):
            row = rows[row_index]
            if column >= len(row):
                continue
            value = row[column].strip()
            if not value:
                continue
            pointer = f"/row/{row_index}/col/{column}"
            if label:
                apply_profile(result, ctx.profiles, label, value, pointer=pointer)
            else:
                result.add_extra(pointer, None, value)
    return result
