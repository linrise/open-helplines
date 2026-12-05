# SPDX-License-Identifier: Apache-2.0
"""DOCX: body paragraphs and table cells, positioned by JSON Pointer.

python-docx never executes macros or external links; the file is opened from
memory inside the isolated worker.
"""

from __future__ import annotations

import io

from docx import Document

from ...errors import Codes, TriageError
from ..profile import apply_profile
from .base import ExtractContext, Extraction, apply_label_row, split_label_value

ADAPTER_ID = "docx"


def extract(data: bytes, ctx: ExtractContext) -> Extraction:
    try:
        document = Document(io.BytesIO(data))
    except Exception as exc:  # python-docx raises several package-specific errors
        raise TriageError(Codes.CORRUPT, detail={"reason": "docx"}) from exc

    result = Extraction(
        adapter_id=ADAPTER_ID, format="docx", max_value_chars=ctx.limit("max_value_chars")
    )
    lines: list[str] = []

    for index, paragraph in enumerate(document.paragraphs, start=1):
        text = paragraph.text.strip()
        if not text:
            continue
        lines.append(text)
        pair = split_label_value(text)
        if pair is not None:
            apply_profile(result, ctx.profiles, pair[0], pair[1], pointer=f"/body/p/{index}")

    for table_index, table in enumerate(document.tables):
        for row_index, row in enumerate(table.rows):
            cells: list[tuple[str, str]] = []
            for cell_index, cell in enumerate(row.cells):
                text = cell.text.strip()
                if not text:
                    continue
                pointer = f"/body/table/{table_index}/row/{row_index}/cell/{cell_index}"
                cells.append((pointer, text))
            apply_label_row(result, ctx.profiles, cells)

    result.text = "\n".join(lines)
    if not result.text and not result.extra:
        raise TriageError(Codes.NO_TEXT, detail={"format": "docx"})
    return result
