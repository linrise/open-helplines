# SPDX-License-Identifier: Apache-2.0
"""HWPX (OWPML zip + XML): text runs and tables, with entity/zip limits.

Implemented directly on zipfile + lxml so no AGPL parser (pyhwp) is pulled in.
"""

from __future__ import annotations

import io
import zipfile

from lxml import etree

from ...errors import Codes, TriageError
from ..limits import check_zip, read_member, refuse_entities, safe_xml_parser
from ..profile import apply_profile
from .base import ExtractContext, Extraction, apply_label_row, split_label_value

ADAPTER_ID = "hwpx"
_SECTION_PREFIX = "Contents/section"


def _localname(element: etree._Element) -> str:
    return etree.QName(element).localname


def _text_of(element: etree._Element) -> str:
    parts = [
        node.text
        for node in element.iter()
        if _localname(node) == "t" and node.text
    ]
    return "".join(parts).strip()


def extract(data: bytes, ctx: ExtractContext) -> Extraction:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise TriageError(Codes.CORRUPT, detail={"reason": "zip"}) from exc

    with archive:
        check_zip(archive, ctx.limits)
        sections = sorted(
            name for name in archive.namelist() if name.startswith(_SECTION_PREFIX)
        )
        if not sections:
            raise TriageError(Codes.CORRUPT, detail={"reason": "no-section"})

        result = Extraction(
        adapter_id=ADAPTER_ID, format="hwpx", max_value_chars=ctx.limit("max_value_chars")
    )
        lines: list[str] = []
        paragraph_index = 0
        table_index = 0

        for section_number, name in enumerate(sections):
            raw = read_member(archive, name, max_bytes=ctx.limit("max_output_bytes"))
            refuse_entities(raw)
            try:
                root = etree.fromstring(raw, parser=safe_xml_parser())
            except etree.XMLSyntaxError as exc:
                raise TriageError(Codes.CORRUPT, detail={"reason": "xml"}) from exc

            for element in root.iter():
                local = _localname(element)
                if local == "p" and element.getparent() is root:
                    paragraph_index += 1
                    text = _text_of(element)
                    if not text:
                        continue
                    lines.append(text)
                    pair = split_label_value(text)
                    if pair is not None:
                        apply_profile(
                            result,
                            ctx.profiles,
                            pair[0],
                            pair[1],
                            pointer=f"/section/{section_number}/p/{paragraph_index}",
                        )
                elif local == "tbl":
                    pointer_prefix = f"/section/{section_number}/tbl/{table_index}"
                    table_index += 1
                    row_index = 0
                    for row in element.iter():
                        if _localname(row) != "tr":
                            continue
                        cells: list[tuple[str, str]] = []
                        cell_index = 0
                        for cell in row.iter():
                            if _localname(cell) != "tc":
                                continue
                            text = _text_of(cell)
                            pointer = f"{pointer_prefix}/tr/{row_index}/tc/{cell_index}"
                            cell_index += 1
                            if text:
                                cells.append((pointer, text))
                                lines.append(text)
                        apply_label_row(result, ctx.profiles, cells)
                        row_index += 1

    result.text = "\n".join(lines)
    if not result.text and not result.extra:
        raise TriageError(Codes.NO_TEXT, detail={"format": "hwpx"})
    return result
