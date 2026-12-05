# SPDX-License-Identifier: Apache-2.0
"""PDF: text layer only, from memory, with an explicit encrypted/scanned answer.

* Encrypted PDFs are reported as ``E_ENCRYPTED_DOC`` — never silently treated as
  "nothing to see", which would make the operator believe the note was ingested.
* A page-limited extraction that had to stop early raises ``W_PARTIAL``.
* A scan without a text layer raises ``W_SCANNED_PDF`` (OCR is out of scope).
"""

from __future__ import annotations

import io
import re

from pdfminer.high_level import extract_text as pdf_extract_text
from pdfminer.pdfdocument import PDFEncryptionError, PDFPasswordIncorrect
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFSyntaxError

from ...errors import Codes, TriageError
from ..profile import apply_profile
from .base import ExtractContext, Extraction, split_label_value

ADAPTER_ID = "pdf"


def extract(data: bytes, ctx: ExtractContext) -> Extraction:
    max_pages = ctx.limit("pdf_max_pages")
    try:
        pages = list(PDFPage.get_pages(io.BytesIO(data), maxpages=max_pages + 1))
    except PDFPasswordIncorrect as exc:
        raise TriageError(Codes.ENCRYPTED_DOC, detail={"format": "pdf"}) from exc
    except PDFEncryptionError as exc:
        raise TriageError(Codes.ENCRYPTED_DOC, detail={"format": "pdf"}) from exc
    except (PDFSyntaxError, ValueError) as exc:
        raise TriageError(Codes.CORRUPT, detail={"reason": "pdf"}) from exc

    truncated = len(pages) > max_pages
    selected = pages[:max_pages]
    try:
        text = pdf_extract_text(io.BytesIO(data), page_numbers=range(len(selected)))
    except PDFPasswordIncorrect as exc:
        raise TriageError(Codes.ENCRYPTED_DOC, detail={"format": "pdf"}) from exc
    except PDFEncryptionError as exc:
        raise TriageError(Codes.ENCRYPTED_DOC, detail={"format": "pdf"}) from exc
    except (PDFSyntaxError, ValueError) as exc:
        raise TriageError(Codes.CORRUPT, detail={"reason": "pdf"}) from exc

    result = Extraction(
        adapter_id=ADAPTER_ID, format="pdf", max_value_chars=ctx.limit("max_value_chars")
    )
    result.text = text
    result.add_extra("/meta/pages", "pages", len(selected), conf=1.0)
    if truncated:
        result.warn(Codes.W_PARTIAL)
        result.add_extra("/meta/truncated_pages", "truncated", True)

    if not text.strip():
        result.warn(Codes.W_SCANNED_PDF)
        return result

    for page_index, page_text in enumerate(text.split("\f"), start=1):
        for line_index, raw_line in enumerate(page_text.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            pair = split_label_value(line)
            if pair is None:
                continue
            apply_profile(
                result,
                ctx.profiles,
                pair[0],
                pair[1],
                pointer=f"/page/{page_index}/line/{line_index}",
            )
    return result


def page_count(data: bytes) -> int:  # pragma: no cover - helper kept for diagnostics
    return len(re.findall(rb"/Type\s*/Page\b", data))
