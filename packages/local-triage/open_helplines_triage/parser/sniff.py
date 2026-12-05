# SPDX-License-Identifier: Apache-2.0
"""Content sniffing.

The extension is a hint, never a decision: a DOCX byte stream named ``.txt`` is
parsed as DOCX, and a text file named ``.docx`` is parsed as text. Refusing a
format is explicit (``E_FORMAT_UNSUPPORTED`` / ``E_FORMAT_CONVERT_REQUIRED``).
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import Codes, TriageError
from .limits import check_zip

HWP5_MAGIC = b"HWP Document File"
OLE_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"

# Container parts that identify a zip-based office format.
DOCX_PART = "word/document.xml"
XLSX_PART = "xl/workbook.xml"
HWPX_MIMETYPE = "application/hwp+zip"


@dataclass(frozen=True)
class Sniff:
    format: str
    confidence: float
    declared_extension: str | None = None

    @property
    def adapter_id(self) -> str:
        return self.format


def declared_extension(filename: str | None) -> str | None:
    if not filename:
        return None
    suffix = Path(filename).suffix.lower().lstrip(".")
    return suffix or None


def sniff(
    data: bytes, *, filename: str | None = None, limits: Mapping[str, Any] | None = None
) -> Sniff:
    declared = declared_extension(filename)
    if len(data) >= 8 and data.startswith(PDF_MAGIC):
        return Sniff("pdf", 1.0, declared)
    if data.startswith(HWP5_MAGIC):
        return Sniff("hwp", 1.0, declared)
    if data.startswith(OLE_MAGIC):
        return Sniff("ole", 1.0, declared)
    if data.startswith(ZIP_MAGIC):
        return Sniff(_sniff_zip(data, limits), 0.95, declared)
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return Sniff("txt", 0.8, declared)
    return Sniff(_sniff_text(data), 0.6, declared)


def _sniff_zip(data: bytes, limits: Mapping[str, Any] | None) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            if limits is not None:
                check_zip(zf, limits)
            names = set(zf.namelist())
            mimetype = ""
            if "mimetype" in names:
                mimetype = zf.read("mimetype").decode("ascii", "ignore").strip()
            if mimetype == HWPX_MIMETYPE or any(
                name.startswith("Contents/section") for name in names
            ):
                return "hwpx"
            if DOCX_PART in names:
                return "docx"
            if XLSX_PART in names:
                return "xlsx"
    except zipfile.BadZipFile as exc:
        raise TriageError(Codes.CORRUPT, detail={"reason": "zip"}) from exc
    raise TriageError(Codes.FORMAT_UNSUPPORTED, detail={"reason": "zip-container"})


def _sniff_text(data: bytes) -> str:
    sample = data[:8192]
    if not sample.strip():
        raise TriageError(Codes.CORRUPT, detail={"reason": "empty"})
    if sample.count(b"\x00") > len(sample) // 100:
        raise TriageError(Codes.FORMAT_UNSUPPORTED, detail={"reason": "binary"})
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp949", errors="replace")
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise TriageError(Codes.CORRUPT, detail={"reason": "empty"})
    for delimiter in (",", "\t", ";", "|"):
        widths = {line.count(delimiter) for line in lines[:5]}
        if len(widths) == 1 and widths.pop() >= 1:
            return "csv"
    return "txt"
