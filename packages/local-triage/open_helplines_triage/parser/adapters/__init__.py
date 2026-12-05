# SPDX-License-Identifier: Apache-2.0
"""Adapter registry: format name -> extractor.

Modules are imported on demand so one ingest only pays for its own dependency
(pdfminer, python-docx, openpyxl, lxml are loaded per format instead of always).
"""

from __future__ import annotations

import importlib
from collections.abc import Callable

from ...errors import Codes, TriageError
from . import hwp, ole
from .base import ExtractContext, Extraction

Adapter = Callable[[bytes, ExtractContext], Extraction]

ADAPTER_MODULES: dict[str, str] = {
    "txt": "txt",
    "csv": "csv",
    "docx": "docx_adapter",
    "xlsx": "xlsx_adapter",
    "pdf": "pdf_adapter",
    "hwpx": "hwpx_adapter",
    "hwp": "hwp",
    "ole": "ole",
}

# Formats that are answered with an explicit conversion request.
CONVERT_ONLY = {"hwp": hwp.GUIDANCE_KO, "ole": ole.GUIDANCE_KO}


def get_adapter(name: str) -> Adapter:
    module_name = ADAPTER_MODULES.get(name)
    if module_name is None:
        raise TriageError(Codes.FORMAT_UNSUPPORTED, detail={"format": name})
    module = importlib.import_module(f".{module_name}", package=__name__)
    return module.extract  # type: ignore[no-any-return]
