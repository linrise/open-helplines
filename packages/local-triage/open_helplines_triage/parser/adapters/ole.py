# SPDX-License-Identifier: Apache-2.0
"""Legacy OLE containers (.doc/.xls/.ppt): refused with a conversion hint."""

from __future__ import annotations

from ...errors import Codes, TriageError
from .base import ExtractContext, Extraction

ADAPTER_ID = "ole"

GUIDANCE_KO = (
    "구형 .doc/.xls 형식은 지원하지 않습니다. .docx 또는 .xlsx로 저장해 다시 넣어 주세요. "
    "원본 파일은 그대로 보관했습니다."
)


def extract(data: bytes, ctx: ExtractContext) -> Extraction:
    raise TriageError(
        Codes.FORMAT_UNSUPPORTED,
        detail={"format": "ole", "guidance": GUIDANCE_KO},
    )
