# SPDX-License-Identifier: Apache-2.0
"""Legacy Hangul ``.hwp`` (v5 binary): deliberately not parsed.

Rationale (see ARCHITECTURE_DRAFT v0.3, D3): the only practical parser, pyhwp, is
AGPLv3-or-later, last released in 2020 and limited to Python <= 3.8. Pulling it
into a tool that opens untrusted counselling notes trades a licence obligation
and an unmaintained binary parser for a feature the operator can get by saving
the file as ``.hwpx`` or PDF. The original bytes are kept, so nothing is lost.
"""

from __future__ import annotations

from ...errors import Codes, TriageError
from .base import ExtractContext, Extraction

ADAPTER_ID = "hwp"

GUIDANCE_KO = (
    "구형 .hwp(한글 5.x 바이너리)는 이 도구에서 자동 변환하지 않습니다. "
    "한컴오피스에서 '다른 이름으로 저장'으로 .hwpx 또는 PDF로 바꾼 뒤 다시 넣어 주세요. "
    "원본 파일은 그대로 보관했습니다."
)


def extract(data: bytes, ctx: ExtractContext) -> Extraction:
    raise TriageError(
        Codes.FORMAT_CONVERT_REQUIRED,
        detail={"format": "hwp", "guidance": GUIDANCE_KO},
    )
