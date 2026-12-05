# SPDX-License-Identifier: Apache-2.0
"""Plain text: label/value lines are mapped, everything else stays in ``text``."""

from __future__ import annotations

from ...errors import Codes
from ..profile import apply_profile
from .base import ExtractContext, Extraction, decode_text, split_label_value

ADAPTER_ID = "txt"


def extract(data: bytes, ctx: ExtractContext) -> Extraction:
    text, encoding, fell_back = decode_text(data, ctx.decode_candidates)
    result = Extraction(
        adapter_id=ADAPTER_ID, format="txt", max_value_chars=ctx.limit("max_value_chars")
    )
    result.text = text
    if fell_back:
        result.warn(Codes.W_ENCODING_FALLBACK)
        result.add_extra("/meta/encoding", "encoding", encoding, conf=1.0)

    for index, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        pair = split_label_value(line)
        if pair is None:
            continue  # free text already preserved in result.text
        label, value = pair
        apply_profile(result, ctx.profiles, label, value, pointer=f"/line/{index}")
    return result
