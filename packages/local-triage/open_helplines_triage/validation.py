# SPDX-License-Identifier: Apache-2.0
"""Canonical record validation against ``config/canonical.schema.json``.

The schema is data (config), not code. Error details carry the failing JSON
pointer and the keyword only — never the offending value.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from .errors import Codes, TriageError


class RecordValidator:
    def __init__(self, schema_path: Path) -> None:
        if not schema_path.is_file():
            raise TriageError(Codes.CONFIG_MISSING, detail={"key": "triage.schema_file"})
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        self._validator = Draft202012Validator(schema)

    def validate(self, record: Mapping[str, Any]) -> None:
        errors = sorted(self._validator.iter_errors(dict(record)), key=lambda e: list(e.path))
        if errors:
            first: ValidationError = errors[0]
            pointer = "/" + "/".join(str(p) for p in first.path)
            raise TriageError(
                Codes.SCHEMA_INVALID,
                detail={"path": pointer, "keyword": str(first.validator)},
            )
