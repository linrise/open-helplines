# SPDX-License-Identifier: Apache-2.0
"""Application wiring shared by the HTTP server and the CLI."""

from __future__ import annotations

import hashlib
import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import Settings
from .errors import Codes, TriageError
from .netguard import EgressPolicy, SelfCheck, egress_selfcheck
from .parser.runner import ParserRunner
from .pipeline import Ingestor
from .resolver import safety_banner
from .store import CaseStore
from .triage import Classifier, load_rules


@dataclass
class AppContext:
    settings: Settings
    store: CaseStore
    classifier: Classifier
    ingestor: Ingestor
    token: str
    token_path: Path
    egress: SelfCheck
    logger: Any = None
    redactor: Any = None

    # -- safety ----------------------------------------------------------- #
    def safety(self) -> dict[str, Any]:
        return {
            "banner": safety_banner(),
            "note": "이 화면은 진단·상담을 대신하지 않습니다. 사람이 직접 전화하는 것을 돕습니다.",
        }

    # -- health ----------------------------------------------------------- #
    def health(self, *, bind: str) -> dict[str, Any]:
        return {
            "ok": True,
            "bind": bind,
            "lan": self.settings.lan.enabled,
            "egress": self.egress.as_dict(),
            "egress_label": self.egress.label_ko(),
            "store": self.store.stats(),
        }

    # -- cases ------------------------------------------------------------ #
    def create_case(self, payload: Mapping[str, Any]) -> str:
        text = payload.get("text", "")
        if text is None:
            text = ""
        if not isinstance(text, str):
            raise TriageError(Codes.BAD_REQUEST, detail={"field": "text"})
        extra = payload.get("extra", [])
        if not isinstance(extra, list):
            raise TriageError(Codes.BAD_REQUEST, detail={"field": "extra"})
        risk_terms = self.classifier.classify(text).terms if text else []
        record: dict[str, Any] = {
            "occurred_at": payload.get("occurred_at"),
            "channel": payload.get("channel") or "unknown",
            "age_band": payload.get("age_band") or "unknown",
            "region_code": payload.get("region_code"),
            "risk_terms": risk_terms,
            "agency_refs": payload.get("agency_refs") or [],
            "operator": payload.get("operator"),
            "text": text,
            "source": {
                "format": "txt",
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "bytes": len(text.encode("utf-8")),
                "adapter_id": "txt",
                "adapter_ver": "0.1",
                "declared_extension": None,
            },
            "extra": extra,
            "warnings": payload.get("warnings") or [],
        }
        return self.store.put_case(record)

    def get_case(self, case_ref: str) -> dict[str, Any]:
        return self.store.get_case(case_ref)

    def shred_case(self, case_ref: str) -> int:
        return self.store.delete_case(case_ref)


def build_context(
    settings: Settings,
    *,
    kek,
    logger=None,
    redactor=None,
    token: str | None = None,
) -> AppContext:
    store = CaseStore(settings, kek).open()
    classifier = Classifier(
        load_rules(settings.triage.rules_file),
        negation_window=settings.triage.negation_window_chars,
        passed_tense_window=settings.triage.passed_tense_window_chars,
    )
    ingestor = Ingestor(
        settings,
        store,
        kek=kek,
        runner=ParserRunner(settings),
        classifier=classifier,
        logger=logger,
        redactor=redactor,
    )
    policy = EgressPolicy.from_settings(settings)
    api_token = token or secrets.token_urlsafe(settings.server.token_bytes)
    token_path = settings.storage.data_dir / "api-token"
    fd = os.open(token_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, settings.storage.file_mode)
    try:
        os.write(fd, api_token.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(token_path, settings.storage.file_mode)
    return AppContext(
        settings=settings,
        store=store,
        classifier=classifier,
        ingestor=ingestor,
        token=api_token,
        token_path=token_path,
        egress=egress_selfcheck(policy),
        logger=logger,
        redactor=redactor,
    )
