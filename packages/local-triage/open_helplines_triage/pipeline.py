# SPDX-License-Identifier: Apache-2.0
"""Ingest pipeline: bytes -> sniff -> blob -> isolated adapter -> record -> store.

Failure is per file and never silent: the original bytes stay in the blob store
(quarantine), the caller gets a stable error code and, where it helps, a fixed
Korean guidance line. Nothing is inferred about a status the parser did not
establish.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import Codes, TriageError
from .parser.blob import BlobStore
from .parser.runner import ParserRunner
from .parser.sniff import sniff
from .store import CaseStore
from .triage import Classifier

SAFE_WARNING_CODES = frozenset()


@dataclass
class IngestResult:
    ok: bool
    case_ref: str | None = None
    format: str | None = None
    adapter: str | None = None
    sha256: str | None = None
    bytes: int = 0
    extra_count: int = 0
    warnings: list[str] = field(default_factory=list)
    risk_terms: list[str] = field(default_factory=list)
    error_code: str | None = None
    guidance: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "case_ref": self.case_ref,
            "format": self.format,
            "adapter": self.adapter,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "extra_count": self.extra_count,
            "warnings": list(self.warnings),
            "risk_terms": list(self.risk_terms),
            "error_code": self.error_code,
            "guidance": self.guidance,
        }


class Ingestor:
    def __init__(
        self,
        settings,
        store: CaseStore,
        *,
        kek=None,
        runner: ParserRunner | None = None,
        blob_store: BlobStore | None = None,
        classifier: Classifier | None = None,
        logger: logging.Logger | None = None,
        redactor=None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._runner = runner or ParserRunner(settings)
        self._blobs = blob_store or BlobStore(
            settings.storage.blob_dir,
            max_bytes=settings.parser.max_input_bytes,
            file_mode=settings.storage.file_mode,
            dir_mode=settings.storage.dir_mode,
            kek=kek,
            ad_version=settings.crypto.associated_data_version,
            nonce_prefix_bytes=settings.crypto.nonce_prefix_bytes,
            nonce_counter_bytes=settings.crypto.nonce_counter_bytes,
        )
        self._classifier = classifier
        self._logger = logger
        self._redactor = redactor

    def ingest_path(self, path: Path) -> IngestResult:
        data = path.read_bytes()
        return self.ingest_bytes(data, filename=path.name)

    def ingest_bytes(self, data: bytes, *, filename: str | None = None) -> IngestResult:
        declared = None
        sniffed = None
        try:
            if len(data) > self._settings.parser.max_input_bytes:
                raise TriageError(
                    Codes.TOO_LARGE, detail={"limit": self._settings.parser.max_input_bytes}
                )
            sniffed = sniff(data, filename=filename, limits=self._sniff_limits())
            declared = sniffed.declared_extension
            blob = self._blobs.put(data)
            outcome = self._runner.run(
                data=self._blobs.read(blob), format_name=sniffed.format
            )
            if outcome.error is not None:
                raise outcome.error
            extraction = outcome.extraction or {}
            record = self._build_record(
                extraction,
                blob_sha=blob.sha256,
                blob_bytes=blob.size,
                declared_extension=declared,
                format_name=sniffed.format,
            )
            case_ref = self._store.put_case(record)
            result = IngestResult(
                ok=True,
                case_ref=case_ref,
                format=sniffed.format,
                adapter=str(record["source"]["adapter_id"]),
                sha256=blob.sha256,
                bytes=blob.size,
                extra_count=len(record["extra"]),
                warnings=list(record.get("warnings", [])),
                risk_terms=list(record["risk_terms"]),
            )
            self._log(
                "ingest",
                result="ok",
                format=result.format,
                adapter=f"{record['source']['adapter_id']}@{record['source']['adapter_ver']}",
                bytes=result.bytes,
                count=result.extra_count,
                case_ref_hmac8=self._ref(result.case_ref),
            )
            return result
        except TriageError as exc:
            guidance = exc.detail.get("guidance")
            result = IngestResult(
                ok=False,
                format=sniffed.format if sniffed is not None else None,
                error_code=exc.code,
                guidance=str(guidance) if guidance else None,
            )
            self._log("ingest_error", result="fail", code=exc.code)
            return result
        except Exception as exc:  # an adapter bug must not take the process down
            self._log(
                "ingest_error",
                result="fail",
                code=Codes.ADAPTER_FAILED,
                exception=type(exc).__name__,
            )
            return IngestResult(ok=False, error_code=Codes.ADAPTER_FAILED)

    # -- helpers ---------------------------------------------------------- #
    def _sniff_limits(self) -> dict[str, int]:
        parser = self._settings.parser
        return {
            "zip_max_entries": parser.zip_max_entries,
            "zip_max_ratio": parser.zip_max_ratio,
            "zip_max_uncompressed_bytes": parser.zip_max_uncompressed_bytes,
        }

    def _build_record(
        self,
        extraction: Mapping[str, Any],
        *,
        blob_sha: str,
        blob_bytes: int,
        declared_extension: str | None,
        format_name: str,
    ) -> dict[str, Any]:
        fields = dict(extraction.get("fields") or {})
        text = str(extraction.get("text") or "")
        risk_terms: list[str] = []
        if self._classifier is not None and text:
            risk_terms = list(self._classifier.classify(text).terms)
        return {
            "occurred_at": fields.get("occurred_at"),
            "channel": fields.get("channel") or "unknown",
            "age_band": fields.get("age_band") or "unknown",
            "region_code": fields.get("region_code"),
            "risk_terms": risk_terms,
            "agency_refs": [],
            "operator": fields.get("operator"),
            "text": text,
            "source": {
                "format": format_name,
                "sha256": blob_sha,
                "bytes": blob_bytes,
                "adapter_id": str(extraction.get("adapter_id", format_name)),
                "adapter_ver": str(extraction.get("adapter_ver", "0.1")),
                "declared_extension": declared_extension,
            },
            "extra": list(extraction.get("extra") or []),
            "warnings": list(extraction.get("warnings") or []),
        }

    def _log(self, event: str, result: str, *, code: str | None = None, **fields: Any) -> None:
        if self._logger is None:
            return
        from .logsafe import log_error, log_event

        payload: dict[str, Any] = {"result": result}
        payload.update(fields)
        if code:
            log_error(self._logger, event, code, **payload)
        else:
            log_event(self._logger, event, **payload)

    def _ref(self, case_ref: str | None) -> str | None:
        if self._redactor is None or case_ref is None:
            return None
        return self._redactor.ref(case_ref)
